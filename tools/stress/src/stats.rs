//! Counts and latencies of the operations, kept in a fixed amount of memory however long the
//! run: a latency histogram has a fixed number of buckets, and only the first error messages
//! are kept.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};

/// Buckets of a power of two each split in 32: a value is placed within about 3%.
const SUB: u64 = 32;
const BUCKETS: usize = 64 * SUB as usize;

/// Latencies in microseconds, in log-linear buckets.
#[derive(Clone)]
pub struct Histogram {
    counts: Vec<u64>,
    total: u64,
    max: u64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self {
            counts: vec![0; BUCKETS],
            total: 0,
            max: 0,
        }
    }
}

fn bucket(v: u64) -> usize {
    if v < SUB {
        return v as usize;
    }
    // v is in [2^e, 2^(e+1)), with e at least 5.
    let e = 63 - v.leading_zeros() as u64;
    let shift = e - 5;
    ((shift + 1) * SUB + ((v >> shift) - SUB)) as usize
}

/// The middle of a bucket's range.
fn value(index: usize) -> u64 {
    let index = index as u64;
    if index < SUB {
        return index;
    }
    let shift = index / SUB - 1;
    let low = (index % SUB + SUB) << shift;
    low + ((1u64 << shift) >> 1)
}

impl Histogram {
    pub fn record(&mut self, micros: u64) {
        let i = bucket(micros).min(BUCKETS - 1);
        self.counts[i] += 1;
        self.total += 1;
        self.max = self.max.max(micros);
    }

    pub fn merge(&mut self, other: &Histogram) {
        for (a, b) in self.counts.iter_mut().zip(&other.counts) {
            *a += b;
        }
        self.total += other.total;
        self.max = self.max.max(other.max);
    }

    #[cfg(test)]
    pub fn count(&self) -> u64 {
        self.total
    }

    /// The latency below which a share `q` of the values fall, in microseconds.
    pub fn quantile(&self, q: f64) -> u64 {
        if self.total == 0 {
            return 0;
        }
        let rank = ((q * self.total as f64).ceil() as u64).clamp(1, self.total);
        let mut seen = 0;
        for (i, count) in self.counts.iter().enumerate() {
            seen += count;
            if seen >= rank {
                return value(i).min(self.max);
            }
        }
        self.max
    }

    pub fn max(&self) -> u64 {
        self.max
    }
}

/// What one kind of operation did.
#[derive(Clone, Default)]
pub struct Op {
    pub ok: u64,
    /// A failed request, a refusal, an answer that does not verify, or no answer in time.
    pub errors: u64,
    /// A read of a follower (the watcher or the observer) that did not yet hold what was asked
    /// for. Not an error: the end of the run checks that the followers caught up.
    pub misses: u64,
    pub latency: Histogram,
}

impl Op {
    fn merge(&mut self, other: &Op) {
        self.ok += other.ok;
        self.errors += other.errors;
        self.misses += other.misses;
        self.latency.merge(&other.latency);
    }

    pub fn to_json(&self) -> Value {
        json!({
            "ok": self.ok,
            "errors": self.errors,
            "misses": self.misses,
            "p50_ms": ms(self.latency.quantile(0.50)),
            "p90_ms": ms(self.latency.quantile(0.90)),
            "p99_ms": ms(self.latency.quantile(0.99)),
            "max_ms": ms(self.latency.max()),
        })
    }
}

pub fn ms(micros: u64) -> f64 {
    (micros as f64 / 10.0).round() / 100.0
}

/// How an operation ended.
pub enum Outcome {
    Ok,
    Miss,
    Error(String),
}

/// The counts of one report interval or of the whole run.
#[derive(Default)]
pub struct Counts {
    pub ops: BTreeMap<&'static str, Op>,
    /// Operations the schedule called for and that were started.
    pub started: u64,
    /// Operations the schedule called for and that were not started, since too many were
    /// still running.
    pub dropped: u64,
    /// Key events the controllers wrote, each receipted by every witness.
    pub kel_events: u64,
    /// Registry events, and the issuer's interactions that anchor them.
    pub tel_events: u64,
    /// The bytes of every message written to a service, as sent.
    pub bytes: u64,
}

impl Counts {
    fn merge(&mut self, other: &Counts) {
        for (name, op) in &other.ops {
            self.ops.entry(name).or_default().merge(op);
        }
        self.started += other.started;
        self.dropped += other.dropped;
        self.kel_events += other.kel_events;
        self.tel_events += other.tel_events;
        self.bytes += other.bytes;
    }

    pub fn errors(&self) -> u64 {
        self.ops.values().map(|op| op.errors).sum()
    }

    pub fn misses(&self) -> u64 {
        self.ops.values().map(|op| op.misses).sum()
    }

    pub fn done(&self) -> u64 {
        self.ops
            .values()
            .map(|op| op.ok + op.misses + op.errors)
            .sum()
    }

    pub fn all_latency(&self) -> Histogram {
        let mut all = Histogram::default();
        for op in self.ops.values() {
            all.merge(&op.latency);
        }
        all
    }
}

/// The counts of the interval running now, the whole run's, and the first errors seen.
#[derive(Default)]
pub struct Metrics {
    interval: Mutex<Counts>,
    total: Mutex<Counts>,
    errors: Mutex<Vec<String>>,
}

/// How many error messages are kept.
const KEPT: usize = 50;

impl Metrics {
    pub fn record(&self, name: &'static str, took: Duration, outcome: Outcome) {
        let mut interval = self.interval.lock().unwrap();
        let op = interval.ops.entry(name).or_default();
        op.latency.record(took.as_micros() as u64);
        match outcome {
            Outcome::Ok => op.ok += 1,
            Outcome::Miss => op.misses += 1,
            Outcome::Error(why) => {
                op.errors += 1;
                let mut errors = self.errors.lock().unwrap();
                if errors.len() < KEPT {
                    errors.push(format!("{name}: {why}"));
                }
            }
        }
    }

    pub fn add(&self, change: impl FnOnce(&mut Counts)) {
        change(&mut self.interval.lock().unwrap());
    }

    /// Ends the interval: gives its counts and adds them to the run's.
    pub fn roll(&self) -> Counts {
        let interval = std::mem::take(&mut *self.interval.lock().unwrap());
        self.total.lock().unwrap().merge(&interval);
        interval
    }

    pub fn total(&self) -> Counts {
        let mut copy = Counts::default();
        copy.merge(&self.total.lock().unwrap());
        copy
    }

    pub fn errors(&self) -> Vec<String> {
        self.errors.lock().unwrap().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_histogram_places_each_value_within_a_few_percent() {
        for v in [
            0u64, 1, 31, 32, 33, 63, 64, 100, 1_000, 12_345, 999_999, 30_000_000,
        ] {
            let mut h = Histogram::default();
            h.record(v);
            let got = h.quantile(0.5);
            let off = (got as f64 - v as f64).abs();
            assert!(off <= (v as f64 * 0.04).max(1.0), "{v} -> {got}");
        }
        let mut h = Histogram::default();
        for v in 1..=1000 {
            h.record(v * 1000);
        }
        let p99 = h.quantile(0.99) as f64;
        assert!((p99 - 990_000.0).abs() < 990_000.0 * 0.04, "{p99}");
        assert_eq!(h.max(), 1_000_000);
        assert_eq!(h.count(), 1000);
    }
}
