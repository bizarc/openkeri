//! Pass or fail, from what a run wrote: `summary.json` and `samples.csv` in its directory.
//!
//! The bar, each part a number that can be set (see [`Bounds`]):
//!
//! - **No error.** Every operation succeeded: no failed request, refusal, answer that did not
//!   verify, or request with no answer in 30 seconds. A follower that did not yet hold
//!   something is a miss, not an error, while it is within the lag; the run ends by waiting
//!   for the watcher and the observer to hold everything (`convergence`), and that must pass.
//! - **No restart.** No service stopped or was started again.
//! - **The rate held.** No operation was dropped for want of room (more running than the
//!   concurrency allows), the operations started were at least 99% of the rate times the
//!   time, and every full report interval started at least 95% of its share.
//! - **No collapse in latency.** In every full interval after the warm-up, the 99th
//!   percentile of all operations' latency, measured from when the schedule called for the
//!   operation, is under `p99_ms`.
//! - **Steady memory.** For each service, over the samples after the warm-up, the least-squares
//!   slope of its resident memory times the length of that window is at most
//!   `rss_share` of its median resident memory there, or `rss_floor_mib`, whichever is larger.
//! - **Store growth in line with the events written.** For each service, the growth of its
//!   store over the window after the warm-up, divided by the events written in that window,
//!   is at most the bound for that service: key events for a witness and the watcher, registry
//!   events (with the interactions that anchor them) for the registrar and the observer.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{json, Value};

/// The numbers of the bar.
#[derive(Clone, Debug)]
pub struct Bounds {
    pub rate_share: f64,
    pub interval_share: f64,
    pub p99_ms: f64,
    pub rss_share: f64,
    pub rss_floor_mib: f64,
    /// Bytes of store per key event, for a witness.
    pub witness_bytes_per_event: f64,
    /// Bytes of store per key event of the controllers, for the watcher.
    pub watcher_bytes_per_event: f64,
    /// Bytes of store per registry event or anchoring interaction, for the registrar.
    pub registrar_bytes_per_event: f64,
    /// The same, for the observer.
    pub observer_bytes_per_event: f64,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            rate_share: 0.99,
            interval_share: 0.95,
            p99_ms: 1000.0,
            rss_share: 0.10,
            rss_floor_mib: 16.0,
            witness_bytes_per_event: 8192.0,
            watcher_bytes_per_event: 8192.0,
            registrar_bytes_per_event: 4096.0,
            observer_bytes_per_event: 4096.0,
        }
    }
}

impl Bounds {
    /// Sets one bound by its name, as `p99_ms=500`.
    pub fn set(&mut self, assignment: &str) -> Result<(), String> {
        let (name, value) = assignment
            .split_once('=')
            .ok_or(format!("'{assignment}' is not name=value"))?;
        let value: f64 = value
            .parse()
            .map_err(|_| format!("'{value}' is not a number"))?;
        let field = match name {
            "rate_share" => &mut self.rate_share,
            "interval_share" => &mut self.interval_share,
            "p99_ms" => &mut self.p99_ms,
            "rss_share" => &mut self.rss_share,
            "rss_floor_mib" => &mut self.rss_floor_mib,
            "witness_bytes_per_event" => &mut self.witness_bytes_per_event,
            "watcher_bytes_per_event" => &mut self.watcher_bytes_per_event,
            "registrar_bytes_per_event" => &mut self.registrar_bytes_per_event,
            "observer_bytes_per_event" => &mut self.observer_bytes_per_event,
            other => return Err(format!("'{other}' is not a bound")),
        };
        *field = value;
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        json!({
            "rate_share": self.rate_share,
            "interval_share": self.interval_share,
            "p99_ms": self.p99_ms,
            "rss_share": self.rss_share,
            "rss_floor_mib": self.rss_floor_mib,
            "witness_bytes_per_event": self.witness_bytes_per_event,
            "watcher_bytes_per_event": self.watcher_bytes_per_event,
            "registrar_bytes_per_event": self.registrar_bytes_per_event,
            "observer_bytes_per_event": self.observer_bytes_per_event,
        })
    }
}

/// One row of `samples.csv`, by column name.
pub type Row = BTreeMap<String, f64>;

pub fn read_samples(path: &Path) -> Result<Vec<Row>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("{} could not be read: {e}", path.display()))?;
    let mut lines = text.lines();
    let header: Vec<&str> = lines
        .next()
        .ok_or("samples.csv is empty")?
        .split(',')
        .collect();
    Ok(lines
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            header
                .iter()
                .zip(line.split(','))
                .filter_map(|(name, v)| v.parse().ok().map(|v| (name.to_string(), v)))
                .collect()
        })
        .collect())
}

/// The least-squares slope of `y` over `x`.
pub fn slope(points: &[(f64, f64)]) -> f64 {
    let n = points.len() as f64;
    if n < 2.0 {
        return 0.0;
    }
    let mx = points.iter().map(|p| p.0).sum::<f64>() / n;
    let my = points.iter().map(|p| p.1).sum::<f64>() / n;
    let sxy: f64 = points.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum();
    let sxx: f64 = points.iter().map(|p| (p.0 - mx).powi(2)).sum();
    if sxx == 0.0 {
        0.0
    } else {
        sxy / sxx
    }
}

fn median(mut values: Vec<f64>) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(|a, b| a.partial_cmp(b).unwrap());
    values[values.len() / 2]
}

fn bytes_per_event(bounds: &Bounds, kind: &str) -> (f64, &'static str) {
    match kind {
        "witness" => (bounds.witness_bytes_per_event, "kel_events"),
        "watcher" => (bounds.watcher_bytes_per_event, "kel_events"),
        "registrar" => (bounds.registrar_bytes_per_event, "tel_events"),
        _ => (bounds.observer_bytes_per_event, "tel_events"),
    }
}

/// The verdict on a run: each check with what it found, and whether all passed.
pub fn judge(summary: &Value, samples: &[Row], bounds: &Bounds) -> Value {
    let mut checks = Vec::new();
    let mut check = |name: &str, pass: bool, found: Value| {
        checks.push(json!({ "check": name, "pass": pass, "found": found }));
    };
    let totals = &summary["totals"];
    let number = |v: &Value| v.as_f64().unwrap_or(0.0);
    let rate = number(&summary["target_rate"]);
    let ran = number(&summary["ran_s"]);
    let warmup = number(&summary["warmup_s"]);
    let interval = number(&summary["interval_s"]);

    // No error.
    let errors = number(&totals["errors"]);
    check(
        "no errors",
        errors == 0.0,
        json!({ "errors": errors, "first": summary["errors_sample"] }),
    );
    let converged = summary["convergence"]["ok"].as_bool().unwrap_or(false);
    check(
        "followers caught up",
        converged,
        summary["convergence"].clone(),
    );

    // No restart.
    let restarts: f64 = summary["restarts"]
        .as_object()
        .map(|m| m.values().map(number).sum())
        .unwrap_or(0.0);
    check(
        "no restarts",
        restarts == 0.0,
        json!({ "restarts": summary["restarts"] }),
    );

    // The rate held.
    let started = number(&totals["started"]);
    let dropped = number(&totals["dropped"]);
    let wanted = rate * ran;
    // The rows of the load: not the one written after it stopped, while the followers caught up.
    let loaded: Vec<Row> = samples
        .iter()
        .filter(|r| r["elapsed_s"] <= ran + 1.0)
        .cloned()
        .collect();
    let short: Vec<Value> = loaded
        .windows(2)
        .filter_map(|w| {
            let span = w[1]["elapsed_s"] - w[0]["elapsed_s"];
            let got = w[1]["started"];
            // The last row may cover a part of an interval.
            (span >= interval * 0.99 && got < bounds.interval_share * rate * span).then(
                || json!({ "at_s": w[1]["elapsed_s"], "started": got, "wanted": rate * span }),
            )
        })
        .collect();
    check(
        "rate held",
        dropped == 0.0 && started >= bounds.rate_share * wanted && short.is_empty(),
        json!({
            "target_per_s": rate,
            "achieved_per_s": if ran > 0.0 { started / ran } else { 0.0 },
            "started": started,
            "dropped": dropped,
            "short_intervals": short,
        }),
    );

    // No collapse in latency.
    let slow: Vec<Value> = loaded
        .windows(2)
        .filter(|w| w[1]["elapsed_s"] - w[0]["elapsed_s"] >= interval * 0.99)
        .map(|w| &w[1])
        .filter(|row| row["elapsed_s"] > warmup && row["p99_ms"] > bounds.p99_ms)
        .map(|row| json!({ "at_s": row["elapsed_s"], "p99_ms": row["p99_ms"] }))
        .collect();
    let worst = loaded
        .iter()
        .filter(|row| row["elapsed_s"] > warmup)
        .map(|row| row["p99_ms"])
        .fold(0.0, f64::max);
    check(
        "latency held",
        slow.is_empty(),
        json!({ "worst_interval_p99_ms": worst, "intervals_over": slow }),
    );

    // Steady memory, and store growth in line with the events written.
    let after: Vec<&Row> = samples
        .iter()
        .filter(|r| r["elapsed_s"] >= warmup)
        .collect();
    let services = summary["services"].as_array().cloned().unwrap_or_default();
    for service in &services {
        let name = service["name"].as_str().unwrap_or("?");
        let kind = service["kind"].as_str().unwrap_or("?");
        let rss_column = format!("rss_kib_{name}");
        let points: Vec<(f64, f64)> = after
            .iter()
            .filter_map(|r| Some((r["elapsed_s"], *r.get(&rss_column)?)))
            .collect();
        if points.len() >= 3 {
            let window = points.last().unwrap().0 - points[0].0;
            let per_s = slope(&points);
            let growth_mib = per_s * window / 1024.0;
            let median_mib = median(points.iter().map(|p| p.1).collect()) / 1024.0;
            let allowed = (bounds.rss_share * median_mib).max(bounds.rss_floor_mib);
            check(
                &format!("steady memory: {name}"),
                growth_mib <= allowed,
                json!({
                    "median_mib": median_mib,
                    "first_mib": points[0].1 / 1024.0,
                    "last_mib": points.last().unwrap().1 / 1024.0,
                    "slope_mib_per_hour": per_s * 3600.0 / 1024.0,
                    "growth_over_window_mib": growth_mib,
                    "allowed_mib": allowed,
                    "window_s": window,
                }),
            );
        } else {
            check(
                &format!("steady memory: {name}"),
                false,
                json!({ "why": "fewer than three samples of resident memory after the warm-up" }),
            );
        }
        let store_column = format!("store_bytes_{name}");
        let (bound, events_column) = bytes_per_event(bounds, kind);
        let stored: Vec<(f64, f64)> = after
            .iter()
            .filter_map(|r| Some((*r.get(events_column)?, *r.get(&store_column)?)))
            .collect();
        if stored.len() >= 2 {
            let (first, last) = (stored[0], *stored.last().unwrap());
            let events = last.0 - first.0;
            let grew = last.1 - first.1;
            let per_event = if events > 0.0 { grew / events } else { 0.0 };
            check(
                &format!("store growth: {name}"),
                events > 0.0 && per_event <= bound,
                json!({
                    "events": events,
                    "store_growth_bytes": grew,
                    "bytes_per_event": per_event,
                    "bound_bytes_per_event": bound,
                    "store_bytes_at_end": last.1,
                }),
            );
        } else {
            check(
                &format!("store growth: {name}"),
                false,
                json!({ "why": "fewer than two samples of the store after the warm-up" }),
            );
        }
    }

    let pass = checks.iter().all(|c| c["pass"] == true);
    json!({ "pass": pass, "bounds": bounds.to_json(), "checks": checks })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(t: f64, rss: f64, store: f64, events: f64, p99: f64) -> Row {
        [
            ("elapsed_s", t),
            ("started", 100.0),
            ("p99_ms", p99),
            ("kel_events", events),
            ("tel_events", events),
            ("rss_kib_witness0", rss),
            ("store_bytes_witness0", store),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
    }

    fn summary() -> Value {
        json!({
            "target_rate": 10.0, "ran_s": 100.0, "warmup_s": 25.0, "interval_s": 10.0,
            "totals": { "errors": 0, "started": 1000, "dropped": 0 },
            "restarts": { "witness0": 0 },
            "convergence": { "ok": true },
            "services": [{ "name": "witness0", "kind": "witness" }],
        })
    }

    fn samples(rss: impl Fn(f64) -> f64) -> Vec<Row> {
        (0..=10)
            .map(|i| {
                let t = i as f64 * 10.0;
                row(t, rss(t), 1_000_000.0 + 2000.0 * t * 10.0, t * 10.0, 50.0)
            })
            .collect()
    }

    fn passed(verdict: &Value, check: &str) -> bool {
        verdict["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["check"] == check)
            .unwrap_or_else(|| panic!("no check {check}: {verdict}"))["pass"]
            == true
    }

    #[test]
    fn a_steady_run_passes() {
        let verdict = judge(&summary(), &samples(|_| 50_000.0), &Bounds::default());
        assert_eq!(verdict["pass"], true, "{verdict:#}");
        // The row written after the load stopped, while the followers caught up, is not an
        // interval of the load.
        let mut rows = samples(|_| 50_000.0);
        let mut after = row(130.0, 50_000.0, 3_000_000.0, 1000.0, 5000.0);
        after.insert("started".into(), 0.0);
        rows.push(after);
        let verdict = judge(&summary(), &rows, &Bounds::default());
        assert_eq!(verdict["pass"], true, "{verdict:#}");
    }

    #[test]
    fn memory_that_climbs_after_the_warm_up_fails() {
        // 50 MiB, climbing 1 MiB every 10 seconds: 7.5 MiB over the window is under the
        // 16 MiB floor, so it passes; 4 MiB every 10 seconds is 30 MiB, and fails.
        let slow = judge(
            &summary(),
            &samples(|t| 51_200.0 + 102.4 * t),
            &Bounds::default(),
        );
        assert!(passed(&slow, "steady memory: witness0"), "{slow:#}");
        let fast = judge(
            &summary(),
            &samples(|t| 51_200.0 + 409.6 * t),
            &Bounds::default(),
        );
        assert!(!passed(&fast, "steady memory: witness0"), "{fast:#}");
        assert_eq!(fast["pass"], false);
        // Growth only during the warm-up does not count.
        let warm = judge(
            &summary(),
            &samples(|t| 51_200.0 + 4096.0 * t.min(20.0)),
            &Bounds::default(),
        );
        assert!(passed(&warm, "steady memory: witness0"), "{warm:#}");
    }

    #[test]
    fn an_error_a_restart_a_drop_or_a_slow_interval_fails() {
        let rows = samples(|_| 50_000.0);
        let mut s = summary();
        s["totals"]["errors"] = json!(1);
        assert!(!passed(&judge(&s, &rows, &Bounds::default()), "no errors"));
        let mut s = summary();
        s["restarts"]["witness0"] = json!(1);
        assert!(!passed(
            &judge(&s, &rows, &Bounds::default()),
            "no restarts"
        ));
        let mut s = summary();
        s["totals"]["dropped"] = json!(3);
        assert!(!passed(&judge(&s, &rows, &Bounds::default()), "rate held"));
        let mut s = summary();
        s["totals"]["started"] = json!(900);
        assert!(!passed(&judge(&s, &rows, &Bounds::default()), "rate held"));
        let mut s = summary();
        s["convergence"]["ok"] = json!(false);
        assert!(!passed(
            &judge(&s, &rows, &Bounds::default()),
            "followers caught up"
        ));
        let mut slow = rows.clone();
        slow[6].insert("p99_ms".into(), 5000.0);
        assert!(!passed(
            &judge(&summary(), &slow, &Bounds::default()),
            "latency held"
        ));
        let mut short = rows.clone();
        short[4].insert("started".into(), 50.0);
        assert!(!passed(
            &judge(&summary(), &short, &Bounds::default()),
            "rate held"
        ));
    }

    #[test]
    fn a_store_that_grows_faster_than_its_events_fails() {
        // 2000 bytes per event passes the default bound of 8192; 20000 fails.
        let rows = samples(|_| 50_000.0);
        assert!(passed(
            &judge(&summary(), &rows, &Bounds::default()),
            "store growth: witness0"
        ));
        let fat: Vec<Row> = rows
            .iter()
            .map(|r| {
                let mut r = r.clone();
                let t = r["elapsed_s"];
                r.insert("store_bytes_witness0".into(), 20_000.0 * t * 10.0);
                r
            })
            .collect();
        assert!(!passed(
            &judge(&summary(), &fat, &Bounds::default()),
            "store growth: witness0"
        ));
    }

    #[test]
    fn a_bound_is_set_by_name() {
        let mut bounds = Bounds::default();
        bounds.set("p99_ms=250").unwrap();
        assert_eq!(bounds.p99_ms, 250.0);
        assert!(bounds.set("nothing=1").is_err());
        assert!(bounds.set("p99_ms").is_err());
    }
}
