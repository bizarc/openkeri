//! Whether the time of each operation on a secret depends on the secret, measured as `dudect`
//! does (Reparaz, Balasch and Verbauwhede, "Dude, is my code constant time?", 2017).
//!
//! Each case has two classes of input, such as one fixed key against random keys. The classes are
//! measured in a random order, and Welch's t-test says whether their times have one mean. The
//! test is made on all the times and again with the slowest cut off at several places, since
//! interrupts make a long tail, and the largest |t| counts. Above 4.5 the two classes differ. A
//! value below it is not a proof: it says that this many measurements on this machine saw nothing.
//!
//! The control decodes Base64 as openkeri did up to 0.14.0, with a search that stops at the
//! character. It must be found, or the run says nothing about the rest. The null case gives both
//! classes the same kind of input: if it differs, the harness is at fault and not the code.
//!
//!     cargo run --release -p openkeri-timing -- [seconds for each case] [part of a name] [runs]
#![forbid(unsafe_code)]

use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use openkeri::keys::{Algorithm, Signer};
use openkeri::{cesr, cipher, codes, keep, salt};

/// Which run this is, from 0.
static RUN: AtomicU64 = AtomicU64::new(0);
/// |t| above this says that the two classes differ.
const LIMIT: f64 = 4.5;
/// How many inputs a case has, half of them of each class, more or less.
const POOL: usize = 512;

/// A generator for inputs and for the order of the classes: xorshift64*. Nothing here is secret.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| (self.next() >> 56) as u8)
    }
}

/// The mean and variance of a class, taken in one time at a time (Welford).
#[derive(Default, Clone, Copy)]
struct Moments {
    n: f64,
    mean: f64,
    squares: f64,
}

impl Moments {
    fn take(&mut self, x: f64) {
        self.n += 1.0;
        let d = x - self.mean;
        self.mean += d / self.n;
        self.squares += d * (x - self.mean);
    }

    fn variance(&self) -> f64 {
        self.squares / (self.n - 1.0)
    }
}

fn welch(a: &Moments, b: &Moments) -> f64 {
    if a.n < 100.0 || b.n < 100.0 {
        return 0.0;
    }
    let spread = (a.variance() / a.n + b.variance() / b.n).sqrt();
    if spread == 0.0 {
        return 0.0;
    }
    (a.mean - b.mean) / spread
}

struct Verdict {
    name: &'static str,
    measured: usize,
    means: [f64; 2],
    t: f64,
}

/// Measures one case for `time`. `make` gives an input of a class, and `run` is what is timed,
/// `batch` times over for one measurement.
fn case<T>(
    name: &'static str,
    time: Duration,
    batch: usize,
    mut make: impl FnMut(usize, &mut Random) -> T,
    run: impl Fn(&T),
) -> Option<Verdict> {
    // Each run has inputs and an order of its own.
    let mut random = Random(0x9e37_79b9_7f4a_7c15 ^ RUN.load(Ordering::Relaxed) << 7);
    // A case that is not asked for is not measured.
    if !name.contains(&wanted()) && !name.starts_with("control") && !name.starts_with("null") {
        return None;
    }
    // What is timed is moved here first. Left where they are, inputs that straddle a cache line
    // take a little longer than others, and a million measurements tell that apart as well as a
    // leak. So an input holds its bytes itself, with no pointer to them, where it can.
    let mut place = (0, make(0, &mut random));
    let mut pool: Vec<(usize, T)> = (0..POOL)
        .map(|_| {
            let class = (random.next() >> 63) as usize;
            (class, make(class, &mut random))
        })
        .collect();
    let mut times: Vec<(u8, f64)> = Vec::new();
    let end = Instant::now() + time;
    while Instant::now() < end {
        for _ in 0..64 {
            // Every input is timed at the same address, and leaves for the slot of the next one, so
            // it moves about in the pool. With a slot of its own, the address that is written just
            // before the time is taken would go with the input, and so with its class.
            let slot = (random.next() >> 32) as usize % POOL;
            std::mem::swap(&mut pool[slot], &mut place);
            let from = Instant::now();
            for _ in 0..batch {
                run(black_box(&place.1));
            }
            let took = from.elapsed().as_nanos() as f64 / batch as f64;
            times.push((place.0 as u8, took));
            if std::env::var_os("OLD").is_some() {
                std::mem::swap(&mut pool[slot], &mut place);
            }
        }
    }
    // The first measurements warm the caches and the clock.
    times.drain(..times.len() / 50);
    let mut sorted: Vec<f64> = times.iter().map(|(_, t)| *t).collect();
    sorted.sort_by(f64::total_cmp);
    let mut found = 0f64;
    let mut means = [0.0; 2];
    for cut in [1.0, 0.99, 0.95, 0.9, 0.75, 0.5] {
        let most = sorted[((sorted.len() - 1) as f64 * cut) as usize];
        let mut classes = [Moments::default(); 2];
        for (class, t) in times.iter().filter(|(_, t)| *t <= most) {
            classes[*class as usize].take(*t);
        }
        let t = welch(&classes[0], &classes[1]);
        if t.abs() > found.abs() {
            found = t;
        }
        if cut == 0.9 {
            means = [classes[0].mean, classes[1].mean];
        }
    }
    Some(Verdict {
        name,
        measured: times.len(),
        means,
        t: found,
    })
}

/// The part of a name that the second argument gives: only the cases that hold it are measured.
fn wanted() -> String {
    std::env::args().nth(2).unwrap_or_default()
}

/// Base64 decoded as openkeri 0.14.0 did.
fn early_exit(text: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    for chunk in text.chunks(4) {
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            let value = ALPHABET.iter().position(|a| a == c).unwrap_or(0);
            n |= (value as u32) << (18 - 6 * i);
        }
        out.extend((0..chunk.len() - 1).map(|i| (n >> (16 - 8 * i)) as u8));
    }
    out
}

/// Text of a known length, held in place.
fn held<const N: usize>(text: &str) -> [u8; N] {
    text.as_bytes().try_into().expect("text of this length")
}

fn text(held: &[u8]) -> &str {
    std::str::from_utf8(held).expect("text")
}

/// A seed that is all zeros, or a random one.
fn seed<const N: usize>(class: usize, random: &mut Random) -> [u8; N] {
    match class {
        0 => [0; N],
        _ => random.bytes(),
    }
}

/// A key made from one fixed seed, or from a random one.
fn key(algorithm: Algorithm, class: usize, random: &mut Random) -> Signer {
    let bytes: [u8; 57] = random.bytes();
    let seed = match class {
        0 => [7; 57],
        _ => bytes,
    };
    let size = if algorithm == Algorithm::Ed448 {
        57
    } else {
        32
    };
    Signer::new(algorithm, &seed[..size], true).expect("a seed")
}

/// Measures each case once.
fn measured(time: Duration) -> Vec<Verdict> {
    let mut found = vec![
        case(
            "control: Base64 with an early exit",
            time,
            20,
            |class, r| held::<43>(&cesr::b64_encode(&seed::<32>(class, r))),
            |held| drop(black_box(early_exit(held))),
        ),
        case(
            "null: cesr::decode, both classes random",
            time,
            20,
            |_, r| held::<44>(&cesr::encode("A", &seed::<32>(1, r)).expect("a seed")),
            |held| drop(black_box(cesr::decode(text(held)))),
        ),
        case(
            "cesr::decode, a seed",
            time,
            20,
            |class, r| held::<44>(&cesr::encode("A", &seed::<32>(class, r)).expect("a seed")),
            |held| drop(black_box(cesr::decode(text(held)))),
        ),
        case("cesr::encode, a seed", time, 20, seed::<32>, |raw| {
            drop(black_box(cesr::encode("A", raw)))
        }),
        case(
            "codes::base32_decode",
            time,
            20,
            |class, r| held::<32>(&codes::base32_encode(&seed::<20>(class, r))),
            |held| drop(black_box(codes::base32_decode(text(held)))),
        ),
        case("codes::base32_encode", time, 20, seed::<20>, |raw| {
            drop(black_box(codes::base32_encode(raw)))
        }),
        case("codes::password", time, 10, seed::<20>, |key| {
            drop(black_box(codes::password(key, 57_000_000)))
        }),
        case("keep::hkdf_sha256", time, 4, seed::<32>, |secret| {
            drop(black_box(keep::hkdf_sha256(secret, &[], b"a/0/0", 32)))
        }),
        case(
            "salt::stretch, Argon2id at the test tier",
            time,
            1,
            seed::<16>,
            |salt| drop(black_box(salt::stretch(salt, "00", salt::Tier::Test, 32))),
        ),
    ];
    // A sealed box whose tag is wrong in its first byte, or in its last.
    let own = Signer::from_seed(&[3; 32], true);
    let private = {
        let seed = cesr::encode("A", &[3; 32]).expect("a seed");
        cipher::private_from_seed(&seed).expect("a private key")
    };
    let public = cipher::public_from_signing_key(&own.public_key()).expect("a public key");
    found.push(case(
        "cipher::decrypt, a tag wrong first or last",
        time,
        1,
        |class, r| {
            let sealed =
                cipher::encrypt('D', &public, b"thirty bytes that are a secret", &r.bytes())
                    .expect("sealed");
            let (mut box_, _) = cesr::Primitive::parse_text(&sealed).expect("a cipher");
            box_.raw[if class == 0 { 32 } else { 47 }] ^= 1;
            held::<108>(&box_.text().expect("a cipher"))
        },
        |sealed| assert!(cipher::decrypt(text(sealed), &private).is_err()),
    ));
    // A code wrong in its first digit, or in its last.
    let witness = Signer::from_seed(&[1; 32], false);
    let (secret, now) = (
        "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
        "2026-12-13T01:00:10.000000+00:00",
    );
    let mut admitted = codes::Codes::default();
    admitted.admit("EController", now);
    admitted
        .issue(
            &witness.public_key(),
            "EController",
            &[own.public_key()],
            Some(secret),
        )
        .expect("a secret");
    let right = codes::authorization(secret, now).expect("a code");
    found.push(case(
        "Codes::check, a digit wrong first or last",
        time,
        1,
        |class, _| {
            let mut wrong = right.clone().into_bytes();
            let digit = &mut wrong[if class == 0 { 0 } else { 5 }];
            *digit = b'0' + (*digit - b'0' + 1) % 10;
            held::<39>(text(&wrong))
        },
        |header| {
            assert!(!admitted
                .check(&witness, "EController", text(header), now)
                .expect("read"))
        },
    ));
    for (name, algorithm) in [
        ("sign, Ed25519", Algorithm::Ed25519),
        ("sign, secp256k1", Algorithm::Secp256k1),
        ("sign, secp256r1", Algorithm::Secp256r1),
        ("sign, Ed448", Algorithm::Ed448),
    ] {
        found.push(case(
            name,
            time,
            1,
            |class, r| key(algorithm, class, r),
            |key| drop(black_box(key.sign(b"a message of the same length"))),
        ));
    }
    found.push(case("Signer::new, Ed448", time, 1, seed::<57>, |raw| {
        drop(black_box(Signer::new(Algorithm::Ed448, raw, true)))
    }));
    found.into_iter().flatten().collect()
}

fn main() {
    let argument = |n| std::env::args().nth(n);
    let seconds = argument(1).and_then(|s| s.parse().ok()).unwrap_or(4.0);
    let runs = argument(3)
        .and_then(|s| s.parse().ok())
        .unwrap_or(1usize)
        .max(1);
    let mut all: Vec<Vec<Verdict>> = Vec::new();
    for run in 0..runs {
        RUN.store(run as u64, Ordering::Relaxed);
        all.push(measured(Duration::from_secs_f64(seconds)));
    }
    println!("| operation | measurements in a run | mean, class 0 | mean, class 1 | median t | largest abs(t) | runs above {LIMIT} | |");
    println!("|---|---|---|---|---|---|---|---|");
    let mut failed = false;
    for i in 0..all[0].len() {
        let of: Vec<&Verdict> = all.iter().map(|run| &run[i]).collect();
        let mut t: Vec<f64> = of.iter().map(|v| v.t).collect();
        t.sort_by(f64::total_cmp);
        // A leak has one sign and shows in each run. Noise has either, and does not.
        let median = (t[(runs - 1) / 2] + t[runs / 2]) / 2.0;
        let differs = median.abs() > LIMIT;
        failed |= differs != (i == 0);
        println!(
            "| {} | {} | {:.2} ns | {:.2} ns | {:.2} | {:.2} | {} of {runs} | {} |",
            of[0].name,
            of.iter().map(|v| v.measured).sum::<usize>() / runs,
            of.iter().map(|v| v.means[0]).sum::<f64>() / runs as f64,
            of.iter().map(|v| v.means[1]).sum::<f64>() / runs as f64,
            median,
            t[0].abs().max(t[runs - 1].abs()),
            t.iter().filter(|t| t.abs() > LIMIT).count(),
            if differs {
                "differs"
            } else {
                "no difference seen"
            }
        );
    }
    if failed {
        println!("\nThe control must differ and nothing else may. Run it again on a quiet machine first.");
        std::process::exit(1);
    }
}
