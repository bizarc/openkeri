//! Whether a branch or a place in memory depends on a secret, by Valgrind's memcheck.
//!
//! Memcheck follows, bit by bit, which data was never written, and reports a branch on such data
//! and a read or write at an address made from it. Each case here marks a secret as never written
//! and runs one operation, so a report is a place where the operation's path depends on the
//! secret (the method of Adam Langley's `ctgrind`). `paths.py` beside this crate's manifest runs
//! each case and holds what is reported to `allowed.toml`. Run alone, this program checks nothing.
//!
//!     secret-paths --list
//!     valgrind target/release/secret-paths "sign, Ed25519"

use std::hint::black_box;

use openkeri::keys::{Algorithm, Signer};
use openkeri::{cesr, cipher, codes, keep, salt};

/// Asks memcheck for something: zero where this does not run under it. The instructions are those
/// of `valgrind.h`, which do nothing on a processor.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn ask(request: usize, at: *const u8, size: usize) -> usize {
    let words = [request, at as usize, size, 0, 0, 0];
    let mut answer = 0usize;
    // SAFETY: outside Valgrind the rotations add up to 128 bits and leave `rdi` as it was, and the
    // exchange is of a register with itself. Under it, `rax` is read as the address of `words`.
    unsafe {
        std::arch::asm!(
            "rol rdi, 3", "rol rdi, 13", "rol rdi, 61", "rol rdi, 51", "xchg rbx, rbx",
            in("rax") words.as_ptr(), inout("rdx") answer, inout("rdi") 0usize => _,
        );
    }
    answer
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
fn ask(request: usize, at: *const u8, size: usize) -> usize {
    let words = [request, at as usize, size, 0, 0, 0];
    let mut answer = 0usize;
    // SAFETY: as above, with `x12` rotated by 128 bits, and `x4` the address of `words`.
    unsafe {
        std::arch::asm!(
            "ror x12, x12, #3", "ror x12, x12, #13", "ror x12, x12, #51", "ror x12, x12, #61",
            "orr x10, x10, x10",
            in("x4") words.as_ptr(), inout("x3") answer, inout("x12") 0usize => _,
        );
    }
    answer
}

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
fn ask(_: usize, _: *const u8, _: usize) -> usize {
    0
}

/// Marks bytes as never written. Their values stay.
fn secret(bytes: &[u8]) {
    ask(0x4d43_0001, bytes.as_ptr(), bytes.len());
}

/// Marks bytes as written: an output that is public.
fn public(bytes: &[u8]) {
    ask(0x4d43_0002, bytes.as_ptr(), bytes.len());
}

/// A qualified secret whose code, its first `code` characters, is public.
fn qualified(code: &str, raw: &[u8]) -> String {
    let text = cesr::encode(code, raw).expect("a secret");
    secret(&text.as_bytes()[code.len()..]);
    text
}

fn seed<const N: usize>() -> [u8; N] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
}

fn hidden<const N: usize>() -> [u8; N] {
    let bytes = seed();
    secret(&bytes);
    // Copied out marked.
    black_box(bytes)
}

fn signs(algorithm: Algorithm) {
    let size = if algorithm == Algorithm::Ed448 {
        57
    } else {
        32
    };
    let raw: [u8; 57] = hidden();
    let signer = Signer::new(algorithm, &raw[..size], true).expect("a seed");
    let signature = signer.sign(b"a message");
    public(&signature);
    black_box(signature);
}

const NOW: &str = "2026-12-13T01:00:10.000000+00:00";
const CODE_SECRET: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

type Case = (&'static str, fn());

/// The controls come first: `paths.py` fails if the first two report nothing, or the third
/// anything.
const CASES: &[Case] = &[
    ("control: a branch on a secret", || {
        let raw: [u8; 32] = hidden();
        let at = raw.iter().position(|b| black_box(*b) == 48);
        black_box(at);
    }),
    ("control: a table read at a secret place", || {
        let raw: [u8; 32] = hidden();
        let table: [u8; 256] = black_box(std::array::from_fn(|i| i as u8));
        black_box(raw.map(|b| table[usize::from(b)]));
    }),
    ("null: arithmetic on a secret", || {
        let raw: [u8; 32] = hidden();
        black_box(raw.iter().fold(0u8, |a, b| a.rotate_left(1) ^ b));
    }),
    ("cesr::decode, a seed", || {
        black_box(cesr::decode(&qualified("A", &seed::<32>())).expect("a seed"));
    }),
    ("cesr::encode, a seed", || {
        black_box(cesr::encode("A", &hidden::<32>()).expect("a seed"));
    }),
    ("cesr::Primitive, equality", || {
        let one = cesr::Primitive::new("A", &hidden::<32>());
        let other = cesr::Primitive::new("A", &seed::<32>());
        black_box(one == other);
    }),
    ("codes::base32_decode", || {
        let text = codes::base32_encode(&seed::<20>());
        secret(text.as_bytes());
        black_box(codes::base32_decode(&text).expect("base32"));
    }),
    ("codes::base32_encode", || {
        black_box(codes::base32_encode(&hidden::<20>()));
    }),
    ("codes::password", || {
        black_box(codes::password(&hidden::<20>(), 57_000_000));
    }),
    ("codes::Codes::check", || {
        // The witness's key is the secret, and with it all that it opens.
        let witness = Signer::from_seed(&seed(), false);
        let mut admitted = codes::Codes::default();
        admitted.admit("EController", NOW);
        let keys = [Signer::from_seed(&[3; 32], true).public_key()];
        admitted
            .issue(
                &witness.public_key(),
                "EController",
                &keys,
                Some(CODE_SECRET),
            )
            .expect("a secret");
        let header = codes::authorization(CODE_SECRET, NOW).expect("a code");
        let witness = Signer::from_seed(&hidden(), false);
        let right = admitted.check(&witness, "EController", &header, NOW);
        black_box(right.is_ok());
    }),
    ("codes::Codes::issue", || {
        let witness = Signer::from_seed(&seed(), false).public_key();
        let mut admitted = codes::Codes::default();
        admitted.admit("EController", NOW);
        let text = CODE_SECRET.to_string();
        secret(text.as_bytes());
        let keys = [Signer::from_seed(&[3; 32], true).public_key()];
        black_box(
            admitted
                .issue(&witness, "EController", &keys, Some(&text))
                .is_ok(),
        );
    }),
    ("codes::authorization", || {
        let text = CODE_SECRET.to_string();
        secret(text.as_bytes());
        black_box(codes::authorization(&text, NOW).is_ok());
    }),
    ("keep::hkdf_sha256", || {
        black_box(keep::hkdf_sha256(&hidden::<32>(), &[], b"a/0/0", 32).is_ok());
    }),
    ("keep::Derived::key", || {
        let keys = keep::Derived::new(&hidden::<32>(), "stem").expect("a secret");
        black_box(keys.key(0, 0, true).is_ok());
    }),
    ("keep::passcode", || {
        let text = "0123456789abcdefghijk".to_string();
        secret(text.as_bytes());
        black_box(keep::passcode(&text, salt::Tier::Test).is_ok());
    }),
    ("salt::stretch", || {
        black_box(salt::stretch(&hidden::<16>(), "00", salt::Tier::Test, 32).is_ok());
    }),
    ("cipher::private_from_seed", || {
        black_box(cipher::private_from_seed(&qualified("A", &seed::<32>())).is_ok());
    }),
    (
        "cipher::encrypt, the plaintext and the key used once",
        || {
            let to = Signer::from_seed(&[3; 32], true).public_key();
            let to = cipher::public_from_signing_key(&to).expect("a public key");
            let plain = hidden::<32>();
            black_box(cipher::encrypt('D', &to, &plain, &hidden()).is_ok());
        },
    ),
    ("cipher::decrypt, the private key", || {
        let to = Signer::from_seed(&seed(), true).public_key();
        let to = cipher::public_from_signing_key(&to).expect("a public key");
        let sealed = cipher::encrypt('D', &to, b"a secret", &[9; 32]).expect("sealed");
        let private = {
            let text = cesr::encode("A", &seed::<32>()).expect("a seed");
            cipher::private_from_seed(&text).expect("a private key")
        };
        secret(&private.as_bytes()[1..]);
        black_box(cipher::decrypt(&sealed, &private).is_ok());
    }),
    ("sign, Ed25519", || signs(Algorithm::Ed25519)),
    ("sign, secp256k1", || signs(Algorithm::Secp256k1)),
    ("sign, secp256r1", || signs(Algorithm::Secp256r1)),
    ("sign, Ed448", || signs(Algorithm::Ed448)),
];

fn main() {
    let wanted = std::env::args().nth(1).unwrap_or_default();
    if wanted == "--list" {
        CASES.iter().for_each(|(name, _)| println!("{name}"));
        return;
    }
    if ask(0x1001, std::ptr::null(), 0) == 0 {
        eprintln!("this runs under valgrind on Linux: see tools/timing/README.md");
        std::process::exit(2);
    }
    let Some((_, run)) = CASES.iter().find(|(name, _)| *name == wanted) else {
        eprintln!("no case has the name {wanted:?}");
        std::process::exit(2);
    };
    run();
}
