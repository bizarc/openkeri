//! The hybrid KEM experiment: HPKE base-mode ciphers with MLKEM768-X25519 (X-Wing), the KEM
//! the Trust Spanning Protocol requires for its post-quantum suite. It is built only with the
//! feature `ml-kem` and `--cfg openkeri_unstable`.
//!
//! The known answers from outside are in `openkeri-tsp/tests/pq.rs`: the protocol's own
//! vector gives a seed with its public key, and a cipher that opens with that seed. Here are
//! the round trip, the refusals, and one cipher pinned so that a change of the libraries
//! shows.
#![cfg(all(openkeri_unstable, feature = "ml-kem"))]

use openkeri::cipher::{
    hybrid_public_from_seed, is_hybrid_public, open_base_hybrid, seal_base_hybrid, HYBRID_ENC,
    HYBRID_PUBLIC,
};
use openkeri::digest;
use proptest::prelude::*;

const SEED: [u8; 32] = [7; 32];
const ONCE: [u8; 64] = [9; 64];

fn refused<T>(result: openkeri::Result<T>, why: &str) {
    let Err(error) = result else {
        panic!("not refused; expected: {why}");
    };
    assert!(error.0.contains(why), "refused for: {}", error.0);
}

#[test]
fn a_cipher_opens_with_the_seed_of_the_key_it_was_sealed_to() {
    let public = hybrid_public_from_seed(&SEED).unwrap();
    assert_eq!(public.len(), HYBRID_PUBLIC);
    assert!(is_hybrid_public(&public));
    for plain in [&b""[..], b"x", &[5; 1000]] {
        let sealed = seal_base_hybrid(&public, b"info", b"aad", plain, &ONCE).unwrap();
        // The encapsulated key, the plaintext's length, and the tag of 16 bytes.
        assert_eq!(sealed.len(), HYBRID_ENC + plain.len() + 16);
        let opened = open_base_hybrid(&SEED, b"info", b"aad", &sealed).unwrap();
        assert_eq!(&opened[..], plain);
    }
}

#[test]
fn the_same_bytes_give_the_same_cipher_and_other_bytes_another() {
    let public = hybrid_public_from_seed(&SEED).unwrap();
    let seal = |once: &[u8; 64]| seal_base_hybrid(&public, b"info", b"aad", b"plain", once);
    let first = seal(&ONCE).unwrap();
    assert_eq!(first, seal(&ONCE).unwrap());

    // Each half of the 64 bytes is used: one for ML-KEM, one for X25519.
    let (mut left, mut right) = (ONCE, ONCE);
    left[0] ^= 1;
    right[63] ^= 1;
    let (left, right) = (seal(&left).unwrap(), seal(&right).unwrap());
    assert_ne!(left[..HYBRID_ENC], first[..HYBRID_ENC]);
    assert_ne!(right[..HYBRID_ENC], first[..HYBRID_ENC]);
    assert_ne!(left[..HYBRID_ENC], right[..HYBRID_ENC]);

    // Pinned: the key of this seed and the cipher of these inputs, by their digests.
    assert_eq!(
        digest::digest("I", &public).unwrap(),
        "IHSUO07NRB7H-S0iw_s3einNf7lmh-_aj650riIZocJ5"
    );
    assert_eq!(
        digest::digest("I", &first).unwrap(),
        "IIR0dhnyX7DtXJaCC13i0gJg8z2lZg-GycVU3qKq_6jY"
    );
}

#[test]
fn a_cipher_does_not_open_with_another_seed_info_or_associated_data() {
    let public = hybrid_public_from_seed(&SEED).unwrap();
    let sealed = seal_base_hybrid(&public, b"info", b"aad", b"plain", &ONCE).unwrap();
    let why = "the cipher does not open";
    refused(open_base_hybrid(&[8; 32], b"info", b"aad", &sealed), why);
    refused(open_base_hybrid(&SEED, b"other", b"aad", &sealed), why);
    refused(open_base_hybrid(&SEED, b"info", b"other", &sealed), why);
    refused(open_base_hybrid(&SEED, b"", b"", &sealed), why);
}

#[test]
fn a_changed_or_short_cipher_does_not_open() {
    let public = hybrid_public_from_seed(&SEED).unwrap();
    let sealed = seal_base_hybrid(&public, b"info", b"aad", b"plain", &ONCE).unwrap();
    // One bit in each part: the ML-KEM ciphertext, the X25519 share, the ciphertext, the tag.
    for at in [0, 1087, 1088, 1119, 1120, sealed.len() - 1] {
        let mut changed = sealed.clone();
        changed[at] ^= 1;
        assert!(
            open_base_hybrid(&SEED, b"info", b"aad", &changed).is_err(),
            "{at}"
        );
    }
    let why = "at least an encapsulated key and a tag";
    for size in [0, 1, HYBRID_ENC, HYBRID_ENC + 15] {
        refused(
            open_base_hybrid(&SEED, b"info", b"aad", &sealed[..size]),
            why,
        );
    }
    // An encapsulation and a tag alone are a cipher of nothing, which does not open here.
    assert!(open_base_hybrid(&SEED, b"info", b"aad", &sealed[..HYBRID_ENC + 16]).is_err());
}

#[test]
fn an_x25519_share_that_contributes_nothing_is_refused() {
    let public = hybrid_public_from_seed(&SEED).unwrap();
    let mut sealed = seal_base_hybrid(&public, b"info", b"aad", b"plain", &ONCE).unwrap();
    // The share of the sender is the last 32 bytes of the encapsulation: the point of order
    // one gives a shared secret of zeros with any key.
    sealed[1088..1120].fill(0);
    assert!(open_base_hybrid(&SEED, b"info", b"aad", &sealed).is_err());
}

#[test]
fn a_public_key_is_held_to_its_size_and_range() {
    let public = hybrid_public_from_seed(&SEED).unwrap();
    let why = "not a public key of the hybrid KEM";
    let seal = |key: &[u8]| seal_base_hybrid(key, b"", b"", b"", &ONCE);
    for key in [&public[..1215], &[public.clone(), vec![0]].concat(), &[]] {
        assert!(!is_hybrid_public(key));
        refused(seal(key), why);
    }
    // A coefficient of the ML-KEM part out of range: twelve bits all set.
    let mut out_of_range = public.clone();
    out_of_range[..2].fill(0xff);
    assert!(!is_hybrid_public(&out_of_range));
    refused(seal(&out_of_range), why);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn any_plaintext_round_trips(
        seed in any::<[u8; 32]>(),
        once in any::<[u8; 64]>(),
        info in proptest::collection::vec(any::<u8>(), 0..40),
        aad in proptest::collection::vec(any::<u8>(), 0..40),
        plain in proptest::collection::vec(any::<u8>(), 0..400),
    ) {
        let public = hybrid_public_from_seed(&seed).unwrap();
        let sealed = seal_base_hybrid(&public, &info, &aad, &plain, &once).unwrap();
        let opened = open_base_hybrid(&seed, &info, &aad, &sealed).unwrap();
        prop_assert_eq!(&opened[..], &plain[..]);
    }

    #[test]
    fn any_changed_bit_is_refused(at in any::<prop::sample::Index>(), bit in 0u8..8) {
        let public = hybrid_public_from_seed(&SEED).unwrap();
        let mut sealed = seal_base_hybrid(&public, b"info", b"aad", b"plain", &ONCE).unwrap();
        let at = at.index(sealed.len());
        sealed[at] ^= 1 << bit;
        prop_assert!(open_base_hybrid(&SEED, b"info", b"aad", &sealed).is_err());
    }
}
