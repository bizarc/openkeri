//! The text codes and thresholds on their own.

use openkeri::cesr::{self, IndexedSignature};
use openkeri::threshold::Threshold;
use serde_json::json;

#[test]
fn primitives_round_trip_and_refuse_what_is_malformed() {
    let raw = [7u8; 32];
    for code in [
        cesr::SEED,
        cesr::KEY,
        cesr::KEY_NON_TRANSFERABLE,
        cesr::DIGEST,
    ] {
        let text = cesr::encode(code, &raw).unwrap();
        assert_eq!((text.len(), &text[..1]), (44, code));
        assert_eq!(cesr::decode(&text).unwrap(), (code, raw.to_vec()));
    }
    let signature = cesr::encode(cesr::SIGNATURE, &[9u8; 64]).unwrap();
    assert_eq!((signature.len(), &signature[..2]), (88, "0B"));
    assert_eq!(
        cesr::decode_as(cesr::SIGNATURE, &signature).unwrap(),
        vec![9u8; 64]
    );

    assert!(cesr::encode(cesr::KEY, &[0u8; 31]).is_err());
    assert!(cesr::decode(&signature[..87]).is_err());
    assert!(cesr::decode_as(cesr::KEY, &cesr::encode(cesr::DIGEST, &raw).unwrap()).is_err());
    assert!(cesr::decode("D!sNotBase64AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").is_err());
    assert!(cesr::decode("Zs8BBx86uytIM0D2BhsE5rrqVIT8ef8mflpNceHo4XHA").is_err());
    // Bits that the padding leaves unused must be zero: 'D_' starts with non-zero pad bits.
    assert!(cesr::decode(&format!(
        "D_{}",
        &cesr::encode(cesr::KEY, &raw).unwrap()[2..]
    ))
    .is_err());
}

#[test]
fn numbers_and_counters_round_trip() {
    assert_eq!(cesr::number(0), "0AAAAAAAAAAAAAAAAAAAAAAA");
    assert_eq!(cesr::number_of(&cesr::number(4096)).unwrap(), 4096);
    assert_eq!(cesr::counter('A', 1).unwrap(), "-AAB");
    assert_eq!(cesr::parse_counter("-BAD").unwrap(), ('B', 3));
    // Above 4,095 the count takes the large code.
    assert_eq!(cesr::counter('A', 5000).unwrap(), "--AAABOI");
    assert_eq!(cesr::parse_counter("--AAABOI").unwrap(), ('A', 5000));
    assert!(cesr::counter('A', 1 << 30).is_err());
}

#[test]
fn indexed_signatures_take_the_short_form_when_they_can() {
    let raw = vec![3u8; 64];
    for (signature, head, size) in [
        (IndexedSignature::both(5, raw.clone()), "AF", 88),
        (
            IndexedSignature {
                algorithm: Default::default(),
                index: 5,
                ondex: None,
                raw: raw.clone(),
            },
            "BF",
            88,
        ),
        (
            IndexedSignature {
                algorithm: Default::default(),
                index: 5,
                ondex: Some(2),
                raw: raw.clone(),
            },
            "2AAFAC",
            92,
        ),
        (IndexedSignature::both(70, raw.clone()), "2ABGBG", 92),
        (
            IndexedSignature {
                algorithm: Default::default(),
                index: 70,
                ondex: None,
                raw: raw.clone(),
            },
            "2BBGAA",
            92,
        ),
    ] {
        let text = signature.encode().unwrap();
        assert_eq!((&text[..head.len()], text.len()), (head, size));
        assert_eq!(IndexedSignature::parse(&text).unwrap(), (signature, size));
    }
}

#[test]
fn thresholds_read_write_and_count_exactly() {
    let simple = Threshold::from_json(&json!("2")).unwrap();
    assert!(simple.satisfied_by(&[0, 4]) && !simple.satisfied_by(&[4, 4]));
    assert_eq!(
        Threshold::from_json(&json!("a")).unwrap(),
        Threshold::Simple(10)
    );

    let weighted = Threshold::from_json(&json!(["1/3", "1/3", "1/3", "1/2"])).unwrap();
    assert_eq!(weighted.to_json(), json!(["1/3", "1/3", "1/3", "1/2"]));
    // Thirds sum to exactly one; a float sum would fall short.
    assert!(weighted.satisfied_by(&[0, 1, 2]));
    assert!(!weighted.satisfied_by(&[0, 1]) && weighted.satisfied_by(&[0, 1, 3]));
    assert!(weighted.fits(4) && !weighted.fits(3));

    // Every clause must be met; keys are numbered across the clauses.
    let clauses = Threshold::from_json(&json!([["1/2", "1/2"], ["1", "0"]])).unwrap();
    assert!(
        clauses.satisfied_by(&[0, 1, 2])
            && !clauses.satisfied_by(&[0, 1, 3])
            && !clauses.satisfied_by(&[2])
    );
    assert_eq!(clauses.to_json(), json!([["1/2", "1/2"], ["1", "0"]]));

    for bad in [
        json!(["1/2", "1/4"]),
        json!(["3/2"]),
        json!(["1/0"]),
        json!([]),
        json!(2),
        json!(""),
    ] {
        assert!(Threshold::from_json(&bad).is_err(), "{bad}");
    }
}
