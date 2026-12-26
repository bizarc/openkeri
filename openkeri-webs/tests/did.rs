//! The identifier: the examples of the specification, and a refusal for each rule of its grammar.

use openkeri_webs::{sn_text, Asked, Did, KeyFormat};

const AID: &str = "EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR";

fn refused(text: &str, why: &str) {
    let error = Did::parse(text).expect_err(text).to_string();
    assert!(error.contains(why), "'{text}' was refused with: {error}");
}

/// The three sample identifiers of the section "Target System(s)", and their URLs.
#[test]
fn the_sample_identifiers_of_the_specification_give_its_urls() {
    for (did, base) in [
        (
            "did:webs:w3c-ccg.github.io:EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR",
            "https://w3c-ccg.github.io/EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR",
        ),
        (
            "did:webs:w3c-ccg.github.io:user:alice:EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR",
            "https://w3c-ccg.github.io/user/alice/EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR",
        ),
        (
            "did:webs:example.com%3a3000:user:alice:EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR",
            "https://example.com:3000/user/alice/EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR",
        ),
    ] {
        let parsed = Did::parse(did).unwrap();
        assert_eq!(parsed.document_url(), format!("{base}/did.json"));
        assert_eq!(parsed.stream_url(), format!("{base}/keri.cesr"));
        assert_eq!(parsed.aid(), AID);
        assert_eq!(parsed.to_string(), did);
    }
}

/// The identifier of the introduction, part by part.
#[test]
fn an_identifier_is_a_host_a_port_a_path_and_a_keri_identifier() {
    let did = Did::parse(
        "did:webs:example.com%3a3000:users:alice:EKYGGh-FtAphGmSZbsuBs_t4qpsjYJ2ZqvMKluq9OxmP",
    )
    .unwrap();
    assert_eq!(did.host(), "example.com");
    assert_eq!(did.port(), Some(3000));
    assert_eq!(did.path(), ["users", "alice"]);
    assert_eq!(did.aid(), "EKYGGh-FtAphGmSZbsuBs_t4qpsjYJ2ZqvMKluq9OxmP");
    assert_eq!(
        did.web(),
        "did:web:example.com%3a3000:users:alice:EKYGGh-FtAphGmSZbsuBs_t4qpsjYJ2ZqvMKluq9OxmP"
    );
    assert_eq!(
        did.keri(),
        "did:keri:EKYGGh-FtAphGmSZbsuBs_t4qpsjYJ2ZqvMKluq9OxmP"
    );
}

#[test]
fn either_spelling_of_the_colon_before_a_port_is_read_and_kept() {
    for colon in ["%3A", "%3a"] {
        let text = format!("did:webs:example.com{colon}8080:{AID}");
        let did = Did::parse(&text).unwrap();
        assert_eq!(did.port(), Some(8080));
        assert_eq!(did.to_string(), text);
        assert_eq!(
            did.document_url(),
            format!("https://example.com:8080/{AID}/did.json")
        );
    }
    let made = Did::new("example.com", Some(8080), &["a"], AID).unwrap();
    assert_eq!(
        made.to_string(),
        format!("did:webs:example.com%3A8080:a:{AID}")
    );
}

#[test]
fn an_ip_address_of_version_4_is_a_host() {
    let did = Did::parse(&format!("did:webs:127.0.0.1%3a7676:{AID}")).unwrap();
    assert_eq!(
        did.document_url(),
        format!("https://127.0.0.1:7676/{AID}/did.json")
    );
}

#[test]
fn the_method_name_is_webs_in_lower_case() {
    for text in [
        format!("did:web:example.com:{AID}"),
        format!("DID:WEBS:example.com:{AID}"),
        format!("did:Webs:example.com:{AID}"),
        format!("did:keri:{AID}"),
        format!(" did:webs:example.com:{AID}"),
    ] {
        refused(&text, "starts with 'did:webs:'");
    }
}

#[test]
fn an_identifier_without_a_host_or_without_a_keri_identifier_is_refused() {
    refused("did:webs:", "a host and a KERI identifier");
    refused("did:webs:example.com", "a host and a KERI identifier");
    refused(&format!("did:webs:{AID}"), "a host and a KERI identifier");
    refused(&format!("did:webs::{AID}"), "is not a host");
    refused("did:webs:example.com:", "is not a KERI identifier");
    // An unencoded port and no identifier: the port is read as the last part.
    refused("did:webs:example.com:3000", "is not a KERI identifier");
}

#[test]
fn a_host_is_held_to_the_grammar_and_to_the_rules_for_a_host_name() {
    for host in [
        "exa_mple.com",
        "example.com/a",
        "[::1]",
        "exämple.com",
        "a b",
        "user@example.com",
    ] {
        refused(&format!("did:webs:{host}:{AID}"), "is not a host");
    }
    for host in [
        "-example.com",
        "example-.com",
        "example..com",
        ".example.com",
        "example.com.",
    ] {
        refused(&format!("did:webs:{host}:{AID}"), "is not a host name");
    }
    let long_label = format!("{}.com", "a".repeat(64));
    refused(
        &format!("did:webs:{long_label}:{AID}"),
        "is not a host name",
    );
    let long_name = vec!["a".repeat(63); 4].join(".");
    assert_eq!(long_name.len(), 255);
    refused(&format!("did:webs:{long_name}:{AID}"), "at most 253");
    let label = "a".repeat(63);
    assert!(Did::parse(&format!("did:webs:{label}.com:{AID}")).is_ok());
    // A name of other characters is read in its ASCII form.
    let did = Did::parse(&format!("did:webs:xn--exmple-cua.com:{AID}")).unwrap();
    assert_eq!(did.host(), "xn--exmple-cua.com");
}

#[test]
fn a_port_is_one_to_five_digits_and_at_most_65535() {
    for port in ["", "65536", "123456", "80a", "-1", "+80", "8 0"] {
        let text = format!("did:webs:example.com%3a{port}:{AID}");
        assert!(Did::parse(&text).is_err(), "{text}");
    }
    refused(
        &format!("did:webs:example.com%3a65536:{AID}"),
        "is not a port",
    );
    assert_eq!(
        Did::parse(&format!("did:webs:example.com%3a65535:{AID}"))
            .unwrap()
            .port(),
        Some(65535)
    );
    // The colon of a port is encoded once, and only after the host.
    assert!(Did::parse(&format!("did:webs:example.com%3a80%3a81:{AID}")).is_err());
    assert!(Did::parse(&format!("did:webs:example.com:a%3a80:{AID}")).is_err());
}

#[test]
fn a_path_segment_is_held_to_the_grammar() {
    for segment in ["", "a/b", "a%2Fb", "a b", "a?b", "é"] {
        refused(
            &format!("did:webs:example.com:{segment}:{AID}"),
            "is not a path segment",
        );
    }
    let did = Did::parse(&format!("did:webs:example.com:a-b_c~d.e:{AID}")).unwrap();
    assert_eq!(did.path(), ["a-b_c~d.e"]);
}

#[test]
fn the_last_part_is_a_digest_of_256_or_512_bits() {
    let ok_512 = format!("0D{}", "A".repeat(86));
    assert!(Did::parse(&format!("did:webs:example.com:{ok_512}")).is_ok());
    for code in ["E", "F", "G", "H", "I"] {
        let aid = format!("{code}{}", &AID[1..]);
        assert!(
            Did::parse(&format!("did:webs:example.com:{aid}")).is_ok(),
            "{aid}"
        );
    }
    for aid in [
        // A public key as an identifier: the grammar allows digests only.
        "DHr0-I-mMN7h6cLMOTRJkkfPuMd0vgQPrOk4Y3edaHjr".to_string(),
        "BJqHtDoLT_K_XyOgr2ejBOqD9276TYMTg2EEqWKs-V0q".to_string(),
        // The identifier of several examples of the specification: its second character
        // holds bits that a digest of 32 bytes has as zero, so it is no CESR primitive.
        "Ew-o5dU5WjDrxDBK4b4HrF82_rYb6MX6xsegjq4n0Y7M".to_string(),
        // One character short, one long.
        AID[..43].to_string(),
        format!("{AID}A"),
        // A character outside the alphabet.
        format!("{}+", &AID[..43]),
        format!("{}é", &AID[..42]),
        // A code of two characters that is not a digest of 512 bits.
        format!("0A{}", "A".repeat(86)),
        format!("0D{}", "A".repeat(85)),
    ] {
        refused(
            &format!("did:webs:example.com:{aid}"),
            "is not a KERI identifier",
        );
    }
}

/// The example of "Support for versionId", and of "Support for transformKeys".
#[test]
fn the_parameters_of_a_resolver_are_read() {
    let did = "did:webs:example.com:EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR";
    let asked = Asked::parse(&format!("{did}?versionId=1")).unwrap();
    assert_eq!(
        (asked.version, asked.keys),
        (Some(1), KeyFormat::JsonWebKey)
    );
    let asked = Asked::parse(&format!("{did}?transformKeys=CesrKey")).unwrap();
    assert_eq!((asked.version, asked.keys), (None, KeyFormat::CesrKey));
    let asked = Asked::parse(&format!("{did}?transformKeys=JsonWebKey&versionId=1f")).unwrap();
    assert_eq!(
        (asked.version, asked.keys),
        (Some(31), KeyFormat::JsonWebKey)
    );
    let asked = Asked::parse(did).unwrap();
    assert_eq!((asked.version, asked.keys), (None, KeyFormat::JsonWebKey));
    assert_eq!(asked.did.to_string(), did);
    assert_eq!(sn_text(31), "1f");
}

#[test]
fn a_parameter_that_is_not_one_of_the_two_or_is_not_well_formed_is_refused() {
    let did = "did:webs:example.com:EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR";
    for (query, why) in [
        ("?", "not a parameter with a value"),
        ("?versionId", "not a parameter with a value"),
        ("?versionId=", "not a sequence number"),
        ("?versionId=-1", "not a sequence number"),
        ("?versionId=01", "not a sequence number"),
        ("?versionId=1F", "not a sequence number"),
        ("?versionId=1.0", "not a sequence number"),
        (
            "?versionId=100000000000000000000000000000000",
            "not a sequence number",
        ),
        ("?versionId=1&versionId=1", "stated twice"),
        (
            "?transformKeys=CesrKey&transformKeys=CesrKey",
            "stated twice",
        ),
        ("?transformKeys=MultiKey", "transformKeys is"),
        ("?transformKeys=cesrkey", "transformKeys is"),
        (
            "?versionTime=2026-01-01T00:00:00Z",
            "is not one a did:webs is resolved with",
        ),
        ("?service=files", "is not one a did:webs is resolved with"),
        ("?versionId=1&", "not a parameter with a value"),
        ("#key-1", "no fragment"),
        ("?versionId=1#key-1", "no fragment"),
    ] {
        let error = Asked::parse(&format!("{did}{query}"))
            .expect_err(query)
            .to_string();
        assert!(error.contains(why), "'{query}' was refused with: {error}");
    }
}

/// The identifier of a document's URL is the one whose document URL it is, and nothing else
/// is the URL of a document.
#[test]
fn the_identifier_of_a_document_url() {
    const AID: &str = "EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR";
    for text in [
        format!("did:webs:example.com:{AID}"),
        format!("did:webs:example.com%3A8443:{AID}"),
        format!("did:webs:example.com:users:alice:{AID}"),
        format!("did:webs:127.0.0.1%3A3000:a:{AID}"),
    ] {
        let did = Did::parse(&text).unwrap();
        assert_eq!(Did::of_document_url(&did.document_url()).unwrap(), did);
    }
    // Either spelling of a port's colon has one URL, and the URL gives the upper-case one.
    let lower = Did::parse(&format!("did:webs:example.com%3a8443:{AID}")).unwrap();
    assert_eq!(
        Did::of_document_url(&lower.document_url())
            .unwrap()
            .as_str(),
        format!("did:webs:example.com%3A8443:{AID}")
    );
    for url in [
        format!("http://example.com/{AID}/did.json"),
        format!("https://example.com/{AID}/keri.cesr"),
        format!("https://example.com/{AID}/did.json?x=1"),
        format!("https://example.com/{AID}/did.json#x"),
        format!("https://user@example.com/{AID}/did.json"),
        format!("https://example.com:port/{AID}/did.json"),
        format!("https://example.com:99999/{AID}/did.json"),
        format!("https://example.com//{AID}/did.json"),
        format!("https://example.com/{AID}/extra/did.json"),
        "https://example.com/did.json".to_string(),
        "https://did.json".to_string(),
        format!("https:///{AID}/did.json"),
        String::new(),
    ] {
        assert!(Did::of_document_url(&url).is_err(), "{url}");
    }
}
