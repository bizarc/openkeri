//! The crate against ACDC version 2 vectors that keripy makes (test plan 1.5).
//!
//! `tools/acdc-vectors/acdc_v2_keripy.py` makes the vectors in
//! `tests/data/acdc-v2-keripy/v1.json` with a pinned keripy; the README there says what each
//! covers. For every vector this crate must:
//!
//! - read the bytes and verify the digest, and each section's digest;
//! - write the same bytes: by serializing what it read, and, where this crate has a writer for
//!   that form, by building it from the same field values;
//! - compact and expand it to keripy's other form, where the vector has one.
//!
//! Where keripy differs from the ACDC specification, the difference is in
//! `tests/data/acdc-v2-keripy/README.md` and in `KERIPY_ONLY` below, and the test holds this
//! crate to the specification there.

use openkeri::acdc::{credential_as, Credential, Section, Terms};
use openkeri::event::Format;
use openkeri::registry::{self, Blinded, Transaction};
use openkeri::said::{self, Kind, Sad};
use openkeri::salt::Tier;
use serde_json::Value;

fn data() -> Value {
    serde_json::from_str(include_str!("data/acdc-v2-keripy/v1.json")).unwrap()
}

fn vectors() -> Vec<Value> {
    data()["vectors"].as_array().unwrap().clone()
}

/// The vectors that keripy makes and reads back and the specification does not allow, by
/// variant and kind, with the row of the README's table that says why. Each is refused here,
/// with the error in `what_keripy_alone_makes_is_refused`.
const KERIPY_ONLY: [(&str, &[&str], &str); 2] = [
    ("acm-unfilled", &["JSON", "CBOR", "MGPK", "CESR"], "D1"),
    ("acm-no-type", &["CESR"], "D2"),
];

fn bytes(v: &Value) -> Vec<u8> {
    let hex = v["hex"].as_str().unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn kind(v: &Value) -> Kind {
    match v["kind"].as_str().unwrap() {
        "JSON" => Kind::Json,
        "CBOR" => Kind::Cbor,
        "MGPK" => Kind::Mgpk,
        "CESR" => Kind::Cesr,
        other => panic!("no kind {other}"),
    }
}

fn name(v: &Value) -> &str {
    v["name"].as_str().unwrap()
}

/// The variant: the name without its kind.
fn variant(v: &Value) -> &str {
    name(v).rsplit_once('-').unwrap().0
}

fn named<'a>(all: &'a [Value], wanted: &str) -> &'a Value {
    all.iter()
        .find(|v| name(v) == wanted)
        .unwrap_or_else(|| panic!("no vector {wanted}"))
}

fn is_credential(v: &Value) -> bool {
    matches!(v["ilk"].as_str(), None | Some("acm" | "act" | "acg"))
        && !matches!(v["form"].as_str(), Some("registry" | "section"))
}

fn is_keripy_only(v: &Value) -> bool {
    KERIPY_ONLY.iter().any(|(variant_, kinds, _)| {
        variant(v) == *variant_ && kinds.contains(&v["kind"].as_str().unwrap())
    })
}

/// Each disagreement, as "<vector>: <what>".
struct Found(Vec<String>);

impl Found {
    fn new() -> Self {
        Self(vec![])
    }

    fn check(&mut self, v: &Value, what: &str, held: bool) {
        if !held {
            self.0.push(format!("{}: {what}", name(v)));
        }
    }

    fn result<T>(&mut self, v: &Value, what: &str, result: openkeri::Result<T>) -> Option<T> {
        match result {
            Ok(t) => Some(t),
            Err(e) => {
                self.0.push(format!("{}: {what}: {e}", name(v)));
                None
            }
        }
    }

    fn none(self) {
        assert!(self.0.is_empty(), "{}", self.0.join("\n"));
    }
}

fn read(found: &mut Found, v: &Value) -> Option<Credential> {
    let raw = bytes(v);
    let credential = found.result(v, "read", Credential::from_bytes(&raw))?;
    found.check(v, "the digest is keripy's", credential.said() == v["said"]);
    found.check(v, "the bytes are kept", credential.raw == raw);
    if let Some(text) = v["text"].as_str() {
        let parsed = found.result(v, "parse the text", Credential::parse(text));
        found.check(
            v,
            "the text reads the same",
            parsed.as_ref() == Some(&credential),
        );
    }
    Some(credential)
}

#[test]
fn every_vector_is_made_by_the_pinned_keripy_in_every_kind() {
    let data = data();
    assert_eq!(data["keripy"], "2.1.0-dev3");
    assert_eq!(data["unmade"], Value::Array(vec![]));
    let all = vectors();
    for kind in ["JSON", "CBOR", "MGPK", "CESR"] {
        let count = all.iter().filter(|v| v["kind"] == kind).count();
        assert_eq!(count, all.len() / 4, "{kind}");
    }
}

#[test]
fn each_credential_is_read_with_its_digest_and_section_digests() {
    let mut found = Found::new();
    for v in vectors()
        .iter()
        .filter(|v| is_credential(v) && !is_keripy_only(v))
    {
        let Some(credential) = read(&mut found, v) else {
            continue;
        };
        found.check(
            v,
            "the message type",
            credential.message_type() == Some(v["ilk"].as_str().unwrap_or("acm")),
        );
        let Some(compact) = found.result(v, "compact", credential.compact()) else {
            continue;
        };
        for (label, said) in v["sections"].as_object().unwrap() {
            found.check(
                v,
                &format!("the digest of section '{label}'"),
                compact.sad.get(label) == Some(said),
            );
        }
    }
    found.none();
}

#[test]
fn each_credential_is_written_back_byte_for_byte() {
    let mut found = Found::new();
    for v in vectors()
        .iter()
        .filter(|v| is_credential(v) && !is_keripy_only(v))
    {
        let Some(credential) = read(&mut found, v) else {
            continue;
        };
        let again = found.result(v, "serialize", said::serialize_as(kind(v), &credential.sad));
        found.check(v, "serialized again", again == Some(bytes(v)));
    }
    found.none();
}

#[test]
fn what_keripy_alone_makes_is_refused() {
    let all = vectors();
    let mut seen = 0;
    for v in all.iter().filter(|v| is_keripy_only(v)) {
        seen += 1;
        let refused = Credential::from_bytes(&bytes(v))
            .expect_err(name(v))
            .to_string();
        match variant(v) {
            // D1: each block keripy left with an empty 'd' is refused, and the credential's own
            // digest is right: this crate's writer, from the same fields, makes the credential
            // with each block's digest filled in and keripy's digest at the top.
            "acm-unfilled" => {
                assert!(
                    refused.starts_with(
                        "a block holds the digest , and the digest of its most compact form is"
                    ),
                    "{}: {refused}",
                    name(v)
                );
                let written = credential_as(
                    &terms_of(v["sad"].as_object().unwrap()),
                    Format::v2(kind(v)),
                )
                .unwrap();
                assert_eq!(written.said(), v["said"], "{}", name(v));
                assert_ne!(written.raw, bytes(v), "{}", name(v));
                assert_eq!(Credential::from_bytes(&written.raw).unwrap(), written);
            }
            // D2: a CESR-native field map with no message type is refused; the same credential
            // with 't' is read, and with no 't' in the other kinds too.
            "acm-no-type" => {
                assert_eq!(
                    refused,
                    "a native ACDC field map states its message type, 'acm'"
                );
                assert!(Credential::from_bytes(&bytes(named(&all, "acm-targeted-cesr"))).is_ok());
                for other in ["json", "cbor", "mgpk"] {
                    let v = named(&all, &format!("acm-no-type-{other}"));
                    let read = Credential::from_bytes(&bytes(v)).unwrap();
                    assert_eq!(read.message_type(), Some("acm"));
                    assert!(!read.sad.contains_key("t"));
                }
            }
            other => panic!("{other} is in KERIPY_ONLY with no assertion"),
        }
    }
    let listed: usize = KERIPY_ONLY.iter().map(|(_, kinds, _)| kinds.len()).sum();
    assert_eq!(seen, listed);
}

/// The terms this crate's writer takes for a credential with an attribute section or an
/// aggregate section, from the field values of one keripy made.
fn terms_of(sad: &Sad) -> Terms {
    let text = |label: &str| sad.get(label).and_then(Value::as_str).map(str::to_string);
    let mut terms = Terms {
        issuer: text("i").unwrap(),
        schema: match &sad["s"] {
            Value::String(said) => said.clone(),
            Value::Object(schema) => schema["$id"].as_str().unwrap().to_string(),
            other => panic!("schema {other}"),
        },
        registry: text("rd").filter(|rd| !rd.is_empty()),
        nonce: text("u").filter(|u| !u.is_empty()),
        edges: sad
            .get("e")
            .filter(|e| e.as_object().is_some_and(|e| !e.is_empty()))
            .cloned(),
        rules: sad
            .get("r")
            .filter(|r| r.as_object().is_some_and(|r| !r.is_empty()))
            .cloned(),
        ..Terms::default()
    };
    if let Some(Value::Object(attributes)) = sad.get("a") {
        let field = |label: &str| {
            attributes
                .get(label)
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        terms.attribute_nonce = field("u");
        terms.recipient = field("i");
        terms.dt = field("dt").unwrap_or_default();
        terms.data = attributes
            .iter()
            .filter(|(label, _)| !["d", "u", "i", "dt"].contains(&label.as_str()))
            .map(|(label, value)| (label.clone(), value.clone()))
            .collect();
    }
    if let Some(Value::Array(list)) = sad.get("A") {
        terms.aggregate = Some(
            list[1..]
                .iter()
                .map(|block| {
                    let block: Sad = block
                        .as_object()
                        .unwrap()
                        .iter()
                        .filter(|(label, _)| *label != "d")
                        .map(|(label, value)| (label.clone(), value.clone()))
                        .collect();
                    Value::Object(block)
                })
                .collect(),
        );
    }
    terms
}

/// The variants this crate's writer builds from field values, in the form it writes them: an
/// `acm` with each section in full but the schema, which it names by digest. Where keripy's
/// vector holds the schema in full, it is expanded with it.
const WRITTEN: [&str; 6] = [
    "acm-targeted",
    "acm-schema-digest",
    "acm-untargeted",
    "acm-rules-only",
    "acm-edges-only",
    "acm-aggregate",
];

#[test]
fn the_writer_builds_each_credential_it_can_from_the_same_fields() {
    let mut found = Found::new();
    for v in vectors()
        .iter()
        .filter(|v| WRITTEN.contains(&variant(v)) && !is_keripy_only(v))
    {
        let sad = v["sad"].as_object().unwrap();
        let Some(written) = found.result(
            v,
            "write",
            credential_as(&terms_of(sad), Format::v2(kind(v))),
        ) else {
            continue;
        };
        let written = match &sad["s"] {
            Value::Object(_) => {
                match found.result(v, "expand the schema", written.expand(&[sad["s"].clone()])) {
                    Some(expanded) => expanded,
                    None => continue,
                }
            }
            _ => written,
        };
        found.check(v, "written byte for byte", written.raw == bytes(v));
        found.check(
            v,
            "written with keripy's digest",
            written.said() == v["said"],
        );
    }
    found.none();
}

#[test]
fn each_expanded_credential_compacts_to_keripys_compact_form() {
    let all = vectors();
    let mut found = Found::new();
    for v in all.iter().filter(|v| v["compact"].is_string()) {
        let Some(credential) = read(&mut found, v) else {
            continue;
        };
        let compact = named(&all, v["compact"].as_str().unwrap());
        let made = found.result(v, "compact", credential.compact());
        found.check(
            v,
            "compacts to keripy's bytes",
            made.map(|c| c.raw) == Some(bytes(compact)),
        );
    }
    found.none();
}

/// The blocks that `there` holds in full where `here` holds only their digests: what is handed
/// over beside `here` to expand it to `there`.
fn missing(here: &Value, there: &Value, out: &mut Vec<Value>) {
    match (here, there) {
        (Value::String(_), Value::Object(_) | Value::Array(_)) => out.push(there.clone()),
        (Value::Object(here), Value::Object(there)) => {
            for (label, inner) in here {
                if let Some(full) = there.get(label) {
                    missing(inner, full, out);
                }
            }
        }
        (Value::Array(here), Value::Array(there)) => {
            for (inner, full) in here.iter().zip(there) {
                missing(inner, full, out);
            }
        }
        _ => {}
    }
}

fn blocks_for(here: &Sad, there: &Sad) -> Vec<Value> {
    let mut out = vec![];
    for label in ["s", "a", "A", "e", "r"] {
        if let (Some(inner), Some(full)) = (here.get(label), there.get(label)) {
            missing(inner, full, &mut out);
        }
    }
    out
}

/// The paths of the blocks a form holds in full, as `Credential::disclose` takes them: each
/// section in full, and each block with a digest inside one.
fn full_paths(sad: &Sad) -> Vec<String> {
    fn inside(value: &Value, path: &str, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                if map.contains_key("d") {
                    out.push(path.to_string());
                }
                for (label, inner) in map {
                    inside(inner, &format!("{path}.{label}"), out);
                }
            }
            Value::Array(list) => {
                for (n, inner) in list.iter().enumerate().skip(1) {
                    inside(inner, &format!("{path}.{n}"), out);
                }
            }
            _ => {}
        }
    }
    let mut out = vec![];
    for label in ["s", "a", "A", "e", "r"] {
        match sad.get(label) {
            Some(Value::Object(_)) | Some(Value::Array(_)) => {
                out.push(label.to_string());
                if label != "s" {
                    inside(&sad[label], label, &mut out);
                }
            }
            _ => {}
        }
    }
    out.sort();
    out.dedup();
    out
}

#[test]
fn each_compact_or_partial_credential_expands_to_keripys_form() {
    let all = vectors();
    let mut found = Found::new();
    for v in all
        .iter()
        .filter(|v| v["expanded"].is_string() && v["form"] != "section")
    {
        let Some(credential) = read(&mut found, v) else {
            continue;
        };
        let expanded = named(&all, v["expanded"].as_str().unwrap());
        let blocks = blocks_for(&credential.sad, expanded["sad"].as_object().unwrap());
        let made = found.result(v, "expand", credential.expand(&blocks));
        found.check(
            v,
            "expands to keripy's bytes",
            made.map(|c| c.raw) == Some(bytes(expanded)),
        );
    }
    found.none();
}

#[test]
fn each_partial_or_selective_disclosure_is_made_from_the_expanded_form() {
    let all = vectors();
    let mut found = Found::new();
    for v in all
        .iter()
        .filter(|v| matches!(v["form"].as_str(), Some("partial" | "selective")))
    {
        let expanded = named(&all, v["expanded"].as_str().unwrap());
        let Some(credential) = read(&mut found, expanded) else {
            continue;
        };
        let paths = full_paths(v["sad"].as_object().unwrap());
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        let made = found.result(v, "disclose", credential.disclose(&paths));
        found.check(
            v,
            "discloses keripy's bytes",
            made.map(|c| c.raw) == Some(bytes(v)),
        );
    }
    found.none();
}

#[test]
fn each_fixed_field_credential_is_the_fixed_form_of_its_field_map() {
    let all = vectors();
    let mut found = Found::new();
    for v in all.iter().filter(|v| v["fixed_of"].is_string()) {
        let of = named(&all, v["fixed_of"].as_str().unwrap());
        let Some(credential) = read(&mut found, of) else {
            continue;
        };
        // keripy's fixed form holds what the vector holds in full.
        let paths = full_paths(v["sad"].as_object().unwrap());
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        let Some(credential) = found.result(v, "disclose", credential.disclose(&paths)) else {
            continue;
        };
        let made = found.result(v, "fixed", credential.fixed());
        found.check(
            v,
            "keripy's fixed bytes",
            made.map(|c| c.raw) == Some(bytes(v)),
        );
    }
    found.none();
}

#[test]
fn each_section_message_is_read_and_made_from_its_credential() {
    let all = vectors();
    let mut found = Found::new();
    for v in all.iter().filter(|v| v["form"] == "section") {
        let raw = bytes(v);
        if let Some(section) = found.result(v, "read", Section::from_bytes(&raw)) {
            found.check(v, "the message digest", section.said() == v["said"]);
            found.check(v, "the label", section.label() == v["section"]);
            let said = found.result(v, "the section's digest", section.section_said());
            found.check(
                v,
                "the section's digest is keripy's",
                said.as_deref() == v["section_said"].as_str(),
            );
            found.check(
                v,
                "serialized again",
                said::serialize_as(kind(v), &section.sad).ok() == Some(raw.clone()),
            );
        }
        let of = named(&all, v["credential"].as_str().unwrap());
        let Some(credential) = read(&mut found, of) else {
            continue;
        };
        let made = found.result(
            v,
            "make the section message",
            credential.section(v["section"].as_str().unwrap()),
        );
        found.check(v, "made byte for byte", made.map(|s| s.raw) == Some(raw));
    }
    found.none();
}

#[test]
fn each_registry_event_is_read_and_written_byte_for_byte() {
    let mut found = Found::new();
    for v in vectors().iter().filter(|v| v["form"] == "registry") {
        let raw = bytes(v);
        if let Some(event) = found.result(v, "read", Transaction::from_bytes(kind(v), &raw)) {
            found.check(v, "the digest", event.said() == v["said"]);
        }
        let format = Format::v2(kind(v));
        let given = &v["inputs"];
        let text = |label: &str| given[label].as_str().unwrap();
        let written = match v["ilk"].as_str().unwrap() {
            "rip" => registry::incept(text("i"), text("u"), text("dt"), format),
            "bup" => {
                registry::blind_update(text("rd"), 1, text("p"), text("dt"), text("b"), format)
            }
            "upd" => registry::update(
                text("rd"),
                1,
                text("p"),
                text("dt"),
                text("td"),
                text("ts"),
                format,
            ),
            other => panic!("no registry event {other}"),
        };
        let written = found.result(v, "write", written);
        found.check(
            v,
            "written byte for byte",
            written.map(|e| e.raw) == Some(raw),
        );
    }
    found.none();
}

#[test]
fn the_blinded_state_block_of_each_blinded_update_is_keripys() {
    let mut found = Found::new();
    for v in vectors().iter().filter(|v| v["ilk"] == "bup") {
        let blinded = &v["blinded"];
        let text = |label: &str| blinded[label].as_str().unwrap();
        let u = found.result(
            v,
            "derive the blinding nonce",
            registry::blind(text("salt_raw").as_bytes(), 1, Tier::Low),
        );
        found.check(
            v,
            "keripy's blinding nonce",
            u.as_deref() == Some(text("u")),
        );
        let Some(block) = found.result(
            v,
            "the block",
            Blinded::new(text("u"), text("td"), text("ts")),
        ) else {
            continue;
        };
        found.check(v, "keripy's block digest", block.d == text("said"));
        found.check(
            v,
            "keripy's block bytes",
            block.text().ok().as_deref() == Some(text("qb64")),
        );
    }
    found.none();
}

#[test]
fn keripys_metadata_credential_is_read_as_one_and_matches_this_crates() {
    let all = vectors();
    for kind_ in ["json", "cbor", "mgpk", "cesr"] {
        let v = named(&all, &format!("acm-metadata-{kind_}"));
        let read = Credential::from_bytes(&bytes(v)).unwrap();
        assert!(read.is_metadata(), "{}", name(v));
        assert!(!read.is_private(), "{}", name(v));
        // This crate's metadata form of the same credential leaves the attribute section out,
        // where keripy's holds it empty; the specification lets it be "empty or missing". The
        // other fields are the same.
        let of = Credential::from_bytes(&bytes(named(&all, &format!("acm-schema-digest-{kind_}"))))
            .unwrap();
        let ours = of.metadata(true).unwrap();
        assert_eq!(read.sad["a"], Value::Object(Sad::new()), "{}", name(v));
        for label in ["t", "u", "i", "rd", "s", "e", "r"] {
            assert_eq!(
                ours.sad.get(label),
                read.sad.get(label),
                "{}: '{label}'",
                name(v)
            );
        }
        assert!(!ours.sad.contains_key("a"), "{}", name(v));
    }
}
