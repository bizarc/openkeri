//! `openkeri vlei verify`: a vLEI chain held to the root the caller names, from a stream and
//! from the store. The rules themselves are tested in openkeri-vlei.

mod common;
#[path = "../../openkeri-vlei/tests/common/mod.rs"]
mod vlei;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use common::*;
use serde_json::Value;
use vlei::{Plan, World, DT, LEI, NAME, OFFICIAL};

fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(|| World::new(&Plan::default()))
}

fn pre(name: &str) -> &'static str {
    &world().party(name).pre
}

/// A store with nothing of its own, and the chain down to the official role as a file.
fn ready() -> (PathBuf, PathBuf) {
    let dir = dir();
    let file = dir.join("oor.cesr");
    std::fs::write(&file, world().stream("oor")).unwrap();
    let store = dir.join("verifier.redb");
    ok(&openkeri(&store, &["keeper", "new", "--tier", "test"]));
    (store, file)
}

/// The answer, and whether the command ended with success. No passcode is given: none is needed.
fn verify(store: &Path, credential: &str, extra: &[&str]) -> (bool, Value) {
    let mut args = vec!["vlei", "verify", credential, "--json"];
    if !extra.contains(&"--root") {
        args.extend(["--root", pre("root"), "--external", pre("geda")]);
    }
    args.extend_from_slice(extra);
    let output = run(store, None, &args, None);
    let text = String::from_utf8(output.stdout).unwrap();
    let first = text.lines().next().unwrap_or_default();
    let answer = serde_json::from_str(first).unwrap_or_else(|e| panic!("{e}: {text}"));
    (output.status.success(), answer)
}

#[test]
fn a_chain_in_a_stream_is_verified_and_not_kept() {
    let (store, file) = ready();
    let file = file.to_str().unwrap();
    let (valid, answer) = verify(&store, file, &[]);
    assert!(valid && answer["ok"] == true, "{answer:#}");
    let facts = &answer["facts"];
    assert_eq!(facts["type"], "oor");
    assert_eq!(facts["lei"], LEI);
    assert_eq!(facts["role"], OFFICIAL);
    assert_eq!(facts["holder"], pre("person"));
    assert_eq!(facts["qvi"], pre("qvi"));
    assert_eq!(facts["root"], pre("root"));
    assert!(!answer.to_string().contains(NAME), "{answer}");

    let said = world().credential("oor").said();
    let unheld = run(
        &store,
        None,
        &[
            "vlei",
            "verify",
            said,
            "--root",
            pre("root"),
            "--external",
            pre("geda"),
        ],
        None,
    );
    assert!(refused(&unheld).contains("no credential"));
}

#[test]
fn a_chain_held_is_verified_under_the_callers_policy() {
    let (store, file) = ready();
    ok(&openkeri(
        &store,
        &["credential", "import", file.to_str().unwrap()],
    ));
    let said = world().credential("oor").said();
    let now = "2099-01-01T00:00:00.000000+00:00";
    for (extra, rule) in [
        (&[][..], None),
        (&["--accept", "oor", "--role", OFFICIAL, "--lei", LEI], None),
        (
            &["--accept", "ecr", "--accept", "le"],
            Some("accepted-type"),
        ),
        (&["--role", "Chair of the Board"], Some("accepted-role")),
        (&["--lei", vlei::OTHER_LEI], Some("accepted-lei")),
        (&["--max-age", "3600", "--asked", DT], Some("state-age")),
        (&["--max-age", "3600", "--asked", now], Some("state-age")),
        (
            &["--root", pre("root"), "--external", pre("other-geda")],
            Some("external-issuer"),
        ),
        (
            &["--root", pre("qvi"), "--external", pre("geda")],
            Some("root-delegation"),
        ),
    ] {
        let (valid, answer) = verify(&store, said, extra);
        assert_eq!(valid, rule.is_none(), "{extra:?}: {answer:#}");
        assert_eq!(answer["ok"], rule.is_none());
        assert_eq!(answer["first_failure"]["rule"].as_str(), rule, "{extra:?}");
        assert_eq!(answer["facts"].is_null(), rule.is_some());
    }
}

#[test]
fn a_refusal_in_text_names_the_rule_and_its_source() {
    let (store, file) = ready();
    let output = run(
        &store,
        None,
        &[
            "vlei",
            "verify",
            file.to_str().unwrap(),
            "--root",
            pre("root"),
            "--external",
            pre("geda"),
            "--accept",
            "qvi",
        ],
        None,
    );
    let why = refused(&output);
    assert!(why.contains("is not a valid vLEI here"), "{why}");
    let text = String::from_utf8(output.stdout).unwrap();
    for part in [
        "valid vLEI  no",
        "failed",
        "accepted-type",
        "the caller's policy",
        "unchecked",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
}

#[test]
fn how_the_issuers_keep_their_keys_is_enforced_or_reported() {
    let mut plan = Plan::default();
    plan.qvi.config.clear();
    let world = World::new(&plan);
    let file = dir().join("le.cesr");
    std::fs::write(&file, world.stream("le")).unwrap();
    let (store, _) = ready();
    let names = [
        "--root",
        &world.party("root").pre,
        "--external",
        &world.party("geda").pre,
    ];
    let (valid, answer) = verify(&store, file.to_str().unwrap(), &names);
    assert!(!valid);
    assert_eq!(answer["first_failure"]["rule"], "qvi-delegates");
    let told = [&names[..], &["--report-key-rules"]].concat();
    let (valid, answer) = verify(&store, file.to_str().unwrap(), &told);
    assert!(valid, "{answer:#}");
    let reported = answer["checks"].as_array().unwrap().iter();
    let reported: Vec<_> = reported.filter(|c| c["outcome"] == "reported").collect();
    assert_eq!(reported[0]["rule"], "qvi-delegates");
}

/// Two role credentials in one stream: the command does not choose between them.
#[test]
fn a_stream_with_two_last_credentials_is_refused() {
    let (store, _) = ready();
    let both = [world().stream("oor"), world().stream("ecr")].concat();
    let output = run(
        &store,
        None,
        &[
            "vlei",
            "verify",
            "-",
            "--root",
            pre("root"),
            "--external",
            pre("geda"),
        ],
        Some(&both),
    );
    let why = refused(&output);
    assert!(why.contains("2 credentials that no other names"), "{why}");
}
