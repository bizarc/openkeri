//! Next keys kept on another machine: the online store asks for a rotation, the offline store
//! signs it, and the online store sends it. Two stores stand for the two machines, and only
//! files pass between them.

mod common;

use std::path::{Path, PathBuf};

use common::services::Services;
use common::*;
use serde_json::{json, Value};

const SCHEMA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../openkeri-net/tests/data/schema.json"
);
const DATA: &str = r#"{"LEI": "5493001KJTIIGC8Y1R17"}"#;

fn text(v: &Value) -> String {
    v.as_str()
        .unwrap_or_else(|| panic!("not text: {v}"))
        .to_string()
}

/// A command, answered in JSON.
fn told(store: &Path, args: &[&str]) -> Value {
    let mut all = args.to_vec();
    all.push("--json");
    json(&openkeri(store, &all))
}

fn why(store: &Path, args: &[&str]) -> String {
    refused(&openkeri(store, args))
}

/// An online and an offline machine, and the files carried between them.
struct Machines {
    dir: PathBuf,
    online: PathBuf,
    offline: PathBuf,
}

impl Machines {
    /// Two stores, and the digest of the first offline key.
    fn new() -> (Self, String) {
        let dir = dir();
        let online = dir.join("online.redb");
        let offline = dir.join("offline.redb");
        for store in [&online, &offline] {
            ok(&openkeri(store, &["keeper", "new", "--tier", "test"]));
        }
        let made = told(&offline, &["offline", "new", "vault"]);
        let digest = text(&made["digest"]);
        (
            Self {
                dir,
                online,
                offline,
            },
            digest,
        )
    }

    fn file(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_string()
    }

    fn request(&self, extra: &[&str]) -> Value {
        let out = self.file("request.json");
        let mut args = vec!["offline", "request", "alice", "--out", &out];
        args.extend_from_slice(extra);
        told(&self.online, &args)
    }

    fn sign(&self) -> Value {
        told(
            &self.offline,
            &[
                "offline",
                "sign",
                &self.file("request.json"),
                "--yes",
                "--out",
                &self.file("answer.json"),
            ],
        )
    }

    fn finish(&self) -> Value {
        told(
            &self.online,
            &[
                "offline",
                "finish",
                "alice",
                &self.file("answer.json"),
                "--wait",
                "5",
            ],
        )
    }

    fn rotate(&self) -> Value {
        self.request(&[]);
        self.sign();
        self.finish()
    }

    fn interact(&self) -> Value {
        told(
            &self.online,
            &["id", "interact", "alice", "--data", r#"{"d":"x"}"#],
        )
    }
}

#[test]
fn an_identifier_rotates_with_offline_keys_and_goes_on_signing() {
    let (m, digest) = Machines::new();
    let made = told(&m.online, &["id", "new", "alice", "--next-digest", &digest]);
    let pre = text(&made["pre"]);
    assert_eq!(m.interact()["outcome"], "accepted");
    let said = why(&m.online, &["id", "rotate", "alice"]);
    assert!(said.contains("openkeri offline request alice"), "{said}");

    let mut keys = vec![text(&made["keys"][0])];
    let mut sn = 1;
    for _ in 0..3 {
        let asked = m.request(&[]);
        sn += 1;
        assert_eq!(asked["sn"], sn);
        // It waits, and no event is made meanwhile that the rotation would undo.
        let pending = told(&m.online, &["pending"]);
        assert_eq!(pending["pending"][0]["kind"], "offline", "{pending}");
        let said = why(&m.online, &["id", "interact", "alice", "--data", "{}"]);
        assert!(said.contains("asked of its offline key"), "{said}");
        let said = why(&m.online, &["offline", "request", "alice"]);
        assert!(said.contains("open already"), "{said}");

        let signed = m.sign();
        assert_eq!(signed["key"], asked["key"]);
        assert_eq!(signed["name"], "vault");
        // Asked again for the same rotation, it gives the same answer.
        assert_eq!(m.sign()["said"], signed["said"]);
        let done = m.finish();
        assert_eq!(done["outcome"], "accepted", "{done}");
        assert_eq!(done["said"], signed["said"]);
        assert_eq!(done["keys"][0], asked["key"]);
        assert!(!keys.contains(&text(&asked["key"])));
        keys.push(text(&asked["key"]));
        assert_eq!(told(&m.online, &["pending"])["pending"], json!([]));
        // The new online key signs alone.
        sn += 1;
        let next = m.interact();
        assert_eq!(
            (&next["outcome"], &next["sn"]),
            (&json!("accepted"), &json!(sn))
        );
    }

    // Neither keeper lists the keys it holds for this alone as identifiers.
    let shown = told(&m.online, &["keeper", "show"]);
    assert_eq!(shown["identifiers"], json!([pre]));
    let shown = told(&m.offline, &["keeper", "show"]);
    assert_eq!(shown["identifiers"], json!([]));
    let listed = told(&m.offline, &["offline", "list"]);
    assert_eq!(listed["offline"][0]["pre"], pre.as_str(), "{listed}");

    // A third store holds the log, as any validator would.
    let log = m.file("alice.cesr");
    ok(&openkeri(
        &m.online,
        &["log", "export", "alice", "--out", &log],
    ));
    let other = m.dir.join("other.redb");
    ok(&run(&other, None, &["log", "import", &log], None));
    let held = json(&run(&other, None, &["id", "show", &pre, "--json"], None));
    assert_eq!(held["sn"], sn);
}

#[test]
fn an_identifier_moves_its_next_keys_offline_and_back() {
    let (m, digest) = Machines::new();
    ok(&openkeri(&m.online, &["id", "new", "alice"]));
    // While the keeper holds the next keys there is nothing to ask for.
    let said = why(&m.online, &["offline", "request", "alice"]);
    assert!(said.contains("holds the next keys"), "{said}");
    ok(&openkeri(
        &m.online,
        &["id", "rotate", "alice", "--next-digest", &digest],
    ));
    assert_eq!(m.rotate()["sn"], 2);

    // To a second offline machine, whose key the first one commits to.
    let second = m.dir.join("second.redb");
    ok(&openkeri(&second, &["keeper", "new", "--tier", "test"]));
    let moved = text(&told(&second, &["offline", "new", "safe"])["digest"]);
    m.request(&[]);
    let answer = m.file("answer.json");
    let request = m.file("request.json");
    ok(&openkeri(
        &m.offline,
        &[
            "offline",
            "sign",
            &request,
            "--yes",
            "--next-digest",
            &moved,
            "--out",
            &answer,
        ],
    ));
    assert_eq!(m.finish()["next"], json!([moved]));
    m.request(&[]);
    let said = why(&m.offline, &["offline", "sign", &request, "--yes"]);
    assert!(said.contains("held elsewhere"), "{said}");
    ok(&openkeri(
        &second,
        &["offline", "sign", &request, "--yes", "--out", &answer],
    ));
    assert_eq!(m.finish()["outcome"], "accepted");
}

/// A registry and the schema, on the online machine.
fn issues(m: &Machines) {
    ok(&openkeri(&m.online, &["schema", "add", SCHEMA]));
    ok(&openkeri(&m.online, &["registry", "new", "alice", "main"]));
}

fn issue(store: &Path) -> String {
    let schema = told(store, &["schema", "list"]);
    let said = text(&schema["schemas"][0]["said"]);
    let made = told(
        store,
        &[
            "credential",
            "issue",
            "alice",
            "--registry",
            "main",
            "--schema",
            &said,
            "--data",
            DATA,
        ],
    );
    assert_eq!(made["outcome"], "accepted", "{made}");
    text(&made["credential"])
}

#[test]
fn after_a_theft_the_owner_supersedes_what_the_thief_signed() {
    let (m, digest) = Machines::new();
    ok(&openkeri(
        &m.online,
        &["id", "new", "alice", "--next-digest", &digest],
    ));
    m.rotate();
    assert_eq!(m.interact()["sn"], 2);

    // The thief has a copy of the store and its passcode, and signs.
    let thief = m.dir.join("thief.redb");
    std::fs::copy(&m.online, &thief).unwrap();
    ok(&openkeri(&thief, &["seal"]));
    let data = r#"{"d":"stolen"}"#;
    let steal = |store: &Path| told(store, &["id", "interact", "alice", "--data", data]);
    assert_eq!(steal(&thief)["sn"], 3);
    let said = why(&thief, &["id", "rotate", "alice"]);
    assert!(said.contains("offline"), "{said}");
    let export = |store: &Path, name: &str| {
        let out = m.file(name);
        ok(&openkeri(store, &["log", "export", "alice", "--out", &out]));
        out
    };
    let stolen = export(&thief, "stolen.cesr");
    let pre = text(&told(&m.online, &["id", "show", "alice"])["pre"]);
    let other = m.dir.join("other.redb");
    let take = |log: &str| {
        ok(&run(&other, None, &["log", "import", log], None));
        json(&run(&other, None, &["id", "show", &pre, "--json"], None))
    };
    assert_eq!(take(&stolen)["sn"], 3);

    // The owner's log never held the thief's event: the rotation goes in its place.
    let asked = m.request(&[]);
    assert_eq!(asked["sn"], 3);
    m.sign();
    assert_eq!(m.finish()["outcome"], "accepted");
    assert_eq!(m.interact()["sn"], 4);
    let held = take(&export(&m.online, "owner.cesr"));
    assert_eq!(held["sn"], 4, "{held}");
    assert_eq!(held["keys"][0], asked["key"]);

    // Nothing more the thief signs is taken.
    assert_eq!(steal(&thief)["sn"], 4);
    let after = take(&export(&thief, "stolen.cesr"));
    assert_eq!(after["events"], held["events"]);

    // Where the thief used the owner's own store, its events are in the log, and the owner
    // names the first of them.
    assert_eq!(steal(&m.online)["sn"], 5);
    assert_eq!(steal(&m.online)["sn"], 6);
    let said = why(
        &m.online,
        &["offline", "request", "alice", "--recover-from", "3"],
    );
    assert!(said.contains("sequence number 4 to 7"), "{said}");
    let asked = m.request(&["--recover-from", "5"]);
    assert_eq!(asked["superseded"].as_array().unwrap().len(), 2, "{asked}");
    let signed = m.sign();
    assert_eq!(signed["superseded"], asked["superseded"]);
    assert_eq!(signed["since"].as_array().unwrap().len(), 3);
    let done = m.finish();
    assert_eq!(
        (&done["sn"], &done["outcome"]),
        (&json!(5), &json!("recovered"))
    );
    assert_eq!(m.interact()["sn"], 6);
    assert_eq!(take(&export(&m.online, "owner.cesr"))["sn"], 6);
}

#[test]
fn the_offline_machine_refuses_what_does_not_hold_up() {
    let (m, digest) = Machines::new();
    ok(&openkeri(
        &m.online,
        &["id", "new", "alice", "--next-digest", &digest],
    ));
    m.interact();
    m.request(&[]);
    let request = m.file("request.json");
    let good: Value = serde_json::from_slice(&std::fs::read(&request).unwrap()).unwrap();
    let altered = m.file("altered.json");
    let sign = |change: &dyn Fn(&mut Value)| {
        let mut file = good.clone();
        change(&mut file);
        std::fs::write(&altered, file.to_string()).unwrap();
        why(&m.offline, &["offline", "sign", &altered, "--yes"])
    };
    // Each field the request gives is held to the log in it.
    for (field, value) in [
        ("sn", json!(7)),
        ("sn", json!(1)),
        ("prior", good["pre"].clone()),
        ("delegated", json!(true)),
        ("toad", json!(1)),
        (
            "cuts",
            json!(["BBilc4-L3tFUnfM_wJr4S4OJanAv_VmF_dJNN6vkf2Ha"]),
        ),
        ("key", json!("not a key")),
        ("key", json!("BBilc4-L3tFUnfM_wJr4S4OJanAv_VmF_dJNN6vkf2Ha")),
        ("type", json!("openkeri offline answer")),
        ("log", json!("")),
    ] {
        sign(&|file| file[field] = value.clone());
    }
    // A log with a changed event is refused, whatever the terms say.
    let said = sign(&|file| {
        let log = text(&file["log"]).replace("\"d\":\"x\"", "\"d\":\"y\"");
        file["log"] = json!(log);
    });
    assert!(
        said.contains("nothing is signed") || said.contains("digest"),
        "{said}"
    );
    // With no terminal to ask at, a yes is given by --yes alone.
    let said = why(&m.offline, &["offline", "sign", &request]);
    assert!(said.contains("--yes"), "{said}");
    let said = why(
        &m.offline,
        &["offline", "sign", &request, "--yes", "--key", "other"],
    );
    assert!(said.contains("no offline key 'other'"), "{said}");
    m.sign();

    // An altered answer, and an answer to another request, are not finished.
    let answer = m.file("answer.json");
    let good: Value = serde_json::from_slice(&std::fs::read(&answer).unwrap()).unwrap();
    for (field, value) in [
        ("next", json!(digest)),
        ("said", good["pre"].clone()),
        ("pre", good["said"].clone()),
        ("key", json!("DBilc4-L3tFUnfM_wJr4S4OJanAv_VmF_dJNN6vkf2Ha")),
        (
            "signature",
            json!(text(&good["signature"]).replace(char::is_numeric, "A")),
        ),
    ] {
        let mut file = good.clone();
        file[field] = value;
        std::fs::write(&altered, file.to_string()).unwrap();
        why(&m.online, &["offline", "finish", "alice", &altered]);
    }

    // A cancelled request: the answer to it is never finished, and the offline key signs
    // another rotation only when told that the first was never sent.
    let dropped = told(&m.online, &["offline", "cancel", "alice"]);
    assert_eq!(dropped["pre"], good["pre"]);
    let said = why(&m.online, &["offline", "finish", "alice", &answer]);
    assert!(said.contains("no request"), "{said}");
    m.interact();
    m.request(&[]);
    let said = why(&m.online, &["offline", "finish", "alice", &answer]);
    assert!(said.contains("not for the open request"), "{said}");
    let said = why(&m.offline, &["offline", "sign", &request, "--yes"]);
    assert!(said.contains("--replace"), "{said}");
    ok(&openkeri(
        &m.offline,
        &[
            "offline",
            "sign",
            &request,
            "--yes",
            "--replace",
            "--out",
            &answer,
        ],
    ));
    assert_eq!(m.finish()["outcome"], "accepted");

    // The first request again: its log stops short of the one the offline machine now holds.
    let said = sign(&|_| {});
    assert!(said.contains("does not agree with the one"), "{said}");
}

#[test]
fn an_old_backup_or_the_salt_goes_forward_to_the_key_in_use() {
    let dir = dir();
    let online = dir.join("online.redb");
    let offline = dir.join("offline.redb");
    let salt = text(&json(&run(&online, None, &["salt", "new", "--json"], None))["salt"]);
    ok(&openkeri(&online, &["keeper", "new", "--tier", "test"]));
    let vault = |store: &Path| {
        ok(&openkeri(
            store,
            &["keeper", "new", "--tier", "test", "--salt", &salt],
        ));
        text(&told(store, &["offline", "new", "vault"])["digest"])
    };
    let digest = vault(&offline);
    let backup = dir.join("backup.redb");
    std::fs::copy(&offline, &backup).unwrap();
    let mut m = Machines {
        dir: dir.clone(),
        online,
        offline,
    };
    ok(&openkeri(
        &m.online,
        &["id", "new", "alice", "--next-digest", &digest],
    ));
    for _ in 0..3 {
        m.rotate();
    }
    // The offline machine is lost: the copy made at the start signs the fourth rotation.
    ok(&openkeri(&backup, &["seal"]));
    m.offline = backup;
    assert_eq!(m.rotate()["sn"], 4);
    // So does a store made again from the salt.
    m.offline = dir.join("again.redb");
    assert_eq!(vault(&m.offline), digest);
    assert_eq!(m.rotate()["sn"], 5);
    assert_eq!(m.interact()["outcome"], "accepted");
}

#[test]
fn an_identifier_is_taken_over_in_a_new_store_when_the_online_one_is_lost() {
    let (mut m, digest) = Machines::new();
    let made = told(&m.online, &["id", "new", "alice", "--next-digest", &digest]);
    let pre = text(&made["pre"]);
    let log = m.file("alice.cesr");
    ok(&openkeri(
        &m.online,
        &["log", "export", "alice", "--out", &log],
    ));

    m.online = m.dir.join("new.redb");
    ok(&openkeri(&m.online, &["keeper", "new", "--tier", "test"]));
    ok(&openkeri(&m.online, &["log", "import", &log]));
    refused(&openkeri(&m.online, &["offline", "request", &pre]));
    let request = m.file("request.json");
    told(
        &m.online,
        &[
            "offline", "request", &pre, "--alias", "alice", "--out", &request,
        ],
    );
    let pending = told(&m.online, &["pending"]);
    assert!(text(&pending["pending"][0]["next"]).contains("finish alice"));
    m.sign();
    assert_eq!(m.finish()["outcome"], "accepted");
    assert_eq!(m.interact()["sn"], 2);
    assert_eq!(m.rotate()["sn"], 3);
}

#[test]
fn a_recovery_code_signs_and_the_identifier_stays_in_use() {
    let (m, digest) = Machines::new();
    let code = m.file("code");
    std::fs::write(&code, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8").unwrap();
    let key = json(&run(
        &m.offline,
        None,
        &["recovery", "key", "--code-file", &code, "--json"],
        None,
    ));
    let recovery = text(&key["digest"]);
    ok(&openkeri(
        &m.online,
        &["id", "new", "alice", "--next-digest", &recovery],
    ));
    m.request(&[]);
    let (request, answer) = (m.file("request.json"), m.file("answer.json"));
    // No passcode, and the next key is named.
    let sign = |next: &[&str]| {
        let mut args = vec![
            "offline",
            "sign",
            &request,
            "--yes",
            "--code-file",
            &code,
            "--out",
            &answer,
        ];
        args.extend_from_slice(next);
        run(&m.offline, None, &args, None)
    };
    refused(&sign(&[]));
    ok(&sign(&["--next-digest", &digest]));
    assert_eq!(m.finish()["outcome"], "accepted");
    assert_eq!(m.interact()["sn"], 2);
    // The code is spent; the offline key it committed to signs the next one.
    m.request(&[]);
    refused(&sign(&["--next-digest", &digest]));
    m.sign();
    assert_eq!(m.finish()["sn"], 3);
}

#[test]
fn a_member_of_a_group_keeps_its_next_keys_at_hand() {
    let (m, digest) = Machines::new();
    ok(&openkeri(
        &m.online,
        &["id", "new", "alice", "--next-digest", &digest],
    ));
    ok(&openkeri(&m.online, &["id", "new", "bob"]));
    let said = why(
        &m.online,
        &[
            "group",
            "new",
            "team",
            "--member",
            "alice",
            "--participant",
            "alice",
            "--participant",
            "bob",
        ],
    );
    assert!(said.contains("does not hold the next keys"), "{said}");
}

#[test]
fn a_delegated_identifier_rotates_with_offline_keys_once_its_delegator_approves() {
    let (m, digest) = Machines::new();
    let request = m.file("delegation.cesr");
    let approve = || {
        ok(&openkeri(
            &m.online,
            &["delegation", "request", "alice", "--out", &request],
        ));
        ok(&openkeri(
            &m.online,
            &["delegation", "approve", "boss", &request],
        ));
        told(&m.online, &["delegation", "finish", "alice"])
    };
    ok(&openkeri(&m.online, &["id", "new", "boss"]));
    ok(&openkeri(
        &m.online,
        &[
            "id",
            "new",
            "alice",
            "--delegator",
            "boss",
            "--next-digest",
            &digest,
        ],
    ));
    assert_eq!(approve()["outcome"], "accepted");
    for sn in 1..3 {
        let done = m.rotate();
        assert_eq!(done["sn"], sn);
        assert_eq!(
            done["outcome"], "waits for its delegator's approval",
            "{done}"
        );
        assert_eq!(approve()["outcome"], "accepted");
    }
    assert_eq!(m.interact()["outcome"], "accepted");
}

#[test]
fn witnesses_receipt_a_rotation_an_offline_key_signs() {
    let mut services = Services::witnesses(2);
    services.coded_witness();
    let (m, digest) = Machines::new();
    for n in 0..3 {
        ok(&openkeri(
            &m.online,
            &[
                "oobi",
                "resolve",
                &services.oobi(n),
                "--alias",
                &format!("w{n}"),
            ],
        ));
    }
    let made = told(
        &m.online,
        &[
            "id",
            "new",
            "alice",
            "--witness",
            "w0",
            "--next-digest",
            &digest,
            "--wait",
            "5",
        ],
    );
    assert_eq!(made["outcome"], "accepted", "{made}");
    let pre = text(&made["pre"]);
    // The rotation takes a witness out and brings one in, as the offline machine is shown.
    m.request(&["--cut-witness", "w0", "--add-witness", "w1"]);
    let signed = m.sign();
    assert_eq!(signed["cuts"], json!([services.pre(0)]));
    assert_eq!(signed["adds"], json!([services.pre(1)]));
    let done = m.finish();
    assert_eq!(done["outcome"], "accepted", "{done}");
    assert_eq!(done["witnesses"], json!([services.pre(1)]));
    assert_eq!(m.interact()["outcome"], "accepted");

    // A witness that asks for codes gets one with the rotation after its secret is kept.
    m.request(&["--cut-witness", "w1", "--add-witness", "w2"]);
    m.sign();
    services.admit(2, &pre);
    let done = m.finish();
    assert_eq!(done["outcome"], "waits for witness receipts", "{done}");
    ok(&openkeri(
        &m.online,
        &["witness", "authenticate", "alice", "--witness", "w2"],
    ));
    let gathered = told(&m.online, &["receipts", "gather", "alice"]);
    assert_eq!(gathered["events"][0]["witnessed"], true, "{gathered}");
    assert_eq!(m.rotate()["outcome"], "accepted");
    assert_eq!(m.interact()["outcome"], "accepted");
}

#[test]
fn credentials_are_issued_and_revoked_across_offline_rotations() {
    let (m, digest) = Machines::new();
    ok(&openkeri(
        &m.online,
        &["id", "new", "alice", "--next-digest", &digest],
    ));
    issues(&m);
    let mut issued = vec![issue(&m.online)];
    for _ in 0..2 {
        m.rotate();
        let last = issued.last().unwrap().clone();
        ok(&openkeri(
            &m.online,
            &["credential", "revoke", "alice", &last],
        ));
        issued.push(issue(&m.online));
    }
    let shown = told(&m.online, &["credential", "list"]);
    let state = |said: &str| {
        let all = shown["credentials"].as_array().unwrap();
        text(&all.iter().find(|c| c["said"] == said).unwrap()["state"])
    };
    assert_eq!(state(&issued[0]), "revoked");
    assert_eq!(state(&issued[1]), "revoked");
    assert_eq!(state(&issued[2]), "issued");
}

/// What becomes of the credentials of a stolen key: one the owner issued before the theft holds,
/// and one the thief issued loses its anchor.
#[test]
fn a_credential_the_thief_issued_does_not_verify_after_the_recovery() {
    let (m, digest) = Machines::new();
    ok(&openkeri(
        &m.online,
        &["id", "new", "alice", "--next-digest", &digest],
    ));
    issues(&m);
    let good = issue(&m.online);
    let at = told(&m.online, &["id", "show", "alice"])["sn"]
        .as_u64()
        .unwrap();
    let thief = m.dir.join("thief.redb");
    std::fs::copy(&m.online, &thief).unwrap();
    ok(&openkeri(&thief, &["seal"]));
    let bad = issue(&thief);
    let export = |store: &Path, said: &str, name: &str| {
        let out = m.file(name);
        ok(&openkeri(
            store,
            &["credential", "export", said, "--out", &out],
        ));
        out
    };
    let bad_file = export(&thief, &bad, "bad.cesr");
    // Two verifiers: one takes the thief's credential before the recovery, one sees it after.
    let verifier = |name: &str| {
        let store = m.dir.join(name);
        ok(&run(&store, None, &["schema", "add", SCHEMA], None));
        store
    };
    let (early, late) = (verifier("early.redb"), verifier("late.redb"));
    ok(&run(
        &early,
        None,
        &["credential", "import", &bad_file],
        None,
    ));
    assert_eq!(m.request(&[])["sn"], at + 1);
    m.sign();
    m.finish();
    let good_file = export(&m.online, &good, "good.cesr");

    for store in [&early, &late] {
        let verify = |what: &str| run(store, None, &["credential", "verify", what, "--json"], None);
        ok(&run(
            store,
            None,
            &["credential", "import", &good_file],
            None,
        ));
        let shown = json(&verify(&good_file));
        assert_eq!(shown["report"]["status"]["state"], "issued", "{shown}");
        let shown = verify(&bad_file);
        assert!(!shown.status.success());
        let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
        assert!(shown.contains("not issued"), "{shown}");
    }
    // The early one still holds the thief's credential, and finds it not issued.
    let shown = run(
        &early,
        None,
        &["credential", "verify", &bad, "--json"],
        None,
    );
    let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
    assert!(shown.contains("not issued"), "{shown}");
}

/// The thief used the owner's own store to issue: after the recovery that store still opens.
#[test]
fn a_store_a_thief_issued_from_opens_after_the_recovery() {
    let (m, digest) = Machines::new();
    ok(&openkeri(
        &m.online,
        &["id", "new", "alice", "--next-digest", &digest],
    ));
    issues(&m);
    let good = issue(&m.online);
    let at = told(&m.online, &["id", "show", "alice"])["sn"]
        .as_u64()
        .unwrap();
    let bad = issue(&m.online);
    m.request(&["--recover-from", &(at + 1).to_string()]);
    m.sign();
    m.finish();
    let show = |said: &str| {
        let shown = run(
            &m.online,
            None,
            &["credential", "verify", said, "--json"],
            None,
        );
        // A credential that does not verify gives its report, then the error on a second line.
        let out = String::from_utf8_lossy(&shown.stdout).into_owned();
        out.lines().next().unwrap_or_default().to_string()
    };
    let shown: Value = serde_json::from_str(&show(&good)).unwrap();
    assert_eq!(shown["report"]["status"]["state"], "issued", "{shown}");
    let shown: Value = serde_json::from_str(&show(&bad)).unwrap();
    assert_eq!(shown["ok"], false, "{shown}");
    assert_eq!(shown["report"]["status"]["state"], "not issued", "{shown}");
    // The registry goes on: the next credential is issued and verifies.
    let after = issue(&m.online);
    let shown: Value = serde_json::from_str(&show(&after)).unwrap();
    assert_eq!(shown["ok"], true, "{shown}");
}
