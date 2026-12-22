//! Witnesses that ask for codes, run in this process as the binary `openkeri-serve` runs them:
//! the operator admits an identifier on the admission port, `openkeri witness authenticate`
//! gets its secret, and each event then goes with a code.

mod common;

use std::path::{Path, PathBuf};

use common::services::Services;
use common::*;
use serde_json::{json, Value};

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

/// A store with a keeper that knows the witnesses as w0, w1, ...
fn controller(dir: &Path, services: &Services) -> PathBuf {
    let store = keeper(dir);
    for n in 0..services.len() {
        ok(&openkeri(
            &store,
            &[
                "oobi",
                "resolve",
                &services.oobi(n),
                "--alias",
                &format!("w{n}"),
            ],
        ));
    }
    store
}

fn coded() -> Services {
    let mut services = Services::new();
    services.coded_witness();
    services
}

#[test]
fn events_go_with_codes_once_the_secret_is_kept() {
    let services = coded();
    let dir = dir();
    let store = controller(&dir, &services);
    let made = told(&store, &["id", "new", "alice", "--witness", "w0"]);
    assert_eq!(made["outcome"], "waits for witness receipts", "{made}");
    assert_eq!(made["receipts"]["needs_code"], json!([services.pre(0)]));
    let pre = text(&made["pre"]);
    let printed = ok(&openkeri(&store, &["pending"]));
    assert!(
        printed.contains(&format!(
            "openkeri witness authenticate alice --witness {}",
            services.pre(0)
        )),
        "{printed}"
    );
    let printed = ok(&openkeri(&store, &["receipts", "gather", "alice"]));
    assert!(printed.contains("asks for a code"), "{printed}");

    // Refused until the operator admits the identifier, and nothing is kept.
    let ask = ["witness", "authenticate", "alice", "--witness", "w0"];
    let why = refused(&openkeri(&store, &ask));
    assert!(why.contains("must admit"), "{why}");
    services.admit(0, &pre);
    let got = told(&store, &ask);
    assert_eq!(got["kept"], true);
    assert_eq!(got["next"], "openkeri receipts gather alice");
    assert!(got.get("url").is_none(), "the secret is not printed: {got}");

    let gathered = told(&store, &["receipts", "gather", "alice"]);
    assert_eq!(gathered["events"][0]["witnessed"], true, "{gathered}");
    assert_eq!(gathered["events"][0]["needs_code"], json!([]));
    // Every event after goes with a code by itself, through rotations of the keys and a new
    // passcode.
    for args in [
        vec!["id", "interact", "alice", "--data", "{}"],
        vec!["id", "rotate", "alice"],
        vec!["id", "rotate", "alice"],
    ] {
        assert_eq!(told(&store, &args)["outcome"], "accepted", "{args:?}");
    }
    let file = dir.join("new-passcode");
    std::fs::write(&file, "another-passcode-of-30-letters\n").unwrap();
    let file = file.to_str().unwrap();
    ok(&openkeri(
        &store,
        &["keeper", "passcode", "--new-passcode-file", file],
    ));
    let made = json(&run(
        &store,
        None,
        &[
            "id",
            "interact",
            "alice",
            "--data",
            "{}",
            "--passcode-file",
            file,
            "--json",
        ],
        None,
    ));
    assert_eq!(made["outcome"], "accepted", "{made}");
    // The key the secrets are sealed to is not shown as an identifier.
    let shown = told(&store, &["keeper", "show"]);
    assert_eq!(shown["identifiers"], json!([pre]));
}

#[test]
fn an_identifier_that_rotated_gives_the_witness_a_secret_of_its_own() {
    let services = coded();
    let dir = dir();
    let store = controller(&dir, &services);
    let pre = text(&told(&store, &["id", "new", "bob"])["pre"]);
    for _ in 0..2 {
        ok(&openkeri(&store, &["id", "rotate", "bob"]));
    }
    services.admit(0, &pre);
    // The rotation that adds the witness is the first event that needs a code.
    let added = told(&store, &["id", "rotate", "bob", "--add-witness", "w0"]);
    assert_eq!(added["outcome"], "waits for witness receipts", "{added}");
    ok(&openkeri(
        &store,
        &["witness", "authenticate", "bob", "--witness", "w0"],
    ));
    let gathered = told(&store, &["receipts", "gather", "bob"]);
    assert_eq!(gathered["events"][0]["witnessed"], true, "{gathered}");
    let shown = told(&store, &["id", "show", "bob"]);
    assert_eq!(shown["sn"], 3);
    assert_eq!(shown["witnesses"], json!(services.pres()));
}

#[test]
fn a_secret_in_an_authenticator_app_is_not_kept_and_its_codes_are_typed() {
    let services = coded();
    let dir = dir();
    let store = controller(&dir, &services);
    let made = told(&store, &["id", "new", "carol", "--witness", "w0"]);
    services.admit(0, &text(&made["pre"]));
    let got = told(
        &store,
        &[
            "witness",
            "authenticate",
            "carol",
            "--witness",
            "w0",
            "--authenticator",
        ],
    );
    assert_eq!(got["kept"], false);
    let url = text(&got["url"]);
    assert!(url.starts_with("otpauth://totp/"), "{url}");
    let secret = url
        .split("secret=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .unwrap();

    let still = told(&store, &["receipts", "gather", "carol"]);
    assert_eq!(still["events"][0]["needs_code"], json!([services.pre(0)]));
    let header = openkeri::codes::authorization(secret, &openkeri_net::now()).unwrap();
    let right = header.split('#').next().unwrap();
    let wrong = format!("{:06}", (right.parse::<u32>().unwrap() + 1) % 1_000_000);
    for (given, why) in [("w0", "W=123456"), ("w0=12ab56", "six digits")] {
        let said = refused(&openkeri(
            &store,
            &["receipts", "gather", "carol", "--code", given],
        ));
        assert!(said.contains(why), "{said}");
    }
    let given = |code: &str| {
        let header = openkeri::codes::authorization(secret, &openkeri_net::now()).unwrap();
        // The code of the time it is sent, as the app shows it.
        let code = match code == right {
            true => header.split('#').next().unwrap().to_string(),
            false => code.to_string(),
        };
        told(
            &store,
            &[
                "receipts",
                "gather",
                "carol",
                "--code",
                &format!("w0={code}"),
            ],
        )
    };
    assert_eq!(given(&wrong)["events"][0]["witnessed"], false);
    // A code typed as its 30 seconds end is refused, as with any app: the next one is taken.
    let taken = (0..2).any(|_| given(right)["events"][0]["witnessed"] == true);
    assert!(taken);
    // The next event waits for a code of its own.
    let next = told(&store, &["id", "interact", "carol", "--data", "{}"]);
    assert_eq!(next["outcome"], "waits for witness receipts", "{next}");
}

#[test]
fn a_backer_that_asks_for_codes_signs_a_registrys_events() {
    let services = coded();
    let dir = dir();
    let store = controller(&dir, &services);
    let made = told(&store, &["id", "new", "acme", "--witness", "w0"]);
    services.admit(0, &text(&made["pre"]));
    ok(&openkeri(
        &store,
        &["witness", "authenticate", "acme", "--witness", "w0"],
    ));
    ok(&openkeri(&store, &["receipts", "gather", "acme"]));
    let why = refused(&openkeri(
        &store,
        &["registry", "new", "acme", "staff", "--backer", "nobody"],
    ));
    assert!(why.contains("neither an alias nor a prefix"), "{why}");
    let made = told(
        &store,
        &["registry", "new", "acme", "staff", "--backer", "w0"],
    );
    assert_eq!(made["backers"][0]["backer"], services.pre(0));
    assert_eq!(made["outcome"], "accepted", "{made}");
    assert_eq!(made["backers"][0]["outcome"], "signed", "{made}");
    let pending = ok(&openkeri(&store, &["pending"]));
    assert!(pending.contains("nothing is pending"), "{pending}");
}

#[test]
fn the_members_of_a_group_share_one_secret() {
    let mut services = Services::witnesses(1);
    services.coded_witness();
    let root = dir();
    let mut members = Vec::new();
    for name in ["alice", "bob"] {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let store = controller(&dir, &services);
        ok(&openkeri(&store, &["id", "new", name, "--witness", "w0"]));
        let oobi = text(&told(&store, &["oobi", "make", name])["urls"][0]);
        members.push((store, oobi));
    }
    let [(a, alice), (b, bob)] = &members[..] else {
        unreachable!()
    };
    ok(&openkeri(a, &["oobi", "resolve", bob, "--alias", "bob"]));
    ok(&openkeri(
        b,
        &["oobi", "resolve", alice, "--alias", "alice"],
    ));
    let proposed = told(
        a,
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
            "--witness",
            "w1",
        ],
    );
    let (gid, said) = (text(&proposed["pre"]), text(&proposed["said"]));
    services.admit(1, &gid);
    ok(&openkeri(b, &["mailbox", "read", "bob", "--wait", "1"]));
    let joined = ok(&openkeri(
        b,
        &["group", "join", &said, "--member", "bob", "--alias", "team"],
    ));
    assert!(joined.contains("needs a code"), "{joined}");
    ok(&openkeri(a, &["mailbox", "read", "alice", "--wait", "1"]));
    let finished = ok(&openkeri(a, &["group", "finish", &said]));
    assert!(
        finished.contains(&format!("openkeri witness authenticate {gid}")),
        "{finished}"
    );

    let file = root.join("secret");
    std::fs::write(&file, "not a secret\n").unwrap();
    let ask = [
        "witness",
        "authenticate",
        "team",
        "--witness",
        "w1",
        "--secret-file",
        file.to_str().unwrap(),
    ];
    let why = refused(&openkeri(a, &ask));
    assert!(why.contains("32 characters of base32"), "{why}");
    std::fs::write(&file, "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP\n").unwrap();
    // Both get it before either sends: the second does not put the first's out of use.
    for store in [a, b] {
        ok(&openkeri(store, &ask));
    }
    for store in [a, b] {
        let gathered = told(store, &["receipts", "gather", "team"]);
        assert_eq!(gathered["events"][0]["witnessed"], true, "{gathered}");
    }
}
