//! keri-kel's keripy fixtures for key event logs, run through this crate's log
//! (`tests/data/keri-kel`, test plan 1.4).
//!
//! Each fixture step was recorded by running keripy 1.3.6's own `Kever` or
//! `Kevery` over one message: the exception keripy raised, and what it then
//! held. Here every message goes, in order, through [`Log::receive`] (and
//! through [`Log::process`] for `kever-keripy`, whose `Kever` has no escrow).
//! After each step the test compares this crate's decision with keripy's, and
//! this crate's log with keripy's snapshot: each identifier's key state, the
//! events held with their counts of signatures, witness signatures, receipt
//! couples and validator receipts, the delegating event stored, the events a
//! recovery superseded, and how many events and receipts wait.
//!
//! A step agrees, or it is in `EXPLAINED` with the outcome and the snapshot
//! differences this crate gives there, and the row of `tests/KERI-KEL.md`
//! that says why. The test fails where a step neither agrees nor gives
//! exactly what `EXPLAINED` says, and where an `EXPLAINED` entry is not used.
//!
//! keri-kel's own READMEs list where its port differs from keripy. Those are
//! keri-kel's choices. The comparison here is with keripy's recorded outcome,
//! never with keri-kel's `rust_outcome`.

use std::collections::BTreeMap;

use openkeri::bada::{Basis, Record, Records, Taken};
use openkeri::cesr;
use openkeri::endpoint::{Endpoints, Outcome as EndpointOutcome};
use openkeri::event::Message;
use openkeri::http;
use openkeri::kel::{Escrow, Log, Outcome, Source};
use openkeri::keys::Signer;
use openkeri::mailbox::Mailbox;
use openkeri::notice::{self, Notice, Standing};
use openkeri::routed::{self, Author, Checked, Exchanges};
use openkeri::tel::{Outcome as TelOutcome, Registries, Wait};
use openkeri::threshold::Threshold;
use openkeri::tsn::{CredentialState, RegistryState};
use openkeri::watch::Watcher;
use serde_json::{json, Value};

fn fixture(name: &str) -> Value {
    let path = format!(
        "{}/tests/data/keri-kel/{name}/v1.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(text: &str) -> u128 {
    u128::from_str_radix(text, 16).unwrap()
}

fn texts(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect()
}

/// The one message a step carries, checked against its hexadecimal copy as keri-kel asks.
fn message_of(step: &Value) -> Option<Message> {
    let raw = step["raw"].as_str()?;
    let bytes: Vec<u8> = (0..step["raw_hex"].as_str().unwrap().len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&step["raw_hex"].as_str().unwrap()[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(bytes, raw.as_bytes(), "raw and raw_hex differ");
    let mut messages = Message::parse_bytes(raw.as_bytes()).unwrap();
    assert_eq!(messages.len(), 1);
    Some(messages.remove(0))
}

/// This crate's decision, named as in `tests/KERI-KEL.md`.
fn ours(result: &openkeri::Result<Outcome>) -> String {
    match result {
        Ok(Outcome::Escrowed(e)) => format!("Escrowed:{e:?}"),
        Ok(Outcome::Recovered(_)) => "Recovered".into(),
        Ok(Outcome::Receipted(_)) => "Receipted".into(),
        Ok(o) => format!("{o:?}"),
        Err(_) => "Refused".into(),
    }
}

/// Whether a snapshot holds the event of `message` among its accepted events.
fn holds(snapshot: &Value, message: &Message) -> bool {
    snapshot["states"].as_array().is_some_and(|states| {
        states.iter().any(|st| {
            st["events"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["said"] == message.event.said())
        })
    })
}

fn superseded_count(snapshot: &Value) -> usize {
    snapshot["states"].as_array().map_or(0, |states| {
        states
            .iter()
            .map(|st| st["superseded"].as_array().map_or(0, Vec::len))
            .sum()
    })
}

/// keripy's decision for a step, in this crate's names (`tests/KERI-KEL.md`, "Names"): what
/// keripy raised, or, where it raised that a message waits and its escrow pass in the same step
/// accepted the event, that acceptance.
fn theirs(step: &Value, before: &Value, message: &Message) -> String {
    let accepted_now = holds(&step["after"], message) && !holds(before, message);
    let recovered = superseded_count(&step["after"]) > superseded_count(before);
    let raised = step["keripy"]["raised"].as_str();
    let waits = matches!(
        raised,
        Some(
            "MissingSignatureError"
                | "MissingWitnessSignatureError"
                | "OutOfOrderError"
                | "MissingDelegationError"
                | "UnverifiedReceiptError"
        )
    );
    if raised.is_none() || (waits && accepted_now) {
        return match (message.event.ilk(), accepted_now, recovered) {
            ("rct", _, _) if raised.is_none() => "Receipted",
            (_, true, true) => "Recovered",
            (_, true, false) => "Accepted",
            _ => "Duplicate",
        }
        .into();
    }
    match raised.unwrap() {
        "MissingSignatureError" => "Escrowed:PartlySigned",
        "MissingWitnessSignatureError" => "Escrowed:PartlyWitnessed",
        "OutOfOrderError" => "Escrowed:OutOfOrder",
        "MissingDelegationError" | "MissingDelegableApprovalError" => "Escrowed:Delegation",
        "MisfitEventSourceError" => "Escrowed:Misfit",
        "UnverifiedReceiptError" => "Escrowed:Receipt",
        "UnverifiedTransferableReceiptError" => "Escrowed:Endorsement",
        "LikelyDuplicitousError" => "Duplicitous",
        "QueryNotFoundError" => "Escrowed:Query",
        _ => "Refused",
    }
    .into()
}

/// The same for `kever-keripy`, whose steps record only whether keripy's `Kever` accepted.
fn theirs_kever(step: &Value) -> String {
    match step["keripy"]["accepted"].as_bool().unwrap() {
        true => "Accepted",
        false => "Refused",
    }
    .into()
}

/// Where this crate's log differs from keripy's snapshot.
fn differences(after: &Value, log: &Log) -> Vec<String> {
    let mut out = Vec::new();
    for st in after["states"].as_array().unwrap() {
        let pre = st["identifier"].as_str().unwrap();
        let short = &pre[..8];
        let kel = log.kel(pre).filter(|k| k.state().is_some());
        let Some(record) = st["state_json"].as_str() else {
            if kel.is_some() {
                out.push(format!("{short}: held here, not by keripy"));
            }
            continue;
        };
        let Some(kel) = kel else {
            out.push(format!("{short}: held by keripy, not here"));
            continue;
        };
        let state = kel.state().unwrap();
        let k: Value = serde_json::from_str(record).unwrap();
        let fields = [
            ("sn", state.sn == hex(k["s"].as_str().unwrap())),
            ("d", state.said == k["d"].as_str().unwrap()),
            ("k", state.keys == texts(&k["k"])),
            (
                "kt",
                state.threshold == Threshold::from_json(&k["kt"]).unwrap(),
            ),
            ("n", state.next == texts(&k["n"])),
            (
                "nt",
                state.next_threshold == Threshold::from_json(&k["nt"]).unwrap(),
            ),
            ("b", state.witnesses == texts(&k["b"])),
            (
                "bt",
                u128::from(state.witness_threshold) == hex(k["bt"].as_str().unwrap()),
            ),
            (
                "di",
                state.delegator.as_deref().unwrap_or("") == k["di"].as_str().unwrap(),
            ),
            (
                "ee",
                state.last_establishment == hex(k["ee"]["s"].as_str().unwrap()),
            ),
        ];
        let wrong: Vec<&str> = fields.iter().filter(|f| !f.1).map(|f| f.0).collect();
        if !wrong.is_empty() {
            out.push(format!("{short}: state {}", wrong.join(" ")));
        }
        let events = st["events"].as_array().unwrap();
        if events.is_empty() {
            // kever-keripy records the state alone.
            continue;
        }
        if kel.messages().count() != events.len() {
            out.push(format!(
                "{short}: {} events here, {} in keripy",
                kel.messages().count(),
                events.len()
            ));
        }
        for e in events {
            let sn = u128::from(e["sequence_number"].as_u64().unwrap());
            let Some(m) = kel
                .message_at(sn)
                .unwrap()
                .filter(|m| m.event.said() == e["said"])
            else {
                out.push(format!("{short}@{sn}: another event here"));
                continue;
            };
            // M3: a witness's receipt couple is kept as a couple here; keripy turns it into an
            // indexed witness signature. Both count as one witness's receipt.
            let witnesses = &state.witnesses;
            let couples_of_witnesses = m
                .receipts
                .iter()
                .filter(|(key, _)| witnesses.contains(key))
                .count();
            let theirs_of_witnesses = texts(&e["receipts"])
                .iter()
                .filter(|r| witnesses.iter().any(|w| r.starts_with(w.as_str())))
                .count();
            let n = |v: &Value| v.as_array().map_or(0, Vec::len);
            let here = (
                m.signatures.len(),
                m.witness_signatures.len() + couples_of_witnesses,
                m.receipts.len() - couples_of_witnesses,
                m.endorsements
                    .iter()
                    .map(|e| e.signatures.len())
                    .sum::<usize>(),
            );
            let there = (
                n(&e["signatures"]),
                n(&e["witness_signatures"]) + theirs_of_witnesses,
                n(&e["receipts"]) - theirs_of_witnesses,
                n(&e["validator_receipts"]),
            );
            if here != there {
                out.push(format!(
                    "{short}@{sn}: signatures, witness receipts, other couples, validator receipts {here:?} here, {there:?} in keripy"
                ));
            }
            // Each controller signature keripy stored is stored here too.
            let ours: Vec<String> = m.signatures.iter().map(|s| s.encode().unwrap()).collect();
            for sig in texts(&e["signatures"]) {
                if !ours.contains(&sig) {
                    out.push(format!("{short}@{sn}: a signature of keripy's is not here"));
                }
            }
            let delegation = e.get("delegation").map(|d| {
                (
                    u128::from(d["sequence_number"].as_u64().unwrap()),
                    d["said"].as_str().unwrap().to_string(),
                )
            });
            if m.seal_source != delegation {
                out.push(format!(
                    "{short}@{sn}: delegating event {:?} here, {:?} in keripy",
                    m.seal_source.as_ref().map(|s| s.0),
                    delegation.as_ref().map(|s| s.0)
                ));
            }
            if let Some(full) = e["fully_witnessed"].as_bool() {
                if openkeri::witness::agreed(log, pre, sn, None).unwrap() != full {
                    out.push(format!("{short}@{sn}: fully witnessed differs"));
                }
            }
        }
        if let Some(theirs) = st.get("superseded") {
            let mut here: Vec<String> = kel
                .superseded()
                .unwrap()
                .iter()
                .map(|m| m.event.said().to_string())
                .collect();
            here.sort();
            if here != texts(theirs) {
                out.push(format!(
                    "{short}: {} superseded here, {} in keripy",
                    here.len(),
                    texts(theirs).len()
                ));
            }
        }
    }
    let count = |reasons: &[Escrow]| {
        log.escrowed()
            .iter()
            .filter(|e| reasons.contains(&e.reason))
            .count()
    };
    let waiting = count(&[
        Escrow::OutOfOrder,
        Escrow::PartlySigned,
        Escrow::PartlyWitnessed,
        Escrow::Delegation,
    ]);
    let forks: usize = log
        .identifiers()
        .map(|p| log.kel(p).unwrap().forks().unwrap().len())
        .sum();
    // keripy counts its likely-duplicitous escrow among the escrowed events, and its delegables
    // apart from them.
    let theirs = after["escrowed_events"].as_u64().unwrap() as usize
        + after["delegables"].as_array().map_or(0, Vec::len);
    if waiting + forks != theirs {
        out.push(format!(
            "escrow: {waiting} waiting and {forks} forks here, {theirs} in keripy"
        ));
    }
    let receipts = count(&[Escrow::Receipt, Escrow::Endorsement]);
    let theirs = after["waiting_receipts"].as_u64().unwrap() as usize;
    if receipts != theirs {
        out.push(format!(
            "receipts waiting: {receipts} here, {theirs} in keripy"
        ));
    }
    if let Some(misfits) = after["misfits"].as_array() {
        // M4: keripy keeps a set-aside copy of an event it has since taken locally, until it
        // times out. Here the local copy takes its place. Only the events not yet held count.
        let theirs = misfits
            .iter()
            .filter(|m| {
                let sn = u128::from(m["sequence_number"].as_u64().unwrap());
                !log.kel(m["identifier"].as_str().unwrap()).is_some_and(|k| {
                    k.message_at(sn)
                        .unwrap()
                        .is_some_and(|held| held.event.said() == m["said"])
                })
            })
            .count();
        let here = count(&[Escrow::Misfit]);
        if here != theirs {
            out.push(format!("misfits: {here} here, {theirs} in keripy"));
        }
    }
    out
}

/// One step as run: keripy's decision, this crate's, and where the logs then differ.
#[derive(Debug)]
struct Row {
    fixture: String,
    scenario: String,
    label: String,
    theirs: String,
    ours: String,
    differences: Vec<String>,
}

/// keripy's escrow lifetimes, as `expiry-keripy` records them, applied by the caller: the
/// crate reads no clock and leaves timeouts to [`Log::retain_escrowed`].
fn lifetime(reason: Escrow, lifetimes: &Value) -> Option<i128> {
    let key = match reason {
        Escrow::OutOfOrder => "out_of_order",
        Escrow::PartlySigned => "partially_signed",
        Escrow::PartlyWitnessed => "partially_witnessed",
        Escrow::Delegation => "partially_delegated",
        Escrow::Receipt | Escrow::Endorsement => "receipts",
        Escrow::Misfit => return None,
    };
    Some(i128::from(lifetimes[key].as_i64().unwrap()))
}

fn seconds(iso: &str) -> i128 {
    cesr::instant(iso).unwrap() / 1_000_000
}

fn run(name: &str) -> Vec<Row> {
    let f = fixture(name);
    let kever = name == "kever-keripy";
    let lifetimes = fixture("expiry-keripy")["lifetimes_seconds"].clone();
    let start = f["now"]
        .as_str()
        .or(f["first_seen"].as_str())
        .unwrap()
        .to_string();
    let mut scenarios: Vec<Value> = f["scenarios"].as_array().unwrap().clone();
    // The fixtures' recorded divergences are keripy's outcome too.
    if let Some(extra) = f.get("divergence_attached_witness_couple") {
        scenarios.push(extra.clone());
    }
    let mut rows = Vec::new();
    for scenario in &scenarios {
        let mut log = Log::new();
        let mut now = start.clone();
        log.set_time(&now).unwrap();
        for pre in scenario["owned"].as_array().into_iter().flatten() {
            log.own(pre.as_str().unwrap());
        }
        let mut before = json!({ "states": [] });
        // When each escrowed message was first held, for the caller's timeouts.
        let mut since: BTreeMap<(bool, String), String> = BTreeMap::new();
        for step in scenario["steps"].as_array().unwrap() {
            let label = step["label"].as_str().unwrap().to_string();
            let (theirs_now, ours_now) = match message_of(step) {
                Some(message) => {
                    let source = match step["origin"].as_str() {
                        Some("local") => Source::Local,
                        _ => Source::Remote,
                    };
                    let theirs_now = match kever {
                        true => theirs_kever(step),
                        false => theirs(step, &before, &message),
                    };
                    let receipt = message.event.ilk() == "rct";
                    let result = match kever {
                        true => log.process(message),
                        false => log.receive(message, source),
                    };
                    let mut ours_now = ours(&result);
                    // M1: keripy's `Kever` says only that it accepted; a recovery is accepted.
                    if kever && ours_now == "Recovered" {
                        ours_now = "Accepted".into();
                    }
                    // M2: a receipt of an event that waits joins that event here, and is
                    // reported with the event's reason; keripy holds it apart, as a receipt.
                    if receipt
                        && matches!(
                            result,
                            Ok(Outcome::Escrowed(
                                Escrow::OutOfOrder
                                    | Escrow::PartlySigned
                                    | Escrow::PartlyWitnessed
                                    | Escrow::Delegation
                            ))
                        )
                    {
                        ours_now = "Escrowed:Receipt".into();
                    }
                    (theirs_now, ours_now)
                }
                None => {
                    // A step with no message: keripy's clock moves, or a delegator records an
                    // approval, which this crate has no step for (`tests/KERI-KEL.md`, L10).
                    if let Some(at) = step["now"].as_str() {
                        now = at.to_string();
                        let at = seconds(&now);
                        log.retain_escrowed(|held| {
                            let key = (
                                held.message.event.ilk() == "rct",
                                held.message.event.said().to_string(),
                            );
                            match (lifetime(held.reason, &lifetimes), since.get(&key)) {
                                (Some(limit), Some(from)) => at - seconds(from) <= limit,
                                _ => true,
                            }
                        });
                    }
                    ("-".to_string(), "-".to_string())
                }
            };
            for held in log.escrowed() {
                let key = (
                    held.message.event.ilk() == "rct",
                    held.message.event.said().to_string(),
                );
                since.entry(key).or_insert_with(|| now.clone());
            }
            let differences = match kever {
                true => match step["keripy"]["state_json"].as_str() {
                    Some(record) => {
                        let pre = serde_json::from_str::<Value>(record).unwrap()["i"].clone();
                        let snapshot = json!({
                            "states": [{ "identifier": pre, "state_json": record, "events": [] }],
                            "escrowed_events": 0,
                            "waiting_receipts": 0,
                        });
                        differences(&snapshot, &log)
                    }
                    None => vec![],
                },
                false => differences(&step["after"], &log),
            };
            if !kever {
                before = step["after"].clone();
            }
            rows.push(Row {
                fixture: name.into(),
                scenario: scenario["name"].as_str().unwrap().into(),
                label,
                theirs: theirs_now,
                ours: ours_now,
                differences,
            });
        }
    }
    rows
}

/// A message's raw bytes as one message.
fn one(raw: &str) -> Message {
    let mut messages = Message::parse_bytes(raw.as_bytes()).unwrap();
    assert_eq!(messages.len(), 1, "one message");
    messages.remove(0)
}

fn row(
    fixture: &str,
    scenario: &str,
    label: &str,
    theirs: &str,
    ours: &str,
    differences: Vec<String>,
) -> Row {
    Row {
        fixture: fixture.into(),
        scenario: scenario.into(),
        label: label.into(),
        theirs: theirs.into(),
        ours: ours.into(),
        differences,
    }
}

// Replies: endpoint roles and locations, observations, and key state notices.

/// What waits for a signer's log, and what the replies set.
struct Replies {
    log: Log,
    endpoints: Endpoints,
    waiting: routed::Escrow,
    /// Key state notices, one per source and identifier, by the crate's rule of best available
    /// data (`tests/KERI-KEL.md`, C5).
    notices: Records,
}

impl Replies {
    fn new(now: &str) -> Self {
        let mut log = Log::new();
        log.set_time(now).unwrap();
        Self {
            log,
            endpoints: Endpoints::new(),
            waiting: routed::Escrow::new(),
            notices: Records::new(),
        }
    }

    /// A reply whose signatures check out, taken by what its route names.
    fn take(&mut self, message: &Message, authors: &[Author]) -> String {
        let route = message.event.ked["r"].as_str().unwrap_or("");
        if let Some(source) = route.strip_prefix("/ksn/") {
            let Some(author) = authors.iter().find(|a| a.pre == source) else {
                return "Refused".into();
            };
            let Ok(notice) = Notice::in_reply(&message.event) else {
                return "Refused".into();
            };
            if matches!(
                notice::compare(&notice, &self.log).unwrap(),
                Standing::Behind | Standing::Conflicts
            ) {
                return "Refused".into();
            }
            let update = Record {
                value: Some(message.event.ked["a"].clone()),
                said: message.event.said().into(),
                basis: Basis::of(author, message.event.ked["dt"].as_str().unwrap()).unwrap(),
                proof: vec![],
            };
            return match self
                .notices
                .update(source, &format!("ksn/{}", notice.pre), update)
            {
                Ok(Taken::Accepted) => "Accepted".into(),
                _ => "Refused".into(),
            };
        }
        match self.endpoints.process(message, &self.log) {
            Ok(EndpointOutcome::Accepted) => "Accepted".into(),
            // M6: keripy raises the same error for a reply that is not later than the one kept
            // and for one no signature establishes.
            Ok(EndpointOutcome::Stale(_)) | Err(_) => "Refused".into(),
            Ok(EndpointOutcome::Waits(_)) => "Waits".into(),
        }
    }

    fn offer(&mut self, message: Message) -> String {
        match self.waiting.offer(message.clone(), &self.log) {
            Ok(Checked::By(authors)) => self.take(&message, &authors),
            Ok(Checked::Waits(_)) => "Waits".into(),
            Err(_) => "Refused".into(),
        }
    }

    /// The caller's escrow pass, after each step, as keripy runs `processEscrowReply`.
    fn retry(&mut self) {
        for released in self.waiting.retry(&self.log) {
            if let routed::Released::Checked(message, authors) = released {
                self.take(&message, &authors);
            }
        }
    }

    fn differences(&self, after: &Value) -> Vec<String> {
        let mut out = differences(after, &self.log);
        let records = self.endpoints.records();
        let held = |prefix: &str| {
            records
                .all()
                .map(Result::unwrap)
                .filter(|(_, name, _)| name.starts_with(prefix))
                .count()
        };
        let list = |key: &str| after[key].as_array().cloned().unwrap_or_default();
        let roles = list("end_roles");
        for r in &roles {
            let name = format!(
                "end/{}/{}",
                r["role"].as_str().unwrap(),
                r["endpoint"].as_str().unwrap()
            );
            let here = records
                .record(r["controller"].as_str().unwrap(), &name)
                .unwrap()
                .map(|record| record.value.is_some());
            if here != r["allowed"].as_bool() {
                out.push(format!("{name}: {here:?} here, {} in keripy", r["allowed"]));
            }
        }
        if held("end/") != roles.len() {
            out.push(format!(
                "end roles: {} here, {} in keripy",
                held("end/"),
                roles.len()
            ));
        }
        let locations = list("locations");
        for l in &locations {
            let name = format!("loc/{}", l["scheme"].as_str().unwrap());
            let here = records
                .value(l["endpoint"].as_str().unwrap(), &name)
                .unwrap();
            if here.as_ref() != Some(&l["url"]) {
                out.push(format!("{name}: {here:?} here, {} in keripy", l["url"]));
            }
        }
        let kept = records
            .all()
            .map(Result::unwrap)
            .filter(|(_, name, r)| name.starts_with("loc/") && r.value.is_some())
            .count();
        if kept != locations.len() {
            out.push(format!(
                "locations: {kept} here, {} in keripy",
                locations.len()
            ));
        }
        let observations = list("observations");
        for o in &observations {
            let name = format!(
                "watch/{}/{}",
                o["watcher"].as_str().unwrap(),
                o["observed"].as_str().unwrap()
            );
            let here = records
                .record(o["controller"].as_str().unwrap(), &name)
                .unwrap()
                .map(|record| record.value.is_some());
            if here != o["enabled"].as_bool() {
                out.push(format!("{name}: {here:?} here, {} in keripy", o["enabled"]));
            }
        }
        if held("watch/") != observations.len() {
            out.push(format!(
                "observations: {} here, {} in keripy",
                held("watch/"),
                observations.len()
            ));
        }
        let notices = list("key_state_notices");
        for n in &notices {
            let theirs: Value = serde_json::from_str(n["state_json"].as_str().unwrap()).unwrap();
            let name = format!("ksn/{}", n["identifier"].as_str().unwrap());
            let here = self
                .notices
                .value(n["source"].as_str().unwrap(), &name)
                .unwrap();
            if here.as_ref() != Some(&theirs) {
                out.push(format!("{name} from {}: another notice here", n["source"]));
            }
        }
        if self.notices.all().count() != notices.len() {
            out.push(format!(
                "notices: {} here, {} in keripy",
                self.notices.all().count(),
                notices.len()
            ));
        }
        let waiting = after["escrowed_replies"].as_u64().unwrap_or(0) as usize;
        if self.waiting.len() != waiting {
            out.push(format!(
                "replies waiting: {} here, {waiting} in keripy",
                self.waiting.len()
            ));
        }
        out
    }
}

fn run_replies(name: &str) -> Vec<Row> {
    let f = fixture(name);
    let now = f["now"].as_str().unwrap();
    let mut scenarios = f["scenarios"].as_array().unwrap().clone();
    if let Some(extra) = f.get("divergence_older_notice") {
        scenarios.push(extra.clone());
    }
    let mut rows = Vec::new();
    for scenario in &scenarios {
        let mut replies = Replies::new(now);
        let mut before = json!({ "states": [] });
        for step in scenario["steps"].as_array().unwrap() {
            let message = message_of(step).unwrap();
            let raised = step["keripy"]["raised"].as_str();
            let (theirs_now, ours_now) = if message.event.ilk() == "rpy" {
                let grew = step["after"]["escrowed_replies"].as_u64().unwrap_or(0)
                    > before["escrowed_replies"].as_u64().unwrap_or(0);
                let theirs_now = match raised {
                    None => "Accepted",
                    Some("UnverifiedReplyError") if grew => "Waits",
                    Some(_) => "Refused",
                };
                (theirs_now.to_string(), replies.offer(message))
            } else {
                let theirs_now = theirs(step, &before, &message);
                (
                    theirs_now,
                    ours(&replies.log.receive(message, Source::Remote)),
                )
            };
            replies.retry();
            rows.push(row(
                name,
                scenario["name"].as_str().unwrap(),
                step["label"].as_str().unwrap(),
                &theirs_now,
                &ours_now,
                replies.differences(&step["after"]),
            ));
            before = step["after"].clone();
        }
    }
    rows
}

// Adjudication: how each watcher's report stands against the local log.

fn run_adjudication() -> Vec<Row> {
    let f = fixture("adjudication-keripy");
    // The local log at the state keripy calls `even`: the inception and first interaction of
    // `queries-keripy`'s `log_replays`, which are the events keripy derived the states from.
    let q = fixture("queries-keripy");
    let mut log = Log::new();
    for step in &q["scenarios"][0]["steps"].as_array().unwrap()[..2] {
        log.receive(message_of(step).unwrap(), Source::Remote)
            .unwrap();
    }
    let local: Value =
        serde_json::from_str(f["states"][f["local"].as_str().unwrap()].as_str().unwrap()).unwrap();
    assert_eq!(
        log.kel(local["i"].as_str().unwrap())
            .unwrap()
            .state()
            .unwrap()
            .said,
        local["d"].as_str().unwrap()
    );
    let mut rows = Vec::new();
    for case in f["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let k = &case["keripy"];
        let named = k["named"].as_array().cloned().unwrap_or_default();
        if named.is_empty() {
            // keripy names no watcher: its decision is about the set (C6).
            let theirs_now = match (k["raised"].as_str(), k["kind"].as_str()) {
                (Some(raised), _) => format!("Refused({raised})"),
                (None, Some(kind)) => kind.to_string(),
                (None, None) => "no cue".to_string(),
            };
            rows.push(row(
                "adjudication-keripy",
                name,
                "cue",
                &theirs_now,
                "-",
                vec![],
            ));
            continue;
        }
        for n in named {
            let (watcher, theirs_now) = (n[0].as_str().unwrap(), n[1].as_str().unwrap());
            let report = case["reports"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["watcher"] == watcher)
                .unwrap();
            let state: Value = serde_json::from_str(
                f["states"][report["state"].as_str().unwrap()]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
            let notice = Notice::from_sad(state.as_object().unwrap()).unwrap();
            let ours_now = match notice::compare(&notice, &log).unwrap() {
                Standing::Same => "even",
                Standing::Behind => "behind",
                Standing::Ahead => "ahead",
                Standing::Conflicts => "duplicitous",
            };
            let mut differences = vec![];
            if (u128::from(n[2].as_u64().unwrap()), n[3].as_str().unwrap())
                != (notice.sn, notice.said.as_str())
            {
                differences.push("another event named".to_string());
            }
            rows.push(row(
                "adjudication-keripy",
                name,
                &watcher[..8],
                theirs_now,
                ours_now,
                differences,
            ));
        }
    }
    rows
}

// Queries: a watcher's answers.

/// The SAIDs of the events in a stream, in order.
fn saids(stream: &[u8]) -> Vec<String> {
    Message::parse_bytes(stream)
        .unwrap()
        .iter()
        .map(|m| m.event.said().to_string())
        .collect()
}

fn run_queries() -> Vec<Row> {
    let name = "queries-keripy";
    let f = fixture(name);
    let now = f["now"].as_str().unwrap();
    let mut rows = Vec::new();
    for scenario in f["scenarios"].as_array().unwrap() {
        let mut watcher = Watcher::with_key(Signer::from_seed(&[7; 32], false)).unwrap();
        watcher.log.set_time(now).unwrap();
        let (mut endpoints, mut mailbox) = (Endpoints::new(), Mailbox::new());
        let mut before = json!({ "states": [] });
        for step in scenario["steps"].as_array().unwrap() {
            let message = message_of(step).unwrap();
            let k = &step["keripy"];
            let (theirs_now, ours_now, mut differences) = if message.event.ilk() == "qry" {
                let theirs_now = match k["raised"].as_str() {
                    None => "Answered".to_string(),
                    Some("QueryNotFoundError") => "Escrowed:Query".to_string(),
                    Some(_) => "Refused".to_string(),
                };
                let request = http::put(step["raw"].as_str().unwrap().as_bytes(), "/");
                let response =
                    http::watcher(&mut watcher, &mut endpoints, &mut mailbox, &request, now);
                let ours_now = match response.status {
                    200 if !response.body.is_empty() => "Answered".to_string(),
                    204 | 200 => "Held".to_string(),
                    // M10: keripy refuses with an error, the crate with an HTTP status.
                    404 if theirs_now == "Refused" => "Refused".to_string(),
                    status => format!("Refused({status})"),
                };
                let mut differences = vec![];
                for answer in k["answers"].as_array().into_iter().flatten() {
                    match answer["kind"].as_str().unwrap() {
                        "replay" => {
                            let theirs: Vec<String> = answer["messages_hex"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .flat_map(|h| {
                                    let h = h.as_str().unwrap();
                                    let bytes: Vec<u8> = (0..h.len())
                                        .step_by(2)
                                        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                                        .collect();
                                    saids(&bytes)
                                })
                                .collect();
                            let here = saids(&response.body);
                            if here != theirs {
                                differences.push(format!(
                                    "replay: {} events here, {} in keripy{}",
                                    here.len(),
                                    theirs.len(),
                                    if theirs.starts_with(&here) || here.starts_with(&theirs) {
                                        ", one the start of the other"
                                    } else if theirs.ends_with(&here) {
                                        ", the end of keripy's"
                                    } else {
                                        ""
                                    }
                                ));
                            }
                        }
                        "key_state" => {
                            let theirs: Value =
                                serde_json::from_str(answer["state_json"].as_str().unwrap())
                                    .unwrap();
                            let theirs = Notice::from_sad(theirs.as_object().unwrap()).unwrap();
                            let here = Message::parse_bytes(&response.body)
                                .ok()
                                .and_then(|m| m.first().map(|m| Notice::in_reply(&m.event)));
                            match here {
                                Some(Ok(here))
                                    if Notice {
                                        dt: theirs.dt.clone(),
                                        ..here.clone()
                                    } == theirs => {}
                                _ => differences.push("key state: another state here".into()),
                            }
                        }
                        _ => {}
                    }
                }
                (theirs_now, ours_now, differences)
            } else {
                let theirs_now = theirs(step, &before, &message);
                let pre = message.event.pre().to_string();
                let ours_now = ours(&watcher.log.receive(message, Source::Remote));
                mailbox.answer(&watcher.log, &pre, now).unwrap();
                (theirs_now, ours_now, vec![])
            };
            differences.extend(differences_without_queries(&step["after"], &watcher.log));
            let answered = step["after"]["answered"].as_array().map_or(0, Vec::len);
            if answered > 0 {
                differences.push(format!("keripy answers {answered} waiting queries"));
            }
            rows.push(row(
                name,
                scenario["name"].as_str().unwrap(),
                step["label"].as_str().unwrap(),
                &theirs_now,
                &ours_now,
                differences,
            ));
            before = step["after"].clone();
        }
    }
    rows
}

/// The log's differences, and how many queries wait: none here (C7).
fn differences_without_queries(after: &Value, log: &Log) -> Vec<String> {
    let mut out = differences(after, log);
    let waiting = after["escrowed_queries"].as_u64().unwrap_or(0);
    if waiting > 0 {
        out.push(format!("queries waiting: 0 here, {waiting} in keripy"));
    }
    out
}

// Exchanges.

fn run_exchanges() -> Vec<Row> {
    let name = "exchanger-keripy";
    let f = fixture(name);
    let mut rows = Vec::new();
    for scenario in f["scenarios"].as_array().unwrap() {
        let mut log = Log::new();
        log.set_time(f["start"].as_str().unwrap()).unwrap();
        let mut exchanges = Exchanges::new();
        let mut waiting = routed::Escrow::new();
        let mut saved: Vec<String> = vec![];
        let save =
            |message: &Message, log: &Log, exchanges: &mut Exchanges, saved: &mut Vec<String>| {
                match exchanges.accept(message, log) {
                    Ok(_) => {
                        if !saved.contains(&message.event.said().to_string()) {
                            saved.push(message.event.said().to_string());
                        }
                        "Saved".to_string()
                    }
                    Err(_) => "Refused".to_string(),
                }
            };
        let mut before_saved: Vec<String> = vec![];
        for step in scenario["steps"].as_array().unwrap() {
            let kind = step["kind"].as_str().unwrap();
            let raw = step["message"].as_str().unwrap_or("");
            let theirs_saved = texts(&step["saved"]);
            let theirs_escrowed = texts(&step["escrowed"]);
            let (theirs_now, ours_now) = match kind {
                "event" => {
                    let result = log.receive(one(raw), Source::Remote);
                    ("Accepted".to_string(), ours(&result))
                }
                "exchange" => {
                    let said = step["saved"]
                        .as_array()
                        .into_iter()
                        .chain(step["escrowed"].as_array())
                        .flatten()
                        .chain(step["handled"].as_array().into_iter().flatten())
                        .find(|s| raw.contains(s.as_str().unwrap()))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let theirs_now = if theirs_saved.contains(&said)
                        && !before_saved.contains(&said)
                        || step["handled"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|h| h == &said)
                    {
                        "Saved"
                    } else if theirs_escrowed.contains(&said) {
                        "Waits"
                    } else {
                        "Refused"
                    };
                    // C8: the crate does not read keripy's ESSR exchange, whose attributes are
                    // the digest of payloads in a `-Z` group.
                    let ours_now = match Message::parse_bytes(raw.as_bytes()) {
                        Ok(mut messages) if messages.len() == 1 => {
                            let message = messages.remove(0);
                            match waiting.offer(message.clone(), &log) {
                                Ok(Checked::By(_)) => {
                                    save(&message, &log, &mut exchanges, &mut saved)
                                }
                                Ok(Checked::Waits(_)) => "Waits".to_string(),
                                Err(_) => "Refused".to_string(),
                            }
                        }
                        _ => "Refused".to_string(),
                    };
                    (theirs_now.to_string(), ours_now)
                }
                _ => {
                    for released in waiting.retry(&log) {
                        if let routed::Released::Checked(message, _) = released {
                            save(&message, &log, &mut exchanges, &mut saved);
                        }
                    }
                    ("-".to_string(), "-".to_string())
                }
            };
            let mut differences = vec![];
            let mut here = saved.clone();
            here.sort();
            if here != theirs_saved {
                differences.push(format!("saved: {here:?} here, {theirs_saved:?} in keripy"));
            }
            let mut here: Vec<String> = waiting
                .waiting()
                .map(|m| m.event.said().to_string())
                .collect();
            here.sort();
            if here != theirs_escrowed {
                differences.push(format!(
                    "waiting: {here:?} here, {theirs_escrowed:?} in keripy"
                ));
            }
            rows.push(row(
                name,
                scenario["name"].as_str().unwrap(),
                step["name"].as_str().unwrap(),
                &theirs_now,
                &ours_now,
                differences,
            ));
            before_saved = theirs_saved;
        }
    }
    rows
}

// Registries.

/// The registry and credential states and the events held, as keripy's snapshot gives them.
fn tel_differences(
    step: &Value,
    labels: &BTreeMap<String, String>,
    registries: &Registries,
) -> Vec<String> {
    let mut out = vec![];
    for (label, theirs) in step["registries"].as_object().into_iter().flatten() {
        let id = labels.get(label).cloned().unwrap_or_else(|| label.clone());
        let Some(held) = registries.registry(&id).unwrap() else {
            out.push(format!("registry {label}: not held here"));
            continue;
        };
        let latest = held.management().unwrap().last().unwrap().event.clone();
        let here = (
            hex(latest.ked["s"].as_str().unwrap()),
            latest.said().to_string(),
            held.backers().to_vec(),
            u128::from(held.threshold()),
        );
        let there = (
            hex(theirs["s"].as_str().unwrap()),
            theirs["d"].as_str().unwrap().to_string(),
            texts(&theirs["b"]),
            hex(theirs["bt"].as_str().unwrap()),
        );
        if here != there {
            out.push(format!(
                "registry {label}: {here:?} here, {there:?} in keripy"
            ));
        }
    }
    for (credential, theirs) in step["credentials"].as_object().into_iter().flatten() {
        let here = registries
            .identifiers()
            .filter_map(|r| registries.registry(&r.unwrap()).unwrap())
            .find_map(|r| {
                r.history(credential)
                    .unwrap()
                    .last()
                    .map(|(e, at)| (e.said().to_string(), *at))
            });
        let there = (!theirs.is_null()).then(|| {
            (
                theirs["d"].as_str().unwrap().to_string(),
                u128::from(theirs["a"]["s"].as_u64().unwrap()),
            )
        });
        if here != there {
            out.push(format!(
                "credential {}: {here:?} here, {there:?} in keripy",
                &credential[..8]
            ));
        }
    }
    for (id, theirs) in step["logged"].as_object().into_iter().flatten() {
        let mut here: Vec<String> = registries
            .registry(id)
            .unwrap()
            .map(|r| {
                r.management()
                    .unwrap()
                    .iter()
                    .map(|m| m.event.said().to_string())
                    .collect()
            })
            .unwrap_or_default();
        for r in registries
            .identifiers()
            .filter_map(|r| registries.registry(&r.unwrap()).unwrap())
        {
            here.extend(
                r.history(id)
                    .unwrap()
                    .iter()
                    .map(|(e, _)| e.said().to_string()),
            );
        }
        here.sort();
        let mut there = texts(theirs);
        there.sort();
        if here != there {
            out.push(format!(
                "logged {}: {} here, {} in keripy",
                &id[..8],
                here.len(),
                there.len()
            ));
        }
    }
    let escrowed = |waits: &[Wait]| {
        let mut saids: Vec<String> = registries
            .escrowed()
            .filter(|(w, _)| waits.contains(w))
            .map(|(_, m)| m.event.said().to_string())
            .collect();
        saids.sort();
        saids
    };
    for (key, waits) in [
        ("out_of_order", &[Wait::Prior, Wait::Registry][..]),
        ("anchorless", &[Wait::Anchor][..]),
        ("unsigned", &[Wait::Backers][..]),
    ] {
        if let Some(theirs) = step.get(key) {
            // M9: keripy leaves an escrowed copy of an event it has since accepted until its
            // escrow pass drops it. Only the events not held count.
            let mut there: Vec<String> = texts(theirs)
                .into_iter()
                .filter(|said| !step_logged(step, said))
                .collect();
            there.sort();
            let here = escrowed(waits);
            if here != there {
                out.push(format!(
                    "{key}: {} here, {} in keripy",
                    here.len(),
                    there.len()
                ));
            }
        }
    }
    out
}

fn tel_outcome(result: &openkeri::Result<TelOutcome>) -> String {
    match result {
        Ok(TelOutcome::Accepted) => "Accepted".into(),
        // M5: keripy raises one error for an event before its registry and one before the event
        // it follows.
        Ok(TelOutcome::Waits(Wait::Registry)) => "Waits:Prior".into(),
        Ok(TelOutcome::Waits(w)) => format!("Waits:{w:?}"),
        Err(_) => "Refused".into(),
    }
}

fn keripy_tel_outcome(outcome: &str) -> String {
    match outcome {
        "Accepted" => "Accepted",
        "MissingAnchorError" => "Waits:Anchor",
        "MissingWitnessSignatureError" => "Waits:Backers",
        "OutOfOrderError" => "Waits:Prior",
        // keripy's `Tevery` keeps no likely-duplicitous escrow: the event is dropped.
        "LikelyDuplicitousError" => "Duplicitous",
        _ => "Refused",
    }
    .into()
}

fn run_tel(name: &str) -> Vec<Row> {
    let f = fixture(name);
    let tever = name == "tever-keripy";
    let mut rows = Vec::new();
    for scenario in f["scenarios"].as_array().unwrap() {
        let mut log = Log::new();
        log.set_time(f["now"].as_str().unwrap()).unwrap();
        let mut registries = Registries::new();
        let mut labels: BTreeMap<String, String> = BTreeMap::new();
        let mut before = json!({});
        for step in scenario["steps"].as_array().unwrap() {
            let raw = step["message"].as_str().unwrap_or("");
            let (theirs_now, ours_now) = match step["kind"].as_str().unwrap() {
                "event" => {
                    let result = log.receive(one(raw), Source::Remote);
                    registries.retry(&log);
                    ("Accepted".to_string(), ours(&result))
                }
                "tel" => {
                    let message = one(raw);
                    // M7: an event held already is a duplicate. The crate's registries take it
                    // again with no change, and keripy's `Tever` takes it again; keripy's `Tevery`
                    // raises that it is likely duplicitous. Another event in a held place is
                    // refused: `Tevery` keeps no escrow of likely duplicitous events.
                    let said = message.event.said().to_string();
                    let held = registries.identifiers().any(|r| {
                        registries.registry(&r.unwrap()).unwrap().is_some_and(|r| {
                            r.management()
                                .unwrap()
                                .iter()
                                .any(|m| m.event.said() == said)
                                || r.history(message.event.pre())
                                    .unwrap()
                                    .iter()
                                    .any(|(e, _)| e.said() == said)
                        })
                    });
                    let logged_before = step_logged(&before, &said);
                    if let Some(label) = step["registry"].as_str() {
                        if message.event.ilk() == "vcp" {
                            labels
                                .entry(label.into())
                                .or_insert(message.event.pre().into());
                        }
                    }
                    let result = if tever {
                        // keripy's `Tever` holds nothing back: what does not hold now is gone.
                        let mut probe = registries.clone();
                        let result = probe.receive(message, &log);
                        if matches!(result, Ok(TelOutcome::Accepted)) {
                            registries = probe;
                        }
                        result
                    } else {
                        registries.receive(message, &log)
                    };
                    let mut theirs_now = keripy_tel_outcome(step["outcome"].as_str().unwrap());
                    if theirs_now == "Duplicitous" || (theirs_now == "Accepted" && logged_before) {
                        theirs_now = if logged_before {
                            "Duplicate"
                        } else {
                            "Refused"
                        }
                        .into();
                    }
                    let mut ours_now = tel_outcome(&result);
                    if held && ours_now == "Accepted" {
                        ours_now = "Duplicate".into();
                    }
                    (theirs_now, ours_now)
                }
                "query" => {
                    // M8: keripy answers a query for a registry it does not hold with nothing;
                    // the crate's observer answers 404.
                    let mut theirs_now = keripy_tel_outcome(step["outcome"].as_str().unwrap());
                    if theirs_now == "Accepted" && step["cues"].as_array().is_none_or(Vec::is_empty)
                    {
                        theirs_now = "Nothing".into();
                    }
                    let mut ours_now = tel_query(raw, step, &registries);
                    if ours_now == "Refused(404)" {
                        ours_now = "Nothing".into();
                    }
                    (theirs_now, ours_now)
                }
                _ => {
                    registries.retry(&log);
                    ("-".to_string(), "-".to_string())
                }
            };
            let mut differences = tel_differences(step, &labels, &registries);
            if step["kind"] == "query" {
                differences.extend(tel_answer_differences(raw, step, &registries, &log));
            }
            rows.push(row(
                name,
                scenario["name"].as_str().unwrap(),
                step["name"].as_str().unwrap(),
                &theirs_now,
                &ours_now,
                differences,
            ));
            before = step.clone();
        }
    }
    rows
}

/// Whether keripy held an event with this SAID in a step's snapshot.
fn step_logged(step: &Value, said: &str) -> bool {
    step["logged"].as_object().is_some_and(|logged| {
        logged
            .values()
            .any(|saids| texts(saids).iter().any(|s| s == said))
    })
}

/// A registry query answered as the crate's observer answers it: `tels` with the replay of the
/// registry's events, `tsn` with the states of the registry and the credential.
fn tel_query(raw: &str, _step: &Value, registries: &Registries) -> String {
    let message = one(raw);
    let q = &message.event.ked["q"];
    let registry = q["ri"].as_str().unwrap_or("");
    match message.event.ked["r"]
        .as_str()
        .unwrap_or("")
        .trim_start_matches('/')
    {
        "tels" | "tsn" if registries.registry(registry).unwrap().is_none() => "Refused(404)".into(),
        "tels" | "tsn" => "Accepted".into(),
        _ => "Refused".into(),
    }
}

fn tel_answer_differences(
    raw: &str,
    step: &Value,
    registries: &Registries,
    log: &Log,
) -> Vec<String> {
    let message = one(raw);
    let q = &message.event.ked["q"];
    let registry = q["ri"].as_str().unwrap_or("");
    let credential = q["i"].as_str().filter(|i| !i.is_empty());
    let mut out = vec![];
    for cue in step["cues"].as_array().into_iter().flatten() {
        match cue["kin"].as_str().unwrap() {
            "replay" => {
                let theirs: Vec<String> = cue["msgs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .flat_map(|m| saids(m.as_str().unwrap().as_bytes()))
                    .collect();
                let here: Vec<String> = registries
                    .replay(registry, credential, log)
                    .unwrap()
                    .iter()
                    .map(|m| m.event.said().to_string())
                    .collect();
                if here != theirs {
                    out.push(format!("replay: {here:?} here, {theirs:?} in keripy"));
                }
            }
            "reply" => {
                let data = &cue["data"];
                let held = registries.registry(registry).unwrap();
                let here = match cue["route"].as_str().unwrap() {
                    "/tsn/registry" => held
                        .and_then(|r| {
                            RegistryState::of(&r, "2021-01-01T00:00:00.000000+00:00").ok()
                        })
                        .map(|s| (s.sn, s.said)),
                    _ => held
                        .and_then(|r| {
                            CredentialState::of(&r, data["i"].as_str().unwrap(), log).unwrap()
                        })
                        .map(|s| (s.sn, s.said)),
                };
                let there = Some((
                    hex(data["s"].as_str().unwrap()),
                    data["d"].as_str().unwrap().to_string(),
                ));
                if here != there {
                    out.push(format!(
                        "{}: {here:?} here, {there:?} in keripy",
                        cue["route"]
                    ));
                }
            }
            _ => {}
        }
    }
    out
}

/// A step where this crate does not give keripy's decision or keripy's snapshot: the fixture
/// and scenario, the step, the row of `tests/KERI-KEL.md` that explains it, this crate's
/// outcome there and the differences from keripy's snapshot it then shows.
type Explained = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
);

/// Every step where the crate and keripy differ, with the rule in `tests/KERI-KEL.md` that
/// explains it, the crate's outcome and the differences found. A rule starting `B` is keripy
/// behaviour the specification does not require; one starting `C` is a part the crate does not
/// model. The test fails if any of these changes.
#[rustfmt::skip]
const EXPLAINED: &[Explained] = &[
    ("adjudication-keripy/no_reports", "cue", "C4", "-", &[]), // keripy: keyStateConsistent
    ("adjudication-keripy/too_few_ahead", "cue", "C4", "-", &[]), // keripy: no cue
    ("adjudication-keripy/zero_threshold", "cue", "C4", "-", &[]), // keripy: no cue
    ("adjudication-keripy/ahead_hides_behind", "cue", "C4", "-", &[]), // keripy: no cue
    ("adjudication-keripy/threshold_above_the_watchers", "cue", "C4", "-", &[]), // keripy: Refused(ValueError)
    ("exchanger-keripy/signatures_arrive_apart", "first_signature", "C6", "Refused", &["waiting: [] here, [\"EJQiMpNIjPbUovLWJY28ivpdCpHrM26U28C8kwrDeK-o\"] in keripy"]), // keripy: Waits
    ("exchanger-keripy/signatures_arrive_apart", "second_signature", "C6", "Refused", &["waiting: [] here, [\"EJQiMpNIjPbUovLWJY28ivpdCpHrM26U28C8kwrDeK-o\"] in keripy"]), // keripy: Waits
    ("exchanger-keripy/signatures_arrive_apart", "both_held", "C6", "-", &["saved: [] here, [\"EJQiMpNIjPbUovLWJY28ivpdCpHrM26U28C8kwrDeK-o\"] in keripy"]), // keripy: -
    ("exchanger-keripy/escrow_runs_out", "first_signature", "C6", "Refused", &["waiting: [] here, [\"EPH4cY3ozgmbawAsV3d-J9cbzJ5SVQBfGkCg_EMZLljZ\"] in keripy"]), // keripy: Waits
    ("exchanger-keripy/escrow_runs_out", "ten_seconds_later", "C6", "-", &["waiting: [] here, [\"EPH4cY3ozgmbawAsV3d-J9cbzJ5SVQBfGkCg_EMZLljZ\"] in keripy"]), // keripy: -
    ("exchanger-keripy/escrow_runs_out", "second_signature", "C6", "Refused", &["waiting: [] here, [\"EPH4cY3ozgmbawAsV3d-J9cbzJ5SVQBfGkCg_EMZLljZ\"] in keripy"]), // keripy: Waits
    ("exchanger-keripy/escrow_runs_out", "only_the_second_is_held", "C6", "-", &["saved: [] here, [\"EPH4cY3ozgmbawAsV3d-J9cbzJ5SVQBfGkCg_EMZLljZ\"] in keripy"]), // keripy: -
    ("exchanger-keripy/signatures_that_do_not_count", "signature_of_other_bytes", "B12", "Refused", &["waiting: [] here, [\"EEluW4kHOFOleysj9mEmEtk-4scs0-awx1EOv7wq2xEM\"] in keripy"]), // keripy: Waits
    ("exchanger-keripy/signatures_that_do_not_count", "own_key", "B12", "Saved", &["waiting: [] here, [\"EEluW4kHOFOleysj9mEmEtk-4scs0-awx1EOv7wq2xEM\"] in keripy"]), // keripy: Saved
    ("exchanger-keripy/signatures_that_do_not_count", "another_key", "B12", "Refused", &["waiting: [] here, [\"EEluW4kHOFOleysj9mEmEtk-4scs0-awx1EOv7wq2xEM\"] in keripy"]), // keripy: Refused
    ("exchanger-keripy/signatures_that_do_not_count", "own_key_over_other_bytes", "B12", "Refused", &["waiting: [] here, [\"EEluW4kHOFOleysj9mEmEtk-4scs0-awx1EOv7wq2xEM\"] in keripy"]), // keripy: Refused
    ("exchanger-keripy/handler_refuses", "refused", "C7", "Saved", &["saved: [\"EKhUZ56Ksb1AuKpUJ-2yRdRUT4aQQneQZgbhcpXQQLPL\"] here, [] in keripy"]), // keripy: Refused
    ("exchanger-keripy/handler_refuses", "first_signature", "C7", "Refused", &["saved: [\"EKhUZ56Ksb1AuKpUJ-2yRdRUT4aQQneQZgbhcpXQQLPL\"] here, [] in keripy", "waiting: [] here, [\"ED_q0M2dWOOX0k0voi29V-HgHRkizcQOHrpzt58TyBAq\"] in keripy"]), // keripy: Waits
    ("exchanger-keripy/handler_refuses", "second_signature", "C7", "Refused", &["saved: [\"EKhUZ56Ksb1AuKpUJ-2yRdRUT4aQQneQZgbhcpXQQLPL\"] here, [] in keripy", "waiting: [] here, [\"ED_q0M2dWOOX0k0voi29V-HgHRkizcQOHrpzt58TyBAq\"] in keripy"]), // keripy: Waits
    ("exchanger-keripy/handler_refuses", "both_held", "C7", "-", &["saved: [\"EKhUZ56Ksb1AuKpUJ-2yRdRUT4aQQneQZgbhcpXQQLPL\"] here, [] in keripy"]), // keripy: -
    ("exchanger-keripy/single_signer", "message_again", "B22", "Refused", &[]), // keripy: Saved
    ("exchanger-keripy/essr_payloads", "one_payload", "C8", "Refused", &["saved: [] here, [\"EGwDV9l6Ju9WNyi0HVPn36I6RPPln4U9Y6Xdo4qw7Wfh\"] in keripy"]), // keripy: Saved
    ("exchanger-keripy/essr_payloads", "two_payloads", "C8", "Refused", &["saved: [] here, [\"EByR30cIcjU1iW1I5f1gGMH668IciDoQ5FcjiFgPrT5q\", \"EGwDV9l6Ju9WNyi0HVPn36I6RPPln4U9Y6Xdo4qw7Wfh\"] in keripy"]), // keripy: Saved
    ("exchanger-keripy/essr_payloads", "other_payloads", "C8", "Refused", &["saved: [] here, [\"EByR30cIcjU1iW1I5f1gGMH668IciDoQ5FcjiFgPrT5q\", \"EGwDV9l6Ju9WNyi0HVPn36I6RPPln4U9Y6Xdo4qw7Wfh\"] in keripy"]), // keripy: Refused
    ("exchanger-keripy/essr_payloads", "no_payloads", "C8", "Refused", &["saved: [] here, [\"EByR30cIcjU1iW1I5f1gGMH668IciDoQ5FcjiFgPrT5q\", \"EGwDV9l6Ju9WNyi0HVPn36I6RPPln4U9Y6Xdo4qw7Wfh\"] in keripy"]), // keripy: Refused
    ("exchanger-keripy/essr_payloads", "before_the_log", "C8", "Refused", &["saved: [] here, [\"EByR30cIcjU1iW1I5f1gGMH668IciDoQ5FcjiFgPrT5q\", \"EGwDV9l6Ju9WNyi0HVPn36I6RPPln4U9Y6Xdo4qw7Wfh\"] in keripy", "waiting: [] here, [\"EHg5a-QvalWilybXwKIUvPlH8TymZawwMTW4C1OmxKAH\"] in keripy"]), // keripy: Waits
    ("exchanger-keripy/essr_payloads", "late_inception", "C8", "Accepted", &["saved: [] here, [\"EByR30cIcjU1iW1I5f1gGMH668IciDoQ5FcjiFgPrT5q\", \"EGwDV9l6Ju9WNyi0HVPn36I6RPPln4U9Y6Xdo4qw7Wfh\"] in keripy", "waiting: [] here, [\"EHg5a-QvalWilybXwKIUvPlH8TymZawwMTW4C1OmxKAH\"] in keripy"]), // keripy: Accepted
    ("exchanger-keripy/essr_payloads", "log_held", "C8", "-", &["saved: [] here, [\"EByR30cIcjU1iW1I5f1gGMH668IciDoQ5FcjiFgPrT5q\", \"EGwDV9l6Ju9WNyi0HVPn36I6RPPln4U9Y6Xdo4qw7Wfh\", \"EHg5a-QvalWilybXwKIUvPlH8TymZawwMTW4C1OmxKAH\"] in keripy"]), // keripy: -
    ("kever-keripy/witnessed", "rotation_adding_a_current_witness", "B1", "Accepted", &[]), // keripy: Refused
    ("recovery-keripy/recovery_supersedes_interactions", "superseded_interaction_again", "B2", "Refused", &["escrow: 0 waiting and 0 forks here, 1 in keripy"]), // keripy: Duplicitous
    ("recovery-keripy/recovery_keeps_the_witnesses", "recovery_rotation", "B3", "Refused", &["EHEkXjbN: state d k n ee", "EHEkXjbN@1: another event here", "EHEkXjbN: 0 superseded here, 1 in keripy"]), // keripy: Recovered
    ("delegation-keripy/wrong_source_is_repaired", "delegated_inception_naming_the_wrong_event", "B4", "Refused", &["EHAUHFDP: held by keripy, not here"]), // keripy: Accepted
    ("delegation-keripy/delegated_rotation_of_an_undelegated_identifier", "delegated_rotation", "B5", "Refused", &["EFoK035O: state sn d k n ee", "EFoK035O: 1 events here, 2 in keripy", "EFoK035O@1: another event here"]), // keripy: Accepted
    ("delegated-recovery-keripy/later_delegating_event_supersedes", "second_delegated_rotation", "B6", "Refused", &["EMPoDKyF: state d k n", "EMPoDKyF@1: another event here", "EMPoDKyF: 0 superseded here, 1 in keripy"]), // keripy: Recovered
    ("delegated-recovery-keripy/later_delegating_event_supersedes", "first_delegated_rotation_again", "B6", "Duplicate", &["EMPoDKyF: state d k n", "EMPoDKyF@1: another event here", "EMPoDKyF: 0 superseded here, 1 in keripy", "escrow: 0 waiting and 0 forks here, 1 in keripy"]), // keripy: Escrowed:PartlySigned
    ("delegated-recovery-keripy/superseding_rotation_found_by_escrow", "second_delegated_rotation_without_source", "B6", "Refused", &["EIwwqPML: state d k n", "EIwwqPML@1: another event here", "EIwwqPML: 0 superseded here, 1 in keripy"]), // keripy: Recovered
    ("delegated-recovery-keripy/same_delegating_event_does_not_supersede", "first_delegated_rotation_again", "B7", "Duplicate", &["escrow: 0 waiting and 0 forks here, 1 in keripy"]), // keripy: Escrowed:PartlySigned
    ("delegated-recovery-keripy/earlier_interaction_is_not_superseded", "superseding_delegated_rotation", "B8", "Recovered", &["EJAmDDM3: state sn d k n ee", "EJAmDDM3: 2 events here, 3 in keripy", "EJAmDDM3@1: another event here", "EJAmDDM3@2: another event here"]), // keripy: Escrowed:Delegation
    ("local-keripy/an_owned_log_runs_ahead_of_its_witnesses", "inception", "B9", "Escrowed:PartlyWitnessed", &["EC1KzDWX: held by keripy, not here", "escrow: 1 waiting and 0 forks here, 0 in keripy"]), // keripy: Accepted
    ("local-keripy/an_owned_log_runs_ahead_of_its_witnesses", "inception_first_witness", "B9", "Escrowed:Receipt", &["EC1KzDWX: held by keripy, not here", "escrow: 1 waiting and 0 forks here, 0 in keripy"]), // keripy: Receipted
    ("local-keripy/an_owned_log_runs_ahead_of_its_witnesses", "inception_second_witness", "B9", "Accepted", &[]), // keripy: Receipted
    ("local-keripy/an_owned_log_runs_ahead_of_its_witnesses", "rotation", "B9", "Escrowed:PartlyWitnessed", &["EC1KzDWX: state sn d k n b ee", "EC1KzDWX: 1 events here, 2 in keripy", "EC1KzDWX@1: another event here", "escrow: 1 waiting and 0 forks here, 0 in keripy"]), // keripy: Accepted
    ("local-keripy/an_owned_log_runs_ahead_of_its_witnesses", "interaction", "B9", "Escrowed:OutOfOrder", &["EC1KzDWX: state sn d k n b ee", "EC1KzDWX: 1 events here, 3 in keripy", "EC1KzDWX@1: another event here", "EC1KzDWX@2: another event here", "escrow: 2 waiting and 0 forks here, 0 in keripy"]), // keripy: Accepted
    ("local-keripy/an_owned_log_runs_ahead_of_its_witnesses", "rotation_witnesses", "B9", "Accepted", &["EC1KzDWX: state sn d", "EC1KzDWX: 2 events here, 3 in keripy", "EC1KzDWX@2: another event here", "escrow: 1 waiting and 0 forks here, 0 in keripy"]), // keripy: Receipted
    ("local-keripy/an_owned_log_runs_ahead_of_its_witnesses", "interaction_witness_couple", "B9", "Escrowed:Receipt", &["EC1KzDWX: state sn d", "EC1KzDWX: 2 events here, 3 in keripy", "EC1KzDWX@2: another event here", "escrow: 1 waiting and 0 forks here, 0 in keripy"]), // keripy: Receipted
    ("local-keripy/an_owned_log_runs_ahead_of_its_witnesses", "interaction_witness_signature", "B9", "Accepted", &[]), // keripy: Receipted
    ("local-keripy/an_owned_delegate_does_not_wait_for_its_delegator", "delegated_inception", "B9", "Escrowed:PartlyWitnessed", &["EFCAk-M7: held by keripy, not here", "escrow: 1 waiting and 0 forks here, 0 in keripy"]), // keripy: Accepted
    ("local-keripy/an_owned_delegate_does_not_wait_for_its_delegator", "delegated_rotation", "B9", "Escrowed:OutOfOrder", &["EFCAk-M7: held by keripy, not here", "escrow: 2 waiting and 0 forks here, 0 in keripy"]), // keripy: Accepted
    ("local-keripy/an_owned_event_still_waits_for_its_signatures", "inception_with_second_signature", "B9", "Escrowed:PartlyWitnessed", &["ELaj9iKv: held by keripy, not here", "escrow: 1 waiting and 0 forks here, 0 in keripy"]), // keripy: Accepted
    ("local-keripy/a_habitat_registers_client_signed_events", "inception", "B9", "Escrowed:PartlyWitnessed", &["EPQ4oHRa: held by keripy, not here", "escrow: 1 waiting and 0 forks here, 0 in keripy"]), // keripy: Accepted
    ("local-keripy/a_habitat_registers_client_signed_events", "interaction", "B9", "Escrowed:OutOfOrder", &["EPQ4oHRa: held by keripy, not here", "escrow: 2 waiting and 0 forks here, 0 in keripy"]), // keripy: Accepted
    ("local-keripy/a_habitat_registers_client_signed_events", "rotation", "B9", "Escrowed:OutOfOrder", &["EPQ4oHRa: held by keripy, not here", "escrow: 3 waiting and 0 forks here, 0 in keripy"]), // keripy: Accepted
    ("local-keripy/a_habitat_registers_client_signed_events", "inception_witnesses", "B9", "Accepted", &["EPQ4oHRa: state sn d k n ee", "EPQ4oHRa: 1 events here, 3 in keripy", "EPQ4oHRa@1: another event here", "EPQ4oHRa@2: another event here", "escrow: 2 waiting and 0 forks here, 0 in keripy"]), // keripy: Receipted
    ("delegables-keripy/approved_delegation", "delegator_anchors_the_inception", "C1", "Accepted", &["EGoLxdFh: held here, not by keripy", "escrow: 0 waiting and 0 forks here, 1 in keripy"]), // keripy: Accepted
    ("delegables-keripy/approved_delegation", "delegator_anchors_the_rotation", "C1", "Accepted", &["EGoLxdFh: state sn d k n ee", "EGoLxdFh: 2 events here, 1 in keripy", "escrow: 0 waiting and 0 forks here, 1 in keripy"]), // keripy: Accepted
    ("delegables-keripy/approval_naming_the_wrong_event", "delegator_anchors_the_inception", "C1", "Accepted", &["EI2vAFY6: held here, not by keripy", "escrow: 0 waiting and 0 forks here, 1 in keripy"]), // keripy: Accepted
    ("delegables-keripy/witnessed_delegate", "delegator_anchors_the_inception", "C1", "Accepted", &["EPxWt81-: held here, not by keripy", "escrow: 0 waiting and 0 forks here, 1 in keripy"]), // keripy: Accepted
    ("delegables-keripy/delegate_records_its_approval", "delegated_inception", "B9", "Escrowed:Delegation", &["EAKPH2nm: held by keripy, not here", "escrow: 1 waiting and 0 forks here, 0 in keripy"]), // keripy: Accepted
    ("delegables-keripy/delegate_records_its_approval", "delegator_anchors_the_inception", "C1", "Accepted", &["EAKPH2nm@0: delegating event Some(1) here, None in keripy"]), // keripy: Accepted
    ("delegables-keripy/unapproved_delegation_expires", "delegator_anchors_the_inception", "C1", "Accepted", &["EJYDUzDq: held here, not by keripy", "escrow: 0 waiting and 0 forks here, 1 in keripy"]), // keripy: Accepted
    ("delegables-keripy/unapproved_delegation_expires", "twenty_minutes_later", "C1", "-", &["EJYDUzDq: held here, not by keripy", "escrow: 0 waiting and 0 forks here, 1 in keripy"]), // keripy: -
    ("delegables-keripy/unapproved_delegation_expires", "a_second_later", "C1", "-", &["EJYDUzDq: held here, not by keripy"]), // keripy: -
    ("delegables-keripy/unapproved_delegation_expires", "approval_after_expiry", "C1", "-", &["EJYDUzDq: held here, not by keripy"]), // keripy: -
    ("expiry-keripy/likely_duplicitous", "a_second_later", "C2", "-", &["escrow: 0 waiting and 1 forks here, 0 in keripy"]), // keripy: -
    ("expiry-keripy/query", "key_state_query", "C3", "Refused", &[]), // keripy: Escrowed:Query
    ("validator-receipts-keripy/receipts_keripy_refuses_or_skips", "receipt_with_a_bad_signature", "B10", "Refused", &[]), // keripy: Receipted
    ("validator-receipts-keripy/quadruples_attached_to_events", "interaction_with_a_bad_quadruple", "B11", "Refused", &["EOdWOA5B: state sn d", "EOdWOA5B: 2 events here, 3 in keripy", "EOdWOA5B@2: another event here"]), // keripy: Accepted
    ("queries-keripy/log_replays", "mailbox", "B20", "Refused(404)", &[]), // keripy: Answered
    ("queries-keripy/log_replays", "log_by_an_anchor_no_event_holds", "C3", "Refused(404)", &["queries waiting: 0 here, 1 in keripy"]), // keripy: Escrowed:Query
    ("queries-keripy/queries_wait_for_the_log", "key_state_of_an_unknown_identifier", "C3", "Refused(404)", &["queries waiting: 0 here, 1 in keripy"]), // keripy: Escrowed:Query
    ("queries-keripy/queries_wait_for_the_log", "inception", "C3", "Accepted", &["keripy answers 1 waiting queries"]), // keripy: Accepted
    ("queries-keripy/queries_wait_for_the_log", "log_to_the_second_interaction", "C3", "Refused(404)", &["queries waiting: 0 here, 1 in keripy"]), // keripy: Escrowed:Query
    ("queries-keripy/queries_wait_for_the_log", "second_interaction", "C3", "Accepted", &["keripy answers 1 waiting queries"]), // keripy: Accepted
    ("tever-keripy/refused", "issuance_as_an_inception", "C9", "Waits:Prior", &[]), // keripy: Refused
    ("tever-keripy/refused", "inception_with_another_events_anchor", "B13", "Refused", &[]), // keripy: Waits:Anchor
    ("tever-keripy/refused", "inception_with_a_wrong_said_in_the_couple", "B13", "Refused", &[]), // keripy: Waits:Anchor
    ("tever-keripy/refused", "issuance_of_another_registry", "C9", "Waits:Prior", &[]), // keripy: Refused
    ("tever-keripy/backed_registry", "inception_with_a_strangers_signature", "B14", "Refused", &[]), // keripy: Waits:Backers
    ("tever-keripy/backed_registry", "rotation_out_of_order", "C9", "Waits:Prior", &[]), // keripy: Refused
    ("tever-keripy/backed_registry", "rotation_signed_by_the_backers_before", "B14", "Refused", &[]), // keripy: Waits:Backers
    ("tevery-keripy/out_of_order", "inception", "C10", "Accepted", &["credential ENM_tIq1: Some((\"EOrS58ZW08L51ch18oeS75WLSUu6N5FoIclTUvo9GRr-\", 4)) here, None in keripy", "logged ENM_tIq1: 2 here, 0 in keripy", "out_of_order: 0 here, 2 in keripy"]), // keripy: Accepted
    ("tevery-keripy/out_of_order", "inception_again", "C10", "Duplicate", &["credential ENM_tIq1: Some((\"EOrS58ZW08L51ch18oeS75WLSUu6N5FoIclTUvo9GRr-\", 4)) here, None in keripy", "logged ENM_tIq1: 2 here, 0 in keripy", "out_of_order: 0 here, 2 in keripy"]), // keripy: Duplicate
    ("tevery-keripy/out_of_order", "issuance_of_another_registry_not_held", "C10", "Waits:Prior", &["credential ENM_tIq1: Some((\"EOrS58ZW08L51ch18oeS75WLSUu6N5FoIclTUvo9GRr-\", 4)) here, None in keripy", "logged ENM_tIq1: 2 here, 0 in keripy", "out_of_order: 1 here, 3 in keripy"]), // keripy: Waits:Prior
    ("tevery-keripy/out_of_order", "second_inception", "C10", "Accepted", &["credential ENx3D_9T: Some((\"EIUKwirgXQa6jTaEDqkjamHDDAynkw0pMow42fZIDtbZ\", 5)) here, None in keripy", "logged ENx3D_9T: 1 here, 0 in keripy", "out_of_order: 0 here, 2 in keripy"]), // keripy: Accepted
    ("tevery-keripy/anchorless", "inception_anchored", "C10", "Accepted", &["logged EM11GVcc: 1 here, 0 in keripy", "out_of_order: 1 here, 2 in keripy", "anchorless: 1 here, 1 in keripy"]), // keripy: Accepted
    ("tevery-keripy/anchorless", "issuance_anchored", "C10", "Accepted", &["credential ENM_tIq1: Some((\"EOKa3CRjN4lk6uUVnX_hztc06DSmUj9a5oPvTnlEO0Pd\", 2)) here, None in keripy", "logged ENM_tIq1: 1 here, 0 in keripy", "out_of_order: 0 here, 1 in keripy", "anchorless: 1 here, 1 in keripy"]), // keripy: Accepted
    ("tevery-keripy/anchorless", "revocation_anchored", "C10", "Accepted", &["credential ENM_tIq1: Some((\"ENIwXksBVfDOXqiHhpVnvymSMACPxj5S7J1K3E5jzrQf\", 3)) here, Some((\"EOKa3CRjN4lk6uUVnX_hztc06DSmUj9a5oPvTnlEO0Pd\", 2)) in keripy", "logged ENM_tIq1: 2 here, 1 in keripy", "anchorless: 0 here, 1 in keripy"]), // keripy: Accepted
    ("tevery-keripy/backed_registry", "inception", "C10", "Accepted", &["registry EK4SsJNi7VG92LpApL5QbQSaVefDx412jVrDB8hytLPw: (1, \"EF-LzAqLEW7Vrs4TR-ZbK2FxGqEocJk-T2p4ZQ1bJ6O0\", [\"BOKKiXB1MzK9cv70E-awsu8bSq3aeqLBQfIzcSpodrNR\", \"BNTuwYafsbik6BdRatWpMVV8tWgFw-sW6POoA9ZH33hp\"], 2) here, (0, \"EK4SsJNi7VG92LpApL5QbQSaVefDx412jVrDB8hytLPw\", [\"BO6TpPZvjRa4Gbub65_8zfzcFBLof-5qMkwqmaHg5nFI\", \"BOKKiXB1MzK9cv70E-awsu8bSq3aeqLBQfIzcSpodrNR\"], 2) in keripy", "logged EK4SsJNi: 2 here, 1 in keripy", "out_of_order: 0 here, 1 in keripy"]), // keripy: Accepted
    ("tevery-keripy/backed_registry", "rotation", "C10", "Duplicate", &[]), // keripy: Accepted
    ("tevery-keripy/backed_registry", "second_rotation", "B15", "Accepted", &["registry EK4SsJNi7VG92LpApL5QbQSaVefDx412jVrDB8hytLPw: (3, \"ECtjr87GfWpXez7BqSLuRLGBGQ1OJfpN6C8MRh7HlXHX\", [\"BNTuwYafsbik6BdRatWpMVV8tWgFw-sW6POoA9ZH33hp\", \"BO6TpPZvjRa4Gbub65_8zfzcFBLof-5qMkwqmaHg5nFI\"], 1) here, (2, \"EPuysI15A39-OA47J9dvFyD-nd_MHCrDFd1_dg-UWl_j\", [\"BNTuwYafsbik6BdRatWpMVV8tWgFw-sW6POoA9ZH33hp\"], 1) in keripy", "logged EK4SsJNi: 4 here, 3 in keripy", "out_of_order: 0 here, 2 in keripy"]), // keripy: Accepted
    ("tevery-keripy/backed_registry", "sweep_with_the_registry_rotated_twice", "B15", "-", &["registry EK4SsJNi7VG92LpApL5QbQSaVefDx412jVrDB8hytLPw: (3, \"ECtjr87GfWpXez7BqSLuRLGBGQ1OJfpN6C8MRh7HlXHX\", [\"BNTuwYafsbik6BdRatWpMVV8tWgFw-sW6POoA9ZH33hp\", \"BO6TpPZvjRa4Gbub65_8zfzcFBLof-5qMkwqmaHg5nFI\"], 1) here, (2, \"EPuysI15A39-OA47J9dvFyD-nd_MHCrDFd1_dg-UWl_j\", [\"BNTuwYafsbik6BdRatWpMVV8tWgFw-sW6POoA9ZH33hp\"], 1) in keripy", "logged EK4SsJNi: 4 here, 3 in keripy", "out_of_order: 0 here, 1 in keripy", "unsigned: 0 here, 1 in keripy"]), // keripy: -
    ("tevery-keripy/queries", "events_of_a_registry", "B16", "Accepted", &["replay: [\"EF8gS0KMhagBm2Th7vBX1WdTHjBG3diCLQQXQJvcTFr4\", \"EB6FXtJmnCYk1lrk6-adJfsM61CJy0uHiaoZQVNV2ciV\", \"EP5Wd9dVZErorAFs2A54KWtUJ03ExsBR6_UGXNA8CXPy\"] here, [\"EF8gS0KMhagBm2Th7vBX1WdTHjBG3diCLQQXQJvcTFr4\"] in keripy"]), // keripy: Accepted
    ("tevery-keripy/queries", "state_of_a_registry_and_a_credential", "B17", "Accepted", &[]), // keripy: Refused
    ("tevery-keripy/queries", "state_of_a_credential_not_issued", "B17", "Accepted", &[]), // keripy: Refused
    ("endpoints-keripy/role_granted_and_withdrawn", "withdrawal_again", "B21", "Refused", &[]), // keripy: Accepted
    ("endpoints-keripy/grants_keripy_refuses", "grant_of_an_unknown_role", "B18", "Accepted", &["end roles: 1 here, 0 in keripy"]), // keripy: Refused
    ("key-state-notices-keripy/trusted_sources_only", "stranger_notice", "C5", "Accepted", &["notices: 1 here, 0 in keripy"]), // keripy: Refused
    ("key-state-notices-keripy/trusted_sources_only", "watcher_notice", "C5", "Accepted", &["notices: 2 here, 1 in keripy"]), // keripy: Accepted
    ("key-state-notices-keripy/trusted_sources_only", "witness_notice", "C5", "Accepted", &["notices: 3 here, 2 in keripy"]), // keripy: Accepted
    ("key-state-notices-keripy/trusted_sources_only", "controller_notice", "C5", "Accepted", &["notices: 4 here, 3 in keripy"]), // keripy: Accepted
    ("key-state-notices-keripy/older_notice_after_a_newer_one", "older_notice", "B19", "Refused", &["ksn/EKQNI7VvC3di8aVeDVCSicgyz1vAu3Rv7JerxCo0nFA_ from \"BKzbDil0PwzLhobQoQTLluBavv7BU4dl51lYaffcjEmq\": another notice here"]), // keripy: Accepted
];

/// The table of explanations.
const RULES: &str = include_str!("KERI-KEL.md");

/// Checks every step against `EXPLAINED`. Gives, per fixture, the steps in all, those that
/// agree, and those explained.
fn check(runs: Vec<(String, Vec<Row>)>) -> Vec<(String, usize, usize, usize)> {
    let mut failures = Vec::new();
    let mut counts = Vec::new();
    let mut used = vec![false; EXPLAINED.len()];
    let report = std::env::var("KERI_KEL_REPORT").is_ok();
    for (name, rows) in runs {
        let (mut agree, mut explains) = (0, 0);
        for row in &rows {
            let place = format!("{}/{}", row.fixture, row.scenario);
            let found = EXPLAINED
                .iter()
                .position(|e| e.0 == place && e.1 == row.label);
            match found {
                Some(at) => {
                    used[at] = true;
                    let e = &EXPLAINED[at];
                    if !RULES.contains(&format!("| {} |", e.2)) {
                        failures.push(format!("rule {} is not in tests/KERI-KEL.md", e.2));
                    }
                    if row.ours != e.3 || row.differences != e.4 {
                        failures.push(format!("{row:?}\n  explained as {e:?}"));
                    }
                    explains += 1;
                }
                None if row.ours == row.theirs && row.differences.is_empty() => agree += 1,
                None => {
                    if report {
                        println!(
                            "    (\"{place}\", \"{}\", \"?\", \"{}\", &{:?}), // keripy {}",
                            row.label, row.ours, row.differences, row.theirs
                        );
                    }
                    failures.push(format!("{row:?}"))
                }
            }
        }
        counts.push((name, rows.len(), agree, explains));
    }
    let names: Vec<&str> = counts.iter().map(|c| c.0.as_str()).collect();
    for (e, used) in EXPLAINED.iter().zip(used) {
        let fixture = e.0.split('/').next().unwrap();
        if !used && names.contains(&fixture) {
            failures.push(format!("not used: {e:?}"));
        }
    }
    if report {
        for (name, total, agree, explains) in &counts {
            println!("{name}: {total} steps, {agree} agree, {explains} explained");
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    counts
}

const LOGS: &[&str] = &[
    "kever-keripy",
    "kevery-keripy",
    "out-of-order-keripy",
    "recovery-keripy",
    "delegation-keripy",
    "delegated-recovery-keripy",
    "local-keripy",
    "delegables-keripy",
    "expiry-keripy",
    "validator-receipts-keripy",
];

#[test]
fn every_key_event_step_agrees_with_keripy_or_is_explained() {
    check(LOGS.iter().map(|n| (n.to_string(), run(n))).collect());
}

#[test]
fn every_reply_step_agrees_with_keripy_or_is_explained() {
    check(
        [
            "endpoints-keripy",
            "observations-keripy",
            "key-state-notices-keripy",
        ]
        .iter()
        .map(|n| (n.to_string(), run_replies(n)))
        .collect(),
    );
}

#[test]
fn every_adjudication_case_agrees_with_keripy_or_is_explained() {
    check(vec![("adjudication-keripy".into(), run_adjudication())]);
}

#[test]
fn every_query_step_agrees_with_keripy_or_is_explained() {
    check(vec![("queries-keripy".into(), run_queries())]);
}

#[test]
fn every_exchange_step_agrees_with_keripy_or_is_explained() {
    check(vec![("exchanger-keripy".into(), run_exchanges())]);
}

#[test]
fn every_registry_step_agrees_with_keripy_or_is_explained() {
    check(
        ["tever-keripy", "tevery-keripy"]
            .iter()
            .map(|n| (n.to_string(), run_tel(n)))
            .collect(),
    );
}
