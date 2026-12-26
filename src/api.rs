//! The crate as one function over JSON, for a host that is not Rust: `call`
//! takes the name of an operation and its arguments, and answers
//! `{"ok":true,...}` or `{"ok":false,"error":"..."}`. The WebAssembly build
//! exports exactly this function.
//!
//! | operation | arguments | answer |
//! |---|---|---|
//! | `key` | `seed`, `transferable` | `key`, `digest` |
//! | `incept` | `keys`, `next`, and optionally `threshold`, `next_threshold`, `witnesses`, `witness_threshold`, `config`, `data`, `self_addressing`, `delegator` | `event`, `pre`, `said` |
//! | `rotate` | `pre`, `sn`, `prior`, `keys`, `next`, and optionally the thresholds, `cuts`, `adds`, `data`, `delegated` | `event`, `said` |
//! | `interact` | `pre`, `sn`, `prior`, `data` | `event`, `said` |
//! | `seal` | `pre`, `sn`, `said` | `seal` |
//! | `sign` | `seed`, `text`, `index` | `signature` (indexed) |
//! | `message` | `event`, `signatures`, `witness_signatures` | `message` |
//! | `registry` | `issuer`, `nonce` | `event`, `pre`, `said` |
//! | `issue` | `credential`, `registry`, `dt` | `event`, `said` |
//! | `revoke` | `credential`, `registry`, `prior`, `dt` | `event`, `said` |
//! | `credential` | `issuer`, `schema`, `dt`, `data`, and optionally `registry`, `recipient`, `nonce`, `edges`, `rules` | `credential`, `said` |
//! | `said` | `data` (a map), and optionally `label` (the field that holds the digest; `d` if absent) | `data`, `said` |
//! | `verify` | `messages` (a stream), `registry_events`, `credentials`, and optionally `check` (digests), `trusted`, `asked` | `identifiers`, `refused`, `reports` |
//!
//! Seeds are `A...` primitives. `verify` takes no seed: it is what a party
//! with no keys runs.
//!
//! `sign` gives a signature with no index where `indexed` is false, and takes
//! `ondex`, the place of the key's digest in the prior next-key list where it
//! is not `index`, or null for a key the prior event did not commit to. `message`
//! also takes `signer` (with `signer_sn` and `signer_said`, or neither for the
//! signer's latest keys) for signatures that name an identifier whose keys
//! rotate, `receipts` (each a `key` and a `signature`) and `source_sn` with
//! `source_said`, and `parts`: the parts an exchange message embeds, each a
//! `path` and the part's `message` with its own attachments, as `ipex.offer` and
//! `ipex.grant` give them, which go with the message as keripy sends a grant.
//! `ipex.offer` and `ipex.grant` take `credential`, `issuance` and `anchor` as
//! each travels: a part given with attachments of its own (a credential's seal
//! source, a key event's signatures) is listed in `parts` at its path.
//! `registry` takes `backers` and `threshold`; `issue` and `revoke` take
//! `management` with `management_sn` for a registry with backers, and `digest`
//! for a credential named by another identifier.
//! `credential`, `incept`, `rotate` and `interact` take `version` and `kind`, as
//! the operations below do.
//!
//! # Bytes that are not text
//!
//! An argument or an answer that holds a message, a stream, an event, a
//! credential or the body of a request is text where its bytes are UTF-8: a
//! message in JSON, or in the CESR text domain. Other bytes, such as an event
//! in CBOR or MessagePack or a stream in the binary domain, are a map with
//! one entry, `{"bytes": "..."}`, the bytes in URL-safe Base64 without padding,
//! as in the records. An argument takes either form. Text given back as UTF-8
//! is the same bytes, so neither form loses anything.
//!
//! # Operations that need no party
//!
//! A message is written in the format the arguments name: `version` 1 or 2,
//! and `kind` `json`, `cbor`, `mgpk` or `cesr`; version 1 in JSON where both
//! are left out. A cost tier is `low`, `med`, `high` or `test`.
//!
//! | operation | arguments | answer |
//! |---|---|---|
//! | `namespace.split` | `id` | `pre`, `rest` |
//! | `salt.new` | | `salt` |
//! | `salt.nonce` | `salt`, `path`, `tier` | `nonce` |
//! | `cipher.encrypt` | `key` (a signing key), `secret` (a salt or seed primitive) | `cipher`, which only the key's holder opens (`party.keeper.decrypt`) |
//! | `hpke.key` | `seed`, or `key` (a signing key) | `public`, and with a seed `private` |
//! | `hpke.seal` | `public`, `plain`, and optionally `info`, `aad` | `cipher` |
//! | `hpke.open` | `cipher`, `private`, and optionally `info`, `aad` | `plain` |
//! | `keep.key` | `salt`, and optionally `stem`, `tier`, `ridx`, `kidx`, `transferable`, `algorithm` | `seed`, `key`, `path` |
//! | `keep.passcode` | `passcode`, `tier` | `seed`, `key` |
//! | `keep.derive` | `secret`, and optionally `stem`, `ridx`, `kidx`, `transferable`, `algorithm` | `seed`, `key`, `digest`, `path` |
//! | `recovery.key` | `secret` | `key`, `digest` |
//! | `recovery.places` | `kel`, and optionally `pre` | `pre`, `from`, `to`, `end`, `fork`, `events` (each with `sn`, `type`, `said`, `seals`) |
//! | `recovery.rotate` | `secret`, `kel`, `next`, and optionally `next_threshold`, `pre`, `sn` | `message`, `event`, `said`, `sn`, `key`, `place`, `outcome`, `superseded` (each with `sn`, `type`, `said`, `seals`), `delegated`, `witnesses` |
//! | `schema.said` | `schema` | `schema`, `said` |
//! | `schema.check` | `schema`, and optionally `issued` | `said` |
//! | `schema.follows` | `older`, `newer`, `breaking` | |
//! | `schema.validate` | `schema`, a `credential` or a `value`, and optionally `schemas`, `full` | `valid`, `errors` |
//! | `merkle.root` | `leaves`, and optionally `code` | `root` |
//! | `merkle.proof` | `leaves`, `index`, and optionally `code` | `proof`, `root` |
//! | `merkle.verify` | `proof`, `root`, `leaf` | `holds` |
//! | `merkle.seal` | `root`, and optionally `typed` | `seal` |
//! | `bulk.issue` | the arguments of `credential`, `copies`, `salt`, `tier`, and optionally `recipients` | `copies` (each a `credential`, its `said`, `factor` and `inclusion`), `blinded`, `aggregate`, `seal`, `root`, `root_seal` |
//! | `registry.incept` | `issuer`, `nonce`, `dt` | `event`, `said`, `registry`, `seal` |
//! | `registry.update` | `registry`, `sn`, `prior`, `dt`, and `credential` with `state`, or `block` | `event`, `said`, `registry`, `seal` |
//! | `registry.rotate` | `registry`, `prior`, `sn`, `backers`, `cuts`, `adds`, and optionally `threshold` | `event`, `said` |
//! | `registry.blind` | `salt`, `sn`, `tier` | `nonce` |
//! | `registry.block` | `nonce`, and optionally `credential`, `state`, `bound_sn`, `bound_said` | `said`, `block`, `attachment` |
//! | `registry.unblind` | `block`, `nonce`, `credentials`, `states`, and optionally `bound_sn`, `bound_said` | `found`, `credential`, `state`, `attachment` |
//! | `registry.media` | `nonce`, `media_type`, `value` | `said`, `block`, `attachment` |
//! | `routed.query`, `routed.prod` | `sender`, `dt`, `route`, and optionally `return_route`, `q` | `message`, `said` |
//! | `routed.reply`, `routed.bare` | `sender`, `dt`, `route`, and optionally `a` | `message`, `said` |
//! | `routed.exchange` | `sender`, `dt`, `route`, and optionally `receiver`, `q`, `a`, `embeds`, `transaction`, `prior`, or `incept` with `nonce` | `message`, `said` |
//! | `endpoint.role` | `cid`, `role`, `eid`, `dt`, and optionally `allow` | `message`, `said` |
//! | `endpoint.location` | `eid`, `scheme`, `url`, `dt` | `message`, `said` |
//! | `oobi.parse` | `url` | `url`, `id`, `role`, `eid`, `name`, `blind`, `well_known` |
//! | `oobi.reply` | `sender`, `dt`, `cid`, `role`, `urls` | `message`, `said` |
//! | `group.propose` | `member`, `dt`, `signing`, `rotating`, `event`, and optionally `receiver` | `message`, `said` |
//! | `ipex.apply` | `from`, `to`, `dt`, `schema`, `attributes` | `message`, `said` |
//! | `ipex.offer`, `ipex.grant` | `from`, `to`, `dt`, `credential`, and optionally `answers`; a grant also `issuance`, `anchor` | `message`, `said`, `parts` |
//! | `ipex.agree`, `ipex.admit`, `ipex.spurn` | `from`, `to`, `dt`, `answers` | `message`, `said` |
//! | `registrar.announce` | `sender`, `dt`, `route`, `metadata` | `message`, `said`, `metadata` |
//! | `stream.annotate` | `stream` | `text` |
//! | `stream.deannotate` | `text` | `stream` |
//!
//! The `hpke` operations seal and open in base mode of RFC 9180, by the suite the Trust
//! Spanning Protocol names: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20Poly1305, in
//! one call. `hpke.key` gives the X25519 keys that go with an Ed25519 seed (`A...`): `public`,
//! a `C...` primitive that a cipher is sealed to, and `private`, an `O...` primitive that opens
//! it. With `key`, a signing key (`D...` or `B...`), it gives the `public` of that key's
//! holder. `hpke.seal` draws the bytes it uses once from the operating system, so two calls
//! give two ciphers. `cipher` is a primitive of the `4F` family: the encapsulated key and then
//! the ciphertext with its tag. `info` and `aad` are the two inputs HPKE binds a cipher to,
//! empty where they are left out, and a cipher opens only under the same two. `plain`, `info`
//! and `aad` are text or bytes, as a stream is.
//!
//! `keep.derive` and the `recovery` operations take `secret`, the bytes keys
//! are derived from in URL-safe Base64, spaces left out (see
//! `keep::Derived`): a passkey's PRF output, or a recovery code. The stem
//! is `keri-passkey-v1` for `keep.derive` and `keri-recovery-v1` for a
//! recovery key, which is the key at rotation 0 and place 0. `recovery.key`
//! gives the recovery key and its digest, the digest an inception commits
//! to as a next key. `recovery.rotate` reads `kel`, the identifier's log as
//! a stream, and writes and signs the rotation that reveals the recovery key
//! alone and commits to `next`, the digests of the new wallet's next keys.
//! It keeps the witnesses and their threshold, and gives the rotation's
//! `outcome` as a validator of the log reaches it: `escrowed` where it
//! waits for witness receipts.
//!
//! Without `sn`, the rotation follows the last event of the log. With `sn`,
//! it is at that sequence number, and its prior digest is that of the event
//! before. It then takes the place of the interactions from there on, which
//! the answer lists in `superseded`: a key that was taken may have signed
//! them. KERI rule A0 allows this only over interactions that no rotation
//! follows, so `sn` is after the last establishment event and no later than
//! the end of the log. `recovery.places` gives that range, `from` to `to`,
//! and the interactions in it. Where the log holds two versions of an event
//! after its last establishment event, at `fork`, the range ends there: a
//! rotation at `fork` or earlier takes the place of both versions, so a
//! validator takes it whichever version it saw first. A later rotation would
//! build on one version, and the call is refused with the sequence number.
//! A log with two versions at or before its last establishment event is
//! refused.
//!
//! # Parties
//!
//! A state machine keeps state between calls, so it sits behind a handle.
//! `party.open` makes a party and answers with a number; every other
//! operation names it in `party`. A party is a controller (the default: a
//! party with keys of its own or with none, such as a holder or a verifier)
//! or a service: `witness`, `watcher`, `registrar` or `observer`.
//!
//! What a call changes is written to the party's records before the call
//! answers, whether or not the call is refused. `party.export` gives the
//! records as JSON, each table as a list of keys and values in Base64, for the
//! host to keep; `party.open` takes them back in `records`, and verifies what
//! they hold as when it arrived. A witness's or a watcher's seed is not in its
//! records: the host gives it again. A keeper under protection needs its
//! `keeper_seed` again. The spreading of an event to its witnesses is in the
//! records until no visit is left: a host that opens the party again goes on
//! with the visits where they were.
//!
//! A party opened with `changes` keeps the writes its calls make, in order,
//! and `party.changes` gives those not yet given: each with its `table` and
//! `key`, and its `value` where it was written, none where it was removed, in
//! Base64 as the records are. A host that applies them to its copy of the
//! records holds what `party.export` would give, and asks after each call or
//! now and then. A party opened without `changes` keeps none.
//!
//! Handles belong to the thread that opened them, and end with it. A number is
//! given once in a process, so on another thread it names no party. The
//! WebAssembly build has one thread.
//!
//! | operation | arguments | answer |
//! |---|---|---|
//! | `party.open` | optionally `kind`, `records`, `own` (identifiers the party controls), `seed` (a witness or a watcher), `serves` (a witness), `pre` (a registrar), `keeper_seed`, `changes` (true to keep the writes for `party.changes`) | `party`, `pre` |
//! | `party.close` | `party` | `closed` |
//! | `party.export` | `party` | `records` |
//! | `party.changes` | `party` | `changes`: the writes since the last ask, each a `table`, a `key` and, unless it was removed, a `value` |
//! | `party.take` | `stream`, and optionally `local`, `proofs` (Merkle proofs of registry events in the stream: by registry, then by sequence number in hex) | `taken`, `refused`, `released` |
//! | `party.state` | optionally `pre` | `identifier`, or `identifiers` |
//! | `party.log` | `pre`, or `registry` (of either kind) and optionally `credential` | `stream` |
//! | `party.notice` | `pre`, `dt` | `notice` |
//! | `party.tally` | `pre`, `sn` | `held`, `receipts`, `threshold`, `witnesses`, `agreed` |
//! | `party.poll` | `parties` (watchers), `pre`, `quorum` | `agreement`, and what it found |
//! | `party.wanted` | | `wanted`: the ledger entries the party's log waits on, each with its `registrar`, `pre`, `sn`, `said` |
//! | `party.anchored` | `registrar`, `pre`, `said` (an entry a ledger was read to hold for good) | `wanted` (how many entries are still waited on) |
//! | `party.proofs` | `registry` | `held`, `proofs` (by sequence number in hex) |
//!
//! `party.log` with `registry` gives a registry's events in the order a verifier takes
//! them: its management events, then those of the credential named, or of every
//! credential. Each carries the place of the key event that anchors it and the backers'
//! signatures held for it. A controller, a witness and an observer hold such registries.
//! A registry of the specification gives every event in order, each with the place of its
//! anchor; a blinded update goes with the block disclosed for it, and with `credential` only
//! where the block names that credential or is a placeholder. A controller and an observer
//! hold these.
//!
//! `party.take` gives each message of a stream to the part of the party that
//! its type names: a key event or a receipt to the log, a registry event of
//! either kind to its registry, a credential to the credentials held, a reply
//! about an endpoint to the endpoint records, a message of the credential
//! exchange or of a group to its state machine. Before a grant it takes each
//! part the grant embeds (`anc`, `iss`, `acdc`) with the attachments the grant
//! carries for it, as keripy does; each is listed with `part_of`, the grant. A message whose signer's log
//! is not held waits, and `released` lists what a later call let through.
//!
//! An event of either kind of registry that comes before its anchor, its
//! registry or the event before it has the outcome `escrowed`, as a key event
//! has: it is held, and taken in once a later message or call brings what it
//! lacks.
//!
//! An event whose backers are ledger registrars waits until enough of their
//! ledgers hold it. The interface reads no ledger: the caller reads the
//! entries `party.wanted` lists, each on its registrar's ledger, and reports
//! with `party.anchored` only an entry the ledger holds for good.
//!
//! A service answers requests:
//!
//! | operation | arguments | answer |
//! |---|---|---|
//! | `party.request` | `path`, `now`, and optionally `method`, `headers`, `body` | `status`, `headers`, `body` |
//! | `party.stream` | `stream`, `now` | `stream` |
//! | `party.due` | optionally `anchored` (how many of the entries due the ledger now holds for good) | `due` |
//! | `party.trim` | `now`, and optionally `before` (a date and time), `bytes` | `removed` |
//!
//! `party.trim` removes from the mailbox what the host no longer keeps: the
//! messages that came before `before`, and the oldest messages of a recipient
//! that holds more than `bytes`. A watcher answers the path
//! `/duplicity?pre=` of `party.request` with the evidence its juror holds.
//!
//! A report shows that a credential's chain holds. Whose chain it is, only the caller can
//! say: `trusted` lists the identifiers of the issuers it trusts, and a credential that leads
//! back to none of them is then not `ok`. `asked` says when each registry was last asked for: a
//! map from its identifier to a date and time. What a report could not check for want of either,
//! or of schemas, is in its `unchecked`.
//!
//! A controller has these besides:
//!
//! | operation | arguments | answer |
//! |---|---|---|
//! | `party.own` | `pre` | |
//! | `party.hold` | `credentials`, `schemas` | how many of each are held |
//! | `party.verify` | `credential` (a digest held, or the text), and optionally `schema`, `trusted`, `asked` | `report` |
//! | `party.registry` | `registry`, `credential` | `status`, `stated` |
//! | `party.disclose` | `registry`, and `attachment`, or `salt` with `credentials` and optionally `states`, `tier`, `bound_sn`, `bound_said` | `disclosed` |
//! | `party.bulk` | `credential`, `factor`, and `blinded` or `inclusion`, and optionally `registry` | `anchored_at`, and `state` |
//! | `party.endpoints` | `cid`, `role` | `endpoints`, `authorized` |
//! | `party.introduced` | `url` (an introduction), and the answer to its `GET`: `status`, `headers`, `body` | `endpoints` (each with `eid`, `scheme`, `url`), or `more` (introductions to follow, as URLs), or `data` (what the URL names by its digest) |
//! | `party.reach` | `pre` | `each` (every host that takes a message for `pre`), or `one_of` (its witnesses, of which one is enough); each with `eid`, `forward`, `urls` |
//! | `party.compare` | `notice` | `standing` |
//! | `party.approve` | `message`, and optionally `local`, `any_witness_change` | `seal` |
//! | `party.approval` | `delegator`, `event` | `approved`, `message` |
//! | `party.promulgate` | `message` | `said`, `visit`, `witnessed`, `message` |
//! | `party.visited` | `said`, and the answer's `status`, `headers`, `body`, or none where the witness was silent | `said`, `visit`, `witnessed`, `message` |
//! | `party.gather` | `event`, and optionally `seed` or `member`, `signatures`, `proposal` with `member_signature` | `said`, `signature`, `message`, `ready`, `complete` |
//! | `party.ipex` | `said`, and optionally `owed_to` with `responsible`, `condition_met` | `step`, `answered`, `thread`, `contingent` |
//! | `party.admit` | `grant`, and optionally `trusted`, `asked` | `report` |
//! | `party.examine` | optionally `pre` | `found`, `evidence` |
//! | `party.judge` | `held`, `other` | `duplicitous`, and `sn` or `why` |
//! | `party.waiting` | | `waiting` |
//! | `party.keeper` | optionally `salt`, `tier`, `keeper_seed` | `aeid` |
//! | `party.keeper.incept` | optionally `count`, `next_count`, `random`, `stem`, `key_salt`, `transferable` | `keys`, `next` |
//! | `party.keeper.rename` | `old`, `new` | |
//! | `party.keeper.rotate` | `pre`, and optionally `next_count` | `keys`, `next` |
//! | `party.keeper.replace` | `pre`, `with` (a record made with no next keys): its keys come into use for `pre`, whose next keys are held elsewhere | `keys` |
//! | `party.keeper.forget` | `pre`: its record and seeds are erased | |
//! | `party.keeper.sign` | `pre`, `text`, and optionally `places`, for each key in use its `index` in the event's keys and its `ondex` in the prior next keys, or null | `signatures` |
//! | `party.keeper.protect` | optionally `keeper_seed` | `aeid`: the keeper's secrets sealed again to the new seed's key, or held in the clear without one |
//! | `party.keeper.identifiers` | | `identifiers` |
//! | `party.keeper.decrypt` | `pre`, `cipher` | `plain` |
//!
//! `party.gather` gathers the members' signatures on a key event of a group,
//! or on an exchange message the group sends (proposed under `/multisig/exn`):
//! for that, `complete` is the message with the signatures as the group's
//! endorsement, ready to send.
//!
//! A visit that `party.promulgate` and `party.visited` give is a request to
//! send to the witness it names: its `method`, `path`, `headers` and `body`.
//! Nothing here opens a connection.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::acdc::{self, Credential};
use crate::cesr::IndexedSignature;
use crate::error::Result;
use crate::event::{self, Event, Format, Inception, Message, Rotation};
use crate::kel::{Log, Outcome};
use crate::keys::{key_digest, Signer};
use crate::registry;
use crate::said::{Kind, Sad};
use crate::salt::Tier;
use crate::tel::{self, Registries, Status};
use crate::threshold::Threshold;
use crate::verify::{self, Held, Policy, Report};
use crate::wipe;

pub(crate) type Args = Map<String, Value>;

mod party;
mod pure;

pub(crate) use crate::error::err;

/// A map among the arguments.
pub(crate) fn map(args: &Args, name: &str) -> Result<Sad> {
    match args.get(name) {
        Some(Value::Object(map)) => Ok(map.clone()),
        _ => err(format!("the argument '{name}' is missing or is not a map")),
    }
}

/// A map among the arguments, empty where it is left out.
pub(crate) fn sad(args: &Args, name: &str) -> Result<Sad> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(Sad::new()),
        Some(_) => map(args, name),
    }
}

/// The format a message is written in: `version` 1 or 2 and `kind` (`json`, `cbor`, `mgpk` or
/// `cesr`). Version 1 in JSON where both are left out.
pub(crate) fn format(args: &Args) -> Result<Format> {
    let kind = match optional_text(args, "kind")?.as_deref() {
        None | Some("json") => Kind::Json,
        Some("cbor") => Kind::Cbor,
        Some("mgpk") => Kind::Mgpk,
        Some("cesr") => Kind::Cesr,
        Some(other) => return err(format!("'{other}' is not a serialization")),
    };
    match number(args, "version", Some(1))? {
        1 if kind == Kind::Json => Ok(Format::V1),
        1 => Ok(Format { version: 1, kind }),
        2 => Ok(Format::v2(kind)),
        other => err(format!("{other} is not a version of the protocol")),
    }
}

/// The cost tier of a derivation from a salt: `low`, `med`, `high` or `test`. `low` where it
/// is left out.
pub(crate) fn tier(args: &Args) -> Result<Tier> {
    Ok(match optional_text(args, "tier")?.as_deref() {
        None | Some("low") => Tier::Low,
        Some("med") => Tier::Medium,
        Some("high") => Tier::High,
        Some("test") => Tier::Test,
        Some(other) => return err(format!("'{other}' is not a cost tier")),
    })
}

/// The terms of a credential, as the operation `credential` takes them.
pub(crate) fn terms(args: &Args) -> Result<acdc::Terms> {
    Ok(acdc::Terms {
        issuer: text(args, "issuer")?,
        schema: text(args, "schema")?,
        registry: optional_text(args, "registry")?,
        recipient: optional_text(args, "recipient")?,
        nonce: optional_text(args, "nonce")?,
        dt: text(args, "dt")?,
        data: map(args, "data")?,
        edges: args.get("edges").filter(|v| !v.is_null()).cloned(),
        rules: args.get("rules").filter(|v| !v.is_null()).cloned(),
        ..Default::default()
    })
}

pub(crate) fn text(args: &Args, name: &str) -> Result<String> {
    match args.get(name) {
        Some(Value::String(s)) => Ok(s.clone()),
        _ => err(format!("the argument '{name}' is missing or is not text")),
    }
}

/// An argument that is a secret: a seed, a salt, a passcode. It is wiped when dropped.
pub(crate) fn secret(args: &Args, name: &str) -> Result<Zeroizing<String>> {
    text(args, name).map(Zeroizing::new)
}

pub(crate) fn optional_secret(args: &Args, name: &str) -> Result<Option<Zeroizing<String>>> {
    Ok(optional_text(args, name)?.map(Zeroizing::new))
}

pub(crate) fn optional_text(args: &Args, name: &str) -> Result<Option<String>> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => text(args, name).map(Some),
    }
}

pub(crate) fn texts(args: &Args, name: &str) -> Result<Vec<String>> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| match v {
                Value::String(s) => Ok(s.clone()),
                _ => err(format!(
                    "the argument '{name}' holds an entry that is not text"
                )),
            })
            .collect(),
        _ => err(format!("the argument '{name}' is not a list")),
    }
}

/// Bytes as the interface gives them: text where they are UTF-8, and otherwise a map with the
/// bytes in URL-safe Base64 without padding under `bytes`. Text is given back unchanged when the
/// host writes it as UTF-8, so either form loses nothing.
pub(crate) fn given(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(text) => Value::String(text.to_string()),
        Err(_) => json!({ "bytes": crate::cesr::b64_encode(bytes) }),
    }
}

/// Bytes from a value in either form [`given`] writes.
fn bytes_of(value: &Value, name: &str) -> Result<Vec<u8>> {
    match value {
        Value::String(text) => Ok(text.clone().into_bytes()),
        Value::Object(map) if map.len() == 1 => match map.get("bytes") {
            Some(Value::String(b64)) => crate::cesr::b64_decode(b64),
            _ => err(format!(
                "the argument '{name}' is a map, and holds no 'bytes' in Base64"
            )),
        },
        _ => err(format!(
            "the argument '{name}' is neither text nor a map with 'bytes'"
        )),
    }
}

/// An argument that carries a message, a stream, a credential or a body: text, or
/// `{"bytes": ...}` for bytes that are not text.
pub(crate) fn bytes(args: &Args, name: &str) -> Result<Vec<u8>> {
    match args.get(name) {
        Some(value) => bytes_of(value, name),
        None => err(format!("the argument '{name}' is missing")),
    }
}

pub(crate) fn optional_bytes(args: &Args, name: &str) -> Result<Option<Vec<u8>>> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => bytes_of(value, name).map(Some),
    }
}

/// A list of arguments each in either form.
pub(crate) fn bytes_list(args: &Args, name: &str) -> Result<Vec<Vec<u8>>> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(items)) => items.iter().map(|v| bytes_of(v, name)).collect(),
        _ => err(format!("the argument '{name}' is not a list")),
    }
}

/// An event given as text or bytes, in whichever kind its version string names.
pub(crate) fn event_arg(args: &Args, name: &str) -> Result<Event> {
    let raw = bytes(args, name)?;
    Event::from_bytes(acdc::kind_at(&raw)?, &raw)
}

/// A message written whole, as text or as bytes.
pub(crate) fn encoded(message: &Message) -> Result<Value> {
    Ok(given(&message.encode_bytes()?))
}

pub(crate) fn number(args: &Args, name: &str, default: Option<u64>) -> Result<u64> {
    match (args.get(name).and_then(Value::as_u64), default) {
        (Some(n), _) => Ok(n),
        (None, Some(n)) if !args.contains_key(name) => Ok(n),
        _ => err(format!(
            "the argument '{name}' is missing or is not a whole number"
        )),
    }
}

pub(crate) fn flag(args: &Args, name: &str, default: bool) -> bool {
    args.get(name).and_then(Value::as_bool).unwrap_or(default)
}

pub(crate) fn list(args: &Args, name: &str) -> Vec<Value> {
    args.get(name)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

/// A threshold argument; absent, it is one signature, or none where there are no keys.
pub(crate) fn threshold(args: &Args, name: &str, keys: usize) -> Result<Threshold> {
    match args.get(name) {
        None | Some(Value::Null) => Ok(Threshold::Simple(keys.min(1) as u64)),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Threshold::Simple)
            .ok_or_else(|| crate::Error(format!("the argument '{name}' is not a whole number"))),
        Some(other) => Threshold::from_json(other),
    }
}

pub(crate) fn signatures(args: &Args, name: &str) -> Result<Vec<IndexedSignature>> {
    texts(args, name)?
        .iter()
        .map(|s| match IndexedSignature::parse(s)? {
            (signature, used) if used == s.len() => Ok(signature),
            _ => err("an indexed signature has trailing text"),
        })
        .collect()
}

pub(crate) fn made(event: Event) -> Value {
    json!({ "event": given(&event.raw), "pre": event.pre(), "said": event.said() })
}

pub(crate) fn status(status: &Status) -> Value {
    match status {
        Status::NotIssued => json!({ "state": "not issued" }),
        Status::Issued { anchored_at } => json!({ "state": "issued", "issued_at": anchored_at }),
        Status::Revoked {
            issued_at,
            revoked_at,
        } => json!({ "state": "revoked", "issued_at": issued_at, "revoked_at": revoked_at }),
    }
}

pub(crate) fn report(r: &Report) -> Value {
    let edges: Vec<Value> = r.edges.iter().map(|(e, target)| json!({ "name": e.name, "said": e.said, "report": target.as_ref().map(report) })).collect();
    json!({
        "said": r.said,
        "issuer": r.issuer,
        "status": status(&r.status),
        "keys_at_issuance": r.keys_at_issuance,
        "keys_now": r.keys_now,
        "issuer_duplicitous": r.issuer_duplicitous,
        "duplicitous_delegators": r.duplicitous_delegators,
        "edges": edges,
        "problems": r.problems,
        "registry": r.registry,
        "asked_at": r.asked_at,
        "state_as_of": r.state_as_of(),
        "trusted": r.trusted,
        "unchecked": r.unchecked,
        "ok": r.ok,
    })
}

/// The issuers a call trusts, where it names any: `trusted`, a list. An empty list trusts no one.
pub(crate) fn trusted(args: &Args) -> Result<Option<Vec<String>>> {
    match args.get("trusted") {
        None | Some(Value::Null) => Ok(None),
        Some(_) => texts(args, "trusted").map(Some),
    }
}

/// When each registry was last asked for: `asked`, a map from its identifier to a date and time.
pub(crate) fn asked(args: &Args) -> Result<BTreeMap<String, String>> {
    match args.get("asked") {
        None | Some(Value::Null) => Ok(BTreeMap::new()),
        Some(Value::Object(map)) => map
            .iter()
            .map(|(id, at)| match at {
                Value::String(at) => Ok((id.clone(), at.clone())),
                _ => err("the argument 'asked' holds a time that is not text"),
            })
            .collect(),
        _ => err("the argument 'asked' is not a map"),
    }
}

/// A sequence number as JSON: a number, or decimal text where it is past 64 bits.
pub(crate) fn count(n: u128) -> Value {
    match u64::try_from(n) {
        Ok(n) => json!(n),
        Err(_) => json!(n.to_string()),
    }
}

pub(crate) fn outcome(o: &Outcome) -> &'static str {
    match o {
        Outcome::Accepted => "accepted",
        Outcome::Duplicate => "duplicate",
        Outcome::Recovered(_) => "recovered",
        Outcome::Duplicitous => "fork",
        Outcome::Receipted(_) => "receipted",
        Outcome::Escrowed(_) => "escrowed",
    }
}

/// What a log holds of one identifier.
pub(crate) fn identifier(log: &Log, pre: &str) -> Result<Value> {
    let Some(kel) = log.read(pre)? else {
        return Ok(Value::Null);
    };
    let Some(state) = kel.state() else {
        return Ok(Value::Null);
    };
    let (mut history, mut keys) = (Vec::new(), Vec::new());
    for sn in 0..=state.sn {
        let (Some(event), Some(at)) = (kel.event_at(sn)?, kel.state_at(sn)?) else {
            break;
        };
        history.push(json!({ "sn": count(sn), "type": event.ilk(), "said": event.said() }));
        keys.push(json!(at.keys));
    }
    let forks: Vec<Value> = kel
        .forks()?
        .iter()
        .map(|m| json!({ "sn": count(m.event.sn().unwrap_or(0)), "said": m.event.said() }))
        .collect();
    Ok(json!({
        "pre": pre,
        "sn": count(state.sn),
        "keys": state.keys,
        "keys_at": keys,
        "witnesses": state.witnesses,
        "witness_threshold": state.witness_threshold,
        "delegator": state.delegator,
        "duplicitous": kel.is_duplicitous(),
        "forks": forks,
        "superseded": count(kel.superseded_count()),
        "events": history,
    }))
}

/// The threshold of a registry's backers, where the caller gives one.
fn backer_threshold(args: &Args) -> Result<Option<u64>> {
    match args.contains_key("threshold") {
        true => number(args, "threshold", None).map(Some),
        false => Ok(None),
    }
}

/// A registry event with the credential's digest in `vi`, where the caller names one: for a
/// credential whose identifier is not its digest.
fn digest_named(event: Event, args: &Args) -> Result<Event> {
    match optional_text(args, "digest")? {
        Some(vi) => tel::with_digest(&event, &vi),
        None => Ok(event),
    }
}

/// Everything a verifier is handed, checked: each message and registry event is taken in or refused
/// with its reason, and each credential asked about gets a report.
fn verify_all(args: &Args) -> Result<Value> {
    let mut log = Log::new();
    let mut refused = Vec::new();
    let mut outcomes = Vec::new();
    for message in Message::parse_bytes(&bytes(args, "messages")?)? {
        let name = json!({ "pre": message.event.pre(), "sn": count(message.event.sn()?), "said": message.event.said(), "type": message.event.ilk() });
        match log.process(message) {
            Ok(o) => outcomes.push(json!({ "event": name, "outcome": outcome(&o) })),
            Err(e) => refused.push(json!({ "event": name, "reason": e.0 })),
        }
    }
    let mut registries = Registries::new();
    // A registry event may carry the place of its anchoring event and its backers' signatures.
    for raw in bytes_list(args, "registry_events")? {
        for message in Message::parse_bytes(&raw)? {
            let event = &message.event;
            let name = json!({ "pre": event.pre(), "sn": count(event.sn()?), "said": event.said(), "type": event.ilk() });
            if let Err(e) = registries.process_message(&message, &log) {
                refused.push(json!({ "event": name, "reason": e.0 }));
            }
        }
    }
    let credentials: Vec<Credential> = bytes_list(args, "credentials")?
        .iter()
        .map(|raw| Credential::from_bytes(raw))
        .collect::<Result<_>>()?;
    let resolve = |said: &str| credentials.iter().find(|c| c.said() == said).cloned();
    let asked_for = texts(args, "check")?;
    let (trusted, asked) = (trusted(args)?, asked(args)?);
    let last = |id: &str| asked.get(id).cloned();
    let policy = Policy {
        trusted: trusted.as_deref(),
        asked: Some(&last),
    };
    let states = registry::Registries::new();
    let held = Held {
        log: &log,
        registries: &registries,
        states: &states,
        credentials: &resolve,
        schemas: None,
    };
    let reports: Vec<Value> = credentials
        .iter()
        .filter(|c| asked_for.is_empty() || asked_for.iter().any(|a| a == c.said()))
        .map(|c| report(&verify::credential_under(c, &held, &policy)))
        .collect();
    let identifiers: Vec<Value> = log
        .identifiers()
        .map(|pre| identifier(&log, pre))
        .collect::<Result<_>>()?;
    Ok(
        json!({ "identifiers": identifiers, "outcomes": outcomes, "refused": refused, "reports": reports }),
    )
}

fn run(operation: &str, args: &Args) -> Result<Value> {
    match operation {
        "key" => {
            let key = Signer::from_qb64(&secret(args, "seed")?, flag(args, "transferable", true))?
                .public_key();
            Ok(json!({ "digest": key_digest(&key), "key": key }))
        }
        "incept" => {
            let keys = texts(args, "keys")?;
            let next = texts(args, "next")?;
            let terms = Inception {
                threshold: threshold(args, "threshold", keys.len())?,
                next_threshold: threshold(args, "next_threshold", next.len())?,
                witnesses: texts(args, "witnesses")?,
                witness_threshold: number(args, "witness_threshold", Some(0))?,
                config: texts(args, "config")?,
                data: list(args, "data"),
                self_addressing: flag(args, "self_addressing", true),
                delegator: optional_text(args, "delegator")?,
                keys,
                next,
            };
            event::incept_as(&terms, format(args)?).map(made)
        }
        "rotate" => {
            let keys = texts(args, "keys")?;
            let next = texts(args, "next")?;
            let terms = Rotation {
                pre: text(args, "pre")?,
                sn: number(args, "sn", None)?.into(),
                prior: text(args, "prior")?,
                threshold: threshold(args, "threshold", keys.len())?,
                next_threshold: threshold(args, "next_threshold", next.len())?,
                witness_threshold: number(args, "witness_threshold", Some(0))?,
                cuts: texts(args, "cuts")?,
                adds: texts(args, "adds")?,
                data: list(args, "data"),
                delegated: flag(args, "delegated", false),
                config: vec![],
                keys,
                next,
            };
            event::rotate_as(&terms, format(args)?).map(made)
        }
        "interact" => event::interact_as(
            &text(args, "pre")?,
            number(args, "sn", None)?.into(),
            &text(args, "prior")?,
            list(args, "data"),
            format(args)?,
        )
        .map(made),
        "seal" => Ok(
            json!({ "seal": event::seal(&text(args, "pre")?, number(args, "sn", None)?.into(), &text(args, "said")?) }),
        ),
        "sign" => {
            let signer = Signer::from_qb64(&secret(args, "seed")?, true)?;
            let signed = bytes(args, "text")?;
            if !flag(args, "indexed", true) {
                return Ok(json!({ "signature": signer.sign_qb64(&signed) }));
            }
            let mut signature =
                signer.sign_indexed(&signed, number(args, "index", Some(0))? as u32);
            // A key revealed at another place of the prior next-key list, or not committed to.
            match args.get("ondex") {
                None => {}
                Some(Value::Null) => signature.ondex = None,
                Some(_) => signature.ondex = Some(number(args, "ondex", None)? as u32),
            }
            Ok(json!({ "signature": signature.encode()? }))
        }
        "message" => {
            let event = event_arg(args, "event")?;
            let signed = signatures(args, "signatures")?;
            let mut message = match optional_text(args, "signer")? {
                // Signatures that name their signer: an identifier whose keys rotate, at the
                // establishment event given or at its latest.
                Some(pre) => {
                    let at = match optional_text(args, "signer_said")? {
                        Some(said) => Some((number(args, "signer_sn", None)?.into(), said)),
                        None => None,
                    };
                    let mut message = Message::new(event, vec![]);
                    message.endorsements.push(event::Endorsement {
                        pre,
                        at,
                        signatures: signed,
                    });
                    message
                }
                None => Message::new(event, signed),
            };
            message.witness_signatures = signatures(args, "witness_signatures")?;
            for receipt in list(args, "receipts") {
                let part = |name: &str| match receipt.get(name) {
                    Some(Value::String(text)) => Ok(text.clone()),
                    _ => err(format!("a receipt gives its '{name}' as text")),
                };
                let signature = crate::cesr::decode(&part("signature")?)?.1;
                message.receipts.push((part("key")?, signature));
            }
            if let Some(said) = optional_text(args, "source_said")? {
                message.seal_source = Some((number(args, "source_sn", None)?.into(), said));
            }
            // The parts an exchange message embeds, each with its own attachments at its path.
            for part in list(args, "parts") {
                let (Some(Value::String(path)), Some(Value::String(stream))) =
                    (part.get("path"), part.get("message"))
                else {
                    return err("a part gives its 'path' and its 'message' as text");
                };
                let Some(held) = Message::parse_bytes(stream.as_bytes())?.into_iter().next() else {
                    return err(format!("the part at {path} holds no message"));
                };
                message.pathed.push(event::Pathed::of(path, &held));
            }
            Ok(json!({ "message": encoded(&message)? }))
        }
        "registry" => match args.contains_key("backers") {
            true => tel::registry_incept_backed(
                &text(args, "issuer")?,
                &text(args, "nonce")?,
                &texts(args, "backers")?,
                backer_threshold(args)?,
            ),
            false => tel::registry_incept(&text(args, "issuer")?, &text(args, "nonce")?),
        }
        .map(made),
        "registry.rotate" => tel::registry_rotate(
            &text(args, "registry")?,
            &text(args, "prior")?,
            number(args, "sn", None)?.into(),
            &texts(args, "backers")?,
            &texts(args, "cuts")?,
            &texts(args, "adds")?,
            backer_threshold(args)?,
        )
        .map(made),
        "issue" => {
            let (credential, registry, dt) = (
                text(args, "credential")?,
                text(args, "registry")?,
                text(args, "dt")?,
            );
            let event = match optional_text(args, "management")? {
                Some(said) => tel::backed_issue(
                    &credential,
                    &registry,
                    number(args, "management_sn", None)?.into(),
                    &said,
                    &dt,
                )?,
                None => tel::issue(&credential, &registry, &dt)?,
            };
            digest_named(event, args).map(made)
        }
        "revoke" => {
            let (credential, registry, prior, dt) = (
                text(args, "credential")?,
                text(args, "registry")?,
                text(args, "prior")?,
                text(args, "dt")?,
            );
            let event = match optional_text(args, "management")? {
                Some(said) => tel::backed_revoke(
                    &credential,
                    &registry,
                    number(args, "management_sn", None)?.into(),
                    &said,
                    &prior,
                    &dt,
                )?,
                None => tel::revoke(&credential, &registry, &prior, &dt)?,
            };
            digest_named(event, args).map(made)
        }
        "credential" => {
            let made = match args.contains_key("version") || args.contains_key("kind") {
                true => acdc::credential_as(&terms(args)?, format(args)?)?,
                false => acdc::credential(&terms(args)?)?,
            };
            Ok(json!({ "credential": given(&made.raw), "said": made.said() }))
        }
        "said" => {
            let label = optional_text(args, "label")?.unwrap_or_else(|| "d".into());
            let mut data = args
                .get("data")
                .and_then(Value::as_object)
                .cloned()
                .ok_or_else(|| {
                    crate::Error("the argument 'data' is missing or is not a map".into())
                })?;
            data.entry(label.clone()).or_insert(Value::Null);
            let done = crate::said::saidify(&data, &[&label])?;
            Ok(json!({ "said": done.get(&label), "data": done }))
        }
        "verify" => verify_all(args),
        other => match pure::run(other, args).or_else(|| party::run(other, args)) {
            Some(answer) => answer,
            None => err(format!("'{other}' is not an operation of this crate")),
        },
    }
}

/// One operation over JSON: see the module's table. Every text of the arguments and of the answer
/// that is held in this crate, a secret among them, is wiped before it returns; the text handed
/// in and the text handed back are the caller's.
pub fn call(operation: &str, arguments: &str) -> String {
    // A refusal says where the text goes wrong and not what is there, which may be a secret.
    let args = serde_json::from_str::<Args>(arguments)
        .map(|args| wipe::Json(Value::Object(args)))
        .or_else(|e| {
            err(format!(
                "the arguments are not a JSON map: line {}, column {}",
                e.line(),
                e.column()
            ))
        });
    let answer = args.and_then(|args| {
        let map = args.as_object().expect("parsed as a map");
        run(operation, map)
    });
    let value = wipe::Json(match answer {
        Ok(Value::Object(mut map)) => {
            map.insert("ok".into(), Value::Bool(true));
            Value::Object(map)
        }
        Ok(other) => json!({ "ok": true, "value": other }),
        Err(e) => json!({ "ok": false, "error": e.0 }),
    });
    std::mem::take(&mut *wipe::json(&value))
}
