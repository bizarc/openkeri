//! The operations that need no party: each is handed all it works on.

use serde_json::{json, Value};

use super::{
    bytes, err, event_arg, flag, format, given, map, number, optional_bytes, optional_secret,
    optional_text, sad, secret, terms, text, texts, tier, Args,
};
use crate::acdc::Credential;
use crate::cesr;
use crate::endpoint::{Endpoints, Oobi};
use crate::error::Result;
use crate::event::{Event, Message};
use crate::group::{self, Proposal};
use crate::ipex::{self, Envelope, Issuance};
use crate::keys::Algorithm;
use crate::registry::{self, Blinded, TypedMedia};
use crate::routed::{self, Heading};
use crate::{bulk, keep, merkle, namespace, registrar, salt, schema, stream};

fn heading<'a>(sender: &'a str, dt: &'a str, route: &'a str) -> Heading<'a> {
    Heading { sender, dt, route }
}

fn written(event: Event) -> Value {
    json!({ "message": given(&event.raw), "said": event.said() })
}

fn transaction(made: registry::Transaction) -> Result<Value> {
    Ok(json!({
        "event": given(&made.raw),
        "said": made.said(),
        "registry": made.registry(),
        "seal": made.anchor()?,
    }))
}

fn algorithm(args: &Args) -> Result<Algorithm> {
    Ok(match optional_text(args, "algorithm")?.as_deref() {
        None | Some("ed25519") => Algorithm::Ed25519,
        Some("secp256k1") => Algorithm::Secp256k1,
        Some("secp256r1") => Algorithm::Secp256r1,
        Some("ed448") => Algorithm::Ed448,
        Some(other) => return err(format!("'{other}' is not a signing algorithm")),
    })
}

/// The keys of the argument `secret`, URL-safe Base64 with any spaces left out, under the
/// argument `stem` or the stem given.
#[cfg(feature = "hkdf")]
fn derived(args: &Args, stem: &str) -> Result<keep::Derived> {
    let mut text = secret(args, "secret")?;
    text.retain(|c| !c.is_whitespace());
    let secret = zeroize::Zeroizing::new(cesr::b64_decode(&text)?);
    keep::Derived::new(
        &secret,
        &optional_text(args, "stem")?.unwrap_or_else(|| stem.to_string()),
    )
}

/// The log handed to a recovery, read as a validator reads it, and the identifier it recovers:
/// the one named in `pre`, or the log's only one.
fn recovery_log(args: &Args) -> Result<(crate::kel::Log, String)> {
    use crate::event::Message;
    let mut log = crate::kel::Log::new();
    for message in Message::parse_bytes(&bytes(args, "kel")?)? {
        log.process(message)?;
    }
    let pre = match optional_text(args, "pre")? {
        Some(pre) => pre,
        None => {
            let all: Vec<&String> = log.identifiers().collect();
            match all.as_slice() {
                [one] => one.to_string(),
                _ => {
                    return crate::error::err(
                        "the log holds more than one identifier: name it with 'pre'",
                    )
                }
            }
        }
    };
    if log.latest(&pre)?.is_none() {
        return crate::error::err(format!("the log holds no events of {pre}"));
    }
    Ok((log, pre))
}

/// The events of the log from `from` on: those a recovery rotation at `from` supersedes.
fn events_from(kel: &crate::kel::Kel, from: u128) -> Result<Vec<Value>> {
    kel.messages()
        .skip(usize::try_from(from).unwrap_or(usize::MAX))
        .map(|m| {
            let m = m?;
            Ok(json!({
                "sn": super::count(m.event.sn().unwrap_or(0)),
                "type": m.event.ilk(),
                "said": m.event.said(),
                "seals": m
                    .event
                    .anchors()
                    .iter()
                    .filter(|a| crate::seal::Seal::of(a).is_some())
                    .count(),
            }))
        })
        .collect()
}

/// Where a recovery rotation over the log given can be, and the events after the last
/// establishment event, which a rotation at an earlier place supersedes.
fn recovery_places(args: &Args) -> Result<Value> {
    let (log, pre) = recovery_log(args)?;
    let kel = log.kel(&pre).expect("checked to hold events");
    let state = kel.state().expect("checked to hold events");
    let places = keep::recovery_places(&kel)?;
    let fork = kel.forks()?.iter().filter_map(|m| m.event.sn().ok()).min();
    Ok(json!({
        "pre": pre,
        "from": super::count(*places.start()),
        "to": super::count(*places.end()),
        "end": super::count(state.sn + 1),
        "fork": fork.map(super::count),
        "events": events_from(&kel, *places.start())?,
    }))
}

/// The exit rotation a recovery code signs, over the log given: at the end of the log, or at
/// the sequence number `sn`, where it supersedes the interactions from there on.
#[cfg(feature = "hkdf")]
fn recovery_rotate(args: &Args) -> Result<Value> {
    let (mut log, pre) = recovery_log(args)?;
    let kel = log.kel(&pre).expect("checked to hold events");
    let state = kel.state().cloned().expect("checked to hold events");
    let places = keep::recovery_places(&kel)?;
    let end = state.sn + 1;
    let sn = match args.contains_key("sn") {
        true => u128::from(number(args, "sn", None)?),
        false => end,
    };
    if sn < *places.start() {
        return crate::error::err(format!(
            "a recovery rotation supersedes only interactions that no rotation follows (KERI rule A0): the log's last establishment event is at sequence number {}, so the rotation is at {} or later, not {sn}",
            state.last_establishment,
            places.start()
        ));
    }
    if sn > end {
        return crate::error::err(format!(
            "the log ends at sequence number {}: the rotation is at {end} or earlier, not {sn}",
            state.sn
        ));
    }
    if sn > *places.end() {
        let at = places.end();
        return crate::error::err(format!(
            "the log holds two versions of the event at sequence number {at}: a rotation at {sn} would build on one of them, and a validator that holds the other would not take it. Recover from sequence number {at} or earlier: a rotation there supersedes both"
        ));
    }
    let prior = kel
        .state_at(sn - 1)?
        .expect("a place follows an event the log holds")
        .into_owned();
    let superseded = events_from(&kel, sn)?;
    let format = kel
        .event_at(state.sn)?
        .expect("checked to hold events")
        .format();
    drop(kel);
    let next = texts(args, "next")?;
    if next.is_empty() {
        return crate::error::err(
            "an exit rotation commits to the next keys of the new wallet: 'next' is empty",
        );
    }
    let made = derived(args, keep::RECOVERY_STEM)?.key(0, 0, true)?;
    let message = keep::exit_rotation(
        &made,
        &prior,
        next.clone(),
        super::threshold(args, "next_threshold", next.len())?,
        format,
    )?;
    let place = message.signatures[0].ondex;
    // The rotation is checked as a validator would check it, holding it where it waits for
    // witness receipts.
    let outcome = log.receive(message.clone(), crate::kel::Source::Remote)?;
    Ok(json!({
        "message": super::encoded(&message)?,
        "event": given(&message.event.raw),
        "said": message.event.said(),
        "sn": super::count(sn),
        "key": made.signer.public_key(),
        "place": place,
        "outcome": super::outcome(&outcome),
        "superseded": superseded,
        "delegated": state.delegator.is_some(),
        "witnesses": state.witnesses,
    }))
}

fn leaves(args: &Args) -> Result<(String, Vec<String>)> {
    let code = optional_text(args, "code")?.unwrap_or_else(|| cesr::DIGEST.to_string());
    Ok((code, texts(args, "leaves")?))
}

fn schemas(args: &Args) -> Vec<Value> {
    args.get("schemas")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn envelope_of<'a>(
    from: &'a str,
    to: &'a str,
    dt: &'a str,
    note: &'a str,
    nonce: &'a str,
    args: &Args,
) -> Result<Envelope<'a>> {
    Ok(Envelope {
        from,
        to,
        dt,
        note,
        format: format(args)?,
        nonce,
    })
}

fn prior(args: &Args, name: &str) -> Result<Option<Event>> {
    optional_bytes(args, name)?
        .map(|raw| Event::from_bytes(crate::acdc::kind_at(&raw)?, &raw))
        .transpose()
}

/// A part a message embeds, given as it travels: its body, then any attachments of its own.
fn travelling(args: &Args, name: &str) -> Result<Option<Message>> {
    let Some(raw) = optional_bytes(args, name)? else {
        return Ok(None);
    };
    match Message::parse_bytes(&raw)?.into_iter().next() {
        Some(message) => Ok(Some(message)),
        None => err(format!("'{name}' holds no message")),
    }
}

fn exchange_step(step: &str, args: &Args) -> Result<Value> {
    let (from, to, dt) = (text(args, "from")?, text(args, "to")?, text(args, "dt")?);
    let note = optional_text(args, "note")?.unwrap_or_default();
    let nonce = optional_text(args, "nonce")?.unwrap_or_default();
    let envelope = envelope_of(&from, &to, &dt, &note, &nonce, args)?;
    let given_credential = travelling(args, "credential")?;
    let credential = || match &given_credential {
        Some(message) => Credential::from_bytes(&message.event.raw),
        None => Credential::from_bytes(&bytes(args, "credential")?),
    };
    let (issuance_given, anchor_given) = match step {
        "grant" => (travelling(args, "issuance")?, travelling(args, "anchor")?),
        _ => (None, None),
    };
    let answered = prior(args, "answers")?;
    let needed = || {
        answered
            .as_ref()
            .ok_or_else(|| crate::Error("the argument 'answers' is missing".into()))
    };
    let made = match step {
        "apply" => ipex::apply(
            &envelope,
            args.get("schema").cloned().unwrap_or(Value::Null),
            args.get("attributes").cloned().unwrap_or_else(|| json!({})),
        )?,
        "offer" => ipex::offer(&envelope, &credential()?, answered.as_ref())?,
        "agree" => ipex::agree(&envelope, needed()?)?,
        "grant" => {
            let issuance = Issuance {
                iss: issuance_given.as_ref().map(|m| m.event.ked.clone()),
                anc: anchor_given.as_ref().map(|m| m.event.ked.clone()),
            };
            ipex::grant(&envelope, &credential()?, &issuance, answered.as_ref())?
        }
        "admit" => ipex::admit(&envelope, needed()?)?,
        "spurn" => ipex::spurn(&envelope, needed()?)?,
        other => {
            return err(format!(
                "'{other}' is not a step of the credential exchange"
            ))
        }
    };
    // Each part given with attachments of its own goes with the message at its path, for the
    // `message` operation to attach once the message is signed.
    let mut parts = Vec::new();
    for (label, given_part) in [
        ("acdc", &given_credential),
        ("iss", &issuance_given),
        ("anc", &anchor_given),
    ] {
        let Some(part) = given_part else { continue };
        let travels = part.encode_bytes()?;
        if travels == part.event.raw {
            continue;
        }
        if let Some((_, path)) = routed::embedded(&made, label) {
            parts.push(json!({ "path": path, "message": given(&travels) }));
        }
    }
    let mut answer = written(made);
    answer["parts"] = Value::Array(parts);
    Ok(answer)
}

pub(super) fn run(operation: &str, args: &Args) -> Option<Result<Value>> {
    Some(match operation {
        "namespace.split" => (|| {
            let id = text(args, "id")?;
            let split = namespace::split(&id)?;
            Ok(json!({ "pre": split.prefix, "rest": split.rest }))
        })(),
        "salt.new" => keep::new_salt().map(|salt| json!({ "salt": salt.as_str() })),
        // A secret sealed to the X25519 key that goes with an identifier's signing key: only
        // the holder of that key opens it (`party.keeper.decrypt`).
        #[cfg(feature = "x25519")]
        "cipher.encrypt" => (|| {
            let mut once = zeroize::Zeroizing::new([0u8; 32]);
            keep::entropy(&mut once[..])?;
            let public = crate::cipher::public_from_signing_key(&text(args, "key")?)?;
            let cipher = crate::cipher::encrypt_secret(&public, &secret(args, "secret")?, &once)?;
            Ok(json!({ "cipher": cipher }))
        })(),
        // The X25519 keys that go with an Ed25519 seed, or the public one that goes with a
        // signing key: where an HPKE cipher is sealed to, and what opens it.
        #[cfg(feature = "hpke")]
        "hpke.key" => (|| match optional_secret(args, "seed")? {
            Some(_) if args.contains_key("key") => {
                err("the keys come from 'seed' or from 'key', and both are given")
            }
            Some(seed) => {
                let signing = crate::keys::Signer::from_qb64(&seed, true)?.public_key();
                let public = crate::cipher::public_from_signing_key(&signing)?;
                let private = crate::cipher::private_from_seed(&seed)?;
                Ok(json!({ "public": public, "private": private.as_str() }))
            }
            None => {
                let public = crate::cipher::public_from_signing_key(&text(args, "key")?)?;
                Ok(json!({ "public": public }))
            }
        })(),
        #[cfg(feature = "hpke")]
        "hpke.seal" => (|| {
            let mut once = zeroize::Zeroizing::new([0u8; 32]);
            keep::entropy(&mut once[..])?;
            let plain = zeroize::Zeroizing::new(bytes(args, "plain")?);
            let cipher = crate::cipher::encrypt_hpke(
                &text(args, "public")?,
                &optional_bytes(args, "info")?.unwrap_or_default(),
                &optional_bytes(args, "aad")?.unwrap_or_default(),
                &plain,
                &once,
            )?;
            Ok(json!({ "cipher": cipher }))
        })(),
        #[cfg(feature = "hpke")]
        "hpke.open" => (|| {
            let plain = crate::cipher::decrypt_hpke(
                &text(args, "cipher")?,
                &secret(args, "private")?,
                &optional_bytes(args, "info")?.unwrap_or_default(),
                &optional_bytes(args, "aad")?.unwrap_or_default(),
            )?;
            // Not `json!`, which would copy the plaintext and leave the first copy unwiped.
            Ok(crate::wipe::labelled("plain", given(&plain)))
        })(),
        "salt.nonce" => (|| {
            let raw = salt::raw(&secret(args, "salt")?)?;
            let nonce = salt::nonce(&raw, &text(args, "path")?, tier(args)?)?;
            Ok(json!({ "nonce": nonce }))
        })(),
        "keep.key" => (|| {
            let sequence = keep::Sequence::new(
                &secret(args, "salt")?,
                &optional_text(args, "stem")?.unwrap_or_default(),
                tier(args)?,
            )?
            .of(algorithm(args)?);
            let (ridx, kidx) = (
                number(args, "ridx", Some(0))?.into(),
                number(args, "kidx", Some(0))?.into(),
            );
            let made = sequence.key(ridx, kidx, flag(args, "transferable", true))?;
            Ok(
                json!({ "seed": made.seed.as_str(), "key": made.signer.public_key(), "path": sequence.path(ridx, kidx) }),
            )
        })(),
        "keep.passcode" => (|| {
            let (seed, key) = keep::passcode(&secret(args, "passcode")?, tier(args)?)?;
            Ok(json!({ "seed": seed.as_str(), "key": key }))
        })(),
        #[cfg(feature = "hkdf")]
        "keep.derive" => (|| {
            let derived = derived(args, keep::PASSKEY_STEM)?.of(algorithm(args)?);
            let (ridx, kidx) = (
                number(args, "ridx", Some(0))?.into(),
                number(args, "kidx", Some(0))?.into(),
            );
            let made = derived.key(ridx, kidx, flag(args, "transferable", true))?;
            let key = made.signer.public_key();
            Ok(json!({
                "seed": made.seed.as_str(),
                "digest": crate::keys::key_digest(&key),
                "key": key,
                "path": derived.path(ridx, kidx),
            }))
        })(),
        #[cfg(feature = "hkdf")]
        "recovery.key" => (|| {
            let made = derived(args, keep::RECOVERY_STEM)?.key(0, 0, true)?;
            let key = made.signer.public_key();
            Ok(json!({ "digest": crate::keys::key_digest(&key), "key": key }))
        })(),
        #[cfg(feature = "hkdf")]
        "recovery.rotate" => recovery_rotate(args),
        "recovery.places" => recovery_places(args),
        #[cfg(feature = "codes")]
        "codes.authorization" => (|| {
            let header = crate::codes::authorization(&secret(args, "secret")?, &text(args, "dt")?)?;
            Ok(json!({ "authorization": header }))
        })(),
        "schema.said" => (|| {
            let done = schema::saidify(&map(args, "schema")?)?;
            Ok(json!({ "said": schema::said(&done)?, "schema": done }))
        })(),
        "schema.check" => (|| {
            let held = map(args, "schema")?;
            match flag(args, "issued", false) {
                true => schema::check_issued(&held)?,
                false => schema::check(&held)?,
            }
            Ok(json!({ "said": schema::said(&held)? }))
        })(),
        "schema.follows" => schema::follows(
            &match map(args, "older") {
                Ok(older) => older,
                Err(e) => return Some(Err(e)),
            },
            &match map(args, "newer") {
                Ok(newer) => newer,
                Err(e) => return Some(Err(e)),
            },
            flag(args, "breaking", false),
        )
        .map(|()| json!({})),
        "schema.validate" => (|| {
            let held = map(args, "schema")?;
            let others = schemas(args);
            let resolve = |said: &str| {
                others
                    .iter()
                    .find(|s| s.get("$id").and_then(Value::as_str) == Some(said))
                    .cloned()
            };
            let errors = match optional_bytes(args, "credential")? {
                Some(raw) => {
                    let credential = Credential::from_bytes(&raw)?;
                    match flag(args, "full", false) {
                        true => schema::validate_full(&held, &credential, &resolve)?,
                        false => schema::validate(&held, &credential, &resolve)?,
                    }
                }
                None => {
                    let value = args.get("value").cloned().unwrap_or(Value::Null);
                    schema::validate_value(&held, &value, &resolve)?
                }
            };
            Ok(json!({ "valid": errors.is_empty(), "errors": errors }))
        })(),
        "merkle.root" => (|| {
            let (code, leaves) = leaves(args)?;
            Ok(json!({ "root": merkle::root(&code, &leaves)? }))
        })(),
        "merkle.proof" => (|| {
            let (code, leaves) = leaves(args)?;
            let index = number(args, "index", None)? as usize;
            let proof = merkle::proof(&code, &leaves, index)?;
            Ok(json!({ "proof": proof.to_json(), "root": merkle::root(&code, &leaves)? }))
        })(),
        "merkle.verify" => (|| {
            let proof = merkle::Proof::read(args.get("proof").unwrap_or(&Value::Null))?;
            let holds = proof.holds(&text(args, "root")?, text(args, "leaf")?.as_bytes());
            Ok(json!({ "holds": holds }))
        })(),
        "merkle.seal" => (|| {
            let root = text(args, "root")?;
            let seal = match flag(args, "typed", true) {
                true => merkle::typed_seal(&root)?,
                false => merkle::seal(&root)?,
            };
            Ok(json!({ "seal": seal.to_json() }))
        })(),
        "bulk.issue" => (|| {
            let raw = salt::raw(&secret(args, "salt")?)?;
            let copies = number(args, "copies", None)? as usize;
            let recipients = texts(args, "recipients")?;
            let each = |k: usize, terms: &mut crate::acdc::Terms| {
                if let Some(recipient) = recipients.get(k) {
                    terms.recipient = Some(recipient.clone());
                }
            };
            let set = bulk::issue_each(
                &terms(args)?,
                copies,
                &raw,
                tier(args)?,
                format(args)?,
                &each,
            )?;
            let copies: Vec<Value> = set
                .credentials
                .iter()
                .enumerate()
                .map(|(k, credential)| {
                    let tree = set.tree_proof(k)?;
                    Ok(json!({
                        "credential": given(&credential.raw),
                        "said": credential.said(),
                        "factor": set.factors[k],
                        "inclusion": tree.inclusion.to_json(),
                    }))
                })
                .collect::<Result<_>>()?;
            Ok(json!({
                "copies": copies,
                "blinded": set.blinded,
                "aggregate": set.aggregate,
                "seal": set.seal()?.to_json(),
                "root": set.root()?,
                "root_seal": set.root_seal()?.to_json(),
            }))
        })(),
        "registry.incept" => registry::incept(
            &match text(args, "issuer") {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
            &optional_text(args, "nonce")
                .ok()
                .flatten()
                .unwrap_or_default(),
            &optional_text(args, "dt").ok().flatten().unwrap_or_default(),
            match format(args) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            },
        )
        .and_then(transaction),
        "registry.update" => (|| {
            let (rd, sn, prior, dt) = (
                text(args, "registry")?,
                number(args, "sn", None)?.into(),
                text(args, "prior")?,
                text(args, "dt")?,
            );
            let made = match optional_text(args, "block")? {
                Some(b) => registry::blind_update(&rd, sn, &prior, &dt, &b, format(args)?)?,
                None => registry::update(
                    &rd,
                    sn,
                    &prior,
                    &dt,
                    &text(args, "credential")?,
                    &text(args, "state")?,
                    format(args)?,
                )?,
            };
            transaction(made)
        })(),
        "registry.blind" => (|| {
            let raw = salt::raw(&secret(args, "salt")?)?;
            let sn = number(args, "sn", None)?.into();
            Ok(json!({ "nonce": registry::blind(&raw, sn, tier(args)?)? }))
        })(),
        "registry.block" => (|| {
            let (u, td, ts) = (
                text(args, "nonce")?,
                optional_text(args, "credential")?.unwrap_or_default(),
                optional_text(args, "state")?.unwrap_or_default(),
            );
            let block = match optional_text(args, "bound_said")? {
                Some(bd) => {
                    Blinded::bound(&u, &td, &ts, number(args, "bound_sn", None)?.into(), &bd)?
                }
                None => Blinded::new(&u, &td, &ts)?,
            };
            Ok(
                json!({ "said": block.d, "block": block.text()?, "attachment": block.attachment()? }),
            )
        })(),
        "registry.unblind" => (|| {
            let (credentials, states) = (texts(args, "credentials")?, texts(args, "states")?);
            let credentials: Vec<&str> = credentials.iter().map(String::as_str).collect();
            let states: Vec<&str> = states.iter().map(String::as_str).collect();
            let bound_said = optional_text(args, "bound_said")?;
            let bound = match &bound_said {
                Some(bd) => Some((number(args, "bound_sn", None)?.into(), bd.as_str())),
                None => None,
            };
            let found = registry::unblind(
                &text(args, "block")?,
                &text(args, "nonce")?,
                &credentials,
                &states,
                bound,
            );
            Ok(match found {
                Some(block) => {
                    json!({ "found": true, "credential": block.td, "state": block.ts, "attachment": block.attachment()? })
                }
                None => json!({ "found": false }),
            })
        })(),
        "registry.media" => (|| {
            let block = TypedMedia::new(
                &text(args, "nonce")?,
                &text(args, "media_type")?,
                &text(args, "value")?,
            )?;
            Ok(
                json!({ "said": block.d, "block": block.text()?, "attachment": TypedMedia::attach(std::slice::from_ref(&block))? }),
            )
        })(),
        "routed.query" | "routed.prod" => (|| {
            let (sender, dt, route) = (
                text(args, "sender")?,
                text(args, "dt")?,
                text(args, "route")?,
            );
            let back = optional_text(args, "return_route")?.unwrap_or_default();
            let q = sad(args, "q")?;
            let heading = heading(&sender, &dt, &route);
            Ok(written(match operation {
                "routed.query" => routed::query(heading, &back, q, format(args)?)?,
                _ => routed::prod(heading, &back, q, format(args)?)?,
            }))
        })(),
        "routed.reply" | "routed.bare" => (|| {
            let (sender, dt, route) = (
                text(args, "sender")?,
                text(args, "dt")?,
                text(args, "route")?,
            );
            let a = sad(args, "a")?;
            let heading = heading(&sender, &dt, &route);
            Ok(written(match operation {
                "routed.reply" => routed::reply(heading, a, format(args)?)?,
                _ => routed::bare(heading, a, format(args)?)?,
            }))
        })(),
        "routed.exchange" => (|| {
            let (sender, dt, route) = (
                text(args, "sender")?,
                text(args, "dt")?,
                text(args, "route")?,
            );
            let receiver = optional_text(args, "receiver")?.unwrap_or_default();
            let heading = heading(&sender, &dt, &route);
            let (q, a) = (sad(args, "q")?, sad(args, "a")?);
            if flag(args, "incept", false) {
                let nonce = text(args, "nonce")?;
                return Ok(written(routed::exchange_incept(
                    heading,
                    &receiver,
                    &nonce,
                    q,
                    a,
                    format(args)?,
                )?));
            }
            let (x, p) = (
                optional_text(args, "transaction")?,
                optional_text(args, "prior")?,
            );
            let within = match (&x, &p) {
                (None, None) => None,
                _ => Some((x.as_deref().unwrap_or(""), p.as_deref().unwrap_or(""))),
            };
            let embeds = sad(args, "embeds")?;
            let embeds: Vec<(&str, Value)> = embeds
                .iter()
                .map(|(k, v)| (k.as_str(), v.clone()))
                .collect();
            let e = match embeds.is_empty() {
                true => crate::said::Sad::new(),
                false => routed::embed(embeds)?,
            };
            Ok(written(routed::exchange_with(
                heading,
                &receiver,
                within,
                q,
                a,
                e,
                format(args)?,
            )?))
        })(),
        "endpoint.role" => (|| {
            let (sender, dt) = (text(args, "cid")?, text(args, "dt")?);
            Ok(written(Endpoints::role_reply(
                heading(&sender, &dt, ""),
                &sender,
                &text(args, "role")?,
                &text(args, "eid")?,
                flag(args, "allow", true),
                format(args)?,
            )?))
        })(),
        "endpoint.location" => (|| {
            let (sender, dt) = (text(args, "eid")?, text(args, "dt")?);
            Ok(written(Endpoints::location_reply(
                heading(&sender, &dt, ""),
                &sender,
                &text(args, "scheme")?,
                &optional_text(args, "url")?.unwrap_or_default(),
                format(args)?,
            )?))
        })(),
        "oobi.parse" => (|| {
            let oobi = Oobi::parse(&text(args, "url")?)?;
            Ok(
                json!({ "url": oobi.url, "id": oobi.id, "role": oobi.role, "eid": oobi.eid, "name": oobi.name, "blind": oobi.is_blind(), "well_known": oobi.is_well_known() }),
            )
        })(),
        "oobi.reply" => (|| {
            let (sender, dt, cid) = (text(args, "sender")?, text(args, "dt")?, text(args, "cid")?);
            let urls = texts(args, "urls")?;
            let urls: Vec<&str> = urls.iter().map(String::as_str).collect();
            Ok(written(Oobi::reply(
                heading(&sender, &dt, ""),
                &cid,
                &text(args, "role")?,
                &urls,
                format(args)?,
            )?))
        })(),
        "group.propose" => (|| {
            let (member, dt) = (text(args, "member")?, text(args, "dt")?);
            let (signing, rotating) = (texts(args, "signing")?, texts(args, "rotating")?);
            let event = event_arg(args, "event")?;
            let proposal = Proposal {
                member: &member,
                dt: &dt,
                signing: &signing,
                rotating: &rotating,
                event: &event,
            };
            let receiver = optional_text(args, "receiver")?.unwrap_or_default();
            Ok(written(group::propose(
                &proposal,
                &receiver,
                format(args)?,
            )?))
        })(),
        "registrar.announce" => (|| {
            let (sender, dt, route) = (
                text(args, "sender")?,
                text(args, "dt")?,
                text(args, "route")?,
            );
            let fields = sad(args, "metadata")?;
            let fields: Vec<(&str, Value)> = fields
                .iter()
                .map(|(k, v)| (k.as_str(), v.clone()))
                .collect();
            let metadata = registrar::describe(fields)?;
            let bare =
                registrar::announce(heading(&sender, &dt, &route), &metadata, format(args)?)?;
            Ok(json!({ "message": given(&bare.raw), "said": bare.said(), "metadata": metadata }))
        })(),
        "stream.annotate" => bytes(args, "stream")
            .and_then(|raw| stream::annotate(&raw))
            .map(|text| json!({ "text": text })),
        "stream.deannotate" => {
            text(args, "text").map(|t| json!({ "stream": stream::deannotate(&t) }))
        }
        step if step.starts_with("ipex.") => exchange_step(&step[5..], args),
        _ => return None,
    })
}
