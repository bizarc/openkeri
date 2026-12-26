//! `keri.cesr`: the stream a controller publishes beside `did.json`, written from what the
//! controller holds and read back into logs, registries and replies that verified.

use openkeri::acdc::{Credential, Signed};
use openkeri::endpoint::{self, Endpoints, Oobi};
use openkeri::event::Message;
use openkeri::kel::{self, Log, Source};
use openkeri::seal::Seal;
use openkeri::tel::{Registries, Status};

use crate::aliases::is_designation;
use crate::{delegator_oobi, err, Result};

/// The media type of `keri.cesr`.
pub const STREAM_TYPE: &str = "application/cesr";

/// What a controller holds of its identifier: the source of both files.
#[derive(Clone, Copy)]
pub struct Controller<'a> {
    pub log: &'a Log,
    pub endpoints: &'a Endpoints,
    pub registries: &'a Registries,
    /// The credentials the controller issued. Those of designated aliases are published.
    pub credentials: &'a [Credential],
    /// For a delegated identifier: an introduction (OOBI URL) to its delegator. With none,
    /// [`crate::delegator_oobi`] makes one from the delegator's witnesses.
    pub delegator_oobi: Option<&'a str>,
}

/// What a stream gave, each part verified: see [`read`].
pub struct Verified {
    pub log: Log,
    pub endpoints: Endpoints,
    pub registries: Registries,
    /// The designated aliases credentials of the identifier, issued or not.
    pub credentials: Vec<Credential>,
}

/// The logs an identifier's log needs to verify, the identifier's last: each delegator up the
/// chain, from the root down.
fn chain(log: &Log, aid: &str) -> Result<Vec<String>> {
    let mut chain = vec![aid.to_string()];
    loop {
        let last = chain.last().expect("one at least");
        let Some(kel) = log.read(last)? else {
            return err(format!("the log of {last} is not held"));
        };
        let Some(state) = kel.state() else {
            return err(format!("the log of {last} has no event"));
        };
        match &state.delegator {
            Some(delegator) if chain.contains(delegator) => {
                return err(format!("the delegators of {aid} form a circle"))
            }
            Some(delegator) => chain.push(delegator.clone()),
            None => break,
        }
    }
    chain.reverse();
    Ok(chain)
}

/// The `keri.cesr` of `aid`, in the order the reference implementation writes it: the key
/// event logs (each delegator's first), the signed replies behind each service, then for each
/// designated aliases credential its registry's events, its own events, and the credential with
/// the place of its issuance.
pub fn write(aid: &str, source: &Controller) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for pre in chain(source.log, aid)? {
        let kel = source.log.read(&pre)?.expect("held: the chain read it");
        for message in kel.messages() {
            out.extend(message?.encode_bytes()?);
        }
    }
    let kel = source.log.read(aid)?.expect("held: the chain read it");
    let state = kel.state().expect("an event: the chain read it");
    let mut replies: Vec<Vec<u8>> = Vec::new();
    for witness in &state.witnesses {
        replies.extend(source.endpoints.location_proofs(witness)?);
    }
    for role in ["mailbox", "agent"] {
        replies.extend(source.endpoints.proofs(aid, role, source.log)?);
    }
    // The location of the delegator's witness that the delegator's service names, so that a
    // resolver holds the service to it.
    if let Some(delegator) = &state.delegator {
        let url = delegator_oobi(
            source.log,
            source.endpoints,
            delegator,
            source.delegator_oobi,
        )?;
        if let Some(witness) = Oobi::parse(&url)?.eid {
            replies.extend(source.endpoints.location_proofs(&witness)?);
        }
    }
    for (at, reply) in replies.iter().enumerate() {
        if !replies[..at].contains(reply) {
            out.extend(reply);
        }
    }
    let mut designations: Vec<&Credential> = source
        .credentials
        .iter()
        .filter(|credential| is_designation(credential, aid))
        .collect();
    designations.sort_by(|a, b| a.said().cmp(b.said()));
    designations.dedup_by(|a, b| a.said() == b.said());
    let mut registries: Vec<&str> = Vec::new();
    for credential in designations {
        let Some(registry) = credential.registry() else {
            return err(format!(
                "the designated aliases credential {} names no registry",
                credential.said()
            ));
        };
        if source.registries.status(registry, credential.said())? == Status::NotIssued {
            continue;
        }
        // The registry's own events once, then the events of this credential.
        let all = source
            .registries
            .replay(registry, Some(credential.said()), source.log)?;
        let mut issuance = None;
        for message in &all {
            let own = message.event.pre() == credential.said();
            if own && message.event.ilk() == "iss" {
                issuance = Some(message.event.said().to_string());
            }
            if own || !registries.contains(&registry) {
                out.extend(message.encode_bytes()?);
            }
        }
        registries.push(registry);
        let Some(issuance) = issuance else {
            return err(format!(
                "the registry {registry} did not give the issuance of {}",
                credential.said()
            ));
        };
        let mut signed = Signed::new(credential.clone());
        signed.message.seals = vec![Seal::Event {
            i: credential.said().into(),
            s: 0,
            d: issuance,
        }];
        out.extend(signed.encode()?);
    }
    Ok(out)
}

/// Reads the `keri.cesr` of `aid`. Every message must verify and be taken in: a key event with
/// its signatures and its witnesses' receipts, a registry event with its anchor, a reply with
/// its signature. A message of any other kind, a message that waits for something the stream
/// does not have, a credential that is not one of designated aliases by `aid`, and a fork in
/// the log of `aid` or of a delegator above it are each an error.
///
/// With `upto`, the key events of `aid` after that sequence number are left out, and what then
/// cannot verify without them is left out too: this is the identifier as it stood at that
/// event.
pub fn read(bytes: &[u8], aid: &str, upto: Option<u128>) -> Result<Verified> {
    let strict = upto.is_none();
    let (mut events, mut registry_events, mut replies, mut credentials) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for message in Message::parse_bytes(bytes)? {
        let ilk = message.event.ilk().to_string();
        match ilk.as_str() {
            "icp" | "rot" | "ixn" | "dip" | "drt" => events.push(message),
            "vcp" | "vrt" | "iss" | "rev" | "bis" | "brv" => registry_events.push(message),
            "rpy" => replies.push(message),
            other => match Signed::of(message)? {
                Some(signed) if is_designation(&signed.credential, aid) => {
                    credentials.push(signed.credential)
                }
                Some(signed) => {
                    return err(format!(
                        "the credential {} is not one of designated aliases by {aid}",
                        signed.credential.said()
                    ))
                }
                None => {
                    return err(format!(
                        "a message of the type '{other}' is not part of a KERI event stream of a did:webs"
                    ))
                }
            },
        }
    }

    let mut log = Log::new();
    for message in events {
        let own = message.event.pre() == aid;
        if matches!(upto, Some(upto) if own && message.event.sn()? > upto) {
            continue;
        }
        if log.receive(message, Source::Remote)? == kel::Outcome::Duplicitous {
            return err("the stream has two events at one sequence number: a fork");
        }
    }
    if let Some(waits) = log.escrowed().first() {
        return err(format!(
            "the event {} of {} does not verify with what the stream has: it waits ({:?})",
            waits.message.event.said(),
            waits.message.event.pre(),
            waits.reason
        ));
    }
    for pre in chain(&log, aid)? {
        if log.read(&pre)?.is_some_and(|kel| kel.is_duplicitous()) {
            return err(format!("the log of {pre} has a fork"));
        }
    }

    let mut registries = Registries::new();
    for message in registry_events {
        registries.receive(message, &log)?;
        registries.retry(&log);
    }
    registries.retry(&log);
    if strict {
        if let Some((wait, message)) = registries.escrowed().next() {
            return err(format!(
                "the registry event {} does not verify with what the stream has: it waits ({wait:?})",
                message.event.said()
            ));
        }
    }

    let mut endpoints = Endpoints::new();
    for message in &replies {
        match endpoints.process(message, &log) {
            Ok(endpoint::Outcome::Accepted | endpoint::Outcome::Stale(_)) => {}
            Ok(endpoint::Outcome::Waits(why)) if strict => {
                return err(format!(
                    "the reply {} does not verify with what the stream has: {why}",
                    message.event.said()
                ))
            }
            Err(error) if strict => return Err(error),
            Ok(endpoint::Outcome::Waits(_)) | Err(_) => {}
        }
    }

    Ok(Verified {
        log,
        endpoints,
        registries,
        credentials,
    })
}

/// Holds two streams of one identifier to each other, each read and verified by [`read`]: the
/// specification's rule that the smaller is a prefix of the larger. For `aid` and for each
/// delegator above it that both streams hold, the two logs must have the same event at each
/// sequence number that both have.
///
/// It is an error where the logs diverge: the specification then has both streams, and each
/// `did:webs` of the identifier, invalid.
pub fn agree(aid: &str, one: &Verified, other: &Verified) -> Result<()> {
    let theirs = chain(&other.log, aid)?;
    for pre in chain(&one.log, aid)? {
        if !theirs.contains(&pre) {
            continue;
        }
        let (a, b) = (
            one.log.read(&pre)?.expect("held: the chain read it"),
            other.log.read(&pre)?.expect("held: the chain read it"),
        );
        let last = |kel: &kel::Kel| kel.state().map(|state| state.sn).unwrap_or(0);
        for sn in 0..=last(&a).min(last(&b)) {
            let said = |kel: &kel::Kel| -> Result<Option<String>> {
                Ok(kel.event_at(sn)?.map(|event| event.said().to_string()))
            };
            if said(&a)? != said(&b)? {
                return err(format!(
                    "the two streams diverge at sequence number {sn} of {pre}: a fork"
                ));
            }
        }
    }
    Ok(())
}

/// Holds a stream to what a watcher gave of the identifier: a key state notice, which the
/// caller has verified as its watcher's. The notice names the last event the watcher holds.
/// Where the stream has an event at that sequence number it must be that event, and where
/// the stream ends before it the event before must be the one the notice names as prior.
///
/// It is an error where the notice is of another identifier and where the two differ: the
/// watcher holds another history of the identifier, which is a fork.
pub fn watched(verified: &Verified, aid: &str, notice: &openkeri::notice::Notice) -> Result<()> {
    if notice.pre != aid {
        return err(format!(
            "the key state notice is of {}, and the stream is of {aid}",
            notice.pre
        ));
    }
    let Some(kel) = verified.log.read(aid)? else {
        return err(format!("the stream does not have the log of {aid}"));
    };
    let last = kel.state().map(|state| state.sn).unwrap_or(0);
    for (sn, said) in [
        (Some(notice.sn), &notice.said),
        (notice.sn.checked_sub(1), &notice.prior),
    ] {
        let Some(sn) = sn.filter(|sn| *sn <= last) else {
            continue;
        };
        let held = kel.event_at(sn)?.map(|event| event.said().to_string());
        if held.as_deref() != Some(said.as_str()) {
            return err(format!(
                "a watcher holds another event at sequence number {sn} of {aid}: a fork"
            ));
        }
    }
    Ok(())
}
