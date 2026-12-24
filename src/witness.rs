//! The witness's part, and KERI's Algorithm for Witness Agreement (KAWA).
//!
//! A witness is named in an establishment event by a key that cannot rotate.
//! It takes the events it witnesses from a local source only: one its own
//! operator vouches for, such as a connection the controller authenticated
//! with a second factor. For such an event it verifies the controller's
//! signatures, and where the event is the first version it has seen at that
//! place, or a rotation that supersedes by the recovery rules, it signs the
//! event, stores it with its receipt and gives the receipt back. Every other
//! version is discarded. Receipts by the other witnesses are added to the
//! version it holds; receipts for another version are discarded.
//!
//! The controller's side is [`Promulgation`]: which witness to visit next and
//! what to send it, round-robin, in at most two passes. It is a plan as data.
//! This crate sends nothing; the caller's transport makes each visit.
//!
//! A witness may also pass its receipts to the other witnesses itself:
//! [`Witness::gossip`] plans those visits, as data in the same way.
//!
//! The numbers are here too: the tallies that make agreement immune for N
//! witnesses of which F are faulty ([`immune`]), keripy's default tally
//! ([`ample`]), and a validator's own count of an event's receipts
//! ([`tally`], [`agreed`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::RangeInclusive;

use crate::cesr::IndexedSignature;
use crate::error::{err, Result};
use crate::event::{self, Event, Message};
use crate::kel::{Escrow, Log, Outcome, Source};
use crate::keys::{self, Fault, OwnKey, Sign};
use crate::store::{self, Change, Persist, Saved, Store};
use crate::tel;

/// What a witness did with an event.
#[derive(Debug, Clone, PartialEq)]
pub enum Witnessed {
    /// It holds the event and this is its receipt: a `rct` message with its signature at its
    /// place in the witness list.
    Receipt(Box<Message>),
    /// It holds the event as any validator does. The event does not name it as a witness.
    NotWitness,
    /// It holds another version first seen at that place. This one is not signed.
    Discarded,
    /// The event waits: it is out of order, short of signatures, or came from a remote source.
    Waits(Escrow),
    /// The witness serves a list of identifiers, and the event's is not among them. Nothing is
    /// held.
    NotServed,
    /// The witness requires codes ([`crate::codes`]) and the event came without a valid one for
    /// its identifier. It is held as an event from a remote source is, and not signed.
    NoCode,
}

/// One witness: its key, and the logs it holds.
pub struct Witness {
    key: OwnKey,
    pub log: Log,
    /// The credential registries of keripy's kind it holds for the issuers that send them.
    pub tel: tel::Registries,
    /// The events that gained a receipt since the last gossip, by identifier and sequence
    /// number, the oldest first: at most [`GOSSIPED`].
    news: VecDeque<(String, u128)>,
    /// What each other witness was told or is known to hold: by the event's digest, then by the
    /// witness, the places in the witness list of the receipts. Kept for at most [`GOSSIPED`]
    /// events.
    told: BTreeMap<String, BTreeMap<String, BTreeSet<u32>>>,
    /// The events of `told`, the oldest first.
    told_order: VecDeque<String>,
    /// The rounds of gossip made, which turn the order the other witnesses are taken in.
    rounds: usize,
    /// The identifiers whose events the witness signs, where its operator lists them.
    served: Option<BTreeSet<String>>,
    /// The identifiers its operator admitted and their secrets, where events need a code.
    #[cfg(feature = "codes")]
    pub codes: crate::codes::Codes,
    /// The `Authorization` header of the request being answered, with the time by the
    /// witness's clock ([`Witness::present`]).
    #[cfg(feature = "codes")]
    presented: Option<(String, String)>,
    /// The identifiers whose signed admissions it takes ([`Witness::take_admissions_from`]).
    #[cfg(feature = "codes")]
    operators: Vec<String>,
    /// The revision of the endpoint records whose admissions it acted on last.
    #[cfg(feature = "codes")]
    acted: u64,
}

/// How many events a witness keeps gossip about: those that wait to be told, and those it knows
/// the other witnesses were told of. The oldest goes first. A witness out of reach for longer
/// than this many events is not told their receipts by gossip, and one whose telling is
/// forgotten may be told a receipt twice, which is harmless.
const GOSSIPED: usize = 1024;

impl Witness {
    /// A witness with this key, which must be one that cannot rotate.
    pub fn new(signer: impl Sign + 'static) -> Result<Self> {
        let rule = "a witness is named by a key that cannot rotate";
        let key = OwnKey::new(Box::new(signer), rule)?;
        let mut log = Log::new();
        log.own(&key.pre);
        Ok(Self {
            key,
            log,
            tel: tel::Registries::new(),
            news: VecDeque::new(),
            told: BTreeMap::new(),
            told_order: VecDeque::new(),
            rounds: 0,
            served: None,
            #[cfg(feature = "codes")]
            codes: crate::codes::Codes::default(),
            #[cfg(feature = "codes")]
            presented: None,
            #[cfg(feature = "codes")]
            operators: Vec::new(),
            #[cfg(feature = "codes")]
            acted: 0,
        })
    }

    /// The witness a store holds: its logs and the registries taken in again against them, and
    /// its key, which a store does not hold.
    pub fn open(signer: impl Sign + 'static, store: &dyn Store) -> Result<Self> {
        let pre = signer.public_key();
        Self::opened(signer, store, Log::open_owning(store, &[&pre])?)
    }

    /// The same, read through the store: the latest events of at most `limit` key event logs and
    /// of at most `limit` registries in memory. The rest is read from the store when it is asked
    /// for ([`Log::open_through`]).
    pub fn open_through<S>(signer: impl Sign + 'static, store: &S, limit: usize) -> Result<Self>
    where
        S: Store + Clone + Send + Sync + 'static,
    {
        let mut witness = Self::new(signer)?;
        witness.log = Log::open_through_owning(store, limit, &[&witness.key.pre])?;
        witness.log.own(&witness.key.pre);
        witness.tel = tel::Registries::open_through(store, &witness.log, limit)?;
        #[cfg(feature = "codes")]
        {
            witness.codes = crate::codes::Codes::open(store)?;
        }
        Ok(witness)
    }

    fn opened(signer: impl Sign + 'static, store: &dyn Store, log: Log) -> Result<Self> {
        let mut witness = Self::new(signer)?;
        witness.log = log;
        witness.log.own(&witness.key.pre);
        witness.tel = tel::Registries::open(store, &witness.log)?;
        #[cfg(feature = "codes")]
        {
            witness.codes = crate::codes::Codes::open(store)?;
        }
        Ok(witness)
    }

    /// Takes an event of keripy's credential registry (`vcp`, `vrt`, `iss`, `rev`, `bis`,
    /// `brv`), which an issuer sends to each of its witnesses after the key event that
    /// anchors it. The witness holds it as any validator does: it counts once the issuer's
    /// log, as the witness holds it, anchors it, and waits until then. A witness that is
    /// one of the registry's backers also signs it, as [`Witness::back_registry`] says.
    pub fn take_registry(&mut self, message: Message) -> Result<tel::Outcome> {
        self.back_registry(message).map(|(outcome, _)| outcome)
    }

    /// Takes a registry event as [`Witness::take_registry`] does and, where the witness is
    /// one of the backers the event is checked against, signs it as that backer and gives
    /// the event with its signature, to send back to the issuer.
    ///
    /// It signs only an event that lacks nothing but backers' signatures, or is held
    /// already: the issuer's log, as the witness holds it, anchors it, and its registry and
    /// the events before it are held. An event that waits for more is held unsigned, and is
    /// signed when it is sent again after that arrives. A witness that serves a list of
    /// identifiers, or requires codes, backs only the registries of issuers it would sign
    /// key events for. Where its key does not sign, that is an error, and the event is held
    /// and signed when it is sent again.
    pub fn back_registry(&mut self, message: Message) -> Result<(tel::Outcome, Option<Message>)> {
        Ok(self.backed(message)?)
    }

    /// [`Witness::back_registry`], with an error that tells a key that did not sign.
    pub(crate) fn backed(
        &mut self,
        message: Message,
    ) -> std::result::Result<(tel::Outcome, Option<Message>), Fault> {
        let event = message.event.clone();
        let outcome = self.tel.receive(message, &self.log)?;
        if !matches!(
            outcome,
            tel::Outcome::Accepted | tel::Outcome::Waits(tel::Wait::Backers)
        ) {
            return Ok((outcome, None));
        }
        let Some((issuer, backers)) = self.tel.backers_of(&event)? else {
            return Ok((outcome, None));
        };
        let Some(index) = backers.iter().position(|b| *b == self.key.pre) else {
            return Ok((outcome, None));
        };
        if !self.serves(&issuer) {
            return Ok((outcome, None));
        }
        #[cfg(feature = "codes")]
        if self.codes.required() && !self.vouched(&issuer)? {
            return Ok((outcome, None));
        }
        let mut signed = Message::new(event, vec![]);
        signed
            .witness_signatures
            .push(self.key.sign_indexed(&signed.event.raw, index as u32)?);
        let outcome = match outcome {
            tel::Outcome::Accepted => outcome,
            _ => self.tel.receive(signed.clone(), &self.log)?,
        };
        Ok((outcome, Some(signed)))
    }

    /// Tries the registry events that wait, after the logs grew.
    pub fn retry_registries(&mut self) {
        self.tel.retry(&self.log);
    }

    /// The events of a registry as a stream to send: its management events, then one
    /// credential's, or every credential's where none is named.
    pub fn registry_replay(&self, registry: &str, credential: Option<&str>) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for message in self.tel.replay(registry, credential, &self.log)? {
            out.extend(message.encode_bytes()?);
        }
        Ok(out)
    }

    /// Limits the witness to the events of these identifiers: a local event of any other is
    /// refused, not held and not signed. With no list the witness signs for every identifier
    /// that names it, which is how it starts. The list is the operator's and is not stored
    /// with the log.
    pub fn serve_only(&mut self, identifiers: Option<Vec<String>>) {
        self.served = identifiers.map(|list| list.into_iter().collect());
    }

    /// The identifiers whose signed admissions the witness takes: openkeri's
    /// `/witness/{witness}/add` and `/cut` replies
    /// ([`crate::endpoint::Endpoints::admission_reply`]), posted to it with the operator's log.
    /// They admit and withdraw controllers as the admission port does, over the public network,
    /// and are acted on by [`Witness::admissions`]. With none it takes none, which is how it
    /// starts. The list is the operator's and is not stored with the log.
    #[cfg(feature = "codes")]
    pub fn take_admissions_from(&mut self, operators: Vec<String>) {
        self.operators = operators;
        self.acted = 0;
    }

    /// Acts on the operators' signed admissions in `endpoints` that it has not acted on yet,
    /// admitting or withdrawing each controller named, at `now`. Gives how many it acted on.
    /// [`crate::http::witness`] calls it after each request.
    #[cfg(feature = "codes")]
    pub fn admissions(
        &mut self,
        endpoints: &crate::endpoint::Endpoints,
        now: &str,
    ) -> Result<usize> {
        // The same records hold nothing it has not acted on.
        let revision = endpoints.records().revision();
        if self.operators.is_empty() || self.acted == revision {
            return Ok(0);
        }
        let acted = endpoints
            .admissions(&self.key.pre, &self.operators)?
            .iter()
            .filter(|a| self.codes.apply(&a.oid, &a.said, a.admit, now))
            .count();
        self.acted = revision;
        Ok(acted)
    }

    /// Whether the witness signs events of this identifier.
    pub fn serves(&self, pre: &str) -> bool {
        self.served.as_ref().is_none_or(|list| list.contains(pre))
    }

    /// The `Authorization` header of the request being answered, if it had one, and the time
    /// now by the witness's clock. Where codes are required, [`Witness::witness`] signs a local
    /// event only if the header holds a valid code for its identifier. `None` clears it, as a
    /// caller does once the request is answered.
    #[cfg(feature = "codes")]
    pub fn present(&mut self, header: Option<&str>, now: &str) {
        self.presented = header.map(|header| (header.to_string(), now.to_string()));
    }

    /// Whether the header presented holds a valid code for the identifier.
    #[cfg(feature = "codes")]
    fn vouched(&self, pre: &str) -> std::result::Result<bool, Fault> {
        let Some((header, now)) = &self.presented else {
            return Ok(false);
        };
        self.codes
            .check(self.key.signer(), pre, header, now)
            .map_err(Fault::Unsigned)
    }

    /// Opens a secret sealed to the witness's key ([`Sign::decrypt`]).
    #[cfg(feature = "codes")]
    pub fn decrypt(&self, cipher: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.key.signer().decrypt(cipher)
    }

    /// The witness's signature over these bytes, as it signs its own replies. An error where its
    /// key does not sign.
    pub fn sign(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        Ok(self.signed(bytes)?)
    }

    pub(crate) fn signed(&self, bytes: &[u8]) -> std::result::Result<Vec<u8>, Fault> {
        self.key.sign(bytes)
    }

    /// The witness's identifier: its public key.
    pub fn pre(&self) -> &str {
        &self.key.pre
    }

    /// Takes a key event. A local event that verifies is stored and receipted where it is the
    /// first version seen, or a rotation that supersedes; the receipt is given again for an
    /// event already held. A remote event the witness would witness is not signed, accepted or
    /// passed on: it waits for a local copy.
    ///
    /// A delegated event that lacks only its delegator's seal is receipted while it waits,
    /// since the delegator asks for the witnesses' signatures before it approves. Which version
    /// of such an event is first seen is settled when the delegator's log anchors one.
    ///
    /// Where the witness's key does not sign, that is an error, and the event is held without a
    /// receipt: as the first version seen, so no other is signed in its place, and it is
    /// receipted when it is sent again.
    pub fn witness(&mut self, message: Message, source: Source) -> Result<Witnessed> {
        Ok(self.witnessed(message, source)?)
    }

    /// [`Witness::witness`], with an error that tells a key that did not sign.
    pub(crate) fn witnessed(
        &mut self,
        message: Message,
        source: Source,
    ) -> std::result::Result<Witnessed, Fault> {
        let event = message.event.clone();
        if !matches!(event.ilk(), "icp" | "rot" | "ixn" | "dip" | "drt") {
            return Err(crate::Error(format!("'{}' is not a key event", event.ilk())).into());
        }
        let (pre, sn) = (event.pre().to_string(), event.sn()?);
        if source == Source::Local && !self.serves(&pre) {
            return Ok(Witnessed::NotServed);
        }
        #[cfg(feature = "codes")]
        if source == Source::Local && self.codes.required() && !self.vouched(&pre)? {
            self.log.receive(message, Source::Remote)?;
            return Ok(Witnessed::NoCode);
        }
        match self.log.receive(message.clone(), source)? {
            Outcome::Escrowed(Escrow::Delegation) => {
                let witnesses = self.log.state_after(&message)?.witnesses;
                self.sign_event(&event, &witnesses)
            }
            Outcome::Escrowed(reason) => Ok(Witnessed::Waits(reason)),
            Outcome::Duplicitous => Ok(Witnessed::Discarded),
            _ => {
                let missing = || crate::Error("the log does not hold the event".into());
                let kel = self.log.read(&pre)?.ok_or_else(missing)?;
                let state = kel.state_at(sn)?.ok_or_else(missing)?;
                let held = kel.event_at(sn)?.ok_or_else(missing)?;
                let (held, witnesses) = (held.into_owned(), state.into_owned().witnesses);
                self.sign_event(&held, &witnesses)
            }
        }
    }

    fn sign_event(
        &mut self,
        event: &Event,
        witnesses: &[String],
    ) -> std::result::Result<Witnessed, Fault> {
        let Some(index) = witnesses.iter().position(|w| *w == self.key.pre) else {
            return Ok(Witnessed::NotWitness);
        };
        let signature = self.key.sign_indexed(&event.raw, index as u32)?;
        let mut receipt = Message::new(
            event::receipt_as(event.pre(), event.sn()?, event.said(), event.format())?,
            vec![],
        );
        receipt.witness_signatures.push(signature);
        self.log.receive(receipt.clone(), Source::Remote)?;
        self.gained(event.pre(), event.sn()?);
        Ok(Witnessed::Receipt(Box::new(receipt)))
    }

    /// Takes a receipt message from another witness or from the controller. Signatures that
    /// verify are added to the version of the event the witness holds, and the count of those
    /// that were new is given. A receipt for another version is discarded, with an error.
    pub fn receipt(&mut self, receipt: Message) -> Result<usize> {
        let event = &receipt.event;
        if event.ilk() != "rct" {
            return err("a receipt is a 'rct' message");
        }
        let held = self.log.event(event.pre(), event.sn()?)?;
        if held.is_some_and(|held| held.said() != event.said()) {
            return err(
                "the receipt is for another version of the event than the one first seen, and is discarded",
            );
        }
        let place = (event.pre().to_string(), event.sn()?);
        match self.log.receive(receipt, Source::Remote)? {
            Outcome::Receipted(added) => {
                if added > 0 {
                    self.gained(&place.0, place.1);
                }
                Ok(added)
            }
            _ => Ok(0),
        }
    }

    /// The witness's gossip: the receipts to pass to the other witnesses of each event that
    /// gained one since the last call. Each visit is a `rct` message with the receipts the
    /// witness has not passed to that witness before, less that witness's own. At most `fanout`
    /// witnesses are visited for an event in one call; an event with more to tell stays due, so
    /// calling until nothing comes back tells every witness everything this one holds.
    ///
    /// This is a plan as data, like [`Promulgation`]: the caller's transport makes each visit,
    /// and a visit that fails is given back with [`Witness::untold`]. What was told is kept in
    /// memory only. A witness that restarts tells again, and a receipt told twice is harmless.
    ///
    /// An event whose log does not read back from its store stays due, and is the error.
    pub fn gossip(&mut self, fanout: usize) -> Result<Vec<Visit>> {
        let (mut out, mut unread) = (Vec::new(), None);
        for (pre, sn) in std::mem::take(&mut self.news) {
            match self.gossip_of(&pre, sn, fanout) {
                Ok(visits) => out.extend(visits),
                Err(e) => {
                    self.gained(&pre, sn);
                    unread = Some(e);
                }
            }
        }
        match unread {
            // What is planned is made at the next call.
            Some(e) => {
                out.iter().for_each(|visit| self.untold(visit));
                Err(e)
            }
            None => Ok(out),
        }
    }

    /// Notes an event with receipts to tell of.
    fn gained(&mut self, pre: &str, sn: u128) {
        if !self.news.iter().any(|(p, s)| p == pre && *s == sn) {
            self.news.push_back((pre.to_string(), sn));
        }
        while self.news.len() > GOSSIPED {
            self.news.pop_front();
        }
    }

    /// Whether any event gained a receipt that [`Witness::gossip`] has not yet planned for.
    pub fn gossip_due(&self) -> bool {
        !self.news.is_empty()
    }

    fn gossip_of(&mut self, pre: &str, sn: u128, fanout: usize) -> Result<Vec<Visit>> {
        let Some(kel) = self.log.read(pre)? else {
            return Ok(vec![]);
        };
        let (Some(held), Some(state)) = (kel.message_at(sn)?, kel.state_at(sn)?) else {
            return Ok(vec![]);
        };
        let Some(own) = state.witnesses.iter().position(|w| *w == self.key.pre) else {
            return Ok(vec![]);
        };
        let receipt = event::receipt_as(pre, sn, held.event.said(), held.event.format())?;
        let n = state.witnesses.len();
        let said = held.event.said();
        if !self.told.contains_key(said) {
            self.told_order.push_back(said.to_string());
            if self.told_order.len() > GOSSIPED {
                let oldest = self.told_order.pop_front();
                oldest.and_then(|oldest| self.told.remove(&oldest));
            }
        }
        let told = self.told.entry(said.to_string()).or_default();
        let (mut out, mut more) = (Vec::new(), false);
        for step in 0..n.saturating_sub(1) {
            // The others in turn, starting one further along each round.
            let at = (own + 1 + (self.rounds + step) % (n - 1)) % n;
            let peer = &state.witnesses[at];
            let has = told.entry(peer.clone()).or_default();
            let lacking: Vec<IndexedSignature> = held
                .witness_signatures
                .iter()
                .filter(|s| s.index as usize != at && !has.contains(&s.index))
                .cloned()
                .collect();
            if lacking.is_empty() {
                continue;
            }
            if out.len() >= fanout {
                more = true;
                break;
            }
            has.extend(lacking.iter().map(|s| s.index));
            let mut message = Message::new(receipt.clone(), vec![]);
            message.witness_signatures = lacking;
            out.push(Visit {
                witness: peer.clone(),
                message,
            });
        }
        self.rounds += 1;
        if more {
            self.gained(pre, sn);
        }
        Ok(out)
    }

    /// Gives back a gossip visit that was not made: its receipts are due to that witness again.
    pub fn untold(&mut self, visit: &Visit) {
        let event = &visit.message.event;
        let has = self
            .told
            .get_mut(event.said())
            .and_then(|told| told.get_mut(&visit.witness));
        if let (Some(has), Ok(sn)) = (has, event.sn()) {
            for signature in &visit.message.witness_signatures {
                has.remove(&signature.index);
            }
            self.gained(event.pre(), sn);
        }
    }

    /// Every witness receipt held for an event, as one `rct` message to pass on.
    pub fn receipts(&self, pre: &str, sn: u128) -> Result<Option<Message>> {
        receipts(&self.log, pre, sn)
    }
}

/// Every witness receipt a log holds for an event, as one `rct` message.
pub fn receipts(log: &Log, pre: &str, sn: u128) -> Result<Option<Message>> {
    let Some(kel) = log.read(pre)? else {
        return Ok(None);
    };
    let Some(held) = kel.message_at(sn)? else {
        return Ok(None);
    };
    let event = &held.event;
    let receipt = event::receipt_as(pre, sn, event.said(), event.format())?;
    let mut out = Message::new(receipt, vec![]);
    out.witness_signatures = held.witness_signatures.clone();
    out.receipts = held.receipts.clone();
    Ok(Some(out))
}

/// How an event stands with its witnesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    /// Witnesses whose receipt is held.
    pub receipts: u64,
    /// The tally the controller set: the event's `bt`.
    pub threshold: u64,
    /// The witnesses in force for the event.
    pub witnesses: u64,
}

/// The tally of the event of `pre` at `sn`, where the log holds it. For a log backed by ledger
/// registrars, a registrar that anchored the event on its ledger counts as a receipt.
pub fn tally(log: &Log, pre: &str, sn: u128) -> Result<Option<Tally>> {
    let Some(kel) = log.read(pre)? else {
        return Ok(None);
    };
    let (Some(state), Some(held)) = (kel.state_at(sn)?, kel.message_at(sn)?) else {
        return Ok(None);
    };
    let mut by: BTreeSet<usize> = held
        .witness_signatures
        .iter()
        .map(|s| s.index as usize)
        .collect();
    by.extend(
        held.receipts
            .iter()
            .filter_map(|(key, _)| state.witnesses.iter().position(|w| w == key)),
    );
    if state.registrar_backers {
        for (index, registrar) in state.witnesses.iter().enumerate() {
            if log.on_ledger(pre, held.event.said(), registrar)? {
                by.insert(index);
            }
        }
    }
    Ok(Some(Tally {
        receipts: by.len() as u64,
        threshold: state.witness_threshold,
        witnesses: state.witnesses.len() as u64,
    }))
}

/// Whether the event has receipts enough: the controller's tally, and the validator's own where
/// it sets one. A validator that asks for more than the controller did protects itself from a
/// controller whose tally allows two agreements.
pub fn agreed(log: &Log, pre: &str, sn: u128, own: Option<u64>) -> Result<bool> {
    Ok(tally(log, pre, sn)?.is_some_and(|t| t.receipts >= t.threshold.max(own.unwrap_or(0))))
}

/// The tallies M that make agreement immune for `n` witnesses of which at most `f` are faulty:
/// at most one sufficient agreement can form, and one can form with `f` witnesses absent. That
/// is (n + f + 1) / 2, rounded up, to n - f. None where `f` is too many for `n`.
pub fn immune(n: u64, f: u64) -> Option<RangeInclusive<u64>> {
    let low = (n + f + 1).div_ceil(2);
    let high = n.checked_sub(f)?;
    // With no witnesses low is at least 1 and high at most 0, so there is no range.
    (low <= high).then_some(low..=high)
}

/// keripy's default tally for `n` witnesses: the least tally that is immune for the number of
/// faulty witnesses `n` can bear, which is about a third.
pub fn ample(n: u64) -> u64 {
    let least = (n.saturating_sub(1) / 3).max(1);
    let most = n.saturating_sub(1).div_ceil(3).max(1);
    n.min((n + least + 1).div_ceil(2))
        .min((n + most + 1).div_ceil(2))
}

/// One visit the controller makes: the witness, and what to send it.
#[derive(Debug, Clone, PartialEq)]
pub struct Visit {
    pub witness: String,
    /// On the first pass, the event with the controller's signatures and the receipts gathered
    /// so far. On the second, a `rct` message with the receipts the witness has not been sent.
    pub message: Message,
}

/// What a witness answered on a visit.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    /// Its receipt of the event.
    Receipt(Box<Message>),
    /// It took the receipts sent and had nothing new to give.
    Taken,
    /// It did not answer.
    Silent,
}

/// The controller's spreading of one of its own events to its witnesses, round-robin: each
/// witness in turn is sent the event with the receipts gathered so far and answers with its own;
/// a second pass sends each the receipts gathered after its turn. Two passes at most, so no
/// more than 2N visits, leave every witness that answered with every receipt.
#[derive(Debug, Clone)]
pub struct Promulgation {
    message: Message,
    witnesses: Vec<String>,
    threshold: u64,
    delegated: bool,
    /// The receipts each witness holds, by the place of the witness that signed.
    holds: Vec<BTreeSet<u32>>,
    /// The visits made, counted over both passes.
    made: usize,
}

impl Promulgation {
    /// Starts with a local event of an identifier this log's holder controls. The controller's
    /// log takes the event first: it is accepted, or waits there for its receipts or for its
    /// delegator. A remote event, or one of another's identifier, is not sent.
    pub fn start(log: &mut Log, message: Message, source: Source) -> Result<Self> {
        let pre = message.event.pre().to_string();
        if !log.owns(&pre) {
            return err(format!(
                "a controller sends its own events to its witnesses, and this log's holder does not control {pre}"
            ));
        }
        if source == Source::Remote {
            return err(
                "a controller does not sign, accept or send a remote event of its own identifier",
            );
        }
        let state = log.state_after(&message)?;
        match log.receive(message.clone(), Source::Local)? {
            Outcome::Accepted
            | Outcome::Duplicate
            | Outcome::Recovered(_)
            | Outcome::Escrowed(Escrow::PartlyWitnessed | Escrow::Delegation) => {}
            Outcome::Escrowed(reason) => {
                return err(format!(
                    "the event is not ready to send: it waits ({reason:?})"
                ))
            }
            other => return err(format!("the event is not sent: {other:?}")),
        }
        Ok(Self {
            holds: vec![BTreeSet::new(); state.witnesses.len()],
            delegated: matches!(message.event.ilk(), "dip" | "drt"),
            threshold: state.witness_threshold,
            witnesses: state.witnesses,
            message,
            made: 0,
        })
    }

    fn gathered(&self) -> BTreeSet<u32> {
        self.message
            .witness_signatures
            .iter()
            .map(|s| s.index)
            .collect()
    }

    /// The next visit due, counted over both passes: the first pass visits every witness, the
    /// second only those that lack a receipt gathered.
    fn due(&self) -> Option<usize> {
        let n = self.witnesses.len();
        let gathered = self.gathered();
        (self.made..2 * n).find(|v| *v < n || !gathered.is_subset(&self.holds[v - n]))
    }

    /// The next visit to make, or nothing when every witness has what was gathered or two
    /// passes are done.
    pub fn next(&self) -> Option<Visit> {
        let n = self.witnesses.len();
        let visit = self.due()?;
        let at = visit % n;
        // A witness that has not answered yet is sent the event itself.
        let message = if self.holds[at].is_empty() {
            self.message.clone()
        } else {
            let event = &self.message.event;
            let mut rct = Message::new(
                event::receipt_as(event.pre(), event.sn().ok()?, event.said(), event.format())
                    .ok()?,
                vec![],
            );
            rct.witness_signatures = self
                .message
                .witness_signatures
                .iter()
                .filter(|s| !self.holds[at].contains(&s.index))
                .cloned()
                .collect();
            rct
        };
        Some(Visit {
            witness: self.witnesses[at].clone(),
            message,
        })
    }

    /// Records the visit [`Promulgation::next`] gave, with the witness's answer. A receipt is
    /// verified against the witness's key, joined to the event, and given to the controller's
    /// own log.
    pub fn visited(&mut self, log: &mut Log, answer: Answer) -> Result<()> {
        let n = self.witnesses.len();
        let Some(visit) = self.due() else {
            return err("no visit is due");
        };
        let at = visit % n;
        let sent = self.gathered();
        let receipt = match answer {
            Answer::Silent => {
                self.made = visit + 1;
                return Ok(());
            }
            Answer::Taken if self.holds[at].is_empty() => {
                return err("a witness answers the event with its receipt");
            }
            Answer::Taken => None,
            Answer::Receipt(receipt) => Some(*receipt),
        };
        if let Some(answer) = receipt {
            let event = &self.message.event;
            if answer.event.ilk() != "rct"
                || answer.event.pre() != event.pre()
                || answer.event.said() != event.said()
            {
                return err("the answer is not a receipt of the event sent");
            }
            let signature = own_signature(&answer, &self.witnesses[at], at, event)?;
            if !sent.contains(&(at as u32)) {
                self.message.witness_signatures.push(signature.clone());
            }
            let mut rct = Message::new(answer.event.clone(), vec![]);
            rct.witness_signatures.push(signature);
            log.receive(rct, Source::Remote)?;
            self.holds[at].insert(at as u32);
        }
        // The witness now holds what it was sent.
        self.holds[at].extend(sent);
        self.made = visit + 1;
        Ok(())
    }

    /// The event with the controller's signatures and the receipts gathered.
    pub fn message(&self) -> &Message {
        &self.message
    }

    /// Whether the receipts gathered meet the event's tally.
    pub fn witnessed(&self) -> bool {
        self.gathered().len() as u64 >= self.threshold
    }

    /// A delegated event as its delegator is sent it: with its witnesses' signatures, once they
    /// meet the tally.
    pub fn for_delegator(&self) -> Result<Message> {
        if !self.delegated {
            return err("the event is not delegated");
        }
        if !self.witnessed() {
            return err(format!(
                "the delegator is sent the event with its witnesses' signatures: {} of the {} needed are gathered",
                self.gathered().len(),
                self.threshold
            ));
        }
        Ok(self.message.clone())
    }
}

impl Promulgation {
    /// The spreading as one stored value: where each witness stands, and the event with the
    /// controller's signatures and every receipt gathered.
    pub fn record(&self) -> Result<Vec<u8>> {
        let holds: Vec<Vec<u32>> = self
            .holds
            .iter()
            .map(|held| held.iter().copied().collect())
            .collect();
        Ok(store::pack(
            &serde_json::json!({ "holds": holds, "made": self.made }),
            &self.message.encode_bytes()?,
        ))
    }

    /// A spreading again from its record, checked as it was when it ran: the event must be the
    /// log's, accepted or waiting there, of an identifier the log's holder controls, and every
    /// receipt gathered must verify against the witness at its place. Nothing is owed for an
    /// event the log no longer holds, such as one a recovery superseded, and that gives `None`.
    pub fn resume(log: &Log, record: &[u8]) -> Result<Option<Self>> {
        let (fields, body) = store::unpack(record)?;
        let mut messages = Message::parse_bytes(body)?;
        if messages.len() != 1 {
            return err("a stored spreading holds one event");
        }
        let message = messages.remove(0);
        let event = &message.event;
        let pre = event.pre();
        if !log.owns(pre) {
            return err(format!(
                "a stored spreading is of {pre}, which this log's holder does not control"
            ));
        }
        let sn = event.sn()?;
        let accepted = log
            .event(pre, sn)?
            .is_some_and(|held| held.said() == event.said());
        let waiting = log
            .escrowed()
            .iter()
            .any(|held| held.message.event.said() == event.said());
        if !accepted && !waiting {
            return Ok(None);
        }
        let state = log.state_after(&message)?;
        let n = state.witnesses.len();
        for signature in &message.witness_signatures {
            let Some(witness) = state.witnesses.get(signature.index as usize) else {
                return err("a stored receipt names no witness of the event");
            };
            if !keys::verify(witness, &event.raw, &signature.raw)? {
                return err(format!(
                    "the stored receipt of the witness {witness} does not verify"
                ));
            }
        }
        let holds: Vec<BTreeSet<u32>> = match fields.get("holds") {
            Some(serde_json::Value::Array(each)) if each.len() == n => each
                .iter()
                .map(|held| {
                    held.as_array()
                        .into_iter()
                        .flatten()
                        .map(|at| match at.as_u64() {
                            Some(at) if (at as usize) < n => Ok(at as u32),
                            _ => err("a stored spreading names a witness place out of range"),
                        })
                        .collect()
                })
                .collect::<Result<_>>()?,
            _ => return err("a stored spreading gives what each witness holds"),
        };
        let made = match fields.get("made").and_then(serde_json::Value::as_u64) {
            Some(made) if made as usize <= 2 * n => made as usize,
            _ => return err("a stored spreading counts more visits than two passes"),
        };
        Ok(Some(Self {
            delegated: matches!(event.ilk(), "dip" | "drt"),
            threshold: state.witness_threshold,
            witnesses: state.witnesses,
            holds,
            made,
            message,
        }))
    }
}

/// A controller's spreadings of its events, by the event's digest, with a store behind them:
/// a program that stops and opens again goes on with the visits where they were.
#[derive(Debug, Clone, Default)]
pub struct Promulgations {
    held: BTreeMap<String, Promulgation>,
}

const PROMULGATIONS: &str = "promulgation";

impl Promulgations {
    pub fn new() -> Self {
        Self::default()
    }

    /// The spreadings a store holds, each checked against the log as
    /// [`Promulgation::resume`] says.
    pub fn open(store: &dyn Store, log: &Log) -> Result<Self> {
        let mut held = BTreeMap::new();
        for (key, value) in store.range(PROMULGATIONS, &[])? {
            if let Some(spreading) = Promulgation::resume(log, &value)? {
                if key != spreading.message.event.said().as_bytes() {
                    return err("a stored spreading is kept under another event's digest");
                }
                held.insert(spreading.message.event.said().to_string(), spreading);
            }
        }
        Ok(Self { held })
    }

    /// Starts spreading an event, as [`Promulgation::start`] does, and keeps it under its digest.
    pub fn start(&mut self, log: &mut Log, message: Message, source: Source) -> Result<String> {
        let said = message.event.said().to_string();
        let started = Promulgation::start(log, message, source)?;
        self.held.insert(said.clone(), started);
        Ok(said)
    }

    pub fn get(&self, said: &str) -> Option<&Promulgation> {
        self.held.get(said)
    }

    pub fn get_mut(&mut self, said: &str) -> Option<&mut Promulgation> {
        self.held.get_mut(said)
    }

    /// Stops keeping a spreading: one that is done, or that the caller gives up.
    pub fn remove(&mut self, said: &str) -> Option<Promulgation> {
        self.held.remove(said)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &Promulgation)> {
        self.held.iter()
    }

    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }
}

impl Persist for Promulgations {
    /// Every spreading is one record, given whole; only those that changed are written.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let records = self
            .held
            .iter()
            .map(|(said, spreading)| Ok((said.as_bytes().to_vec(), spreading.record()?)))
            .collect::<Result<Vec<_>>>()?;
        Ok(saved.diff(PROMULGATIONS, records))
    }
}

/// The signature in a receipt by the witness at `at`, verified over the event.
fn own_signature(
    answer: &Message,
    witness: &str,
    at: usize,
    event: &Event,
) -> Result<IndexedSignature> {
    let indexed = answer
        .witness_signatures
        .iter()
        .find(|s| s.index as usize == at)
        .cloned();
    let coupled = answer
        .receipts
        .iter()
        .find(|(key, _)| key == witness)
        .map(|(_, raw)| IndexedSignature {
            algorithm: keys::Algorithm::of_key(witness)
                .map(|(a, _)| a)
                .unwrap_or(keys::Algorithm::ALL[0]),
            ..IndexedSignature::both(at as u32, raw.clone())
        });
    let Some(signature) = indexed.or(coupled) else {
        return err("the receipt holds no signature by the witness visited");
    };
    if !keys::verify(witness, &event.raw, &signature.raw)? {
        return err("the witness's receipt does not verify");
    }
    Ok(signature)
}

// ---- the store ----

impl Persist for Witness {
    /// A witness's records are its log's, its registries' and its codes'. Its key is not stored here:
    /// `keep` holds keys.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let mut changes = self.log.changes(saved)?;
        changes.extend(self.tel.changes(saved)?);
        #[cfg(feature = "codes")]
        changes.extend(self.codes.changes(saved)?);
        Ok(changes)
    }
}
