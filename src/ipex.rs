//! The Issuance and Presentation Exchange protocol (IPEX), and the rules of
//! contractually protected disclosure.
//!
//! One protocol serves issuance and presentation: both are a discloser
//! giving a credential to a disclosee. The ACDC specification names six
//! messages and their order, and leaves the rest to a specification still to
//! be written, so the message shapes here are keripy's: exchange messages
//! with the routes `/ipex/apply`, `/ipex/offer`, `/ipex/agree`,
//! `/ipex/grant`, `/ipex/admit` and `/ipex/spurn`, each naming the message
//! it answers in `p`.
//!
//! | message | from | answers | may start | carries |
//! |---|---|---|---|---|
//! | `apply` | disclosee | - | yes | the schema wanted and the attributes wanted |
//! | `offer` | discloser | `apply` | yes | a credential, often its metadata form |
//! | `agree` | disclosee | `offer` | no | - |
//! | `grant` | discloser | `agree` | yes | the credential, and proof of its issuance |
//! | `admit` | disclosee | `grant` | no | - |
//! | `spurn` | either | `apply`, `offer`, `agree`, `grant` | no | - |
//!
//! A message is answered once. Each party signs its messages, and an answer
//! holds the digest of what it answers, so a signature on an `agree` is a
//! commitment to the offer and one on an `admit` a commitment to the grant.
//!
//! Version 1 embeds a credential in the block `e`. Version 2 has no such
//! block and no chain without a transaction: the first message is an
//! exchange inception, and an embedded credential goes among the attributes.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};

use crate::acdc::Credential;
use crate::cesr::IndexedSignature;
use crate::error::{err, Result};
use crate::event::{Event, Format, Message};
use crate::kel::Log;
use crate::routed::{self, Checked, Exchanges, Heading};
use crate::said::{self, Sad};
use crate::seal::Seal;
use crate::store::{self, Change, Persist, Saved, Store};
use crate::verify::{self, Held, Policy, Report};

/// The six messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    Apply,
    Offer,
    Agree,
    Grant,
    Admit,
    Spurn,
}

impl Step {
    pub const ALL: [Step; 6] = [
        Step::Apply,
        Step::Offer,
        Step::Agree,
        Step::Grant,
        Step::Admit,
        Step::Spurn,
    ];

    pub fn route(self) -> &'static str {
        match self {
            Step::Apply => "/ipex/apply",
            Step::Offer => "/ipex/offer",
            Step::Agree => "/ipex/agree",
            Step::Grant => "/ipex/grant",
            Step::Admit => "/ipex/admit",
            Step::Spurn => "/ipex/spurn",
        }
    }

    pub fn of_route(route: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.route() == route)
    }

    /// The messages this one may answer.
    pub fn answers(self) -> &'static [Step] {
        match self {
            Step::Apply => &[],
            Step::Offer => &[Step::Apply],
            Step::Agree => &[Step::Offer],
            Step::Grant => &[Step::Agree],
            Step::Admit => &[Step::Grant],
            Step::Spurn => &[Step::Apply, Step::Offer, Step::Agree, Step::Grant],
        }
    }

    /// Whether an exchange may begin with this message.
    pub fn may_start(self) -> bool {
        matches!(self, Step::Apply | Step::Offer | Step::Grant)
    }

    /// Whether the discloser sends it. A `spurn` comes from either side.
    pub fn from_discloser(self) -> Option<bool> {
        match self {
            Step::Offer | Step::Grant => Some(true),
            Step::Apply | Step::Agree | Step::Admit => Some(false),
            Step::Spurn => None,
        }
    }
}

/// Who sends a message, to whom, when and in what format.
#[derive(Debug, Clone, Copy)]
pub struct Envelope<'a> {
    pub from: &'a str,
    pub to: &'a str,
    pub dt: &'a str,
    /// A human-readable note, keripy's `m`.
    pub note: &'a str,
    pub format: Format,
    /// For a version 2 message that starts an exchange: the nonce of its exchange inception.
    pub nonce: &'a str,
}

fn build(
    step: Step,
    envelope: &Envelope,
    prior: Option<&Event>,
    mut a: Sad,
    embeds: Vec<(&str, Value)>,
) -> Result<Event> {
    // Only `apply`, `offer` and `grant` are built with no prior message, and each may start an
    // exchange; `Ipex::accept` holds a message that is read to the same rule.
    if let Some(prior) = prior {
        let answered = said::text(&prior.ked, "r").ok().and_then(Step::of_route);
        if !answered.is_some_and(|s| step.answers().contains(&s)) {
            return err(format!(
                "'{}' does not answer '{}'",
                step.route(),
                said::text(&prior.ked, "r").unwrap_or("")
            ));
        }
    }
    let heading = Heading {
        sender: envelope.from,
        dt: envelope.dt,
        route: step.route(),
    };
    if envelope.format.version != 2 {
        let within = prior.map(|p| ("", p.said()));
        return routed::exchange_with(
            heading,
            envelope.to,
            within,
            Sad::new(),
            a,
            routed::embed(embeds)?,
            envelope.format,
        );
    }
    a.extend(embeds.into_iter().map(|(k, v)| (k.to_string(), v)));
    match prior {
        None => routed::exchange_incept(
            heading,
            envelope.to,
            envelope.nonce,
            Sad::new(),
            a,
            envelope.format,
        ),
        Some(prior) => {
            let x = match prior.ilk() {
                "xip" => prior.said(),
                _ => said::text(&prior.ked, "x")?,
            };
            routed::exchange(
                heading,
                envelope.to,
                Some((x, prior.said())),
                Sad::new(),
                a,
                envelope.format,
            )
        }
    }
}

fn noted(envelope: &Envelope) -> Sad {
    let mut a = Sad::new();
    a.insert("m".into(), json!(envelope.note));
    a
}

/// `apply`, from the disclosee: the schema wanted, by its digest or in full, and the attributes
/// wanted. `attributes` is keripy's `a`: a map of attribute values, or the lists of attribute and
/// aggregate labels the specification describes.
pub fn apply(envelope: &Envelope, schema: Value, attributes: Value) -> Result<Event> {
    let mut a = noted(envelope);
    a.insert("s".into(), schema);
    a.insert("a".into(), attributes);
    a.insert("i".into(), json!(envelope.to));
    build(Step::Apply, envelope, None, a, vec![])
}

/// `offer`, from the discloser: a credential, in whatever form the discloser is ready to show
/// before terms are agreed. That is often its metadata form ([`Credential::metadata`]), which
/// commits to the schema, the edges and the rules and is no point of correlation with the
/// credential itself. Nothing of the issuer's is attached.
pub fn offer(envelope: &Envelope, credential: &Credential, apply: Option<&Event>) -> Result<Event> {
    build(
        Step::Offer,
        envelope,
        apply,
        noted(envelope),
        vec![("acdc", Value::Object(credential.sad.clone()))],
    )
}

/// `agree`, from the disclosee: its signature on this message commits it to the offer, whose
/// digest the message holds, and so to the offer's rules.
pub fn agree(envelope: &Envelope, offer: &Event) -> Result<Event> {
    build(Step::Agree, envelope, Some(offer), noted(envelope), vec![])
}

/// What a `grant` carries as proof of issuance: the registry event that issued the credential
/// and the key event that anchors it, as keripy embeds them.
#[derive(Debug, Clone, Default)]
pub struct Issuance {
    pub iss: Option<Sad>,
    pub anc: Option<Sad>,
}

/// `grant`, from the discloser: the credential in full or selectively disclosed, with proof of
/// its issuance. It answers an `agree`, or starts an exchange where no terms need agreeing.
pub fn grant(
    envelope: &Envelope,
    credential: &Credential,
    issuance: &Issuance,
    agree: Option<&Event>,
) -> Result<Event> {
    grant_with(envelope, credential, issuance, agree, Sad::new())
}

/// A `grant` with attributes of the discloser's besides keripy's, such as the salt of a blinded
/// registry sealed to the disclosee (`salt`), which opens the credential's state for it alone.
/// An attribute keripy writes (`m`, `i`) is not one of them.
pub fn grant_with(
    envelope: &Envelope,
    credential: &Credential,
    issuance: &Issuance,
    agree: Option<&Event>,
    attributes: Sad,
) -> Result<Event> {
    let mut a = noted(envelope);
    a.insert("i".into(), json!(envelope.to));
    for (label, value) in attributes {
        if a.contains_key(&label) {
            return err(format!("the attribute '{label}' of a grant is keripy's"));
        }
        a.insert(label, value);
    }
    let mut embeds = vec![("acdc", Value::Object(credential.sad.clone()))];
    if let Some(iss) = &issuance.iss {
        embeds.push(("iss", Value::Object(iss.clone())));
    }
    if let Some(anc) = &issuance.anc {
        embeds.push(("anc", Value::Object(anc.clone())));
    }
    build(Step::Grant, envelope, agree, a, embeds)
}

/// `admit`, from the disclosee: its signature on this message confirms the grant, whose digest
/// the message holds.
pub fn admit(envelope: &Envelope, grant: &Event) -> Result<Event> {
    build(Step::Admit, envelope, Some(grant), noted(envelope), vec![])
}

/// `spurn`, from either side: it rejects the message it answers and ends the exchange.
pub fn spurn(envelope: &Envelope, rejected: &Event) -> Result<Event> {
    build(
        Step::Spurn,
        envelope,
        Some(rejected),
        noted(envelope),
        vec![],
    )
}

/// The credential an `offer` or a `grant` carries, with the path to it. Its digest is checked.
pub fn credential(message: &Event) -> Result<(Credential, String)> {
    let Some((Value::Object(sad), path)) = routed::embedded(message, "acdc") else {
        return err("the message embeds no credential");
    };
    let raw = String::from_utf8(said::serialize_as(said::kind_of(sad)?, sad)?)
        .map_err(|_| crate::Error("the credential is not text".into()))?;
    Ok((Credential::parse(&raw)?, path))
}

/// Whether `onward` carries the terms of use of `received`: the same rule section, by its
/// digest. Under chain-link confidentiality a disclosee that discloses in turn applies the
/// original terms to the next disclosee; a metadata form made from the credential does so by
/// construction, and this checks any other form. An empty rule section, as the form with fixed
/// fields writes one that is absent, carries no terms. A rule section with no digest of its own
/// cannot be compared by its digest, and is an error.
pub fn carries_terms(received: &Credential, onward: &Credential) -> Result<bool> {
    fn rules(credential: &Credential) -> Result<Option<String>> {
        Ok(match credential.sad.get("r") {
            None => None,
            Some(Value::String(said)) if said.is_empty() => None,
            Some(Value::String(said)) => Some(said.clone()),
            Some(Value::Object(block)) if block.is_empty() => None,
            // Version 1 has no compact form of a section: the section's digest is its own `d`.
            Some(Value::Object(block)) if version_of(credential)? == 1 => {
                Some(said::text(block, "d")?.to_string())
            }
            Some(_) => {
                let said = credential.section("r")?.section_said()?;
                if said.is_empty() {
                    return err(
                        "the rule section has no digest of its own, so its terms are not compared",
                    );
                }
                Some(said)
            }
        })
    }
    Ok(rules(received)? == rules(onward)?)
}

/// The major version of a credential: 1 or 2.
fn version_of(credential: &Credential) -> Result<u8> {
    let version = said::Version::parse(said::text(&credential.sad, "v")?)?;
    Ok(Format::of(&version)?.version)
}

/// Whether `granted` is the credential that `offered` committed to: the same credential, or the
/// credential whose metadata form was offered.
pub fn fulfils(offered: &Credential, granted: &Credential) -> Result<bool> {
    if offered.said() == granted.said() {
        return Ok(true);
    }
    if !offered.is_metadata() {
        return Ok(false);
    }
    for registry in [true, false] {
        if granted.metadata(registry)?.said() == offered.said() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// How a party committed to a digest.
#[derive(Debug, Clone, Copy)]
pub enum Commitment<'a> {
    /// Signatures on the digest's text by the keys of the party's latest establishment event.
    Signed(&'a [IndexedSignature]),
    /// A digest seal in the party's key event log.
    Sealed,
}

/// Checks a commitment to data through its digest, in the order the specification gives: the
/// digest is verified against the data first, and only then the signature or the seal on the
/// digest. Gives the sequence number of the event whose keys signed, or of the sealing event.
/// The data is any block that holds its own digest in `d`; for a credential, whose digest is
/// that of its most compact form, use [`committed_credential`].
pub fn committed(block: &Sad, by: &str, how: Commitment, log: &Log) -> Result<u128> {
    if !said::verify(block, &["d"]) {
        return err("the data does not hold its own digest in 'd', so no commitment to that digest is checked");
    }
    committed_digest(said::text(block, "d")?, by, how, log)
}

/// The same for a credential in any of its forms, each of which is verified against the one
/// digest when it is read.
pub fn committed_credential(
    credential: &Credential,
    by: &str,
    how: Commitment,
    log: &Log,
) -> Result<u128> {
    Credential::from_bytes(&credential.raw)?;
    committed_digest(credential.said(), by, how, log)
}

fn committed_digest(said: &str, by: &str, how: Commitment, log: &Log) -> Result<u128> {
    let Some(kel) = log.read(by)? else {
        return err(format!("the log of {by} is not held"));
    };
    match how {
        Commitment::Sealed => kel
            .find_seal(&Seal::digest(said)?)?
            .ok_or_else(|| crate::Error(format!("the log of {by} holds no seal of {said}"))),
        Commitment::Signed(signatures) => {
            let at = kel.state().map(|s| s.last_establishment).unwrap_or(0);
            match verify::signed_at(&kel, at, said.as_bytes(), signatures)? {
                true => Ok(at),
                false => err(format!(
                    "the signatures on {said} do not verify against the keys of {by}, or do not meet their threshold"
                )),
            }
        }
    }
}

/// A disclosure that a rule makes contingent on a condition: a commitment to a credential or to
/// an attribute block, by its digest, and the party that must disclose it once the condition is
/// met.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contingent {
    pub commitment: String,
    pub responsible: String,
    /// The party the disclosure is owed to.
    pub to: String,
    /// Whether the condition is met. The application judges that.
    pub due: bool,
    /// The `grant` that made the disclosure.
    pub fulfilled: Option<String>,
}

#[derive(Debug, Clone)]
struct Taken {
    event: Event,
    step: Step,
}

/// The IPEX messages a party holds, in their exchanges.
#[derive(Debug, Default)]
pub struct Ipex {
    exchanges: Exchanges,
    taken: BTreeMap<String, Taken>,
    answered: BTreeSet<String>,
    contingent: Vec<Contingent>,
    /// How many messages were taken, and those taken since the store was last told.
    kept: u64,
    fresh: Vec<(u64, Vec<u8>)>,
}

impl Ipex {
    pub fn new() -> Self {
        Self::default()
    }

    /// The step of a message held, by its digest.
    pub fn step(&self, said: &str) -> Option<Step> {
        self.taken.get(said).map(|t| t.step)
    }

    /// A message held, by its digest.
    pub fn message(&self, said: &str) -> Option<&Event> {
        self.taken.get(said).map(|t| &t.event)
    }

    /// Whether a message held has been answered.
    pub fn is_answered(&self, said: &str) -> bool {
        self.answered.contains(said)
    }

    /// The exchange a message belongs to, from its first message to that one.
    pub fn thread(&self, said: &str) -> Vec<&Event> {
        let mut out = Vec::new();
        let mut at = said.to_string();
        while let Some(taken) = self.taken.get(&at) {
            out.push(&taken.event);
            at = said::text(&taken.event.ked, "p").unwrap_or("").to_string();
        }
        out.reverse();
        out
    }

    /// Takes an IPEX message. Its signatures are checked against its sender's key state. It
    /// must be one of the six, answer a message that it may answer and that no other message
    /// has answered, and come from the party the answered message was sent to. An `offer` of a
    /// metadata credential carries nothing of the issuer's. A `grant` that follows an offer
    /// carries the credential offered, under the same rules.
    pub fn accept(&mut self, message: &Message, log: &Log) -> Result<Checked> {
        let event = &message.event;
        let checked = routed::authenticate(message, log)?;
        if matches!(checked, Checked::Waits(_)) {
            return Ok(checked);
        }
        let field = |label: &str| event.ked.get(label).and_then(Value::as_str).unwrap_or("");
        let route = field("r");
        let Some(step) = Step::of_route(route) else {
            return err(format!("'{route}' is not an IPEX route"));
        };
        let said = event.said().to_string();
        if self.taken.contains_key(&said) {
            return Ok(checked);
        }
        let (from, to) = (
            field("i"),
            field(if event.format().version == 2 {
                "ri"
            } else {
                "rp"
            }),
        );
        let prior = field("p");
        let mut offered = None;
        let mut disclosed = None;
        if prior.is_empty() {
            if !step.may_start() {
                return err(format!(
                    "'{route}' answers a message, and never starts an exchange"
                ));
            }
        } else {
            let Some(answered) = self.taken.get(prior) else {
                return err(format!("the message answers {prior}, which is not held"));
            };
            if !step.answers().contains(&answered.step) {
                return err(format!(
                    "'{route}' does not answer '{}'",
                    answered.step.route()
                ));
            }
            if self.answered.contains(prior) {
                return err(format!("the message {prior} is already answered"));
            }
            let before = &answered.event.ked;
            let party = |label: &str| before.get(label).and_then(Value::as_str).unwrap_or("");
            let sent_to = match (party("ri"), party("rp")) {
                ("", "") if matches!(answered.step, Step::Apply | Step::Grant) => {
                    // An apply or a grant names the party it goes to in its attributes as
                    // well; keripy 1.3.6 names it there only, and leaves `rp` empty.
                    before
                        .get("a")
                        .and_then(|a| a.get("i"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                }
                ("", rp) => rp,
                (ri, _) => ri,
            };
            if (!sent_to.is_empty() && sent_to != from) || (!to.is_empty() && to != party("i")) {
                return err("the message does not answer the party that sent the one before it");
            }
            if step == Step::Grant {
                // grant answers agree, which answers the offer.
                let offer = said::text(before, "p").unwrap_or("");
                if let Some(offer) = self.taken.get(offer) {
                    offered = Some(credential(&offer.event)?.0);
                }
            }
        }
        match step {
            Step::Offer => {
                let (shown, path) = credential(event)?;
                if shown.is_metadata() {
                    for label in ["iss", "anc"] {
                        if routed::embedded(event, label).is_some() {
                            return err(format!(
                                "a metadata credential is presented with the discloser's commitments only, and the offer embeds '{label}'"
                            ));
                        }
                    }
                    let foreign = message
                        .pathed
                        .iter()
                        .filter(|p| p.path.starts_with(&path))
                        .any(|p| {
                            !p.signatures.is_empty()
                                || !p.receipts.is_empty()
                                || p.endorsements.iter().any(|e| e.pre != from)
                        });
                    if foreign {
                        return err(
                            "a metadata credential is presented with the discloser's commitments only, and the offer carries another's signature on it",
                        );
                    }
                }
            }
            Step::Grant => {
                let (granted, _) = credential(event)?;
                if let Some(offered) = &offered {
                    if !fulfils(offered, &granted)? {
                        return err("the credential granted is not the one offered");
                    }
                    if !carries_terms(offered, &granted)? {
                        return err("the credential granted does not carry the rules that were offered and agreed");
                    }
                }
                let attributes = granted
                    .sad
                    .get("a")
                    .and_then(|a| match a {
                        Value::String(said) => Some(said.clone()),
                        Value::Object(block) => {
                            block.get("d").and_then(Value::as_str).map(str::to_string)
                        }
                        _ => None,
                    })
                    .unwrap_or_default();
                disclosed = Some((granted.said().to_string(), attributes));
            }
            _ => {}
        }
        self.exchanges.accept(message, log)?;
        if let Some((credential, attributes)) = disclosed {
            for owed in &mut self.contingent {
                let named = owed.commitment == credential || owed.commitment == attributes;
                if named && owed.responsible == from && (to.is_empty() || owed.to == to) {
                    owed.fulfilled = Some(said.clone());
                }
            }
        }
        if !prior.is_empty() {
            self.answered.insert(prior.to_string());
        }
        self.taken.insert(
            said,
            Taken {
                event: event.clone(),
                step,
            },
        );
        self.fresh.push((self.kept, message.encode_bytes()?));
        self.kept += 1;
        Ok(checked)
    }

    /// Proof of issuance for a `grant` held: the credential it carries, verified against the
    /// issuer's log and registry as the verifier holds them. The registry and key events the
    /// grant embeds are the caller's to give to its registries and log first ([`issuance`]).
    pub fn verify(&self, grant: &str, held: &Held) -> Result<Report> {
        self.verify_under(grant, held, &Policy::default())
    }

    /// As [`verify`](Self::verify), and that the credential leads back to an issuer the verifier
    /// trusts, where `policy` names any.
    pub fn verify_under(&self, grant: &str, held: &Held, policy: &Policy) -> Result<Report> {
        match self.taken.get(grant) {
            Some(taken) if taken.step == Step::Grant => Ok(verify::credential_under(
                &credential(&taken.event)?.0,
                held,
                policy,
            )),
            _ => err(format!("no grant {grant} is held")),
        }
    }

    /// Records a contingent disclosure: `responsible` owes `to` the disclosure of what
    /// `commitment` names, once its condition is met.
    pub fn oblige(&mut self, commitment: &str, responsible: &str, to: &str) {
        self.contingent.push(Contingent {
            commitment: commitment.into(),
            responsible: responsible.into(),
            to: to.into(),
            due: false,
            fulfilled: None,
        });
    }

    /// Marks the condition of a contingent disclosure as met. Gives whether one was found.
    pub fn condition_met(&mut self, commitment: &str) -> bool {
        let mut found = false;
        for owed in self
            .contingent
            .iter_mut()
            .filter(|c| c.commitment == commitment)
        {
            owed.due = true;
            found = true;
        }
        found
    }

    /// Every contingent disclosure recorded.
    pub fn contingent(&self) -> &[Contingent] {
        &self.contingent
    }

    /// The contingent disclosures whose condition is met and which the responsible party has
    /// not yet made.
    pub fn outstanding(&self) -> Vec<&Contingent> {
        self.contingent
            .iter()
            .filter(|c| c.due && c.fulfilled.is_none())
            .collect()
    }
}

/// The parts a `grant` embeds, each as a message of its own with the attachments the grant
/// carries for it, in the order they are taken: the key event that anchors the issuance, the
/// registry event that issues the credential, then the credential. A part the grant carries no
/// attachments for is left out, save the credential, which is a message without them.
pub fn parts(grant: &Message) -> Result<Vec<Message>> {
    let mut found = Vec::new();
    for label in ["anc", "iss", "acdc"] {
        let Some((_, path)) = routed::embedded(&grant.event, label) else {
            continue;
        };
        match grant.pathed.iter().find(|p| p.path == path) {
            Some(pathed) => found.push(pathed.message(&grant.event)?),
            None if label == "acdc" => {
                found.push(crate::event::Pathed::new(&path).message(&grant.event)?)
            }
            None => {}
        }
    }
    Ok(found)
}

/// The proof of issuance a `grant` embeds, as keripy carries it.
pub fn issuance(grant: &Event) -> Issuance {
    let part = |label: &str| match routed::embedded(grant, label) {
        Some((Value::Object(sad), _)) => Some(sad.clone()),
        _ => None,
    };
    Issuance {
        iss: part("iss"),
        anc: part("anc"),
    }
}

// ---- the store ----

const MESSAGES: &str = "ipex.message";
const OWED: &str = "ipex.owed";

impl Persist for Ipex {
    /// Each message taken is one record under its place among those taken, as it arrived, with
    /// its signatures. Each contingent disclosure is a record under its place in the list.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        // The exchanges inside are made again from the messages: they keep no records of their own.
        let mut within = Saved::default();
        self.exchanges.changes(&mut within)?;
        let mut changes = routed::journal_changes(MESSAGES, std::mem::take(&mut self.fresh));
        let owed = self
            .contingent
            .iter()
            .enumerate()
            .map(|(n, c)| {
                let fields = json!({
                    "commitment": c.commitment,
                    "responsible": c.responsible,
                    "to": c.to,
                    "due": c.due,
                    "fulfilled": c.fulfilled,
                });
                (
                    store::key(&[&store::number(n as u128)]),
                    fields.to_string().into_bytes(),
                )
            })
            .collect();
        changes.extend(saved.diff(OWED, owed));
        Ok(changes)
    }
}

impl Ipex {
    /// The exchanges a store holds. Each stored message is taken in again in the order it was
    /// taken: its signatures must verify against `log` and it must hold its place in its
    /// exchange as before. A message that does not is an error. The contingent disclosures are
    /// the application's own record, and are taken as stored.
    pub fn open(store: &dyn Store, log: &Log) -> Result<Self> {
        let mut held = Self::new();
        for (place, message) in routed::journal(store, MESSAGES)? {
            let said = message.event.said().to_string();
            held.kept = place;
            let checked = held.accept(&message, log).map_err(|e| {
                crate::Error(format!(
                    "the store holds the message {said}, which does not hold: {}",
                    e.0
                ))
            })?;
            if held.kept != place + 1 {
                return err(format!(
                    "the store holds the message {said}, which is not taken again: {checked:?}"
                ));
            }
        }
        held.fresh.clear();
        for (_, value) in store.range(OWED, &[])? {
            let fields: Value = serde_json::from_slice(&value)
                .map_err(|_| crate::Error("a stored contingent disclosure is not JSON".into()))?;
            let text = |label: &str| fields[label].as_str().unwrap_or("").to_string();
            held.contingent.push(Contingent {
                commitment: text("commitment"),
                responsible: text("responsible"),
                to: text("to"),
                due: fields["due"].as_bool().unwrap_or(false),
                fulfilled: fields["fulfilled"].as_str().map(String::from),
            });
        }
        Ok(held)
    }
}
