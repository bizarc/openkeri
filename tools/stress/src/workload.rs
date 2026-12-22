//! The traffic: controllers that incept, rotate and interact with receipts from the witnesses,
//! a watch operator that asks the watcher to follow each live controller and to stop when it
//! retires, issuers that issue and revoke credentials at the registrar, and reads of every
//! service.
//!
//! Every identifier comes from a seed, so the configuration of the watcher and the observer
//! can name them before the run ([`Plan`]).

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::event::{
    incept, interact, rotate, Endorsement, Event, Format, Inception, Message, Rotation,
};
use openkeri::http::{self, Request};
use openkeri::kel::{Log, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox;
use openkeri::routed::{self, Heading};
use openkeri::tel;
use openkeri::threshold::Threshold;
use openkeri::witness::Promulgation;
use openkeri_net::Client;
use serde_json::{json, Value};
use tokio::sync::mpsc;

use crate::stats::{Metrics, Outcome};

/// What the run's identifiers come from, and the shape of the traffic.
#[derive(Clone, Debug)]
pub struct Plan {
    /// The seed of the issuers and the watch operator, which the services' configurations name.
    pub seed: String,
    /// The seed of the controllers and credentials of this run: a run started again takes a
    /// new one, so it never signs a second version of an event the services hold.
    pub run: String,
    pub witnesses: usize,
    pub issuers: usize,
    /// How many controllers are live at once.
    pub active: usize,
    /// How many events a controller makes after its inception before it retires.
    pub events: u32,
    /// The share of events sent as keripy sends them, to `/` with the receipts read from the
    /// mailbox; the rest go round-robin to `/receipts`.
    pub mailbox_share: f64,
    /// The share of a controller's events after its inception that are rotations.
    pub rotations: f64,
    /// The share of credential operations that revoke.
    pub revocations: f64,
}

/// A signing seed from the plan's seed, a tag and two numbers.
fn seed_of(seed: &str, tag: &str, a: u64, b: u64) -> [u8; 32] {
    let text = openkeri::cesr::digest(format!("{seed}/{tag}/{a}/{b}").as_bytes());
    let (_, raw) = openkeri::cesr::decode(&text).expect("a digest decodes");
    raw.try_into().expect("32 bytes")
}

fn signer(seed: &str, tag: &str, a: u64, b: u64) -> Signer {
    Signer::from_seed(&seed_of(seed, tag, a, b), true)
}

fn sign_endorsed(event: Event, pre: &str, signer: &Signer) -> Message {
    let mut message = Message::new(event.clone(), vec![]);
    message.endorsements.push(Endorsement {
        pre: pre.to_string(),
        at: None,
        signatures: vec![signer.sign_indexed(&event.raw, 0)],
    });
    message
}

/// An inception with one key and no witnesses, signed: the watch operator's and an issuer's.
fn plain_inception(seed: &str, tag: &str, n: u64) -> Message {
    let terms = Inception::single(
        &signer(seed, tag, n, 0).public_key(),
        &key_digest(&signer(seed, tag, n, 1).public_key()),
    );
    let event = incept(&terms).expect("an inception");
    let signature = signer(seed, tag, n, 0).sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

impl Plan {
    pub fn operator_pre(&self) -> String {
        plain_inception(&self.seed, "operator", 0)
            .event
            .pre()
            .to_string()
    }

    pub fn issuer_pres(&self) -> Vec<String> {
        (0..self.issuers as u64)
            .map(|i| {
                plain_inception(&self.seed, "issuer", i)
                    .event
                    .pre()
                    .to_string()
            })
            .collect()
    }

    fn registry(&self, issuer: &str, i: u64) -> Event {
        let nonce = openkeri::cesr::Primitive::new("A", &seed_of(&self.seed, "registry", i, 0))
            .text()
            .expect("a nonce");
        tel::registry_incept(issuer, &nonce).expect("a registry")
    }

    pub fn registry_pres(&self) -> Vec<String> {
        self.issuer_pres()
            .iter()
            .enumerate()
            .map(|(i, pre)| self.registry(pre, i as u64).pre().to_string())
            .collect()
    }
}

/// Where the services are.
pub struct Places {
    /// Each witness: its identifier and URL.
    pub witnesses: Vec<(String, String)>,
    pub watcher: (String, String),
    pub registrar: String,
    pub observer: String,
}

struct Controller {
    slot: usize,
    index: u64,
    /// The index of the key that signs now.
    key: u64,
    pre: String,
    sn: u128,
    prior: String,
    incepted: bool,
    /// The controller's own log: it takes the receipts.
    log: Log,
    left: u32,
    /// Its place in each witness's mailbox.
    places: Vec<BTreeMap<String, u64>>,
}

/// A live controller, as the reads see it.
#[derive(Clone)]
struct Known {
    pre: String,
    sn: u128,
    /// When the watcher was asked to follow it.
    added: Instant,
    /// When its latest event was receipted.
    at: Instant,
}

struct Issuer {
    seed: String,
    index: u64,
    pre: String,
    sn: u128,
    prior: String,
    registry: String,
    /// Credentials issued and not revoked, oldest first: a bounded list.
    issued: VecDeque<(String, String)>,
    count: u64,
}

#[derive(Clone)]
struct Credential {
    registry: String,
    id: String,
    /// `iss` or `rev`: the last event written.
    state: &'static str,
    at: Instant,
}

/// How many credentials an issuer remembers for revoking, and how many the reads choose from.
const REMEMBERED: usize = 4096;

pub struct Workload {
    plan: Plan,
    client: Client,
    pub metrics: Arc<Metrics>,
    places: Places,
    endpoints: Endpoints,
    idle: tokio::sync::Mutex<mpsc::UnboundedReceiver<Controller>>,
    back: mpsc::UnboundedSender<Controller>,
    issuers: Vec<tokio::sync::Mutex<Issuer>>,
    next_issuer: AtomicUsize,
    next_controller: AtomicU64,
    known: Mutex<Vec<Option<Known>>>,
    credentials: Mutex<VecDeque<Credential>>,
    operator: (String, Signer),
    rng: Mutex<u64>,
    /// How long after a change the watcher and the observer are expected to hold it.
    lag: Duration,
}

/// The kinds of operation the schedule chooses among, with their weights out of 100.
pub const MIX: [(&str, u32); 8] = [
    ("kel_event", 30),
    ("credential", 10),
    ("witness_kel", 10),
    ("witness_receipts", 5),
    ("witness_oobi", 5),
    ("watcher_kel", 15),
    ("registrar_tel", 10),
    ("observer_tel", 15),
];

/// Every operation counted, including those the schedule does not choose itself.
pub const OPERATIONS: [&str; 11] = [
    "kel_event",
    "kel_event_mailbox",
    "watcher_add",
    "watcher_cut",
    "credential",
    "witness_kel",
    "witness_receipts",
    "witness_oobi",
    "watcher_kel",
    "registrar_tel",
    "observer_tel",
];

fn status_ok(what: &str, response: &openkeri::http::Response) -> Result<(), String> {
    if (200..300).contains(&response.status) {
        Ok(())
    } else {
        Err(format!(
            "{what}: {} {}",
            response.status,
            String::from_utf8_lossy(&response.body)
                .chars()
                .take(200)
                .collect::<String>()
        ))
    }
}

impl Workload {
    pub async fn new(
        plan: Plan,
        places: Places,
        metrics: Arc<Metrics>,
        lag: Duration,
    ) -> Result<Arc<Self>, String> {
        let client = Client::new().timeout(Duration::from_secs(30));
        let mut endpoints = Endpoints::new();
        let mut log = Log::new();
        for (id, url) in &places.witnesses {
            let oobi = Oobi::parse(&format!("{url}oobi/{id}/controller")).map_err(|e| e.0)?;
            client
                .introduce(&oobi, &mut log, &mut endpoints)
                .await
                .map_err(|e| format!("the introduction of witness {id} at {url}: {e}"))?;
            if Client::place(&endpoints, id).map_err(|e| e.0)?.is_none() {
                return Err(format!("witness {id} gives no URL in its introduction"));
            }
        }
        let (back, idle) = mpsc::unbounded_channel();
        let operator = signer(&plan.seed, "operator", 0, 0);
        let operator_pre = plan.operator_pre();
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1)
            | 1;
        let workload = Arc::new(Self {
            known: Mutex::new(vec![None; plan.active]),
            issuers: Vec::new(),
            plan,
            client,
            metrics,
            places,
            endpoints,
            idle: tokio::sync::Mutex::new(idle),
            back,
            next_issuer: AtomicUsize::new(0),
            next_controller: AtomicU64::new(0),
            credentials: Mutex::new(VecDeque::new()),
            operator: (operator_pre, operator),
            rng: Mutex::new(seed),
            lag,
        });
        Ok(workload)
    }

    /// Before the load: the watch operator's log at the watcher, each issuer's log and
    /// registry at the registrar (or, where the registrar holds them from an earlier run, where
    /// they stand there), and the live controllers, not yet incepted.
    pub async fn prepare(self: &mut Arc<Self>) -> Result<(), String> {
        let this = Arc::get_mut(self).ok_or("the workload is prepared before it is shared")?;
        let operator = plain_inception(&this.plan.seed, "operator", 0);
        let posted = this
            .client
            .post(&this.places.watcher.1, &operator, None)
            .await
            .map_err(|e| e.0)?;
        status_ok("the watch operator's inception at the watcher", &posted)?;

        for i in 0..this.plan.issuers as u64 {
            let icp = plain_inception(&this.plan.seed, "issuer", i);
            let pre = icp.event.pre().to_string();
            let vcp = this.plan.registry(&pre, i);
            let mut issuer = Issuer {
                seed: this.plan.seed.clone(),
                index: i,
                pre: pre.clone(),
                sn: 0,
                prior: icp.event.said().to_string(),
                registry: vcp.pre().to_string(),
                issued: VecDeque::new(),
                count: 0,
            };
            let held = this
                .client
                .log(&this.places.registrar, &pre, None)
                .await
                .unwrap_or_default();
            match held.last() {
                Some(last) => {
                    issuer.sn = last.event.sn().map_err(|e| e.0)?;
                    issuer.prior = last.event.said().to_string();
                }
                None => {
                    let posted = this
                        .client
                        .post(&this.places.registrar, &icp, None)
                        .await
                        .map_err(|e| e.0)?;
                    status_ok("an issuer's inception at the registrar", &posted)?;
                    let (ixn, vcp) = issuer.anchored(vcp)?;
                    for message in [ixn, vcp] {
                        let posted = this
                            .client
                            .post(&this.places.registrar, &message, None)
                            .await
                            .map_err(|e| e.0)?;
                        status_ok("an issuer's registry at the registrar", &posted)?;
                    }
                }
            }
            this.issuers.push(tokio::sync::Mutex::new(issuer));
        }
        for slot in 0..this.plan.active {
            let controller = this.fresh(slot);
            let _ = this.back.send(controller);
        }
        Ok(())
    }

    fn random(&self) -> u64 {
        let mut state = self.rng.lock().unwrap();
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    fn chance(&self, p: f64) -> bool {
        (self.random() % 1_000_000) as f64 / 1_000_000.0 < p
    }

    /// An operation from the mix, by its weights.
    pub fn choose(&self) -> &'static str {
        let total: u32 = MIX.iter().map(|(_, w)| w).sum();
        let mut pick = (self.random() % total as u64) as u32;
        for (name, weight) in MIX {
            if pick < weight {
                return name;
            }
            pick -= weight;
        }
        MIX[0].0
    }

    pub async fn run(self: &Arc<Self>, name: &'static str, scheduled: Instant) {
        let outcome = match name {
            "kel_event" => return self.kel_event(scheduled).await,
            "credential" => self.credential().await,
            "witness_kel" => self.witness_kel().await,
            "witness_receipts" => self.witness_receipts().await,
            "witness_oobi" => self.witness_oobi().await,
            "watcher_kel" => self.watcher_kel().await,
            "registrar_tel" => self.registrar_tel().await,
            "observer_tel" => self.observer_tel().await,
            other => Outcome::Error(format!("no operation {other}")),
        };
        self.metrics.record(name, scheduled.elapsed(), outcome);
    }

    fn fresh(&self, slot: usize) -> Controller {
        let index = self.next_controller.fetch_add(1, Ordering::Relaxed);
        let first = self.controller_signer(index, 0);
        let witnesses: Vec<String> = self
            .places
            .witnesses
            .iter()
            .map(|(id, _)| id.clone())
            .collect();
        let terms = Inception {
            witness_threshold: witnesses.len() as u64,
            witnesses,
            ..Inception::single(
                &first.public_key(),
                &key_digest(&self.controller_signer(index, 1).public_key()),
            )
        };
        let event = incept(&terms).expect("an inception");
        let mut log = Log::new();
        log.own(event.pre());
        Controller {
            slot,
            index,
            key: 0,
            pre: event.pre().to_string(),
            sn: 0,
            prior: event.said().to_string(),
            incepted: false,
            log,
            left: self.plan.events,
            places: vec![[("/receipt".to_string(), 0)].into(); self.places.witnesses.len()],
        }
    }

    fn controller_signer(&self, index: u64, key: u64) -> Signer {
        signer(&self.plan.run, "controller", index, key)
    }

    /// The controller's next event, signed, and whether it is a rotation.
    fn next_event(&self, c: &Controller) -> Result<(Message, bool), String> {
        let witnesses = self.places.witnesses.len() as u64;
        if !c.incepted {
            let terms = Inception {
                witness_threshold: witnesses,
                witnesses: self
                    .places
                    .witnesses
                    .iter()
                    .map(|(id, _)| id.clone())
                    .collect(),
                ..Inception::single(
                    &self.controller_signer(c.index, 0).public_key(),
                    &key_digest(&self.controller_signer(c.index, 1).public_key()),
                )
            };
            let event = incept(&terms).map_err(|e| e.0)?;
            let signature = self
                .controller_signer(c.index, 0)
                .sign_indexed(&event.raw, 0);
            return Ok((Message::new(event, vec![signature]), false));
        }
        if self.chance(self.plan.rotations) {
            let now = self.controller_signer(c.index, c.key + 1);
            let next = self.controller_signer(c.index, c.key + 2);
            let event = rotate(&Rotation {
                pre: c.pre.clone(),
                sn: c.sn + 1,
                prior: c.prior.clone(),
                keys: vec![now.public_key()],
                threshold: Threshold::Simple(1),
                next: vec![key_digest(&next.public_key())],
                next_threshold: Threshold::Simple(1),
                witness_threshold: witnesses,
                cuts: vec![],
                adds: vec![],
                data: vec![],
                delegated: false,
                config: vec![],
            })
            .map_err(|e| e.0)?;
            let signature = now.sign_indexed(&event.raw, 0);
            return Ok((Message::new(event, vec![signature]), true));
        }
        let data = vec![json!({
            "d": openkeri::cesr::digest(format!("{}/{}/{}", self.plan.run, c.index, c.sn).as_bytes())
        })];
        let event = interact(&c.pre, c.sn + 1, &c.prior, data).map_err(|e| e.0)?;
        let signature = self
            .controller_signer(c.index, c.key)
            .sign_indexed(&event.raw, 0);
        Ok((Message::new(event, vec![signature]), false))
    }

    /// Sends an event to every witness and gathers every receipt: round-robin to `/receipts`,
    /// or as keripy does, to `/` with the receipts read from each witness's mailbox.
    async fn send_event(
        &self,
        c: &mut Controller,
        message: Message,
        by_mailbox: bool,
        signs: &Signer,
    ) -> Result<(), String> {
        let sn = message.event.sn().map_err(|e| e.0)?;
        let said = message.event.said().to_string();
        if by_mailbox {
            for (_, url) in &self.places.witnesses {
                let posted = self
                    .client
                    .post(url, &message, None)
                    .await
                    .map_err(|e| e.0)?;
                status_ok("an event posted to a witness", &posted)?;
            }
            c.log
                .receive(message, Source::Local)
                .map_err(|e| format!("the controller's own log refused its event: {e}"))?;
            let mut receipted = vec![false; self.places.witnesses.len()];
            for _ in 0..100 {
                for (w, (id, url)) in self.places.witnesses.iter().enumerate() {
                    if receipted[w] {
                        continue;
                    }
                    let query =
                        mailbox::query(&c.pre, &openkeri_net::now(), &c.pre, id, &c.places[w])
                            .map_err(|e| e.0)?;
                    let query = sign_endorsed(query, &c.pre, signs);
                    let body = self
                        .client
                        .mailbox_stream(url, &query, &mut c.places[w])
                        .await
                        .map_err(|e| format!("a mailbox read: {e}"))?;
                    for receipt in Message::parse_bytes(&body).map_err(|e| e.0)? {
                        if receipt.event.ilk() == "rct" && receipt.event.said() == said {
                            c.log.receive(receipt, Source::Remote).map_err(|e| {
                                format!("a receipt from the mailbox was refused: {e}")
                            })?;
                            receipted[w] = true;
                        }
                    }
                }
                if receipted.iter().all(|r| *r) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            if !receipted.iter().all(|r| *r) {
                return Err(format!(
                    "the mailboxes gave {} of {} receipts in 2 seconds",
                    receipted.iter().filter(|r| **r).count(),
                    receipted.len()
                ));
            }
        } else {
            let mut round = Promulgation::start(&mut c.log, message, Source::Local)
                .map_err(|e| format!("the round-robin did not start: {e}"))?;
            self.client
                .promulgate(&mut round, &mut c.log, &self.endpoints)
                .await
                .map_err(|e| e.0)?;
            if !round.witnessed() {
                return Err("the witnesses did not all give their receipts".into());
            }
        }
        let held = c
            .log
            .kel(&c.pre)
            .and_then(|kel| kel.state().map(|s| (s.sn, s.said.clone())));
        if held != Some((sn, said.clone())) {
            return Err(format!(
                "the controller's log holds {held:?} after its event {sn} was receipted"
            ));
        }
        Ok(())
    }

    /// A signed request to the watcher about a controller: to follow it, or to stop.
    async fn watch(&self, pre: &str, follow: bool) -> Outcome {
        let started = Instant::now();
        let (wat, at) = &self.places.watcher;
        let (wid, wurl) = &self.places.witnesses[0];
        let route = format!("/watcher/{wat}/{}", if follow { "add" } else { "cut" });
        let now = openkeri_net::now();
        let heading = Heading {
            sender: &self.operator.0,
            dt: &now,
            route: &route,
        };
        let a = json!({
            "cid": self.operator.0,
            "oid": pre,
            "oobi": format!("{wurl}oobi/{pre}/witness/{wid}"),
        });
        let Value::Object(a) = a else { unreachable!() };
        let outcome = match routed::reply(heading, a, Format::V1) {
            Err(e) => Outcome::Error(e.0),
            Ok(event) => {
                let message = sign_endorsed(event, &self.operator.0, &self.operator.1);
                match self.client.post(at, &message, None).await {
                    Ok(r) => match status_ok("a request to the watcher", &r) {
                        Ok(()) => {
                            let bytes = message.encode_bytes().map(|b| b.len()).unwrap_or(0);
                            self.metrics.add(|c| c.bytes += bytes as u64);
                            Outcome::Ok
                        }
                        Err(e) => Outcome::Error(e),
                    },
                    Err(e) => Outcome::Error(e.0),
                }
            }
        };
        let name = if follow { "watcher_add" } else { "watcher_cut" };
        let mirror = match &outcome {
            Outcome::Ok => Outcome::Ok,
            Outcome::Miss => Outcome::Miss,
            Outcome::Error(e) => Outcome::Error(e.clone()),
        };
        self.metrics.record(name, started.elapsed(), mirror);
        outcome
    }

    async fn kel_event(self: &Arc<Self>, scheduled: Instant) {
        let Some(mut c) = self.idle.lock().await.recv().await else {
            return;
        };
        let by_mailbox = self.chance(self.plan.mailbox_share);
        let name = if by_mailbox {
            "kel_event_mailbox"
        } else {
            "kel_event"
        };
        let outcome = self.step(&mut c, by_mailbox).await;
        let failed = matches!(outcome, Outcome::Error(_));
        self.metrics.record(name, scheduled.elapsed(), outcome);
        // A controller that failed, or made all its events, retires and a new one takes its
        // place. One that failed is not used again: its witnesses may hold an event it does not.
        let next = if failed || c.left == 0 {
            if c.incepted {
                self.known.lock().unwrap()[c.slot] = None;
                self.watch(&c.pre, false).await;
            }
            self.fresh(c.slot)
        } else {
            c
        };
        let _ = self.back.send(next);
    }

    async fn step(&self, c: &mut Controller, by_mailbox: bool) -> Outcome {
        let (message, rotation) = match self.next_event(c) {
            Ok(made) => made,
            Err(e) => return Outcome::Error(e),
        };
        let signs = match rotation {
            true => self.controller_signer(c.index, c.key + 1),
            false => self.controller_signer(c.index, c.key),
        };
        let bytes = message.encode_bytes().map(|b| b.len()).unwrap_or(0) as u64;
        let said = message.event.said().to_string();
        if let Err(e) = self.send_event(c, message, by_mailbox, &signs).await {
            return Outcome::Error(e);
        }
        self.metrics.add(|counts| {
            counts.kel_events += 1;
            counts.bytes += bytes;
        });
        let first = !c.incepted;
        if c.incepted {
            c.sn += 1;
            c.left -= 1;
        }
        c.incepted = true;
        c.prior = said;
        if rotation {
            c.key += 1;
        }
        let now = Instant::now();
        if first {
            if let Outcome::Error(e) = self.watch(&c.pre, true).await {
                return Outcome::Error(format!("the watcher was not asked to follow: {e}"));
            }
            self.known.lock().unwrap()[c.slot] = Some(Known {
                pre: c.pre.clone(),
                sn: 0,
                added: now,
                at: now,
            });
        } else if let Some(known) = self.known.lock().unwrap()[c.slot].as_mut() {
            known.sn = c.sn;
            known.at = now;
        }
        Outcome::Ok
    }

    async fn credential(&self) -> Outcome {
        let i = self.next_issuer.fetch_add(1, Ordering::Relaxed) % self.issuers.len();
        let mut issuer = self.issuers[i].lock().await;
        let revoke = !issuer.issued.is_empty() && self.chance(self.plan.revocations);
        let made = if revoke {
            let (id, iss) = issuer.issued.pop_front().expect("one is issued");
            tel::revoke(&id, &issuer.registry, &iss, &openkeri_net::now()).map(|e| (id, e))
        } else {
            let id = openkeri::cesr::digest(
                format!(
                    "{}/credential/{}/{}",
                    self.plan.run, issuer.index, issuer.count
                )
                .as_bytes(),
            );
            issuer.count += 1;
            tel::issue(&id, &issuer.registry, &openkeri_net::now()).map(|e| (id, e))
        };
        let (id, event) = match made {
            Ok(made) => made,
            Err(e) => return Outcome::Error(e.0),
        };
        let tel_said = event.said().to_string();
        let (ixn, message) = match issuer.anchored(event) {
            Ok(pair) => pair,
            Err(e) => return Outcome::Error(e),
        };
        let mut bytes = 0;
        for (what, m) in [
            ("the issuer's interaction", &ixn),
            ("the registry event", &message),
        ] {
            bytes += m.encode_bytes().map(|b| b.len()).unwrap_or(0) as u64;
            match self.client.post(&self.places.registrar, m, None).await {
                Ok(r) => {
                    if let Err(e) = status_ok(what, &r) {
                        return Outcome::Error(e);
                    }
                }
                Err(e) => return Outcome::Error(format!("{what}: {e}")),
            }
        }
        self.metrics.add(|c| {
            c.tel_events += 2;
            c.bytes += bytes;
        });
        if !revoke {
            issuer.issued.push_back((id.clone(), tel_said));
            if issuer.issued.len() > REMEMBERED {
                issuer.issued.pop_front();
            }
        }
        let registry = issuer.registry.clone();
        drop(issuer);
        let mut credentials = self.credentials.lock().unwrap();
        match credentials.iter_mut().find(|c| c.id == id) {
            Some(known) => {
                known.state = "rev";
                known.at = Instant::now();
            }
            None => {
                credentials.push_back(Credential {
                    registry,
                    id,
                    state: if revoke { "rev" } else { "iss" },
                    at: Instant::now(),
                });
                if credentials.len() > REMEMBERED {
                    credentials.pop_front();
                }
            }
        }
        Outcome::Ok
    }

    fn some_known(&self) -> Option<Known> {
        let known = self.known.lock().unwrap();
        let live: Vec<&Known> = known.iter().flatten().collect();
        if live.is_empty() {
            return None;
        }
        Some(live[(self.random() % live.len() as u64) as usize].clone())
    }

    fn some_witness(&self) -> (String, String) {
        let n = self.places.witnesses.len() as u64;
        self.places.witnesses[(self.random() % n) as usize].clone()
    }

    async fn witness_kel(&self) -> Outcome {
        let Some(known) = self.some_known() else {
            return Outcome::Miss;
        };
        let (_, url) = self.some_witness();
        match self.client.log(&url, &known.pre, None).await {
            Ok(messages) if messages.len() as u128 > known.sn => Outcome::Ok,
            Ok(messages) => Outcome::Error(format!(
                "a witness gave {} events of a log of {}",
                messages.len(),
                known.sn + 1
            )),
            Err(e) => Outcome::Error(e.0),
        }
    }

    async fn witness_receipts(&self) -> Outcome {
        let Some(known) = self.some_known() else {
            return Outcome::Miss;
        };
        let (_, url) = self.some_witness();
        match self.client.receipts(&url, &known.pre, known.sn).await {
            Ok(Some(rct)) if rct.witness_signatures.len() == self.places.witnesses.len() => {
                Outcome::Ok
            }
            // Another witness's receipt may still be on its way by gossip.
            Ok(Some(_)) if known.at.elapsed() < Duration::from_secs(5) => Outcome::Ok,
            Ok(Some(rct)) => Outcome::Error(format!(
                "a witness holds {} of {} receipts",
                rct.witness_signatures.len(),
                self.places.witnesses.len()
            )),
            Ok(None) => Outcome::Error("a witness holds no receipt of an event it signed".into()),
            Err(e) => Outcome::Error(e.0),
        }
    }

    async fn witness_oobi(&self) -> Outcome {
        let Some(known) = self.some_known() else {
            return Outcome::Miss;
        };
        let (id, url) = self.some_witness();
        match self
            .client
            .fetch(&format!("{url}oobi/{}/witness/{id}", known.pre))
            .await
        {
            Ok(r) if r.status == 200 && !r.body.is_empty() => Outcome::Ok,
            Ok(r) => Outcome::Error(format!("an introduction: {}", r.status)),
            Err(e) => Outcome::Error(e.0),
        }
    }

    async fn watcher_kel(&self) -> Outcome {
        let Some(known) = self.some_known() else {
            return Outcome::Miss;
        };
        let request = http::log_query(&known.pre, None);
        match self.client.send(&self.places.watcher.1, &request).await {
            Ok(r) if r.status == 200 => match http::messages(&r) {
                Ok(m) if !m.is_empty() => Outcome::Ok,
                Ok(_) if known.added.elapsed() < self.lag => Outcome::Miss,
                Ok(_) => Outcome::Error("the watcher holds nothing of a log it follows".into()),
                Err(e) => Outcome::Error(e.0),
            },
            Ok(r) if r.status == 404 && known.added.elapsed() < self.lag => Outcome::Miss,
            Ok(r) => Outcome::Error(format!(
                "the watcher answered {} for a log it has followed for {:?}",
                r.status,
                known.added.elapsed()
            )),
            Err(e) => Outcome::Error(e.0),
        }
    }

    fn some_credential(&self) -> Option<Credential> {
        let credentials = self.credentials.lock().unwrap();
        if credentials.is_empty() {
            return None;
        }
        let i = (self.random() % credentials.len() as u64) as usize;
        credentials.get(i).cloned()
    }

    async fn tel_at(&self, url: &str, c: &Credential) -> Result<Option<String>, String> {
        let request = Request::get(&format!("/query?typ=tel&reg={}&vcid={}", c.registry, c.id));
        let r = self.client.send(url, &request).await.map_err(|e| e.0)?;
        if r.status == 404 {
            return Ok(None);
        }
        status_ok("a registry query", &r)?;
        let messages = Message::parse_bytes(&r.body).map_err(|e| e.0)?;
        Ok(messages
            .iter()
            .rev()
            .find(|m| m.event.ked.get("i").and_then(Value::as_str) == Some(c.id.as_str()))
            .map(|m| m.event.ilk().to_string()))
    }

    async fn registrar_tel(&self) -> Outcome {
        let Some(c) = self.some_credential() else {
            return Outcome::Miss;
        };
        match self.tel_at(&self.places.registrar, &c).await {
            Ok(Some(ilk)) if ilk == c.state || ilk == "rev" => Outcome::Ok,
            Ok(other) => Outcome::Error(format!(
                "the registrar gives {other:?} for a credential whose last event is {}",
                c.state
            )),
            Err(e) => Outcome::Error(e),
        }
    }

    async fn observer_tel(&self) -> Outcome {
        let Some(c) = self.some_credential() else {
            return Outcome::Miss;
        };
        match self.tel_at(&self.places.observer, &c).await {
            Ok(Some(ilk)) if ilk == c.state || ilk == "rev" => Outcome::Ok,
            Ok(_) if c.at.elapsed() < self.lag => Outcome::Miss,
            Ok(other) => Outcome::Error(format!(
                "the observer gives {other:?} {:?} after a credential's event {}",
                c.at.elapsed(),
                c.state
            )),
            Err(e) => Outcome::Error(e),
        }
    }

    /// After the load: waits, up to `limit`, until the watcher holds every live controller's
    /// latest event and the observer every remembered credential's latest state.
    pub async fn converge(&self, limit: Duration) -> Value {
        let started = Instant::now();
        loop {
            let known: Vec<Known> = self
                .known
                .lock()
                .unwrap()
                .iter()
                .flatten()
                .cloned()
                .collect();
            let mut watcher_behind = 0;
            for k in &known {
                let held = self
                    .client
                    .log(&self.places.watcher.1, &k.pre, None)
                    .await
                    .unwrap_or_default();
                if (held.len() as u128) <= k.sn {
                    watcher_behind += 1;
                }
            }
            let credentials: Vec<Credential> = {
                let all = self.credentials.lock().unwrap();
                all.iter().rev().take(500).cloned().collect()
            };
            let mut observer_behind = 0;
            for c in &credentials {
                match self.tel_at(&self.places.observer, c).await {
                    Ok(Some(ilk)) if ilk == c.state => {}
                    _ => observer_behind += 1,
                }
            }
            let ok = watcher_behind == 0 && observer_behind == 0;
            if ok || started.elapsed() > limit {
                return json!({
                    "ok": ok,
                    "seconds": started.elapsed().as_secs_f64(),
                    "controllers": known.len(),
                    "watcher_behind": watcher_behind,
                    "credentials": credentials.len(),
                    "observer_behind": observer_behind,
                });
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

impl Issuer {
    fn signer(&self) -> Signer {
        signer(&self.seed, "issuer", self.index, 0)
    }

    /// A registry event with the interaction of the issuer's that anchors it: both signed and
    /// ready to post, the interaction first.
    fn anchored(&mut self, event: Event) -> Result<(Message, Message), String> {
        let seal = json!({
            "i": event.pre(),
            "s": format!("{:x}", event.sn().map_err(|e| e.0)?),
            "d": event.said(),
        });
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, vec![seal]).map_err(|e| e.0)?;
        self.sn += 1;
        self.prior = ixn.said().to_string();
        let signature = self.signer().sign_indexed(&ixn.raw, 0);
        let mut message = Message::new(event, vec![]);
        message.seal_source = Some((self.sn, self.prior.clone()));
        Ok((Message::new(ixn, vec![signature]), message))
    }
}
