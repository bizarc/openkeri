//! Whether a service can do its work, and counts of what it did.
//!
//! `GET /health` is answered on every HTTP port of a service: `204` where every check holds,
//! and `503` with the reason of the first that does not. What is checked is what starting the
//! service again, or an operator, may cure: that the store takes writes, reads back and is in
//! its place, that the ledger file can be read and added to, and that the rounds a service
//! makes by itself still run. A peer out of reach is no fault of the service, and is not one.
//!
//! The counters are plain numbers in Prometheus's text format, which any tool can read. They
//! are given on a port of their own, since how busy a service is, is its operator's to know.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use openkeri::http::{Request, Response};
use openkeri::kel::Log;
use openkeri::{Error, Result};
use openkeri_net::{Follow, Handler, Host, Service};
use openkeri_store::File;
use tokio::task::JoinHandle;

use crate::Kind;

/// The content type of Prometheus's text format.
const TEXT: &str = "text/plain; version=0.0.4; charset=utf-8";

/// One thing a service's health is told by: nothing where it holds, or the reason.
pub(crate) type Check = Box<dyn Fn() -> Result<()> + Send + Sync>;

/// Reads a service's sizes, under its host's lock.
pub(crate) type Measure = Box<dyn Fn() -> Sizes + Send + Sync>;

/// That a host's store took every write. After one it refused, the host answers nothing.
pub(crate) fn writes<T: Service>(host: &Host<T>) -> Check {
    let host = host.clone();
    Box::new(move || match host.stopped() {
        Some(why) => Err(Error(format!("the store refused a write: {why}"))),
        None => Ok(()),
    })
}

/// That a task which never ends of itself still runs: it ends only by a panic.
pub(crate) fn goes_on(task: &JoinHandle<()>, what: &'static str) -> Check {
    let task = task.abort_handle();
    Box::new(move || match task.is_finished() {
        true => Err(Error(format!("the service stopped {what}"))),
        false => Ok(()),
    })
}

/// What a service holds, as its counters give it.
#[derive(Default)]
pub(crate) struct Sizes {
    pub logs: usize,
    pub key_events: u64,
    pub key_escrow: usize,
    /// For a service that holds registries of keripy's kind.
    pub registry_events: Option<u64>,
    pub registry_escrow: Option<usize>,
    /// For a ledger registrar: the entries it owes its ledger.
    pub ledger_due: Option<usize>,
}

impl Sizes {
    pub(crate) fn of(log: &Log) -> Self {
        Self {
            logs: log.identifiers().count(),
            key_events: log.accepted(),
            key_escrow: log.escrowed().len(),
            ..Self::default()
        }
    }
}

/// How many requests a port answered with each status.
#[derive(Default)]
struct Answers(Mutex<BTreeMap<u16, u64>>);

impl Answers {
    fn held(&self) -> MutexGuard<'_, BTreeMap<u16, u64>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn count(&self, status: u16) {
        *self.held().entry(status).or_default() += 1;
    }
}

/// A service's handler, with its health and its counts.
pub(crate) struct Observed {
    kind: Kind,
    handler: Arc<dyn Handler>,
    checks: Vec<Check>,
    measure: Measure,
    /// The rounds of fetching made, for a service that makes them.
    rounds: Option<Arc<AtomicU64>>,
    http: Answers,
    admission: Answers,
    streams: AtomicU64,
    store: File,
}

/// Whether a request asks for `route`, to read it or, with `HEAD`, only its status.
fn asks(request: &Request, route: &str) -> bool {
    matches!(request.method.as_str(), "GET" | "HEAD") && request.route() == route
}

impl Observed {
    pub(crate) fn new(
        kind: Kind,
        handler: Arc<dyn Handler>,
        checks: Vec<Check>,
        measure: Measure,
        rounds: Option<Arc<AtomicU64>>,
        store: File,
    ) -> Self {
        Self {
            kind,
            handler,
            checks,
            measure,
            rounds,
            http: Answers::default(),
            admission: Answers::default(),
            streams: AtomicU64::new(0),
            store,
        }
    }

    fn check(&self) -> Result<()> {
        self.checks.iter().try_for_each(|check| check())
    }

    fn health(&self) -> Response {
        match self.check() {
            Ok(()) => Response::status(204),
            Err(why) => Response::refused(503, why),
        }
    }

    /// Answers a request for the service's health, or has `handler` answer and counts it.
    fn answer(&self, request: Request, handler: &dyn Handler, answers: &Answers) -> Response {
        if asks(&request, "/health") {
            return self.health();
        }
        let response = handler.request(request);
        answers.count(response.status);
        response
    }

    fn page(&self) -> String {
        let service = self.kind.name();
        let mut page = String::new();
        let mut family = |name: &str, kind: &str, help: &str, samples: Vec<(String, u64)>| {
            if samples.is_empty() {
                return;
            }
            let _ = writeln!(page, "# HELP openkeri_{name} {help}");
            let _ = writeln!(page, "# TYPE openkeri_{name} {kind}");
            for (labels, value) in samples {
                let _ = writeln!(
                    page,
                    "openkeri_{name}{{service=\"{service}\"{labels}}} {value}"
                );
            }
        };
        let one = |value: u64| vec![(String::new(), value)];
        family(
            "info",
            "gauge",
            "The version of openkeri-serve that runs.",
            vec![(format!(",version=\"{}\"", env!("CARGO_PKG_VERSION")), 1)],
        );
        family(
            "healthy",
            "gauge",
            "Whether GET /health is answered 204.",
            one(u64::from(self.check().is_ok())),
        );
        let requests = [("http", &self.http), ("admission", &self.admission)]
            .into_iter()
            .flat_map(|(port, answers)| {
                let label = |(status, count): (&u16, &u64)| {
                    (format!(",port=\"{port}\",status=\"{status}\""), *count)
                };
                answers.held().iter().map(label).collect::<Vec<_>>()
            })
            .collect();
        family(
            "requests_total",
            "counter",
            "Requests answered since the service started, by port and status. 400 and over are refusals.",
            requests,
        );
        family(
            "streams_total",
            "counter",
            "Streams taken on direct connections since the service started.",
            one(self.streams.load(Ordering::Relaxed)),
        );
        if let Some(rounds) = &self.rounds {
            family(
                "rounds_total",
                "counter",
                "Rounds of fetching made since the service started.",
                one(rounds.load(Ordering::Relaxed)),
            );
        }
        let sizes = (self.measure)();
        let by_log = |key: u64, registry: Option<u64>| {
            let registry = registry.map(|n| (",log=\"registry\"".to_string(), n));
            [(",log=\"key\"".to_string(), key)]
                .into_iter()
                .chain(registry)
                .collect::<Vec<_>>()
        };
        family(
            "logs",
            "gauge",
            "Identifiers whose key event log is held.",
            one(sizes.logs as u64),
        );
        family(
            "events_accepted_total",
            "counter",
            "Events accepted since the store was made: key events, forks among them, and events of registries of keripy's kind.",
            by_log(sizes.key_events, sizes.registry_events),
        );
        family(
            "escrowed",
            "gauge",
            "Messages held until what they lack arrives.",
            by_log(
                sizes.key_escrow as u64,
                sizes.registry_escrow.map(|n| n as u64),
            ),
        );
        if let Some(due) = sizes.ledger_due {
            family(
                "ledger_due",
                "gauge",
                "Entries the ledger does not hold for good yet.",
                one(due as u64),
            );
        }
        // A store that does not read gives no count: `openkeri_healthy` is then 0.
        if let Ok(position) = self.store.position() {
            family(
                "store_commits",
                "gauge",
                "Commits the store holds, by the store's identifier. It never falls: a lower count is an older copy of the store.",
                vec![(format!(",store=\"{}\"", position.id), position.commits)],
            );
        }
        if let Ok(bytes) = self.store.bytes() {
            family(
                "store_bytes",
                "gauge",
                "Bytes the store's file takes. It never shrinks: freed pages are used again.",
                one(bytes),
            );
        }
        if let Ok(mark) = self.store.restored() {
            family(
                "store_restores",
                "gauge",
                "Times the store was put back from a backup that was not shown to be the latest.",
                one(mark.map_or(0, |mark| mark.times)),
            );
        }
        page
    }
}

impl Handler for Observed {
    fn request(&self, request: Request) -> Response {
        self.answer(request, self.handler.as_ref(), &self.http)
    }

    fn stream(&self, bytes: &[u8]) -> Vec<u8> {
        self.streams.fetch_add(1, Ordering::Relaxed);
        self.handler.stream(bytes)
    }

    fn refused(&self, status: u16) {
        self.http.count(status);
    }

    fn follow(&self, request: &Request, first: &Response) -> Option<Follow> {
        self.handler.follow(request, first)
    }
}

/// A witness's admission port: its health is the witness's.
pub(crate) struct Admission {
    service: Arc<Observed>,
    handler: Arc<dyn Handler>,
}

impl Admission {
    pub(crate) fn new(service: Arc<Observed>, handler: Arc<dyn Handler>) -> Self {
        Self { service, handler }
    }
}

impl Handler for Admission {
    fn request(&self, request: Request) -> Response {
        self.service
            .answer(request, self.handler.as_ref(), &self.service.admission)
    }

    fn refused(&self, status: u16) {
        self.service.admission.count(status);
    }
}

/// The port a service gives its counters on: `GET /metrics`, and `GET /health` as on the others.
pub(crate) struct Metrics(Arc<Observed>);

impl Metrics {
    pub(crate) fn new(service: Arc<Observed>) -> Self {
        Self(service)
    }
}

impl Handler for Metrics {
    fn request(&self, request: Request) -> Response {
        if asks(&request, "/health") {
            return self.0.health();
        }
        if asks(&request, "/metrics") {
            return Response {
                status: 200,
                headers: vec![("Content-Type".into(), TEXT.into())],
                body: self.0.page().into_bytes(),
            };
        }
        Response::refused(404, "the counters are at /metrics")
    }
}

#[cfg(test)]
mod tests {
    use openkeri::endpoint::Endpoints;
    use openkeri::mailbox::Mailbox;
    use openkeri::observer::Observer;
    use openkeri::store::{Change, Store};

    use super::*;

    /// A store that takes no write.
    struct Full;

    impl Store for Full {
        fn get(&self, _: &str, _: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn range(&self, _: &str, _: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
            Ok(Vec::new())
        }
        fn apply(&mut self, _: &[Change]) -> Result<()> {
            Err(Error("the disk is full".into()))
        }
    }

    #[test]
    fn a_host_whose_store_refused_a_write_is_not_healthy() {
        let host = Host::stored(
            Observer::new(),
            Endpoints::new(),
            Mailbox::new(),
            Box::new(Full),
        )
        .unwrap();
        let check = writes(&host);
        check().unwrap();
        host.change(|_, _, mailbox| mailbox.put("EIdentifier", "/receipt", b"{}"))
            .unwrap();
        assert!(check().unwrap_err().0.contains("the disk is full"));
    }

    #[tokio::test]
    async fn a_service_whose_rounds_ended_is_not_healthy() {
        let task = tokio::spawn(std::future::pending());
        let check = goes_on(&task, "following");
        check().unwrap();
        task.abort();
        let _ = task.await;
        assert!(check().unwrap_err().0.contains("stopped following"));
    }
}
