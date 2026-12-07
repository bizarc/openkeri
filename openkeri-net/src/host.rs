use std::sync::{Arc, Mutex, MutexGuard};

use openkeri::endpoint::Endpoints;
use openkeri::http::{self, Request, Response};
use openkeri::watch::Watcher;
use openkeri::witness::{Answer, Visit, Witness};

use crate::{Client, Handler};

/// A lock that a panic elsewhere does not close: the state behind it is only ever changed
/// through the core crate's functions, which leave it whole.
fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct Shared {
    state: Mutex<(Witness, Endpoints)>,
    client: Client,
    fanout: usize,
}

/// A witness behind a server: it answers each request as [`openkeri::http::witness`] does, and
/// after a request that brought it a receipt it passes its receipts on to the other witnesses
/// of the event. It reaches them at the URLs their signed replies give, which arrive as any
/// message does: posted to `/`.
///
/// Who may post an event for receipting is not settled here: every event that reaches
/// `/receipts`, or arrives over TCP, is taken as from a local source. An operator puts in front
/// of the host whatever it asks of a controller first.
#[derive(Clone)]
pub struct WitnessHost {
    shared: Arc<Shared>,
}

impl WitnessHost {
    /// A host for a witness, which tells every other witness of an event in one round.
    pub fn new(witness: Witness, endpoints: Endpoints, client: Client) -> Self {
        Self::with_fanout(witness, endpoints, client, usize::MAX)
    }

    /// A host that tells at most `fanout` witnesses of an event in one round, and the rest in
    /// the rounds that later requests start.
    pub fn with_fanout(
        witness: Witness,
        endpoints: Endpoints,
        client: Client,
        fanout: usize,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new((witness, endpoints)),
                client,
                fanout,
            }),
        }
    }

    /// Reads or changes the witness and its endpoint records, under the host's lock.
    pub fn with<R>(&self, f: impl FnOnce(&mut Witness, &mut Endpoints) -> R) -> R {
        let mut state = locked(&self.shared.state);
        let (witness, endpoints) = &mut *state;
        f(witness, endpoints)
    }

    /// Makes one round of gossip now, and gives the count of visits that were answered. The
    /// host does this by itself after a request; this is for a caller that wants it done at a
    /// time of its own, such as on a timer, since a visit that failed is due again.
    pub async fn gossip(&self) -> usize {
        told(self.shared.clone()).await
    }

    fn after(&self) {
        let due = self.with(|witness, _| witness.gossip_due());
        if due {
            tokio::spawn(told(self.shared.clone()));
        }
    }
}

/// One round: every visit due, each to the URL its witness signed for.
async fn told(shared: Arc<Shared>) -> usize {
    // The URLs are read under the lock, and the visits made with it released.
    let visits: Vec<(Visit, Option<String>)> = {
        let mut state = locked(&shared.state);
        let visits = state.0.gossip(shared.fanout);
        visits
            .into_iter()
            .map(|visit| {
                let url = Client::place(&state.1, &visit.witness);
                (visit, url)
            })
            .collect()
    };
    let mut made = 0;
    for (visit, url) in &visits {
        let answer = match url {
            Some(url) => shared.client.visit_at(visit, url).await,
            None => Answer::Silent,
        };
        match answer {
            Answer::Silent => locked(&shared.state).0.untold(visit),
            _ => made += 1,
        }
    }
    made
}

impl Handler for WitnessHost {
    fn request(&self, request: Request) -> Response {
        let now = crate::now();
        let response =
            self.with(|witness, endpoints| http::witness(witness, endpoints, &request, &now));
        self.after();
        response
    }

    fn stream(&self, bytes: &[u8]) -> Vec<u8> {
        let now = crate::now();
        let back =
            self.with(|witness, endpoints| http::witness_stream(witness, endpoints, bytes, &now));
        self.after();
        back
    }
}

/// A watcher behind a server: it answers each request as [`openkeri::http::watcher`] does.
#[derive(Clone)]
pub struct WatcherHost {
    state: Arc<Mutex<(Watcher, Endpoints)>>,
}

impl WatcherHost {
    pub fn new(watcher: Watcher, endpoints: Endpoints) -> Self {
        Self {
            state: Arc::new(Mutex::new((watcher, endpoints))),
        }
    }

    /// Reads or changes the watcher and its endpoint records, under the host's lock.
    pub fn with<R>(&self, f: impl FnOnce(&mut Watcher, &mut Endpoints) -> R) -> R {
        let mut state = locked(&self.state);
        let (watcher, endpoints) = &mut *state;
        f(watcher, endpoints)
    }
}

impl Handler for WatcherHost {
    fn request(&self, request: Request) -> Response {
        let now = crate::now();
        self.with(|watcher, endpoints| http::watcher(watcher, endpoints, &request, &now))
    }

    fn stream(&self, bytes: &[u8]) -> Vec<u8> {
        let now = crate::now();
        self.with(|watcher, endpoints| http::watcher_stream(watcher, endpoints, bytes, &now))
    }
}
