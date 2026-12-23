//! openkeri's own services, run in the test process as the binary `openkeri-serve` runs them,
//! each on a port of its own, until they are dropped.

use std::path::PathBuf;

use openkeri_serve::{new_key, run as serve, Config, Kind, Running};
use serde_json::{json, Value};

struct Service {
    kind: Kind,
    dir: PathBuf,
    port: u16,
    pre: String,
    settings: Value,
    running: Option<Running>,
}

pub struct Services {
    runtime: tokio::runtime::Runtime,
    items: Vec<Service>,
}

/// A port nothing listens on now, for a service to be started on. It is below the ports a system
/// gives out by itself, so no connection another test makes takes it first, and it is given once.
fn free_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let start = std::process::id() % 120 * 100;
    loop {
        let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let port = 20_000 + ((start + next) % 12_000) as u16;
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

impl Services {
    pub fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        Self {
            runtime,
            items: Vec::new(),
        }
    }

    /// Witnesses, `count` of them.
    pub fn witnesses(count: usize) -> Self {
        let mut services = Self::new();
        for _ in 0..count {
            services.start(Kind::Witness, json!({}));
        }
        services
    }

    /// A witness that asks for codes, with an admission port for its operator.
    pub fn coded_witness(&mut self) -> usize {
        let admission = format!("127.0.0.1:{}", free_port());
        self.start(
            Kind::Witness,
            json!({ "codes": true, "admission": admission }),
        )
    }

    /// Admits an identifier at a witness that asks for codes, as its operator does.
    pub fn admit(&self, n: usize, pre: &str) {
        let port = self.items[n].settings["admission"].as_str().unwrap();
        let request = openkeri::http::Request {
            method: "POST".into(),
            path: "/witnesses".into(),
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: json!({ "aid": pre }).to_string().into_bytes(),
        };
        let client = openkeri_net::Client::new();
        let response = self
            .runtime
            .block_on(client.send(&format!("http://{port}/"), &request))
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.reason());
    }

    /// Starts a service with a key of its own, and gives its place among these.
    pub fn start(&mut self, kind: Kind, settings: Value) -> usize {
        let dir = super::dir();
        let pre = new_key(dir.join("service.key")).unwrap();
        self.items.push(Service {
            kind,
            dir,
            port: free_port(),
            pre,
            settings,
            running: None,
        });
        let n = self.items.len() - 1;
        self.again(n);
        n
    }

    fn config(&self, n: usize) -> Config {
        let item = &self.items[n];
        let port = item.port;
        let mut settings = item.settings.clone();
        settings["key"] = json!("service.key");
        settings["store"] = json!("state.redb");
        settings["http"] = json!(format!("127.0.0.1:{port}"));
        settings["urls"] = json!([format!("http://127.0.0.1:{port}/")]);
        Config::parse(&settings.to_string(), Some(&item.dir)).unwrap()
    }

    /// Starts service `n` again, on its port and over its store.
    pub fn again(&mut self, n: usize) {
        let config = self.config(n);
        let kind = self.items[n].kind;
        let running = self.runtime.block_on(serve(kind, &config)).unwrap();
        self.items[n].running = Some(running);
    }

    pub fn stop(&mut self, n: usize) {
        if let Some(running) = self.items[n].running.take() {
            self.runtime.block_on(running.stop());
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn pre(&self, n: usize) -> String {
        self.items[n].pre.clone()
    }

    pub fn pres(&self) -> Vec<String> {
        self.items.iter().map(|i| i.pre.clone()).collect()
    }

    pub fn url(&self, n: usize) -> String {
        format!("http://127.0.0.1:{}/", self.items[n].port)
    }

    pub fn oobi(&self, n: usize) -> String {
        format!("{}oobi/{}/controller", self.url(n), self.items[n].pre)
    }
}

impl Services {
    /// Posts one message to service `n`'s `/`, as keripy's controller posts its events to a
    /// witness, which leaves its receipt in the controller's mailbox.
    pub fn post(&self, n: usize, message: &[u8]) {
        let message = openkeri::event::Message::parse_bytes(message)
            .unwrap()
            .remove(0);
        let client = openkeri_net::Client::new();
        let response = self
            .runtime
            .block_on(client.post(&self.url(n), &message, None))
            .unwrap();
        assert!(response.status < 300, "{}", response.status);
    }

    /// Hands service `n` a stream, as anyone may.
    pub fn publish(&self, n: usize, stream: &[u8]) {
        let client = openkeri_net::Client::new();
        self.runtime
            .block_on(client.publish(&self.url(n), stream))
            .unwrap();
    }
}

impl Drop for Services {
    fn drop(&mut self) {
        for n in 0..self.items.len() {
            self.stop(n);
        }
    }
}
