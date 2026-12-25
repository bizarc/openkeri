//! A service's configuration: one JSON file.

use std::path::{Path, PathBuf};
use std::time::Duration;

use openkeri::{Error, Result};
use openkeri_net::{Limits, LIMITS};
use serde_json::Value;

/// Which service to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A witness, with the mailbox it keeps for the controllers it serves.
    Witness,
    /// A watcher: it keeps the first version it sees of each log it follows.
    Watcher,
    /// A registrar of credential registries: issuers send it their registries.
    Registrar,
    /// An observer of credential registries: it keeps a copy of the registries it follows.
    Observer,
    /// A ledger registrar: a backer that anchors events on a ledger.
    Ledger,
}

impl Kind {
    pub fn named(name: &str) -> Option<Self> {
        Some(match name {
            "witness" => Self::Witness,
            "watcher" => Self::Watcher,
            "registrar" => Self::Registrar,
            "observer" => Self::Observer,
            "ledger" => Self::Ledger,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Witness => "witness",
            Self::Watcher => "watcher",
            Self::Registrar => "registrar",
            Self::Observer => "observer",
            Self::Ledger => "ledger",
        }
    }
}

/// A registrar or observer to fetch from, and what to fetch there.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Source {
    /// The URL of the registrar or observer.
    pub url: String,
    /// The issuers whose key event logs are fetched.
    pub issuers: Vec<String>,
    /// The registries of keripy's kind that are fetched.
    pub registries: Vec<String>,
    /// The registries of the ACDC specification that are fetched.
    pub specification: Vec<String>,
}

/// What a service is told. Paths are as written, and a relative one is under the directory
/// of the configuration file where the configuration was read from one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The file the service's state is kept in.
    pub store: PathBuf,
    /// The file that holds the service's signing seed. A witness and a ledger registrar need
    /// one; a watcher with one signs its key state notices.
    pub key: Option<PathBuf>,
    /// The address the HTTP server listens on, such as `0.0.0.0:5642`.
    pub http: String,
    /// The address a witness or a watcher takes direct connections on, where it does.
    pub tcp: Option<String>,
    /// For HTTPS: the certificate chain and the private key, each a file in DER.
    pub tls: Option<(Vec<PathBuf>, PathBuf)>,
    /// The URLs the service is reached at from outside, which it signs and gives to whoever
    /// asks for its introduction.
    pub urls: Vec<String>,
    /// For a witness: the identifiers it signs for. With none, every identifier that names it.
    pub serves: Option<Vec<String>>,
    /// For a witness: whether an event needs a code in its `Authorization` header to be signed
    /// (`openkeri::codes`), as the KERI Foundation's witness asks.
    pub codes: bool,
    /// For a witness that uses codes: the address of its admission port, where its operator
    /// admits controllers. It must not be reachable from the public network.
    pub admission: Option<String>,
    /// The address of a port of its own for the service's counters, `GET /metrics`, in plain
    /// HTTP. With none, they are not given. It belongs on an address the public cannot reach.
    pub metrics: Option<String>,
    /// For a witness: how many other witnesses of an event it tells in one round.
    pub fanout: Option<usize>,
    /// How long a mailbox query's connection is kept open.
    pub hold: Duration,
    /// For a watcher: the introductions of the identifiers it follows.
    pub watch: Vec<String>,
    /// For a watcher or an observer: the controllers whose signed requests it takes, to watch
    /// an identifier (keripy's `/watcher/{watcher}/add` and `/cut`) or to follow a registry
    /// (openkeri's `/observer/add` and `/cut`). With none, it follows only its settings. For a
    /// witness that uses codes: its operators, whose signed admissions (openkeri's
    /// `/witness/{witness}/add` and `/cut`) it takes on its public port.
    pub controllers: Vec<String>,
    /// For an observer: the registrars it follows.
    pub follow: Vec<Source>,
    /// How long a watcher or an observer waits between rounds of fetching.
    pub every: Duration,
    /// For a ledger registrar: its ledger file.
    pub ledger: Option<PathBuf>,
    /// For a watcher: the URLs of the other watchers it compares what it holds with.
    pub peers: Vec<String>,
    /// How long a message stays in the mailbox. With none, a message is not removed for its age.
    pub mailbox_age: Option<Duration>,
    /// How many bytes of messages the mailbox keeps for one recipient: the oldest go first.
    /// With none, a recipient's messages are not removed for their size.
    pub mailbox_bytes: Option<usize>,
    /// Whether each request is written to the log with its answer: the level `requests`.
    pub log: bool,
    /// How much the service writes to its log.
    pub level: crate::Level,
    /// The file the log is added to, with the time before each line. With none, the log is
    /// standard error.
    pub log_file: Option<PathBuf>,
    /// What its servers keep to: how many connections at once, and how long each part of a
    /// request may take ([`openkeri_net::Limits`]).
    pub limits: Limits,
    /// How many key event logs the service keeps in memory. The rest stay in its store, and
    /// each is read back and verified again when it is asked for. With none, every log is kept
    /// in memory.
    pub cache: Option<usize>,
    /// Where the store was last known to be, from a record kept off the host. With one, the
    /// service does not start on a store before it: an older copy put back with its seal
    /// ([`openkeri_store::File::open_at`]). It is not a setting of the configuration file,
    /// which does not change as the store does: a program that starts the service sets it,
    /// from [`crate::Running::position`] as it last kept it.
    pub known: Option<openkeri_store::Position>,
}

/// How many key event logs a service keeps in memory, unless the configuration says.
pub const CACHE: usize = 10_000;

/// How many days a message stays in a mailbox, unless the configuration says another count.
pub const MAILBOX_DAYS: f64 = 30.0;

/// How many megabytes a mailbox keeps for one recipient, unless the configuration says.
pub const MAILBOX_MEGABYTES: f64 = 10.0;

/// A limit of the mailbox: the default where it is not set, none where it is set to 0.
fn limit(value: &Value, label: &str, default: f64) -> Result<Option<f64>> {
    match &value["mailbox"][label] {
        Value::Null => Ok(Some(default)),
        Value::Number(n) => match n.as_f64() {
            Some(n) if n >= 0.0 => Ok((n > 0.0).then_some(n)),
            _ => Err(wrong(format!("'mailbox.{label}' is a count of 0 or more"))),
        },
        _ => Err(wrong(format!("'mailbox.{label}' is a count of 0 or more"))),
    }
}

fn wrong(what: impl std::fmt::Display) -> Error {
    Error(format!("the configuration is not right: {what}"))
}

fn texts(value: &Value, label: &str) -> Result<Vec<String>> {
    match &value[label] {
        Value::Null => Ok(Vec::new()),
        Value::Array(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(String::from)
                    .ok_or_else(|| wrong(format!("'{label}' is a list of text")))
            })
            .collect(),
        _ => Err(wrong(format!("'{label}' is a list of text"))),
    }
}

fn seconds(value: &Value, label: &str, default: u64) -> Result<Duration> {
    match &value[label] {
        Value::Null => Ok(Duration::from_secs(default)),
        Value::Number(n) => n
            .as_f64()
            .filter(|n| *n >= 0.0)
            .map(Duration::from_secs_f64)
            .ok_or_else(|| wrong(format!("'{label}' is a number of seconds"))),
        _ => Err(wrong(format!("'{label}' is a number of seconds"))),
    }
}

impl Config {
    /// Reads a configuration file.
    pub fn read(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)
            .map_err(|e| Error(format!("{} could not be read: {e}", path.display())))?;
        Self::parse(&text, path.parent())
    }

    /// Reads a configuration from JSON text. Relative paths are taken under `base`.
    pub fn parse(text: &str, base: Option<&Path>) -> Result<Self> {
        let value: Value = serde_json::from_str(text).map_err(wrong)?;
        let Some(fields) = value.as_object() else {
            return Err(wrong("it is one JSON object"));
        };
        const KNOWN: [&str; 23] = [
            "store",
            "key",
            "http",
            "tcp",
            "tls",
            "urls",
            "serves",
            "codes",
            "admission",
            "metrics",
            "fanout",
            "hold",
            "watch",
            "controllers",
            "follow",
            "every",
            "ledger",
            "peers",
            "mailbox",
            "log",
            "log_file",
            "cache",
            "limits",
        ];
        match &value["mailbox"] {
            Value::Null => {}
            Value::Object(limits) => {
                if let Some(unknown) = limits
                    .keys()
                    .find(|k| !["days", "megabytes"].contains(&k.as_str()))
                {
                    return Err(wrong(format!("'mailbox.{unknown}' is not a setting")));
                }
            }
            _ => return Err(wrong("'mailbox' holds 'days' and 'megabytes'")),
        }
        let limits = match &value["limits"] {
            Value::Null => LIMITS,
            Value::Object(set) => {
                const LIMITED: [&str; 5] = ["connections", "head", "body", "send", "idle"];
                if let Some(unknown) = set.keys().find(|k| !LIMITED.contains(&k.as_str())) {
                    return Err(wrong(format!("'limits.{unknown}' is not a setting")));
                }
                let time = |label: &str, default: Duration| match &set.get(label) {
                    None => Ok(default),
                    Some(n) => n
                        .as_f64()
                        .filter(|n| *n > 0.0 && n.is_finite())
                        .map(Duration::from_secs_f64)
                        .ok_or_else(|| {
                            wrong(format!("'limits.{label}' is a number of seconds over 0"))
                        }),
                };
                Limits {
                    connections: match set.get("connections") {
                        None => LIMITS.connections,
                        Some(n) => n.as_u64().filter(|n| *n > 0).ok_or_else(|| {
                            wrong("'limits.connections' is a count of one or more")
                        })? as usize,
                    },
                    head: time("head", LIMITS.head)?,
                    body: time("body", LIMITS.body)?,
                    send: time("send", LIMITS.send)?,
                    idle: time("idle", LIMITS.idle)?,
                }
            }
            _ => {
                return Err(wrong(
                    "'limits' holds 'connections', 'head', 'body', 'send' and 'idle'",
                ))
            }
        };
        if let Some(unknown) = fields.keys().find(|k| !KNOWN.contains(&k.as_str())) {
            return Err(wrong(format!("'{unknown}' is not a setting")));
        }
        // A path that is absolute replaces `base` where it is joined to it.
        let path = |text: &str| base.map_or_else(|| PathBuf::from(text), |base| base.join(text));
        let text = |label: &str| -> Result<Option<String>> {
            match &value[label] {
                Value::Null => Ok(None),
                Value::String(text) => Ok(Some(text.clone())),
                _ => Err(wrong(format!("'{label}' is text"))),
            }
        };
        let tls = match &value["tls"] {
            Value::Null => None,
            tls => {
                let chain = match &tls["certificate"] {
                    Value::String(one) => vec![path(one)],
                    _ => texts(tls, "certificate")?.iter().map(|t| path(t)).collect(),
                };
                let key = tls["key"].as_str().map(path);
                match (chain.is_empty(), key) {
                    (false, Some(key)) => Some((chain, key)),
                    _ => return Err(wrong("'tls' names a 'certificate' and a 'key'")),
                }
            }
        };
        let follow = match &value["follow"] {
            Value::Null => Vec::new(),
            Value::Array(sources) => sources
                .iter()
                .map(|source| {
                    Ok(Source {
                        url: source["url"]
                            .as_str()
                            .ok_or_else(|| wrong("each of 'follow' has a 'url'"))?
                            .to_string(),
                        issuers: texts(source, "issuers")?,
                        registries: texts(source, "registries")?,
                        specification: texts(source, "specification")?,
                    })
                })
                .collect::<Result<_>>()?,
            _ => return Err(wrong("'follow' is a list")),
        };
        let level = match &value["log"] {
            Value::Null | Value::Bool(false) => crate::Level::Service,
            Value::Bool(true) => crate::Level::Requests,
            Value::String(name) => crate::Level::named(name).ok_or_else(|| {
                wrong("'log' is \"errors\", \"service\" or \"requests\", or true or false")
            })?,
            _ => {
                return Err(wrong(
                    "'log' is \"errors\", \"service\" or \"requests\", or true or false",
                ))
            }
        };
        Ok(Self {
            store: text("store")?
                .map(|t| path(&t))
                .ok_or_else(|| wrong("'store' names the file the state is kept in"))?,
            key: text("key")?.map(|t| path(&t)),
            http: text("http")?.ok_or_else(|| wrong("'http' is the address to listen on"))?,
            tcp: text("tcp")?,
            tls,
            urls: texts(&value, "urls")?,
            serves: match &value["serves"] {
                Value::Null => None,
                _ => Some(texts(&value, "serves")?),
            },
            codes: match &value["codes"] {
                Value::Null => false,
                Value::Bool(codes) => *codes,
                _ => return Err(wrong("'codes' is true or false")),
            },
            admission: text("admission")?,
            metrics: text("metrics")?,
            fanout: match &value["fanout"] {
                Value::Null => None,
                n => Some(
                    n.as_u64()
                        .filter(|n| *n > 0)
                        .ok_or_else(|| wrong("'fanout' is a count of one or more"))?
                        as usize,
                ),
            },
            hold: seconds(&value, "hold", 30)?,
            watch: texts(&value, "watch")?,
            controllers: texts(&value, "controllers")?,
            follow,
            every: seconds(&value, "every", 60)?,
            ledger: text("ledger")?.map(|t| path(&t)),
            peers: texts(&value, "peers")?,
            mailbox_age: limit(&value, "days", MAILBOX_DAYS)?
                .map(|days| Duration::from_secs_f64(days * 86_400.0)),
            mailbox_bytes: limit(&value, "megabytes", MAILBOX_MEGABYTES)?
                .map(|megabytes| (megabytes * 1_048_576.0) as usize),
            log: level == crate::Level::Requests,
            level,
            log_file: text("log_file")?.map(|t| path(&t)),
            limits,
            cache: match &value["cache"] {
                Value::Null => Some(CACHE),
                n => match n.as_u64() {
                    Some(0) => None,
                    Some(n) => Some(n as usize),
                    None => return Err(wrong("'cache' is a count of logs, or 0 to keep them all")),
                },
            },
            known: None,
        })
    }
}
