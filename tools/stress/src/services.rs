//! The services under load: started here from `openkeri-serve`, or already running elsewhere
//! and named in a file. Each is watched for restarts, and sampled for its resident memory and
//! the size of its store.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::workload::Plan;

/// One service process.
pub struct Service {
    /// `witness0`, `watcher`, `registrar` or `observer`.
    pub name: String,
    /// The subcommand of `openkeri-serve` it runs.
    pub kind: String,
    pub url: String,
    /// The identifier it signs as, for a witness or a watcher.
    pub id: Option<String>,
    /// Its store file, where it can be read from here.
    pub store: Option<PathBuf>,
    /// Started here: the binary, its configuration file and the file its standard error goes to.
    local: Option<Local>,
    /// Elsewhere: how its process id is found.
    pid_from: Option<PidFrom>,
    last_pid: Option<u32>,
    /// How many times it was found to have stopped or started again.
    pub restarts: u64,
}

struct Local {
    serve: PathBuf,
    config: PathBuf,
    log: PathBuf,
    child: Option<Child>,
}

enum PidFrom {
    File(PathBuf),
    Command(String),
}

fn failed(what: impl std::fmt::Display) -> String {
    what.to_string()
}

/// A port nothing listens on now.
fn free_port() -> Result<u16, String> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(failed)?;
    Ok(listener.local_addr().map_err(failed)?.port())
}

/// Makes a signing seed with `openkeri-serve key` and gives the identifier it prints.
fn new_key(serve: &Path, path: &Path) -> Result<String, String> {
    let out = Command::new(serve)
        .arg("key")
        .arg(path)
        .output()
        .map_err(|e| format!("{} could not be run: {e}", serve.display()))?;
    if !out.status.success() {
        return Err(format!(
            "openkeri-serve key failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// The configurations of the services for a plan: the four services on this host, the
/// witnesses first. `extra` is merged into each, as `{"cache": 100}` say. Writes each under
/// `dir/<name>/` and gives the services, not started.
pub fn configure(
    serve: &Path,
    dir: &Path,
    plan: &Plan,
    host: &str,
    every: f64,
    extra: &Value,
) -> Result<Vec<Service>, String> {
    let mut services = Vec::new();
    let mut add = |name: String, kind: &str, settings: Value, id: Option<String>| {
        let at = dir.join(&name);
        let mut settings = settings;
        if let (Value::Object(into), Value::Object(from)) = (&mut settings, extra) {
            for (k, v) in from {
                into.insert(k.clone(), v.clone());
            }
        }
        settings["store"] = json!("state.redb");
        let config = at.join("config.json");
        std::fs::write(
            &config,
            serde_json::to_string_pretty(&settings).expect("JSON"),
        )
        .map_err(failed)?;
        let port = settings["http"]
            .as_str()
            .and_then(|a| a.rsplit_once(':'))
            .map(|(_, p)| p.to_string())
            .unwrap_or_default();
        services.push(Service {
            name: name.clone(),
            kind: kind.into(),
            url: format!("http://{host}:{port}/"),
            id,
            store: Some(at.join("state.redb")),
            local: Some(Local {
                serve: serve.to_path_buf(),
                config,
                log: at.join("stderr.log"),
                child: None,
            }),
            pid_from: None,
            last_pid: None,
            restarts: 0,
        });
        Ok::<_, String>(())
    };
    let made = |name: &str| -> Result<PathBuf, String> {
        let at = dir.join(name);
        std::fs::create_dir_all(&at).map_err(failed)?;
        Ok(at)
    };

    let mut witnesses = Vec::new();
    for n in 0..plan.witnesses {
        let name = format!("witness{n}");
        let at = made(&name)?;
        let id = new_key(serve, &at.join("witness.key"))?;
        let port = free_port()?;
        witnesses.push((name, id, port));
    }
    for (name, id, port) in &witnesses {
        add(
            name.clone(),
            "witness",
            json!({
                "key": "witness.key",
                "http": format!("{host}:{port}"),
                "urls": [format!("http://{host}:{port}/")],
            }),
            Some(id.clone()),
        )?;
    }

    let at = made("registrar")?;
    let _ = at;
    let registrar = free_port()?;
    add(
        "registrar".into(),
        "registrar",
        json!({ "http": format!("{host}:{registrar}") }),
        None,
    )?;

    let at = made("watcher")?;
    let watcher_id = new_key(serve, &at.join("watcher.key"))?;
    let port = free_port()?;
    add(
        "watcher".into(),
        "watcher",
        json!({
            "key": "watcher.key",
            "http": format!("{host}:{port}"),
            "urls": [format!("http://{host}:{port}/")],
            "controllers": [plan.operator_pre()],
            "every": every,
        }),
        Some(watcher_id),
    )?;

    made("observer")?;
    let port = free_port()?;
    let issuers = plan.issuer_pres();
    let registries = plan.registry_pres();
    add(
        "observer".into(),
        "observer",
        json!({
            "http": format!("{host}:{port}"),
            "follow": [{
                "url": format!("http://{host}:{registrar}/"),
                "issuers": issuers,
                "registries": registries,
            }],
            "every": every,
        }),
        None,
    )?;
    Ok(services)
}

/// The services named in a file: `{"services": [{"name", "kind", "url", "id", "store",
/// "pidfile" or "pid_command"}]}`, as `openkeri-stress configs` writes it.
pub fn external(path: &Path) -> Result<Vec<Service>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("{} could not be read: {e}", path.display()))?;
    let value: Value = serde_json::from_str(&text).map_err(failed)?;
    let list = value["services"]
        .as_array()
        .ok_or("the file holds {\"services\": [...]}")?;
    let text = |v: &Value, label: &str| v[label].as_str().map(String::from);
    list.iter()
        .map(|s| {
            let name = text(s, "name").ok_or("a service has a 'name'")?;
            Ok(Service {
                kind: text(s, "kind").ok_or(format!("{name} has a 'kind'"))?,
                url: text(s, "url").ok_or(format!("{name} has a 'url'"))?,
                id: text(s, "id"),
                store: text(s, "store").map(PathBuf::from),
                local: None,
                pid_from: match (text(s, "pidfile"), text(s, "pid_command")) {
                    (Some(file), _) => Some(PidFrom::File(file.into())),
                    (None, Some(command)) => Some(PidFrom::Command(command)),
                    (None, None) => None,
                },
                last_pid: None,
                restarts: 0,
                name,
            })
        })
        .collect()
}

/// The entry of a service in the file [`external`] reads.
pub fn entry(service: &Service, store: &str, pid_command: &str) -> Value {
    let mut entry = json!({
        "name": service.name,
        "kind": service.kind,
        "url": service.url,
        "store": store,
        "pid_command": pid_command,
    });
    if let Some(id) = &service.id {
        entry["id"] = json!(id);
    }
    entry
}

impl Service {
    /// Starts it here, and waits until it answers on its port.
    pub fn start(&mut self) -> Result<(), String> {
        let Some(local) = &mut self.local else {
            return Ok(());
        };
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&local.log)
            .map_err(failed)?;
        let child = Command::new(&local.serve)
            .arg(&self.kind)
            .arg(&local.config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .map_err(|e| format!("{} could not be started: {e}", self.name))?;
        self.last_pid = Some(child.id());
        local.child = Some(child);
        let address = self
            .url
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_string();
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(60) {
            if std::net::TcpStream::connect(&address).is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Err(format!("{} did not listen on {address}", self.name))
    }

    /// The process id now, where it is known.
    pub fn pid(&mut self) -> Option<u32> {
        if let Some(local) = &mut self.local {
            return local.child.as_ref().map(Child::id);
        }
        let text = match self.pid_from.as_ref()? {
            PidFrom::File(path) => std::fs::read_to_string(path).ok()?,
            PidFrom::Command(command) => {
                let out = Command::new("sh").arg("-c").arg(command).output().ok()?;
                String::from_utf8_lossy(&out.stdout).into_owned()
            }
        };
        text.trim().parse().ok().filter(|pid| *pid != 0)
    }

    /// Looks for a stop or a restart since it was last looked at. A service started here that
    /// stopped is counted and, with `restart`, started again. One elsewhere is counted when
    /// its process id changes or cannot be found.
    pub fn check(&mut self, restart: bool) -> Option<String> {
        if let Some(local) = &mut self.local {
            let child = local.child.as_mut()?;
            let Ok(Some(status)) = child.try_wait() else {
                return None;
            };
            local.child = None;
            self.restarts += 1;
            let mut note = format!("{} stopped: {status}", self.name);
            if restart {
                match self.start() {
                    Ok(()) => note += "; started again",
                    Err(e) => note += &format!("; could not start again: {e}"),
                }
            }
            return Some(note);
        }
        self.pid_from.as_ref()?;
        let now = self.pid();
        let note = match (self.last_pid, now) {
            (Some(was), Some(is)) if was != is => {
                Some(format!("{} restarted: pid {was} -> {is}", self.name))
            }
            (Some(was), None) => Some(format!("{} not running (was pid {was})", self.name)),
            _ => None,
        };
        if note.is_some() {
            self.restarts += 1;
        }
        if now.is_some() || self.last_pid.is_none() {
            self.last_pid = now;
        } else {
            // Not running: counted once, then looked for again.
            self.last_pid = None;
        }
        note
    }

    /// Resident memory in KiB, as `ps` gives it.
    pub fn rss_kib(&mut self) -> Option<u64> {
        let pid = self.pid()?;
        let out = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid.to_string()])
            .output()
            .ok()?;
        String::from_utf8_lossy(&out.stdout).trim().parse().ok()
    }

    /// The size of its store file in bytes.
    pub fn store_bytes(&self) -> Option<u64> {
        std::fs::metadata(self.store.as_ref()?)
            .ok()
            .map(|m| m.len())
    }

    /// Stops it, where it was started here: an interrupt, as at a terminal, so that it stops
    /// as it is meant to; then a kill if it has not stopped in ten seconds.
    pub fn stop(&mut self) {
        let Some(local) = &mut self.local else {
            return;
        };
        let Some(mut child) = local.child.take() else {
            return;
        };
        let _ = Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status();
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(10) {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}
