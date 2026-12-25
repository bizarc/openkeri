//! What the operator asks of a running service from its own host: a backup of its store, a
//! listing of it, and what it holds waiting.
//!
//! A store is held by one process, so a second one cannot read it while the service runs. The
//! service listens on a Unix socket beside its store, the name with `.control` added, which
//! only the user it runs as can open, and reads its store itself. `openkeri-serve backup`,
//! `openkeri-serve store` and `openkeri-serve escrow` ask there, and where no service runs
//! they open the store.

use std::path::{Path, PathBuf};

use openkeri::{Error, Result};
use openkeri_store::{File, Position, PutBack, TableSize};
use serde_json::{json, Value};

use crate::{failed, Config};

/// The socket of the service whose store is at `store`: the name with `.control` added.
pub fn control_path(store: impl AsRef<Path>) -> PathBuf {
    let store = store.as_ref();
    let mut name = store.file_name().unwrap_or_default().to_os_string();
    name.push(".control");
    store.with_file_name(name)
}

/// A path as the service finds it, whatever directory it runs in.
fn absolute(path: &Path) -> Result<PathBuf> {
    std::path::absolute(path).map_err(|e| failed(&format!("{} is not a path", path.display()), e))
}

/// Backs up the store that `config` names to the file `to`, and gives the count of commits the
/// backup holds. The service that runs on the store makes it, without stopping; where none
/// runs, the store is opened here.
pub fn backup(config: &Config, to: impl AsRef<Path>) -> Result<u64> {
    let to = absolute(to.as_ref())?;
    let to = to
        .to_str()
        .ok_or_else(|| Error(format!("{} is not a path in UTF-8", to.display())))?;
    let answer = asked(config, &json!({"backup": to}))?;
    answer["commits"].as_u64().ok_or_else(unread)
}

fn unread() -> Error {
    Error("the service's answer was not read".into())
}

/// Asks the service that runs on the store for `request`, or answers it here from the store
/// where no service runs.
pub(crate) fn asked(config: &Config, request: &Value) -> Result<Value> {
    #[cfg(unix)]
    if let Some(answer) = unix::ask(&control_path(&config.store), request)? {
        return Ok(answer);
    }
    if !config.store.exists() {
        return Err(Error(format!(
            "there is no store at {}",
            config.store.display()
        )));
    }
    if crate::escrow::is_asked(request) {
        return crate::escrow::stopped(config, request);
    }
    answer(&File::open(&config.store)?, request)
}

/// What a running service answers about its escrow: it reads and changes its own party.
pub(crate) type Escrows = std::sync::Arc<dyn Fn(&Value) -> Result<Value> + Send + Sync>;

/// What a store answers to a request of the operator's.
fn answer(file: &File, request: &Value) -> Result<Value> {
    if let Some(to) = request["backup"].as_str() {
        if !Path::new(to).is_absolute() {
            return Err(Error("a backup is asked for at an absolute path".into()));
        }
        return Ok(json!({"commits": file.backup(to)?}));
    }
    if request["list"] == true {
        let position = file.position()?;
        let tables: Vec<Value> = file
            .listing()?
            .into_iter()
            .map(|table| {
                json!({
                    "name": table.name,
                    "entries": table.entries,
                    "stored": table.stored,
                    "bytes": table.bytes,
                })
            })
            .collect();
        return Ok(json!({
            "id": position.id,
            "commits": position.commits,
            "file": file.bytes()?,
            "restores": file.restored()?.map_or(0, |mark| mark.times),
            "tables": tables,
        }));
    }
    Err(Error("the request is not one this version knows".into()))
}

/// A store as its service lists it ([`listing`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    /// The store's identifier and its count of commits.
    pub position: Position,
    /// The bytes of the store's file.
    pub file: u64,
    /// How many times the store was put back from a backup with `forget`.
    pub restores: u64,
    /// Each table, in the order of the names.
    pub tables: Vec<TableSize>,
}

/// Lists the store that `config` names: its position, the size of its file, and each table
/// with how much it holds, all of one state. The service that runs on the store reads it,
/// without stopping; where none runs, the store is opened here. Every page is read.
pub fn listing(config: &Config) -> Result<Listing> {
    let answer = asked(config, &json!({"list": true}))?;
    let count = |value: &Value| value.as_u64().ok_or_else(unread);
    Ok(Listing {
        position: Position {
            id: answer["id"].as_str().ok_or_else(unread)?.to_string(),
            commits: count(&answer["commits"])?,
        },
        file: count(&answer["file"])?,
        restores: count(&answer["restores"])?,
        tables: answer["tables"]
            .as_array()
            .ok_or_else(unread)?
            .iter()
            .map(|table| {
                Ok(TableSize {
                    name: table["name"].as_str().ok_or_else(unread)?.to_string(),
                    entries: count(&table["entries"])?,
                    stored: count(&table["stored"])?,
                    bytes: count(&table["bytes"])?,
                })
            })
            .collect::<Result<_>>()?,
    })
}

/// Puts the backup at `from` back as the store that `config` names
/// ([`openkeri_store::restore`]). The service must be stopped. A backup that is not shown to
/// be the latest state of the store is put back only with `forget`.
pub fn restore(config: &Config, from: impl AsRef<Path>, forget: bool) -> Result<PutBack> {
    openkeri_store::restore(from, &config.store, config.known.as_ref(), forget)
}

#[cfg(unix)]
pub(crate) use unix::listen;

#[cfg(unix)]
mod unix {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use openkeri::{Error, Result};
    use openkeri_store::File;
    use serde_json::{json, Value};
    use tokio::net::UnixListener;
    use tokio::task::JoinHandle;

    use crate::failed;

    /// How long a request may take to arrive, and its answer to be taken.
    const PATIENCE: Duration = Duration::from_secs(5);

    /// The most of a request or an answer that is read: one line. A listing has about 100
    /// bytes for each table, and about 250 for each waiting message: an escrow at its limit
    /// of 10,000 messages is about 2.5 MB.
    const LINE: u64 = 16 * 1024 * 1024;

    /// Removes the socket when the service stops.
    struct Bound(PathBuf);

    impl Drop for Bound {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn line(stream: &UnixStream) -> std::io::Result<String> {
        use std::io::Read;
        let mut text = String::new();
        BufReader::new(stream.take(LINE)).read_line(&mut text)?;
        Ok(text)
    }

    /// Listens at `path` for the store `file`. The caller holds the store, so a socket left
    /// there is no running service's, and is removed.
    pub(crate) fn listen(
        path: PathBuf,
        file: File,
        escrows: super::Escrows,
    ) -> Result<JoinHandle<()>> {
        let unusable = |e| failed(&format!("{} could not be listened on", path.display()), e);
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(unusable(e)),
            _ => {}
        }
        let listener = UnixListener::bind(&path).map_err(unusable)?;
        let bound = Bound(path.clone());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .map_err(unusable)?;
        Ok(tokio::spawn(async move {
            let _bound = bound;
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let (file, escrows) = (file.clone(), escrows.clone());
                // A backup reads the whole store: it has a thread of its own.
                tokio::task::spawn_blocking(move || {
                    let Ok(stream) = stream.into_std() else {
                        return;
                    };
                    let _ = answer(&stream, &file, &escrows);
                });
            }
        }))
    }

    fn answer(
        mut stream: &UnixStream,
        file: &File,
        escrows: &super::Escrows,
    ) -> std::io::Result<()> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.set_write_timeout(Some(PATIENCE))?;
        let request: Value = serde_json::from_str(&line(stream)?).unwrap_or(Value::Null);
        let answered = match crate::escrow::is_asked(&request) {
            true => escrows(&request),
            false => super::answer(file, &request),
        };
        let answer = match answered {
            Ok(answer) => answer,
            Err(error) => json!({"error": error.0}),
        };
        stream.write_all(format!("{answer}\n").as_bytes())
    }

    /// Asks the service at `socket`. `None` where no service listens.
    pub(super) fn ask(socket: &Path, request: &Value) -> Result<Option<Value>> {
        use std::io::ErrorKind::{ConnectionRefused, NotFound};
        let mut stream = match UnixStream::connect(socket) {
            Ok(stream) => stream,
            Err(e) if matches!(e.kind(), NotFound | ConnectionRefused) => return Ok(None),
            Err(e) => return Err(failed(&format!("no connection to {}", socket.display()), e)),
        };
        let lost = |e| failed("the service did not answer", e);
        stream
            .write_all(format!("{request}\n").as_bytes())
            .map_err(lost)?;
        // The answer comes when the store is read, however long that takes.
        let answer: Value = serde_json::from_str(&line(&stream).map_err(lost)?)
            .map_err(|e| failed("the service's answer was not read", e))?;
        match answer["error"].as_str() {
            Some(error) => Err(Error(error.to_string())),
            None => Ok(Some(answer)),
        }
    }
}
