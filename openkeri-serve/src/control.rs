//! What the operator asks of a running service from its own host: a backup of its store.
//!
//! A store is held by one process, so a second one cannot read it while the service runs. The
//! service listens on a Unix socket beside its store, the name with `.control` added, which
//! only the user it runs as can open, and makes the backup itself. `openkeri-serve backup`
//! asks there, and where no service runs it opens the store.

use std::path::{Path, PathBuf};

use openkeri::{Error, Result};
use openkeri_store::{File, PutBack};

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
    #[cfg(unix)]
    if let Some(commits) = unix::ask(&control_path(&config.store), &to)? {
        return Ok(commits);
    }
    if !config.store.exists() {
        return Err(Error(format!(
            "there is no store at {}",
            config.store.display()
        )));
    }
    File::open(&config.store)?.backup(&to)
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

    /// The most of a request or an answer that is read: one line.
    const LINE: u64 = 64 * 1024;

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
    pub(crate) fn listen(path: PathBuf, file: File) -> Result<JoinHandle<()>> {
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
                let file = file.clone();
                // A backup reads the whole store: it has a thread of its own.
                tokio::task::spawn_blocking(move || {
                    let Ok(stream) = stream.into_std() else {
                        return;
                    };
                    let _ = answer(&stream, &file);
                });
            }
        }))
    }

    fn answer(mut stream: &UnixStream, file: &File) -> std::io::Result<()> {
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.set_write_timeout(Some(PATIENCE))?;
        let request: Value = serde_json::from_str(&line(stream)?).unwrap_or(Value::Null);
        let answer = match request["backup"].as_str() {
            Some(to) if Path::new(to).is_absolute() => match file.backup(to) {
                Ok(commits) => json!({"commits": commits}),
                Err(error) => json!({"error": error.0}),
            },
            _ => json!({"error": "the request is {\"backup\": an absolute path}"}),
        };
        stream.write_all(format!("{answer}\n").as_bytes())
    }

    /// Asks the service at `socket` for a backup to `to`. `None` where no service listens.
    pub(super) fn ask(socket: &Path, to: &Path) -> Result<Option<u64>> {
        use std::io::ErrorKind::{ConnectionRefused, NotFound};
        let mut stream = match UnixStream::connect(socket) {
            Ok(stream) => stream,
            Err(e) if matches!(e.kind(), NotFound | ConnectionRefused) => return Ok(None),
            Err(e) => return Err(failed(&format!("no connection to {}", socket.display()), e)),
        };
        let lost = |e| failed("the service did not answer", e);
        let to = to
            .to_str()
            .ok_or_else(|| Error(format!("{} is not a path in UTF-8", to.display())))?;
        stream
            .write_all(format!("{}\n", json!({"backup": to})).as_bytes())
            .map_err(lost)?;
        // The answer comes when the backup is made, however long that takes.
        let answer: Value = serde_json::from_str(&line(&stream).map_err(lost)?)
            .map_err(|e| failed("the service's answer was not read", e))?;
        match (answer["commits"].as_u64(), answer["error"].as_str()) {
            (Some(commits), _) => Ok(Some(commits)),
            (None, Some(error)) => Err(Error(error.to_string())),
            _ => Err(Error("the service's answer was not read".into())),
        }
    }
}
