//! What a service writes of its own work: to standard error, or to a file.
//!
//! There are three levels, each with the lines of the one before: `errors`, what went wrong;
//! `service`, also where it listens and why it stops; and `requests`, also each request with
//! its answer. A line in a file starts with the time; one on standard error does not, since
//! what collects standard error, a service manager or a container's runtime, adds the time.

use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use openkeri::Result;

use crate::{failed, Config};

/// How much a service writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// What went wrong: a request answered with a status of 500 or more, with the reason, and
    /// what its store did not give back.
    Errors,
    /// Also where the service listens, its identifier, and why it stops.
    Service,
    /// Also each request, with its answer, and each stream on a direct connection.
    Requests,
}

impl Level {
    pub(crate) fn named(name: &str) -> Option<Self> {
        Some(match name {
            "errors" => Self::Errors,
            "service" => Self::Service,
            "requests" => Self::Requests,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::Errors => "errors",
            Self::Service => "service",
            Self::Requests => "requests",
        }
    }
}

struct File {
    path: PathBuf,
    open: Mutex<std::fs::File>,
}

/// A service's log. A clone writes to the same place.
#[derive(Clone)]
pub struct Log {
    level: Level,
    file: Option<Arc<File>>,
}

impl std::fmt::Debug for Log {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Log({})", self.level.name())
    }
}

fn append(path: &std::path::Path) -> Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| {
            failed(
                &format!("the log {} could not be opened", path.display()),
                e,
            )
        })
}

impl Log {
    /// The log a configuration asks for. Its file is made where there is none, and added to
    /// where there is one.
    pub fn open(config: &Config) -> Result<Self> {
        let file = match &config.log_file {
            Some(path) => Some(Arc::new(File {
                path: path.clone(),
                open: Mutex::new(append(path)?),
            })),
            None => None,
        };
        Ok(Self {
            level: config.level,
            file,
        })
    }

    /// The level it writes at.
    pub fn level(&self) -> Level {
        self.level
    }

    /// Opens the log's file again by its name: after the file was moved away to start a new
    /// one, as `logrotate` does, the lines that follow go to the new file. Nothing where the
    /// log is standard error.
    pub fn reopen(&self) -> Result<()> {
        if let Some(file) = &self.file {
            let new = append(&file.path)?;
            *file.open.lock().unwrap_or_else(|e| e.into_inner()) = new;
        }
        Ok(())
    }

    fn write(&self, level: Level, line: &str) {
        if level > self.level {
            return;
        }
        match &self.file {
            None => eprintln!("{line}"),
            Some(file) => {
                let line = format!("{} {line}\n", openkeri_net::now());
                let mut open = file.open.lock().unwrap_or_else(|e| e.into_inner());
                // A log that cannot be written stops no request.
                let _ = open.write_all(line.as_bytes());
            }
        }
    }

    /// Writes what went wrong.
    pub fn error(&self, line: &str) {
        self.write(Level::Errors, line);
    }

    /// Writes what the service does of itself: where it listens, and why it stops.
    pub fn service(&self, line: &str) {
        self.write(Level::Service, line);
    }

    /// Writes a request and its answer.
    pub fn request(&self, line: &str) {
        self.write(Level::Requests, line);
    }
}

tokio::task_local! {
    /// The log of the service a task works for.
    pub(crate) static LOG: Log;
}

/// Writes what went wrong to the log of the service this task works for, and to standard error
/// where the task has none.
pub(crate) fn error(line: &str) {
    if LOG.try_with(|log| log.error(line)).is_err() {
        eprintln!("{line}");
    }
}
