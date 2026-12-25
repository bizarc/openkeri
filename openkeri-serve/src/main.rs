#![forbid(unsafe_code)]

use std::process::ExitCode;

use openkeri_serve::{
    backup, clear_escrow, escrowed, listing, new_key, probe, restore, run, Config, Kind,
};

const USAGE: &str = "\
openkeri-serve: runnable KERI services

  openkeri-serve key <file>
      Makes a signing seed in <file>, readable by its owner alone, and prints
      the identifier of the service that signs with it.

  openkeri-serve seal <configuration.json>
      Seals the store the configuration names, as it is: once for a store
      made before stores were sealed, or after putting back a copy on
      purpose. Seal only the latest copy, with no service running on it.

  openkeri-serve backup <configuration.json> <file>
      Writes a backup of the store to <file>: every table, as one commit left
      it. The service that runs from the configuration on this host makes it,
      without stopping. Where none runs, the store is read here.

  openkeri-serve restore <configuration.json> <file> [--forget]
      Puts the backup in <file> back as the store, with its seal. Stop the
      service first. A backup that is behind the store or its seal, or that
      nothing here shows to be the latest, is put back only with --forget:
      what the store took after the backup is given up. Tell a witness's
      controllers before that.

  openkeri-serve migrate <configuration.json>
      Brings the store up to the format of this version, with a copy of it as
      it was beside it. A store of an earlier format is refused until this
      is run once. Stop the service first.

  openkeri-serve store <configuration.json>
      Lists the store: its identifier, its count of commits, the size of its
      file, and each table with its entries and bytes. The service that runs
      from the configuration on this host reads it, without stopping.

  openkeri-serve escrow <configuration.json> [--of <identifier>] [--clear]
      Lists the messages the service holds waiting: for each, its escrow, its
      identifier, sequence number, type and digest, and what it waits for.
      With --clear they are dropped, and with --of only those of one
      identifier are listed or dropped. Nothing that was accepted is dropped:
      a sender sends a dropped message again. The service that runs from the
      configuration on this host answers, without stopping.

  openkeri-serve health <configuration.json>
      Asks the service that runs from the configuration on this host whether it
      is healthy. The exit status is 0 where it is; otherwise it is 1, and the
      reason is printed. A container's health check calls it.

  openkeri-serve <service> <configuration.json>
      Runs a service until it is interrupted or terminated (SIGINT or
      SIGTERM), when it stops and closes its store. <service> is one of:
        witness    signs the events of the identifiers that name it, and
                   keeps a mailbox for them
        watcher    follows identifiers and keeps the first version of each log
        registrar  takes credential registries from their issuers
        observer   keeps a copy of the registries it follows
        ledger     a registrar backer that anchors events on a ledger file

The configuration is one JSON object. Its settings are in the crate's README.
";

#[tokio::main]
async fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let outcome = match arguments.as_slice() {
        ["key", path] => new_key(path).map(|identifier| println!("{identifier}")),
        ["seal", path] => seal(path),
        ["backup", path, to] => back_up(path, to),
        ["restore", path, from] => put_back(path, from, false),
        ["restore", path, from, "--forget"] | ["restore", "--forget", path, from] => {
            put_back(path, from, true)
        }
        ["migrate", path] => migrate(path),
        ["store", path] => list(path),
        ["escrow", path, options @ ..] => match escrow_options(options) {
            Some((of, clear)) => escrow(path, of, clear),
            None => {
                eprint!("{USAGE}");
                return ExitCode::from(2);
            }
        },
        ["health", path] => Config::read(path).and_then(|config| probe(&config)),
        [service, path] => match Kind::named(service) {
            Some(kind) => serve(kind, path).await,
            None => {
                eprint!("{USAGE}");
                return ExitCode::from(2);
            }
        },
        ["help" | "--help" | "-h"] => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprint!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("openkeri-serve: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Seals the store a configuration names.
fn seal(path: &str) -> openkeri::Result<()> {
    let config = Config::read(path)?;
    let commits = openkeri_store::File::seal(&config.store)?;
    println!(
        "sealed {} at {commits} commits: {}",
        config.store.display(),
        openkeri_store::seal_path(&config.store).display()
    );
    Ok(())
}

/// Backs up the store a configuration names.
fn back_up(path: &str, to: &str) -> openkeri::Result<()> {
    let config = Config::read(path)?;
    let commits = backup(&config, to)?;
    println!(
        "backed up {} at {commits} commits: {to}",
        config.store.display()
    );
    Ok(())
}

/// What follows `escrow <configuration>`: the identifier of `--of`, and whether `--clear`
/// is there. `None` where it is something else.
fn escrow_options<'a>(mut options: &[&'a str]) -> Option<(Option<&'a str>, bool)> {
    let (mut of, mut clear) = (None, false);
    loop {
        match options {
            [] => return Some((of, clear)),
            ["--clear", rest @ ..] if !clear => (clear, options) = (true, rest),
            ["--of", identifier, rest @ ..] if of.is_none() && !identifier.starts_with("--") => {
                (of, options) = (Some(*identifier), rest)
            }
            _ => return None,
        }
    }
}

/// Lists what the service of a configuration holds waiting, or drops it.
fn escrow(path: &str, of: Option<&str>, clear: bool) -> openkeri::Result<()> {
    let config = Config::read(path)?;
    if clear {
        let gone = clear_escrow(&config, of)?;
        println!("dropped {gone} waiting messages");
        return Ok(());
    }
    let waiting = escrowed(&config, of)?;
    for held in &waiting {
        println!(
            "{:8}  {}  {}  {}  {}  waits for {}{}",
            held.escrow,
            held.identifier,
            held.number,
            held.kind,
            held.digest,
            held.why,
            held.from
                .as_ref()
                .map(|from| format!("  ({from})"))
                .unwrap_or_default(),
        );
    }
    println!("{} waiting messages", waiting.len());
    Ok(())
}

/// Brings the store a configuration names up to this version's format.
fn migrate(path: &str) -> openkeri::Result<()> {
    let config = Config::read(path)?;
    let done = openkeri_store::migrate(&config.store)?;
    match done.copy {
        Some(copy) => println!(
            "migrated {} from format {} to {}: the store as it was is {}",
            config.store.display(),
            done.from,
            done.to,
            copy.display()
        ),
        None => println!(
            "{} is of format {}: nothing to do",
            config.store.display(),
            done.to
        ),
    }
    Ok(())
}

/// Lists the store a configuration names.
fn list(path: &str) -> openkeri::Result<()> {
    let config = Config::read(path)?;
    let listing = listing(&config)?;
    println!("store    {}", config.store.display());
    println!("id       {}", listing.position.id);
    println!("commits  {}", listing.position.commits);
    println!("file     {} bytes", listing.file);
    if listing.restores > 0 {
        println!("restores {}", listing.restores);
    }
    let wide = listing
        .tables
        .iter()
        .map(|table| table.name.len())
        .chain(["table".len()])
        .max()
        .unwrap_or(0);
    println!();
    println!(
        "{:wide$}  {:>10}  {:>12}  {:>12}",
        "table", "entries", "stored", "bytes"
    );
    for table in &listing.tables {
        println!(
            "{:wide$}  {:>10}  {:>12}  {:>12}",
            table.name, table.entries, table.stored, table.bytes
        );
    }
    Ok(())
}

/// Puts a backup back as the store a configuration names.
fn put_back(path: &str, from: &str, forget: bool) -> openkeri::Result<()> {
    let config = Config::read(path)?;
    let done = restore(&config, from, forget)?;
    println!(
        "restored {} from {from}: the backup held {} commits, and the store is at {}",
        config.store.display(),
        done.backup,
        done.commits
    );
    if !done.latest {
        match done.forgotten {
            Some(forgotten) => println!("{forgotten} commits made after the backup are forgotten"),
            None => println!(
                "nothing showed how far the store had come: what it took after the backup is \
                 forgotten"
            ),
        }
        println!(
            "tell the controllers a witness serves: they send their events again, and a receipt \
             given after the backup may be given again for another version"
        );
    }
    Ok(())
}

async fn serve(kind: Kind, path: &str) -> openkeri::Result<()> {
    let config = Config::read(path)?;
    // Caught from before the service starts: an interrupt that comes as soon as it listens
    // stops it as any other does, and does not end the process by the signal's default.
    let interrupted = interrupted()?;
    let running = run(kind, &config).await?;
    let log = running.log.clone();
    log.service(&format!(
        "{} listening on http://{}",
        kind.name(),
        running.http
    ));
    if let Some(tcp) = running.tcp {
        log.service(&format!("{} listening on tcp://{tcp}", kind.name()));
    }
    if let Some(metrics) = running.metrics {
        log.service(&format!(
            "{} counters on http://{metrics}/metrics",
            kind.name()
        ));
    }
    if let Some(identifier) = &running.identifier {
        log.service(&format!("identifier {identifier}"));
    }
    let ended = running.wait();
    tokio::pin!(interrupted, ended);
    let mut hangup = hangup()?;
    loop {
        tokio::select! {
            _ = &mut interrupted => break log.service("interrupted: stopping"),
            _ = &mut ended => break log.service("a server ended: stopping"),
            // The log's file was moved away: the lines that follow go to a new one.
            _ = hangup.recv() => {
                if let Err(why) = log.reopen() {
                    eprintln!("openkeri-serve: {why}");
                }
            }
        }
    }
    Ok(())
}

/// What ends when the process is interrupted (SIGINT) or told to terminate (SIGTERM, as a
/// service manager or a container's stop sends it). The handlers are in place when this
/// returns.
#[cfg(unix)]
fn interrupted() -> openkeri::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{signal, SignalKind};
    let caught = |kind: SignalKind| {
        signal(kind).map_err(|e| openkeri::Error(format!("the interrupt could not be caught: {e}")))
    };
    let (mut interrupt, mut terminate) = (
        caught(SignalKind::interrupt())?,
        caught(SignalKind::terminate())?,
    );
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    })
}

/// What ends when the process is interrupted.
#[cfg(not(unix))]
fn interrupted() -> openkeri::Result<impl std::future::Future<Output = ()>> {
    Ok(async {
        let _ = tokio::signal::ctrl_c().await;
    })
}

/// What comes each time the process is told to open its log again (SIGHUP), as `logrotate`
/// tells a service after it moved the log's file away.
#[cfg(unix)]
fn hangup() -> openkeri::Result<tokio::signal::unix::Signal> {
    use tokio::signal::unix::{signal, SignalKind};
    signal(SignalKind::hangup())
        .map_err(|e| openkeri::Error(format!("the hangup signal could not be caught: {e}")))
}

/// Windows has no such signal: nothing ever comes.
#[cfg(not(unix))]
fn hangup() -> openkeri::Result<Never> {
    Ok(Never)
}

#[cfg(not(unix))]
struct Never;

#[cfg(not(unix))]
impl Never {
    async fn recv(&mut self) -> Option<()> {
        std::future::pending().await
    }
}
