#![forbid(unsafe_code)]

use std::process::ExitCode;

use openkeri_serve::{new_key, probe, run, Config, Kind};

const USAGE: &str = "\
openkeri-serve: runnable KERI services

  openkeri-serve key <file>
      Makes a signing seed in <file>, readable by its owner alone, and prints
      the identifier of the service that signs with it.

  openkeri-serve seal <configuration.json>
      Seals the store the configuration names, as it is: once for a store
      made before stores were sealed, or after putting back a copy on
      purpose. Seal only the latest copy, with no service running on it.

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

async fn serve(kind: Kind, path: &str) -> openkeri::Result<()> {
    let config = Config::read(path)?;
    // Caught from before the service starts: an interrupt that comes as soon as it listens
    // stops it as any other does, and does not end the process by the signal's default.
    let interrupted = interrupted()?;
    let running = run(kind, &config).await?;
    eprintln!("{} listening on http://{}", kind.name(), running.http);
    if let Some(tcp) = running.tcp {
        eprintln!("{} listening on tcp://{tcp}", kind.name());
    }
    if let Some(metrics) = running.metrics {
        eprintln!("{} counters on http://{metrics}/metrics", kind.name());
    }
    if let Some(identifier) = &running.identifier {
        eprintln!("identifier {identifier}");
    }
    tokio::select! {
        _ = interrupted => eprintln!("interrupted: stopping"),
        _ = running.wait() => eprintln!("a server ended: stopping"),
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
