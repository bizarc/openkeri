#![forbid(unsafe_code)]

use std::process::ExitCode;

use openkeri_serve::{new_key, run, Config, Kind};

const USAGE: &str = "\
openkeri-serve: runnable KERI services

  openkeri-serve key <file>
      Makes a signing seed in <file>, readable by its owner alone, and prints
      the identifier of the service that signs with it.

  openkeri-serve <service> <configuration.json>
      Runs a service until it is interrupted. <service> is one of:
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

async fn serve(kind: Kind, path: &str) -> openkeri::Result<()> {
    let config = Config::read(path)?;
    let running = run(kind, &config).await?;
    eprintln!("{} listening on http://{}", kind.name(), running.http);
    if let Some(tcp) = running.tcp {
        eprintln!("{} listening on tcp://{tcp}", kind.name());
    }
    if let Some(identifier) = &running.identifier {
        eprintln!("identifier {identifier}");
    }
    tokio::select! {
        _ = tokio::signal::ctrl_c() => eprintln!("interrupted: stopping"),
        _ = running.wait() => eprintln!("a server ended: stopping"),
    }
    Ok(())
}
