//! `openkeri`: a controller's command line for openkeri. See the crate's README.

// The tests look into freed memory, through an allocator of their own.
#![cfg_attr(not(test), forbid(unsafe_code))]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod codes;
mod contact;
mod credential;
mod delegation;
mod deliver;
mod endpoint;
mod exchange;
mod group;
mod id;
mod keeper;
mod keys;
mod log;
mod mailbox;
mod net;
mod offline;
mod oobi;
mod out;
mod party;
mod pending;
mod stream;
mod vlei;
mod watcher;
mod webs;
#[cfg(test)]
mod wiped;
mod witness;

pub use openkeri::{Error, Result};

pub fn fail<T>(why: impl Into<String>) -> Result<T> {
    Err(Error(why.into()))
}

/// A controller's command line for KERI, on openkeri.
///
/// Every command works on one store file, which holds the controller's key event logs, its
/// other state, and its keeper: the keys, sealed under a passcode. Each command is one step
/// and one transaction: it writes all it changed, or nothing.
#[derive(Parser)]
#[command(name = "openkeri", version, max_term_width = 100)]
struct Cli {
    /// The store file. Without it: $OPENKERI_HOME/controller.redb, or
    /// ~/.openkeri/controller.redb where OPENKERI_HOME is not set.
    #[arg(long, global = true, env = "OPENKERI_STORE", value_name = "FILE")]
    store: Option<PathBuf>,

    /// Print the answer as one JSON object, for scripts, in place of text.
    #[arg(long, global = true)]
    json: bool,

    /// Read the keeper's passcode from this file's first line. Without it the passcode is
    /// read from OPENKERI_PASSCODE, or asked for at the terminal.
    #[arg(
        long,
        global = true,
        env = "OPENKERI_PASSCODE_FILE",
        value_name = "FILE"
    )]
    passcode_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// The keeper: where the controller's keys are made and held.
    #[command(subcommand)]
    Keeper(keeper::Keeper),
    /// Identifiers: make one, rotate its keys, anchor data, show its state.
    #[command(subcommand, name = "id")]
    Identifier(Box<id::Identifier>),
    /// Key event logs: give one out as a stream, take one in.
    #[command(subcommand)]
    Log(log::Log),
    /// Witness receipts: gather them for events that lack them, and show them.
    #[command(subcommand)]
    Receipts(witness::Receipts),
    /// Witnesses that ask for codes: get the secret an identifier's codes come from.
    #[command(subcommand)]
    Witness(codes::Witness),
    /// Introductions (OOBIs): take in an identifier's log and endpoints from a URL.
    #[command(subcommand)]
    Oobi(oobi::Oobi),
    /// Endpoint role records: who plays a role, such as mailbox, for an identifier.
    #[command(subcommand)]
    Endpoint(endpoint::Endpoint),
    /// Location records: the URLs an identifier is reached at.
    #[command(subcommand)]
    Location(endpoint::Location),
    /// Contacts: the identifiers of others, by alias.
    #[command(subcommand)]
    Contact(contact::Contact),
    /// Mailboxes: what others left for the controller's identifiers.
    #[command(subcommand)]
    Mailbox(mailbox::Mailbox),
    /// Watchers: ask one to watch an identifier, and compare what they hold.
    #[command(subcommand)]
    Watcher(watcher::Watcher),
    /// Evidence of duplicity: two valid versions of one event.
    #[command(subcommand)]
    Duplicity(watcher::Duplicity),
    /// Delegated identifiers: request, approve and finish a delegated event.
    #[command(subcommand)]
    Delegation(delegation::Delegation),
    /// Multi-signature groups: propose, join, rotate and finish a group's events.
    #[command(subcommand)]
    Group(group::Group),
    /// Schemas: the shapes credentials take, held under their digests.
    #[command(subcommand)]
    Schema(credential::Schema),
    /// Registries: where an issuer states which credentials it issued and revoked.
    #[command(subcommand)]
    Registry(credential::Registry),
    /// Credentials (ACDCs): issue, revoke, verify, and pass them on as streams.
    #[command(subcommand)]
    Credential(credential::Cred),
    /// vLEIs: whether a credential is a valid one, under the GLEIF root you name.
    #[command(subcommand)]
    Vlei(vlei::Vlei),
    /// DIDs: an identifier published and resolved as a `did:webs`.
    #[command(subcommand)]
    Did(webs::Did),
    /// The credential exchange (IPEX): apply, offer, agree, grant, admit and spurn, each sent
    /// to the other party's mailbox.
    #[command(subcommand)]
    Exchange(exchange::Exchange),
    /// What waits on others: events that lack witness receipts, and messages that cannot be
    /// checked yet.
    Pending(pending::Pending),
    /// A random salt, for a new keeper.
    #[command(subcommand)]
    Salt(keys::Salt),
    /// Keys a passkey's secret gives, outside the keeper.
    #[command(subcommand)]
    Key(keys::Key),
    /// A recovery code: the key an identifier commits to, and the exit rotation it signs.
    #[command(subcommand)]
    Recovery(keys::Recovery),
    /// Next keys kept on another machine: the online machine signs from day to day, and only
    /// the offline one can rotate.
    #[command(subcommand)]
    Offline(offline::Offline),
    /// CESR streams as files: name each code, make the stream again, and verify every log,
    /// registry and credential in one.
    #[command(subcommand)]
    Stream(stream::Stream),
    /// Seal the store file as it is: once for a store made before stores were sealed, or after
    /// putting back a copy on purpose. Seal only the latest copy: a seal is how an older copy is
    /// told from the latest.
    Seal,
    /// Bring the store file up to the format of this version, with a copy of it as it was
    /// beside it. A store of an earlier format is refused until this is run once.
    Migrate,
    /// Write a backup of the store to a file: every table, as the last command left it. The
    /// backup holds the keeper as the store does, sealed or not: keep it as you keep the store.
    Backup {
        /// The file the backup is written to.
        file: PathBuf,
    },
    /// Put a backup back as the store, with its seal. A backup that is behind the store or its
    /// seal, or that nothing shows to be the latest, is put back only with --forget.
    Restore {
        /// The backup, as `backup` wrote it.
        file: PathBuf,
        /// Give up what the store took after the backup: events made since are no longer
        /// here, though witnesses and others may hold them.
        #[arg(long)]
        forget: bool,
    },
}

/// What a command needs from the command line as a whole.
pub struct Global {
    pub store: PathBuf,
    pub json: bool,
    pub passcode_file: Option<PathBuf>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let global = match party::store_path(cli.store.as_deref()) {
        Ok(store) => Global {
            store,
            json: cli.json,
            passcode_file: cli.passcode_file,
        },
        Err(e) => return failed(&e, cli.json),
    };
    match run(cli.command, &global) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => failed(&e, global.json),
    }
}

fn run(command: Command, global: &Global) -> Result<()> {
    match command {
        Command::Keeper(c) => keeper::run(c, global),
        Command::Identifier(c) => id::run(*c, global),
        Command::Log(c) => log::run(c, global),
        Command::Receipts(c) => witness::run(c, global),
        Command::Witness(c) => codes::run(c, global),
        Command::Oobi(c) => oobi::run(c, global),
        Command::Endpoint(c) => endpoint::run(c, global),
        Command::Location(c) => endpoint::run_location(c, global),
        Command::Contact(c) => contact::run(c, global),
        Command::Mailbox(c) => mailbox::run(c, global),
        Command::Watcher(c) => watcher::run(c, global),
        Command::Duplicity(c) => watcher::run_duplicity(c, global),
        Command::Delegation(c) => delegation::run(c, global),
        Command::Group(c) => group::run(c, global),
        Command::Schema(c) => credential::run_schema(c, global),
        Command::Registry(c) => credential::run_registry(c, global),
        Command::Credential(c) => credential::run(c, global),
        Command::Vlei(c) => vlei::run(c, global),
        Command::Did(c) => webs::run(c, global),
        Command::Exchange(c) => exchange::run(c, global),
        Command::Pending(c) => pending::run(c, global),
        Command::Salt(c) => keys::run_salt(c, global),
        Command::Key(c) => keys::run_key(c, global),
        Command::Recovery(c) => keys::run_recovery(c, global),
        Command::Offline(c) => offline::run(c, global),
        Command::Stream(c) => stream::run(c, global),
        Command::Seal => party::seal(global),
        Command::Migrate => party::migrate(global),
        Command::Backup { file } => party::backup(global, &file),
        Command::Restore { file, forget } => party::restore(global, &file, forget),
    }
}

fn failed(error: &Error, json: bool) -> ExitCode {
    if json {
        out::line(&serde_json::json!({ "ok": false, "error": error.0 }).to_string());
    } else {
        eprintln!("openkeri: {}", error.0);
    }
    ExitCode::FAILURE
}
