//! The controller a command works on: one party of openkeri's JSON interface, opened from the
//! records in the store file and written back to it when the command succeeds.
//!
//! A command is one transaction. The party keeps every write its calls make, and the command
//! writes them to the file, with its own, in one batch at the end. A command that fails leaves
//! the file as it was.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use openkeri::cesr::{b64_decode, b64_encode};
use openkeri::store::{Change, Store};
use openkeri::wipe;
use openkeri_store::File;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::{fail, Result};

/// The table the keeper's one record is in, as the party scopes it.
const KEEPER: &str = "keeper/keep.keeper";
/// The identifiers of the controller's own, as the party scopes the log's table of them.
const OWN: &str = "log/kel.own";
/// The command line's own tables. The interface never sees them.
pub const ALIAS: &str = "cli/alias";
pub const FORMAT: &str = "cli/format";
pub const SETTING: &str = "cli/setting";
/// Events sent to witnesses that not every witness has receipted yet, by digest.
pub const OUTBOX: &str = "cli/outbox";
/// Aliases of identifiers that are not the controller's own: witnesses and other parties.
pub const CONTACT: &str = "cli/contact";
/// The introduction each identifier was resolved from, by prefix.
pub const OOBI: &str = "cli/oobi";
/// Where the controller's mailbox reads are up to: by host and recipient, the next place in
/// each topic.
pub const MAILBOX: &str = "cli/mailbox";
/// The watchers asked to watch each identifier: by the identifier and the watcher, the
/// controller's identifier that asked.
pub const WATCHER: &str = "cli/watcher";
/// Delegated events of the controller's own identifiers that wait for their delegator's
/// approval: by the event's digest, the event as signed, with the receipts gathered.
pub const DELEGATED: &str = "cli/delegated";
/// Requests for approval that reached a delegator of the controller's own through its mailbox:
/// by the delegated event's digest, the event as it came, and who sent it.
pub const REQUESTS: &str = "cli/requests";
/// Groups the controller's identifiers are members of: by the group's alias, its prefix, the
/// member of the controller's own that signs for it, and the members that sign and rotate.
pub const GROUP: &str = "cli/group";
/// Group events proposed to the controller's members or by them: by the event's digest, the
/// event, its group, its members, and who has sent a signature.
pub const PROPOSALS: &str = "cli/proposals";
/// Schemas held, by digest: the schema as JSON.
pub const SCHEMA: &str = "cli/schema";
/// Registries of the controller's identifiers, by name: prefix, issuer and nonce.
pub const REGISTRY: &str = "cli/registry";
/// Credentials held, by digest: issuer, registry, schema, recipient, and the credential with
/// the place of its anchor.
pub const CREDENTIAL: &str = "cli/credential";
/// Registry events that wait for their anchoring event to hold, by digest.
pub const TEL: &str = "cli/tel";
/// The offline keys this store holds, by name: the keeper's record of the sequence, the key that
/// signs next, the digest of the one after it, and the identifier it signs for.
pub const OFFLINE: &str = "cli/offline";
/// The rotation each offline key signed, by the key: the digest of the event.
pub const OFFLINE_SIGNED: &str = "cli/offline-signed";
/// Rotations asked of an offline key, by the identifier: the terms, and the new online key.
pub const REQUESTED: &str = "cli/offline-request";
/// Messages of the credential exchange sent and received, by digest: the step, who sent it to
/// whom, what it answers, the credential it carries, and the message.
pub const EXCHANGE: &str = "cli/exchange";
/// Messages of the credential exchange proposed to a group of the controller's, by the
/// message's digest: the step, the group, who it goes to, the coordination message that
/// proposed it, whether the controller's member has signed it, and whether it went out.
pub const GROUP_EXCHANGE: &str = "cli/group-exchange";

/// The secrets of witness codes, by the identifier and the witness, each sealed to the key of
/// the keeper's that the setting `codes` names.
pub const CODES: &str = "cli/codes";

/// An answer of the JSON interface. It may hold a seed or a salt, so its texts are wiped when it
/// is dropped.
#[derive(Default)]
pub struct Answer(Map<String, Value>);

impl Answer {
    /// The map itself, for a caller that prints it or wipes it.
    pub fn take(mut self) -> Map<String, Value> {
        std::mem::take(&mut self.0)
    }
}

impl std::ops::Deref for Answer {
    type Target = Map<String, Value>;
    fn deref(&self) -> &Map<String, Value> {
        &self.0
    }
}

impl std::ops::DerefMut for Answer {
    fn deref_mut(&mut self) -> &mut Map<String, Value> {
        &mut self.0
    }
}

impl Drop for Answer {
    fn drop(&mut self) {
        wipe::map(&mut self.0);
    }
}

/// One operation of the JSON interface. The answer's `ok` is taken off; a refusal is an error.
/// The arguments may hold a secret, and so may the text of the answer: both are wiped here.
pub fn call(operation: &str, args: Value) -> Result<Answer> {
    let text = wipe::json(&wipe::Json(args));
    let answer = Zeroizing::new(openkeri::api::call(operation, &text));
    drop(text);
    let mut answer = match serde_json::from_str(&answer) {
        Ok(Value::Object(map)) => Answer(map),
        _ => return fail(format!("the interface gave no map for '{operation}'")),
    };
    match answer.remove("ok") {
        Some(Value::Bool(true)) => Ok(answer),
        _ => fail(
            answer
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("the interface refused without a reason")
                .to_string(),
        ),
    }
}

/// How the keeper is opened, where the command needs keys.
pub enum Keys {
    /// The command reads only: the keeper's records stay in the file, unread.
    Without,
    /// The keeper is opened, with the seed its passcode gives where it is under protection.
    With(Option<Zeroizing<String>>),
}

pub struct Session {
    file: File,
    pub party: u64,
    /// The command line's own writes, made with the party's in one batch.
    own: Vec<Change>,
    /// Whether the keeper is open.
    pub keys: bool,
    /// Witness codes typed for this command, by witness.
    pub codes: BTreeMap<String, String>,
}

/// The store file named, or the default: `$OPENKERI_HOME/controller.redb`, and
/// `~/.openkeri/controller.redb` where that is not set.
pub fn store_path(given: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = given {
        return Ok(path.to_path_buf());
    }
    let home = match std::env::var_os("OPENKERI_HOME") {
        Some(home) => PathBuf::from(home),
        None => match std::env::var_os("HOME") {
            Some(home) => PathBuf::from(home).join(".openkeri"),
            None => return fail("no store was named, and HOME is not set: give --store"),
        },
    };
    Ok(home.join("controller.redb"))
}

/// Opens the store file, and makes it where there is none, readable by its owner alone.
pub fn open_file(path: &Path) -> Result<File> {
    let fresh = !path.exists();
    if fresh {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)
                .or_else(|e| fail(format!("could not make {}: {e}", dir.display())))?;
        }
    }
    let file = File::open(path)?;
    #[cfg(unix)]
    if fresh {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .or_else(|e| fail(format!("could not limit {}: {e}", path.display())))?;
    }
    Ok(file)
}

/// Seals the store file as it is ([`File::seal`]), and says at how many commits.
pub fn seal(global: &crate::Global) -> Result<()> {
    let commits = File::seal(&global.store)?;
    let seal = openkeri_store::seal_path(&global.store);
    let mut answer = Map::new();
    answer.insert("store".into(), json!(global.store.display().to_string()));
    answer.insert("seal".into(), json!(seal.display().to_string()));
    answer.insert("commits".into(), json!(commits));
    crate::out::print(global.json, answer, |_| {
        format!(
            "sealed {} at {commits} commits: {}",
            global.store.display(),
            seal.display()
        )
    });
    Ok(())
}

/// Brings the store file up to this version's format ([`openkeri_store::migrate`]).
pub fn migrate(global: &crate::Global) -> Result<()> {
    let done = openkeri_store::migrate(&global.store)?;
    let copy = done.copy.as_ref().map(|copy| copy.display().to_string());
    let mut answer = Map::new();
    answer.insert("store".into(), json!(global.store.display().to_string()));
    answer.insert("from".into(), json!(done.from));
    answer.insert("to".into(), json!(done.to));
    answer.insert("copy".into(), json!(copy));
    crate::out::print(global.json, answer, |_| match &copy {
        Some(copy) => format!(
            "migrated {} from format {} to {}: the store as it was is {copy}",
            global.store.display(),
            done.from,
            done.to
        ),
        None => format!(
            "{} is of format {}: nothing to do",
            global.store.display(),
            done.to
        ),
    });
    Ok(())
}

/// Writes a backup of the store file ([`File::backup`]), and says at how many commits.
pub fn backup(global: &crate::Global, to: &Path) -> Result<()> {
    if !global.store.exists() {
        return fail(format!("there is no store at {}", global.store.display()));
    }
    let commits = File::open(&global.store)?.backup(to)?;
    let mut answer = Map::new();
    answer.insert("store".into(), json!(global.store.display().to_string()));
    answer.insert("backup".into(), json!(to.display().to_string()));
    answer.insert("commits".into(), json!(commits));
    crate::out::print(global.json, answer, |_| {
        format!(
            "backed up {} at {commits} commits: {}",
            global.store.display(),
            to.display()
        )
    });
    Ok(())
}

/// Puts a backup back as the store file ([`openkeri_store::restore`]).
pub fn restore(global: &crate::Global, from: &Path, forget: bool) -> Result<()> {
    let done = openkeri_store::restore(from, &global.store, None, forget)?;
    let mut answer = Map::new();
    answer.insert("store".into(), json!(global.store.display().to_string()));
    answer.insert("backup".into(), json!(from.display().to_string()));
    answer.insert("commits".into(), json!(done.commits));
    answer.insert("held".into(), json!(done.backup));
    answer.insert("latest".into(), json!(done.latest));
    answer.insert("forgotten".into(), json!(done.forgotten));
    crate::out::print(global.json, answer, |_| {
        let mut text = format!(
            "restored {} from {}: the backup held {} commits, and the store is at {}",
            global.store.display(),
            from.display(),
            done.backup,
            done.commits
        );
        if !done.latest {
            text.push_str(&match done.forgotten {
                Some(forgotten) => {
                    format!("\n{forgotten} commits made after the backup are forgotten")
                }
                None => "\nnothing showed how far the store had come: what it took after the \
                         backup is forgotten"
                    .to_string(),
            });
        }
        text
    });
    Ok(())
}

/// The keeper's stored form, where the file holds a keeper.
pub fn stored_keeper(file: &File) -> Result<Option<wipe::Json>> {
    match file.get(KEEPER, b"keeper")? {
        Some(raw) => serde_json::from_slice(&Zeroizing::new(raw))
            .map(|form| Some(wipe::Json(form)))
            .or_else(|_| fail("the stored keeper is not JSON")),
        None => Ok(None),
    }
}

/// Whether the stored keeper's secrets are sealed, so that opening it needs the passcode.
pub fn sealed(file: &File) -> Result<bool> {
    Ok(stored_keeper(file)?
        .and_then(|k| k.get("aeid").and_then(Value::as_str).map(|a| !a.is_empty()))
        .unwrap_or(false))
}

/// Every alias the file holds, with its identifier.
pub fn aliases(file: &File) -> Result<Vec<(String, String)>> {
    Ok(file
        .range(ALIAS, &[])?
        .into_iter()
        .map(|(k, v)| {
            (
                String::from_utf8_lossy(&k).into_owned(),
                String::from_utf8_lossy(&v).into_owned(),
            )
        })
        .collect())
}

/// The groups the controller's identifiers are members of, by alias.
pub fn groups(file: &File) -> Result<Vec<(String, Value)>> {
    Ok(file
        .range(GROUP, &[])?
        .into_iter()
        .filter_map(|(k, v)| {
            let record = serde_json::from_slice::<Value>(&v).ok()?;
            Some((String::from_utf8_lossy(&k).into_owned(), record))
        })
        .collect())
}

pub fn setting(file: &File, name: &str) -> Result<Option<String>> {
    Ok(file
        .get(SETTING, name.as_bytes())?
        .map(|v| String::from_utf8_lossy(&v).into_owned()))
}

impl Session {
    pub fn open(file: File, keys: Keys) -> Result<Self> {
        let mut tables = Map::new();
        for table in file.tables()? {
            if table.starts_with("cli/") {
                continue;
            }
            if matches!(keys, Keys::Without) && table.starts_with("keeper/") {
                continue;
            }
            let held: Vec<Value> = file
                .range(&table, &[])?
                .into_iter()
                .map(|(k, v)| {
                    // Moved in: `json!` would copy the texts and leave the first copies.
                    let v = Zeroizing::new(v);
                    Value::Array(vec![
                        Value::String(b64_encode(&k)),
                        Value::String(b64_encode(&v)),
                    ])
                })
                .collect();
            tables.insert(table, Value::Array(held));
        }
        let mut own: Vec<String> = aliases(&file)?.into_iter().map(|(_, pre)| pre).collect();
        own.extend(
            groups(&file)?
                .into_iter()
                .filter_map(|(_, g)| g["pre"].as_str().map(str::to_string)),
        );
        // The log's own record says from where on an identifier is the controller's. One that
        // was imported before it was taken over holds events from elsewhere up to there, so
        // naming it here, from the start, would refuse them.
        own.retain(|pre| !matches!(file.get(OWN, pre.as_bytes()), Ok(Some(_))));
        let mut args = json!({ "own": own, "changes": true });
        args["records"] = Value::Object(tables);
        if let Keys::With(Some(seed)) = &keys {
            args["keeper_seed"] = json!(seed.as_str());
        }
        let opened = call("party.open", args)?;
        let party = opened
            .get("party")
            .and_then(Value::as_u64)
            .ok_or_else(|| crate::Error("the interface gave no party handle".into()))?;
        Ok(Self {
            file,
            party,
            own: Vec::new(),
            keys: matches!(keys, Keys::With(_)),
            codes: BTreeMap::new(),
        })
    }

    /// An operation on this party.
    pub fn call(&self, operation: &str, mut args: Value) -> Result<Answer> {
        args["party"] = json!(self.party);
        call(operation, args)
    }

    pub fn put(&mut self, table: &str, key: &str, value: &str) {
        self.own.push(Change::put(
            table,
            key.as_bytes().to_vec(),
            value.as_bytes().to_vec(),
        ));
    }

    pub fn remove(&mut self, table: &str, key: &str) {
        self.own
            .push(Change::delete(table, key.as_bytes().to_vec()));
    }

    /// A command-line record as this command leaves it: its own writes first, then the file.
    pub fn get(&self, table: &str, key: &str) -> Result<Option<Vec<u8>>> {
        for change in self.own.iter().rev() {
            match change {
                Change::Put {
                    table: t,
                    key: k,
                    value,
                } if t == table && k == key.as_bytes() => return Ok(Some(value.clone())),
                Change::Delete { table: t, key: k } if t == table && k == key.as_bytes() => {
                    return Ok(None)
                }
                _ => {}
            }
        }
        self.file.get(table, key.as_bytes())
    }

    pub fn file(&self) -> &File {
        &self.file
    }

    /// The keys of a table this command wrote and has not removed since.
    pub fn written(&self, table: &str) -> Vec<String> {
        let mut keys: Vec<String> = Vec::new();
        for change in &self.own {
            let (t, k) = match change {
                Change::Put {
                    table: t, key: k, ..
                }
                | Change::Delete { table: t, key: k } => (t, k),
            };
            let key = String::from_utf8_lossy(k).into_owned();
            if t == table && !keys.contains(&key) {
                keys.push(key);
            }
        }
        keys.retain(|k| matches!(self.get(table, k), Ok(Some(_))));
        keys
    }

    /// Writes what the command changed, in one transaction, and closes the party.
    pub fn commit(mut self) -> Result<()> {
        let given = self.call("party.changes", json!({}))?;
        let mut batch = Vec::new();
        for change in given
            .get("changes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let table = change["table"].as_str().unwrap_or_default();
            let key = b64_decode(change["key"].as_str().unwrap_or_default())?;
            batch.push(match change.get("value").and_then(Value::as_str) {
                Some(value) => Change::put(table, key, b64_decode(value)?),
                None => Change::delete(table, key),
            });
        }
        batch.append(&mut self.own);
        let written = match batch.is_empty() {
            true => Ok(()),
            false => self.file.apply(&batch),
        };
        batch.iter_mut().for_each(Change::wipe);
        written
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // A record of a blindable registry holds its salt.
        self.own.iter_mut().for_each(Change::wipe);
        let _ = call("party.close", json!({ "party": self.party }));
    }
}
