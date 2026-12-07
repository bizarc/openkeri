//! Storage behind a trait. The state machines of this crate hold their
//! working state in memory. With a store behind them, every change they
//! accept is also written to the store as it happens, and each can be
//! opened again from what the store holds.
//!
//! A [`Store`] is named tables of ordered keys. [`Memory`] is the one this
//! crate includes; a database implements the same trait in a sibling crate.
//! [`Stored`] puts a state machine and a store together: the state is read
//! through it as before, and each change goes through [`Stored::update`],
//! which writes what the change touched in one batch.
//!
//! What is stored is what arrived: an event with every signature and
//! receipt the log holds for it, a registry event, a reply as it was
//! signed. Opening a store takes each of those through the same checks as
//! when it arrived, in the order it was accepted, so a store that was
//! altered does not open. A file can be changed by anyone who can write it.
//!
//! A state machine keeps what it owes a store until it is asked for it
//! ([`Persist::changes`]). For most that is a set of keys; the version 1
//! registries, the exchanges and the credential exchange protocol keep the
//! messages they accepted. One that runs long with no store behind it can
//! be asked for its changes now and then, and the answer dropped.

use std::collections::BTreeMap;
use std::ops::Deref;

use serde_json::Value;

use crate::error::{err, Result};

/// One write: a value put under a key of a table, or a key removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Put {
        table: String,
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Delete {
        table: String,
        key: Vec<u8>,
    },
}

impl Change {
    pub fn put(table: &str, key: Vec<u8>, value: Vec<u8>) -> Self {
        Self::Put {
            table: table.to_string(),
            key,
            value,
        }
    }

    pub fn delete(table: &str, key: Vec<u8>) -> Self {
        Self::Delete {
            table: table.to_string(),
            key,
        }
    }
}

/// Named tables of keys in byte order, each key with one value.
pub trait Store {
    /// The value under a key, where the table holds one.
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>>;

    /// Every key of a table that starts with `prefix`, in key order, each with its value. A
    /// table never written is empty.
    fn range(&self, table: &str, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>>;

    /// Makes every change, in order, or none of them.
    fn apply(&mut self, changes: &[Change]) -> Result<()>;
}

impl<S: Store + ?Sized> Store for Box<S> {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        (**self).get(table, key)
    }

    fn range(&self, table: &str, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        (**self).range(table, prefix)
    }

    fn apply(&mut self, changes: &[Change]) -> Result<()> {
        (**self).apply(changes)
    }
}

impl<S: Store + ?Sized> Store for &mut S {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        (**self).get(table, key)
    }

    fn range(&self, table: &str, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        (**self).range(table, prefix)
    }

    fn apply(&mut self, changes: &[Change]) -> Result<()> {
        (**self).apply(changes)
    }
}

/// A store in memory. It lasts as long as the value does.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Memory {
    tables: BTreeMap<String, BTreeMap<Vec<u8>, Vec<u8>>>,
}

impl Memory {
    pub fn new() -> Self {
        Self::default()
    }

    /// The names of the tables that hold a key.
    pub fn tables(&self) -> impl Iterator<Item = &str> {
        self.tables
            .iter()
            .filter(|(_, held)| !held.is_empty())
            .map(|(name, _)| name.as_str())
    }

    /// How many keys the store holds, over every table.
    pub fn len(&self) -> usize {
        self.tables.values().map(BTreeMap::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Store for Memory {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.tables.get(table).and_then(|t| t.get(key)).cloned())
    }

    fn range(&self, table: &str, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        Ok(self
            .tables
            .get(table)
            .into_iter()
            .flat_map(|t| t.range(prefix.to_vec()..))
            .take_while(|(key, _)| key.starts_with(prefix))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect())
    }

    fn apply(&mut self, changes: &[Change]) -> Result<()> {
        for change in changes {
            match change {
                Change::Put { table, key, value } => {
                    self.tables
                        .entry(table.clone())
                        .or_default()
                        .insert(key.clone(), value.clone());
                }
                Change::Delete { table, key } => {
                    if let Some(held) = self.tables.get_mut(table) {
                        held.remove(key);
                    }
                }
            }
        }
        Ok(())
    }
}

/// A store whose tables all sit under one name in another store, so several state machines
/// share a store without sharing tables: a witness's log and a watcher's, for example.
#[derive(Debug, Clone)]
pub struct Scoped<S> {
    store: S,
    scope: String,
}

impl<S: Store> Scoped<S> {
    pub fn new(store: S, scope: &str) -> Self {
        Self {
            store,
            scope: scope.to_string(),
        }
    }

    fn name(&self, table: &str) -> String {
        format!("{}/{table}", self.scope)
    }

    pub fn into_store(self) -> S {
        self.store
    }
}

impl<S: Store> Store for Scoped<S> {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.store.get(&self.name(table), key)
    }

    fn range(&self, table: &str, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.store.range(&self.name(table), prefix)
    }

    fn apply(&mut self, changes: &[Change]) -> Result<()> {
        let named: Vec<Change> = changes
            .iter()
            .map(|change| match change {
                Change::Put { table, key, value } => {
                    Change::put(&self.name(table), key.clone(), value.clone())
                }
                Change::Delete { table, key } => Change::delete(&self.name(table), key.clone()),
            })
            .collect();
        self.store.apply(&named)
    }
}

/// A key of several parts, which sorts by its parts in order. A part is text with no zero byte:
/// an identifier, a digest, a name.
pub fn key(parts: &[&str]) -> Vec<u8> {
    parts.join("\0").into_bytes()
}

/// A number as a key part that sorts in number order: 32 hex digits.
pub fn number(n: u128) -> String {
    format!("{n:032x}")
}

/// The parts of a key made by [`key`].
pub fn parts(key: &[u8]) -> Result<Vec<String>> {
    match std::str::from_utf8(key) {
        Ok(text) => Ok(text.split('\0').map(String::from).collect()),
        Err(_) => err("a key of the store is not text"),
    }
}

/// The number of a key part made by [`number`].
pub fn number_of(part: &str) -> Result<u128> {
    u128::from_str_radix(part, 16)
        .map_err(|_| crate::Error(format!("the key part '{part}' is not a number")))
}

/// A stored value in two parts: fields about a body, as one line of JSON, and the body's bytes.
pub fn pack(fields: &Value, body: &[u8]) -> Vec<u8> {
    let mut out = fields.to_string().into_bytes();
    out.push(b'\n');
    out.extend_from_slice(body);
    out
}

/// The fields and the body of a value made by [`pack`].
pub fn unpack(value: &[u8]) -> Result<(Value, &[u8])> {
    let Some(at) = value.iter().position(|b| *b == b'\n') else {
        return err("a stored value has no line of fields");
    };
    match serde_json::from_slice(&value[..at]) {
        Ok(fields) => Ok((fields, &value[at + 1..])),
        Err(_) => err("the fields of a stored value are not JSON"),
    }
}

/// What a store was last told of some records: for each key, the digest of its value. A state
/// machine that keeps few records gives all of them each time, and this finds the ones that
/// changed.
#[derive(Debug, Clone, Default)]
pub struct Saved {
    held: BTreeMap<(String, Vec<u8>), [u8; 32]>,
}

impl Saved {
    /// The changes that take one table from what was saved to `records`: a put for each record
    /// that is new or differs, and a delete for each saved key that is gone.
    pub fn diff(&mut self, table: &str, records: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<Change> {
        let mut changes = Vec::new();
        let mut gone: Vec<Vec<u8>> = self
            .held
            .range((table.to_string(), Vec::new())..)
            .take_while(|((t, _), _)| t == table)
            .map(|((_, key), _)| key.clone())
            .collect();
        for (key, value) in records {
            let digest = *blake3::hash(&value).as_bytes();
            gone.retain(|k| *k != key);
            if self.held.insert((table.to_string(), key.clone()), digest) != Some(digest) {
                changes.push(Change::put(table, key, value));
            }
        }
        for key in gone {
            self.held.remove(&(table.to_string(), key.clone()));
            changes.push(Change::delete(table, key));
        }
        changes
    }

    /// Takes a table as saved with what the store holds for it.
    pub fn read(&mut self, table: &str, store: &dyn Store) -> Result<()> {
        for (key, value) in store.range(table, &[])? {
            self.held
                .insert((table.to_string(), key), *blake3::hash(&value).as_bytes());
        }
        Ok(())
    }
}

/// A state machine whose changes can be written to a store.
pub trait Persist {
    /// The writes that bring a store up to date with every change since the last call. `saved`
    /// is kept beside the state by [`Stored`], for the tables given whole each time.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>>;
}

/// Two state machines kept in one store: the changes of one call go to it in one batch, so what
/// a request changed in both is written whole or not at all.
impl<A: Persist, B: Persist> Persist for (A, B) {
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let mut changes = self.0.changes(saved)?;
        changes.extend(self.1.changes(saved)?);
        Ok(changes)
    }
}

/// Three state machines kept in one store, as two are.
impl<A: Persist, B: Persist, C: Persist> Persist for (A, B, C) {
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let mut changes = self.0.changes(saved)?;
        changes.extend(self.1.changes(saved)?);
        changes.extend(self.2.changes(saved)?);
        Ok(changes)
    }
}

/// A state machine with a store behind it. The state is read through it; a change goes through
/// [`Stored::update`], which writes what the change touched before it returns.
#[derive(Debug)]
pub struct Stored<T: Persist, S: Store> {
    held: T,
    store: S,
    saved: Saved,
}

impl<T: Persist, S: Store> Stored<T, S> {
    /// Puts a state behind a store and writes what the store lacks of it. For a new state and
    /// an empty store that is nothing; for a state built in memory first, it is all of it.
    pub fn new(held: T, store: S) -> Result<Self> {
        let mut stored = Self {
            held,
            store,
            saved: Saved::default(),
        };
        stored.save()?;
        Ok(stored)
    }

    /// Opens a state from a store. `load` reads the store and gives the state, which each
    /// state machine does with a function of its own, such as `Log::open`.
    pub fn open(store: S, load: impl FnOnce(&S) -> Result<T>) -> Result<Self> {
        let mut held = load(&store)?;
        // What was just read is what the store holds: nothing is owed to it.
        let mut saved = Saved::default();
        held.changes(&mut saved)?;
        Ok(Self { held, store, saved })
    }

    /// Makes a change and writes it. The writes of one change go to the store in one batch.
    /// Where the store refuses them, the error is given and the state in memory is ahead of the
    /// store: open it again from the store before going on.
    pub fn update<R>(&mut self, change: impl FnOnce(&mut T) -> R) -> Result<R> {
        let result = change(&mut self.held);
        self.save()?;
        Ok(result)
    }

    fn save(&mut self) -> Result<()> {
        let changes = self.held.changes(&mut self.saved)?;
        if changes.is_empty() {
            return Ok(());
        }
        self.store.apply(&changes)
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// Changes the state as [`Stored::update`] does, and writes nothing yet. A caller that makes
    /// several changes for one request ends them with [`Stored::flush`].
    pub fn held_mut(&mut self) -> &mut T {
        &mut self.held
    }

    /// Writes every change made through [`Stored::held_mut`] since the last write, in one batch.
    pub fn flush(&mut self) -> Result<()> {
        self.save()
    }

    /// The state and the store, apart again.
    pub fn into_parts(self) -> (T, S) {
        (self.held, self.store)
    }
}

impl<T: Persist, S: Store> Deref for Stored<T, S> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.held
    }
}
