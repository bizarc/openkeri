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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Deref;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{err, Result};
use crate::tree::Book;

/// One write: a value put under a key of a table, or a key removed. `Debug` shows the size of a
/// value and not the value, which may hold a keeper's secrets.
#[derive(Clone, PartialEq, Eq)]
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

/// Bytes shown as how many there are.
struct Size(usize);

impl fmt::Debug for Size {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} bytes", self.0)
    }
}

impl fmt::Debug for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Put { table, key, value } => f
                .debug_struct("Put")
                .field("table", table)
                .field("key", key)
                .field("value", &Size(value.len()))
                .finish(),
            Self::Delete { table, key } => f
                .debug_struct("Delete")
                .field("table", table)
                .field("key", key)
                .finish(),
        }
    }
}

impl Change {
    /// Wipes the value, which may hold a keeper's secrets: for whoever is done with a change.
    /// [`Stored`] does it once its store has the change.
    pub fn wipe(&mut self) {
        if let Self::Put { value, .. } = self {
            value.zeroize();
        }
    }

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

    /// Whether a store is already as the change would leave it.
    pub(crate) fn made_in<S: Store + ?Sized>(&self, store: &S) -> Result<bool> {
        Ok(match self {
            Self::Put { table, key, value } => {
                store.get(table, key)?.map(Zeroizing::new).as_deref() == Some(value)
            }
            Self::Delete { table, key } => store.get(table, key)?.is_none(),
        })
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

    /// At most `limit` records of a table, in key order, from the first key at or after `from`.
    /// A caller reads a table larger than memory a page at a time. The default reads the table
    /// whole and keeps the page; a database reads only the page.
    fn page(&self, table: &str, from: &[u8], limit: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        Ok(self
            .range(table, &[])?
            .into_iter()
            .filter(|(key, _)| key.as_slice() >= from)
            .take(limit)
            .collect())
    }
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

    fn page(&self, table: &str, from: &[u8], limit: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        (**self).page(table, from, limit)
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

    fn page(&self, table: &str, from: &[u8], limit: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        (**self).page(table, from, limit)
    }
}

/// One store behind many handles: a clone is the same store, as a clone of a file is. A state
/// machine that reads through its store keeps one handle to read, while [`Stored`] writes
/// through another.
#[derive(Debug, Default)]
pub struct Shared<S> {
    store: Arc<RwLock<S>>,
}

impl<S> Clone for Shared<S> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
        }
    }
}

impl<S: Store> Shared<S> {
    pub fn new(store: S) -> Self {
        Self {
            store: Arc::new(RwLock::new(store)),
        }
    }

    fn read(&self) -> Result<std::sync::RwLockReadGuard<'_, S>> {
        self.store
            .read()
            .or_else(|_| err("a shared store was left broken by a writer that failed"))
    }
}

impl<S: Store> Store for Shared<S> {
    fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.read()?.get(table, key)
    }

    fn range(&self, table: &str, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.read()?.range(table, prefix)
    }

    fn apply(&mut self, changes: &[Change]) -> Result<()> {
        match self.store.write() {
            Ok(mut store) => store.apply(changes),
            Err(_) => err("a shared store was left broken by a writer that failed"),
        }
    }

    fn page(&self, table: &str, from: &[u8], limit: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.read()?.page(table, from, limit)
    }
}

/// A handle a state keeps to read back from its store what it does not hold in memory. It
/// reads the same store the state is written to: a store whose clone is the same store, such
/// as a file, or [`Shared`].
#[derive(Clone)]
pub struct Reader(Arc<dyn Store + Send + Sync>);

impl Reader {
    pub fn of<S: Store + Clone + Send + Sync + 'static>(store: &S) -> Self {
        Self(Arc::new(store.clone()))
    }
}

impl std::ops::Deref for Reader {
    type Target = dyn Store + Send + Sync;

    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}

impl std::fmt::Debug for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Reader")
    }
}

/// States kept by name, such as credential registries: all of them in memory, or, where they
/// are read through their store, as many as a limit, the least recently changed leaving memory
/// first, and each of the rest loaded from the [`Book`] of their records when it is asked for.
pub(crate) struct Cache<T> {
    held: BTreeMap<String, Arc<T>>,
    used: BTreeMap<String, u64>,
    tick: u64,
    through: Option<(Book, usize)>,
    /// States loaded for calls that only read, at most the limit. They leave at the next trim.
    read: Mutex<BTreeMap<String, Arc<T>>>,
}

impl<T> Default for Cache<T> {
    fn default() -> Self {
        Self {
            held: BTreeMap::new(),
            used: BTreeMap::new(),
            tick: 0,
            through: None,
            read: Mutex::default(),
        }
    }
}

impl<T> Clone for Cache<T> {
    /// A copy of one that reads through a store has a book of its own, and starts with no
    /// state in memory: each would write to the book it came from.
    fn clone(&self) -> Self {
        let through = self.through.as_ref();
        let through = through.map(|(book, limit)| (book.detach(), *limit));
        let (held, used) = match &through {
            Some(_) => Default::default(),
            None => (self.held.clone(), self.used.clone()),
        };
        Self {
            held,
            used,
            tick: self.tick,
            through,
            read: Mutex::default(),
        }
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for Cache<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cache")
            .field("held", &self.held)
            .field("limit", &self.through.as_ref().map(|(_, limit)| limit))
            .finish()
    }
}

impl<T: Clone> Cache<T> {
    /// A cache that reads through `book`, with at most `limit` states in memory.
    pub(crate) fn through(book: Book, limit: usize) -> Self {
        Self {
            through: Some((book, limit.max(1))),
            ..Self::default()
        }
    }

    /// The book the states are read from, where they are.
    pub(crate) fn book(&self) -> Option<&Book> {
        self.through.as_ref().map(|(book, _)| book)
    }

    /// The name of each state in memory.
    pub(crate) fn held(&self) -> impl Iterator<Item = &String> {
        self.held.keys()
    }

    /// The state under `name`: from memory, or loaded with `load` where the cache reads
    /// through a store. `load` gives nothing where the book holds no such state.
    pub(crate) fn get(
        &self,
        name: &str,
        load: impl FnOnce(&Book, &str) -> Result<Option<T>>,
    ) -> Result<Option<Arc<T>>> {
        if let Some(held) = self.held.get(name) {
            return Ok(Some(Arc::clone(held)));
        }
        let Some((book, limit)) = &self.through else {
            return Ok(None);
        };
        let mut read = self.read.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(state) = read.get(name) {
            return Ok(Some(Arc::clone(state)));
        }
        let Some(state) = load(book, name)?.map(Arc::new) else {
            return Ok(None);
        };
        if read.len() >= *limit {
            read.clear();
        }
        read.insert(name.to_string(), Arc::clone(&state));
        Ok(Some(state))
    }

    /// The same, in memory, to change.
    pub(crate) fn get_mut(
        &mut self,
        name: &str,
        load: impl FnOnce(&Book, &str) -> Result<Option<T>>,
    ) -> Result<Option<&mut T>> {
        if !self.held.contains_key(name) {
            let Some(state) = self.get(name, load)? else {
                return Ok(None);
            };
            let read = self.read.get_mut().unwrap_or_else(PoisonError::into_inner);
            read.remove(name);
            self.held.insert(name.to_string(), state);
        }
        self.tick += 1;
        self.used.insert(name.to_string(), self.tick);
        Ok(self.held.get_mut(name).map(Arc::make_mut))
    }

    /// Holds a state under `name`, in memory.
    pub(crate) fn insert(&mut self, name: &str, state: T) {
        self.tick += 1;
        self.used.insert(name.to_string(), self.tick);
        self.held.insert(name.to_string(), Arc::new(state));
    }

    /// Drops from memory the states past the limit, the least recently changed first, and the
    /// states loaded for calls that only read. What they had yet to write waits in the book.
    pub(crate) fn trim(&mut self) {
        let Some((_, limit)) = &self.through else {
            return;
        };
        let read = self.read.get_mut().unwrap_or_else(PoisonError::into_inner);
        read.clear();
        let excess = self.held.len().saturating_sub(*limit);
        if excess == 0 {
            return;
        }
        let mut by_use: Vec<(u64, &String)> = self.used.iter().map(|(n, at)| (*at, n)).collect();
        by_use.sort();
        let gone: Vec<String> = by_use
            .into_iter()
            .take(excess)
            .map(|(_, name)| name.clone())
            .collect();
        for name in gone {
            self.held.remove(&name);
            self.used.remove(&name);
        }
    }

    /// The state under `name` where it is in memory, as it is, with nothing read back.
    pub(crate) fn resident(&self, name: &str) -> Option<&T> {
        self.held.get(name).map(|held| &**held)
    }

    /// How many states are in memory now.
    pub(crate) fn in_memory(&self) -> usize {
        self.held.len()
    }
}

/// The records of a table, read a page at a time. The first error ends them.
pub(crate) fn paged<'a>(
    store: &'a dyn Store,
    table: &'static str,
) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + 'a {
    const PAGE: usize = 64;
    let mut from = Some(Vec::new());
    let mut page = Vec::new().into_iter();
    std::iter::from_fn(move || loop {
        if let Some(record) = page.next() {
            return Some(Ok(record));
        }
        match store.page(table, &from.take()?, PAGE) {
            Ok(records) => {
                if records.len() == PAGE {
                    from = records.last().map(|(key, _)| {
                        let mut after = key.clone();
                        after.push(0);
                        after
                    });
                }
                page = records.into_iter();
            }
            Err(e) => return Some(Err(e)),
        }
    })
}

/// How many changes a state that opens through its store holds before it writes them.
pub(crate) const BATCH: usize = 1_000;

/// A store in memory. It lasts as long as the value does. A value is wiped when it is removed or
/// another takes its place, and all of them when the store is dropped, since a keeper's record
/// may be among them. `Debug` shows their sizes.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Memory {
    tables: BTreeMap<String, BTreeMap<Vec<u8>, Vec<u8>>>,
}

impl fmt::Debug for Memory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = f.debug_map();
        for (table, held) in &self.tables {
            let sizes: Vec<_> = held.iter().map(|(k, v)| (k, Size(v.len()))).collect();
            shown.entry(table, &sizes);
        }
        shown.finish()
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        for held in self.tables.values_mut() {
            held.values_mut().for_each(Zeroize::zeroize);
        }
    }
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

    fn page(&self, table: &str, from: &[u8], limit: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        Ok(self
            .tables
            .get(table)
            .into_iter()
            .flat_map(|t| t.range(from.to_vec()..))
            .take(limit)
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect())
    }

    fn apply(&mut self, changes: &[Change]) -> Result<()> {
        for change in changes {
            match change {
                Change::Put { table, key, value } => {
                    let held = self.tables.entry(table.clone()).or_default();
                    if let Some(mut old) = held.insert(key.clone(), value.clone()) {
                        old.zeroize();
                    }
                }
                Change::Delete { table, key } => {
                    let held = self.tables.get_mut(table);
                    if let Some(mut old) = held.and_then(|held| held.remove(key)) {
                        old.zeroize();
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

    fn page(&self, table: &str, from: &[u8], limit: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.store.page(&self.name(table), from, limit)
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
        let mut gone: BTreeSet<Vec<u8>> = self
            .held
            .range((table.to_string(), Vec::new())..)
            .take_while(|((t, _), _)| t == table)
            .map(|((_, key), _)| key.clone())
            .collect();
        for (key, mut value) in records {
            let digest = *blake3::hash(&value).as_bytes();
            gone.remove(&key);
            if self.held.insert((table.to_string(), key.clone()), digest) != Some(digest) {
                changes.push(Change::put(table, key, value));
            } else {
                value.zeroize();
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
        let mut store = store;
        let mut held = load(&store)?;
        // Most of what the state gives at first is what was just read. What the store lacks,
        // such as a name the state was opened with, is written.
        let mut saved = Saved::default();
        let mut owed = Vec::new();
        for change in held.changes(&mut saved)? {
            let mut change = change;
            if !change.made_in(&store)? {
                owed.push(change);
            } else {
                change.wipe();
            }
        }
        if !owed.is_empty() {
            let written = store.apply(&owed);
            owed.iter_mut().for_each(Change::wipe);
            written?;
        }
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
        let mut changes = self.held.changes(&mut self.saved)?;
        if changes.is_empty() {
            return Ok(());
        }
        let written = self.store.apply(&changes);
        changes.iter_mut().for_each(Change::wipe);
        written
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
