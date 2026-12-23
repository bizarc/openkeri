//! The records of a state read through its store, each proven to be the one this process wrote.
//!
//! A state that keeps its whole history in memory trusts what it verified as it arrived. One
//! that reads its history back from a store has to know, of each record, that it is still the
//! one that was verified, and of each record that is not there, that there never was one. A
//! [`Book`] gives both. The records are the leaves of a Merkle radix tree over their table and
//! key: a leaf is the digest of its value, a node the digest of its children, and the digest of
//! the root is in memory, out of reach of whoever can write the store. The nodes are records of
//! the store themselves, in a table of their own.
//!
//! - A record that was altered, removed, moved, or put back as it was earlier does not match the
//!   digest its node gives, and a node altered so that it does matches no digest above it. Each
//!   is an error, never a different answer.
//! - A record the tree does not hold is absent for certain, whatever the store holds under its
//!   key.
//!
//! The tree of an earlier run is not trusted. A state builds its tree as it opens, from the
//! records it verifies, so a store written without a tree gets one then.
//!
//! Changes wait in memory, where every read sees them, until [`Book::flush`] gives them, and the
//! nodes they change, to be written in one batch.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::error::{Error, Result};
use crate::store::{Change, Reader, Store};

type Digest = [u8; 32];

fn digest(bytes: &[u8]) -> Digest {
    *blake3::hash(bytes).as_bytes()
}

/// A record's table and key, as one path of the tree. A table's name has no zero byte.
fn path_of(table: &str, key: &[u8]) -> Vec<u8> {
    let mut path = Vec::with_capacity(table.len() + 1 + key.len());
    path.extend_from_slice(table.as_bytes());
    path.push(0);
    path.extend_from_slice(key);
    path
}

fn split(path: &[u8]) -> Result<(&str, &[u8])> {
    let parts = path.iter().position(|b| *b == 0).and_then(|at| {
        let table = std::str::from_utf8(&path[..at]).ok()?;
        Some((table, &path[at + 1..]))
    });
    parts.ok_or_else(|| Error("a path of the store's tree names no table".into()))
}

/// What a node holds under one next byte: the bytes from the node's path to a record's path, or
/// to that of the next node down, and the digest of that record's value or of that node.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Child {
    step: Vec<u8>,
    leaf: bool,
    digest: Digest,
}

/// A place where the paths of the tree part. The root's path is empty; every other node has at
/// least two of: a record at its own path, and children.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Node {
    /// The digest of the value of the record whose path is the node's own.
    own: Option<Digest>,
    /// In the order of their first bytes, which all differ.
    children: Vec<Child>,
}

impl Node {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(u8::from(self.own.is_some()));
        out.extend(self.own.iter().flatten());
        for child in &self.children {
            out.push(u8::from(child.leaf));
            out.extend((child.step.len() as u32).to_be_bytes());
            out.extend(&child.step);
            out.extend(child.digest);
        }
        out
    }

    /// The node some bytes are, which the caller has held to their digest.
    fn decode(bytes: &[u8]) -> Option<Self> {
        fn take<'a>(from: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
            let (taken, rest) = from.split_at_checked(count)?;
            *from = rest;
            Some(taken)
        }
        let mut rest = bytes;
        let own = match take(&mut rest, 1)? {
            [0] => None,
            _ => Some(take(&mut rest, 32)?.try_into().ok()?),
        };
        let mut children = Vec::new();
        while !rest.is_empty() {
            let leaf = take(&mut rest, 1)? == [1];
            let len = u32::from_be_bytes(take(&mut rest, 4)?.try_into().ok()?);
            let step = take(&mut rest, len as usize)?.to_vec();
            let digest = take(&mut rest, 32)?.try_into().ok()?;
            children.push(Child { step, leaf, digest });
        }
        Some(Self { own, children })
    }

    /// Where the child that starts with `byte` is, or would go.
    fn place(&self, byte: u8) -> std::result::Result<usize, usize> {
        self.children.binary_search_by_key(&byte, |c| c.step[0])
    }
}

/// How many children the nodes a tree keeps decoded in memory may have between them, so that a
/// read of a record goes to the store for the few nodes nearest it. A child takes about 100
/// bytes. Two sets of this many: the nodes used since the last turn, and those of the turn
/// before.
const CHILDREN: usize = 1_024;

#[derive(Default)]
struct Nodes {
    recent: HashMap<Vec<u8>, Arc<Node>>,
    before: HashMap<Vec<u8>, Arc<Node>>,
    /// How many children were put in `recent`.
    children: usize,
}

impl Nodes {
    fn get(&mut self, path: &[u8]) -> Option<Arc<Node>> {
        if let Some(node) = self.recent.get(path) {
            return Some(Arc::clone(node));
        }
        let node = self.before.remove(path)?;
        self.put(path.to_vec(), Arc::clone(&node));
        Some(node)
    }

    fn put(&mut self, path: Vec<u8>, node: Arc<Node>) {
        self.children += node.children.len();
        if self.children > CHILDREN {
            self.before = std::mem::take(&mut self.recent);
            self.children = node.children.len();
        }
        self.recent.insert(path, node);
    }

    fn forget(&mut self, path: &[u8]) {
        self.recent.remove(path);
        self.before.remove(path);
    }
}

#[derive(Clone, Default)]
struct Live {
    /// The digest of the root node, or nothing where the tree holds no record.
    root: Option<Digest>,
    /// Records put and removed since the last flush, by path.
    pending: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// The records and the nodes the last flush gave its caller, who writes them to the store
    /// after it returns: a reader beside the writer finds them here until then.
    given: BTreeMap<Vec<u8>, Vec<u8>>,
    given_nodes: BTreeMap<Vec<u8>, Vec<u8>>,
}

struct Inner {
    store: Reader,
    /// The table the nodes are in.
    table: &'static str,
    live: RwLock<Live>,
    nodes: Mutex<Nodes>,
}

/// The records of one state, read back from its store and proven. A clone is the same book.
#[derive(Clone)]
pub(crate) struct Book(Arc<Inner>);

impl std::fmt::Debug for Book {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Book")
    }
}

/// The changes of a book that waited at one time.
pub(crate) struct Waiting(BTreeMap<Vec<u8>, Option<Vec<u8>>>);

/// A node on the way down, its path, and the child taken there.
type Step = (Arc<Node>, Vec<u8>, usize);

fn altered(path: &[u8]) -> Error {
    let name = String::from_utf8_lossy(path).replace('\0', " ");
    Error(format!(
        "the store holds something else than was written to it, at '{name}': it was altered"
    ))
}

/// The book of a state that has one, which a copy of the state does not share: the copy's is
/// detached ([`Book::detach`]).
#[derive(Debug, Default)]
pub(crate) struct Own(pub Option<Book>);

impl Clone for Own {
    fn clone(&self) -> Self {
        Self(self.0.as_ref().map(Book::detach))
    }
}

impl Book {
    /// A book with no records, over a store. `table` is where its nodes go.
    pub(crate) fn new(store: Reader, table: &'static str) -> Self {
        Self(Arc::new(Inner {
            store,
            table,
            live: RwLock::default(),
            nodes: Mutex::default(),
        }))
    }

    /// A book of its own with the same records: what is put in either from here on is not in
    /// the other. Once the other is flushed, this one finds the store changed, and its reads
    /// are errors.
    pub(crate) fn detach(&self) -> Self {
        Self(Arc::new(Inner {
            store: self.0.store.clone(),
            table: self.0.table,
            live: RwLock::new(self.live().clone()),
            nodes: Mutex::default(),
        }))
    }

    // Each change to what the locks hold is one assignment or one map operation, or is made
    // whole before it is put there, so a panic elsewhere leaves nothing half changed.
    fn live(&self) -> RwLockReadGuard<'_, Live> {
        self.0.live.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn live_mut(&self) -> RwLockWriteGuard<'_, Live> {
        self.0.live.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Puts a value under a key of a table. Every read sees it; the store has it after the next
    /// flush.
    pub(crate) fn put(&self, table: &str, key: &[u8], value: Vec<u8>) {
        self.change(path_of(table, key), Some(value));
    }

    pub(crate) fn delete(&self, table: &str, key: &[u8]) {
        self.change(path_of(table, key), None);
    }

    fn change(&self, path: Vec<u8>, value: Option<Vec<u8>>) {
        let mut live = self.live_mut();
        // The one writer is back, so it has written what the last flush gave it.
        live.given.clear();
        live.given_nodes.clear();
        live.pending.insert(path, value);
    }

    /// The value under a key, or nothing where the book holds none.
    pub(crate) fn get(&self, table: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let path = path_of(table, key);
        let live = self.live();
        if let Some(value) = live.pending.get(&path) {
            return Ok(value.clone());
        }
        match self.leaf(&live, &path)? {
            Some(digest) => self.value(&live, &path, &digest).map(Some),
            None => Ok(None),
        }
    }

    /// Whether the book holds a value under a key. The value is not read.
    pub(crate) fn has(&self, table: &str, key: &[u8]) -> Result<bool> {
        let path = path_of(table, key);
        let live = self.live();
        match live.pending.get(&path) {
            Some(value) => Ok(value.is_some()),
            None => Ok(self.leaf(&live, &path)?.is_some()),
        }
    }

    /// At most `limit` records of a table whose keys start with `prefix`, in key order, from
    /// the first whose key is `from` or after it.
    pub(crate) fn page(
        &self,
        table: &str,
        prefix: &[u8],
        from: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let within = path_of(table, prefix);
        let mut at = path_of(table, from.max(prefix));
        let live = self.live();
        let mut page = Vec::new();
        while page.len() < limit {
            let Some((path, value)) = self.next(&live, &at)? else {
                break;
            };
            if !path.starts_with(&within) {
                break;
            }
            at.clone_from(&path);
            at.push(0);
            page.push((path[table.len() + 1..].to_vec(), value));
        }
        Ok(page)
    }

    /// Every record of a table whose key starts with `prefix`, in key order, read a page at a
    /// time. The first error ends it.
    pub(crate) fn scan(
        &self,
        table: &'static str,
        prefix: Vec<u8>,
        from: Vec<u8>,
    ) -> impl Iterator<Item = Result<(Vec<u8>, Vec<u8>)>> + '_ {
        const PAGE: usize = 32;
        let mut from = Some(from);
        let mut page = Vec::new().into_iter();
        std::iter::from_fn(move || loop {
            if let Some(record) = page.next() {
                return Some(Ok(record));
            }
            let start = from.take()?;
            match self.page(table, &prefix, &start, PAGE) {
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

    /// The first part of each key of a table, once each, in key order: the names the table holds
    /// records under.
    pub(crate) fn names(&self, table: &'static str) -> impl Iterator<Item = Result<String>> + '_ {
        let mut from = Some(Vec::new());
        std::iter::from_fn(move || {
            let found = self.page(table, &[], &from.take()?, 1);
            let name = found.and_then(|mut page| match page.pop() {
                Some((key, _)) => Ok(Some(crate::store::parts(&key)?.remove(0))),
                None => Ok(None),
            });
            if let Ok(Some(name)) = &name {
                // The next name's keys sort after every key of this one.
                let mut after = name.clone().into_bytes();
                after.push(1);
                from = Some(after);
            }
            name.transpose()
        })
    }

    /// The last record of a table whose key starts with `prefix` and is less than `before`,
    /// where that is given.
    pub(crate) fn last(
        &self,
        table: &str,
        prefix: &[u8],
        before: Option<&[u8]>,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let within = path_of(table, prefix);
        // A byte no text holds sorts after every key with the prefix.
        let mut bound = within.clone();
        bound.push(0xff);
        if let Some(before) = before {
            bound = bound.min(path_of(table, before));
        }
        let live = self.live();
        loop {
            let waiting = live.pending.range(..bound.clone()).next_back();
            let held = self.before(&live, &bound)?;
            let from_pending = match (&waiting, &held) {
                (Some((w, _)), Some((h, _))) => *w >= h,
                (Some(_), None) => true,
                _ => false,
            };
            let (path, value) = match (from_pending, waiting, held) {
                (true, Some((path, Some(value))), _) => (path.clone(), value.clone()),
                (true, Some((path, None)), _) => {
                    if !path.starts_with(&within) {
                        return Ok(None);
                    }
                    bound.clone_from(path);
                    continue;
                }
                (_, _, Some((path, digest))) if path.starts_with(&within) => {
                    let value = self.value(&live, &path, &digest)?;
                    (path, value)
                }
                _ => return Ok(None),
            };
            return Ok(path
                .starts_with(&within)
                .then(|| (path[table.len() + 1..].to_vec(), value)));
        }
    }

    /// The first record at or after a path, over what waits and what is written.
    fn next(&self, live: &Live, from: &[u8]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let mut from = from.to_vec();
        loop {
            let waiting = live.pending.range(from.clone()..).next();
            let held = self.after(live, &from)?;
            match (waiting, held) {
                (Some((w, value)), held) if held.as_ref().is_none_or(|(h, _)| w <= h) => {
                    if let Some(value) = value {
                        return Ok(Some((w.clone(), value.clone())));
                    }
                    from.clone_from(w);
                    from.push(0);
                }
                (_, Some((path, digest))) => {
                    let value = self.value(live, &path, &digest)?;
                    return Ok(Some((path, value)));
                }
                (_, None) => return Ok(None),
            }
        }
    }

    // ---- reads of the written tree ----

    /// The value a leaf stands for: from the store, held to its digest.
    fn value(&self, live: &Live, path: &[u8], expected: &Digest) -> Result<Vec<u8>> {
        if let Some(value) = live.given.get(path) {
            return Ok(value.clone());
        }
        let (table, key) = split(path)?;
        match self.0.store.get(table, key)? {
            Some(value) if digest(&value) == *expected => Ok(value),
            _ => Err(altered(path)),
        }
    }

    /// The node at a path, held to the digest the node above it gives.
    fn node(&self, live: &Live, path: &[u8], expected: &Digest) -> Result<Arc<Node>> {
        let mut nodes = self.0.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(node) = nodes.get(path) {
            return Ok(node);
        }
        drop(nodes);
        let bytes = match live.given_nodes.get(path) {
            Some(bytes) => Some(bytes.clone()),
            None => self.0.store.get(self.0.table, path)?,
        };
        let node = bytes
            .filter(|bytes| digest(bytes) == *expected)
            .and_then(|bytes| Node::decode(&bytes))
            .map(Arc::new)
            .ok_or_else(|| altered(path))?;
        nodes = self.0.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        nodes.put(path.to_vec(), Arc::clone(&node));
        Ok(node)
    }

    fn root(&self, live: &Live) -> Result<Option<Arc<Node>>> {
        match &live.root {
            Some(root) => self.node(live, &[], root).map(Some),
            None => Ok(None),
        }
    }

    /// The digest of the value at a path.
    fn leaf(&self, live: &Live, path: &[u8]) -> Result<Option<Digest>> {
        let Some(mut node) = self.root(live)? else {
            return Ok(None);
        };
        let mut at = 0;
        loop {
            let rest = &path[at..];
            let Some(first) = rest.first() else {
                return Ok(node.own);
            };
            let Ok(place) = node.place(*first) else {
                return Ok(None);
            };
            let child = &node.children[place];
            if !rest.starts_with(&child.step) {
                return Ok(None);
            }
            at += child.step.len();
            if child.leaf {
                return Ok((at == path.len()).then_some(child.digest));
            }
            let next = self.node(live, &path[..at], &child.digest)?;
            node = next;
        }
    }

    /// The first or the last record under a child.
    fn edge(
        &self,
        live: &Live,
        node: &Arc<Node>,
        path: &[u8],
        place: usize,
        first: bool,
    ) -> Result<Option<(Vec<u8>, Digest)>> {
        let mut node = Arc::clone(node);
        let mut path = path.to_vec();
        let mut place = place;
        loop {
            let child = &node.children[place];
            path.extend_from_slice(&child.step);
            if child.leaf {
                return Ok(Some((path, child.digest)));
            }
            let next = self.node(live, &path, &child.digest)?;
            node = next;
            match (first, &node.own) {
                (true, Some(own)) => return Ok(Some((path, *own))),
                (true, None) => place = 0,
                (false, _) => place = node.children.len() - 1,
            }
        }
    }

    /// The first record of the written tree at or after a path.
    fn after(&self, live: &Live, from: &[u8]) -> Result<Option<(Vec<u8>, Digest)>> {
        let Some(mut node) = self.root(live)? else {
            return Ok(None);
        };
        let mut above: Vec<Step> = Vec::new();
        let mut at = 0;
        // Down the path while it goes on, then to the first child past it.
        let mut place = loop {
            let rest = &from[at..];
            let Some(first) = rest.first() else {
                match node.own {
                    Some(own) => return Ok(Some((from[..at].to_vec(), own))),
                    None => break 0,
                }
            };
            let place = match node.place(*first) {
                Err(place) => break place,
                Ok(place) => place,
            };
            let child = &node.children[place];
            if child.step.as_slice() >= rest {
                break place;
            }
            if child.leaf || !rest.starts_with(&child.step) {
                break place + 1;
            }
            let end = at + child.step.len();
            let next = self.node(live, &from[..end], &child.digest)?;
            above.push((node, from[..at].to_vec(), place));
            node = next;
            at = end;
        };
        let mut path = from[..at].to_vec();
        loop {
            if place < node.children.len() {
                return self.edge(live, &node, &path, place, true);
            }
            let Some((up, its, taken)) = above.pop() else {
                return Ok(None);
            };
            (node, path, place) = (up, its, taken + 1);
        }
    }

    /// The last record of the written tree before a path.
    fn before(&self, live: &Live, bound: &[u8]) -> Result<Option<(Vec<u8>, Digest)>> {
        let Some(mut node) = self.root(live)? else {
            return Ok(None);
        };
        let mut above: Vec<Step> = Vec::new();
        let mut at = 0;
        // `end` is how many of the node's children are before the bound; its own record is
        // before them all, where the bound goes on past the node.
        let (mut end, mut own) = loop {
            let rest = &bound[at..];
            let Some(first) = rest.first() else {
                break (0, false);
            };
            let place = match node.place(*first) {
                Err(place) => break (place, true),
                Ok(place) => place,
            };
            let child = &node.children[place];
            if child.step.as_slice() >= rest {
                break (place, true);
            }
            if child.leaf || !rest.starts_with(&child.step) {
                break (place + 1, true);
            }
            let to = at + child.step.len();
            let next = self.node(live, &bound[..to], &child.digest)?;
            above.push((node, bound[..at].to_vec(), place));
            node = next;
            at = to;
        };
        let mut path = bound[..at].to_vec();
        loop {
            if end > 0 {
                return self.edge(live, &node, &path, end - 1, false);
            }
            if let (true, Some(digest)) = (own, node.own) {
                return Ok(Some((path, digest)));
            }
            let Some((up, its, taken)) = above.pop() else {
                return Ok(None);
            };
            (node, path, end, own) = (up, its, taken, true);
        }
    }

    // ---- writes ----

    /// How many changes wait for the next flush.
    pub(crate) fn owed(&self) -> usize {
        self.live().pending.len()
    }

    /// The changes that wait, to put back with [`Book::restore`].
    pub(crate) fn waiting(&self) -> Waiting {
        Waiting(self.live().pending.clone())
    }

    /// Undoes every change since `waiting` was taken. Nothing was flushed in between.
    pub(crate) fn restore(&self, waiting: Waiting) {
        self.live_mut().pending = waiting.0;
    }

    /// The changes since the last flush and the nodes they change, for the caller to write in
    /// one batch before it changes the book again. On an error the changes still wait.
    pub(crate) fn flush(&self) -> Result<Vec<Change>> {
        let mut live = self.live_mut();
        live.given.clear();
        live.given_nodes.clear();
        if live.pending.is_empty() {
            return Ok(Vec::new());
        }
        let mut edit = Edit {
            book: self,
            live: &live,
            nodes: BTreeMap::new(),
            gone: Vec::new(),
        };
        let mut changes = Vec::new();
        let mut given = BTreeMap::new();
        for (path, value) in &live.pending {
            let new = value.as_deref().map(digest);
            if !edit.set(path, new)? {
                continue;
            }
            let (table, key) = split(path)?;
            match value {
                Some(value) => {
                    changes.push(Change::put(table, key.to_vec(), value.clone()));
                    given.insert(path.clone(), value.clone());
                }
                None => changes.push(Change::delete(table, key.to_vec())),
            }
        }
        let (nodes, gone) = edit.close();
        let table = self.0.table;
        let mut root = live.root;
        let mut given_nodes = BTreeMap::new();
        let mut kept = self.0.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        for path in gone.into_iter().filter(|path| !nodes.contains_key(path)) {
            kept.forget(&path);
            changes.push(Change::delete(table, path));
        }
        for (path, node) in nodes {
            kept.forget(&path);
            if path.is_empty() && node == Node::default() {
                root = None;
                changes.push(Change::delete(table, path));
                continue;
            }
            let bytes = node.encode();
            if path.is_empty() {
                root = Some(digest(&bytes));
            }
            changes.push(Change::put(table, path.clone(), bytes.clone()));
            given_nodes.insert(path.clone(), bytes);
            kept.put(path, Arc::new(node));
        }
        drop(kept);
        live.root = root;
        live.pending.clear();
        live.given = given;
        live.given_nodes = given_nodes;
        Ok(changes)
    }

    /// Flushes to a store, which is this book's own, writing only what the store does not hold
    /// already. For a state that opens: it puts each record it verified in the book, and most
    /// are in the store as they are.
    pub(crate) fn settle<S: Store + ?Sized>(&self, store: &mut S) -> Result<()> {
        let mut changes = Vec::new();
        for change in self.flush()? {
            let held = change.made_in(store)?;
            if !held {
                changes.push(change);
            }
        }
        if !changes.is_empty() {
            store.apply(&changes)?;
        }
        // The store has what the flush gave.
        let mut live = self.live_mut();
        live.given.clear();
        live.given_nodes.clear();
        Ok(())
    }
}

/// A node being changed, and the path of the node above it.
struct Edited {
    node: Node,
    above: Vec<u8>,
}

/// The nodes one flush changes. Each node from the root to a change is among them.
struct Edit<'a> {
    book: &'a Book,
    live: &'a Live,
    nodes: BTreeMap<Vec<u8>, Edited>,
    /// Paths where a node was and none is now, unless one was made there again.
    gone: Vec<Vec<u8>>,
}

impl Edit<'_> {
    /// Sets the digest at a path, or removes it. Gives whether that changed anything.
    fn set(&mut self, path: &[u8], value: Option<Digest>) -> Result<bool> {
        let held = self.leaf(path)?;
        if held == value {
            return Ok(false);
        }
        if self.nodes.is_empty() {
            let node = match self.book.root(self.live)? {
                Some(root) => (*root).clone(),
                None => Node::default(),
            };
            self.nodes.insert(
                Vec::new(),
                Edited {
                    node,
                    above: Vec::new(),
                },
            );
        }
        match value {
            Some(value) => self.insert(path, value)?,
            None => self.remove(path)?,
        }
        Ok(true)
    }

    /// The digest at a path as the edit has it so far.
    fn leaf(&self, path: &[u8]) -> Result<Option<Digest>> {
        if self.nodes.is_empty() {
            return self.book.leaf(self.live, path);
        }
        let mut at = 0;
        let mut read: Option<Arc<Node>> = None;
        loop {
            let node = match (&read, self.nodes.get(&path[..at])) {
                (_, Some(edited)) => &edited.node,
                (Some(node), None) => node,
                (None, None) => return Err(altered(path)),
            };
            let rest = &path[at..];
            let Some(first) = rest.first() else {
                return Ok(node.own);
            };
            let Ok(place) = node.place(*first) else {
                return Ok(None);
            };
            let child = &node.children[place];
            if !rest.starts_with(&child.step) {
                return Ok(None);
            }
            at += child.step.len();
            if child.leaf {
                return Ok((at == path.len()).then_some(child.digest));
            }
            let next = match self.nodes.contains_key(&path[..at]) {
                true => None,
                false => Some(self.book.node(self.live, &path[..at], &child.digest)?),
            };
            read = next;
        }
    }

    /// The node at a path, to change. The node above it is among the edited.
    fn open(&mut self, path: &[u8], above: &[u8], held: &Digest) -> Result<&mut Node> {
        if !self.nodes.contains_key(path) {
            let node = (*self.book.node(self.live, path, held)?).clone();
            self.nodes.insert(
                path.to_vec(),
                Edited {
                    node,
                    above: above.to_vec(),
                },
            );
        }
        self.at(path)
    }

    fn at(&mut self, path: &[u8]) -> Result<&mut Node> {
        match self.nodes.get_mut(path) {
            Some(edited) => Ok(&mut edited.node),
            None => Err(altered(path)),
        }
    }

    fn insert(&mut self, path: &[u8], value: Digest) -> Result<()> {
        let mut at = 0;
        loop {
            let here = &path[..at];
            let rest = &path[at..];
            let node = self.at(here)?;
            let Some(first) = rest.first() else {
                node.own = Some(value);
                return Ok(());
            };
            let leaf = |step: &[u8]| Child {
                step: step.to_vec(),
                leaf: true,
                digest: value,
            };
            let place = match node.place(*first) {
                Err(place) => {
                    node.children.insert(place, leaf(rest));
                    return Ok(());
                }
                Ok(place) => place,
            };
            let child = &mut node.children[place];
            let shared = child
                .step
                .iter()
                .zip(rest)
                .take_while(|(a, b)| a == b)
                .count();
            let whole = shared == child.step.len();
            if whole && child.leaf && shared == rest.len() {
                child.digest = value;
                return Ok(());
            }
            let below = &path[..at + shared];
            if whole && !child.leaf {
                let held = child.digest;
                self.open(below, here, &held)?;
                at += shared;
                continue;
            }
            // The two part here: a node goes between.
            let mut old = child.clone();
            child.step.truncate(shared);
            child.leaf = false;
            old.step.drain(..shared);
            let mut between = Node::default();
            if old.step.is_empty() {
                between.own = Some(old.digest);
            } else {
                if !old.leaf {
                    let mut lower = below.to_vec();
                    lower.extend(&old.step);
                    if let Some(edited) = self.nodes.get_mut(&lower) {
                        edited.above = below.to_vec();
                    }
                }
                between.children.push(old);
            }
            match &rest[shared..] {
                [] => between.own = Some(value),
                step => {
                    let place = between.place(step[0]).unwrap_or_else(|place| place);
                    between.children.insert(place, leaf(step));
                }
            }
            self.nodes.insert(
                below.to_vec(),
                Edited {
                    node: between,
                    above: here.to_vec(),
                },
            );
            return Ok(());
        }
    }

    /// Removes the digest at a path, which is there.
    fn remove(&mut self, path: &[u8]) -> Result<()> {
        let (mut above, mut at) = (0, 0);
        loop {
            let node = self.at(&path[..at])?;
            let rest = &path[at..];
            let Some(first) = rest.first() else {
                node.own = None;
                break;
            };
            let place = node.place(*first).map_err(|_| altered(path))?;
            let child = &node.children[place];
            if child.leaf {
                node.children.remove(place);
                break;
            }
            let (end, held) = (at + child.step.len(), child.digest);
            self.open(&path[..end], &path[..at], &held)?;
            (above, at) = (at, end);
        }
        // A node with one thing left is none: what is left hangs from the node above.
        if at == 0 {
            return Ok(());
        }
        let here = &path[..at];
        let node = self.at(here)?;
        let left = match (node.own, node.children.as_slice()) {
            (Some(own), []) => Child {
                step: Vec::new(),
                leaf: true,
                digest: own,
            },
            (None, [only]) => only.clone(),
            _ => return Ok(()),
        };
        self.nodes.remove(here);
        self.gone.push(here.to_vec());
        if !left.leaf {
            let mut lower = here.to_vec();
            lower.extend(&left.step);
            if let Some(edited) = self.nodes.get_mut(&lower) {
                edited.above = path[..above].to_vec();
            }
        }
        let parent = self.at(&path[..above])?;
        let place = parent.place(path[above]).map_err(|_| altered(path))?;
        let child = &mut parent.children[place];
        child.step.extend(left.step);
        child.leaf = left.leaf;
        child.digest = left.digest;
        Ok(())
    }

    /// The changed nodes, each with the digests of those below it, and the paths nodes left.
    fn close(mut self) -> (BTreeMap<Vec<u8>, Node>, Vec<Vec<u8>>) {
        // A path sorts after every path it goes on from, so a node comes before the one above it.
        let mut closed = BTreeMap::new();
        while let Some((path, Edited { node, above })) = self.nodes.pop_last() {
            if !path.is_empty() {
                let new = digest(&node.encode());
                if let Some(parent) = self.nodes.get_mut(&above) {
                    if let Ok(place) = parent.node.place(path[above.len()]) {
                        parent.node.children[place].digest = new;
                    }
                }
            }
            closed.insert(path, node);
        }
        (closed, self.gone)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{Memory, Shared};
    use proptest::prelude::*;

    type Disk = Shared<Memory>;

    fn book() -> (Book, Disk) {
        let disk = Disk::default();
        (Book::new(Reader::of(&disk), "tree"), disk)
    }

    fn write(book: &Book, disk: &mut Disk) {
        let changes = book.flush().unwrap();
        disk.apply(&changes).unwrap();
    }

    /// Short keys over few letters, so that many start with others.
    fn keys() -> impl Strategy<Value = String> {
        "[abc]{0,5}"
    }

    #[derive(Debug, Clone)]
    enum Act {
        Put(String, u8),
        Delete(String),
        Write,
    }

    fn acts() -> impl Strategy<Value = Vec<Act>> {
        let act = prop_oneof![
            4 => (keys(), any::<u8>()).prop_map(|(k, v)| Act::Put(k, v)),
            3 => keys().prop_map(Act::Delete),
            1 => Just(Act::Write),
        ];
        proptest::collection::vec(act, 0..60)
    }

    proptest! {
        /// A book answers as an ordered map does, whatever is written and whatever waits; and
        /// its tree is the one the same records give in any other order.
        #[test]
        fn a_book_answers_as_a_map(acts in acts(), probe in keys(), prefix in "[abc]{0,2}") {
            let (book, mut disk) = book();
            let mut map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
            for act in acts {
                match act {
                    Act::Put(k, v) => {
                        book.put("t", k.as_bytes(), vec![v]);
                        map.insert(k.into_bytes(), vec![v]);
                    }
                    Act::Delete(k) => {
                        book.delete("t", k.as_bytes());
                        map.remove(k.as_bytes());
                    }
                    Act::Write => write(&book, &mut disk),
                }
                let (probe, prefix) = (probe.as_bytes(), prefix.as_bytes());
                prop_assert_eq!(book.get("t", probe).unwrap(), map.get(probe).cloned());
                prop_assert_eq!(book.has("t", probe).unwrap(), map.contains_key(probe));
                let page: Vec<_> = map
                    .range(probe.max(prefix).to_vec()..)
                    .take_while(|(k, _)| k.starts_with(prefix))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                prop_assert_eq!(&book.page("t", prefix, probe, 100).unwrap(), &page);
                let last = map
                    .range(..probe.to_vec())
                    .rfind(|(k, _)| k.starts_with(prefix))
                    .map(|(k, v)| (k.clone(), v.clone()));
                prop_assert_eq!(book.last("t", prefix, Some(probe)).unwrap(), last);
                let last = map
                    .iter()
                    .rfind(|(k, _)| k.starts_with(prefix))
                    .map(|(k, v)| (k.clone(), v.clone()));
                prop_assert_eq!(book.last("t", prefix, None).unwrap(), last);
            }
            write(&book, &mut disk);
            let (again, mut other) = super::tests::book();
            for (k, v) in &map {
                again.put("t", k, v.clone());
            }
            write(&again, &mut other);
            prop_assert_eq!(book.live().root, again.live().root);
            prop_assert_eq!(disk.range("tree", &[]).unwrap(), other.range("tree", &[]).unwrap());
        }
    }

    /// The same book with nothing in memory but its root.
    fn cold(book: &Book) -> Book {
        let cold = book.detach();
        let mut live = cold.live_mut();
        live.given.clear();
        live.given_nodes.clear();
        drop(live);
        cold
    }

    #[test]
    fn a_record_or_a_node_that_was_altered_or_removed_is_an_error_and_not_an_answer() {
        let (book, mut disk) = book();
        for n in 0..200 {
            book.put("t", format!("{n:03}").as_bytes(), vec![n as u8]);
        }
        write(&book, &mut disk);
        let old = disk.range("t", b"150").unwrap().remove(0);
        book.put("t", b"150", b"new".to_vec());
        write(&book, &mut disk);
        let whole = |book: &Book| book.scan("t", vec![], vec![]).collect::<Result<Vec<_>>>();
        assert_eq!(whole(&cold(&book)).unwrap().len(), 200);

        for table in ["t", "tree"] {
            for (key, value) in disk.range(table, &[]).unwrap() {
                let mut other = value.clone();
                other.push(1);
                for change in [
                    Change::delete(table, key.clone()),
                    Change::put(table, key.clone(), other),
                ] {
                    disk.apply(&[change]).unwrap();
                    assert!(whole(&cold(&book)).is_err());
                    if table == "t" {
                        assert!(cold(&book).get(table, &key).is_err());
                    }
                }
                let back = Change::put(table, key.clone(), value);
                disk.apply(&[back]).unwrap();
            }
        }
        // A record as it was before its last change is no longer the record.
        disk.apply(&[Change::put("t", old.0.clone(), old.1)])
            .unwrap();
        assert!(cold(&book).get("t", b"150").is_err());
        // One the book never held is not there, whatever the store says.
        disk.apply(&[Change::put("t", b"999".to_vec(), vec![1])])
            .unwrap();
        assert_eq!(cold(&book).get("t", b"999").unwrap(), None);
    }

    #[test]
    fn a_reader_finds_what_a_flush_gave_before_the_store_has_it() {
        let (book, mut disk) = book();
        book.put("t", b"a", vec![1]);
        write(&book, &mut disk);
        book.put("t", b"ab", vec![2]);
        let changes = book.flush().unwrap();
        assert_eq!(book.get("t", b"ab").unwrap(), Some(vec![2]));
        disk.apply(&changes).unwrap();
        assert_eq!(cold(&book).get("t", b"ab").unwrap(), Some(vec![2]));
    }
}
