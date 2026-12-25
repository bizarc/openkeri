//! Best available data acceptance (BADA): the rule by which a stored record
//! takes an update. A record belongs to the identifier that authorizes it,
//! and an update is accepted only when it is later than the one held, so a
//! replay of an old update changes nothing.
//!
//! An update is authorized in one of two ways, and "later" differs:
//!
//! | authorized by | later means |
//! |---|---|
//! | a seal in the identifier's log | its seal sits later in the log |
//! | a signature | signed under a later establishment event, or under the same one with a later date and time |
//!
//! A record is never deleted. To withdraw one it is nullified: its value
//! goes, and what orders it against the next update stays (read, update,
//! nullify).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

use crate::cesr;
use crate::error::{err, Result};
use crate::routed::Author;
use crate::store::{self, paged, Change, Persist, Reader, Saved, Shared, Store, BATCH};
use crate::tree::Book;

/// What orders one update against another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Basis {
    /// Sealed in the log: the sequence number of the sealing event and the seal's place in it.
    Anchored { sn: u128, place: usize },
    /// Signed: the sequence number of the establishment event whose keys signed (nothing for an
    /// identifier whose key never rotates), and the date and time the signer gave.
    Signed { at: Option<u128>, dt: String },
}

impl Basis {
    /// The basis of an update by this author, dated `dt` by the author's own clock.
    pub fn of(author: &Author, dt: &str) -> Result<Self> {
        cesr::datetime(dt)?;
        Ok(match author.anchored {
            Some((sn, place)) => Basis::Anchored { sn, place },
            None => Basis::Signed {
                at: author.at.as_ref().map(|(sn, _)| *sn),
                dt: dt.into(),
            },
        })
    }

    /// Whether an update on this basis is later than one on `prior`.
    pub fn later_than(&self, prior: &Basis) -> Result<bool> {
        Ok(match (self, prior) {
            (Basis::Anchored { sn, place }, Basis::Anchored { sn: s, place: p }) => {
                (sn, place) > (s, p)
            }
            (Basis::Signed { at, dt }, Basis::Signed { at: a, dt: d }) => {
                at > a || (at == a && cesr::instant(dt)? > cesr::instant(d)?)
            }
            _ => false,
        })
    }
}

/// A stored record: the latest update accepted for it.
#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    /// The value, or nothing where the record was nullified.
    pub value: Option<Value>,
    /// The digest of the update, kept so a replay of it is known for one.
    pub said: String,
    pub basis: Basis,
    /// The update as it arrived, signatures and all, to hand on as proof.
    pub proof: Vec<u8>,
}

/// What came of offering an update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Taken {
    Accepted,
    /// Not later than the record held, for the reason given. The record is unchanged.
    Stale(String),
}

/// Records, each under the identifier that authorizes it and a name that identifier chose.
///
/// Records read through a store ([`Records::open_through`]) are not in memory: each is read
/// when it is asked for, and held to a digest of what was accepted, so each reader here gives
/// an error where the store no longer holds that.
#[derive(Debug, Default)]
pub struct Records {
    held: BTreeMap<(String, String), Record>,
    /// The records accepted since the store was last written. A record is never removed, so
    /// these are all a write needs: what is written costs as much as what changed, however
    /// many records are held (a watcher holds one for each identifier it was ever asked to
    /// follow).
    touched: BTreeSet<(String, String)>,
    /// The records, where they are read through a store.
    book: Option<Book>,
    /// A number that no other records had, which changes with each update accepted.
    revision: u64,
}

/// The last revision given to any records.
static REVISION: AtomicU64 = AtomicU64::new(0);

impl Records {
    pub fn new() -> Self {
        Self::default()
    }

    /// A number that is the same again only while these records are. Its one caller is the
    /// witness's admissions, which need the feature `codes`.
    #[cfg(feature = "codes")]
    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }

    /// The record `by` holds under `name`, nullified or not.
    pub fn record(&self, by: &str, name: &str) -> Result<Option<Cow<'_, Record>>> {
        match &self.book {
            Some(book) => {
                let found = book.get(RECORDS, &store::key(&[by, name]))?;
                found.map(|v| record_of(&v).map(Cow::Owned)).transpose()
            }
            None => {
                let key = (by.to_string(), name.to_string());
                Ok(self.held.get(&key).map(Cow::Borrowed))
            }
        }
    }

    /// The value of a record, or nothing where there is none or it was nullified.
    pub fn value(&self, by: &str, name: &str) -> Result<Option<Value>> {
        Ok(self.record(by, name)?.and_then(|r| r.value.clone()))
    }

    /// Every record of one identifier whose name starts with `prefix`, in the order of their
    /// names. The first that does not read back from the store is given as an error, and ends
    /// them.
    pub fn under<'a>(
        &'a self,
        by: &'a str,
        prefix: &'a str,
    ) -> impl Iterator<Item = Result<(String, Cow<'a, Record>)>> + 'a {
        let held = self
            .held
            .range((by.to_string(), prefix.to_string())..)
            .take_while(move |((b, name), _)| b == by && name.starts_with(prefix))
            .map(|((_, name), record)| Ok((name.clone(), Cow::Borrowed(record))));
        let stored = self.book.iter().flat_map(move |book| {
            book.scan(RECORDS, store::key(&[by, prefix]), Vec::new())
                .map(|found| {
                    let (_, name, record) = stored_record(found?)?;
                    Ok((name, Cow::Owned(record)))
                })
        });
        held.chain(stored)
    }

    /// Every record, with its identifier and name. An error ends them, as it ends
    /// [`Records::under`].
    pub fn all(&self) -> impl Iterator<Item = Result<(String, String, Cow<'_, Record>)>> {
        let held = self
            .held
            .iter()
            .map(|((by, name), record)| Ok((by.clone(), name.clone(), Cow::Borrowed(record))));
        let stored = self.book.iter().flat_map(|book| {
            book.scan(RECORDS, Vec::new(), Vec::new()).map(|found| {
                let (by, name, record) = stored_record(found?)?;
                Ok((by, name, Cow::Owned(record)))
            })
        });
        held.chain(stored)
    }

    /// Offers an update. The caller has already checked its signature or seal; `update.basis`
    /// says which. With no record held it is accepted. Otherwise it is accepted only when it is
    /// later than the record held; the same update again, or an older one, is stale. A value of
    /// nothing nullifies.
    pub fn update(&mut self, by: &str, name: &str, update: Record) -> Result<Taken> {
        if by.is_empty() || name.is_empty() {
            return err("a record has an identifier that authorizes it, and a name");
        }
        // The store keeps the two as one key, with a zero byte between them.
        if by.contains('\0') || name.contains('\0') {
            return err("the name of a record holds no zero byte");
        }
        if let Some(prior) = self.record(by, name)? {
            if prior.said == update.said {
                return Ok(Taken::Stale("this update was taken before".into()));
            }
            if std::mem::discriminant(&prior.basis) != std::mem::discriminant(&update.basis) {
                return Ok(Taken::Stale(
                    "the record held was authorized another way: by a seal and not a signature, or the reverse".into(),
                ));
            }
            if !update.basis.later_than(&prior.basis)? {
                return Ok(Taken::Stale(
                    "the update is not later than the record held".into(),
                ));
            }
        }
        match &self.book {
            Some(book) => book.put(RECORDS, &store::key(&[by, name]), record_bytes(&update)),
            None => {
                let key = (by.to_string(), name.to_string());
                self.touched.insert(key.clone());
                self.held.insert(key, update);
            }
        }
        self.revision = REVISION.fetch_add(1, Ordering::Relaxed) + 1;
        Ok(Taken::Accepted)
    }
}

// ---- the store ----

pub(crate) const RECORDS: &str = "bada.record";
/// The nodes of the book of records that are read through their store.
const NODES: &str = "bada.tree";

/// The stored form of a record: the value, the digest and basis of the update, and the update
/// as it arrived.
fn record_bytes(record: &Record) -> Vec<u8> {
    let fields = serde_json::json!({
        "value": record.value,
        "nullified": record.value.is_none(),
        "said": record.said,
        "basis": basis_fields(&record.basis),
    });
    store::pack(&fields, &record.proof)
}

fn record_of(value: &[u8]) -> Result<Record> {
    let (fields, proof) = store::unpack(value)?;
    let Some(said) = fields["said"].as_str() else {
        return err("a stored record has no digest");
    };
    let nullified = fields["nullified"].as_bool().unwrap_or(false);
    Ok(Record {
        value: (!nullified).then(|| fields["value"].clone()),
        said: said.to_string(),
        basis: basis_of(&fields["basis"])?,
        proof: proof.to_vec(),
    })
}

/// A record from the store, with its identifier and its name.
fn stored_record((key, value): (Vec<u8>, Vec<u8>)) -> Result<(String, String, Record)> {
    match <[String; 2]>::try_from(store::parts(&key)?) {
        Ok([by, name]) => Ok((by, name, record_of(&value)?)),
        Err(_) => err("a record of the store has a key of two parts"),
    }
}

fn basis_fields(basis: &Basis) -> Value {
    match basis {
        Basis::Anchored { sn, place } => {
            serde_json::json!({ "anchored": [format!("{sn:x}"), format!("{place:x}")] })
        }
        Basis::Signed { at, dt } => {
            serde_json::json!({ "signed": [at.map(|n| format!("{n:x}")), dt] })
        }
    }
}

fn basis_of(fields: &Value) -> Result<Basis> {
    let hex = |v: &Value| v.as_str().and_then(|t| u128::from_str_radix(t, 16).ok());
    if let Some([sn, place]) = fields["anchored"].as_array().map(Vec::as_slice) {
        if let (Some(sn), Some(place)) = (hex(sn), hex(place)) {
            if let Ok(place) = usize::try_from(place) {
                return Ok(Basis::Anchored { sn, place });
            }
        }
    }
    if let Some([at, Value::String(dt)]) = fields["signed"].as_array().map(Vec::as_slice) {
        if at.is_null() || hex(at).is_some() {
            return Ok(Basis::Signed {
                at: hex(at),
                dt: dt.clone(),
            });
        }
    }
    err("the basis of a stored record is not in its form")
}

impl Persist for Records {
    /// Each record is one stored record under its identifier and name. Only the records
    /// accepted since the last write are written.
    fn changes(&mut self, _saved: &mut Saved) -> Result<Vec<Change>> {
        if let Some(book) = &self.book {
            return book.flush();
        }
        let mut changes = Vec::new();
        for key in std::mem::take(&mut self.touched) {
            if let Some(record) = self.held.get(&key) {
                let key = store::key(&[&key.0, &key.1]);
                changes.push(Change::put(RECORDS, key, record_bytes(record)));
            }
        }
        Ok(changes)
    }
}

impl Records {
    /// The records a store holds, as they were stored. Nothing is checked again: the caller
    /// checked each update before offering it, and the proof of each is kept beside it. A
    /// holder that can check its records again does so, as `Endpoints::open` does.
    pub fn open(store: &dyn Store) -> Result<Self> {
        let mut records = Self::new();
        for found in Self::stored(store) {
            let (by, name, record) = found?;
            records.held.insert((by, name), record);
        }
        records.revision = REVISION.fetch_add(1, Ordering::Relaxed) + 1;
        Ok(records)
    }

    /// No records, over a store that they are read through: one that holds none of these, or
    /// whose records the caller then checks and offers again.
    pub(crate) fn through(reader: Reader) -> Self {
        Self {
            book: Some(Book::new(reader, NODES)),
            ..Self::new()
        }
    }

    /// The records a store holds, read through it: none stays in memory. Nothing is checked
    /// again but that the store still gives what it gave when the records were opened.
    pub fn open_through<S>(store: &S) -> Result<Self>
    where
        S: Store + Clone + Send + Sync + 'static,
    {
        let mut records = Self::through(Reader::of(store));
        // What the state writes as it opens is what it reads: one handle, for both.
        let store = &Shared::new(store.clone());
        let mut writer = store.clone();
        for found in paged(store, RECORDS) {
            let (key, value) = found?;
            stored_record((key.clone(), value.clone()))?;
            if let Some(book) = &records.book {
                book.put(RECORDS, &key, value);
            }
            records.settle(&mut writer, BATCH)?;
        }
        records.settle(&mut writer, 0)?;
        records.revision = REVISION.fetch_add(1, Ordering::Relaxed) + 1;
        Ok(records)
    }

    /// The records a store holds, one at a time.
    pub(crate) fn stored(
        store: &dyn Store,
    ) -> impl Iterator<Item = Result<(String, String, Record)>> + '_ {
        paged(store, RECORDS).map(|found| stored_record(found?))
    }

    /// Writes what waits for the store, where that is at least so many records.
    pub(crate) fn settle(&self, store: &mut dyn Store, at_least: usize) -> Result<()> {
        match &self.book {
            Some(book) if book.owed() >= at_least => book.settle(store),
            _ => Ok(()),
        }
    }
}
