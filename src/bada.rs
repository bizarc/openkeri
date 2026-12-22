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

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::cesr;
use crate::error::{err, Result};
use crate::routed::Author;
use crate::store::{self, Change, Persist, Saved, Store};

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
#[derive(Debug, Default)]
pub struct Records {
    held: BTreeMap<(String, String), Record>,
    /// The records accepted since the store was last written. A record is never removed, so
    /// these are all a write needs: what is written costs as much as what changed, however
    /// many records are held (a watcher holds one for each identifier it was ever asked to
    /// follow).
    touched: BTreeSet<(String, String)>,
}

impl Records {
    pub fn new() -> Self {
        Self::default()
    }

    /// The record `by` holds under `name`, nullified or not.
    pub fn record(&self, by: &str, name: &str) -> Option<&Record> {
        self.held.get(&(by.to_string(), name.to_string()))
    }

    /// The value of a record, or nothing where there is none or it was nullified.
    pub fn value(&self, by: &str, name: &str) -> Option<&Value> {
        self.record(by, name).and_then(|r| r.value.as_ref())
    }

    /// Every record of one identifier whose name starts with `prefix`.
    pub fn under<'a>(
        &'a self,
        by: &'a str,
        prefix: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a Record)> + 'a {
        self.held
            .iter()
            .filter(move |((b, name), _)| b == by && name.starts_with(prefix))
            .map(|((_, name), record)| (name.as_str(), record))
    }

    /// Every record, with its identifier and name.
    pub fn all(&self) -> impl Iterator<Item = (&str, &str, &Record)> {
        self.held
            .iter()
            .map(|((by, name), record)| (by.as_str(), name.as_str(), record))
    }

    /// Offers an update. The caller has already checked its signature or seal; `update.basis`
    /// says which. With no record held it is accepted. Otherwise it is accepted only when it is
    /// later than the record held; the same update again, or an older one, is stale. A value of
    /// nothing nullifies.
    pub fn update(&mut self, by: &str, name: &str, update: Record) -> Result<Taken> {
        if by.is_empty() || name.is_empty() {
            return err("a record has an identifier that authorizes it, and a name");
        }
        let key = (by.to_string(), name.to_string());
        if let Some(prior) = self.held.get(&key) {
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
        self.touched.insert(key.clone());
        self.held.insert(key, update);
        Ok(Taken::Accepted)
    }
}

// ---- the store ----

pub(crate) const RECORDS: &str = "bada.record";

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
    /// Each record is one stored record under its identifier and name: the value, the digest
    /// and basis of the update, and the update as it arrived. Only the records accepted since
    /// the last write are written.
    fn changes(&mut self, _saved: &mut Saved) -> Result<Vec<Change>> {
        let mut changes = Vec::new();
        for key in std::mem::take(&mut self.touched) {
            let Some(record) = self.held.get(&key) else {
                continue;
            };
            let (by, name) = &key;
            let fields = serde_json::json!({
                "value": record.value,
                "nullified": record.value.is_none(),
                "said": record.said,
                "basis": basis_fields(&record.basis),
            });
            changes.push(Change::put(
                RECORDS,
                store::key(&[by, name]),
                store::pack(&fields, &record.proof),
            ));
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
        for (key, value) in store.range(RECORDS, &[])? {
            let parts = store::parts(&key)?;
            let [by, name] = parts.as_slice() else {
                return err("a record of the store has a key of two parts");
            };
            let (fields, proof) = store::unpack(&value)?;
            let Some(said) = fields["said"].as_str() else {
                return err("a stored record has no digest");
            };
            let nullified = fields["nullified"].as_bool().unwrap_or(false);
            records.held.insert(
                (by.clone(), name.clone()),
                Record {
                    value: (!nullified).then(|| fields["value"].clone()),
                    said: said.to_string(),
                    basis: basis_of(&fields["basis"])?,
                    proof: proof.to_vec(),
                },
            );
        }
        Ok(records)
    }
}
