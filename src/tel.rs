//! The issuance and revocation log of credentials (a registry, or TEL). A
//! registry belongs to one issuer and has no backers of its own: each of its
//! events counts only when the issuer's key event log anchors it in a seal,
//! so the registry is exactly as trustworthy as that log.
//!
//! | `t` | event |
//! |---|---|
//! | `vcp` | the registry's inception: its issuer, and a nonce |
//! | `iss` | a credential is issued |
//! | `rev` | a credential is revoked |

use std::collections::BTreeMap;

use serde_json::Value;

use crate::error::{err, Result};
use crate::event::Event;
use crate::kel::Log;
use crate::said::{self, Sad};

fn finish(fields: Vec<(&str, Value)>, labels: &[&str]) -> Result<Event> {
    let sad: Sad = fields
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    Event::from_sad(said::saidify(&sad, labels)?)
}

fn text(s: &str) -> Value {
    Value::String(s.to_string())
}

/// The inception of a registry with no backers. The nonce (an `A...` or `0A...` primitive) makes the registry's identifier unique to it.
pub fn registry_incept(issuer: &str, nonce: &str) -> Result<Event> {
    finish(
        vec![
            ("v", text(&said::version_string("KERI", 0))),
            ("t", text("vcp")),
            ("d", text("")),
            ("i", text("")),
            ("ii", text(issuer)),
            ("s", text("0")),
            ("c", Value::Array(vec![text("NB")])),
            ("bt", text("0")),
            ("b", Value::Array(vec![])),
            ("n", text(nonce)),
        ],
        &["d", "i"],
    )
}

/// The issuance of the credential with this digest in a registry.
pub fn issue(credential: &str, registry: &str, dt: &str) -> Result<Event> {
    finish(
        vec![
            ("v", text(&said::version_string("KERI", 0))),
            ("t", text("iss")),
            ("d", text("")),
            ("i", text(credential)),
            ("s", text("0")),
            ("ri", text(registry)),
            ("dt", text(dt)),
        ],
        &["d"],
    )
}

/// The revocation of a credential; `prior` is the digest of its issuance event.
pub fn revoke(credential: &str, registry: &str, prior: &str, dt: &str) -> Result<Event> {
    finish(
        vec![
            ("v", text(&said::version_string("KERI", 0))),
            ("t", text("rev")),
            ("d", text("")),
            ("i", text(credential)),
            ("s", text("1")),
            ("ri", text(registry)),
            ("p", text(prior)),
            ("dt", text(dt)),
        ],
        &["d"],
    )
}

/// Where a credential stands in its registry. Each number is the sequence number, in the issuer's key event log, of the event that anchors the change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    NotIssued,
    Issued { anchored_at: u128 },
    Revoked { issued_at: u128, revoked_at: u128 },
}

#[derive(Debug, Clone)]
pub struct Registry {
    pub issuer: String,
    pub inception: Event,
    /// Per credential: its issuance, then its revocation, each with its anchor.
    credentials: BTreeMap<String, Vec<(Event, u128)>>,
}

/// The registries a verifier holds, by identifier.
#[derive(Debug, Clone, Default)]
pub struct Registries {
    registries: BTreeMap<String, Registry>,
}

impl Registries {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn registry(&self, id: &str) -> Option<&Registry> {
        self.registries.get(id)
    }

    /// Takes in one registry event, when the issuer's key event log in `log` anchors it. An event already held is accepted again.
    pub fn process(&mut self, event: Event, log: &Log) -> Result<()> {
        let ked = &event.ked;
        let sn = event.sn()?;
        let anchor = |issuer: &str| -> Result<u128> {
            let Some(kel) = log.kel(issuer) else {
                return err(format!(
                    "the key event log of the issuer {issuer} is not held"
                ));
            };
            kel.anchor_of(event.pre(), sn, event.said()).ok_or_else(|| {
                crate::Error(
                    "the issuer's key event log does not anchor this registry event".into(),
                )
            })
        };
        match event.ilk() {
            "vcp" => {
                let issuer = said::text(ked, "ii")?.to_string();
                let backerless = said::texts(ked, "c")?.iter().any(|c| c == "NB")
                    && said::texts(ked, "b")?.is_empty()
                    && said::hex(ked, "bt")? == 0;
                if sn != 0 || event.pre() != event.said() || !backerless {
                    return err("a registry inception is its own digest at sequence number 0, with no backers");
                }
                anchor(&issuer)?;
                match self.registries.get(event.pre()) {
                    Some(held) if held.inception == event => {}
                    Some(_) => return err("another inception of this registry is held"),
                    None => {
                        self.registries.insert(
                            event.pre().to_string(),
                            Registry {
                                issuer,
                                inception: event,
                                credentials: BTreeMap::new(),
                            },
                        );
                    }
                }
                Ok(())
            }
            "iss" | "rev" => {
                let id = said::text(ked, "ri")?;
                let Some(registry) = self.registries.get(id) else {
                    return err(format!("the registry {id} is not held"));
                };
                let at = anchor(&registry.issuer)?;
                let registry = self.registries.get_mut(id).expect("held");
                let history = registry
                    .credentials
                    .entry(event.pre().to_string())
                    .or_default();
                if history.iter().any(|(e, _)| *e == event) {
                    return Ok(());
                }
                match (event.ilk(), history.len()) {
                    ("iss", 0) if sn == 0 => {}
                    ("rev", 1) if sn == 1 && ked.get("p").and_then(Value::as_str) == Some(history[0].0.said()) => {}
                    ("iss", _) => return err("the credential is already issued, or the issuance is not at sequence number 0"),
                    _ => return err("a revocation follows the credential's issuance, names it as prior, and happens once"),
                }
                history.push((event, at));
                Ok(())
            }
            other => err(format!(
                "'{other}' is not a registry event this crate reads"
            )),
        }
    }

    pub fn status(&self, registry: &str, credential: &str) -> Status {
        let history = self
            .registries
            .get(registry)
            .and_then(|r| r.credentials.get(credential));
        match history.map(Vec::as_slice) {
            Some([(_, issued)]) => Status::Issued {
                anchored_at: *issued,
            },
            Some([(_, issued), (_, revoked)]) => Status::Revoked {
                issued_at: *issued,
                revoked_at: *revoked,
            },
            _ => Status::NotIssued,
        }
    }
}
