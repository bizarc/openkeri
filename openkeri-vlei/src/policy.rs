//! What a relying party asks of a vLEI beyond the framework's own rules.

use openkeri::cesr;
use openkeri::Result;

use crate::kind::Kind;

/// A root of trust: GLEIF's root identifier, and the external identifiers it delegates to issue
/// QVI credentials (GLEIF External Delegated AIDs, GEDAs).
///
/// Both are named, since the root delegates other identifiers too: GLEIF's internal one is
/// delegated in the same way and may issue no QVI credential, and no log tells the two apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    pub root: String,
    pub external: Vec<String>,
}

/// How old the state of a registry may be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaxAge {
    pub seconds: u64,
    /// The time now, as KERI writes one (`2026-12-24T10:00:00.000000+00:00`). This crate reads
    /// no clock.
    pub now: String,
}

/// What the rules about an issuer's keys count for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyRules {
    /// A vLEI whose issuers break one is refused.
    #[default]
    Enforced,
    /// A broken one is reported, and does not count against the vLEI.
    Reported,
}

/// What a relying party accepts. [`Policy::new`] accepts every vLEI under the roots given that
/// keeps the framework's rules; each other field narrows that, and `key_rules` alone widens it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// The roots accepted. With none, no vLEI is valid.
    pub roots: Vec<Root>,
    /// The types accepted; every type where not given.
    pub types: Option<Vec<Kind>>,
    /// The roles accepted, compared letter for letter; every role where not given. With this, a
    /// credential that states no role is refused.
    pub roles: Option<Vec<String>>,
    /// The LEIs accepted; every LEI where not given.
    pub leis: Option<Vec<String>>,
    /// The greatest age of each registry's state in the chain. Without it, the age is not
    /// checked, and the verdict says so.
    pub max_age: Option<MaxAge>,
    pub key_rules: KeyRules,
}

impl Policy {
    pub fn new(roots: Vec<Root>) -> Self {
        Self {
            roots,
            types: None,
            roles: None,
            leis: None,
            max_age: None,
            key_rules: KeyRules::default(),
        }
    }
}

impl MaxAge {
    /// Why a state asked for at `asked` is too old, where it is.
    pub(crate) fn exceeded(&self, asked: Option<&str>) -> Result<Option<String>> {
        let now = cesr::instant(&self.now)?;
        let Some(asked) = asked else {
            return Ok(Some(
                "When its registry was last asked for is not known.".into(),
            ));
        };
        let age = now - cesr::instant(asked)?;
        Ok(if age < 0 {
            Some(format!(
                "Its registry was last asked for at {asked}, which is later than the time given as now."
            ))
        } else if age > i128::from(self.seconds) * 1_000_000 {
            Some(format!(
                "Its registry was last asked for at {asked}, more than {} seconds ago.",
                self.seconds
            ))
        } else {
            None
        })
    }
}
