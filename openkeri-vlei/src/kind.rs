//! The six types of vLEI credential, each with GLEIF's published schema.

use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;

use openkeri::said::Sad;
use openkeri::{Error, Result};
use serde_json::{json, Value};

/// A type of vLEI credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// GLEIF to a qualified vLEI issuer (QVI).
    Qvi,
    /// A QVI to a legal entity.
    LegalEntity,
    /// A legal entity to its QVI: issue this official role to this person.
    OorAuthorization,
    /// A QVI to a person: an official organizational role.
    Oor,
    /// A legal entity to its QVI: issue this engagement role to this person.
    EcrAuthorization,
    /// A QVI, or the legal entity itself, to a person: an engagement context role.
    Ecr,
}

impl Kind {
    pub const ALL: [Kind; 6] = [
        Kind::Qvi,
        Kind::LegalEntity,
        Kind::OorAuthorization,
        Kind::Oor,
        Kind::EcrAuthorization,
        Kind::Ecr,
    ];

    /// The short name, as a policy and the command line write it.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Qvi => "qvi",
            Kind::LegalEntity => "le",
            Kind::OorAuthorization => "oor-auth",
            Kind::Oor => "oor",
            Kind::EcrAuthorization => "ecr-auth",
            Kind::Ecr => "ecr",
        }
    }

    /// The digest of the type's schema.
    pub fn schema(self) -> &'static str {
        match self {
            Kind::Qvi => "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao",
            Kind::LegalEntity => "ENPXp1vQzRF6JwIuS-mp2U8Uf1MoADoP_GqQ62VsDZWY",
            Kind::OorAuthorization => "EKA57bKBKxr_kN7iN5i7lMUxpMG-s19dRcmov1iDxz-E",
            Kind::Oor => "EBNaNu-M9P5cgrnfl2Fvymy4E_jvxxyjb70PRtiANlJy",
            Kind::EcrAuthorization => "EH6ekLjSr8V32WyFbGe1zXjTzFs9PkTYmupJ9H65O14g",
            Kind::Ecr => "EEy9PkikFcANV1l7EHukCeXqrzT1hNZjGlUk7wuMO5jw",
        }
    }

    /// The type whose schema has this digest.
    pub fn of_schema(said: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.schema() == said)
    }

    /// The type's schema, as GLEIF publishes it.
    pub fn published(self) -> &'static Value {
        static HELD: OnceLock<Vec<Value>> = OnceLock::new();
        let held = HELD.get_or_init(|| {
            [
                include_str!("../schemas/qualified-vLEI-issuer-vLEI-credential.json"),
                include_str!("../schemas/legal-entity-vLEI-credential.json"),
                include_str!("../schemas/oor-authorization-vlei-credential.json"),
                include_str!(
                    "../schemas/legal-entity-official-organizational-role-vLEI-credential.json"
                ),
                include_str!("../schemas/ecr-authorization-vlei-credential.json"),
                include_str!(
                    "../schemas/legal-entity-engagement-context-role-vLEI-credential.json"
                ),
            ]
            .map(|text| serde_json::from_str(text).expect("a published schema is JSON"))
            .into()
        });
        &held[self as usize]
    }

    /// The edges a credential of this type may have: the name of its one edge, and the type of the
    /// credential that edge names. A QVI credential has none. An engagement role has either the
    /// edge to its authorization, where a QVI issued it, or the edge to the legal entity's
    /// credential, where the legal entity did.
    pub fn edges(self) -> &'static [(&'static str, Kind)] {
        match self {
            Kind::Qvi => &[],
            Kind::LegalEntity => &[("qvi", Kind::Qvi)],
            Kind::OorAuthorization | Kind::EcrAuthorization => &[("le", Kind::LegalEntity)],
            Kind::Oor => &[("auth", Kind::OorAuthorization)],
            Kind::Ecr => &[("auth", Kind::EcrAuthorization), ("le", Kind::LegalEntity)],
        }
    }

    /// The attribute that holds the role, where the type has one.
    pub fn role_field(self) -> Option<&'static str> {
        match self {
            Kind::Qvi | Kind::LegalEntity => None,
            Kind::OorAuthorization | Kind::Oor => Some("officialRole"),
            Kind::EcrAuthorization | Kind::Ecr => Some("engagementContextRole"),
        }
    }

    /// The clauses the type's rules section must hold, each with its text, from its schema.
    pub(crate) fn clauses(self) -> Vec<(&'static str, &'static str)> {
        let clauses = self.published()["properties"]["r"]["oneOf"][1]["properties"].as_object();
        clauses
            .into_iter()
            .flatten()
            .filter_map(|(name, clause)| {
                let text = clause["properties"]["l"]["const"].as_str()?;
                Some((name.as_str(), text))
            })
            .collect()
    }

    /// The rules section of the type, with the digest the ACDC specification gives it: the one
    /// GLEIF's issuing scripts should state and, as read on 24 December 2026, do not.
    pub fn rules(self) -> Result<Sad> {
        let mut block = Sad::new();
        block.insert("d".into(), json!(""));
        for (name, text) in self.clauses() {
            block.insert(name.into(), json!({ "l": text }));
        }
        openkeri::said::saidify(&block, &["d"])
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Kind {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.name() == name)
            .ok_or_else(|| {
                let names = Self::ALL.map(Kind::name).join(", ");
                Error(format!(
                    "'{name}' is not a type of vLEI credential: {names}"
                ))
            })
    }
}
