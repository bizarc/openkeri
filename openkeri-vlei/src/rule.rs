//! The rules a vLEI is held to, and what each came to.

use std::fmt;

macro_rules! rules {
    ($($(#[$doc:meta])* $rule:ident, $id:literal, $asks:literal, $source:literal;)*) => {
        /// A rule. [`Rule::asks`] states it, and [`Rule::source`] says where it comes from.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum Rule { $($(#[$doc])* $rule,)* }

        impl Rule {
            /// Every rule, in the order one credential is held to them.
            pub const ALL: &'static [Rule] = &[$(Rule::$rule,)*];

            /// The rule's name, which stays the same between releases.
            pub fn id(self) -> &'static str {
                match self { $(Rule::$rule => $id,)* }
            }

            /// What the rule asks.
            pub fn asks(self) -> &'static str {
                match self { $(Rule::$rule => $asks,)* }
            }

            /// Where the rule comes from. EGF is the vLEI Ecosystem Governance Framework, version
            /// 4.0 of 25 March 2026.
            pub fn source(self) -> &'static str {
                match self { $(Rule::$rule => $source,)* }
            }
        }
    };
}

rules! {
    Type, "type", "The credential's schema is one of the six published vLEI schemas.", "EGF, the schema section of each credential framework";
    Disclosed, "disclosed", "The attributes and the edges are given in full.", "this crate: a digest does not show what it stands for";
    Schema, "schema", "The credential validates against its schema.", "EGF, the schema section of each credential framework";
    Digests, "digests", "The attributes and the rules hold their own digests, and each digest is Blake3-256.", "EGF, Technical Requirements Part 2, 2.4 and 3.4";
    Rules, "rules", "The rules section holds the clauses of the type, with their exact text and nothing else.", "EGF, Technical Requirements Part 2, 3.12, and the texts in the schemas";
    Chain, "chain", "The one edge of the type names a credential that is held and is of the type the edge calls for.", "EGF, the schema section of each credential framework";
    ExternalIssuer, "external-issuer", "The QVI credential is issued by an external identifier of GLEIF that the policy names.", "EGF, QVI framework, 6.1";
    RootDelegation, "root-delegation", "That external identifier is delegated by the root the policy names.", "EGF, GLEIF Identifier Governance Framework, 8.9";
    QviDelegation, "qvi-delegation", "The QVI's identifier is delegated by an external identifier that the policy names under the same root.", "EGF, Technical Requirements Part 1, 6.2";
    Issuer, "issuer", "The issuer is the holder of the credential above.", "EGF, 6.1 of each credential framework, and the edge operator I2I";
    AuthorizationRecipient, "authorization-recipient", "The authorization is issued to the QVI that issued the legal entity's credential.", "EGF, Authorization framework, 6.1 and 10.2";
    Lei, "lei", "The LEI has the form and the check digits of ISO 17442.", "ISO 17442-1, which the schemas name as the format";
    LeiChain, "lei-chain", "The LEI is that of the legal entity's credential above.", "EGF, OOR framework 9.1, ECR framework 9.1, Authorization framework 10";
    GracePeriod, "grace-period", "The grace period of the QVI credential, where stated, is 90 days or more.", "EGF, QVI framework, 10.1";
    Holder, "holder", "The holder is an identifier whose keys can rotate.", "EGF, Technical Requirements Part 1, 4.1.2, and Part 2, 3.1";
    Named, "named", "The person's name and the role are not blank.", "EGF, OOR framework 9.1, ECR framework 9.1, Authorization framework 10";
    AuthorizedHolder, "authorized-holder", "The holder is the person's identifier in the authorization.", "EGF, Authorization framework, 6.3 and 10";
    AuthorizedName, "authorized-name", "The person's name is the one in the authorization.", "EGF, Authorization framework, 6.3 and 10";
    AuthorizedRole, "authorized-role", "The role is the one in the authorization.", "EGF, Authorization framework, 6.3 and 10";
    NotRevoked, "not-revoked", "The issuer has not revoked the credential.", "EGF, QVI framework, 9.3";
    Verifies, "verifies", "The credential verifies: its issuer's log, its registry, its schema and its edges.", "the KERI and ACDC specifications, as openkeri checks them";
    AcceptedType, "accepted-type", "The credential is of a type the policy accepts.", "the caller's policy";
    AcceptedRole, "accepted-role", "The role is one the policy accepts.", "the caller's policy";
    AcceptedLei, "accepted-lei", "The LEI is one the policy accepts.", "the caller's policy";
    StateAge, "state-age", "The credential's registry was asked for its state no longer ago than the policy allows.", "the caller's policy";
    GleifKeys, "gleif-keys", "The root and the external identifier are held by several keys, and no one key can sign alone.", "EGF, Technical Requirements Part 1, 5.2, 5.4 and 5.5";
    GleifWitnesses, "gleif-witnesses", "The root and the external identifier have 5 witnesses or more, and a sufficient threshold.", "EGF, Technical Requirements Part 1, 5.3 to 5.5";
    QviKeys, "qvi-keys", "The QVI's identifier is held by 3 keys or more, and no one key can sign alone.", "EGF, Technical Requirements Part 1, 6.2";
    QviWitnesses, "qvi-witnesses", "The QVI's identifier has a ledger registrar, or 5 witnesses or more and a sufficient threshold.", "EGF, Technical Requirements Part 1, 6.3";
    QviDelegates, "qvi-delegates", "The QVI's identifier states that it does not delegate.", "EGF, Technical Requirements Part 1, 6.6";
    LegalEntityKeys, "le-keys", "Where the legal entity's identifier has several keys, no one key can sign alone.", "EGF, Legal Entity framework, 6.4";
    SigningKeys, "signing-keys", "The issuer's keys are Ed25519 keys.", "EGF, Technical Requirements Part 2, 2.1";
}

impl Rule {
    /// Whether the rule is about how an issuer keeps its keys, which a policy may ask to have
    /// reported only ([`crate::KeyRules`]).
    pub fn is_key_rule(self) -> bool {
        matches!(
            self,
            Rule::GleifKeys
                | Rule::GleifWitnesses
                | Rule::QviKeys
                | Rule::QviWitnesses
                | Rule::QviDelegates
                | Rule::LegalEntityKeys
                | Rule::SigningKeys
        )
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

/// What a rule came to for one credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Held,
    /// It does not hold, or nothing shows that it does.
    Failed,
    /// It does not hold, and the policy asks only to be told.
    Reported,
    /// It was not decided, since another rule failed first.
    NotReached,
}

impl Outcome {
    pub fn name(self) -> &'static str {
        match self {
            Outcome::Held => "held",
            Outcome::Failed => "failed",
            Outcome::Reported => "reported",
            Outcome::NotReached => "not reached",
        }
    }
}

/// One rule, held against one credential of the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub rule: Rule,
    /// The digest of the credential.
    pub credential: String,
    pub outcome: Outcome,
    /// Why, where the rule did not hold. It never holds a person's name.
    pub detail: String,
}
