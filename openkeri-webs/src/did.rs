//! A `did:webs` identifier as text, and the two URLs it stands for.
//!
//! ```text
//! did:webs:example.com%3a3000:users:alice:EKYGGh-FtAphGmSZbsuBs_t4qpsjYJ2ZqvMKluq9OxmP
//!          host       port    path        the KERI identifier (AID)
//! ```
//!
//! [`Did::parse`] holds a text to the grammar of the specification and to the rules it names
//! for a host name. Nothing is put right: a text that is not a `did:webs` is refused.

use std::fmt;

use openkeri::cesr;

use crate::resolve::Fault;
use crate::{err, Result};

const WEBS: &str = "did:webs:";
const WEB: &str = "did:web:";

/// A `did:webs` identifier. It keeps the text it was read from, so `%3A` and `%3a` are each
/// written back as they came.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Did {
    text: String,
    host: String,
    port: Option<u16>,
    path: Vec<String>,
    aid: String,
}

impl Did {
    /// Reads a `did:webs` with no query and no fragment.
    pub fn parse(text: &str) -> Result<Self> {
        let Some(rest) = text.strip_prefix(WEBS) else {
            return err("a did:webs starts with 'did:webs:', in lower case");
        };
        let mut parts: Vec<&str> = rest.split(':').collect();
        if parts.len() < 2 {
            return err("a did:webs is a host and a KERI identifier, with ':' between them");
        }
        let aid = parts.pop().expect("two parts or more");
        check_aid(aid)?;
        let (host, port) = match split_port(parts[0]) {
            Some((host, port)) => (host, Some(read_port(port)?)),
            None => (parts[0], None),
        };
        check_host(host)?;
        let path = &parts[1..];
        for segment in path {
            let allowed = |c: char| c.is_ascii_alphanumeric() || "-_~.".contains(c);
            if segment.is_empty() || !segment.chars().all(allowed) {
                return err(format!(
                    "'{segment}' is not a path segment: one or more letters, digits, '-', '_', '~' and '.'"
                ));
            }
        }
        Ok(Self {
            text: text.into(),
            host: host.into(),
            port,
            path: path.iter().map(|s| s.to_string()).collect(),
            aid: aid.into(),
        })
    }

    /// The identifier for a host, a port, path segments and a KERI identifier. The colon before
    /// a port is written `%3A`.
    pub fn new(host: &str, port: Option<u16>, path: &[&str], aid: &str) -> Result<Self> {
        let mut text = format!("{WEBS}{host}");
        if let Some(port) = port {
            text.push_str(&format!("%3A{port}"));
        }
        for segment in path {
            text.push(':');
            text.push_str(segment);
        }
        text.push(':');
        text.push_str(aid);
        Self::parse(&text)
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> Option<u16> {
        self.port
    }

    pub fn path(&self) -> &[String] {
        &self.path
    }

    /// The KERI identifier: the last part.
    pub fn aid(&self) -> &str {
        &self.aid
    }

    /// The identifier as text.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The `did:web` with the same host, port, path and KERI identifier.
    pub fn web(&self) -> String {
        format!("{WEB}{}", &self.text[WEBS.len()..])
    }

    /// `did:keri:` and the KERI identifier.
    pub fn keri(&self) -> String {
        format!("did:keri:{}", self.aid)
    }

    /// Whether `other` is a `did:webs` or a `did:web` text with the same KERI identifier as
    /// its last part, and is well formed after its method name.
    pub fn same_aid(&self, other: &str) -> bool {
        let as_webs = match other.strip_prefix(WEB) {
            Some(rest) => format!("{WEBS}{rest}"),
            None => other.to_string(),
        };
        matches!(Did::parse(&as_webs), Ok(did) if did.aid == self.aid)
    }

    fn base(&self) -> String {
        let mut url = format!("https://{}", self.host);
        if let Some(port) = self.port {
            url.push_str(&format!(":{port}"));
        }
        for segment in &self.path {
            url.push('/');
            url.push_str(segment);
        }
        url.push('/');
        url.push_str(&self.aid);
        url
    }

    /// The URL of the DID document: `https://`, the host and port, the path with `/` for each
    /// `:`, and `/did.json`.
    pub fn document_url(&self) -> String {
        format!("{}/did.json", self.base())
    }

    /// The identifier whose DID document is at `url`: the inverse of [`Did::document_url`].
    /// The URL is `https://`, a host with or without a port, a path whose last segment is a
    /// KERI identifier, and `/did.json`, with no query and no fragment.
    ///
    /// The colon before a port is written `%3A` in the identifier. An identifier that was
    /// designated with `%3a` is another text, and is not the one this gives.
    pub fn of_document_url(url: &str) -> Result<Self> {
        let not = || {
            err(format!(
                "'{url}' is not the URL of the document of a did:webs"
            ))
        };
        let Some(rest) = url.strip_prefix("https://") else {
            return not();
        };
        let Some(rest) = rest.strip_suffix("/did.json") else {
            return not();
        };
        if rest.contains(['?', '#', '@']) {
            return not();
        }
        let mut segments = rest.split('/');
        let authority = segments.next().unwrap_or("");
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => match port.parse::<u16>() {
                Ok(port) => (host, Some(port)),
                Err(_) => return not(),
            },
            None => (authority, None),
        };
        let mut path: Vec<&str> = segments.collect();
        let Some(aid) = path.pop() else {
            return not();
        };
        let did = Self::new(host, port, &path, aid)?;
        // Only the URL that the identifier itself gives is its document's.
        if did.document_url() != url {
            return not();
        }
        Ok(did)
    }

    /// The URL of the KERI event stream: the same with `/keri.cesr`.
    pub fn stream_url(&self) -> String {
        format!("{}/keri.cesr", self.base())
    }
}

impl fmt::Display for Did {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// The form a resolver gives each key of the document in: the `transformKeys` parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyFormat {
    /// `JsonWebKey` with `publicKeyJwk`: what a document has unless another form is asked for.
    #[default]
    JsonWebKey,
    /// `CesrKey` with `publicKeyCesr`: the key as the log has it.
    CesrKey,
    /// `Multikey` with `publicKeyMultibase` (Controlled Identifiers 1.0): the multicodec
    /// header of the algorithm and the key, in base-58-btc after a `z`.
    Multikey,
    /// `Ed25519VerificationKey2020` with `publicKeyMultibase`: the form that `Multikey`
    /// supersedes, for a document whose keys are all Ed25519.
    Ed25519VerificationKey2020,
}

impl KeyFormat {
    pub fn name(self) -> &'static str {
        match self {
            Self::JsonWebKey => "JsonWebKey",
            Self::CesrKey => "CesrKey",
            Self::Multikey => "Multikey",
            Self::Ed25519VerificationKey2020 => "Ed25519VerificationKey2020",
        }
    }

    fn of(name: &str) -> Result<Self> {
        match name {
            "JsonWebKey" => Ok(Self::JsonWebKey),
            "CesrKey" => Ok(Self::CesrKey),
            "Multikey" => Ok(Self::Multikey),
            "Ed25519VerificationKey2020" => Ok(Self::Ed25519VerificationKey2020),
            other => err(format!(
                "transformKeys is 'JsonWebKey', 'CesrKey', 'Multikey' or \
                 'Ed25519VerificationKey2020' here, not '{other}'"
            )),
        }
    }
}

/// A `did:webs` with the parameters a resolver reads: what is asked of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    pub did: Did,
    /// `versionId`: the sequence number of the last key event to use.
    pub version: Option<u128>,
    /// `transformKeys`.
    pub keys: KeyFormat,
}

impl Asked {
    /// Reads a `did:webs`, with or without a query. `versionId` is a sequence number as a key
    /// event writes it in `s`: hexadecimal, in lower case, with no leading zero. A parameter
    /// stated twice, any other parameter, and a fragment are refused.
    pub fn parse(text: &str) -> Result<Self> {
        asked(text).map_err(|(_, error)| error)
    }
}

/// [`Asked::parse`], with the error of DID Resolution that a refusal is.
pub(crate) fn asked(text: &str) -> std::result::Result<Asked, (Fault, crate::Error)> {
    let refuse = |fault: Fault, why: String| Err((fault, crate::Error(why)));
    let end = text.find(['?', '#']).unwrap_or(text.len());
    let (base, rest) = text.split_at(end);
    let did = match Did::parse(base) {
        Ok(did) => did,
        Err(error) if other_method(base) => return Err((Fault::MethodNotSupported, error)),
        Err(error) => return Err((Fault::InvalidDid, error)),
    };
    if rest.contains('#') {
        return refuse(
            Fault::InvalidDidUrl,
            "a did:webs to resolve has no fragment".into(),
        );
    }
    let (mut version, mut keys) = (None, None);
    for pair in rest
        .strip_prefix('?')
        .into_iter()
        .flat_map(|q| q.split('&'))
    {
        let Some((name, value)) = pair.split_once('=') else {
            return refuse(
                Fault::InvalidDidUrl,
                format!("'{pair}' is not a parameter with a value"),
            );
        };
        match name {
            "versionId" if version.is_none() => match read_sn(value) {
                Ok(sn) => version = Some(sn),
                Err(error) => return Err((Fault::InvalidDidUrl, error)),
            },
            "transformKeys" if keys.is_none() => match KeyFormat::of(value) {
                Ok(format) => keys = Some(format),
                Err(error) => return Err((Fault::FeatureNotSupported, error)),
            },
            "versionId" | "transformKeys" => {
                return refuse(
                    Fault::InvalidDidUrl,
                    format!("the parameter {name} is stated twice"),
                )
            }
            other => {
                return refuse(
                    Fault::InvalidDidUrl,
                    format!("the parameter '{other}' is not one a did:webs is resolved with"),
                )
            }
        }
    }
    Ok(Asked {
        did,
        version,
        keys: keys.unwrap_or_default(),
    })
}

/// Whether a text is a DID of a method other than this one: `did:`, a method name of lower-case
/// letters and digits, a colon, and something after it.
fn other_method(text: &str) -> bool {
    let Some((method, rest)) = text
        .strip_prefix("did:")
        .and_then(|rest| rest.split_once(':'))
    else {
        return false;
    };
    let name = !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    name && method != "webs" && !rest.is_empty()
}

/// A sequence number as text: what `versionId` and `nextVersionId` hold.
pub fn sn_text(sn: u128) -> String {
    format!("{sn:x}")
}

fn read_sn(text: &str) -> Result<u128> {
    let digits = !text.is_empty()
        && text.len() <= 32
        && text
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c));
    if !digits || (text.len() > 1 && text.starts_with('0')) {
        return err(format!(
            "versionId '{text}' is not a sequence number: hexadecimal, lower case, no leading zero"
        ));
    }
    u128::from_str_radix(text, 16).map_err(|_| crate::Error("versionId is too large".into()))
}

fn split_port(first: &str) -> Option<(&str, &str)> {
    first.split_once("%3A").or_else(|| first.split_once("%3a"))
}

fn read_port(text: &str) -> Result<u16> {
    let digits = (1..=5).contains(&text.len()) && text.chars().all(|c| c.is_ascii_digit());
    match text.parse::<u16>() {
        Ok(port) if digits => Ok(port),
        _ => err(format!(
            "'{text}' is not a port: one to five digits, at most 65535"
        )),
    }
}

/// A host by the grammar (letters, digits, `-` and `.`) and by the rules for a host name: at
/// most 253 characters, in labels of 1 to 63 that neither start nor end with `-`.
fn check_host(host: &str) -> Result<()> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '.';
    if host.is_empty() || !host.chars().all(allowed) {
        return err(format!(
            "'{host}' is not a host: one or more letters, digits, '-' and '.'"
        ));
    }
    if host.len() > 253 {
        return err("a host name is at most 253 characters");
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return err(format!(
                "'{host}' is not a host name: each label is 1 to 63 characters and neither starts nor ends with '-'"
            ));
        }
    }
    Ok(())
}

/// A KERI identifier as the grammar allows one: a digest of 256 bits (44 characters, code `E`,
/// `F`, `G`, `H` or `I`) or of 512 bits (88 characters, code `0D`, `0E`, `0F` or `0G`).
fn check_aid(aid: &str) -> Result<()> {
    let base64 = |text: &str| {
        text.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    let coded = match aid.len() {
        44 => base64(aid) && ["E", "F", "G", "H", "I"].contains(&&aid[..1]),
        88 => base64(aid) && ["0D", "0E", "0F", "0G"].contains(&&aid[..2]),
        _ => false,
    };
    if !coded || cesr::decode(aid).is_err() {
        return err(format!(
            "'{aid}' is not a KERI identifier a did:webs ends with: a digest of 44 characters (code E, F, G, H or I) or of 88 (code 0D, 0E, 0F or 0G)"
        ));
    }
    Ok(())
}
