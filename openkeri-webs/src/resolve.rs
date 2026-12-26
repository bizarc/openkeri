//! Publishing and resolving from bytes: the two files of a `did:webs` made from what its
//! controller holds, and the procedure a resolver follows over the two files it fetched.
//!
//! Nothing here opens a connection. A caller fetches `did.json` and `keri.cesr` from
//! [`Did::document_url`] and [`Did::stream_url`] and gives their bytes.

use serde_json::{json, Value};

use crate::aliases::designated;
use crate::did::{asked, sn_text};
use crate::document::{document, Derived, Held, Metadata};
use crate::stream::{self, Controller, Verified};
use crate::transform::{to_web, to_webs};
use crate::{err, Did, KeyFormat, Result};

/// The two files of a `did:webs`, with the document they were made from.
#[derive(Debug, Clone, PartialEq)]
pub struct Published {
    /// `did.json`: the `did:web` form of the derived document, as JSON text.
    pub did_json: Vec<u8>,
    /// `keri.cesr`: the stream that proves it.
    pub keri_cesr: Vec<u8>,
    /// The `did:webs` document and its metadata.
    pub derived: Derived,
}

/// The two files to publish for `did`, from what its controller holds. The identifier and its
/// `did:web` form must both be designated aliases: in a designated aliases credential the
/// identifier issued and did not revoke.
pub fn publish(did: &Did, controller: &Controller) -> Result<Published> {
    let aliases = designated(
        did.aid(),
        controller.credentials,
        controller.log,
        controller.registries,
    )?;
    let held = Held {
        log: controller.log,
        endpoints: controller.endpoints,
        aliases: &aliases,
        delegator_oobi: controller.delegator_oobi,
    };
    let derived = document(did, &held, None, KeyFormat::JsonWebKey)?;
    let web = to_web(&derived.document)?;
    let mut did_json = serde_json::to_vec_pretty(&web).map_err(|e| crate::Error(e.to_string()))?;
    did_json.push(b'\n');
    Ok(Published {
        did_json,
        keri_cesr: stream::write(did.aid(), controller)?,
        derived,
    })
}

/// Why a resolution failed: one of the error types of DID Resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The text is not a `did:webs` identifier.
    InvalidDid,
    /// The identifier is one, and what follows it is not: a parameter this method does not
    /// have, a parameter stated twice or with a value that cannot be read, or a fragment.
    InvalidDidUrl,
    /// The text is a DID of another method.
    MethodNotSupported,
    /// A value of `transformKeys` that this crate does not build.
    FeatureNotSupported,
    /// A file was not given, or the stream has no event with the `versionId` asked for.
    NotFound,
    /// The files do not prove a document: the stream does not verify, the identifier is not a
    /// designated alias, or `did.json` is not the document the stream gives.
    InvalidDidDocument,
}

impl Fault {
    /// The name of the error in DID Resolution.
    pub fn name(self) -> &'static str {
        match self {
            Self::InvalidDid => "INVALID_DID",
            Self::InvalidDidUrl => "INVALID_DID_URL",
            Self::MethodNotSupported => "METHOD_NOT_SUPPORTED",
            Self::FeatureNotSupported => "FEATURE_NOT_SUPPORTED",
            Self::NotFound => "NOT_FOUND",
            Self::InvalidDidDocument => "INVALID_DID_DOCUMENT",
        }
    }

    /// The URL that is the `type` of the error object.
    pub fn url(self) -> String {
        format!("https://www.w3.org/ns/did#{}", self.name())
    }

    fn title(self) -> &'static str {
        match self {
            Self::InvalidDid => "The text is not a did:webs identifier",
            Self::InvalidDidUrl => "The parameters of the did:webs cannot be read",
            Self::MethodNotSupported => "The DID is of another method than did:webs",
            Self::FeatureNotSupported => "The key format asked for is not built",
            Self::NotFound => "The files or the version asked for were not found",
            Self::InvalidDidDocument => "The files do not prove a DID document",
        }
    }
}

/// The result of a resolution, as DID Resolution defines it.
#[derive(Debug, Clone, PartialEq)]
pub struct Resolution {
    /// The `did:webs` document, where the resolution succeeded.
    pub document: Option<Value>,
    /// Its metadata, where the resolution succeeded.
    pub metadata: Option<Metadata>,
    /// Why it failed, in the terms of DID Resolution and in words.
    pub error: Option<(Fault, String)>,
    /// The `did:webs` that was resolved, where the location of the one asked for redirects to
    /// it. This crate fetches nothing and leaves it empty: a resolver that follows a
    /// redirect sets it.
    pub redirect: Option<String>,
}

/// What a resolver holds of an identifier besides its two files, to find a fork with.
#[derive(Debug, Clone, Copy, Default)]
pub struct Elsewhere<'a> {
    /// The `keri.cesr` of other `did:webs` identifiers with the same KERI identifier, as the
    /// `equivalentId` of the metadata lists them.
    pub streams: &'a [&'a [u8]],
    /// Key state notices of the identifier that the caller's watchers gave, each verified by
    /// the caller as its watcher's.
    pub notices: &'a [openkeri::notice::Notice],
}

impl Resolution {
    /// A resolution that failed before its files could be read, as when one was not fetched:
    /// no document, and the error with these words as its detail.
    pub fn failed(fault: Fault, detail: impl Into<String>) -> Self {
        Self {
            document: None,
            metadata: None,
            error: Some((fault, detail.into())),
            redirect: None,
        }
    }

    /// The failure, where there is one.
    pub fn fault(&self) -> Option<Fault> {
        self.error.as_ref().map(|(fault, _)| *fault)
    }

    /// The result as JSON: `didDocument`, `didResolutionMetadata` and `didDocumentMetadata`. A
    /// failure has no document, no document metadata, and an `error` object with the `type`,
    /// `title` and `detail` of RFC 9457.
    pub fn to_json(&self) -> Value {
        match (&self.document, &self.metadata, &self.error) {
            (Some(document), Some(metadata), None) => {
                let mut resolution = json!({ "contentType": "application/did+json" });
                if let Some(redirect) = &self.redirect {
                    resolution["redirect"] = redirect.as_str().into();
                }
                json!({
                    "didDocument": document,
                    "didResolutionMetadata": resolution,
                    "didDocumentMetadata": metadata.to_json(),
                })
            }
            (_, _, error) => {
                let (fault, detail) = error
                    .clone()
                    .unwrap_or((Fault::InvalidDidDocument, String::new()));
                json!({
                    "didDocument": null,
                    "didResolutionMetadata": {
                        "error": {
                            "type": fault.url(),
                            "title": fault.title(),
                            "detail": detail,
                        },
                    },
                    "didDocumentMetadata": {},
                })
            }
        }
    }
}

/// Resolves a `did:webs` from the two files a caller fetched for it. `asked` is the identifier,
/// alone or with `versionId` and `transformKeys`. A file that could not be fetched is `None`.
///
/// The procedure is the one of the specification's "Read (Resolve)":
///
/// 1. `asked` must be a `did:webs`.
/// 2. Both files must be there.
/// 3. Every message of `keri.cesr` must verify, and no log may have a fork.
/// 4. The identifier and its `did:web` form must be designated aliases.
/// 5. The document is derived from the stream.
/// 6. `did.json` is transformed to its `did:webs` form.
/// 7. The two must be equal.
/// 8. The derived document is returned with its metadata.
///
/// With a `versionId`, steps 3 to 7 are done on the whole stream, so the files are held to
/// each other as they stand now. Then the identifier must have been a designated alias at that
/// event too, and the document returned is the one derived from the events up to it.
pub fn resolve(asked_for: &str, did_json: Option<&[u8]>, keri_cesr: Option<&[u8]>) -> Resolution {
    // Step 1.
    let asked = match asked(asked_for) {
        Ok(asked) => asked,
        Err((fault, error)) => return Resolution::failed(fault, error.to_string()),
    };
    // Step 2.
    let (Some(did_json), Some(keri_cesr)) = (usable(did_json), usable(keri_cesr)) else {
        return Resolution::failed(
            Fault::NotFound,
            "did.json and keri.cesr must both be fetched, and neither may be empty",
        );
    };
    let did = &asked.did;
    let invalid =
        |error: crate::Error| Resolution::failed(Fault::InvalidDidDocument, error.to_string());

    // Step 3.
    let verified = match stream::read(keri_cesr, did.aid(), None) {
        Ok(verified) => verified,
        Err(error) => return invalid(error),
    };
    let fetched: Value = match serde_json::from_slice(did_json) {
        Ok(fetched) => fetched,
        Err(error) => return invalid(crate::Error(format!("did.json is not JSON: {error}"))),
    };
    // Steps 4 and 5. The published document is the one with JSON Web Keys.
    let oobi = delegator_oobi(&fetched);
    let now = match derive(did, &verified, oobi.as_deref(), None, KeyFormat::JsonWebKey) {
        Ok(now) => now,
        Err(error) => return invalid(error),
    };
    // Step 6.
    let transformed = match to_webs(&fetched) {
        Ok(transformed) => transformed,
        Err(error) => return invalid(error),
    };
    if transformed["id"] != did.as_str() {
        return invalid(crate::Error(format!(
            "did.json is the document of {}, not of {did}",
            transformed["id"]
        )));
    }
    // Step 7.
    if transformed != now.document {
        return invalid(crate::Error(format!(
            "did.json is not the document the stream gives: {}",
            difference(&now.document, &transformed)
        )));
    }

    // Step 8, for the version asked for and in the key format asked for.
    let last = now.metadata.version;
    let answer = match asked.version {
        Some(version) if version > last => {
            return Resolution::failed(
                Fault::NotFound,
                format!(
                    "the stream has no event {} of {}: its last is {}",
                    sn_text(version),
                    did.aid(),
                    sn_text(last)
                ),
            )
        }
        Some(version) if version < last => {
            let then = match stream::read(keri_cesr, did.aid(), Some(version)) {
                Ok(then) => then,
                Err(error) => return invalid(error),
            };
            // The document of that event, first with the keys as a document has them.
            if let Err(error) = derive(did, &then, oobi.as_deref(), None, KeyFormat::JsonWebKey) {
                return invalid(error);
            }
            match derive(did, &then, oobi.as_deref(), None, asked.keys) {
                Ok(mut then) => {
                    then.metadata.next_version = Some(version + 1);
                    then
                }
                // Only the form of the keys can have failed.
                Err(error) => return Resolution::failed(Fault::FeatureNotSupported, error.0),
            }
        }
        _ if asked.keys != KeyFormat::JsonWebKey => {
            match derive(did, &verified, oobi.as_deref(), None, asked.keys) {
                Ok(answer) => answer,
                // The same document was derived above with its keys as JSON Web Keys, so only
                // the form asked for can have failed: these keys do not have it.
                Err(error) => return Resolution::failed(Fault::FeatureNotSupported, error.0),
            }
        }
        _ => now,
    };
    Resolution {
        document: Some(answer.document),
        metadata: Some(answer.metadata),
        error: None,
        redirect: None,
    }
}

/// Resolves as [`resolve`] does, and then holds the stream to what the caller holds of the
/// identifier from elsewhere. The specification has a stream that diverges from another stream
/// of the same identifier invalid, and both identifiers with it.
///
/// Each other stream that verifies must agree with this one ([`stream::agree`]); one that
/// does not verify is not a history of the identifier and is passed over. Each notice must be
/// of an event this stream has, or of one after its last ([`stream::watched`]). A fork fails
/// with `INVALID_DID_DOCUMENT`.
pub fn resolve_with(
    asked_for: &str,
    did_json: Option<&[u8]>,
    keri_cesr: Option<&[u8]>,
    elsewhere: &Elsewhere,
) -> Resolution {
    let resolution = resolve(asked_for, did_json, keri_cesr);
    let (Some(keri_cesr), None) = (keri_cesr, &resolution.error) else {
        return resolution;
    };
    let invalid =
        |error: crate::Error| Resolution::failed(Fault::InvalidDidDocument, error.to_string());
    let (did, verified) = match asked(asked_for)
        .map_err(|(_, error)| error)
        .and_then(|asked| Ok((stream::read(keri_cesr, asked.did.aid(), None)?, asked.did)))
    {
        Ok((verified, did)) => (did, verified),
        Err(error) => return invalid(error),
    };
    for other in elsewhere.streams {
        if let Ok(other) = stream::read(other, did.aid(), None) {
            if let Err(error) = stream::agree(did.aid(), &verified, &other) {
                return invalid(error);
            }
        }
    }
    for notice in elsewhere.notices {
        if let Err(error) = stream::watched(&verified, did.aid(), notice) {
            return invalid(error);
        }
    }
    resolution
}

fn usable(file: Option<&[u8]>) -> Option<&[u8]> {
    file.filter(|bytes| !bytes.iter().all(u8::is_ascii_whitespace))
}

/// Steps 4 and 5 over a verified stream.
fn derive(
    did: &Did,
    verified: &Verified,
    delegator_oobi: Option<&str>,
    version: Option<u128>,
    keys: KeyFormat,
) -> Result<Derived> {
    let aliases = designated(
        did.aid(),
        &verified.credentials,
        &verified.log,
        &verified.registries,
    )?;
    for needed in [did.to_string(), did.web()] {
        if !aliases.contains(&needed) {
            return err(format!(
                "{needed} is not in a designated aliases credential of {} that is issued and not revoked",
                did.aid()
            ));
        }
    }
    let held = Held {
        log: &verified.log,
        endpoints: &verified.endpoints,
        aliases: &aliases,
        delegator_oobi,
    };
    document(did, &held, version, keys)
}

/// The introduction to a delegator that a published document states: the one fact of a
/// document that the stream does not give. It is held to the rule for it when the document is
/// derived, and then compared like every other field.
fn delegator_oobi(fetched: &Value) -> Option<String> {
    fetched["service"].as_array()?.iter().find_map(|service| {
        (service["type"] == "DelegatorOOBI")
            .then(|| service["serviceEndpoint"].as_str().map(str::to_string))?
    })
}

/// The first place two documents differ, as a JSON pointer, for the words of an error.
fn difference(derived: &Value, fetched: &Value) -> String {
    fn walk(a: &Value, b: &Value, at: String) -> Option<String> {
        match (a, b) {
            (Value::Object(x), Value::Object(y)) => {
                let (names_x, names_y): (Vec<_>, Vec<_>) = (x.keys().collect(), y.keys().collect());
                if names_x != names_y {
                    return Some(format!("the fields at '{at}' differ"));
                }
                x.iter()
                    .find_map(|(name, value)| walk(value, &y[name], format!("{at}/{name}")))
            }
            (Value::Array(x), Value::Array(y)) => {
                if x.len() != y.len() {
                    return Some(format!("the lists at '{at}' differ in length"));
                }
                x.iter()
                    .zip(y)
                    .enumerate()
                    .find_map(|(i, (x, y))| walk(x, y, format!("{at}/{i}")))
            }
            _ if a == b => None,
            _ => Some(format!("the values at '{at}' differ")),
        }
    }
    walk(derived, fetched, String::new()).unwrap_or_else(|| "they differ".into())
}
