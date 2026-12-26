//! One public key of a log as a verification method of a document.

use openkeri::cesr;
use openkeri::keys::{self, Algorithm};
use serde_json::{json, Value};

use crate::{err, KeyFormat, Result};

/// The relative DID URL of a key: `#` and the key as the log has it.
pub(crate) fn id(key: &str) -> String {
    format!("#{key}")
}

/// The verification method for `key`, controlled by `controller`.
pub(crate) fn method(key: &str, controller: &str, format: KeyFormat) -> Result<Value> {
    // A key is held to its code and its size in either form.
    let (algorithm, _) = Algorithm::of_key(key)?;
    let (_, raw) = cesr::decode(key)?;
    Ok(match format {
        KeyFormat::CesrKey => json!({
            "id": id(key),
            "type": "CesrKey",
            "controller": controller,
            "publicKeyCesr": key,
        }),
        KeyFormat::JsonWebKey => json!({
            "id": id(key),
            "type": "JsonWebKey",
            "controller": controller,
            "publicKeyJwk": jwk(key, algorithm, &raw)?,
        }),
    })
}

/// The key as a JSON Web Key. An Ed25519 or Ed448 key is an octet key pair (RFC 8037); a key
/// on a curve is its two coordinates (RFC 7518, and RFC 8812 for secp256k1).
fn jwk(key: &str, algorithm: Algorithm, raw: &[u8]) -> Result<Value> {
    let curve = |crv: &str| -> Result<Value> {
        let (x, y) = keys::point(key)?;
        Ok(json!({
            "kid": key, "kty": "EC", "crv": crv,
            "x": cesr::b64_encode(&x), "y": cesr::b64_encode(&y),
        }))
    };
    let octets =
        |crv: &str| json!({ "kid": key, "kty": "OKP", "crv": crv, "x": cesr::b64_encode(raw) });
    match algorithm {
        Algorithm::Ed25519 => Ok(octets("Ed25519")),
        Algorithm::Ed448 => Ok(octets("Ed448")),
        Algorithm::Secp256k1 => curve("secp256k1"),
        Algorithm::Secp256r1 => curve("P-256"),
        #[allow(unreachable_patterns)]
        other => err(format!(
            "the specification has no JSON Web Key form for an {} key",
            other.name()
        )),
    }
}
