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
        KeyFormat::Multikey => json!({
            "id": id(key),
            "type": "Multikey",
            "controller": controller,
            "publicKeyMultibase": multibase(algorithm, &raw)?,
        }),
        KeyFormat::Ed25519VerificationKey2020 => {
            if algorithm != Algorithm::Ed25519 {
                return err(format!(
                    "the key {key} is an {} key, and Ed25519VerificationKey2020 is the form of \
                     an Ed25519 key alone",
                    algorithm.name()
                ));
            }
            json!({
                "id": id(key),
                "type": "Ed25519VerificationKey2020",
                "controller": controller,
                "publicKeyMultibase": multibase(algorithm, &raw)?,
            })
        }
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

/// The key as a Multibase value: the multicodec header of the algorithm as a varint, the key
/// (compressed, for a key on a curve), and the whole in base-58-btc after the header `z`.
/// Controlled Identifiers 1.0 gives the header of an Ed25519 key (`0xed01`) and of a P-256 key
/// (`0x8024`). The multicodec table gives the codes of a secp256k1 key (`0xe7`) and of an
/// Ed448 key (`0x1203`), which are the headers `0xe701` and `0x8324`.
fn multibase(algorithm: Algorithm, raw: &[u8]) -> Result<String> {
    let (header, size): ([u8; 2], usize) = match algorithm {
        Algorithm::Ed25519 => ([0xed, 0x01], 32),
        Algorithm::Secp256r1 => ([0x80, 0x24], 33),
        Algorithm::Secp256k1 => ([0xe7, 0x01], 33),
        Algorithm::Ed448 => ([0x83, 0x24], 57),
        #[allow(unreachable_patterns)]
        other => {
            return err(format!(
                "no multicodec header is known here for an {} key",
                other.name()
            ))
        }
    };
    if raw.len() != size {
        return err(format!(
            "an {} key of {} bytes is not the {size} its multicodec form has",
            algorithm.name(),
            raw.len()
        ));
    }
    Ok(format!("z{}", base58([&header[..], raw].concat())))
}

/// Bytes in base-58-btc: the number they are, in the Bitcoin alphabet, with a `1` for each
/// leading zero byte.
fn base58(bytes: Vec<u8>) -> String {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
    // The digits, least significant first.
    let mut digits: Vec<u8> = Vec::new();
    for byte in &bytes[zeros..] {
        let mut carry = u32::from(*byte);
        for digit in digits.iter_mut() {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut text = "1".repeat(zeros);
    text.extend(
        digits
            .iter()
            .rev()
            .map(|digit| ALPHABET[*digit as usize] as char),
    );
    text
}
