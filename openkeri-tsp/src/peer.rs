//! `did:peer:4`: an identifier that holds its own document, so it resolves with no network.
//!
//! The long form is `did:peer:4`, a hash, a colon and the document: the JSON of a DID document
//! behind the multicodec prefix for JSON, in base58. The hash is the SHA2-256 of that encoded
//! document as a multihash, in base58, and the short form is the long form without the
//! document. Two parties exchange the long form once; the short form is the identifier in
//! every envelope after that. (Decentralized Identity Foundation, did:peer method, numalgo 4.)
//!
//! [`resolve`] reads a long form, and refuses it unless the document is the one its hash
//! names. [`long_form`] writes one, with the document laid out as the protocol's reference
//! implementation lays it out, so that the same keys give the same identifier in both.
//!
//! # This crate's own
//!
//! The method gives no order to several keys and no number of signatures, and the protocol
//! leaves both to the method. So a document is read only when it has exactly one
//! authentication key and exactly one key agreement key. A long form over 8,192 characters is
//! refused before it is decoded.

use openkeri::threshold::Threshold;
use openkeri::{cesr, cipher, digest};
use serde_json::{json, Value};

use crate::{err, Keys, Result, Vid};

const PREFIX: &str = "did:peer:4";
/// The multicodec prefix of JSON (0x0200) and the multihash prefix of SHA2-256 (0x12, 32 bytes).
const JSON: [u8; 2] = [0x80, 0x04];
const SHA2_256: [u8; 2] = [0x12, 0x20];
/// The multicodec prefixes of an Ed25519 and of an X25519 public key.
const ED25519: [u8; 2] = [0xed, 0x01];
const X25519: [u8; 2] = [0xec, 0x01];
const LONGEST: usize = 8192;

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Bytes in base58 with the Bitcoin alphabet, behind the multibase letter `z`.
fn base58(bytes: &[u8]) -> String {
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    // The digits of the number, least significant first.
    let mut digits: Vec<u8> = Vec::with_capacity(bytes.len() * 138 / 100 + 1);
    for &byte in &bytes[zeros..] {
        let mut carry = byte as u32;
        for digit in digits.iter_mut() {
            carry += (*digit as u32) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut text = String::with_capacity(1 + zeros + digits.len());
    text.push('z');
    text.extend(std::iter::repeat_n('1', zeros));
    text.extend(digits.iter().rev().map(|&d| ALPHABET[d as usize] as char));
    text
}

fn unbase58(text: &str) -> Result<Vec<u8>> {
    let Some(body) = text.strip_prefix('z') else {
        return err("a did:peer value is base58 behind the letter z");
    };
    let zeros = body.bytes().take_while(|&c| c == b'1').count();
    // The bytes of the number, least significant first.
    let mut bytes: Vec<u8> = Vec::with_capacity(body.len());
    for c in body.bytes().skip(zeros) {
        let Some(value) = ALPHABET.iter().position(|&a| a == c) else {
            return err("a did:peer value has a character that is not base58");
        };
        let mut carry = value as u32;
        for byte in bytes.iter_mut() {
            carry += *byte as u32 * 58;
            *byte = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push(carry as u8);
            carry >>= 8;
        }
    }
    bytes.extend(std::iter::repeat_n(0, zeros));
    bytes.reverse();
    Ok(bytes)
}

fn hash(encoded_document: &str) -> Result<String> {
    let sha = cesr::decode_as("I", &digest::digest("I", encoded_document.as_bytes())?)?;
    Ok(base58(&[&SHA2_256[..], &sha].concat()))
}

/// The long form of a `did:peer:4` whose document names one Ed25519 signing key (`D...` or
/// `B...`), one X25519 encryption key (`C...`) and one service of type `tsp` at `endpoint`.
/// In a build with the experiment of the module `pq`, either key may be of the post-quantum
/// kind: an ML-DSA-65 key (`2AAE...` or `2AAD...`), a key of the hybrid KEM.
pub fn long_form(signing: &str, encryption: &str, endpoint: &str) -> Result<String> {
    let sign = signing_multikey(signing)?;
    let encrypt = encryption_multikey(encryption)?;
    let document = json!({
        "@context": "https://www.w3.org/ns/did/v1",
        "verificationMethod": [
            {
                "id": "#key-1",
                "type": "Multikey",
                "publicKeyMultibase": base58(&sign),
            },
            {
                "id": "#key-2",
                "type": "Multikey",
                "publicKeyMultibase": base58(&encrypt),
            },
        ],
        "authentication": ["#key-1"],
        "keyAgreement": ["#key-2"],
        "service": [{"id": "#tsp", "type": "tsp", "serviceEndpoint": {"uri": endpoint}}],
    });
    of_document(&document)
}

/// The long form of a `did:peer:4` around any document. [`resolve`] reads it back only when
/// the document is one this crate reads.
pub fn of_document(document: &Value) -> Result<String> {
    let encoded = base58(&[&JSON[..], document.to_string().as_bytes()].concat());
    Ok(format!("{PREFIX}{}:{encoded}", hash(&encoded)?))
}

/// The short form of a `did:peer:4` in either form: the identifier a message names.
pub fn short_form(did: &str) -> Result<Vid> {
    let Some(rest) = did.strip_prefix(PREFIX) else {
        return err("the identifier is not a did:peer:4");
    };
    let hash = rest.split_once(':').map_or(rest, |(hash, _)| hash);
    Vid::new(&format!("{PREFIX}{hash}"))
}

/// The keys of the one method a relationship names: `relationship` holds references to
/// `verificationMethod` entries or whole methods.
fn method<'a>(document: &'a Value, relationship: &str) -> Result<&'a str> {
    let methods = document["verificationMethod"].as_array();
    let Some([entry]) = document[relationship].as_array().map(Vec::as_slice) else {
        return err(format!(
            "a did:peer:4 is read with exactly one {relationship} key"
        ));
    };
    let found = match entry {
        Value::String(id) => methods
            .and_then(|all| all.iter().find(|m| m["id"].as_str() == Some(id)))
            .ok_or_else(|| {
                crate::Error(format!(
                    "{relationship} names '{id}', which the document does not have"
                ))
            })?,
        whole => whole,
    };
    match (found["type"].as_str(), found["publicKeyMultibase"].as_str()) {
        (Some("Multikey"), Some(key)) => Ok(key),
        _ => err(format!("the {relationship} key is not a Multikey")),
    }
}

/// A signing key as the bytes of a Multikey: its multicodec prefix and the key.
fn signing_multikey(signing: &str) -> Result<Vec<u8>> {
    let (code, key) = cesr::decode(signing)?;
    match code {
        "D" | "B" => Ok([&ED25519[..], &key].concat()),
        #[cfg(all(openkeri_unstable, feature = "pq"))]
        "2AAE" | "2AAD" => Ok([&crate::pq::MULTICODEC_SIGNING[..], &key].concat()),
        _ => err(format!("'{code}' is not {SIGNING_CODES}")),
    }
}

/// An encryption key as the bytes of a Multikey.
fn encryption_multikey(encryption: &str) -> Result<Vec<u8>> {
    #[cfg(all(openkeri_unstable, feature = "pq"))]
    if let Some(key) = crate::pq::public(encryption) {
        return Ok([&crate::pq::MULTICODEC_ENCRYPTION[..], &key].concat());
    }
    let key = cesr::decode_as(cipher::PUBLIC, encryption)?;
    Ok([&X25519[..], &key].concat())
}

#[cfg(not(all(openkeri_unstable, feature = "pq")))]
const SIGNING_CODES: &str = "an Ed25519 public key code";
#[cfg(all(openkeri_unstable, feature = "pq"))]
const SIGNING_CODES: &str = "an Ed25519 public key code or an ML-DSA-65 one";

/// The key of a Multikey behind one prefix, where it has that prefix and `size` bytes.
fn multikey(bytes: &[u8], prefix: &[u8], size: usize) -> Option<Vec<u8>> {
    let key = bytes.strip_prefix(prefix)?;
    (key.len() == size).then(|| key.to_vec())
}

/// The signing key of a document as a primitive.
fn signing_key(document: &Value) -> Result<String> {
    let bytes = unbase58(method(document, "authentication")?)?;
    if let Some(key) = multikey(&bytes, &ED25519, 32) {
        return cesr::encode(cesr::KEY, &key);
    }
    #[cfg(all(openkeri_unstable, feature = "pq"))]
    if let Some(key) = multikey(
        &bytes,
        &crate::pq::MULTICODEC_SIGNING,
        crate::pq::SIGNING_KEY,
    ) {
        return cesr::encode("2AAE", &key);
    }
    err(format!("the key is not {SIGNING_KINDS}"))
}

/// The encryption key of a document, as [`Keys::encryption`] holds one.
fn encryption_key(document: &Value) -> Result<String> {
    let bytes = unbase58(method(document, "keyAgreement")?)?;
    if let Some(key) = multikey(&bytes, &X25519, 32) {
        return cesr::encode(cipher::PUBLIC, &key);
    }
    #[cfg(all(openkeri_unstable, feature = "pq"))]
    if let Some(key) = bytes.strip_prefix(&crate::pq::MULTICODEC_ENCRYPTION) {
        return crate::pq::encryption_key(key);
    }
    err(format!("the key is not {ENCRYPTION_KINDS}"))
}

#[cfg(not(all(openkeri_unstable, feature = "pq")))]
const SIGNING_KINDS: &str = "an Ed25519 key, the only kind this stage reads";
#[cfg(not(all(openkeri_unstable, feature = "pq")))]
const ENCRYPTION_KINDS: &str = "an X25519 key, the only kind this stage reads";
#[cfg(all(openkeri_unstable, feature = "pq"))]
const SIGNING_KINDS: &str = "an Ed25519 key or an ML-DSA-65 key";
#[cfg(all(openkeri_unstable, feature = "pq"))]
const ENCRYPTION_KINDS: &str = "an X25519 key or a key of the hybrid KEM";

/// The keys of a `did:peer:4` in its long form, under its short form as the identifier. The
/// document is checked against the hash in the identifier first.
pub fn resolve(long_form: &str) -> Result<Keys> {
    let document = document(long_form)?;
    let keys = Keys {
        vid: short_form(long_form)?,
        signing: vec![signing_key(&document)?],
        threshold: Threshold::Simple(1),
        encryption: Some(encryption_key(&document)?),
    };
    keys.check()?;
    Ok(keys)
}

/// The transport address of a `did:peer:4` in its long form: the `uri` of its one service
/// of type `tsp`, which is where [`long_form`] and `tsp_sdk` write it. This is the text's
/// resolution of an identifier to a transport address, for this kind of identifier.
///
/// The controller of the identifier wrote the address and nothing vouches for it: it is
/// given as it is written, and whatever sends to it reads it first.
pub fn endpoint(long_form: &str) -> Result<String> {
    let document = document(long_form)?;
    let services = document["service"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let mut found = services
        .iter()
        .filter(|s| s["type"].as_str() == Some("tsp"));
    let (Some(service), None) = (found.next(), found.next()) else {
        return err("a did:peer:4 has its address in exactly one service of type tsp");
    };
    match service["serviceEndpoint"]["uri"].as_str() {
        Some(uri) => Ok(uri.to_string()),
        None => err("the tsp service of the did:peer:4 has no uri"),
    }
}

/// The document of a `did:peer:4` in its long form, checked against the hash in the
/// identifier.
fn document(long_form: &str) -> Result<Value> {
    if long_form.len() > LONGEST {
        return err(format!(
            "a did:peer:4 over {LONGEST} characters is not read"
        ));
    }
    let Some((given, encoded)) = long_form
        .strip_prefix(PREFIX)
        .and_then(|rest| rest.split_once(':'))
    else {
        return err("a did:peer:4 resolves from its long form: the hash, a colon and the document");
    };
    if hash(encoded)? != given {
        return err("the document of the did:peer:4 is not the one its hash names");
    }
    let bytes = unbase58(encoded)?;
    let Some(json) = bytes.strip_prefix(&JSON) else {
        return err("the document of the did:peer:4 is not JSON");
    };
    serde_json::from_slice(json).or_else(|_| err("the document of the did:peer:4 is not JSON"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base58_reads_back_with_its_leading_zeros() {
        for bytes in [
            &b""[..],
            &[0][..],
            &[0, 0, 1][..],
            &[255; 40][..],
            b"hello world",
        ] {
            let text = base58(bytes);
            assert_eq!(unbase58(&text).unwrap(), bytes, "{text}");
        }
        // The Bitcoin alphabet: the known text of known bytes.
        assert_eq!(base58(b"hello world"), "zStV1DL6CwTryKyV");
        assert_eq!(base58(&[0, 0, 0x28, 0x7f, 0xb4, 0xcd]), "z11233QC4");
        assert!(unbase58("StV1DL6CwTryKyV").is_err());
        assert!(unbase58("z0").is_err());
        assert!(unbase58("zl").is_err());
    }

    /// What follows the hash is checked against it first, then read as base58, then as JSON
    /// behind its prefix.
    #[test]
    fn what_the_hash_names_is_base58_and_json() {
        let named = |encoded: &str| format!("{PREFIX}{}:{encoded}", hash(encoded).unwrap());
        let refused = |long: &str| resolve(long).unwrap_err().0;
        assert!(refused(&named("zl0")).contains("not base58"));
        assert!(refused(&named("Qm")).contains("behind the letter z"));
        assert!(refused(&named(&base58(b"{}"))).contains("is not JSON"));
        let behind = |json: &[u8]| named(&base58(&[&JSON[..], json].concat()));
        assert!(refused(&behind(b"{")).contains("is not JSON"));
        assert!(refused(&behind(b"{}")).contains("exactly one authentication key"));
        assert!(refused(&behind(b"[]")).contains("exactly one authentication key"));
        // The hash is of the encoded document, and one changed character is another document.
        let good = behind(b"{}");
        let other = format!("{}3", &good[..good.len() - 1]);
        assert_ne!(good, other);
        assert!(refused(&other).contains("not the one its hash names"));
    }
}
