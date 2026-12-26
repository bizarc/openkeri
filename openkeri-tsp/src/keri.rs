//! A KERI identifier as a party to the protocol: its keys are the current keys of its log,
//! in the log's order, under the log's threshold.
//!
//! The text names a KERI identifier as one kind of identifier, with several signing keys and
//! weighted thresholds, and leaves two points open. Both answers here are **this crate's own**,
//! and another implementation may choose otherwise:
//!
//! - **How the identifier is written.** The text has it written as a `did:webs` or as a URN,
//!   and names no URN namespace. [`vid`] writes `urn:keri:` and the prefix. [`aid_of`] reads
//!   that form and a `did:webs`, whose last part is the prefix. Nothing of a `did:webs` is
//!   fetched: the keys come from the log the caller holds, which is what that method verifies
//!   its document against.
//! - **Which key a message is sealed to.** The text gives an identifier one encryption key and
//!   a log has none. [`keys`] takes the X25519 form of the first signing key, when that key is
//!   Ed25519: the conversion openkeri already uses for its own ciphers
//!   (`openkeri::cipher::public_from_signing_key`).
//!
//! A rotation changes both keys. The text has a receiver read the sender's key state again
//! when a signature fails, so a caller gives [`keys`] the state its log has reached.

use openkeri::kel::KeyState;
use openkeri::{cesr, cipher};

use crate::{err, Keys, Result, Vid};

const URN: &str = "urn:keri:";
const WEBS: &str = "did:webs:";

/// The identifier of a KERI prefix as a URN: `urn:keri:` and the prefix.
pub fn vid(prefix: &str) -> Result<Vid> {
    cesr::decode(prefix)?;
    Vid::new(&format!("{URN}{prefix}"))
}

/// The KERI prefix an identifier names: what follows `urn:keri:`, or the last part of a
/// `did:webs`.
pub fn aid_of(vid: &Vid) -> Result<&str> {
    let text = vid.as_str();
    let prefix = match (text.strip_prefix(URN), text.strip_prefix(WEBS)) {
        (Some(prefix), _) => prefix,
        (_, Some(rest)) => match rest.rsplit_once(':') {
            Some((_host, prefix)) => prefix,
            None => return err("a did:webs is a host and a KERI prefix"),
        },
        _ => return err(format!("{vid} is not a KERI identifier")),
    };
    cesr::decode(prefix)?;
    Ok(prefix)
}

/// The keys of a KERI identifier at a state of its log. The state is the caller's: it comes
/// from a log that openkeri has verified.
pub fn keys(vid: &Vid, state: &KeyState) -> Result<Keys> {
    if aid_of(vid)? != state.pre {
        return err(format!("{vid} is not the identifier of this key state"));
    }
    // The experiment of the module `pq` is for did:peer:4 alone.
    #[cfg(all(openkeri_unstable, feature = "pq"))]
    for key in &state.keys {
        if openkeri::keys::Algorithm::of_key(key)?.0 == openkeri::keys::Algorithm::MlDsa65 {
            return err(format!(
                "{vid} has an ML-DSA-65 key, and the log of a KERI identifier publishes no key of the hybrid KEM"
            ));
        }
    }
    let mut keys = Keys {
        vid: vid.clone(),
        signing: state.keys.clone(),
        threshold: state.threshold.clone(),
        encryption: None,
    };
    // An abandoned identifier has no key, and is refused here with the keys this stage cannot use.
    keys.check()?;
    keys.encryption = Some(cipher::public_from_signing_key(&keys.signing[0])?);
    Ok(keys)
}
