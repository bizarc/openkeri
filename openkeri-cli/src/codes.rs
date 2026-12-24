//! `openkeri witness`: a witness that asks for codes, as the KERI Foundation's witness and
//! openkeri's own (`codes`) do. Its operator admits an identifier; the identifier then gets a
//! secret from the witness, and each event goes with a time-based code of that secret
//! (`openkeri::codes`).
//!
//! The secret is kept in the store sealed to a key of its own, which the keeper made at random
//! and holds as it holds any key. So the passcode guards it, a rotation of the identifier's
//! keys does not touch it, and a new passcode needs nothing done for it.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use openkeri::cesr;
use openkeri::codes::{base32_decode, base32_encode};
use openkeri::event::Message;
use openkeri::http::Request;
use serde_json::{json, Map, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::exchange::{party_pre, signer_for};
use crate::id::resolve;
use crate::keeper::open_with_keys;
use crate::log::bytes_of;
use crate::out::{lines, plain, print};
use crate::party::{self, Session, CODES, SETTING};
use crate::witness::{awaiting, outbox, place};
use crate::{fail, net, Global, Result};

/// The setting that names the keeper's key the secrets are sealed to.
pub const SEALED_TO: &str = "codes";

#[derive(Subcommand)]
pub enum Witness {
    /// Get the secret an identifier's codes come from, from a witness that asks for codes. The
    /// witness's operator must have admitted the identifier first. The secret is kept under
    /// the passcode, and every later command sends that witness a code with each event. A new
    /// secret replaces the one before it.
    Authenticate(Authenticate),
}

#[derive(Args)]
pub struct Authenticate {
    /// The identifier's alias or prefix, or a group's.
    name: String,
    /// The witness: its alias or prefix. Its URL must be known: resolve its introduction first.
    #[arg(long, value_name = "W")]
    witness: String,
    /// Give the witness this secret, in place of one the witness makes: the file's first line,
    /// 32 characters of base32. The members of a group each use the same file, since a witness
    /// keeps one secret for the group. The secret goes to the witness as it is, so use an https
    /// URL.
    #[arg(long, value_name = "F")]
    secret_file: Option<PathBuf>,
    /// Print the secret as an otpauth URL for an authenticator app, and do not keep it here.
    /// Send events with 'receipts gather --code' then.
    #[arg(long)]
    authenticator: bool,
}

pub fn run(command: Witness, global: &Global) -> Result<()> {
    match command {
        Witness::Authenticate(c) => authenticate(c, global),
    }
}

fn place_of(pre: &str, witness: &str) -> String {
    format!("{pre} {witness}")
}

/// The secret kept for an identifier at a witness: base32 text carried as a seed primitive.
pub(crate) fn kept(
    session: &Session,
    pre: &str,
    witness: &str,
) -> Result<Option<Zeroizing<String>>> {
    let Some(cipher) = session.get(CODES, &place_of(pre, witness))? else {
        return Ok(None);
    };
    text_in(&unseal(session, &String::from_utf8_lossy(&cipher))?).map(Some)
}

/// Opens a secret a witness sealed to a key in use of `pre`.
fn open(session: &Session, pre: &str, cipher: &str) -> Result<Zeroizing<String>> {
    text_in(&decrypted(session, pre, cipher)?)
}

/// The base32 text a seed primitive carries.
fn text_in(seed: &str) -> Result<Zeroizing<String>> {
    let raw = Zeroizing::new(cesr::decode_as("A", seed)?);
    match std::str::from_utf8(&raw) {
        Ok(text) => Ok(Zeroizing::new(text.to_string())),
        Err(_) => fail("the secret is not text"),
    }
}

/// The seed or salt in a cipher sealed to a key in use of `pre`.
fn decrypted(session: &Session, pre: &str, cipher: &str) -> Result<Zeroizing<String>> {
    let opened = session.call(
        "party.keeper.decrypt",
        json!({ "pre": pre, "cipher": cipher }),
    )?;
    Ok(Zeroizing::new(plain(&opened["plain"])))
}

/// Seals a seed or a salt to the key the keeper holds for the secrets of this store, which is
/// made with the first one.
pub(crate) fn seal(session: &mut Session, secret: &str) -> Result<String> {
    let key = match session.get(SETTING, SEALED_TO)? {
        Some(key) => String::from_utf8_lossy(&key).into_owned(),
        None => {
            // At random, so that it is no key an alias gives.
            let made = session.call(
                "party.keeper.incept",
                json!({ "count": 1, "next_count": 0, "transferable": false, "random": true }),
            )?;
            let key = plain(&made["keys"][0]);
            session.put(SETTING, SEALED_TO, &key);
            key
        }
    };
    let sealed = party::call("cipher.encrypt", json!({ "key": key, "secret": secret }))?;
    Ok(plain(&sealed["cipher"]))
}

/// Opens what [`seal`] sealed.
pub(crate) fn unseal(session: &Session, cipher: &str) -> Result<Zeroizing<String>> {
    let Some(key) = session.get(SETTING, SEALED_TO)? else {
        return fail("the store names no key that opens the secrets it keeps");
    };
    decrypted(session, &String::from_utf8_lossy(&key), cipher)
}

/// The `Authorization` header to send a witness with an event of `pre`: the code typed for this
/// command, or one made from the secret kept. None where there is neither, or where the
/// command did not open the keeper.
pub fn authorization(session: &Session, pre: &str, witness: &str) -> Result<Option<String>> {
    let now = openkeri_net::now();
    if let Some(code) = session.codes.get(witness) {
        return Ok(Some(format!("{code}#{now}")));
    }
    if !session.keys {
        return Ok(None);
    }
    let Some(secret) = kept(session, pre, witness)? else {
        return Ok(None);
    };
    let made = party::call(
        "codes.authorization",
        json!({ "secret": secret.as_str(), "dt": now }),
    )?;
    Ok(made["authorization"].as_str().map(str::to_string))
}

/// Whether a secret is kept that this command cannot use, since it did not open the keeper.
pub fn shut(session: &Session, pre: &str, witness: &str) -> Result<bool> {
    Ok(!session.keys && session.get(CODES, &place_of(pre, witness))?.is_some())
}

/// Codes typed on the command line, each `W=123456`, by the witness's prefix.
pub fn typed(session: &mut Session, given: &[String]) -> Result<()> {
    for one in given {
        let Some((witness, code)) = one.rsplit_once('=') else {
            return fail("'--code' takes a witness and its code, as W=123456");
        };
        let code = code.trim();
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return fail("a witness's code is six digits, as W=123456");
        }
        let witness = resolve(session.file(), witness)?;
        session.codes.insert(witness, code.to_string());
    }
    Ok(())
}

/// The log to show the witness: as the controller holds it, or, where the inception itself
/// still waits, the inception as it was signed.
fn log_of(session: &Session, pre: &str) -> Result<Vec<u8>> {
    if let Ok(log) = session.call("party.log", json!({ "pre": pre })) {
        let stream = bytes_of(&log["stream"])?;
        if !stream.is_empty() {
            return Ok(stream);
        }
    }
    if let Some(sent) = outbox(session.file(), Some(pre))?
        .iter()
        .find(|s| s.sn == 0)
    {
        return bytes_of(&sent.message);
    }
    match awaiting(session.file(), Some(pre))?
        .iter()
        .find(|a| a["sn"] == 0)
    {
        Some(record) => bytes_of(&record["message"]),
        None => fail(format!("the controller holds no inception of {pre}")),
    }
}

/// Whether the keeper opens what is sealed to one of an inception's keys. The witness seals the
/// secret to those keys, which are out of use once the identifier has rotated.
fn opens(session: &Session, signer: &str, keys: &[String]) -> Result<bool> {
    let salt = party::call("salt.new", json!({}))?;
    for key in keys {
        let sealed = party::call(
            "cipher.encrypt",
            json!({ "key": key, "secret": salt["salt"] }),
        )?;
        let args = json!({ "pre": signer, "cipher": sealed["cipher"] });
        if session.call("party.keeper.decrypt", args).is_ok() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a request to the URL can be read on its way: http to another machine.
fn in_the_open(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', '?']).next().unwrap_or("");
    let name = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => host.rsplit_once(':').map_or(host, |(name, _)| name),
    };
    let local = name == "localhost"
        || name
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    !local
}

fn secret_from(path: &std::path::Path) -> Result<Zeroizing<String>> {
    let text = Zeroizing::new(
        std::fs::read_to_string(path)
            .or_else(|e| fail(format!("could not read {}: {e}", path.display())))?,
    );
    let secret = Zeroizing::new(text.lines().next().unwrap_or("").trim().to_uppercase());
    if secret.len() != 32 || base32_decode(&secret).is_err() || secret.contains('=') {
        return fail(format!(
            "{} does not hold a secret: 32 characters of base32",
            path.display()
        ));
    }
    Ok(secret)
}

fn new_secret() -> Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new([0u8; 20]);
    openkeri::keep::entropy(&mut raw[..])?;
    Ok(Zeroizing::new(base32_encode(&raw[..])))
}

/// `POST /aids` as keripy's client sends it: a form with the log in `kel`, a delegator's in
/// `delkel`, and the controller's own secret in `secret`.
fn request(fields: &[(&str, &[u8])], witness: &str) -> Result<Request> {
    let salt = party::call("salt.new", json!({}))?;
    let boundary = format!("openkeri{}", plain(&salt["salt"]));
    // Room for all of it, so that no part of a secret is left where the body was before.
    let room = fields
        .iter()
        .map(|(name, value)| name.len() + value.len() + 256);
    let mut body = Vec::with_capacity(room.sum::<usize>() + 256);
    for (name, value) in fields {
        body.extend(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n")
                .into_bytes(),
        );
        body.extend_from_slice(value);
        body.extend_from_slice(b"\r\n");
    }
    body.extend(format!("--{boundary}--\r\n").into_bytes());
    Ok(Request {
        method: "POST".into(),
        path: "/aids".into(),
        headers: vec![
            (
                "Content-Type".into(),
                format!("multipart/form-data; boundary={boundary}"),
            ),
            ("Content-Length".into(), body.len().to_string()),
            ("CESR-DESTINATION".into(), witness.to_string()),
        ],
        body,
    })
}

/// Keeps a secret, sealed.
pub(crate) fn keep(session: &mut Session, pre: &str, witness: &str, secret: &str) -> Result<()> {
    let seed = Zeroizing::new(cesr::encode("A", secret.as_bytes())?);
    let cipher = seal(session, &seed)?;
    session.put(CODES, &place_of(pre, witness), &cipher);
    Ok(())
}

fn authenticate(c: Authenticate, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let pre = party_pre(&session, &c.name)?;
    let signer = signer_for(&session, &pre)?;
    let witness = resolve(session.file(), &c.witness)?;
    let Some(url) = place(&session, &witness)? else {
        return fail(format!(
            "no URL is known for '{}': resolve its introduction first",
            c.witness
        ));
    };
    let kel = log_of(&session, &pre)?;
    let messages = Message::parse_bytes(&kel)?;
    let Some(inception) = messages.first().map(|m| &m.event) else {
        return fail(format!("the controller holds no inception of {pre}"));
    };
    let keys: Vec<String> = inception.ked["k"]
        .as_array()
        .into_iter()
        .flatten()
        .map(plain)
        .collect();
    let own = match &c.secret_file {
        Some(path) => Some(secret_from(path)?),
        None if opens(&session, &signer, &keys)? => None,
        // The witness would seal its secret to keys this keeper no longer uses.
        None if in_the_open(&url) => {
            return fail(format!(
                "'{}' has rotated since its inception, and the witness seals its secret to the \
                 inception's keys. A secret made here would go to {url} readable by others on \
                 the way: resolve an https introduction of the witness, or give the secret with \
                 --secret-file to send it all the same",
                c.name
            ))
        }
        None => Some(new_secret()?),
    };
    let delegator_log = match inception.ked.get("di").and_then(Value::as_str) {
        Some(delegator) => session
            .call("party.log", json!({ "pre": delegator }))
            .ok()
            .map(|log| bytes_of(&log["stream"]))
            .transpose()?
            .filter(|stream| !stream.is_empty()),
        None => None,
    };
    let mut fields: Vec<(&str, &[u8])> = vec![("kel", &kel)];
    if let Some(log) = &delegator_log {
        fields.push(("delkel", log));
    }
    if let Some(secret) = &own {
        fields.push(("secret", secret.as_bytes()));
    }
    let mut request = request(&fields, &witness)?;
    let response = net::ask(&url, &request);
    request.body.zeroize();
    let response = response?;
    if response.status != 200 {
        let why = response.reason();
        return fail(match response.status {
            404 => format!("the witness gives out no secrets for codes: {why}"),
            status => format!(
                "the witness refused with {status}: {why}. Its operator must admit {pre} first"
            ),
        });
    }
    let secret = match own {
        Some(secret) => secret,
        None => {
            let body: Value = serde_json::from_slice(&response.body)
                .or_else(|_| fail("the witness's answer is not JSON"))?;
            let sealed = body["totp"].as_str().into_iter().chain(
                body["totps"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str),
            );
            let mut opened = None;
            for cipher in sealed {
                if let Ok(secret) = open(&session, &signer, cipher) {
                    opened = Some(secret);
                    break;
                }
            }
            match opened {
                Some(secret) => secret,
                None => return fail("no key in use opens the secret the witness gave"),
            }
        }
    };
    // What the witness gave must make codes, or later events would fail for it.
    party::call(
        "codes.authorization",
        json!({ "secret": secret.as_str(), "dt": openkeri_net::now() }),
    )?;
    let mut answer = Map::new();
    answer.insert("pre".into(), json!(pre));
    answer.insert("witness".into(), json!(witness));
    answer.insert("kept".into(), json!(!c.authenticator));
    if c.authenticator {
        // One kept before is out of use: the witness has the new one.
        session.remove(CODES, &place_of(&pre, &witness));
        answer.insert(
            "url".into(),
            Value::String(
                [
                    "otpauth://totp/openkeri:",
                    witness.as_str(),
                    "?secret=",
                    secret.as_str(),
                    "&issuer=openkeri",
                ]
                .concat(),
            ),
        );
    } else {
        keep(&mut session, &pre, &witness, &secret)?;
    }
    let waits = outbox(session.file(), Some(&pre))?
        .iter()
        .any(|sent| !sent.done());
    answer.insert(
        "next".into(),
        match (waits, c.authenticator) {
            (false, _) => Value::Null,
            (true, false) => json!(format!("openkeri receipts gather {}", c.name)),
            (true, true) => json!(format!(
                "openkeri receipts gather {} --code {}=<code>",
                c.name, c.witness
            )),
        },
    );
    session.commit()?;
    print(global.json, answer, |a| {
        let mut rows = vec![
            ("identifier", plain(&a["pre"])),
            ("witness", plain(&a["witness"])),
            (
                "secret",
                match a["kept"] == true {
                    true => "kept under the passcode; codes go with each event".into(),
                    false => "not kept here".into(),
                },
            ),
        ];
        if let Some(url) = a.get("url") {
            rows.push(("for the app", plain(url)));
        }
        if !a["next"].is_null() {
            rows.push(("next", plain(&a["next"])));
        }
        lines(&rows)
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::in_the_open;

    #[test]
    fn only_http_to_another_machine_is_in_the_open() {
        for url in [
            "https://witness.example/",
            "http://127.0.0.1:5642/",
            "http://localhost:5642",
            "http://[::1]:5642/",
        ] {
            assert!(!in_the_open(url), "{url}");
        }
        for url in [
            "http://witness.example/",
            "http://10.0.0.7:5642/",
            "http://localhost.example:80/",
            "http://[2001:db8::1]:5642/",
        ] {
            assert!(in_the_open(url), "{url}");
        }
    }
}
