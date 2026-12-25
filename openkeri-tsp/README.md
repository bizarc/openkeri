# openkeri-tsp

Messages of the Trust Spanning Protocol between identifiers: made and opened.

The Trust Spanning Protocol (TSP; Trust over IP, Release 1.0) is a format for a message from
one identifier to another. The sender signs each message, and seals it to the receiver unless
it is meant for anyone. The protocol asks an identifier only for its keys, so any kind of
identifier can use it.

This crate reads two kinds:

- **A KERI identifier**, with every signing key of its log and the log's threshold. The
  protocol's text allows several keys, and its reference implementation, `tsp_sdk`, signs
  with one.
- **A `did:peer:4`**, whose document is in the identifier itself. `tsp_sdk` uses this kind,
  and the protocol's test vectors are written with it.

**This is the first stage: direct messages.** A direct message goes from one identifier
straight to another. Relationships, nested and routed messages, control messages and
transports are not built. See [What this stage does not do](#what-this-stage-does-not-do).

## Use

Two parties with `did:peer:4` identifiers exchange a confidential message:

```rust
use openkeri::keys::Signer;
use openkeri::{cesr, cipher};
use openkeri_tsp::{peer, seal, Message, Receiver, Sender, Suite};

fn main() -> Result<(), openkeri_tsp::Error> {
    // Each party has a signing key and an encryption key. Here both come from one seed.
    let alice_signer = Signer::from_seed(&[1; 32], true);
    let alice_encryption = cipher::public_from_signing_key(&alice_signer.public_key())?;
    let alice_did = peer::long_form(&alice_signer.public_key(), &alice_encryption, "tsp://")?;

    let bob_signer = Signer::from_seed(&[2; 32], true);
    let bob_encryption = cipher::public_from_signing_key(&bob_signer.public_key())?;
    let bob_did = peer::long_form(&bob_signer.public_key(), &bob_encryption, "tsp://")?;
    let bob_private = cipher::private_from_seed(&cesr::encode("A", &[2; 32])?)?;

    // Each resolves the other's long form once. The short form is the identifier from then on.
    let alice = peer::resolve(&alice_did)?;
    let bob = peer::resolve(&bob_did)?;

    // Alice seals a message to Bob. `once` is 32 random bytes, used for this message only.
    let once = [7; 32];
    let signers = [(0, &alice_signer)];
    let sender = Sender { keys: &alice, signers: &signers };
    let message = seal(&sender, &bob, b"hello Bob", 0, Suite::Hpke, &once)?;

    // Bob reads who the message claims to be from, finds that sender's keys, and opens it.
    let received = Message::parse(&message)?;
    assert_eq!(received.sender(), &alice.vid);
    let receiver = Receiver { keys: &bob, private: &bob_private };
    let payload = received.open(&alice, Some(&receiver))?;
    assert_eq!(&payload.application()?[..], b"hello Bob");
    Ok(())
}
```

- `seal` makes a confidential message and `sign` a signed-only one. Both return the message in
  CESR's binary form. `openkeri::cesr::to_text` gives the text form, and `Message::parse_text`
  reads it.
- `Message::parse` takes a message apart and verifies nothing. `Message::open` verifies the
  signatures, opens the cipher and checks the sender named under it.
- `Payload::application` gives the application's bytes. The padding is dropped.
- In real use, draw `once` from the operating system for each message.

## A KERI identifier

The keys of a KERI identifier are the current keys of its log. `keri::keys` takes them from a
key state that openkeri has verified:

```rust
use openkeri::kel::KeyState;
use openkeri::keys::Signer;
use openkeri_tsp::{keri, seal, Keys, Sender, Suite};

/// A message from an identifier with several keys, signed by two of them.
fn from_a_group(
    state: &KeyState,
    first: &Signer,
    third: &Signer,
    to: &Keys,
    once: &[u8; 32],
) -> Result<Vec<u8>, openkeri_tsp::Error> {
    let vid = keri::vid(&state.pre)?;
    let keys = keri::keys(&vid, state)?;
    // Each signer is given with the place of its key in the log's list of keys.
    let signers = [(0, first), (2, third)];
    let sender = Sender { keys: &keys, signers: &signers };
    seal(&sender, to, b"from the group", 0, Suite::Hpke, once)
}
```

A receiver holds the message to the log's threshold: each signature must verify under the key
at its index, and the keys that signed must meet the threshold. After a rotation, give
`keri::keys` the new key state. The text has a receiver read the sender's key state again when
a signature fails.

## What a message is held to

`Message::parse` and `Message::open` refuse a message unless all of this holds. Each rule has
a test in `tests/refusals.rs` or `tests/keri.rs` with a message that breaks that rule alone.

| Part | Rule |
|---|---|
| The whole | It is one message in whole CESR groups, and nothing follows its signature. |
| Primitives | Lead bytes and unused bits are zero. |
| Envelope | It starts with the frame code `-E`, which counts exactly the envelope and the payload. Its version field is the protocol's (`YTSP-`), with major version 1. |
| Sender and receiver | Each is a DID or a URN. The sender is present. A confidential message names its receiver. An absent identifier is written `4BAA` and no other way. |
| Payload | It is one HPKE cipher (`4F` family), one sealed box (`4C` family) or one payload group (`-Z`) in the clear. |
| Signature | It is one attachment group (`-C`) holding one indexed signature group (`-K`), with one or more Ed25519 signatures (`B` and the key's index), each for a different key. |
| Signatures | Every one verifies under the sender's key at its index, and together they meet the sender's threshold. |
| Receiver | A confidential message opens only for the receiver it names. A signed-only message that names a receiver is refused by any other receiver. |
| Cipher | An HPKE cipher opens only under the version and the two identifiers of its own envelope. |
| Sender field | Under a cipher, the payload names the sender of the envelope. In the clear, the field is empty or names that sender. |
| Application payload | After the padding field comes one group (`-A`) holding exactly one primitive of bytes. |

## Where the text is silent

The protocol's text leaves these points open. This crate's choices are its own, and another
implementation may choose otherwise:

| Point | This crate |
|---|---|
| How a KERI identifier is written. The text allows a `did:webs` or a URN and names no URN namespace. | `keri::vid` writes `urn:keri:` and the prefix. `keri::aid_of` also reads a `did:webs`, whose last part is the prefix. Nothing of a `did:webs` is fetched: the keys come from the log. |
| Which key of a KERI identifier a message is sealed to. A log has no encryption key. | The X25519 form of the first signing key. |
| A `did:peer:4` with several keys. The method gives them no order and no threshold. | A document is read only with exactly one authentication key and one key agreement key. |
| A signed-only payload whose sender field names someone other than the envelope's sender. | Refused. |
| A DID with a path, a query or a fragment, and a URN with the components RFC 8141 keeps out of the name. | Refused: the text asks for an identifier. |
| The size of a `did:peer:4`. | A long form over 8,192 characters is refused. |

## What this stage does not do

- **Relationships.** The text has an endpoint drop an application message from a sender it has
  no relationship with. This crate does not keep relationships yet, so whether to accept a
  sender is the caller's decision.
- **Other payload types.** A control message, a nested or routed message, a padding message or
  a relationship message is verified and opened, and its type is named in `Payload::kind`.
  `Payload::application` refuses it.
- **ML-DSA-65 signatures and the MLKEM768-X25519 key encapsulation.** The text requires both
  of an implementation. An identifier with such a key is refused, and so is a message signed
  with one.
- **More than 64 signing keys.** The text gives an Ed25519 signature one character for the
  index of its key, so only the first 64 keys of an identifier can sign.
- **Transports.** A message is bytes. Carrying them is the caller's.
- **Resolving a `did:webs` or any identifier over a network.**

## Results

[`RESULTS.md`](RESULTS.md) has what was tested and what the tests do not show: the protocol's
own test vectors, an exchange with `tsp_sdk` in CI, the refusal tests, generated inputs and a
fuzz target.

## License

Apache-2.0.
