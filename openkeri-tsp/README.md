# openkeri-tsp

Messages of the Trust Spanning Protocol between identifiers, and the relationships they are
sent in.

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

**Two stages are built: direct messages and relationships.** A direct message goes from one
identifier straight to another. A relationship is formed by an invite and its accept, and an
endpoint takes an application message only from a sender it has a relationship with. Nested
and routed messages and transports are not built. See [What is not built](#what-is-not-built).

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

## Relationships

The text has an endpoint drop an application message from a sender it has no relationship
with. A relationship is a pair of identifiers, one of each endpoint. `Table` keeps an
endpoint's relationships, makes the messages that form and end them, and holds each arriving
message to them:

```rust
use openkeri::keys::Signer;
use openkeri::{cesr, cipher};
use openkeri_tsp::{peer, Event, Memory, Message, Receiver, Sender, Suite, Table};

fn main() -> Result<(), openkeri_tsp::Error> {
    // Alice and Bob, as in the first example, each with a table of relationships.
    let alice_signer = Signer::from_seed(&[1; 32], true);
    let alice_encryption = cipher::public_from_signing_key(&alice_signer.public_key())?;
    let alice_did = peer::long_form(&alice_signer.public_key(), &alice_encryption, "tsp://")?;
    let alice_private = cipher::private_from_seed(&cesr::encode("A", &[1; 32])?)?;
    let alice = peer::resolve(&alice_did)?;
    let bob_signer = Signer::from_seed(&[2; 32], true);
    let bob_encryption = cipher::public_from_signing_key(&bob_signer.public_key())?;
    let bob_did = peer::long_form(&bob_signer.public_key(), &bob_encryption, "tsp://")?;
    let bob_private = cipher::private_from_seed(&cesr::encode("A", &[2; 32])?)?;
    let bob = peer::resolve(&bob_did)?;

    let (alice_signers, bob_signers) = ([(0, &alice_signer)], [(0, &bob_signer)]);
    let from_alice = Sender { keys: &alice, signers: &alice_signers };
    let from_bob = Sender { keys: &bob, signers: &bob_signers };
    let to_alice = Receiver { keys: &alice, private: &alice_private };
    let to_bob = Receiver { keys: &bob, private: &bob_private };
    let mut alices = Table::<Memory>::default();
    let mut bobs = Table::<Memory>::default();

    // Before any invite, Bob's table takes no application message from Alice.
    let early = openkeri_tsp::seal(&from_alice, &bob, b"too early", 0, Suite::Hpke, &[6; 32])?;
    assert!(bobs.receive(&Message::parse(&early)?, &alice, &to_bob).is_err());

    // Alice invites Bob. The nonce is 16 random bytes, used for this invite only.
    let invite = alices.invite(&from_alice, &bob, &[3; 16], 0, Suite::Hpke, &[7; 32])?;
    let event = bobs.receive(&Message::parse(&invite)?, &alice, &to_bob)?;
    assert!(matches!(event, Event::Invited { .. }));

    // Bob accepts, and the relationship stands in both directions.
    let accept = bobs.accept(&from_bob, &alice, 0, Suite::Hpke, &[8; 32])?;
    let event = alices.receive(&Message::parse(&accept)?, &bob, &to_alice)?;
    assert!(matches!(event, Event::Accepted { .. }));

    let message = bobs.seal(&from_bob, &alice, b"hello Alice", 0, Suite::Hpke, &[9; 32])?;
    let event = alices.receive(&Message::parse(&message)?, &bob, &to_alice)?;
    assert_eq!(event, Event::Application(b"hello Alice".to_vec().into()));

    // Alice ends the relationship. Bob's table removes it, and names the digest to answer with.
    let end = alices.decline(&from_alice, &bob, 0, Suite::Hpke, &[10; 32])?;
    let event = bobs.receive(&Message::parse(&end)?, &alice, &to_bob)?;
    assert!(matches!(event, Event::Ended { answer: Some(_) }));
    Ok(())
}
```

- `Table::receive` verifies and opens a message as `Message::open` does, and then holds it to
  the table. An error is a message to drop: it changes nothing in the table.
- An invite forms one direction: messages go from the one who invited to the one invited. The
  accept forms the other. An invite that is not answered leaves the one direction standing.
- A decline declines an invite, takes back an invite of ours, or ends a relationship. Where
  the relationship stood in both directions, the text has the receiver answer with a decline
  of its own, and `Event::Ended` gives the digest for it. `decline` makes that answer. The one
  who ended the relationship has removed it already, so its table refuses the answer.
- When each side invites the other at the same time, both keep the invite with the lower
  digest, and the side whose invite was dropped answers the other's.
- `Table::refer` introduces a second identifier of ours over a relationship that stands, with
  that identifier's own signature. The receiver resolves the new identifier, and answers with
  `Table::accept_referral` from an identifier of its choice, or with `Table::decline_referral`.
  The new relationship stands beside the first.
- `padding` makes a message of padding alone, which a receiver discards.
- `Memory` keeps the relationships in memory. A program that must keep them across a restart
  implements `Relationships` over its own storage.

### A `did:peer:4` the receiver has not seen

A `did:peer:4` is resolved from its long form and named by its short form from then on. To
invite a receiver that has not seen the long form, give the sender's keys the long form as
their identifier:

```rust
use openkeri_tsp::{Keys, Vid};

/// The keys of a `did:peer:4` under its long form, for the invite that introduces it.
fn introduced(keys: &Keys, long_form: &str) -> Result<Keys, openkeri_tsp::Error> {
    Ok(Keys { vid: Vid::new(long_form)?, ..keys.clone() })
}
```

The invite then names the sender by the long form, and both tables keep the relationship
under the short form. The receiver reads the long form with `Message::sender`, resolves it
with `peer::resolve`, and gives those keys to `Table::receive`. The long form is read and
written as the sender of an invite or an accept, and of no other message.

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

## What a relationship message is held to

`Payload::invite`, `Payload::accept`, `Payload::decline` and `Payload::padding` read the
fields of a payload that `Message::open` has verified, and `Table::receive` holds the message
to the table. Each rule has a test in `tests/relationships.rs` with a message that breaks it.

| Part | Rule |
|---|---|
| Digest | It is SHA2-256 (`I`) or Blake2b-256 (`F`). The digest of an invite, and the reply digest of an accept, is the digest of that message as the text defines it: over the version, the two identifiers, the type, the sender field and the fields, with 33 bytes of `#` in the digest's own place and the padding left out. |
| Nonce | It is 128 bits under the code `0A`. |
| Reply path and referral | Each is a list (`-J`) that is whole. The reply path holds identifiers. A referral holds one identifier and its signature group. |
| Padding | The padding field is the last field, and nothing follows it. |
| Cipher | A relationship message is sealed. One in the clear is refused. |
| Application message | It is taken only from a sender whose invite was taken, answered or not. |
| Invite | It is taken where no relationship stands. Where an invite of ours waits, it is taken only if its digest is the lower of the two. |
| Accept | It names the digest of an invite of ours to its sender that still waits. |
| Decline | It names a digest of the relationship with its sender, or of a referral of ours to its sender that waits. |
| Referral | It comes over a relationship that stands in both directions. Before it is accepted, the new identifier's signatures verify under that identifier's keys and meet its threshold. |
| Long form | The long form of a `did:peer:4` names the sender only in a sealed invite or accept, and it resolves to the identifier the keys are those of. |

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
| An invite where a relationship already stands, or where an earlier invite of the same sender waits. In the text a replayed invite can at most form the inbound half again. | It is verified and ignored, as in `tsp_sdk`. Taking it would let a replay of an old invite put its old digest in place of the one both sides hold. |
| A second invite of ours while the first waits. | Not made. The first is taken back with a decline. |
| Which side may send an application message first. The text forbids starting with one. | `Table::seal` makes one only once our own invite is out. |
| A relationship message in the clear. The text has control messages encoded as ciphertext. | Refused. |
| What a referral comes over, and how it is declined. | It is taken only over a relationship that stands in both directions. Its decline comes back over that relationship and names the referral's digest. |
| Where the long form of a `did:peer:4` may name a sender. In the text another form appears "only where a VID is introduced". | In a sealed invite or accept, as `tsp_sdk` writes it, and in no other message. |
| Which digest a message has. The text allows SHA2-256 and Blake2b-256. | SHA2-256 under HPKE and Blake2b-256 under the sealed box, as `tsp_sdk` does. Either is read. |

## What is not built

- **Nested and routed messages.** A message of that type is verified and opened, and its type
  is named in `Payload::kind`. So is a generic control message. No reader takes it.
- **An invite that asks for its accept over a route**, and a relationship formed inside a
  nested message. `Payload::invite` reads the reply path, and `Table::receive` refuses an
  invite whose reply path is not empty.
- **ML-DSA-65 signatures and the MLKEM768-X25519 key encapsulation.** The text requires both
  of an implementation. An identifier with such a key is refused, and so is a message signed
  with one.
- **More than 64 signing keys.** The text gives an Ed25519 signature one character for the
  index of its key, so only the first 64 keys of an identifier can sign.
- **Transports.** A message is bytes. Carrying them is the caller's.
- **Resolving a `did:webs` or any identifier over a network.**

## Results

[`RESULTS.md`](RESULTS.md) has what was tested and what the tests do not show: the protocol's
own test vectors, an exchange of messages and relationships with `tsp_sdk` in CI, the refusal
tests, generated inputs and two fuzz targets.

## License

Apache-2.0.
