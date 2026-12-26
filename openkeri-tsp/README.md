# openkeri-tsp

Messages of the Trust Spanning Protocol between identifiers, the relationships they are sent
in, and messages inside messages: nested, and routed through intermediaries.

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

**Three stages are built: direct messages, relationships, and nested and routed messages.** A
direct message goes from one identifier straight to another. A relationship is formed by an
invite and its accept, and an endpoint takes an application message only from a sender it has
a relationship with. A nested message hides a second pair of identifiers inside a message of
the first pair, and a routed message goes through intermediaries, which see neither end's
content. The sibling crate [`openkeri-tsp-net`](../openkeri-tsp-net/README.md) sends and
receives a message over TCP, TLS, HTTP and HTTPS. From another language, the sibling crate
[`openkeri-json`](../openkeri-json/README.md) has the three stages as operations over JSON, and
the packages for Python, Node, Swift and Kotlin hold them. See
[What is not built](#what-is-not-built).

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
- `Table::seal_control` makes a generic control message, which has the layout of an
  application message under a type of its own, and `Table::receive` gives its bytes as
  `Event::Control`. The text defines no content for this type, so the bytes mean what the two
  ends agree they mean.
- `Memory` keeps the relationships in memory. A program that must keep them across a restart
  implements `Relationships` over its own storage. A referral of theirs that waits is written
  by its parts, `Referral::vid` and `Referral::signed`, and `Referral::kept` reads it back:
  its signatures are verified when it is accepted, as before.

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

`peer::endpoint` reads the transport address from a long form: the `uri` of its one service
of type `tsp`, where `peer::long_form` and `tsp_sdk` write it. The controller of the
identifier wrote that address and nothing vouches for it, so it is given as it is written.
[`openkeri-tsp-net`](../openkeri-tsp-net/README.md) reads it as an address or refuses it.

## Nested and routed messages

A nested message is a whole message inside the sealed payload of another, so that only the
receiver sees the inner pair of identifiers. A routed message is the same with a list of
hops: the receiver is an intermediary, which sends the inner message on to the first hop of
the list. `nest` and `route` make them, and `Payload::hop` reads the hops and the inner
message. `Table` holds them to an endpoint's relationships:

```rust
use openkeri::keys::Signer;
use openkeri::{cesr, cipher};
use openkeri_tsp::{peer, Event, Keys, Memory, Message, Receiver, Sender, Suite, Table, Vid};

/// A `did:peer:4` from a seed: its keys, its signer, its private key and its long form.
fn party(n: u8) -> Result<(Keys, Signer, String, String), openkeri_tsp::Error> {
    let signer = Signer::from_seed(&[n; 32], true);
    let encryption = cipher::public_from_signing_key(&signer.public_key())?;
    let long = peer::long_form(&signer.public_key(), &encryption, "tsp://")?;
    let private = cipher::private_from_seed(&cesr::encode("A", &[n; 32])?)?;
    Ok((peer::resolve(&long)?, signer, private.to_string(), long))
}

fn main() -> Result<(), openkeri_tsp::Error> {
    // Alice has a0 and Bob b0, in a relationship that stands in both directions.
    let (a0, a0_signer, a0_private, _) = party(1)?;
    let (b0, b0_signer, b0_private, _) = party(2)?;
    let (a0_signers, b0_signers) = ([(0, &a0_signer)], [(0, &b0_signer)]);
    let from_a0 = Sender { keys: &a0, signers: &a0_signers };
    let from_b0 = Sender { keys: &b0, signers: &b0_signers };
    let to_a0 = Receiver { keys: &a0, private: &a0_private };
    let to_b0 = Receiver { keys: &b0, private: &b0_private };
    let (mut alices, mut bobs) = (Table::<Memory>::default(), Table::<Memory>::default());
    let invite = alices.invite(&from_a0, &b0, &[3; 16], 0, Suite::Hpke, &[7; 32])?;
    bobs.receive(&Message::parse(&invite)?, &a0, &to_b0)?;
    let accept = bobs.accept(&from_b0, &a0, 0, Suite::Hpke, &[8; 32])?;
    alices.receive(&Message::parse(&accept)?, &b0, &to_a0)?;

    // Alice invites a nested relationship from a1, a new identifier that its long form
    // introduces. To anyone else the message is one from a0 to b0.
    let (a1, a1_signer, a1_private, a1_long) = party(3)?;
    let a1_signers = [(0, &a1_signer)];
    let a1_introduced = Keys { vid: Vid::new(&a1_long)?, ..a1.clone() };
    let new = Sender { keys: &a1_introduced, signers: &a1_signers };
    let message = alices.invite_nested(&new, &from_a0, &b0, &[4; 16], 0, Suite::Hpke, &[9; 32])?;

    // Bob's table gives what is inside. He resolves the new identifier from the inner
    // message itself, and the invite waits.
    let Event::Nested(inner) = bobs.receive(&Message::parse(&message)?, &a0, &to_b0)? else {
        panic!("a nested message");
    };
    let sender = peer::resolve(inner.message()?.sender().as_str())?;
    let Event::NestedInvited { digest, new: their_new } =
        bobs.receive_nested(&inner, &sender, None)?
    else {
        panic!("the invite of a nested relationship");
    };

    // Bob accepts from b1, a new identifier of his own.
    let (b1, b1_signer, b1_private, b1_long) = party(4)?;
    let b1_signers = [(0, &b1_signer)];
    let b1_introduced = Keys { vid: Vid::new(&b1_long)?, ..b1.clone() };
    let ours = Sender { keys: &b1_introduced, signers: &b1_signers };
    let message =
        bobs.accept_nested(&digest, &ours, &their_new, &from_b0, &a0, 0, Suite::Hpke, &[10; 32])?;
    let Event::Nested(inner) = alices.receive(&Message::parse(&message)?, &b0, &to_a0)? else {
        panic!("a nested message");
    };
    let sender = peer::resolve(inner.message()?.sender().as_str())?;
    let to_a1 = Receiver { keys: &a1, private: &a1_private };
    let event = alices.receive_nested(&inner, &sender, Some(&to_a1))?;
    assert!(matches!(event, Event::Accepted { .. }));

    // A message of the nested relationship goes inside one of the outer relationship.
    let from_a1 = Sender { keys: &a1, signers: &a1_signers };
    let inner = alices.seal(&from_a1, &b1, b"hello, privately", 0, Suite::Hpke, &[11; 32])?;
    let message = alices.nest(&inner, &from_a0, &b0, 0, Suite::Hpke, &[12; 32])?;
    let Event::Nested(inner) = bobs.receive(&Message::parse(&message)?, &a0, &to_b0)? else {
        panic!("a nested message");
    };
    let to_b1 = Receiver { keys: &b1, private: &b1_private };
    let event = bobs.receive_nested(&inner, &a1, Some(&to_b1))?;
    assert_eq!(event, Event::Application(b"hello, privately".to_vec().into()));
    Ok(())
}
```

- `Table::receive` takes a nested message only from a sender whose invite was taken, and gives
  the inner message as `Event::Nested`. `Table::receive_nested` then holds the inner message
  to the table as `receive` does, with the keys of its own sender, which the caller finds.
  The relationship a message came inside is no evidence of who sent the inner message.
- A nested relationship is formed inside a relationship that stands in both directions, by a
  signed-only invite that names no receiver and a signed-only accept, both hidden by the
  outer cipher. Its messages go inside messages of that outer relationship, and the table
  takes them nowhere else. `Table::decline_referral` declines the invite.
- The outer relationship may itself be nested, or go over a route: `Table::nest` and
  `Table::route` take the result of any of the table's functions one level further out.
  Messages are taken `MAX_DEPTH` deep, which is 4.
- A referral over a nested relationship forms a new one beside it, nested inside the same
  outer relationship.

### Routes and intermediaries

A source reaches a destination through intermediaries, each the neighbour of the next. The
source seals the routed message to the first, with the rest of the path as the hop list. The
last hop is the identifier by which the destination is known to the last intermediary.

- **The source.** `Table::set_route` keeps the way to a destination: the identifier of ours
  that the first intermediary knows, that intermediary, and the hops after it.
  `Table::route` then seals any message for that destination to the first intermediary.
  `Table::invite_routed` makes an invite with a reply path, the end of the way back. A
  route may come from outside, in an out-of-band introduction for one, and `set_route`
  holds it to the same rules whoever wrote it.
- **An intermediary.** `Table::receive` gives `Event::Forward` for a routed message from a
  neighbour: the next hop, the hops after it, and the inner message, which is not taken
  apart. `Table::forward` makes the message for the next hop, and refuses unless the
  intermediary has a relationship with it. With no hops left, that message is a nested
  message to the destination. The table keeps nothing of what it passes on, and whether to
  pass a message on at all is the caller's decision. Where the next hop is a public
  identifier that is not yet a neighbour, the intermediary resolves it, invites it with
  `Table::invite`, and sends on from then. `Table::sends_to` is whether it may.
- **The destination.** The message arrives as a nested message from its own intermediary,
  and `Table::receive_nested` takes the inner message from its source. An invite that came
  with a reply path gives that path in `Event::Invited`, and the table keeps it until
  `Table::set_route_back` sets the way back: hops of the destination's own, and the reply
  path after them.

The inner message of a routed message is sealed from the source to the destination, or
signed only where the source means the intermediaries to read it. To hide a pair of
identifiers from the intermediaries too, form a nested relationship inside the routed one.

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
| Cipher | A relationship message is sealed. One in the clear is refused, but for the invite and the accept of a nested relationship, inside a sealed nested message. |
| Application message | It is taken only from a sender whose invite was taken, answered or not. |
| Generic control message | It is sealed, and taken only from a sender whose invite was taken. After the padding field comes one group (`-A`) holding exactly one primitive of bytes. |
| Invite | It is taken where no relationship stands. Where an invite of ours waits, it is taken only if its digest is the lower of the two. |
| Accept | It names the digest of an invite of ours to its sender that still waits. |
| Decline | It names a digest of the relationship with its sender, or of a referral of ours to its sender that waits. |
| Referral | It comes over a relationship that stands in both directions. Before it is accepted, the new identifier's signatures verify under that identifier's keys and meet its threshold. |
| Long form | The long form of a `did:peer:4` names the sender only in an invite or an accept that is sealed, or that came inside a sealed nested message. It resolves to the identifier the keys are those of. |

## What a nested or routed message is held to

`Payload::hop` reads the payload, and `Table::receive`, `Table::receive_nested` and
`Table::forward` hold it to the table. Each rule has a test in `tests/nested.rs` or
`tests/routed.rs` with a message that breaks it.

| Part | Rule |
|---|---|
| Outer message | It is sealed. A nested or routed payload in the clear is refused: the outer cipher is what hides the inner message. |
| Hop list | It is a list (`-J`) that is whole, of identifiers alone, with none empty and at most `MAX_HOPS` of them, which is 16. |
| Inner message | It follows the padding field to the end of the payload, and there is one. An endpoint takes it only if it is one whole message. |
| Sender | A nested or routed message is taken only from a sender whose invite was taken. |
| Inner sender | The inner message is verified under its own sender's keys, and held to that sender's relationship like any other message. |
| Depth | Messages are taken at most `MAX_DEPTH` deep, one inside another. |
| Nested invite | It is signed only, names no receiver, and has no reply path and no referral. The relationship it came inside stands in both directions. |
| Nested accept | It names its receiver, answers a nested invite of ours that still waits, and comes inside the relationship that invite went inside. Signed only, it answers no other invite. |
| Nested relationship | Its messages come inside its outer relationship. Alone, or inside another, they are refused. The accept of a referral that went over a nested relationship comes inside the same outer one. |
| Route | It is an intermediary and one identifier or more after it, at most 17 in all, and none of them twice. It does not name the identifier it starts from, and names the destination only at its end. The identifier it starts from has a relationship with the first intermediary. |
| Way back | An invite with a reply path was taken from that sender, and the path is still kept. One hop or more of the destination's own go in front of it, and the whole is held to the rules of a route. |
| Routed message | It comes from a neighbour. One that came inside another message is refused. |
| Sending on | The next hop is the first of the list, and the intermediary has a relationship with it that lets it send: one that stands, or an invite of its own that waits. |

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
| A relationship message in the clear. The text has control messages encoded as ciphertext. | Refused, but for the invite and the accept of a nested relationship inside a sealed nested message: the invite names no receiver and so cannot be sealed, and `tsp_sdk` writes both signed only. A sealed accept of a nested invite is read too. |
| What a referral comes over, and how it is declined. | It is taken only over a relationship that stands in both directions. Its decline comes back over that relationship and names the referral's digest. |
| Where the long form of a `did:peer:4` may name a sender. In the text another form appears "only where a VID is introduced". | In an invite or an accept that is sealed or came inside a sealed nested message, as `tsp_sdk` writes it, and in no other message. |
| How deep messages nest, and how long a hop list is. The text lets nesting go on "as required". | Four deep, and 16 hops. |
| Whether an intermediary checks the message it passes on. The text has it not process the identifiers in it. | It is passed on unread, even where it is no message. The destination refuses it. |
| A routed message inside a nested message. | Refused: a routed message comes from a neighbour. |
| How the invite of a nested relationship is declined. The one who declines has no nested identifier yet. | Over the outer relationship, by the digest of the invite, as a referral is. |
| What is left of a nested relationship or a route when the relationship ends. | The path is kept, so that the decline that answers still goes by it. A new invite between the same two identifiers replaces it. |
| Whether a message nested by an intermediary differs from one nested by an endpoint. The two have the same form. | Neither is trusted for the inner sender, which is verified from its own keys. A nested invite that an intermediary passed on would form a relationship nested inside the one with that intermediary, where only that intermediary could deliver its messages. |
| What a route from outside is checked for. The text requires an implementation to deal with every case where out-of-band information "is not what it appears", and names no check. | A route with an identifier twice is refused, and so is one that names the identifier it starts from, or the destination before its end: each would send a message in a circle or back to its source. The hops are not resolved by the source. Each intermediary refuses a next hop it has no relationship with. |
| How an intermediary forms the relationship with a public next hop. The text has it use "normal procedures". | By an invite of its own. It sends on once its invite is made, as any endpoint may send to one it has invited, and does not wait for the accept. |
| Whether the accept of an invite with a reply path must go over it. | The table keeps the path and leaves the choice to the caller: `Table::route` sends over a route once one is set. |
| What a generic control message is for. The text reserves the type to itself and defines no content for it. | The bytes are given to the caller and not read. It is held to the rules of an application message, and it comes sealed. `tsp_sdk` gives it to the caller the same way. |
| Which digest a message has. The text allows SHA2-256 and Blake2b-256. | SHA2-256 under HPKE and Blake2b-256 under the sealed box, as `tsp_sdk` does. Either is read. |

## The post-quantum suite, an experiment

The text requires two more algorithms of an implementation: ML-DSA-65 signatures (FIPS 204)
and HPKE with the hybrid KEM MLKEM768-X25519, also called X-Wing. This crate has them only
in a build given the feature `pq` and `--cfg openkeri_unstable` together:

```text
RUSTFLAGS="--cfg openkeri_unstable" cargo build -p openkeri-tsp --features pq
```

Only whoever builds the final program can give the flag, so no dependency turns the
experiment on for another crate. It is outside the version guarantees, for two reasons that
are the text's own. In the text the signature's code, `1AAQ`, and its place in the signature
group are provisional. And the KEM's entry in HPKE is an Internet-Draft.

With the experiment built:

- **Signatures.** An identifier whose signing key is ML-DSA-65 signs in the pure form with
  an empty context, and the signature is 3,309 bytes under `1AAQ` in the same `-K` group. An
  identifier whose key is Ed25519 signs as before.
- **Ciphers.** A message to an identifier whose encryption key is of the hybrid KEM is
  sealed with that KEM: `Suite::Hpke`, the same `4F` codes, the same binding to the
  envelope. The KEM is the one of the receiver's key, and the sender's kind of key plays no
  part. A sealed box to such a key is refused, since the text has no hybrid form of it.
- **Identifiers.** `peer::long_form` and `peer::resolve` write and read a `did:peer:4` with
  either kind of each key. Relationships, nested messages and routed messages need no other
  change.

```rust,ignore
use openkeri::keys::{Algorithm, Signer};
use openkeri_tsp::{peer, pq, Receiver};

let signer = Signer::new(Algorithm::MlDsa65, &seed, true)?;
let private = pq::private_key(&kem_seed)?;
let encryption = pq::encryption_key_of(&private)?;
let long = peer::long_form(&signer.public_key(), &encryption, "tcp://127.0.0.1:1337")?;
let keys = peer::resolve(&long)?;
let receiver = Receiver { keys: &keys, private: &private };
```

What is this crate's own, where the text is silent:

- **The form of the keys.** The signing key is the primitive keripy's development branch
  has for ML-DSA-65 (`2AAE`), as in openkeri. No CESR code exists for a key of the hybrid
  KEM and none is invented here: `Keys::encryption` holds the 1,216 bytes of the public key
  in CESR's primitive for bytes, and `Receiver::private` the 32 bytes of the seed in the
  same primitive. Neither form is ever in a message.
- **One signing key.** A signature without an index cannot name its key. An identifier that
  signs with ML-DSA-65 has exactly one signing key, and its signature is the only one in
  the group.
- **`did:peer:4` only.** The two key prefixes are those `tsp_sdk` writes, which are in the
  private-use range of the multicodec table. A KERI identifier with an ML-DSA-65 key is
  refused: its log publishes no key of the hybrid KEM, and no text defines where it would.
- **The randomness of the encapsulation.** The KEM takes 64 bytes and the functions of this
  crate take 32 that were never used before. The 64 are the SHA2-512 digest of a fixed label
  and the 32. A receiver cannot tell how they were made.
- **A share that contributes nothing.** Opening refuses an encapsulation whose X25519 part
  gives a shared secret of zeros. The KEM's draft requires no such check.

Two things outside this crate may change the suite. Pull request 88 of the protocol's
repository would move the signature to a code with an index. It was open on 25 December
2026, and this crate reads the code the text has. And keripy's table gives the code `1AAQ` to
another primitive, which the CESR specification will have to settle.

## What is not built

- **Discovering a route.** The text leaves it out of scope. A route is given to
  `Table::set_route`, or made from a reply path by `Table::set_route_back`. How a source
  learns the intermediaries of a destination, from an out-of-band introduction or otherwise,
  is the caller's.
- **ML-DSA-65 signatures and the MLKEM768-X25519 key encapsulation, in an ordinary build.**
  The text requires both of an implementation. They are built as an experiment, behind a
  flag ([the post-quantum suite](#the-post-quantum-suite-an-experiment)). In every other
  build an identifier with such a key is refused, and so is a message signed with one.
- **More than 64 signing keys.** The text gives an Ed25519 signature one character for the
  index of its key, so only the first 64 keys of an identifier can sign.
- **Transports**, in this crate. A message is bytes here, and
  [`openkeri-tsp-net`](../openkeri-tsp-net/README.md) sends and receives them.
- **Resolving a `did:webs` or any identifier over a network.**

[`FOLLOW-UPS.md`](FOLLOW-UPS.md), in the repository, lists what is left for later, with the exchanges
with `tsp_sdk` that were not run.

## Results

[`RESULTS.md`](RESULTS.md) has what was tested and what the tests do not show: the protocol's
own test vectors, an exchange of messages, relationships, nested relationships and routed
messages with `tsp_sdk` in CI, the refusal tests, generated inputs and three fuzz targets.

## License

Apache-2.0.
