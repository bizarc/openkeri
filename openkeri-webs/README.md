# openkeri-webs

The `did:webs` DID method: an identifier read and written, and its DID document derived from
a KERI event log.

A `did:webs` is a KERI identifier with a web address in front of it:
`did:webs:example.com:EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR`. Its controller publishes
two files at that address. `did.json` is a DID document, and `keri.cesr` is the event log of
the identifier with what else proves the document. Neither file is taken on trust. A resolver
verifies the log, derives the document from the log itself, and accepts `did.json` only where
the two are equal. The web server can withhold the files, and it cannot change what they
prove.

This crate follows the specification of the Trust over IP Foundation,
[`did:webs`](https://trustoverip.github.io/kswg-did-method-webs-specification/), at its draft
v0.10.3: commit `2d84ef2b` of 11 August 2026 in
`trustoverip/kswg-did-method-webs-specification`. The specification is a draft, and a later
revision can change a document this crate derives. A release of this crate names the revision
it follows.

**The first of four stages is built.** This version reads and writes an identifier, derives
the document and its metadata from a log the caller holds, and transforms a document between
its two forms. It does not resolve yet: see [What is not built](#what-is-not-built).

The crate opens no connection and reads no clock, and it builds to WebAssembly. Its
dependencies are [`openkeri`](../README.md) and `serde_json`.

## Use

```rust
use openkeri::endpoint::Endpoints;
use openkeri::event::{incept, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri_webs::{document, to_web, to_webs, Asked, Did, Held, KeyFormat};

fn main() -> openkeri::Result<()> {
    // An identifier with one key, in a log that verified its inception.
    let now = Signer::from_seed(&[1; 32], true);
    let next = Signer::from_seed(&[2; 32], true);
    let terms = Inception::single(&now.public_key(), &key_digest(&next.public_key()));
    let icp = incept(&terms)?;
    let mut log = Log::new();
    log.process(Message::new(icp.clone(), vec![now.sign_indexed(&icp.raw, 0)]))?;

    // The DID: the address its files are published at, and the KERI identifier.
    let did = Did::new("example.com", Some(8443), &["people", "ada"], icp.pre())?;
    assert_eq!(did.document_url(), format!("https://example.com:8443/people/ada/{}/did.json", icp.pre()));
    assert_eq!(did.stream_url(), format!("https://example.com:8443/people/ada/{}/keri.cesr", icp.pre()));

    // The document, from the log. The DID must be among the aliases the controller designated.
    let aliases = [did.to_string(), did.web()];
    let endpoints = Endpoints::new();
    let held = Held { log: &log, endpoints: &endpoints, aliases: &aliases, delegator_oobi: None };
    let derived = document(&did, &held, None, KeyFormat::JsonWebKey)?;
    assert_eq!(derived.document["id"], did.as_str());
    assert_eq!(derived.document["verificationMethod"][0]["publicKeyJwk"]["crv"], "Ed25519");
    assert_eq!(derived.metadata.version, 0);

    // What is published as did.json is the did:web form, and it transforms back unchanged.
    let published = to_web(&derived.document)?;
    assert_eq!(published["id"], did.web());
    assert_eq!(to_webs(&published)?, derived.document);

    // What a resolver is asked: an identifier, and the parameters this method defines.
    let asked = Asked::parse(&format!("{did}?versionId=0&transformKeys=CesrKey"))?;
    assert_eq!((asked.did, asked.version, asked.keys), (did, Some(0), KeyFormat::CesrKey));
    Ok(())
}
```

## The identifier

`Did::parse` holds a text to the grammar of the specification, and refuses anything else:

| Part | Rule |
|---|---|
| Method | `did:webs:`, in lower case. |
| Host | A domain name or an IPv4 address: letters, digits, `-` and `.`, 253 characters at most, each label 1 to 63 characters with no `-` at either end. |
| Port | Optional, after `%3A` or `%3a`: 1 to 5 digits, 65535 at most. A plain `:` before a port is refused. |
| Path | Optional segments between colons: letters, digits, `-`, `_`, `~` and `.`. |
| KERI identifier | The last part. A digest of 44 characters under the code `E`, `F`, `G`, `H` or `I`, or of 88 characters under `0D`, `0E`, `0F` or `0G`, that is a whole CESR primitive. |

An identifier that is read is written back character for character. The two spellings of the
port's colon are both kept, since the designated alias is compared as text.

`Asked::parse` reads an identifier with the two parameters of this method. `versionId` is a
sequence number in lower-case hexadecimal with no leading zero, as the `s` field of an event
is written. `transformKeys` is `JsonWebKey` or `CesrKey`. A parameter that is repeated, a
parameter of another name and a fragment are refused.

## The document

`document` derives the document of an identifier at the end of its log, or at the sequence
number asked for. The fields are in the order of the specification's examples: `id`,
`controller`, `verificationMethod`, `authentication`, `assertionMethod`, `service`,
`alsoKnownAs`.

| Field | Value |
|---|---|
| `id`, `controller` | The DID asked for. |
| `verificationMethod` | One for each signing key, in the log's order, with the id `#<key>`. Where the threshold is not 1, a `ConditionalProof2022` method with the id `#<identifier>` comes first. |
| `authentication`, `assertionMethod` | Each key where the threshold is 1. Otherwise the conditional proof alone. |
| `service` | Each witness of the log with the locations it signed, then each mailbox and each agent the identifier authorized, then the delegator of a delegated identifier. |
| `alsoKnownAs` | The other designated aliases, then `did:keri:<identifier>`. |

A key is written as a JSON Web Key:

| Key | `kty` | `crv` | Coordinates |
|---|---|---|---|
| Ed25519 | `OKP` | `Ed25519` | `x` |
| secp256k1 | `EC` | `secp256k1` | `x`, `y` |
| secp256r1 | `EC` | `P-256` | `x`, `y` |
| Ed448 | `OKP` | `Ed448` | `x` |

With `KeyFormat::CesrKey` each method has the type `CesrKey` and the key as CESR text in
`publicKeyCesr`.

A threshold that is a number `n` above 1 gives `threshold: n` and the keys in
`conditionThreshold`. A weighted threshold gives the lowest common denominator of its weights
as `threshold`, and each key with its numerator over that denominator in
`conditionWeightedThreshold`.

The metadata has `versionId`, `nextVersionId` where a later event exists and a version was
asked for, `equivalentId` with the other designated `did:webs` aliases, and `deactivated`
where the log abandoned its keys.

## What is refused

`document` gives no document where:

- the log of the identifier is not held, or the version asked for is beyond it;
- the DID asked for is not among the designated aliases, compared as text;
- a designated alias is not a `did:webs` or a `did:web` of the same KERI identifier;
- a key is of an algorithm that has no verification method here (ML-DSA-65, an experiment of
  openkeri), or its bytes are not a point of its curve;
- the threshold has more than one clause, or a weight that is itself a group of weights, or
  weights whose common denominator does not fit 64 bits: `ConditionalProof2022` as the
  specification uses it has one list of conditions;
- the identifier is delegated and no introduction to its delegator was given, or the
  introduction is not an OOBI URL for the delegator.

`to_web` and `to_webs` give no document where the `id` is not of the method to transform
from, the `controller` is not the `id`, or `alsoKnownAs` does not have the other form of the
`id` exactly once.

## Where the specification is silent or its examples differ

Each of these is a choice of this crate. A later revision of the specification can settle one
another way.

- **secp256r1 is `P-256`.** The specification's text names the curve `secp256r1` in the JSON
  Web Key. RFC 7518 registers the name `P-256` for it, and a JSON Web Key library reads no
  other.
- **Ed448 is `OKP` with `Ed448`,** as RFC 8037 defines. The specification has rules for three
  algorithms, and KERI has a code for this fourth.
- **`versionId` is hexadecimal.** The specification defines it as the `s` field of the event,
  which is hexadecimal. Its reference implementation writes a decimal number, and the two are
  the same text below 10.
- **The order of lists.** A JSON list has an order, and two documents are equal only with the
  same order. The specification gives none for services. Here it is witnesses in the log's
  order, mailboxes and agents each sorted by identifier, then the delegator.
- **The delegator's service.** The specification requires an OOBI and does not define which
  one. Here the caller gives the URL, and it must be an OOBI URL that names the delegator.
  The `id` is the digest in the delegator's seal, which is the digest of the delegated
  inception event.
- **The specification's own examples.** Two Ed25519 examples and two secp256k1 examples have
  coordinates that are not those of their keys, and one example identifier is not a valid
  CESR primitive. The tests take the key and the structure from each example and the correct
  coordinates from the key. [`RESULTS.md`](RESULTS.md) lists them.

## What is not built

- **The designated aliases as a credential.** The specification requires an unrevoked
  designated aliases credential (an ACDC) in `keri.cesr`. This version takes the aliases as a
  list from the caller and does not issue or verify the credential.
- **Resolving.** Reading `did.json` and `keri.cesr`, verifying the stream and comparing the
  two documents is the next stage, with the error results of DID Resolution.
- **Fetching and serving.** A sibling crate will fetch the two files over HTTPS and serve
  them. This crate stays without network code.
- **Other forms of `transformKeys`,** following an `equivalentId` to a new location, and
  asking watchers whether a log has a fork.
- **`did:keri`.** The alias `did:keri:<identifier>` is written in each document, and the
  method itself is not resolved.

## What the method depends on

- **The web address is found through DNS and TLS.** A resolver reaches the files only if the
  name resolves and the server has a certificate the resolver accepts. Whoever controls the
  name or the server can withhold the files or serve old ones. They cannot make a resolver
  accept a document the log does not prove.
- **An old log verifies.** A server that serves a log without its latest events gives a
  document that was once right. Witnesses and watchers detect that, and this crate does not
  ask them.

## Tests

`cargo test -p openkeri-webs` derives the examples of the specification byte for byte, runs
a refusal test for each rule above and the property tests. The fuzz target `webs` reads
identifiers and documents. [`RESULTS.md`](RESULTS.md) has what was tested and what the tests
do not show.

## License

Apache-2.0.
