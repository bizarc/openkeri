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

**Two of four stages are built.** This version reads and writes an identifier, derives the
document and its metadata from a log, issues and reads the designated aliases credential,
writes the two files a controller publishes, and resolves an identifier from the bytes of the
two files. It has no network code: the sibling crate
[`openkeri-webs-net`](../openkeri-webs-net/README.md) fetches and serves the files, and
`openkeri did webs` in [`openkeri-cli`](../openkeri-cli/README.md) has the commands. From another
language, the sibling crate [`openkeri-json`](../openkeri-json/README.md) has the method as
operations over JSON, and the packages for Python, Node, Swift and Kotlin hold them.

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

`document` takes the designated aliases as a list. [Publish and resolve](#publish-and-resolve)
takes them from the credential.

## Publish and resolve

A controller designates its aliases in a credential, publishes two files, and anyone resolves
the identifier from the bytes of those files.

```rust
use openkeri::endpoint::Endpoints;
use openkeri::event::{incept, interact, seal, Event, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::tel::{self, Registries};
use openkeri_webs::{aliases, publish, resolve, Controller, Did, Fault};

fn main() -> openkeri::Result<()> {
    let dt = "2026-12-25T10:00:00.000000+00:00";
    let now = Signer::from_seed(&[1; 32], true);
    let next = Signer::from_seed(&[2; 32], true);
    let sign = |log: &mut Log, event: &Event| {
        log.process(Message::new(event.clone(), vec![now.sign_indexed(&event.raw, 0)]))
    };
    let mut log = Log::new();
    let icp = incept(&Inception::single(&now.public_key(), &key_digest(&next.public_key())))?;
    sign(&mut log, &icp)?;
    let did = Did::new("example.com", None, &[], icp.pre())?;

    // A registry, anchored in the log, to record what the identifier issues and revokes.
    let mut registries = Registries::new();
    let vcp = tel::registry_incept(icp.pre(), "0ABhY2Rjc3BlY3dvcmtyYXdh")?;
    let ixn1 = interact(icp.pre(), 1, icp.said(), vec![seal(vcp.pre(), 0, vcp.said())])?;
    sign(&mut log, &ixn1)?;
    registries.process(vcp.clone(), &log)?;

    // The designated aliases credential: the did:webs and its did:web form. Then its issuance.
    let ids = [did.to_string(), did.web()];
    let credential = aliases::designate(icp.pre(), vcp.pre(), &ids, dt)?;
    let iss = tel::issue(credential.said(), vcp.pre(), dt)?;
    let ixn2 = interact(icp.pre(), 2, ixn1.said(), vec![seal(iss.pre(), 0, iss.said())])?;
    sign(&mut log, &ixn2)?;
    registries.process(iss, &log)?;

    // The two files, to serve at did.document_url() and did.stream_url().
    let endpoints = Endpoints::new();
    let credentials = [credential];
    let controller = Controller {
        log: &log,
        endpoints: &endpoints,
        registries: &registries,
        credentials: &credentials,
        delegator_oobi: None,
    };
    let files = publish(&did, &controller)?;

    // A resolver fetches both and gives their bytes. It holds nothing else.
    let resolution = resolve(did.as_str(), Some(&files.did_json), Some(&files.keri_cesr));
    assert_eq!(resolution.document.as_ref(), Some(&files.derived.document));
    assert_eq!(resolution.to_json()["didDocumentMetadata"]["versionId"], "2");

    // A document that the stream does not prove is refused, with an error of DID Resolution.
    let theirs = files.did_json.iter().map(|b| if *b == b'x' { b'y' } else { *b }).collect::<Vec<u8>>();
    let refused = resolve(did.as_str(), Some(&theirs), Some(&files.keri_cesr));
    assert_eq!(refused.fault(), Some(Fault::InvalidDidDocument));
    assert!(refused.document.is_none());
    Ok(())
}
```

### The designated aliases credential

`aliases::designate` makes the credential the specification requires: an ACDC of keripy's
version 1 form with the schema `EN6Oh5XSD5_q2Hgu-aqpdfbVepdpYpFlgz6zvJL5b_r5`, the rules
section of that schema, and the list of identifiers in `ids`. It is in force once its registry
has its issuance, anchored in the log, and until the registry has its revocation.
`aliases::designated` gives the identifiers in force. `aliases::schema` is the schema's JSON,
for a controller that serves it.

### The two files

`publish` gives `did.json`, the `did:web` form of the derived document, and `keri.cesr`, in
the order the reference implementation writes it:

1. the key event log of each delegator, from the root down, then the log of the identifier,
   each event with its signatures and its witnesses' receipts;
2. the signed replies behind each service;
3. for each designated aliases credential in force or revoked: the events of its registry, its
   own events, and the credential with the place of its issuance.

### The procedure of a resolver

`resolve` follows the eight steps of the specification's "Read (Resolve)". It gives a
document only where every step holds:

1. The text asked for is a `did:webs`.
2. Both files were fetched, and neither is empty.
3. Every message of `keri.cesr` verifies and is taken in, and no log has a fork.
4. The identifier and its `did:web` form are in a designated aliases credential that the
   identifier issued and did not revoke.
5. The document is derived from the stream.
6. `did.json` transforms to its `did:webs` form.
7. The two documents are equal.
8. The derived document is returned with its metadata.

A failure is one of the errors of DID Resolution (W3C, Candidate Recommendation Draft of 30
November 2026), with a `type` URL, a `title` and a `detail` in words:

| Error | When |
|---|---|
| `INVALID_DID` | The text is not a `did:webs`. |
| `METHOD_NOT_SUPPORTED` | The text is a DID of another method. |
| `INVALID_DID_URL` | A parameter other than the two of this method, a parameter stated twice or with a value that cannot be read, or a fragment. |
| `FEATURE_NOT_SUPPORTED` | A value of `transformKeys` that is not one of the four here, or a form that a key of the document does not have. |
| `NOT_FOUND` | A file was not fetched or is empty, or the stream has no event with the `versionId` asked for. |
| `INVALID_DID_DOCUMENT` | Every other failure: the stream does not verify, the identifier is not a designated alias, `did.json` is not the document the stream gives, or the stream is one side of a fork. |

### Forks

The specification has two streams of one identifier agree: the smaller is a prefix of the
larger. Two that diverge make both streams, and every `did:webs` of the identifier, invalid.
One stream cannot show that by itself, so `resolve_with` takes what a caller holds from
elsewhere:

- **the streams of other locations.** The metadata lists them as `equivalentId`. Each stream
  that verifies is held to the one resolved by `stream::agree`: the same event at each
  sequence number that both have, for the identifier and for each delegator above it.
- **key state notices from watchers.** A notice names the last event its watcher holds, and
  `stream::watched` holds the stream to it.

A fork fails with `INVALID_DID_DOCUMENT`. A stream that does not verify is no history of the
identifier and is passed over. `openkeri-webs-net` fetches the other streams itself.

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
is written. `transformKeys` is `JsonWebKey`, `CesrKey`, `Multikey` or
`Ed25519VerificationKey2020`. A parameter that is repeated, a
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

With `KeyFormat::Multikey` each method has the type `Multikey` (W3C Controlled Identifiers
1.0) and the key in `publicKeyMultibase`: the multicodec header of its algorithm, the key
(compressed, where it is on a curve), and the whole in base-58-btc after a `z`.

| Algorithm | Header | The text begins |
|---|---|---|
| Ed25519 | `0xed01` | `z6Mk` |
| secp256r1 | `0x8024` | `zDn` |
| secp256k1 | `0xe701` | `zQ3s` |
| Ed448 | `0x8324` | `z` |

`KeyFormat::Ed25519VerificationKey2020` is the older form that `Multikey` supersedes, with
the same text, for a document whose keys are all Ed25519. Asked of a document with a key of
another algorithm, a resolver gives `FEATURE_NOT_SUPPORTED`. In every form the `id` of a
method is `#` and the key as the log has it, and the method of a threshold does not change.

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
- the identifier is delegated, and the introduction given is not an OOBI URL for the
  delegator, or names a witness that is not the delegator's, or names a witness at a place
  that the witness did not sign for;
- the identifier is delegated, no introduction was given, and no witness of the delegator
  has a signed location held to make one from.

`to_web` and `to_webs` give no document where the `id` is not of the method to transform
from, the `controller` is not the `id`, or `alsoKnownAs` does not have the other form of the
`id` exactly once.

`resolve` gives no document where `keri.cesr` has:

- bytes that are not a CESR stream, or a stream cut short;
- an event whose digest or signatures do not hold, or that lacks the receipts of its
  witnesses, or that waits for an event the stream does not have;
- two events at one sequence number of the identifier or of a delegator above it;
- a registry event with no anchor in the log, or a reply whose signature does not hold;
- a message of any other kind, or a credential that is not one of designated aliases by the
  identifier;
- a designated aliases credential that is issued and is not what its schema allows: other
  attributes than `d`, `dt` and `ids`, another rules section, a section given by its digest
  alone, an identifier of another AID or of another method, or a registry that is not the
  identifier's.

It gives none where `did.json` is not JSON, is not a `did:web` document, is the document of
another identifier, or differs from the derived document in any value. The order of the
fields of a JSON object is not compared, and the order of each list is.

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
  one. A caller gives the URL, and it must be an OOBI URL that names the delegator. With
  none given, `delegator_oobi` makes one by a rule: the first witness of the delegator, in
  its log's order, with a signed location held, at `https` before `http`, and the path
  `/oobi/{delegator}/witness/{witness}`, which is where a keripy witness serves the log. A
  URL that names a witness is held to the same: the witness is the delegator's, and the URL
  is at a location that the witness signed, where one is held. The stream has that
  location, so a resolver holds `did.json` to it. No request is made to the URL. The `id` is
  the digest in the delegator's seal, which is the digest of the delegated inception event.
- **Other key formats.** The specification names `Ed25519VerificationKey2020` and refers to
  the `transformKeys` extension, a work in progress that lists no formats and no rule for a
  key that a format cannot write. Here the formats are the four above. Controlled
  Identifiers 1.0 has the Multikey header of an Ed25519 and of a P-256 key. For secp256k1
  and Ed448 the header is the varint of the key's code in the multicodec table (`0xe7`,
  `0x1203`), as `did:key` writes them. The values `jwk` and `jwks` of the extension, which
  ask for a key set in place of a document, are refused.
- **A `versionId` and the two files.** A web server has one `did.json`, the current one, and
  the specification's steps would compare it with the document of an earlier event, which
  differs after any rotation. Here the files are first held to each other as they stand now,
  by all the steps. Then the identifier must have been a designated alias at the event asked
  for, and the document returned is derived from the events up to it. A revocation after that
  event does not count for that version.
- **The errors.** DID Resolution has no error for a stream that does not verify, and the
  specification names none. `INVALID_DID_DOCUMENT` is used, with the reason in `detail`. The
  reference implementation writes `notVerified`, which is not an error of DID Resolution.
- **Several designated aliases credentials.** Their lists are joined in the order of the
  credentials' digests, and an identifier in two of them is listed once. The `did:keri` of
  the identifier in a list is passed over, since every document has it.
- **The delegator's URL when resolving.** The stream does not have it. A resolver takes it
  from `did.json`, holds it to the rule above, and then compares the documents.
- **Where the second stream comes from.** The specification has two streams that diverge
  invalid and does not state how a resolver comes by both. `resolve_with` takes them from
  the caller. A notice from a watcher that is ahead of the stream does not fail the
  resolution, since a shorter stream is a prefix of a longer one. The caller reads the
  sequence number of the notice beside the `versionId` of the result.
- **A redirect in the metadata.** The specification has a resolver that took a newly named
  identifier note it in the resolution metadata and names no property. `Resolution` has
  `redirect`, written as `redirect` in `didResolutionMetadata`. This crate fetches nothing
  and leaves it empty.
- **The specification's own examples.** Two Ed25519 examples and two secp256k1 examples have
  coordinates that are not those of their keys, and one example identifier is not a valid
  CESR primitive. The tests take the key and the structure from each example and the correct
  coordinates from the key. [`RESULTS.md`](RESULTS.md) lists them.

## What is not built

- **Fetching.** This crate takes bytes. `openkeri-webs-net` fetches the two files, follows
  an identifier that moved, and fetches the streams of its other locations.
- **Asking a watcher.** A caller asks its watchers with `openkeri-net` and gives the notices
  to `resolve_with`.
- **The values `jwk` and `jwks` of `transformKeys`,** and the formats of other suites.
- **`did:keri`.** The alias `did:keri:<identifier>` is written in each document, and the
  method itself is not resolved.

## What the method depends on

- **The web address is found through DNS and TLS.** A resolver reaches the files only if the
  name resolves and the server has a certificate the resolver accepts. Whoever controls the
  name or the server can withhold the files or serve old ones. They cannot make a resolver
  accept a document the log does not prove.
- **Old files verify.** A server that serves an old `did.json` with the `keri.cesr` of that
  time gives a document that was once right: before a rotation, or before a revocation of
  the alias. A watcher's notice of a later event shows it to a caller that asks one, and the
  resolution itself does not fail.

## Tests

CI exchanges files with the reference implementation, did-webs-resolver 0.3.7 over keripy:
each side reads the other's `keri.cesr` whole. The reference is behind the specification, so
its `did.json` lacks `controller`, `authentication`, `assertionMethod` and the `did:keri`
alias, and each side refuses the other's document. The exchange holds the difference to that.

`cargo test -p openkeri-webs` derives the examples of the specification byte for byte, runs
a refusal test for each rule above and the property tests. The fuzz target `webs` reads
identifiers and documents, and `webs_resolve` resolves changed files. [`RESULTS.md`](RESULTS.md) has what was tested and what the tests
do not show.

## License

Apache-2.0.
