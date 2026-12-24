# openkeri-timing

Whether the time of an operation on a secret depends on the secret (test
plan 6.5). The crate is a member of the workspace so that it builds with the
crate it measures. It is not published.

```
cargo run --release -p openkeri-timing -- [seconds for each case] [part of a name]
```

It measures as `dudect` does: two classes of input in a random order, and
Welch's t-test on their times. Above 4.5 the classes differ. A value below
4.5 is not a proof. It says that this many measurements on this machine saw
no difference.

The first case is a control: the Base64 decoder of openkeri 0.14.0, whose
search stopped at the character. The run fails if the control is not found.
The second case gives both classes the same kind of input, and the run fails
if they differ. CI builds the tool and does not run it, since a shared
machine gives times that say little.

## The run of 24 December 2026

Four seconds for each case, on an Intel i5-8257U with macOS, in a release
build.

| operation | measurements | mean, class 0 | mean, class 1 | largest abs(t) | |
|---|---|---|---|---|---|
| control: Base64 with an early exit | 1149219 | 152.22 ns | 170.53 ns | 2258.99 | differs |
| null: cesr::decode, both classes random | 267062 | 715.73 ns | 715.76 ns | 1.25 | no difference seen |
| cesr::decode, a seed | 263738 | 715.14 ns | 715.06 ns | 2.04 | no difference seen |
| cesr::encode, a seed | 270010 | 704.67 ns | 704.70 ns | 1.71 | no difference seen |
| codes::base32_decode | 1204789 | 153.64 ns | 153.64 ns | 0.60 | no difference seen |
| codes::base32_encode | 1237152 | 149.74 ns | 149.74 ns | 1.59 | no difference seen |
| codes::password | 623186 | 599.37 ns | 599.33 ns | 2.87 | no difference seen |
| keep::hkdf_sha256 | 375693 | 2514.81 ns | 2514.92 ns | 0.95 | no difference seen |
| salt::stretch, Argon2id at the test tier | 208984 | 18272.77 ns | 18271.66 ns | 1.50 | no difference seen |
| cipher::decrypt, a tag wrong first or last | 44093 | 86324.44 ns | 86299.02 ns | 1.91 | no difference seen |
| Codes::check, a digit wrong first or last | 40831 | 92868.28 ns | 92867.42 ns | 1.81 | no difference seen |
| sign, Ed25519 | 120486 | 31351.49 ns | 31348.56 ns | 1.60 | no difference seen |
| sign, secp256k1 | 48483 | 78405.23 ns | 78411.23 ns | 0.56 | no difference seen |
| sign, secp256r1 | 15680 | 244582.46 ns | 244703.72 ns | 1.29 | no difference seen |
| sign, Ed448 | 5457 | 700882.29 ns | 701543.24 ns | 1.06 | no difference seen |
| Signer::new, Ed448 | 6084 | 639746.13 ns | 639679.79 ns | 0.87 | no difference seen |

## Where the crates handle a secret

| Place | What is secret | How it runs |
|---|---|---|
| `cesr`: decode and encode | a seed or a salt in Base64 | arithmetic on each character, with no table and no early exit. Before this review, a search through the alphabet stopped at the character |
| `codes`: base32 | the secret of a witness code | the same |
| `codes::password` | the code | reads every place that the truncation can start at, and writes the six digits by arithmetic |
| `Codes::check` | the right code | `subtle` |
| `==` on `cesr::Primitive` and `keep::Record` | the raw bytes, the salt | `subtle`. Before this review, a derived `==` |
| `cipher::decrypt` | the tag | `crypto_secretbox` compares it with `subtle` before it decrypts |
| signing, X25519, HKDF, HMAC | the key | the crates that DEPENDENCIES.md lists |

A plain `==` is right where neither side is secret, and these stay as they
are: digests and SAIDs, next key commitments, seals, public keys, and the
result of a signature check. The blinded state of a registry is computed by
the party that holds the salt. The command line compares a passcode with its
second entry, and one person typed both.

## What still depends on a secret, or was not checked

- A comparison in constant time still shows the length. Each length here is
  public.
- A text that is refused names its first wrong character, as before.
- Argon2id reads memory at places that depend on its input, after the first
  half of its first pass. This is the design of the algorithm. openkeri gives it the salt
  as that input, since keripy does.
- `serde_json` and the trimming of white space read a secret in a JSON store
  or a file before this code does. Neither claims a constant time.
- `ed448-goldilocks-plus` claims no constant time, and its README says that
  it was not audited. Its signing path was read: it selects from its tables
  in constant time. The measurement saw no difference.
- `p256` is written to run in constant time. Its README says that it was
  never independently audited.
- The WebAssembly build and ARM processors were not measured.
- Power, electromagnetic and cache measurements are outside this test.
