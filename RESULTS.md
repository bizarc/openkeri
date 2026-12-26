# Results: dependencies, timing and leaving for another wallet

What was checked in openkeri, with the command for each result, the machine, and what the check does
not show. 24 December 2026, with rustc 1.101.0, at commit
[`7a15e4a`](https://github.com/bizarc/openkeri/commit/7a15e4adba79d18a505c4250397c2af8c029739b). The
crates beside this one have pages of their own: [openkeri-net](openkeri-net/RESULTS.md),
[openkeri-store](openkeri-store/RESULTS.md), [openkeri-serve](openkeri-serve/RESULTS.md),
[openkeri-cli](openkeri-cli/RESULTS.md), [openkeri-vlei](openkeri-vlei/RESULTS.md),
[openkeri-tsp](openkeri-tsp/RESULTS.md), [openkeri-webs](openkeri-webs/RESULTS.md),
[openkeri-webs-net](openkeri-webs-net/RESULTS.md),
[openkeri-json](openkeri-json/RESULTS.md) and
[openkeri-c](openkeri-c/RESULTS.md).

**The fixes below are in release 0.14.1.** A user of 0.14.0 or earlier does not have them.

These are the checks of the project itself. They are not an independent audit, and there was none.

## ML-DSA-65, an experiment behind a flag

**Result: with the flag, the crate makes NIST's 25 public keys from their seeds and Wycheproof's 40
signatures from their seeds and messages, byte for byte, and accepts and refuses NIST's and
Wycheproof's signatures as marked. Without the flag, every build refuses the codes.** 25 December
2026, with rustc 1.98.0, on the change that added `keys::Algorithm::MlDsa65` (feature `ml-dsa`
with `--cfg openkeri_unstable`; roadmap row K25). The commands below are run with
`RUSTFLAGS="--cfg openkeri_unstable"` and `--features ml-dsa`, except the one that says "default".

| Check | Result | Command |
|---|---|---|
| FIPS 204 key generation: NIST's ACVP vectors for ML-DSA-65, all 25 | each seed gives the public key of the vector, under both key codes | `cargo test --test ml_dsa a_seed_gives_the_key_nist_gives` |
| FIPS 204 signing, deterministic, empty context: Wycheproof's vectors from a seed, 40 | each signature is the vector's, and verifies | `cargo test --test ml_dsa a_seed_and_a_message` |
| NIST's signatures with an empty context, 3 (one deterministic, one hedged, one changed) | the two valid ones verify, the changed one does not | `cargo test --test ml_dsa nists_signatures` |
| NIST's signatures that are valid under a context of their own, 2 | refused: a signature here has an empty context | `cargo test --test ml_dsa nists_signatures` |
| Wycheproof's signatures for verifying, 44 | 12 valid ones verify; 29 invalid ones of the right size do not; 3 of another size are an error | `cargo test --test ml_dsa wycheproofs_signatures` |
| The codes `2AAC`, `2AAD`, `2AAE`, `1AAV`, and the indexed `0G`, `0H`, `3G`, `3H` | each primitive has the size of keripy's table, the shortest indexed code that holds the indices is taken, and each reads back in text and in binary | `cargo test --test ml_dsa codes` and `an_indexed_signature` |
| A log on ML-DSA-65 keys: two keys with a threshold of two, a witness with an ML-DSA-65 key, a rotation to an ML-DSA-65 key beside an Ed25519 key | accepted, written and read back; one signature of two, a signature by another key, a missing or forged receipt, and keys that were not committed to are each refused | `cargo test --test ml_dsa a_log_runs` |
| Refusals: a seed, key or signature of another size; a signature of another key, another message or another algorithm; each of 14 single bits of a signature changed; a changed key; a lead byte that is not zero; a key cut short or with text after it; an other index under a current-only code | each is refused | `cargo test --test ml_dsa` |
| Properties, 24 cases each: what any seed signs verifies, and does not after one bit of the signature or of the message changes; bytes that were never signed do not verify | hold | `cargo test --test ml_dsa` |
| A default build: the four key and signature codes, the four indexed codes, a seed, a key, a signature, and an event on such a key | each is refused, and the algorithms are the four | `cargo test --test ml_dsa_off` (default) |
| The crate's whole suite with the experiment built | 994 tests pass, none fail, 11 are ignored (they need a tool or a file that CI gives them) | `cargo test --features ml-dsa` |
| The fuzz crate with the experiment built: its 9 replays of committed findings | pass | `cargo test --manifest-path fuzz/Cargo.toml --features ml-dsa` |
| keripy's development branch (2.1.0-dev4, commit `6cef2311b7`), both ways: the key and the seed primitive of a seed, a signature, five indexed signatures, and a log of an inception and a rotation | each side reads all of the other's (CI, 25 December 2026). keripy made the same key and seed primitive, verified this crate's signatures, and its validator accepted this crate's log of two events; this crate did the same with keripy's file, and both derive one identifier from the same keys. keripy's signing is hedged and this crate's is deterministic, so the two signatures over the same bytes differ and each verifies under the other | `tools/ml-dsa/keripy_exchange.py` with `cargo test --test ml_dsa_keripy -- --ignored` (the `unstable` job of CI) |
| Fuzzing: `cesr_primitive`, built with the experiment, from seeds of its codes | 5,125 runs in 61 seconds, no finding (CI, 25 December 2026); 60 seconds on each change | the `unstable` job of `fuzz.yml` |

### Limits

- **The codes are provisional.** They are those of keripy's development branch. The CESR
  specification's tables have none of them, and no keripy release does. An event on such a key is
  read by this crate with the flag and by that branch of keripy, and by nothing else.
- **It is outside the version guarantees.** A change of the codes, or of anything else behind the
  flag, is not a breaking change of the crate.
- **One choice of code differs from keripy's.** For an indexed signature whose two indices differ
  and are both under 64, this crate writes the short code `0G`, which holds both, as it does for
  Ed448; keripy writes the long code `3G`. Each reads the other's form (CI, and
  `an_indexed_signature_takes_the_shortest_code_and_reads_back`). The maintainer decided on
  25 December 2026 to keep the short code: no digest covers a signature attachment, so no
  identifier or event digest depends on the choice.
- **ML-DSA-65 only**, in the pure form with an empty context. ML-DSA-44 and ML-DSA-87, a context
  and the prehash form are not built.
- **Signing is deterministic.** FIPS 204 recommends the hedged variant where a fault or a side
  channel is a concern; a signer here takes no randomness, as with the other algorithms.
- **NIST's other signing and verifying vectors were not run.** They use an expanded private key, a
  context, a prehash or a precomputed `mu`, and the crate has an interface for none of them. The
  crate `ml-dsa` runs them in its own tests, which were not run here.
- **The crate `ml-dsa` was never independently audited**, by its README. Its timing was not
  measured here, and `tools/timing` does not sign with it.
- **keripy could not run on the machine this was written on**, since it needs libsodium there. The
  exchange with keripy is CI's.
- The JSON interface, the WebAssembly export and the language packages do not have the experiment.

## HPKE base-mode ciphers

**Result: the crate makes the test vector of RFC 9180 for its suite and the Trust Spanning Protocol's
own vector, byte for byte, and opens both.** 25 December 2026, with rustc 1.98.0, on the change that
added `cipher::seal_base`, `open_base`, `encrypt_hpke` and `decrypt_hpke` (feature `hpke`).

| Check | Result | Command |
|---|---|---|
| RFC 9180, appendix A.2.1 (DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305, base mode), the first encryption | the encapsulated key and the ciphertext are the vector's, and it opens with the vector's private key | `cargo test --test hpke sealing_and_opening_match_rfc_9180` |
| Trust Spanning Protocol, Release 1.0, appendix A, `direct-hpke-base` | the cipher of the message is made again from the keying material given there, and opens to the payload given there | `cargo test --test hpke the_trust_spanning_protocols_vector` |
| The six codes `4F`, `5F`, `6F`, `7AAF`, `8AAF`, `9AAF` | each is computed from the size, and reads back in text and in binary | `cargo test --test hpke each_of_the_six_codes` |
| Refusals: another key, `info` or associated data; each single bit of a cipher changed; fewer than 48 bytes; another code; text after the primitive; a key under another code; a key of small order | each is refused | `cargo test --test hpke` |
| Properties, 64 cases each: what is sealed opens; one bit changed in the cipher, the `info` or the associated data does not; bytes that were never sealed do not open | hold | `cargo test --test hpke` |
| Fuzzing: `small_parsers` gives its text to `decrypt_hpke` and its bytes to `open_base` | runs with the scheduled fuzzing; no long run was made for this change | `cargo fuzz run small_parsers` |
| The JSON interface (`hpke.key`, `hpke.seal`, `hpke.open`), 26 December 2026: the cipher of RFC 9180's vector opens with the vector's private key; what `hpke.seal` makes opens, and two calls give two ciphers; other associated data, no `info` and another key are refused | hold | `cargo test --test hpke the_interface_opens` |
| The JSON interface: the keys of `hpke.key` are those of `cipher`; a plaintext that is not UTF-8 comes back as bytes; thirteen calls that cannot be read are refused, and no refusal quotes a key | hold | `cargo test --test hpke the_interface_gives_keys` |
| No secret is left in freed memory: by `encrypt_hpke` and `decrypt_hpke`, and by the three operations of the interface | hold | `cargo test --test wiped an_hpke_cipher`, `cargo test --test wiped the_json_interface_without_a_party` |

### Limits

- One suite, to X25519 keys. The protocol's second suite (MLKEM768-X25519) is an experiment behind a
  flag, below. The other modes and suites of RFC 9180 are not built.
- CESR names no suite for these codes. The suite is the Trust Spanning Protocol's, so a cipher that
  another program made with another suite under the same codes is refused here.
- The protocol's vector was checked for the cipher alone: its envelope and its signature are not
  read by this crate.
- The construction is the crate `hpke`'s. Its timing was not measured here.
- `hpke.seal` draws its once-only bytes from the operating system, so no vector is made again through
  the interface: the vector is opened there, and made again by `cipher::seal_base`.
- The wiping test first failed on `hpke.open`: the answer was built with a copy of the plaintext, and
  the first copy was freed as it was. The operation now builds the answer without the copy.

### The hybrid KEM, an experiment behind a flag

**Result: with the flag, a cipher sealed to a key of MLKEM768-X25519 opens with the seed of that key,
and with nothing else.** 25 December 2026, with rustc 1.98.0, on the change that added
`cipher::seal_base_hybrid`, `open_base_hybrid`, `hybrid_public_from_seed` and `is_hybrid_public`
(feature `ml-kem` with `--cfg openkeri_unstable`; roadmap row K27). The commands below are run with
`RUSTFLAGS="--cfg openkeri_unstable"` and `--features ml-dsa,ml-kem`.

| Check | Result | Command |
|---|---|---|
| A cipher of an empty plaintext, of one byte and of 1,000 bytes | each is the encapsulated key of 1,120 bytes, the plaintext's length and a tag of 16, and opens to the plaintext | `cargo test --test ml_kem a_cipher_opens` |
| The same 64 bytes twice, and one bit changed in each half of them | the same cipher, and another encapsulation for each half | `cargo test --test ml_kem the_same_bytes` |
| Another seed, other `info`, other associated data | none opens | `cargo test --test ml_kem a_cipher_does_not_open` |
| One bit changed in the ML-KEM ciphertext, in the X25519 share, in the ciphertext and in the tag; a cipher cut short | none opens | `cargo test --test ml_kem a_changed_or_short` |
| An X25519 share of zeros, which gives a shared secret of zeros with any key | refused | `cargo test --test ml_kem an_x25519_share` |
| A public key one byte short, one byte long, empty, and with a coefficient out of range | each refused | `cargo test --test ml_kem a_public_key` |
| Generated inputs, 64 cases each: any seed, 64 bytes, `info`, associated data and plaintext; any one bit of a cipher changed | each opens to the plaintext that went in, and no changed cipher opens | `cargo test --test ml_kem any_` |
| The protocol's own vector: a seed with its public key, and a cipher that opens with that seed | the key is made again and the cipher opens | `cargo test -p openkeri-tsp --features pq --test pq`, in [openkeri-tsp's results](openkeri-tsp/RESULTS.md#the-post-quantum-suite-an-experiment-behind-a-flag) |
| The crate's whole suite with both experiments built | 1,003 tests pass, none fail, 11 are ignored (they need a tool or a file that CI gives them) | `cargo test --features ml-dsa,ml-kem` |
| A build without the flag | the functions are absent, and the crates `ml-kem` and `x-wing` are not built, whatever features it asks for | `cargo tree --features ml-kem -i x-wing`, which finds nothing |

#### Limits

- **The KEM's HPKE entry is an Internet-Draft** (KEM id `0x647a`). It may change before it is an RFC, and
  a change is not a breaking change of this crate.
- **No known answer from outside for an encapsulation.** The draft's test vectors were not run here: the
  crate `hpke` runs them in its own tests. One cipher is pinned by its digest, which shows a change of
  the libraries and nothing more. The exchange with `tsp_sdk` is in openkeri-tsp's results.
- **No CESR code exists for a key of this KEM.** Keys are bytes here: 1,216 for a public key, 32 for
  the seed that is the private key.
- **Opening refuses an X25519 share that contributes nothing**, which the KEM's draft does not require.
- **The crates `ml-kem` and `x-wing` were never independently audited**, by their READMEs. Their timing
  was not measured here.
- The JSON interface, the WebAssembly export and the language packages do not have the experiment.

## Leaving for another wallet

**Result: after an exit rotation, a real KERI wallet controls the identifier.** It takes the log from
this crate's witness, signs the next rotation and an interaction, and the recovery code can no longer
rotate the identifier.

| Wallet | Versions | Command |
|---|---|---|
| keripy and its command line | keripy 1.3.6 | `interop/exit/check.sh keripy` |
| Signify-TS with KERIA | Signify-TS 0.4.1 with KERIA 0.4.4 and 0.4.7 | `interop/exit/check.sh signify` |

CI runs both on each change, and first did so on the change that added this section, on 24 December
2026. [`interop/exit/README.md`](interop/exit/README.md) lists the steps.

### Limits

- Neither wallet has a command that takes an identifier made elsewhere. The check does that step with
  keripy's own classes, and with a request to KERIA that Signify-TS has no call for.
- Credentials of the identifier are not moved, and a delegated identifier and a group are not tried.

## Secrets: the path

**Result: no branch and no address depends on a secret, but for the lines listed with a reason.**

`secret-paths` marks each secret as memory that was never written, and Valgrind 3.22 reports each
branch and each address that depends on it. CI runs this on each change, on x86-64 and on ARM
([the run](https://github.com/bizarc/openkeri/actions/runs/51651294619)). [tools/timing/README.md](tools/timing/README.md) has the commands and the
method, and [allowed.toml](tools/timing/allowed.toml) has each reported line and the reason it may stay.

The reports on x86-64. ARM reports the same lines or fewer, and some of them more often:

| Operation | Reported | Always the same way | The result is public | By design |
|---|---|---|---|---|
| control: a branch on a secret | 2 | 0 | 0 | 0 |
| control: a table read at a secret place | 32 | 0 | 0 | 0 |
| null: arithmetic on a secret | 0 | 0 | 0 | 0 |
| cesr::decode, a seed | 3 | 1 | 2 | 0 |
| cesr::encode, a seed | 2 | 2 | 0 | 0 |
| cesr::Primitive, equality | 0 | 0 | 0 | 0 |
| codes::base32_decode | 3 | 2 | 1 | 0 |
| codes::base32_encode | 1 | 1 | 0 | 0 |
| codes::password | 1 | 1 | 0 | 0 |
| codes::Codes::check | 24 | 15 | 9 | 0 |
| codes::Codes::issue | 9 | 6 | 3 | 0 |
| codes::authorization | 12 | 11 | 1 | 0 |
| keep::hkdf_sha256 | 0 | 0 | 0 | 0 |
| keep::Derived::key | 2 | 2 | 0 | 0 |
| keep::passcode | 12 | 4 | 2 | 6 |
| salt::stretch | 6 | 0 | 0 | 6 |
| cipher::private_from_seed | 5 | 3 | 2 | 0 |
| cipher::encrypt, the plaintext and the key used once | 2 | 2 | 0 | 0 |
| cipher::decrypt, the private key | 6 | 2 | 4 | 0 |
| sign, Ed25519 | 0 | 0 | 0 | 0 |
| sign, secp256k1 | 11 | 5 | 5 | 1 |
| sign, secp256r1 | 9 | 3 | 5 | 1 |
| sign, Ed448 | 0 | 0 | 0 | 0 |

The two controls must be found, and the null case must not. What the three sorts mean:

- **Always the same way**: the branch is on data made from a secret, and goes one way for every
  secret. An example is the question whether a Base64 character takes one byte.
- **The result is public**: it tells what the caller learns in any case, such as whether a box opens.
- **By design**: Argon2id reads memory at places that depend on its input, after the first half of
  its first pass (RFC 9106). The input is the salt, as in keripy. Signing on the two ECDSA curves
  draws a number again where the first is out of range (RFC 6979), which tells about the number that
  is thrown away.

In X25519, Valgrind reports the loop over the bits of the key on x86-64. The machine code of that
build was read: the branch asks whether the loop is at its end, and the bit goes into a
constant-time swap by arithmetic.

### Limits

- Only what the cases run is seen. Another path, or another input, can hold a branch that is not here.
- An instruction whose own time depends on its data is not seen. The next section looks for that.
- A person wrote each reason after reading the code. No tool checks it.
- Another compiler can make other machine code. CI repeats the check with the stable compiler.
- The WebAssembly build was not checked in this way.

## Secrets: the time

**Result: no difference seen on Intel, Arm and Apple processors. On AMD EPYC processors three
operations differ in some runs, by 0.4 ns or less between the two classes, and the cause is known only in part.**

`openkeri-timing` times two classes of input, such as one fixed key against random keys, and compares
them with Welch's t-test. Each cell is the largest abs(t) of 7 runs of 2 seconds. A run differs
above 4.5, and the brackets say how many did.

| Operation | AMD EPYC 9V74 | AMD EPYC 7763 | AMD EPYC 7763, another | Arm Neoverse-N2 | Apple M1 | Intel i7-8700B | WebAssembly, EPYC 9V74 | WebAssembly, Apple M1 |
|---|---|---|---|---|---|---|---|---|
| control: Base64 with an early exit | 320.56 (7/7) | 377.84 (7/7) | 325.00 (7/7) | 2871.45 (7/7) | 3437.46 (7/7) | 540.26 (7/7) | 5386.85 (7/7) | 4140.77 (7/7) |
| null: cesr::decode, both classes random | 2.22 | 3.24 | 2.50 | 2.01 | 1.97 | 2.01 | 2.05 | 2.89 |
| cesr::decode, a seed | 2.74 | 4.57 (1/7) | 8.31 (5/7) | 2.65 | 1.90 | 2.21 | 4.51 (1/7) | 1.90 |
| cesr::encode, a seed | 3.43 | 3.32 | 3.67 | 2.42 | 1.90 | 1.50 | 3.60 | 2.36 |
| codes::base32_decode | 2.57 | 1.41 | 2.08 | 2.20 | 2.90 | 3.02 | 2.85 | 1.53 |
| codes::base32_encode | 2.29 | 3.17 | 3.07 | 2.35 | 2.30 | 3.66 | 2.51 | 2.81 |
| codes::password | 50.10 (7/7) | 2.38 | 1.83 | 2.87 | 2.25 | 2.07 | 105.78 (7/7) | 2.38 |
| keep::hkdf_sha256 | 38.98 (7/7) | 4.01 | 8.05 (2/7) | 1.72 | 2.63 | 1.54 | 4.29 | 2.30 |
| salt::stretch, Argon2id at the test tier | 9.26 (1/7) | 3.73 | 3.04 | 1.82 | 2.56 | 1.90 | 3.89 | 3.06 |
| cipher::decrypt, a tag wrong first or last | 2.05 | 2.40 | 2.26 | 1.83 | 2.61 | 1.64 | 2.78 | 2.23 |
| Codes::check, a digit wrong first or last | 1.98 | 2.85 | 3.80 | 2.71 | 2.29 | 2.83 | 2.50 | 2.14 |
| sign, Ed25519 | 2.54 | 1.87 | 3.21 | 2.44 | 1.91 | 2.01 | 2.05 | 2.00 |
| sign, secp256k1 | 1.74 | 1.99 | 2.41 | 2.52 | 2.80 | 1.93 | 2.05 | 2.43 |
| sign, secp256r1 | 1.80 | 2.24 | 1.97 | 2.63 | 2.86 | 2.61 | 2.96 | 2.01 |
| sign, Ed448 | 4.17 | 3.31 | 3.02 | 2.60 | 2.54 | 2.20 | 1.90 | 1.95 |
| Signer::new, Ed448 | 1.96 | 2.11 | 1.85 | 2.30 | 2.24 | 3.47 | 2.06 | 2.17 |

- The machines are hosted by GitHub and shared: [the run](https://github.com/bizarc/openkeri/actions/runs/51651294619). WebAssembly ran in Node
  24.22.
- The control is the Base64 decoder of openkeri 0.14.0. It is found on each machine.
- To repeat it: `cargo run --locked --release -p openkeri-timing -- 2 "" 7`.

### The differences on AMD EPYC

| Operation | Machine | Difference of the means | Time of the operation |
|---|---|---|---|
| `codes::password` | EPYC 9V74 | 0.08 ns | 230 ns |
| `codes::password` | EPYC 9V74, WebAssembly | 0.02 ns | 617 ns |
| `keep::hkdf_sha256` | EPYC 9V74 | 0.14 ns | 494 ns |
| `cesr::decode` | one of two EPYC 7763 | 0.02 ns | 220 ns |

A cycle of these processors takes about 0.3 ns. Six more measurements took `codes::password` and SHA-1 apart.
The first saw a difference on the EPYC 9V74 and none on an EPYC 9V45 or an Intel Xeon 8573C, and what follows is
from the EPYC 9V74.

**The value makes the difference, and not the way it is measured.** Eight keys were timed, with 64 copies of
each. In SHA-1 in software the keys fell into two groups, up to 0.6 ns apart, and the copies of one key agreed
([run](https://github.com/bizarc/openkeri/actions/runs/51727622678)). A key that follows itself is no faster:
a difference stayed when the same other key was worked on before each measurement.

**The arithmetic of SHA-1 does not differ.** The compression function alone took the same time for each key
and for each of 512 changes of one bit, to within a twentieth of a cycle, in 18 processes on six machines
([run](https://github.com/bizarc/openkeri/actions/runs/51728538629)). The difference is there only when the whole
digest is made, which also copies the input and the result in memory. With the processor's SHA-1 instructions
the digest alone does not differ either, and `codes::password`, which makes an HMAC, still does.

**In some processes one bit of the calculation decides the group.** In three processes, on three machines,
the changes that moved a key to the other group were the same 20 of the 512. Those are the bits that bit 5
of word 31 of SHA-1's message schedule is made from. In others it was a set of 34 bits, which
no single bit of the schedule explains.

**The layout of memory decides the size and the sign.** Both change from one process to the next, with the same
program and the same keys, and when other memory is written between two calls.

So on this processor a step that moves data in memory takes a little longer or shorter by a bit of the
data: under a cycle for one SHA-1, and up to about four for one `codes::password`. The code has no branch and no address that depends on the secret (see above).

**Which part of the processor does it is not known.** One candidate is a load that is run before an older
store to the same place is done. Two tests of it settled nothing
([run](https://github.com/bizarc/openkeri/actions/runs/51729326495)): the hosted machines refuse to turn that
speculation off, and overwriting the stack after each call changed the difference but did not end it. The
next step needs the processor's own event counters, which these machines do not give.

The difference is a few thousandths of the time of the operation. In the clearest processes about a hundred
timings of twenty calls each are enough to tell the two groups apart, from inside the same process. What that
would tell an attacker about a key was not worked out, and nothing was measured from another process or over a
network.

The difference in `cesr::decode`, on one of two EPYC 7763, was not looked into again.

### Limits

- "No difference seen" is not a proof. It says that this many measurements on this machine saw nothing.
- The times are of whole operations in one process. Power, electromagnetic and cache measurements,
  and a time over a network, were not made.
- A comparison in constant time still shows the length. Each length here is public.
- `serde_json` reads a secret in a JSON store before openkeri does, and claims no constant time.
- `ed448-goldilocks-plus` claims no constant time and was never audited. `p256` was never independently
  audited.

## What was found and fixed

| Found | Fix |
|---|---|
| Decoding a seed or a salt from Base64 searched the alphabet and stopped at the character | arithmetic on each character |
| Encoding one looked the character up in a table by the secret | the same |
| Base32, for the secret of a witness code, did both | the same |
| `codes::password` read at a place that the secret chooses, and formatted the digits | reads every place, and writes six digits by arithmetic |
| `==` on `cesr::Primitive` and `keep::Record` stopped at the first byte that differed | `subtle` |
| An opened secret was checked as UTF-8 through a table, at places that the secret chooses | `wipe::ascii`, which reads every byte the same way |

Valgrind found the last one, after the times had shown nothing. Tests hold the new code to the old
behavior for every byte.

A plain `==` stays where neither side is secret: digests and SAIDs, next key commitments, seals, public
keys, and the result of a signature check.

## Dependencies beyond advisories

**Result: each dependency has the decision of the maintainer.**  Flagged, and looked at one by one: `ed448-goldilocks-plus` (pinned), and `crypto_box`, `jsonschema`, `ciborium`, `argon2`, `p256`, `k256`, `blake3` and `subtle` (kept).

| Fact | Command |
|---|---|
| 172 crates of other people in a build with every feature, on every platform | `cargo tree -p openkeri -e normal,build --target all --all-features --prefix none \| sed 's/ (.*//' \| sort -u` |
| Each crate in a lock file has a row in [DEPENDENCIES.md](DEPENDENCIES.md) | `python3 tools/check-dependencies.py` |
| Owners, last release, downloads, `unsafe` and build scripts, gathered again | `python3 tools/dependency-facts.py` |
| No known vulnerability, no other registry, no license outside the list | `cargo deny --locked check` |

CI runs the second and the last on each change. The source of the flagged crates was read where they
handle a secret. The source of the others was not read.
