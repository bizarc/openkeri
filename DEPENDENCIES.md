# Dependencies

Each crate that a lock file of this repository names: the workspace (openkeri, the five crates beside it and two tools), the fuzz targets and the Rust samples of the site. The npm lock files of the site and of `tools/same-keys` are not listed here, since no crate contains what they name. There are 252, counted by crate and version line: 231 that a published crate can build, 8 that only tests and tools build, and 13 that a lock file names and nothing builds. A row carries the recommendation, and the maintainer decides.

**Decided by the maintainer on 24 December 2026:** every recommendation here is accepted. The flagged crates have one decision each, and the rest are kept.

## Flagged crates

| Crate | Why it is flagged | Recommended | Reason, and when to look again | Decision |
|---|---|---|---|---|
| `ed448-goldilocks-plus` | Signs and verifies Ed448 (feature `ed448`). One owner, a fork of crate-crypto/Ed448-Goldilocks, the fewest downloads of any crate here, and its README says it was not audited. Alone it brings in 6 crates. | pin | Set `=0.18.2`, so that a new release reaches a user only through a release of openkeri. The RustCrypto crate `ed448-goldilocks` has only pre-releases of its current code (0.14.0-pre.15). Look again when 0.14.0 is out. | pin |
| `crypto_box`, with `crypto_secretbox` | Opens and seals X25519 boxes (feature `x25519`). Its last stable release is from August 2023. It keeps curve25519-dalek 4 in the tree beside version 5. Alone it brings in 11 crates. | keep | The RustCrypto team owns it, and the one advisory (RUSTSEC-2026-0620) does not reach X25519. The other choice is to write the sealed box here, which is new cryptographic code. Look again on 15 March 2027, or when 0.10.0 is out. | keep |
| `jsonschema` | Checks a credential against its schema (feature `schema`). One owner. Alone it brings in 39 crates, several with one owner and no release since 2022: `num-cmp`, `uuid-simd`, `vsimd`. | keep | ACDC requires JSON Schema 2020-12, and this crate is released often and used widely. It handles no secret, and its network features are off. A user who does not need it can turn `schema` off. | keep |
| `ciborium`, with `ciborium-io` and `ciborium-ll` | Reads and writes CBOR (feature `cbor`). No release since January 2024. | keep | The repository is still worked on, and no advisory names it. The fuzz targets read CBOR through it. Look again if an advisory marks it unmaintained. | keep |
| `redb` | Stores the logs (openkeri-store). One owner, 39 uses of `unsafe`, a build script. | keep | It is released often, and it is the whole of what openkeri-store depends on besides openkeri. A change would need a migration of each store. | keep |
| `rpassword`, with `rtoolbox` | Reads a passcode from the terminal (openkeri-cli). One owner for both. | keep | It does one small thing with platform calls that this project would otherwise write with its own `unsafe`. The passcode passes through it. | keep |
| `argon2` 0.5 | Stretches a passcode (feature `argon2`). 0.6.0 has been out since August 2026. | keep | 0.5.3 has no advisory. A move to 0.6 now would hold two versions of `blake2`, since `crypto_box` needs the old one. Move `argon2`, `blake2`, `sha3` and `digest` in one change, when `crypto_box` moves. | keep |
| `p256` and `k256` | Sign and verify on the two ECDSA curves (features `secp256r1`, `secp256k1`). The README of `p256` says it was never independently audited. | keep | The RustCrypto team owns both, and both are written to run in constant time. The measurement saw no difference when signing. | keep |
| `aws-lc-rs`, with `aws-lc-sys` | TLS (openkeri-net). `aws-lc-sys` compiles C and assembly with a build script. | keep | It is the default of `rustls` and has an organization behind it. The other choice, `ring`, has one owner and its last release is from March 2025. `ring` is in the lock file and nothing builds it. | keep |
| `blake3` | The digest of each event. One owner on crates.io, 242 uses of `unsafe`, and a build script that compiles C and assembly. | keep | It is the reference implementation, from the authors of BLAKE3. | keep |
| `hpke` | Seals and opens HPKE base-mode ciphers (feature `hpke`). One owner on crates.io. With it come 9 crates that nothing else here builds, all of RustCrypto or dalek-cryptography teams: `chacha20poly1305`, `hkdf`, `x25519-dalek` and what they need. | keep | It is the construction of RFC 9180 and ships that RFC's test vectors; the other Rust implementation of the Trust Spanning Protocol rests on it too. Its last release is from December 2026, it has no `unsafe` and no build script, and the features for system randomness and the post-quantum suites are off. The other choice is to write the key schedule here over the same primitives, which is new cryptographic code. `tests/hpke.rs` holds it to the vector of RFC 9180 for the suite. Look again if a year passes without a release. | keep (decided on 25 December 2026) |
| `ml-dsa`, with `module-lattice` | Makes, signs with and verifies ML-DSA-65 keys (feature `ml-dsa`, and only in a build given `--cfg openkeri_unstable`: an experiment, off unless asked for). Its README says it was never independently audited. Its first stable release is from 2026. | keep | The RustCrypto team owns both, and neither has `unsafe` or a build script. The crate ships FIPS 204's test vectors, and the tests here hold it to NIST's key generation vectors and Wycheproof's signing and verifying vectors. No default build compiles it. The other choice, `fips204`, has one owner. Look again when the experiment becomes an ordinary feature, and at each new release. | keep (decided on 25 December 2026) |
| `ml-kem` and `x-wing`, with `kem` and `turboshake` | Seal and open HPKE ciphers with the hybrid KEM MLKEM768-X25519, through `hpke`. Only a build given `--cfg openkeri_unstable` has them, and there the feature `ml-kem` turns on the code that uses them: an experiment, off unless asked for. The READMEs of `ml-kem` and `x-wing` have each as never independently audited. `x-wing` follows an Internet-Draft. | keep | The RustCrypto team owns all four, and none has `unsafe` or a build script. `hpke` ships the draft's test vectors for this KEM, and the tests here open the Trust Spanning Protocol's own vector with it and exchange messages with that protocol's reference implementation, which rests on the same crates. The other choice is to write the combiner here over `ml-kem`, which is new cryptographic code. No build without the flag has them. Look again when the draft is an RFC, when the experiment becomes an ordinary feature, and at each new release. | keep (decided on 25 December 2026) |
| `subtle` | Compares secrets in constant time, and most of the cryptographic crates here use it. No release since June 2024. | keep | It is small and finished, and a team owns it. | keep |

## The packages for other languages

The packages in [`packages`](packages/README.md) bring in what no lock file here names. Python, Node and
Swift need nothing but the language. Kotlin needs two, and `tools/check-dependencies.py` does not read them:

| Dependency | What it does | Recommended | Why |
|---|---|---|---|
| `net.java.dev.jna:jna` 5.19 | Calls the shared library from the JVM and from Android. It holds native code of its own. | keep | It is one way for both systems. Java's own interface to C is not on Android, and JNI would be C code of this project for each platform. |
| `org.jetbrains.kotlinx:kotlinx-serialization-json` 1.9 | Reads and writes the arguments and the answers. | keep | JetBrains owns it, and its objects keep the order of their fields. Its types are in the interface. |

## How the check holds

- `tools/check-dependencies.py` compares each lock file with the tables below. A new crate, or a new
  version line of a known crate, fails until its row is here. So does a row that no lock file needs.
- `deny.toml` refuses a crate from a registry other than crates.io or from a git repository, a yanked
  crate, a crate with a known vulnerability, and a license outside its list.
- `deny.toml` also names each crate that can run a build script. A crate that is not on that list and
  has one fails, as does a crate that ships a compiled program.

To add a dependency, add its row with the facts and a decision in the same pull request. A release
that changes a version of a crate here also updates each side lock file (`cargo update --workspace` in
its folder), since CI reads them with `--locked`.

## `cargo vet`

Recommended: do not adopt it. `cargo vet` records who read the source of each version. One maintainer
would certify most of the crates as exempt on the first day, and an exemption says no more than a row
here does. The check above already stops a crate that no one decided on. The cost of this choice: an
update inside a version line passes with no one reading it, apart from the advisory check.

## Where each fact comes from

`python3 tools/dependency-facts.py` gathers the owners, the last release, the downloads, `unsafe` and what
runs when building again, and prints each row that is no longer right. "Brought in by" and "fork" are not
in the script.

- **Brought in by**: `cargo metadata` for the features, and `cargo tree --target all --all-features`
  for what is built on any platform.
- **Owners, last release, downloads**: the crates.io API, read on 24 December 2026. "Last release"
  is the newest release of any version of the crate. The locked version can be older.
- **Fork**: the GitHub API, read on the same day for each repository that is on GitHub
  (all but `constant_time_eq`, `dunce` and `redox_syscall`). A crate that is a copy of another without GitHub's fork link does not show here.
- **`unsafe`**: a count of `unsafe` blocks, functions, implementations and traits in the `src` folder
  of the locked version, by a text search with comments and strings removed. It includes code for
  other platforms. "forbidden" is a crate that sets `forbid(unsafe_code)`.
- **Runs when building**: a build script or a procedural macro, from `cargo metadata`. Both run on
  the machine that compiles the crate.
- **One person**: one owner on crates.io and no team. Other people can still have access to the
  repository.

The source of the flagged crates was read where they handle a secret. The source of the other
crates was not read.

## Dependencies of the published crates

| Crate | Version line | Brought in by | Owners on crates.io | Last release | Downloads, 90 days | `unsafe` | Runs when building | Recommended |
|---|---|---|---|---|---|---|---|---|
| `aead` | 0.5 | openkeri: x25519 | team RustCrypto/traits | 2026-06-17 | 140 M | forbidden |  | keep |
| `aead` | 0.6 | openkeri: hpke | team RustCrypto/traits | 2026-06-17 | 140 M | forbidden |  | keep |
| `ahash` | 0.8 | openkeri: schema | one person: tkaitchuck | 2026-12-10 | 250 M | 22 | build script | keep |
| `aho-corasick` | 1 | openkeri: schema | one person: BurntSushi | 2026-08-03 | 447 M | 213 |  | keep |
| `allocator-api2` | 0.2 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | one person: zakarumych | 2026-11-26 | 249 M | 214 |  | keep |
| `anstyle` | 1 | openkeri-cli: always | team rust-cli/maintainers | 2026-12-02 | 309 M | 1 |  | keep |
| `argon2` | 0.5 | openkeri: argon2 | team RustCrypto/kdfs | 2026-08-27 | 44.2 M | 2 |  | see flagged |
| `arrayvec` | 0.7 | openkeri: always | team rust-bus/maintainers | 2026-11-28 | 244 M | 55 |  | keep |
| `atomic-waker` | 1 | openkeri-net: always | team smol-rs/admins | 2023-09-25 | 297 M | 4 |  | keep |
| `autocfg` | 1 | openkeri: ed448, msgpack, schema, secp256k1, secp256r1 | cuviper, matklad | 2026-12-14 | 484 M | none |  | keep |
| `aws-lc-rs` | 1 | openkeri-net: always | team aws/aws-lc-rs-team | 2026-12-12 | 164 M | 381 | build script | see flagged |
| `aws-lc-sys` | 0.47 | openkeri-net: always | team aws/aws-lc-rs-team | 2026-12-12 | 165 M | 11254 | build script | see flagged |
| `base16ct` | 1 | openkeri: ed448, secp256k1, secp256r1 | team RustCrypto/formats | 2026-01-03 | 134 M | 4 |  | keep |
| `base64ct` | 1 | openkeri: always | team RustCrypto/formats | 2026-01-12 | 195 M | 4 |  | keep |
| `bit-set` | 0.8 | openkeri: schema | team contain-rs/owners | 2026-07-10 | 244 M | none |  | keep |
| `bit-vec` | 0.8 | openkeri: schema | team contain-rs/owners | 2026-11-10 | 290 M | none |  | keep |
| `bitflags` | 2 | openkeri: schema; openkeri-cli: always | one person: KodrAus | 2026-09-10 | 756 M | 2 |  | keep |
| `bitvec` | 1 | openkeri: ed448, secp256k1, secp256r1 | team ferrilab/maintainers | 2026-06-18 | 86.6 M | 385 |  | keep |
| `blake2` | 0.10 | openkeri: argon2, blake2, x25519 | team RustCrypto/hashes | 2026-08-26 | 80.2 M | 26 |  | keep |
| `blake3` | 1 | openkeri: always | one person: oconnor663 | 2026-12-01 | 84.5 M | 242 | build script | see flagged |
| `block-buffer` | 0.10 | openkeri: argon2, blake2, sha3, x25519 | team RustCrypto/utils | 2026-12-18 | 574 M | 4 |  | keep |
| `block-buffer` | 0.12 | openkeri: always | team RustCrypto/utils | 2026-12-18 | 574 M | 25 |  | keep |
| `borrow-or-share` | 0.2 | openkeri: schema | one person: yescallop | 2025-11-02 | 62.4 M | forbidden |  | keep |
| `bumpalo` | 3 | openkeri: always; openkeri-net: always | alexcrichton, fitzgen | 2026-11-13 | 272 M | 135 |  | keep |
| `bytecount` | 0.6 | openkeri: schema | one person: llogiq | 2025-06-03 | 80.4 M | 43 |  | keep |
| `bytes` | 1 | openkeri-cli: always; openkeri-net: always; openkeri-serve: always | team tokio-rs/core | 2026-11-17 | 435 M | 141 |  | keep |
| `cc` | 1 | openkeri: always; openkeri-net: always | the Rust project | 2026-12-18 | 516 M | 34 |  | keep |
| `cfg-if` | 1 | openkeri: always; openkeri-net: always | the Rust project | 2026-09-16 | 597 M | none |  | keep |
| `chacha20` | 0.10 | openkeri: hpke | team RustCrypto/stream-ciphers | 2026-08-27 | 312 M | 59 |  | keep |
| `chacha20poly1305` | 0.11 | openkeri: hpke | team RustCrypto/aeads | 2026-06-28 | 64.8 M | none |  | keep |
| `ciborium` | 0.2 | openkeri: cbor | team enarx/owners | 2024-01-24 | 107 M | none |  | see flagged |
| `ciborium-io` | 0.2 | openkeri: cbor | team enarx/owners | 2024-01-24 | 107 M | none |  | see flagged |
| `ciborium-ll` | 0.2 | openkeri: cbor | team enarx/owners | 2024-01-24 | 107 M | none |  | see flagged |
| `cipher` | 0.4 | openkeri: x25519 | team RustCrypto/traits | 2026-12-21 | 210 M | 2 |  | keep |
| `cipher` | 0.5 | openkeri: hpke | team RustCrypto/traits | 2026-12-21 | 210 M | forbidden |  | keep |
| `clap` | 4 | openkeri-cli: always | team rust-cli/maintainers, clap-rs/admins | 2026-11-24 | 349 M | forbidden |  | keep |
| `clap_builder` | 4 | openkeri-cli: always | team rust-cli/maintainers, clap-rs/admins | 2026-11-24 | 312 M | forbidden |  | keep |
| `clap_derive` | 4 | openkeri-cli: always | team clap-rs/admins | 2026-11-20 | 280 M | forbidden | macro | keep |
| `clap_lex` | 1 | openkeri-cli: always | team rust-cli/maintainers, clap-rs/admins | 2026-11-16 | 316 M | 6 |  | keep |
| `cmake` | 0.1 | openkeri-net: always | the Rust project | 2026-03-26 | 175 M | none |  | keep |
| `cmov` | 0.5 | openkeri: always | team RustCrypto/utils | 2026-05-28 | 152 M | 25 |  | keep |
| `const-oid` | 0.10 | openkeri: always | team RustCrypto/formats | 2026-11-10 | 353 M | 1 |  | keep |
| `constant_time_eq` | 0.6 | openkeri: always | one person: cesarb | 2026-11-25 | 139 M | 52 | build script | keep |
| `cpubits` | 0.1 | openkeri: ed448, secp256k1, secp256r1 | team RustCrypto/utils | 2026-04-28 | 76.1 M | none |  | keep |
| `cpufeatures` | 0.2 | openkeri: argon2, sha3, x25519 | team RustCrypto/utils | 2026-12-09 | 637 M | 9 |  | keep |
| `cpufeatures` | 0.3 | openkeri: always | team RustCrypto/utils | 2026-12-09 | 637 M | 11 |  | keep |
| `crunchy` | 0.2 | openkeri: cbor | one person: eira-fransham | 2025-06-25 | 157 M | none | build script | keep |
| `crypto-bigint` | 0.7 | openkeri: ed448, secp256k1, secp256r1 | team RustCrypto/crypto-bigint | 2026-12-07 | 131 M | 14 |  | keep |
| `crypto-common` | 0.1 | openkeri: argon2, blake2, sha3, x25519 | team RustCrypto/traits | 2026-05-19 | 567 M | forbidden |  | keep |
| `crypto-common` | 0.2 | openkeri: always | team RustCrypto/traits | 2026-05-19 | 567 M | forbidden |  | keep |
| `crypto_box` | 0.9 | openkeri: x25519 | team RustCrypto/nacl-compat | 2025-10-05 | 8.2 M | none |  | see flagged |
| `crypto_secretbox` | 0.1 | openkeri: x25519 | team RustCrypto/nacl-compat | 2025-10-05 | 10.9 M | forbidden |  | see flagged |
| `ctutils` | 0.4 | openkeri: always | team RustCrypto/utils | 2026-12-06 | 157 M | forbidden |  | keep |
| `curve25519-dalek` | 4 | openkeri: x25519 | team dalek-cryptography/curve-maintainers | 2026-11-29 | 149 M | 35 | build script | keep |
| `curve25519-dalek` | 5 | openkeri: always | team dalek-cryptography/curve-maintainers | 2026-11-29 | 149 M | 33 | build script | keep |
| `curve25519-dalek-derive` | 0.1 | openkeri: always | one person: rozbb | 2023-10-31 | 115 M | 5 | macro | keep |
| `data-encoding` | 2 | openkeri: schema | one person: ia0 | 2026-08-03 | 211 M | 6 |  | keep |
| `der` | 0.8 | openkeri: always | team RustCrypto/formats | 2026-10-25 | 231 M | 4 |  | keep |
| `digest` | 0.10 | openkeri: argon2, blake2, sha3, x25519 | team RustCrypto/traits | 2026-05-03 | 581 M | forbidden |  | keep |
| `digest` | 0.11 | openkeri: always | team RustCrypto/traits | 2026-05-03 | 581 M | forbidden |  | keep |
| `dunce` | 1 | openkeri-net: always | one person: kornelski | 2024-08-04 | 190 M | none |  | keep |
| `ecdsa` | 0.17 | openkeri: secp256k1, secp256r1 | team RustCrypto/signatures | 2026-12-09 | 120 M | none |  | keep |
| `ed25519` | 3 | openkeri: always | team RustCrypto/signatures | 2026-05-03 | 120 M | forbidden |  | keep |
| `ed25519-dalek` | 3 | openkeri: always | team dalek-cryptography/ed25519-maintainers | 2026-07-06 | 119 M | none |  | keep |
| `ed448-goldilocks-plus` | 0.18 | openkeri: ed448 | one person: mikelodder7 (fork of crate-crypto/Ed448-Goldilocks) | 2026-12-03 | 0.2 M | 4 |  | see flagged |
| `elliptic-curve` | 0.14 | openkeri: ed448, secp256k1, secp256r1 | team RustCrypto/elliptic-curves | 2026-10-25 | 124 M | 4 |  | keep |
| `email_address` | 0.2 | openkeri: schema | one person: johnstonskj | 2026-12-18 | 68.4 M | none |  | keep |
| `equivalent` | 1 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | one person: cuviper | 2026-10-13 | 449 M | none |  | keep |
| `errno` | 0.3 | openkeri-cli: always; openkeri-net: always; openkeri-serve: always | lambda-fairy, sunfishcode | 2026-11-12 | 405 M | 12 |  | keep |
| `fancy-regex` | 0.20 | openkeri: schema | team fancy-regex/crate-owners | 2026-12-21 | 149 M | none |  | keep |
| `ff` | 0.14 | openkeri: ed448, secp256k1, secp256r1 | ebfull, str4d | 2026-05-30 | 126 M | forbidden |  | keep |
| `fiat-crypto` | 0.2 | openkeri: x25519 | one person: JasonGross | 2025-06-04 | 70.8 M | none |  | keep |
| `fiat-crypto` | 0.3 | openkeri: always | one person: JasonGross | 2025-06-04 | 70.8 M | none |  | keep |
| `find-msvc-tools` | 0.1 | openkeri: always; openkeri-net: always | the Rust project | 2026-12-11 | 444 M | 60 |  | keep |
| `fluent-uri` | 0.4 | openkeri: schema | one person: yescallop | 2025-11-04 | 74.3 M | forbidden |  | keep |
| `foldhash` | 0.2 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | one person: orlp | 2025-08-23 | 478 M | 10 |  | keep |
| `fs_extra` | 1 | openkeri-net: always | one person: webdesus | 2023-02-03 | 156 M | none |  | keep |
| `funty` | 2 | openkeri: ed448, secp256k1, secp256r1 | team ferrilab/maintainers | 2023-01-29 | 83.1 M | none |  | keep |
| `futures-core` | 0.3 | openkeri: always; openkeri-net: always | the Rust project | 2026-08-11 | 410 M | 5 |  | keep |
| `futures-task` | 0.3 | openkeri: always; openkeri-net: always | the Rust project | 2026-08-11 | 405 M | 64 |  | keep |
| `futures-util` | 0.3 | openkeri: always; openkeri-net: always | the Rust project | 2026-08-11 | 407 M | 136 |  | keep |
| `generic-array` | 0.14 | openkeri: argon2, blake2, sha3, x25519 | fizyk20, novacrazy | 2026-08-13 | 374 M | 78 | build script | keep |
| `getrandom` | 0.2 | openkeri: entropy; openkeri-json: wasm | team rust-random/maintainers | 2026-12-07 | 1091 M | 56 |  | keep |
| `getrandom` | 0.3 | openkeri: schema | team rust-random/maintainers | 2026-12-07 | 1091 M | 92 | build script | keep |
| `getrandom` | 0.4 | openkeri: always; openkeri-net: always | team rust-random/maintainers | 2026-12-07 | 1091 M | 109 | build script | keep |
| `group` | 0.14 | openkeri: ed448, secp256k1, secp256r1 | ebfull, str4d | 2026-06-01 | 125 M | none |  | keep |
| `half` | 2 | openkeri: cbor | one person: VoidStarKat | 2025-10-14 | 203 M | 84 |  | keep |
| `hash2curve` | 0.14 | openkeri: ed448 | tarcieri, mikelodder7 | 2026-06-24 | 1.9 M | forbidden |  | keep |
| `hashbrown` | 0.17 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | the Rust project | 2026-11-22 | 1178 M | 442 |  | keep |
| `heck` | 0.5 | openkeri: schema; openkeri-cli: always | withoutboats, jplatte | 2024-03-12 | 480 M | forbidden |  | keep |
| `hkdf` | 0.13 | openkeri: hpke | team RustCrypto/kdfs | 2026-03-30 | 169 M | none |  | keep |
| `hmac` | 0.13 | openkeri: codes, hkdf, secp256k1, secp256r1 | team RustCrypto/macs | 2026-03-29 | 321 M | none |  | keep |
| `hpke` | 0.15 | openkeri: hpke | one person: rozbb | 2026-12-13 | 21.4 M | none |  | see flagged |
| `http` | 1 | openkeri-net: always | carllerche, seanmonstar | 2026-12-01 | 432 M | 63 |  | keep |
| `http-body` | 1 | openkeri-net: always | team hyperium/http-util | 2026-07-13 | 375 M | 2 |  | keep |
| `http-body-util` | 0.1 | openkeri-net: always | one person: seanmonstar | 2026-08-12 | 294 M | 1 |  | keep |
| `httparse` | 1 | openkeri-net: always | one person: seanmonstar | 2025-03-03 | 327 M | 77 | build script | keep |
| `httpdate` | 1 | openkeri-net: always | one person: pyfisch | 2026-12-14 | 256 M | forbidden |  | keep |
| `hybrid-array` | 0.4 | openkeri: always | team RustCrypto/utils | 2026-12-09 | 234 M | 37 |  | keep |
| `hyper` | 1 | openkeri-net: always | team hyperium/core | 2026-12-07 | 372 M | 57 |  | keep |
| `hyper-util` | 0.1 | openkeri-net: always | one person: seanmonstar | 2026-12-09 | 297 M | 17 |  | keep |
| `indexmap` | 2 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | bluss, cuviper | 2026-12-12 | 624 M | 12 |  | keep |
| `inout` | 0.1 | openkeri: x25519 | team RustCrypto/utils | 2026-11-07 | 202 M | 22 |  | keep |
| `inout` | 0.2 | openkeri: hpke | team RustCrypto/utils | 2026-11-07 | 202 M | 30 |  | keep |
| `itoa` | 1 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | one person: dtolnay | 2026-11-09 | 568 M | none |  | keep |
| `jobserver` | 0.1 | openkeri: always; openkeri-net: always | the Rust project | 2026-12-16 | 268 M | 30 |  | keep |
| `js-sys` | 0.3 | openkeri: always; openkeri-net: always | team wasm-bindgen/wasm-bindgen-publish | 2026-10-30 | 217 M | 22 |  | keep |
| `jsonschema` | 0.64 | openkeri: schema | one person: Stranger6667 | 2026-12-20 | 64.6 M | none |  | see flagged |
| `jsonschema-regex` | 0.64 | openkeri: schema | one person: Stranger6667 | 2026-12-20 | 30.6 M | none |  | keep |
| `jsonschema-value` | 0.64 | openkeri: schema | one person: Stranger6667 | 2026-12-20 | 26.7 M | 156 | build script | keep |
| `k256` | 0.14 | openkeri: secp256k1 | team RustCrypto/elliptic-curves | 2026-07-08 | 31.9 M | forbidden |  | see flagged |
| `keccak` | 0.1 | openkeri: sha3 | team RustCrypto/hashes | 2026-12-16 | 76.1 M | 5 |  | keep |
| `keccak` | 0.2 | openkeri: ed448 | team RustCrypto/hashes | 2026-12-16 | 76.1 M | 10 |  | keep |
| `kem` | 0.3 | openkeri: hpke, only with `--cfg openkeri_unstable` | tarcieri, newpavlov, team RustCrypto/traits | 2026-04-03 | 18.5 M | forbidden |  | keep |
| `libc` | 0.2 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-store: always | the Rust project | 2026-12-20 | 629 M | 727 | build script | keep |
| `linux-raw-sys` | 0.12 | openkeri-cli: always | one person: sunfishcode | 2025-12-23 | 452 M | 6930 |  | keep |
| `lock_api` | 0.4 | openkeri: schema | faern, Amanieu | 2026-10-21 | 370 M | 297 |  | keep |
| `memchr` | 2 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | one person: BurntSushi | 2026-12-06 | 600 M | 316 |  | keep |
| `micromap` | 0.3 | openkeri: schema | one person: yegor256 | 2026-03-11 | 41.7 M | 59 |  | keep |
| `mio` | 1 | openkeri-cli: always; openkeri-net: always; openkeri-serve: always | team tokio-rs/mio-core | 2026-12-11 | 414 M | 146 |  | keep |
| `ml-dsa` | 0.1 | openkeri: ml-dsa | team RustCrypto/signatures | 2026-12-09 | 8.7 M | none |  | see flagged |
| `ml-kem` | 0.3 | openkeri: hpke, only with `--cfg openkeri_unstable` | tarcieri, team RustCrypto/kems | 2026-12-12 | 18.4 M | none |  | see flagged |
| `module-lattice` | 0.2 | openkeri: ml-dsa | team RustCrypto/signatures, RustCrypto/kems | 2026-12-12 | 17.4 M | none |  | keep |
| `num-bigint` | 0.4 | openkeri: schema | one person: cuviper | 2026-07-05 | 303 M | 8 |  | keep |
| `num-cmp` | 0.1 | openkeri: schema | one person: lifthrasiir | 2017-03-02 | 56.4 M | none |  | keep |
| `num-integer` | 0.1 | openkeri: schema | one person: cuviper | 2026-08-12 | 297 M | none |  | keep |
| `num-traits` | 0.2 | openkeri: ed448, msgpack, schema, secp256k1, secp256r1 | one person: cuviper | 2024-05-03 | 418 M | 1 | build script | keep |
| `once_cell` | 1 | openkeri: schema; openkeri-net: always | matklad, vorner | 2026-03-12 | 507 M | 47 |  | keep |
| `opaque-debug` | 0.3 | openkeri: x25519 | team RustCrypto/utils | 2026-02-06 | 109 M | none |  | keep |
| `outref` | 0.5 | openkeri: schema | one person: Nugine | 2025-01-15 | 112 M | 18 |  | keep |
| `p256` | 0.14 | openkeri: secp256r1 | team RustCrypto/elliptic-curves | 2026-07-03 | 106 M | none |  | see flagged |
| `parking_lot` | 0.12 | openkeri: schema | faern, Amanieu | 2026-10-21 | 371 M | 86 |  | keep |
| `parking_lot_core` | 0.9 | openkeri: schema | faern, Amanieu | 2026-10-21 | 378 M | 139 | build script | keep |
| `password-hash` | 0.5 | openkeri: argon2 | team RustCrypto/traits | 2026-04-08 | 62.0 M | forbidden |  | keep |
| `pem-rfc7468` | 1 | openkeri: always | team RustCrypto/formats | 2025-11-08 | 166 M | 1 |  | keep |
| `percent-encoding` | 2 | openkeri: schema | team servo/cargo-publish, servo/rust-url | 2025-08-21 | 382 M | none |  | keep |
| `pin-project-lite` | 0.2 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always | one person: taiki-e | 2026-12-02 | 437 M | 12 |  | keep |
| `pkcs8` | 0.11 | openkeri: always | team RustCrypto/formats | 2026-04-27 | 184 M | forbidden |  | keep |
| `pkg-config` | 0.3 | openkeri-net: always | the Rust project | 2026-08-14 | 352 M | none |  | keep |
| `poly1305` | 0.8 | openkeri: x25519 | team RustCrypto/macs | 2026-07-08 | 75.6 M | 50 |  | keep |
| `poly1305` | 0.9 | openkeri: hpke | team RustCrypto/macs | 2026-07-08 | 75.6 M | 50 |  | keep |
| `primefield` | 0.14 | openkeri: secp256k1, secp256r1 | one person: tarcieri | 2026-06-24 | 37.5 M | forbidden |  | keep |
| `primeorder` | 0.14 | openkeri: secp256k1, secp256r1 | team RustCrypto/elliptic-curves | 2026-07-03 | 103 M | none |  | keep |
| `proc-macro2` | 1 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | one person: dtolnay | 2026-07-19 | 621 M | 4 | build script | keep |
| `quote` | 1 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | one person: dtolnay | 2026-07-19 | 629 M | none | build script | keep |
| `r-efi` | 5 | openkeri: schema | one person: dvdhrm | 2026-11-13 | 307 M | 6 |  | keep |
| `r-efi` | 6 | openkeri: always; openkeri-net: always | one person: dvdhrm | 2026-11-13 | 307 M | 323 |  | keep |
| `radium` | 0.7 | openkeri: ed448, secp256k1, secp256r1 | team ferrilab/maintainers | 2025-07-09 | 84.3 M | none | build script | keep |
| `rand_core` | 0.10 | openkeri: always; openkeri-net: always | team rust-random/maintainers | 2026-09-02 | 842 M | none |  | keep |
| `rand_core` | 0.6 | openkeri: argon2, blake2, sha3, x25519 | team rust-random/maintainers | 2026-09-02 | 842 M | 2 |  | keep |
| `redb` | 5 | openkeri-store: always | one person: cberner | 2026-12-02 | 8.7 M | 39 | build script | see flagged |
| `redox_syscall` | 0.5 | openkeri: schema | jackpot51, 4lDO2 | 2026-11-21 | 237 M | 178 |  | keep |
| `ref-cast` | 1 | openkeri: schema | one person: dtolnay | 2026-08-19 | 195 M | 4 | build script | keep |
| `ref-cast-impl` | 1 | openkeri: schema | one person: dtolnay | 2026-08-19 | 195 M | 3 | macro | keep |
| `referencing` | 0.64 | openkeri: schema | one person: Stranger6667 | 2026-12-20 | 57.2 M | none |  | keep |
| `regex` | 1 | openkeri: schema | the Rust project | 2026-11-18 | 424 M | 2 |  | keep |
| `regex-automata` | 0.4 | openkeri: schema | the Rust project | 2026-11-18 | 467 M | 42 |  | keep |
| `regex-syntax` | 0.8 | openkeri: schema | the Rust project | 2026-11-18 | 482 M | forbidden |  | keep |
| `rfc6979` | 0.6 | openkeri: secp256k1, secp256r1 | team RustCrypto/signatures | 2026-06-30 | 118 M | none |  | keep |
| `rmp` | 0.8 | openkeri: msgpack | team rust-bus/maintainers | 2025-12-23 | 41.6 M | 1 |  | keep |
| `rmp-serde` | 1 | openkeri: msgpack | kornelski, 3Hren | 2025-12-23 | 37.9 M | forbidden |  | keep |
| `rpassword` | 7 | openkeri-cli: always | one person: conradkleinespel | 2026-12-24 | 17.3 M | 20 |  | see flagged |
| `rtoolbox` | 0.0.6 | openkeri-cli: always | one person: conradkleinespel | 2026-12-22 | 15.8 M | 15 |  | see flagged |
| `rustc_version` | 0.4 | openkeri: always | Kimundi, djc | 2024-08-28 | 308 M | none |  | keep |
| `rustix` | 1 | openkeri-cli: always | one person: sunfishcode | 2026-12-22 | 482 M | 1597 | build script | keep |
| `rustls` | 0.23 | openkeri-net: always | team rustls/publishers | 2026-12-18 | 368 M | forbidden | build script | keep |
| `rustls-pki-types` | 1 | openkeri-net: always | team rustls/publishers | 2026-11-10 | 319 M | 2 |  | keep |
| `rustls-webpki` | 0.103 | openkeri-net: always | team rustls/publishers | 2026-11-29 | 359 M | none |  | keep |
| `rustversion` | 1 | openkeri: always; openkeri-net: always | one person: dtolnay | 2026-07-07 | 378 M | none | build script and macro | keep |
| `salsa20` | 0.10 | openkeri: x25519 | team RustCrypto/stream-ciphers | 2026-03-30 | 45.3 M | forbidden |  | keep |
| `scopeguard` | 1 | openkeri: schema | bluss, Amanieu | 2023-07-17 | 360 M | none |  | keep |
| `sec1` | 0.8 | openkeri: ed448, secp256k1, secp256r1 | team RustCrypto/formats | 2026-03-31 | 124 M | forbidden |  | keep |
| `semver` | 1 | openkeri: always | one person: dtolnay | 2026-04-04 | 380 M | 47 |  | keep |
| `serde` | 1 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | team serde-rs/publish | 2026-12-08 | 567 M | 1 | build script | keep |
| `serde_core` | 1 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | team serde-rs/publish | 2026-12-08 | 526 M | 1 | build script | keep |
| `serde_derive` | 1 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | team serde-rs/publish | 2026-12-08 | 552 M | none | macro | keep |
| `serde_json` | 1 | openkeri: always; openkeri-cli: always; openkeri-json: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | team serde-rs/publish | 2026-12-07 | 571 M | 9 | build script | keep |
| `sha1` | 0.11 | openkeri: codes | team RustCrypto/hashes | 2026-07-10 | 310 M | 7 |  | keep |
| `sha2` | 0.11 | openkeri: always | team RustCrypto/hashes | 2026-11-30 | 533 M | 40 |  | keep |
| `sha3` | 0.10 | openkeri: sha3 | team RustCrypto/hashes | 2026-05-15 | 78.7 M | forbidden |  | keep |
| `sha3` | 0.12 | openkeri: ed448 | team RustCrypto/hashes | 2026-05-15 | 78.7 M | forbidden |  | keep |
| `shake` | 0.1 | openkeri: ed448 | team RustCrypto/hashes | 2026-05-15 | 15.5 M | forbidden |  | keep |
| `shlex` | 2 | openkeri: always; openkeri-net: always | comex, fenhl | 2026-05-17 | 495 M | 6 |  | keep |
| `signal-hook-registry` | 1 | openkeri-cli: always; openkeri-net: always; openkeri-serve: always | team rust-bus/maintainers | 2026-12-05 | 309 M | 35 |  | keep |
| `signature` | 3 | openkeri: always | team RustCrypto/traits | 2026-05-02 | 217 M | forbidden |  | keep |
| `slab` | 0.4 | openkeri: always; openkeri-net: always | team tokio-rs/core | 2026-01-31 | 392 M | 6 |  | keep |
| `smallvec` | 1 | openkeri: schema; openkeri-net: always | team servo/cargo-publish | 2026-12-19 | 504 M | 80 |  | keep |
| `socket2` | 0.6 | openkeri-cli: always; openkeri-net: always; openkeri-serve: always | the Rust project | 2026-12-11 | 478 M | 227 |  | keep |
| `spki` | 0.8 | openkeri: always | team RustCrypto/formats | 2026-10-05 | 206 M | forbidden |  | keep |
| `sponge-cursor` | 0.1 | openkeri: ed448 | team RustCrypto/utils | 2026-05-08 | 22.3 M | 5 |  | keep |
| `strum` | 0.28 | openkeri: schema | one person: Peternator7 | 2026-02-22 | 247 M | none |  | keep |
| `strum_macros` | 0.28 | openkeri: schema | one person: Peternator7 | 2026-02-22 | 249 M | none | macro | keep |
| `subtle` | 2 | openkeri: always; openkeri-net: always | team dalek-cryptography/subtle-maintainers | 2024-06-24 | 330 M | 2 |  | see flagged |
| `syn` | 2 | openkeri: always | one person: dtolnay | 2026-11-09 | 1195 M | 36 |  | keep |
| `syn` | 3 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | one person: dtolnay | 2026-11-09 | 1195 M | 37 |  | keep |
| `tap` | 1 | openkeri: ed448, secp256k1, secp256r1 | myrrlyn, darfink (fork of darfink/tap-rs) | 2021-02-13 | 87.2 M | none |  | keep |
| `terminal_size` | 0.4 | openkeri-cli: always | one person: eminence | 2026-03-23 | 62.2 M | 6 |  | keep |
| `tokio` | 1 | openkeri-cli: always; openkeri-net: always; openkeri-serve: always | team tokio-rs/core | 2026-12-20 | 401 M | 1047 |  | keep |
| `tokio-macros` | 2 | openkeri-cli: always; openkeri-net: always; openkeri-serve: always | team tokio-rs/core | 2026-07-29 | 335 M | none | macro | keep |
| `tokio-rustls` | 0.26 | openkeri-net: always | team rustls/publishers | 2026-09-28 | 312 M | none |  | keep |
| `try-lock` | 0.2 | openkeri-net: always | one person: seanmonstar | 2023-12-07 | 276 M | 1 |  | keep |
| `turboshake` | 0.7 | openkeri: hpke, only with `--cfg openkeri_unstable` | newpavlov, team RustCrypto/hashes | 2026-05-15 | 2.1 M | forbidden |  | keep |
| `typenum` | 1 | openkeri: always | one person: paholg | 2026-05-29 | 419 M | forbidden |  | keep |
| `unicode-general-category` | 1 | openkeri: schema | team yeslogic/developers-prince | 2025-09-16 | 65.4 M | none | build script | keep |
| `unicode-ident` | 1 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | one person: dtolnay | 2026-10-12 | 615 M | 2 |  | keep |
| `universal-hash` | 0.5 | openkeri: x25519 | team RustCrypto/traits | 2026-02-27 | 138 M | 1 |  | keep |
| `universal-hash` | 0.6 | openkeri: hpke | team RustCrypto/traits | 2026-02-27 | 138 M | forbidden |  | keep |
| `untrusted` | 0.9 | openkeri-net: always | one person: briansmith | 2021-07-13 | 371 M | none |  | keep |
| `uuid-simd` | 0.8 | openkeri: schema | one person: Nugine | 2022-12-28 | 53.2 M | 43 |  | keep |
| `version_check` | 0.9 | openkeri: argon2, blake2, schema, sha3, x25519 | one person: SergioBenitez | 2024-07-25 | 402 M | none |  | keep |
| `vsimd` | 0.8 | openkeri: schema | one person: Nugine | 2022-12-28 | 110 M | 488 |  | keep |
| `want` | 0.3 | openkeri-net: always | one person: seanmonstar | 2026-10-05 | 285 M | none |  | keep |
| `wasi` | 0.11 | openkeri: entropy; openkeri-cli: always; openkeri-net: always; openkeri-serve: always | alexcrichton, sunfishcode | 2025-09-15 | 236 M | 62 |  | keep |
| `wasip2` | 1 | openkeri: schema | alexcrichton, Bytecode Alliance | 2026-12-03 | 150 M | 742 |  | keep |
| `wasm-bindgen` | 0.2 | openkeri: always; openkeri-json: wasm; openkeri-net: always | team wasm-bindgen/wasm-bindgen-publish | 2026-10-30 | 234 M | 126 | build script | keep |
| `wasm-bindgen-macro` | 0.2 | openkeri: always; openkeri-net: always | team wasm-bindgen/wasm-bindgen-publish | 2026-10-30 | 233 M | none | macro | keep |
| `wasm-bindgen-macro-support` | 0.2 | openkeri: always; openkeri-net: always | team wasm-bindgen/wasm-bindgen-publish | 2026-10-30 | 234 M | 22 |  | keep |
| `wasm-bindgen-shared` | 0.2 | openkeri: always; openkeri-net: always | team wasm-bindgen/wasm-bindgen-publish | 2026-10-30 | 233 M | none | build script | keep |
| `webpki-roots` | 1 | openkeri-net: always | team rustls/publishers | 2026-11-10 | 334 M | forbidden |  | keep |
| `windows-link` | 0.2 | openkeri: schema; openkeri-cli: always; openkeri-net: always; openkeri-serve: always | kennykerr (Microsoft) | 2026-11-30 | 269 M | none |  | keep |
| `windows-sys` | 0.61 | openkeri-cli: always; openkeri-net: always; openkeri-serve: always | kennykerr (Microsoft) | 2026-11-30 | 636 M | 12324 |  | keep |
| `wit-bindgen` | 0.57 | openkeri: schema | Bytecode Alliance | 2026-12-11 | 185 M | 244 | build script | keep |
| `wnaf` | 0.14 | openkeri: secp256k1, secp256r1 | one person: tarcieri | 2026-09-03 | 35.9 M | forbidden |  | keep |
| `wyz` | 0.5 | openkeri: ed448, secp256k1, secp256r1 | one person: myrrlyn | 2022-11-16 | 83.5 M | 16 |  | keep |
| `x-wing` | 0.1 | openkeri: hpke, only with `--cfg openkeri_unstable` | tarcieri, team RustCrypto/kems | 2026-10-01 | 3.6 M | none |  | see flagged |
| `x25519-dalek` | 3 | openkeri: hpke | team dalek-cryptography/x25519-maintainers | 2026-07-06 | 53.9 M | none |  | keep |
| `zerocopy` | 0.8 | openkeri: cbor, schema | jswrenn, joshlf | 2026-11-25 | 428 M | 495 | build script | keep |
| `zerocopy-derive` | 0.8 | openkeri: cbor, schema | one person: joshlf | 2026-11-25 | 299 M | 819 | macro | keep |
| `zeroize` | 1 | openkeri: always; openkeri-c: always; openkeri-cli: always; openkeri-json: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always | team RustCrypto/utils | 2026-11-17 | 361 M | 18 |  | keep |
| `zeroize_derive` | 1 | openkeri: hpke | team RustCrypto/utils | 2026-06-12 | 167 M | forbidden | macro | keep |
| `zmij` | 1 | openkeri: always; openkeri-cli: always; openkeri-net: always; openkeri-serve: always; openkeri-tsp: always; openkeri-vlei: always; openkeri-webs: always; openkeri-webs-net: always | one person: dtolnay | 2026-07-13 | 477 M | 4 | build script | keep |

## Dependencies of tests and tools only

No published crate contains these.

| Crate | Version line | Brought in by | Owners on crates.io | Last release | Downloads, 90 days | `unsafe` | Runs when building | Recommended |
|---|---|---|---|---|---|---|---|---|
| `arbitrary` | 1 | fuzz | team rust-fuzz/publishers | 2026-10-06 | 67.7 M | 5 |  | keep |
| `core_detect` | 1 | tests | one person: thomcc | 2021-05-09 | 98.6 M | 7 |  | keep |
| `libfuzzer-sys` | 0.4 | fuzz | frewsxcv, fitzgen, nagisa and 2 more | 2026-06-04 | 28.7 M | 4 | build script | keep |
| `proptest` | 1 | tests | team proptest-rs/publish | 2026-10-10 | 108 M | 5 |  | keep |
| `r-efi` | 7 | fuzz | one person: dvdhrm | 2026-11-13 | 307 M | 341 |  | keep |
| `rand` | 0.10 | tests | team rust-random/maintainers | 2026-12-09 | 835 M | 14 |  | keep |
| `rand_xorshift` | 0.5 | tests | team rust-random/maintainers | 2026-02-02 | 121 M | forbidden |  | keep |
| `unarray` | 0.1 | tests | one person: cameron1024 | 2022-11-30 | 105 M | 9 |  | keep |

## In a lock file, and not built

Cargo writes these to a lock file for a feature that is off. `cargo tree` finds no build that uses them.

| Crate | Version line | Brought in by | Owners on crates.io | Last release | Downloads, 90 days | `unsafe` | Runs when building | Recommended |
|---|---|---|---|---|---|---|---|---|
| `addchain` | 0.3 | nothing builds it | one person: str4d | 2026-11-11 | 2.8 M | none |  | keep |
| `ff_derive` | 0.14 | nothing builds it | ebfull, str4d | 2026-05-30 | 1.8 M | none | macro | keep |
| `ring` | 0.17 | nothing builds it | one person: briansmith | 2025-03-11 | 312 M | 228 | build script | keep |
| `windows-sys` | 0.52 | nothing builds it | kennykerr (Microsoft) | 2026-11-30 | 636 M | 3411 |  | keep |
| `windows-targets` | 0.52 | nothing builds it | kennykerr (Microsoft) | 2025-10-06 | 340 M | none |  | keep |
| `windows_aarch64_gnullvm` | 0.52 | nothing builds it | kennykerr (Microsoft) | 2025-10-06 | 320 M | none | build script | keep |
| `windows_aarch64_msvc` | 0.52 | nothing builds it | kennykerr (Microsoft) | 2025-10-06 | 327 M | none | build script | keep |
| `windows_i686_gnu` | 0.52 | nothing builds it | kennykerr (Microsoft) | 2025-10-06 | 325 M | none | build script | keep |
| `windows_i686_gnullvm` | 0.52 | nothing builds it | kennykerr (Microsoft) | 2025-10-06 | 228 M | none | build script | keep |
| `windows_i686_msvc` | 0.52 | nothing builds it | kennykerr (Microsoft) | 2025-10-06 | 325 M | none | build script | keep |
| `windows_x86_64_gnu` | 0.52 | nothing builds it | kennykerr (Microsoft) | 2025-10-06 | 330 M | none | build script | keep |
| `windows_x86_64_gnullvm` | 0.52 | nothing builds it | kennykerr (Microsoft) | 2025-10-06 | 320 M | none | build script | keep |
| `windows_x86_64_msvc` | 0.52 | nothing builds it | kennykerr (Microsoft) | 2025-10-06 | 344 M | none | build script | keep |
