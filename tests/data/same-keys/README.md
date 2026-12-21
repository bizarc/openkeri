# The same keys everywhere

`vectors.json` holds the keys this crate makes from fixed inputs. It is test
plan item 6.1: Rust, the WebAssembly build in Node, and WebCrypto in
browsers must make the same key for every vector.

## What is covered

- **salt** (10): a salt in keripy's form, a stem, a cost tier and a place
  give a seed by Argon2id (`keep.key`), then an Ed25519 key. The tiers are
  test, low, medium and high. The places run from 0 to 2^64 - 1, and one key
  is not transferable.
- **passcode** (2): keripy's key from a passcode (`keep.passcode`), at the
  test and low tiers.
- **passkey** (19): a secret gives a seed by HKDF-SHA-256 at the path
  `{stem}/{ridx}/{kidx}` (`keep.derive`), then an Ed25519 key and its
  digest. The secrets run from 32 bytes to 1024, and include 64 and 65
  bytes, either side of the HMAC block. The places run from 0 to 2^64 - 1.
  One stem is not ASCII.
- **recovery** (7): a recovery code gives the recovery key and its digest
  (`recovery.key`), and the seed that `keep::Derived` makes.
- **inception** (2): the keys and next-key digests of an identifier made
  from a passkey and a recovery code, and its inception event.

A secret or a code is URL-safe Base64 with no padding. The crate leaves out
every character that is white space in Unicode, so the vectors write some
codes in groups of four, over lines, or with spaces outside ASCII. Case
matters: a letter in another case is another code. Padding and the
characters `+` and `/` are refused. `tests/same_keys.rs` checks both.

## Where the vectors run

- `tests/same_keys.rs` makes every vector again, through the JSON interface
  and through `keep` directly. The medium and high tiers run in release.
- `tools/same-keys/node.mjs` checks every vector in Node, through the
  WebAssembly and through WebCrypto.
- `tools/same-keys/browsers.mjs` runs the same checks in a page, in
  Playwright's Chromium, Firefox and WebKit, and in the Safari app through
  `safaridriver`.

WebCrypto has no Argon2id and no Blake3. So a salt's seed and every digest
come from the WebAssembly. WebCrypto checks each HKDF seed, and the Ed25519
key of every seed. Where a browser has no Ed25519 in WebCrypto, the check
takes that step through the WebAssembly and says so. Every engine below had
it.

A number past 2^53 has no exact JavaScript number. The checks write each
place into the arguments as the decimal text the file holds.

## Engines

Run on 21 December 2026, on macOS 15 (Intel), every vector the same:

| Engine | Version | Ed25519 |
|---|---|---|
| Rust | 1.98.0 | `ed25519-dalek` |
| Node | 22.16.0 (V8 12.4, OpenSSL 3.0.16) | WebCrypto |
| Chromium (Playwright 1.66.1) | 161.0.8219.4 | WebCrypto |
| Firefox (Playwright 1.66.1) | 162.0.1 | WebCrypto |
| WebKit (Playwright 1.66.1) | 27.2 | WebCrypto |

CI's `same-keys` job runs the same on Linux, with Node 22 and the browsers
of the Playwright version that `tools/same-keys/package-lock.json` pins. Its
`same-keys-safari` job runs the Safari app on macOS. Each run prints the
versions it used.

## Make the file again

```sh
SAME_KEYS_WRITE=1 cargo test --release --test same_keys -- --include-ignored
```

Then run the checks:

```sh
wasm-pack build --release --target web --out-dir target/same-keys/web --out-name openkeri -- --features wasm
node tools/same-keys/node.mjs
cd tools/same-keys && npm ci && npx playwright install chromium firefox webkit && cd ../..
node tools/same-keys/browsers.mjs chromium firefox webkit
```

The vectors are left out of the published crate (`exclude` in `Cargo.toml`).
