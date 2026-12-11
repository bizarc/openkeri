# The recovery page

`recovery.html` is the source of the recovery page that each release
publishes as `openkeri-recovery-<version>.html`. The published page is one
file that holds the crate's WebAssembly, and its content security policy
forbids every network request. It opens from a file, with the network off.

It does two things, on the device alone:

1. It makes a recovery code: 32 random bytes from the browser, shown once
   in URL-safe Base64. It gives the digest of the recovery key, which an
   identifier commits to as one of its next keys. The code is not stored.
2. With a recovery code, the identifier's key event log and the next-key
   digests of a new wallet, it writes and signs the rotation that reveals
   the recovery key alone (`recovery.rotate`).

The keys follow `keep::Derived`: the seed of a key is HKDF-SHA-256 of the
secret, with an empty salt and the path `{stem}/{ridx}/{kidx}` as the info.
The recovery key is at `keri-recovery-v1/0/0`.

## Build

```sh
wasm-pack build --release --target no-modules --out-dir stage/nomodules --out-name openkeri -- --features wasm
python3 tools/recovery/build.py stage/nomodules <version> openkeri-recovery-<version>.html
```

Check a published page against the release's `SHA256SUMS.txt` before using
it.
