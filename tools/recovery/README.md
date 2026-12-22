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
   the recovery key alone (`recovery.rotate`). "Read the log" lists the
   interactions since the last rotation (`recovery.places`), and the
   person chooses where the rotation goes. At the end of the log it drops
   nothing. At an earlier interaction it takes the place of that one and
   all after it, for interactions a stolen passkey key signed (KERI rule
   A0). It cannot go before the last rotation. Where the log holds two
   versions of one event, the rotation goes at that event or earlier, so
   that it takes the place of both.
3. Where the identifier's witnesses ask for codes (`codes`), and the service
   that made the identifier gave the secret of its codes at each witness, it
   writes a command per witness that posts the rotation to the witness's
   `/receipts` with a code (`codes.authorization`). The page still sends
   nothing: the person runs the commands on a device with the network on,
   within ten minutes, the time a witness takes a code for. The secrets are
   pasted as a list of `{"witness", "url", "secret"}`, or as the whole file
   they came in, whose `witnessCodes` holds that list.

The keys follow `keep::Derived`: the seed of a key is HKDF-SHA-256 of the
secret, with an empty salt and the path `{stem}/{ridx}/{kidx}` as the info.
The recovery key is at `keri-recovery-v1/0/0`.

## Build

```sh
tools/repeatable/build.sh dist
```

The page is `dist/openkeri-recovery-<version>.html`. The script builds the
crate with wasm-pack for `--target no-modules`, and `build.py` puts the
result in the page. Two builds of one commit are the same bytes, so the page
can be built again and checked against a release.
[`tools/repeatable/README.md`](../repeatable/README.md) says how.

Check a published page against the release's `SHA256SUMS.txt` before using
it.
