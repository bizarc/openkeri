# An exit, and a real wallet that takes over

An identifier made from a passkey commits to two next keys: the passkey's and a
recovery code's. The recovery code can move it to another wallet with one
rotation, the exit rotation (`recovery rotate`, `keep::exit_rotation`). These
checks do that, and then use a real KERI wallet to show that it controls the
identifier afterwards. The pass bar is that the wallet signs the next rotation.

| Wallet | Where it runs in CI |
|---|---|
| keripy, with its command line `kli` | the `keripy` job, for each keripy version it runs |
| Signify-TS with KERIA | the `keria` job, for each pair of versions it runs |

## The flow

`check.sh` does the same for both wallets:

1. This crate's command line makes the identifier, with this crate's witness and
   two next keys of which either one rotates alone. An interaction follows.
2. The wallet makes its keys and gives the digest of its next key.
3. The recovery code signs the exit rotation to that digest, and the witness
   receipts it.
4. The wallet takes the log from the witness, by the identifier's introduction.
5. The wallet makes the identifier one of its own.
6. The wallet signs a rotation and then an interaction, with its own commands.
7. A new store of this crate's, which knows nothing of the exit, takes the log
   from the witness. It holds five events, with the wallet's key alone, and the
   witness has a receipt for each.
8. The recovery code tries to rotate the identifier again, and is refused.

## What neither wallet does by itself

keripy's command line and Signify-TS make identifiers. **Neither has a command
that takes one made elsewhere**, so step 5 is written here:

- **keripy:** `keripy-wallet.py adopt` moves the wallet's keys to the
  identifier's name in the keystore and records the identifier there, with
  keripy's own classes. `kli rotate` and the rest then work as for any other.
- **Signify with KERIA:** KERIA's `POST /identifiers` takes an inception, its
  signatures and the wallet's key parameters, and does not ask who made it.
  `take-over.mjs` sends the first event of the log. Signify-TS's own `rotate` and
  `interact` then work.

In both, the wallet holds the whole log first. Once an identifier is its own,
a wallet of these kinds takes no event of it from elsewhere.

Between the exit rotation and the wallet's own rotation, the signing key is the
recovery code's. The wallet does not hold it, so its first act has to be to
rotate.

## Not shown

- Credentials issued to the identifier are not moved to the wallet here. The
  `keripy` job has keripy import credentials this crate issued, to other
  identifiers.
- The exit is by the command line. The recovery page makes the same rotation
  through the same function, and is not opened here.
- A delegated identifier and a group are not tried.

## Running it by hand

With this crate's witness running, and for Signify KERIA too, as the jobs start
them:

```sh
cargo build -p openkeri-cli
WITNESS_URL=http://127.0.0.1:5652 WITNESS_ID=B... WORK=/tmp/exit \
  interop/exit/check.sh keripy
```

keripy keeps its stores in one place on the machine (`/usr/local/var/keri` or
`~/.keri`). The run makes one there, named `openkeri-exit-` and a number.
