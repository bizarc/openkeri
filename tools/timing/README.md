# openkeri-timing

Whether an operation on a secret shows the secret, by the path it takes or by
its time (test plan 6.5). The crate is a member of the workspace so that it
builds with the crate it checks. It is not published. There are two tools, and
[RESULTS.md](../../RESULTS.md) has what they found.

## The paths: `secret-paths` and `paths.py`

This tool runs each operation under Valgrind with the secret marked as memory
that was never written. Valgrind follows each byte that is made from the
secret, and reports each branch and each address that depends on one. The
method is that of `ctgrind` (Adam Langley, 2010). It gives the same answer each
time for the same build, so CI runs it on each change, on x86-64 and on ARM.

On Linux, with Valgrind and the `rust-src` component:

```
CARGO_PROFILE_RELEASE_DEBUG=line-tables-only CARGO_PROFILE_RELEASE_STRIP=false \
  cargo build --locked --release -p openkeri-timing --bin secret-paths
python3 tools/timing/paths.py target/release/secret-paths
```

`allowed.toml` lists each line that may be reported, with the reason. Each has
one of three sorts:

- **always the same way**: the branch is on data made from a secret, and goes
  one way for every secret.
- **the result is public**: it tells what the caller learns in any case, such
  as whether a box opens.
- **by design**: it depends on the secret, as the algorithm is specified.

A report that is not on the list fails the run. The two controls, a branch on a
secret and a table read at a secret place, must be found. The null case,
arithmetic on a secret, must not be.

What it does not see:

- a path that the cases do not run;
- an instruction whose own time depends on its data;
- whether a reason in `allowed.toml` is right: a person wrote each one after
  reading the code.

## The times: `openkeri-timing`

This tool measures as `dudect` does (Reparaz, Balasch and Verbauwhede, 2017):
two classes of input in a random order, and Welch's t-test on their times.

```
cargo run --locked --release -p openkeri-timing -- [seconds for each case] [part of a name] [runs]
```

In WebAssembly, with Node:

```
cargo build --locked --release -p openkeri-timing --bin openkeri-timing --target wasm32-wasip1
node tools/timing/wasi.mjs target/wasm32-wasip1/release/openkeri-timing.wasm 2 "" 7
```

The two classes of one run differ where abs(t) is above 4.5. A row says
"differs" where most of its runs are above that. A row that does not differ is
not a proof. It says that this many measurements on this machine saw nothing.

The control is the Base64 decoder of openkeri 0.14.0, whose search stopped at
the character, and it must be found. The null case gives both classes the same
kind of input, and must not differ. The workflow `secrets.yml` measures on
several kinds of machine when a person starts it. It holds up no change, since
a hosted machine is shared.
