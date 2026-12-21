# Repeatable builds

A release publishes three files: the WebAssembly package
`openkeri-wasm-<version>.tar.gz`, the recovery page
`openkeri-recovery-<version>.html`, and `SHA256SUMS.txt`. `build.sh` makes
all three. The release workflow runs it, and anyone can run it again. Two
builds of one commit are the same bytes, on another machine and at another
path.

The `repeatable` workflow holds this. On each pull request and each push to
`main`, it builds twice, on two runners, from checkouts at two paths, each
with its own `CARGO_HOME`. It compares the hash of every file: each `.wasm`,
the JavaScript, the tarball and the page. If one differs, it fails and runs
`diffoscope` on that file.

## Build a release again

You need:

- Rust at the version in `rust-version`, with the `wasm32-unknown-unknown`
  target;
- wasm-pack 0.13.1. It fetches the wasm-bindgen that `Cargo.lock` names, and
  the wasm-opt that this version of wasm-pack names;
- `python3` and `git`.

```sh
git clone https://github.com/bizarc/openkeri && cd openkeri
git checkout v<version>
rustup toolchain install "$(cat tools/repeatable/rust-version)" --target wasm32-unknown-unknown
cargo install wasm-pack --version 0.13.1 --locked
tools/repeatable/build.sh dist
diff dist/SHA256SUMS.txt <(curl -sL https://github.com/bizarc/openkeri/releases/download/v<version>/SHA256SUMS.txt)
```

No output from `diff` means that the build and the release are the same.

## What the build fixes

- **The toolchain.** The script stops if `rustc` or wasm-pack is not the
  pinned version.
- **The time.** `SOURCE_DATE_EPOCH` is the time of the commit, from
  `git log -1 --format=%ct`. Set it to build with another time.
- **Paths.** Panic messages hold the paths of source files. The script
  remaps the checkout to `/openkeri`, the target directory to `/target`, and
  `CARGO_HOME` to `/cargo`. It stops if `RUSTFLAGS` is set, since its own
  flags would replace those.
- **The tarball.** `pack.py` writes it: entries in name order, each with the
  time `SOURCE_DATE_EPOCH`, owner 0 and a fixed mode, and a gzip header with
  no name and no time. Python writes it, not the machine's `tar` and `gzip`.

The first release with repeatable builds is the first one after this script.
An earlier release cannot be built again to its own hashes.
