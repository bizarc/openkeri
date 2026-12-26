# Packages for other languages

Each package here is `openkeri` for one language, through its one function: the
name of an operation and its arguments, and an answer. The operations are those
of [`openkeri::api`](https://docs.rs/openkeri/latest/openkeri/api/), and those
of [`openkeri-json`](../openkeri-json/README.md) for did:webs and
the Trust Spanning Protocol.

| Language | Package | What it holds |
|---|---|---|
| Python | [`python`](python/README.md) | the shared library of [`openkeri-c`](../openkeri-c/README.md) |
| Node | [`node`](node/README.md) | the WebAssembly build of `openkeri-json` |
| Swift | [`swift`](swift/README.md) | the static library of `openkeri-c`, for iOS and macOS. On Linux, the shared one |
| Kotlin and Java | [`kotlin`](kotlin/README.md) | the shared library, for the JVM and for Android |

Each README gives the lines that install its package, and those that build it.

## Publish

The packages have one version, which `version.sh` checks. A tag `packages-v` with
that version starts `.github/workflows/publish-packages.yml`: it builds and tests
each package, and publishes what it tested. npm holds the Node package until a
maintainer approves it on npmjs.com. `swift/release.sh` writes the package
for [openkeri-swift](https://github.com/bizarc/openkeri-swift) from the framework
on the release.

`cases.json` holds calls and the text each one answers. Every package makes the
same calls and must get the same answers, and `cargo test -p openkeri-c --test
cases` holds the file to the library. The cases cover the order of fields, since
a digest is taken over it, text beyond ASCII, each kind of value, the did:webs
operations from an identifier to its two files and their resolution, the HPKE
vector of RFC 9180 opened, the vectors of the Trust Spanning Protocol's Appendix A
opened, and refusals.
