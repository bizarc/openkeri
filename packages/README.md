# Packages for other languages

Each package here is `openkeri` for one language, through its one function: the
name of an operation and its arguments, and an answer. The operations are those
of [`openkeri::api`](https://docs.rs/openkeri/latest/openkeri/api/).

| Language | Package | What it holds |
|---|---|---|
| Python | [`python`](python/README.md) | the shared library of [`openkeri-c`](../openkeri-c/README.md) |
| Node | [`node`](node/README.md) | the WebAssembly build |
| Swift | [`swift`](swift/README.md) | the static library of `openkeri-c`, for iOS and macOS. On Linux, the shared one |
| Kotlin and Java | [`kotlin`](kotlin/README.md) | the shared library, for the JVM and for Android |

**None of them is published yet.** Each README says how to build its package.

`cases.json` holds calls and the text each one answers. Every package makes the
same calls and must get the same answers, and `cargo test -p openkeri-c --test
cases` holds the file to the library. The cases cover the order of fields, since
a digest is taken over it, text beyond ASCII, each kind of value, and refusals.
