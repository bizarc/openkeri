# openkeri for Swift

KERI, ACDC and CESR in Swift, for iOS 13, macOS 11 and Linux: identifiers whose
keys rotate, the credentials they issue, and the checks of both. The package
holds the native library [`openkeri`](https://github.com/bizarc/openkeri) and has
no other dependency. It is built with Swift 6.

```swift
import OpenKERI

let salt = try OpenKERI.call("salt.new")["salt"]!
let first = try OpenKERI.call("keep.key", ["salt": salt])
let after = try OpenKERI.call("keep.key", ["salt": salt, "ridx": 1])
let digest = try OpenKERI.call("key", ["seed": after["seed"]!])["digest"]!
let inception = try OpenKERI.call("incept", ["keys": [first["key"]!], "next": [digest]])
print(inception["pre"]!.string!)
```

`call` takes the name of an operation and its arguments, and gives a `JSON`. The
operations are listed at
[docs.rs/openkeri](https://docs.rs/openkeri/latest/openkeri/api/), and those of
did:webs and the Trust Spanning Protocol at
[docs.rs/openkeri-json](https://docs.rs/openkeri-json). A refusal
throws an `OpenKERIError`. `callJSON` takes and gives JSON text.

**`JSON` keeps the order of its fields**, and a Swift dictionary does not. A
digest is taken over the fields in their order, so a credential that passes
through a dictionary or `JSONSerialization` can come out with another digest.

A party keeps state: a controller, a witness, a watcher or a registrar.

```swift
let party = try Party()
try await party.call("take", ["stream": JSON(stream)])
let state = try await party.call("state", ["pre": JSON(pre)])
```

A table keeps the relationships of the Trust Spanning Protocol, and holds each
message that arrives to them. `export` gives its records, and a table opened
with them goes on from there. A table has no key: each call takes the keys it
uses.

```swift
let table = try Table()
let invite = try await table.call("invite", ["sender": ours, "receiver": theirs])["message"]
let event = try await table.call("receive", ["message": answer, "sender": theirs, "local": ours])
let records = try await table.call("export")["records"]
```

A `Table` has a thread of its own, as a `Party` has.

- **Threads.** The library ties a party to one thread. A `Party` has a thread of
  its own, so any thread or task can use it, and its calls run one at a time. In
  an `async` function a call lets other tasks run. The watchers of one `poll`
  must share a thread: `Party(["kind": "watcher", "seed": seed], beside: other)`.
- **Slow operations.** `OpenKERI.call` blocks. A key from a salt at the tier
  `high` takes seconds: do not run it on the main thread.
- **Secrets.** Swift cannot wipe a `String`, so a seed that a call takes or gives
  stays in memory until that memory is used again. The library does not use the
  Keychain or the Secure Enclave.

## Install

For iOS and macOS, in Xcode or in a `Package.swift`:

```swift
.package(url: "https://github.com/bizarc/openkeri-swift", from: "0.2.0")
```

## Build

In [the repository](https://github.com/bizarc/openkeri), in `packages/swift`. On a Mac with Xcode and Rust, `./build-xcframework.sh` builds
the native library for iPhone, the simulator and the Mac. Then add this directory
to an Xcode project or a `Package.swift` as a local package.

On Linux, or on a Mac without Xcode, build `openkeri-c` and name the directory it
is in:

```sh
cargo build --release -p openkeri-c
export OPENKERI_LIBRARY_DIR="$PWD/target/release"
swift build --package-path packages/swift
```
