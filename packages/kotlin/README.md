# openkeri for Kotlin and Java

KERI, ACDC and CESR on the JVM (Java 11 or later) and on Android (7.0, API 24, or
later): identifiers whose keys rotate, the credentials they issue, and the checks
of both. The package holds the native library
[`openkeri`](https://github.com/bizarc/openkeri).

```kotlin
import io.github.bizarc.openkeri.OpenKeri
import kotlinx.serialization.json.*

val salt = OpenKeri.call("salt.new").getValue("salt")
val first = OpenKeri.call("keep.key") { put("salt", salt) }
val after = OpenKeri.call("keep.key") { put("salt", salt); put("ridx", 1) }
val digest = OpenKeri.call("key") { put("seed", after.getValue("seed")) }.getValue("digest")
val inception = OpenKeri.call("incept") {
    putJsonArray("keys") { add(first.getValue("key")) }
    putJsonArray("next") { add(digest) }
}
println(inception.getValue("pre").jsonPrimitive.content)
```

`call` takes the name of an operation and its arguments, and gives a `JsonObject`,
which keeps the order of its fields: a digest is taken over it. The operations
are listed at
[docs.rs/openkeri](https://docs.rs/openkeri/latest/openkeri/api/), and those of
did:webs and the Trust Spanning Protocol at
[docs.rs/openkeri-json](https://docs.rs/openkeri-json). A refusal
throws an `OpenKeriException`. `callJson` takes and gives JSON text.

A party keeps state: a controller, a witness, a watcher or a registrar.

```kotlin
Party().use { party ->
    party.call("take") { put("stream", stream) }
    println(party.call("state") { put("pre", pre) })
}
```

A table keeps the relationships of the Trust Spanning Protocol, and holds each
message that arrives to them. `export` gives its records, and a table opened
with them goes on from there. A table has no key: each call takes the keys it
uses.

```kotlin
Table().use { table ->
    val invite = table.call("invite") { put("sender", ours); put("receiver", theirs) }.getValue("message")
    val event = table.call("receive") { put("message", answer); put("sender", theirs); put("local", ours) }
    val records = table.call("export").getValue("records")
}
```

A `Table` has a thread of its own, as a `Party` has. Close each table.

- **Threads.** The library ties a party to one thread. A `Party` has a thread of
  its own, so any thread can use it, and its calls run one at a time. The
  watchers of one `poll` must share a thread: `Party(arguments, beside = other)`.
- **Close each party.** Its thread goes on until every party on it is closed.
- **Coroutines.** `call` blocks. `callAsync` gives a `CompletableFuture`, which
  `kotlinx-coroutines` can await.
- **Secrets.** The JVM cannot wipe a `String`, so a seed that a call takes or
  gives stays in memory until it is collected. The library does not use the
  Android Keystore.

It depends on [JNA](https://github.com/java-native-access/jna), which calls the
native library on both systems, and on `kotlinx-serialization-json`.

## Install

From Maven Central, in Gradle:

```kotlin
implementation("io.github.bizarc:openkeri:0.1.1") // the JVM
implementation("io.github.bizarc:openkeri-android:0.1.1") // Android
```

The JVM package holds the native library for Linux with glibc (x86-64 and ARM),
macOS 11 or later (Intel and ARM) and Windows (x86-64). The Android package holds
it for `arm64-v8a`, `armeabi-v7a`, `x86_64` and `x86`.

## Build

With Rust, Java 17 and Gradle 8.14, from this directory:

```sh
./native.sh
gradle :openkeri:jar
```

The jar holds the native library of the machine it was built on. For Android,
with the Android SDK and NDK, `ANDROID_HOME` and `ANDROID_NDK_HOME` set, and the
Rust targets of `native-android.sh`:

```sh
./native-android.sh
gradle :openkeri-android:assembleRelease
```
