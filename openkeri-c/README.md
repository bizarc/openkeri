# openkeri-c

[`openkeri`](https://crates.io/crates/openkeri) for C, and for each language that
calls C. A shared library, a static library and one header,
[`include/openkeri.h`](include/openkeri.h).

There is one function. It takes the name of an operation and its arguments as
JSON, and answers in JSON. The operations are those of
[`openkeri::api`](https://docs.rs/openkeri/latest/openkeri/api/): keys, events,
credentials, and parties that keep state (a controller, a witness, a watcher, a
registrar). With them are the operations of
[`openkeri-json`](../openkeri-json/README.md), which are made from the sibling
crates: did:webs and the Trust Spanning Protocol. The library opens no connection and no file.

```c
#include "openkeri.h"
#include <stdio.h>

int main(void) {
    const char *answer = openkeri_call("salt.new", "{}");
    puts(answer); /* {"ok":true,"salt":"0A..."} */
    openkeri_free(answer);
    return 0;
}
```

## Build

```sh
cargo build --release -p openkeri-c
cc main.c -I openkeri-c/include -L target/release -lopenkeri_c -o main
```

`target/release` then holds:

| System | Shared library | Static library |
|---|---|---|
| Linux | `libopenkeri_c.so` | `libopenkeri_c.a` |
| macOS | `libopenkeri_c.dylib` | `libopenkeri_c.a` |
| Windows (MSVC) | `openkeri_c.dll`, linked through `openkeri_c.dll.lib` | `openkeri_c.lib` |

A program linked with the static library names some system libraries too.
`cargo rustc --release -p openkeri-c --crate-type staticlib -- --print native-static-libs`
prints them. [`tests/check.sh`](tests/check.sh) does both kinds on all three systems.

## What a caller must do

- **Free each answer once, with `openkeri_free`**, and not with `free`. It wipes
  the answer first, since an answer can hold a seed.
- **Wipe the arguments**, where they hold a secret. The library wipes its own
  copies, and cannot wipe yours. A language with garbage collection, or with
  strings that do not change, may leave copies you cannot reach.
- **Use a party on the thread that opened it.** On another thread its number
  names no party, and the party ends with its thread. Any thread may call the
  operations that need no party, several at a time. Go, Kotlin and Swift move
  work between threads, so there a party needs a thread of its own.
- **Read `ok`.** What is wrong is an answer with `"ok":false` and an `error`,
  never `NULL` and never a stop of the program.

## From another language

Any language that calls C can load the shared library. In Python, with nothing
but the standard library:

```python
import ctypes, json

lib = ctypes.CDLL("target/release/libopenkeri_c.so")
lib.openkeri_call.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
lib.openkeri_call.restype = ctypes.c_void_p  # not c_char_p, which loses the pointer to free
lib.openkeri_free.argtypes = [ctypes.c_void_p]

def call(operation, **arguments):
    answer = lib.openkeri_call(operation.encode(), json.dumps(arguments).encode())
    try:
        return json.loads(ctypes.string_at(answer))
    finally:
        lib.openkeri_free(answer)

print(call("salt.new"))
```

Packages for Python, Node, Swift and Kotlin are in
[`packages`](../packages/README.md). In a browser, the WebAssembly build of `openkeri-json` has the same
function.

## Limits

- The interface is version 0: a function may change with a minor release, and
  the notes of that release list the change. The operations change with `openkeri`
  and `openkeri-json`.
- CI builds it for Linux on x86-64 and ARM, macOS on ARM, and Windows on x86-64.
  The Swift package is tested in an iPhone simulator, and the Kotlin
  package in an Android emulator.

What was checked: [`RESULTS.md`](RESULTS.md).
