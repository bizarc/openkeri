# openkeri for Node

KERI, ACDC and CESR in Node 20 or later: identifiers whose keys rotate, the
credentials they issue, and the checks of both. The package is
[`openkeri`](https://github.com/bizarc/openkeri) with did:webs and the Trust Spanning Protocol in WebAssembly, so one package
serves each system, and it has no dependencies.

```js
import { call } from "@bizarc/openkeri";

const { salt } = call("salt.new");
const first = call("keep.key", { salt });
const after = call("keep.key", { salt, ridx: 1 });
const { digest } = call("key", { seed: after.seed });
const { pre } = call("incept", { keys: [first.key], next: [digest] });
console.log(pre);
```

`call` takes the name of an operation and its arguments, and gives an object. The
operations are listed at
[docs.rs/openkeri](https://docs.rs/openkeri/latest/openkeri/api/), and those of
did:webs and the Trust Spanning Protocol at
[docs.rs/openkeri-json](https://docs.rs/openkeri-json). A refusal
throws an `OpenkeriError`. `callJson` takes and gives JSON text. The types are in
the package.

A party keeps state: a controller, a witness, a watcher or a registrar.

```js
import { Party } from "@bizarc/openkeri";

const party = new Party();
party.call("take", { stream });
console.log(party.call("state", { pre }).identifier);
party.close();
```

A table keeps the relationships of the Trust Spanning Protocol, and holds each
message that arrives to them. `export` gives its records, and a table opened
with them goes on from there. A table has no key: each call takes the keys it
uses.

```js
import { Table } from "@bizarc/openkeri";

const table = new Table();
const invite = table.call("invite", { sender: ours, receiver: theirs }).message;
const event = table.call("receive", { message: answer, sender: theirs, local: ours });
const { records } = table.call("export");
table.close();
```

Close each table, as each party.

- **Order.** A digest is taken over the fields in their order. JavaScript puts
  names that are whole numbers first, and writes `1.0` as `1`. For data that has
  either, use `callJson`.
- **Close each party.** One that is not closed stays in memory.
- **Threads.** A call blocks the event loop. A worker has the library to itself,
  and its own parties: a party's number means nothing in another thread.
- **Secrets.** JavaScript cannot wipe a string, so a seed that a call takes or
  gives stays in memory until it is collected.

In a browser, use the WebAssembly package of a
[release](https://github.com/bizarc/openkeri/releases).

## Install

```sh
npm install @bizarc/openkeri
```

To build it, with Rust, the `wasm32-unknown-unknown` target and wasm-pack
0.13.1, from this directory:

```sh
npm run build
npm pack
```
