# openkeri for Python

KERI, ACDC and CESR in Python 3.10 or later: identifiers whose keys rotate, the
credentials they issue, and the checks of both. The package holds the native
library [`openkeri`](https://github.com/bizarc/openkeri) and needs nothing else.

```python
import openkeri

salt = openkeri.call("salt.new")["salt"]
first = openkeri.call("keep.key", salt=salt)
after = openkeri.call("keep.key", salt=salt, ridx=1)
digest = openkeri.call("key", seed=after["seed"])["digest"]
inception = openkeri.call("incept", keys=[first["key"]], next=[digest])
print(inception["pre"])
```

`call` takes the name of an operation and its arguments, and gives a `dict`. The
operations are listed at
[docs.rs/openkeri](https://docs.rs/openkeri/latest/openkeri/api/), and those of
did:webs and the Trust Spanning Protocol at
[docs.rs/openkeri-json](https://docs.rs/openkeri-json). A refusal
raises `OpenkeriError`. An argument whose name Python keeps for itself goes in a
mapping: `call(operation, {"with": 0})`. `call_json` takes and gives JSON text.

A party keeps state: a controller, a witness, a watcher or a registrar.

```python
with openkeri.Party() as party:
    party.call("take", stream=stream)
    print(party.call("state", pre=pre)["identifier"])
```

A table keeps the relationships of the Trust Spanning Protocol, and holds each
message that arrives to them. `export` gives its records, and a table opened
with them goes on from there. A table has no key: each call takes the keys it
uses.

```python
with openkeri.Table() as table:
    invite = table.call("invite", sender=ours, receiver=theirs)["message"]
    event = table.call("receive", message=answer, sender=theirs, local=ours)
    records = table.call("export")["records"]
```

A `Table` has a thread of its own, as a `Party` has.

- **Threads.** The library ties a party to one thread. A `Party` has a thread of
  its own, so any thread can use it, and its calls run one at a time. The
  watchers of one `poll` must share a thread: `Party(kind="watcher",
  seed=seed, beside=other)`.
- **`asyncio`.** A call blocks. Run it with `asyncio.to_thread`.
- **`fork`.** A child process does not have the threads, and so not the parties.
- **Secrets.** Python cannot wipe a string, so a seed that a call takes or gives
  stays in memory until that memory is used again.

## Install

```sh
pip install openkeri
```

There is a wheel for Linux with glibc (x86-64 and ARM), macOS 11 or later (Intel
and ARM) and Windows (x86-64). For another system, build it with Rust, from this
directory of the repository:

```sh
python -m pip install .
```
