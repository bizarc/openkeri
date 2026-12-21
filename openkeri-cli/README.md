# openkeri-cli

A controller's command line for [`openkeri`](https://crates.io/crates/openkeri).
The binary is `openkeri`. It makes and rotates identifiers, keeps their keys
sealed under a passcode, and (as the commands below are built) works with
witnesses, watchers, introductions, delegation, groups and credentials. It
is not compatible with keripy's `kli`: the commands and flags are its own,
and what it writes is KERI, so keripy and openkeri read each other's logs.

```sh
openkeri keeper new                      # asks for a passcode of 21 characters or more
openkeri id new alice                    # makes an identifier and its inception
openkeri id rotate alice                 # rotates to the next keys it committed to
openkeri id interact alice --data '{"i": "E...", "s": "0", "d": "E..."}'
openkeri id show alice
openkeri oobi resolve http://127.0.0.1:5642/oobi/BBilc4-.../controller --alias wan
openkeri id new bob --witness wan       # sent to the witness, holds once it receipts
openkeri log export alice > alice.cesr
openkeri --store other.redb log import alice.cesr
```

## How it works

- **One store file.** Every command works on one file of `openkeri-store`:
  `--store FILE`, or `OPENKERI_STORE`, or `$OPENKERI_HOME/controller.redb`,
  or `~/.openkeri/controller.redb`. The file holds the controller's key
  event logs and the rest of its state, its keeper, and the aliases. It is
  made readable by its owner alone.
- **The JSON interface underneath.** Each command opens the controller as a
  party of `openkeri::api` from the file's records, makes the interface's
  calls, and writes the party's changes back. The command line holds no
  KERI logic of its own.
- **One step, one transaction.** A command writes everything it changed in
  one transaction, or nothing: a command that fails, or is stopped, leaves
  the file as it was.
- **Keys in the keeper.** The keeper (`openkeri::keep::Keeper`) makes every
  key from one salt, by keripy's derivation. The path's stem is the
  identifier's alias, as in keripy, so one salt and one alias make the same
  keys here and in keripy. Its salts and seeds are sealed to a key
  that the passcode gives. The passcode and that key are never stored. A
  command that signs reads the passcode from `--passcode-file`, then
  `OPENKERI_PASSCODE`, then the terminal; a command that only reads does
  not ask for it.
- **Output.** Text for a person. `--json` on any command prints one JSON
  object instead: `"ok": true` with the fields of the interface's answers,
  or `"ok": false` with `"error"`.
- **What waits on others.** No command blocks on another party and nothing
  runs in the background. A step that leaves work waiting (receipts,
  a delegator's approval, a group's signatures, an answer in an exchange)
  shows it in `openkeri pending`, with the command that goes on with it.
- **Witnesses.** An event of an identifier with witnesses goes to them in
  the command that makes it: round-robin, then a second pass that gives
  each witness the receipts gathered after its turn. The event holds in
  the log once the receipts meet its witness threshold (the toad). Until
  every witness has receipted it, the command line keeps the signed event
  with the receipts it has, and `openkeri receipts gather` sends it again.
  No later event of the identifier is made while one waits. A witness
  that a rotation adds is first given the log as the controller holds it,
  since a witness receipts an event only where it holds the events before
  it. A witness is reached at the URL its introduction gave: resolve it
  with `openkeri oobi resolve` first. Requests go over HTTP or HTTPS.

## Commands

The commands marked built are in this release. The others are the design
for the releases that follow, in the order they will be built.

### Keys

| command | does | status |
|---|---|---|
| `keeper new [--salt S] [--tier low\|med\|high] [--no-passcode]` | makes the keeper of a new store | built |
| `keeper show` | whether it is sealed, its tier, its aeid, the identifiers it holds keys for | built |
| `keeper passcode` | seals the keeper under a new passcode | planned |
| `salt new` | a random salt, for `keeper new --salt` | planned |
| `key derive --secret-file F` | the keys a passkey's secret gives, by HKDF | planned |
| `recovery key --code-file F` | the recovery key and the digest an identifier commits to | planned |
| `recovery rotate <id> --code-file F --next D...` | the exit rotation a recovery code signs | planned |
| `id new --next-digest D...`, `id rotate --next-digest D...` | commit to next keys held in another keeper, such as one kept offline | planned |

### Identifiers

| command | does | status |
|---|---|---|
| `id new <alias> [--keys N] [--next N] [--threshold T] [--next-threshold T] [--config TRAIT] [--data JSON] [--random] [--non-transferable] [--stem S] [--version 1\|2] [--kind json\|cbor\|mgpk\|cesr]` | makes an identifier: keys, next keys, a signed inception in the controller's log | built |
| `id rotate <id> [--next N] [--threshold T] [--next-threshold T] [--data JSON]` | rotates to the next keys, commits to new ones | built |
| `id interact <id> --data JSON` | anchors seals or other data | built |
| `id show <id>` | sequence number, keys, witnesses, delegator, duplicity, events | built |
| `id list` | every identifier the log holds, with the aliases of the controller's own | built |
| `log export <id> [--out F]` | the log as a stream, with signatures and receipts | built |
| `log import <F\|->` | takes a stream in, every event verified | built |
| `pending` | what waits on others, with the next command for each | built for events that lack receipts and messages that wait on a signer's log |

A threshold is a number, weights such as `1/2,1/2,1/2`, or JSON for nested
weights. Without one it is a majority of the keys.

### Witnesses and watchers

| command | does | status |
|---|---|---|
| `id new --witness W... [--toad N] [--wait S]`, `id rotate --add-witness W --cut-witness W [--toad N] [--wait S]` | names and changes witnesses; the event goes to them in the same command | built |
| `receipts gather <id> [--wait S]` | sends the identifier's events that lack receipts to their witnesses again, and collects the receipts | built |
| `receipts show <id> [--sn N]` | receipts held against the witness threshold | built |
| `witness authenticate <id> --witness W`, then `receipts gather` with codes | a witness that asks for codes | planned |
| `watcher add <id> --watcher W [--watch OID] [--remove]` | asks a watcher to watch an identifier (the signer's own by default), giving it the request and the signer's log | built |
| `watcher ask <id> [--watcher W...] [--quorum N]` | what watchers hold of a log, compared with this one | built |
| `duplicity show <id> [--watcher W...]` | evidence of duplicity, after taking in what the watchers hold as evidence | built |

### Introductions

| command | does | status |
|---|---|---|
| `oobi make <id> [--role controller\|witness\|mailbox\|watcher]` | the introduction URLs of an identifier | built |
| `oobi resolve <url> [--alias A]` | fetches an introduction and takes in what it gives, verified | built |
| `endpoint add <id> --role R --eid E [--remove]` | a signed endpoint role record, given to the endpoint where its URL is known | built |
| `location add <id> --url U` | a signed location record | built |
| `endpoint show <id> [--role R]` | the endpoints and locations held | built |
| `contact list`, `contact rename <old> <new>` | the identifiers of others, by alias | built |
| `mailbox read <id> [--wait S]` | takes in what waits in the identifier's mailboxes, from where the last read left off | built |

A watcher is asked to watch an identifier by a reply the controller's own
identifier signs (keripy's `/watcher/{watcher}/add`), with the introduction
the watcher follows it by. `watcher ask` fetches each watcher's copy of the
log, has the interface make its key state notice in a party of its own, and
compares that with the controller's log: the same, behind, ahead, or in
conflict. `duplicity show` takes in the evidence a watcher holds, two
versions of one event, and the controller's own log finds the fork, so no
watcher is trusted for it.

### Delegation

| command | does | status |
|---|---|---|
| `id new <alias> --delegator D` | a delegated inception; it waits for the delegator's approval | built |
| `id rotate <id>` of a delegated identifier | a delegated rotation; it waits in the same way | built |
| `delegation request <id> [--out FILE]` | the request for the delegator: the delegate's log and the event, with its witnesses' receipts | built |
| `id new <alias> --delegator D --proxy P`, `delegation request <id> --proxy P` | sends the request to the delegator's mailbox, signed by a proxy identifier, as keripy does | built |
| `delegation list [<delegator>]` | requests that reached the delegator's mailbox, kept by `mailbox read` | built |
| `delegation approve <delegator> <said or FILE> [--any-witness-change] [--out FILE] [--wait S]` | checks the request, anchors the event's seal in an interaction event, and takes the delegate's events in | built |
| `delegation finish <id> [--from FILE] [--wait S]` | takes in the delegator's log, from its introduction or a file, and gives it to the delegate's witnesses | built |

The delegate's witnesses receipt a delegated event while it waits. The
delegator approves only an event its operator handed it: the request is a
file, and `delegation approve` checks the delegate's signatures and the
witness receipts against their thresholds before it anchors anything. It
refuses a rotation that changes as many witnesses as the prior witness
threshold, or more, unless `--any-witness-change` says the change was
checked by other means: someone holding the delegate's next keys could
otherwise move the identifier to witnesses of their own. Once the
delegator's log anchors the event, `delegation finish` takes that log in
and gives it, with the delegate's log, to the delegate's witnesses, which
hold the event from then on.

A delegate cannot sign anything until its event holds, so a request sent
over the network is signed by a proxy: another identifier of the same
controller. As keripy does, the command line sends two messages to each
host that keeps the delegator's mailbox (or to one of its witnesses), each
wrapped in a forwarding message the proxy signs: keripy's
`/delegate/request` notice, and the event itself with its receipts. The
proxy's log goes first, so the host can check the signature. The
delegator's `mailbox read` keeps both and takes neither into its log, and
`delegation approve` takes the event by its digest only when the operator
names it.

### Groups

| command | does | status |
|---|---|---|
| `group new <alias> --member <own id> --participant P... [thresholds, witnesses, delegator]` | proposes a group inception to its members | planned |
| `group join <said> --member <own id> [--alias A]` | signs a proposal that arrived | planned |
| `group rotate <group> --member <own id>`, `group interact <group> --member <own id> --data JSON` | proposes the group's next event | planned |
| `group show <said>` | signatures gathered against the threshold | planned |

### Credentials

| command | does | status |
|---|---|---|
| `schema add <F>`, `schema check <F>`, `schema list` | schemas held, and their digests | planned |
| `registry new <id> <name> [--backers B... --threshold N]` | a registry as keripy keeps it (`vcp`, with or without backers) | planned |
| `registry new <id> <name> --blindable` | a registry of the ACDC specification (`rip`, `upd`), its state blindable | planned |
| `credential issue <id> --registry R --schema S --data JSON [--recipient P] [--edges JSON] [--rules JSON] [--private] [--copies N]` | issues, anchors and publishes a credential | planned |
| `credential revoke <id> <said>` | revokes it | planned |
| `credential verify <said\|F>` | the credential, its chain, its schema and its state | planned |
| `credential list`, `show`, `export`, `import` | credentials held, as streams | planned |

### Exchange

| command | does | status |
|---|---|---|
| `exchange apply\|offer\|agree\|grant\|admit\|spurn <id> --to P ...` | one step of the credential exchange, sent to the other party | planned |
| `exchange list`, `exchange show <said>` | threads, and whose turn it is | planned |

### Streams

| command | does | status |
|---|---|---|
| `stream annotate <F>`, `stream deannotate <F>` | a CESR stream with its codes named, and back | planned |
| `stream verify <F> [--check SAID...]` | every log, registry and credential in a stream, verified | planned |

## Tests

`cargo test -p openkeri-cli` runs every command as a process, against a store
of its own. CI also runs keripy 1.3.6: `kli` and `openkeri` each make an
identifier from one salt, rotate it and anchor one seal; the identifier
and the three events are the same, and `openkeri log import` takes in the
log `kli export` writes. A second step gives the command line keripy's
witness: it resolves the witness's introduction and makes, rotates and
anchors with an identifier that witness receipts. It reads the identifier's
mailbox at that witness, and keripy, resolving the introduction `oobi make`
gives, holds its log at sequence number 2. That identifier then approves a
delegated identifier witnessed by the same witness, and keripy holds the
delegated log with its anchor. Last, keripy is the delegator: the command
line sends a request to its mailbox at the witness, by way of a proxy,
`kli delegate confirm` finds it there and anchors it, and the delegated
event holds once the command line takes in keripy's log.

The witness, introduction, watcher and delegation tests run openkeri's own
witnesses and watchers (`openkeri-serve`) in the test process, on ports of
the machine's own, so they need to bind to `127.0.0.1`.

