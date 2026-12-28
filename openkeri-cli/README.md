# openkeri-cli

A controller's command line for [`openkeri`](https://crates.io/crates/openkeri).
The binary is `openkeri`. It makes and rotates identifiers, keeps their keys
sealed under a passcode, and works with witnesses, watchers, introductions,
delegation, groups and credentials. It is not compatible with keripy's `kli`: the commands and flags are its own,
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

## Install

`cargo install openkeri-cli --locked` builds it from crates.io. Each
release after 0.3.2 also has a binary for Linux (x86-64 and arm64, with
glibc 2.35 or later) and macOS (Intel and Apple silicon, 11 or later):

```sh
VERSION=0.5.0
TARGET=aarch64-apple-darwin   # Apple silicon. See the list below
FILE=openkeri-cli-$VERSION-$TARGET.tar.gz
URL=https://github.com/bizarc/openkeri/releases/download/openkeri-cli-v$VERSION
curl -fLO "$URL/$FILE" -fLO "$URL/SHA256SUMS.txt"
grep "$FILE" SHA256SUMS.txt | shasum -a 256 -c -   # must say OK
tar -xzf "$FILE"
"./${FILE%.tar.gz}/openkeri" --help
```

`TARGET` is `aarch64-apple-darwin` or `x86_64-apple-darwin` for macOS on
Apple silicon or Intel, and `aarch64-unknown-linux-gnu` or
`x86_64-unknown-linux-gnu` for Linux on arm64 or x86-64. Where there is no
`shasum`, use `sha256sum -c -`. Move the binary to a directory on your
`PATH` to keep it.

The macOS binaries are not notarized by Apple. macOS runs one fetched with
`curl` as above, and blocks one downloaded with a browser until you allow
it in System Settings, under Privacy & Security.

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

### Keys

| command | does |
|---|---|
| `keeper new [--salt S] [--tier low\|med\|high] [--no-passcode]` | makes the keeper of a new store |
| `keeper show` | whether it is sealed, its tier, its aeid, the identifiers it holds keys for |
| `keeper passcode [--new-passcode-file F] [--no-passcode]` | seals the keeper under a new passcode |
| `salt new` | a random salt, for `keeper new --salt` |
| `key derive --secret-file F [--rotation N] [--place N] [--algorithm A] [--non-transferable] [--stem S]` | the key a passkey's secret gives, by HKDF: its key, digest and path |
| `recovery key --code-file F` | the recovery key and the digest an identifier commits to |
| `recovery rotate <id> --code-file F --next D... [--next-threshold T] [--wait S]` | the exit rotation a recovery code signs |
| `id new --next-digest D...`, `id rotate --next-digest D...` | commit to next keys held in another keeper, such as one kept offline |

`keeper passcode` opens the keeper with its present passcode, as any
command does. The new passcode comes from `--new-passcode-file`, the
variable `OPENKERI_NEW_PASSCODE`, or the terminal, which asks twice.

A passkey's secret and a recovery code are read from files, as URL-safe
Base64, so they never appear on a command line. None of these commands
prints a seed. A recovery code gives one key. Commit an identifier to it
with `id new --next-digest` (or `id rotate --next-digest`), taking the
digest from `recovery key`. Later, `recovery rotate` signs the exit
rotation with the code, moving the identifier to next keys held
elsewhere, such as those `key derive` gives. It needs no passcode, and
the rotation goes to the identifier's witnesses as any rotation does.
Once an identifier commits to keys held elsewhere, `id rotate` from this
keeper is refused, because this keeper does not hold those keys.
`recovery rotate` moves an identifier to a wallet: the code's key is its
one signing key after, so the command line signs nothing more for it. To
go on with it here, use the next section.

### Offline next keys

The next keys decide who controls an identifier. Kept on another machine,
they are out of reach of whoever takes over the online one: a thief can
sign until noticed, and cannot rotate. The offline machine runs the same
binary on a store of its own and needs no network.

| command | where | does |
|---|---|---|
| `offline new <name>` | offline | makes the first key of a sequence and prints its digest, for `--next-digest` |
| `offline list` | offline | the offline keys held, and the identifiers they sign for |
| `offline request <id> [--recover-from SN] [--add-witness W] [--cut-witness W] [--toad N] [--alias A] [--out F]` | online | makes a new online key and writes the request |
| `offline sign F [--key NAME] [--code-file C] [--next-digest D] [--replace] [--yes] [--out G]` | offline | checks the request, shows it, and signs it once confirmed |
| `offline finish <id> G [--wait S]` | online | checks the answer, adds the online signature, and sends the rotation |
| `offline cancel <id>` | online | drops a request and erases the key made for it |

```sh
openkeri offline new vault                            # offline: prints E...
openkeri id new issuer --next-digest E...             # online
openkeri offline request issuer --out request.json    # online, to rotate
openkeri offline sign request.json --out answer.json  # offline
openkeri offline finish issuer answer.json            # online
```

An identifier whose next keys are in the online keeper moves them offline
with `id rotate --next-digest`.

Each rotation is the KERI specification's custodial rotation. Its signing
keys are the new online key and the offline key it reveals, with the
threshold `["1", "0"]`: the online key signs alone from then on, and the
revealed key has no weight. It commits to the following offline key, and
has both signatures.

The online machine may be the stolen one, so the offline side takes
nothing on its word. It reads the log as a validator does, refuses one
that disagrees with the copy it kept, and builds the event itself. It
shows the new online key, the change of witnesses and every event since
the last rotation. Compare the key with the one `offline request` showed.
Each offline key signs one rotation: two at one place would make the
identifier duplicitous. `--replace` is for one whose first rotation was
never sent, as after `offline cancel`.

From the request until `finish` or `cancel`, the identifier makes no other
event, because the rotation would undo it.

**After a theft.** Move the store to a clean machine and change the
passcode, then ask, sign and finish as for any rotation. A store takes the
events of its own identifiers from itself alone, so what a thief signed
elsewhere is not in its log, and the rotation takes the place of it for
every witness and validator. Where the thief used the store itself, give
`--recover-from SN`, the first event the owner did not make: the rotation
supersedes the interactions from there on, as far back as the last
rotation. A credential the thief issued then has no anchor in the
identifier's log, and verifies as not issued; one the owner issued before
still verifies. The new online key is made at random, not from the keeper's salt, since whoever
copied the store can make every key the salt gives.

**What to back up.** The offline store, or its salt and the name. An old
copy will do: `offline sign` goes forward to the key the log names. If the
offline store is lost for good, the identifier can still sign and never
rotate. If the online one is lost, take the log into a new store and use
`offline request <prefix> --alias A`; registries and credentials come from
a copy of the store.

`offline sign --code-file C --next-digest D` signs with a recovery code in
place of a key of the store, and commits to the next one, `D`.

The member that signs for a group cannot keep its next keys offline: the
group's rotation needs the key that member committed to.

### Identifiers

| command | does |
|---|---|
| `id new <alias> [--keys N] [--next N] [--threshold T] [--next-threshold T] [--config TRAIT] [--data JSON] [--random] [--non-transferable] [--stem S] [--version 1\|2] [--kind json\|cbor\|mgpk\|cesr]` | makes an identifier: keys, next keys, a signed inception in the controller's log |
| `id rotate <id> [--next N] [--threshold T] [--next-threshold T] [--data JSON]` | rotates to the next keys, commits to new ones |
| `id rotate <id> --recover` | a recovery rotation: put after the latest establishment event, it supersedes the interaction events since |
| `id interact <id> --data JSON` | anchors seals or other data |
| `id show <id>` | sequence number, keys, witnesses, delegator, duplicity, events |
| `id list` | every identifier the log holds, with the aliases of the controller's own |
| `log export <id> [--out F]` | the log as a stream, with signatures and receipts |
| `log import <F\|->` | takes a stream in, every event verified |
| `pending` | what waits on others, with the next command for each: events that lack receipts, a delegator's approval or an offline key's signature, group events that lack signatures, and messages that wait on a signer's log |

A threshold is a number, weights such as `1/2,1/2,1/2`, or JSON for nested
weights. Without one it is a majority of the keys.

### Witnesses and watchers

| command | does |
|---|---|
| `id new --witness W... [--toad N] [--wait S]`, `id rotate --add-witness W --cut-witness W [--toad N] [--wait S]` | names and changes witnesses; the event goes to them in the same command |
| `receipts gather <id> [--wait S] [--code W=CODE...]` | sends the events of an identifier or a group that lack receipts to their witnesses again, and collects the receipts |
| `receipts show <id> [--sn N]` | receipts held against the witness threshold |
| `witness authenticate <id> --witness W [--secret-file F] [--authenticator]` | gets the secret of an identifier's codes from a witness that asks for codes |
| `watcher add <id> --watcher W [--watch OID] [--remove]` | asks a watcher to watch an identifier (the signer's own by default), giving it the request and the signer's log |
| `watcher ask <id> [--watcher W...] [--quorum N]` | what watchers hold of a log, compared with this one |
| `duplicity show <id> [--watcher W...]` | evidence of duplicity, after taking in what the watchers hold as evidence |

Some witnesses take events only from identifiers their operator admitted,
and ask for a time-based code with each event: the KERI Foundation's
witness does, and openkeri's with `codes` set. The first event sent to such
a witness waits, and `pending` names the witness that asks. Once its
operator has admitted the identifier, `witness authenticate` gets the
secret and keeps it, and `receipts gather` sends the event again. From then
on every command that sends the witness an event sends a code with it. The
secret is sealed to a random key the keeper holds for this and for the
salts of blindable registries, so the passcode guards it, and rotations and a new passcode leave it in use.

`--authenticator` prints the secret as an `otpauth` URL for an
authenticator app instead, and keeps nothing. Each event then waits for
`receipts gather --code W=123456`, with the code the app shows.

A witness seals the secret to the keys of the identifier's inception. After
a rotation the keeper no longer uses those keys, so the command makes the
secret itself and gives it to the witness. It does that over https, or to
this machine, and refuses over plain http, where others could read it.
`--secret-file` gives the witness a secret of your own over either. The
members of a group each run the command with the same file, because the
witness keeps one secret for the group and a new one puts the old out of
use.

`recovery rotate` does not ask for the passcode, so it sends no code: run
`receipts gather` after it.

### Introductions

| command | does |
|---|---|
| `oobi make <id> [--role controller\|witness\|mailbox\|watcher]` | the introduction URLs of an identifier |
| `oobi resolve <url> [--alias A]` | fetches an introduction and takes in what it gives, verified |
| `endpoint add <id> --role R --eid E [--remove]` | a signed endpoint role record, given to the endpoint where its URL is known |
| `location add <id> --url U` | a signed location record |
| `endpoint show <id> [--role R]` | the endpoints and locations held |
| `contact list`, `contact rename <old> <new>` | the identifiers of others, by alias |
| `mailbox read <id> [--wait S]` | takes in what waits in the identifier's mailboxes, from where the last read left off; for a group, the controller's member reads the group's |

A watcher is asked to watch an identifier by a reply the controller's own
identifier signs (keripy's `/watcher/{watcher}/add`), with the introduction
the watcher follows it by. `watcher ask` fetches each watcher's copy of the
log, has the interface make its key state notice in a party of its own, and
compares that with the controller's log: the same, behind, ahead, or in
conflict. `duplicity show` takes in the evidence a watcher holds, two
versions of one event, and the controller's own log finds the fork, so no
watcher is trusted for it.

### Delegation

| command | does |
|---|---|
| `id new <alias> --delegator D` | a delegated inception; it waits for the delegator's approval |
| `id rotate <id>` of a delegated identifier | a delegated rotation; it waits in the same way |
| `delegation request <id> [--out FILE]` | the request for the delegator: the delegate's log and the event, with its witnesses' receipts |
| `id new <alias> --delegator D --proxy P`, `delegation request <id> --proxy P` | sends the request to the delegator's mailbox, signed by a proxy identifier, as keripy does |
| `delegation list [<delegator>]` | requests that reached the delegator's mailbox, kept by `mailbox read` |
| `delegation approve <delegator> <said or FILE> [--any-witness-change] [--out FILE] [--wait S]` | checks the request, anchors the event's seal in an interaction event, and takes the delegate's events in |
| `delegation finish <id> [--from FILE] [--wait S]` | takes in the delegator's log, from its introduction or a file, and gives it to the delegate's witnesses |

The delegate's witnesses receipt a delegated event while it waits. The
delegator approves only an event its operator gave it: the request is a
file, and `delegation approve` checks the delegate's signatures and the
witness receipts against their thresholds before it anchors anything. It
refuses a rotation that changes as many witnesses as the prior witness
threshold, or more, unless `--any-witness-change` states that the change was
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

| command | does |
|---|---|
| `group new <alias> --member M --participant P... [--threshold T] [--next-threshold T] [--witness W...] [--toad N] [--delegator D] [--wait S]` | makes a group's inception from each member's current key and next key digest, signs it as the controller's own member, and sends the proposal to each other member's mailbox |
| `group list` | group events proposed to the controller's members, kept by `mailbox read`, and who has signed each |
| `group join <said> --member M [--alias A] [--log FILE] [--wait S]` | signs a proposal that arrived, and sends the signature to the other members; `--log` takes in the group's log first, for a member whose log of it is behind |
| `group interact <group> --data JSON [--wait S]` | proposes an interaction event of the group |
| `group rotate <group> [--signing M...] [--rotating M...] [--threshold T] [--next-threshold T] [--add-witness W] [--cut-witness W] [--toad N] [--wait S]` | proposes a rotation: the group's keys become each signing member's current key, and its next keys the digests each rotating member now commits to; `--signing` and `--rotating` change the members |
| `group finish <said> [--wait S]` | takes the group event into the log once the signatures gathered meet its threshold, and gives it to the group's witnesses |
| `group show <group>` | the group's members and its state |

A group's keys are one current key of each member, and its next keys are
the next key digests each member committed to; the threshold is every
member unless `--threshold` gives another. A group that would have the
identifier of one the controller holds already is refused: a group of
one member with that member's own witnesses and thresholds is the member
itself, and the same members with the same settings are the same group.
The coordination is keripy's: a member proposes an event in an exchange
message (`/multisig/icp`, `/multisig/rot` or `/multisig/ixn`) that
has its own signature on the event, signed under the member's latest
establishment event, and sends it to each other member's mailbox under
the topic `multisig`, wrapped in a forwarding message as for a
delegation request. `mailbox read` keeps the proposal for `group list`
and gives the signatures it holds to the log, which gathers them. Each
member that agrees joins, which sends its own signature on the same
event. Once the signatures meet the threshold, the member that holds
them finishes: the event goes into the log and to the group's witnesses.

Before a group rotates, each member rotates its own identifier, and each
holds the others' logs since (an introduction, or `log import`): the
group's new keys are the keys the members committed to before, and its
next digests the ones they commit to now. A rotation can drop a member or
bring one in with `--signing` and `--rotating`, as long as the keys the
group committed to before still meet the prior next threshold; a member's
signature on a rotation names where its key was committed, or that it was
not. The group's record takes the new members once the rotation is
complete. The group is one of the controller's own identifiers, so its
events are taken only from a local source: a member whose log of the group
is behind, such as one a rotation brings back, is given the group's log by
another member (`log export`) and joins with `--log`.

A group with `--delegator` waits, once its inception is complete, for its
delegator's approval as a delegated identifier does: `delegation request
<group>` (with `--proxy`, one of the controller's identifiers, to send it
to the delegator's mailbox) and `delegation finish <group>` go on with it.

### Credentials

| command | does |
|---|---|
| `schema add <F>`, `schema check <F>`, `schema list` | schemas held, and their digests |
| `registry new <id> <name>` | a registry as keripy keeps it, with no backers (`vcp`, `iss`, `rev`) |
| `registry list`, `registry show <name>` | the registries held, and the credentials each states |
| `registry new <id> <name> --backer B... [--backer-threshold N]` | a registry as keripy keeps it, with backers that sign each event (`vcp` without `NB`, `bis`, `brv`) |
| `registry rotate <name> [--add B...] [--cut B...] [--backer-threshold N]` | changes the backers of a registry with backers (`vrt`) |
| `registry new <id> <name> --spec` | a registry of the ACDC specification (`rip`, `upd`), each credential's state in the open; its credentials are in version 2 |
| `registry new <id> <name> --blindable` | a registry of the ACDC specification for one credential (`rip`, `bup`), its state hidden in blocks |
| `registry refresh <name>` | publishes a blindable registry's state again under a new blind |
| `registry salt <name> [--out FILE]` | writes a blindable registry's salt, a secret, for its credential's holder |
| `credential salts <file>` | takes in such salts, reads the state of each credential with them, and keeps them sealed |
| `credential issue <id> --registry R --schema S --data JSON [--recipient P] [--edges JSON] [--rules JSON]` | issues, anchors and publishes a credential |
| `credential issue ... --private` | a private credential: a nonce at its top and another in its attributes |
| `credential issue <id> --copies N [--registry R] ...` | a set of N copies issued at once, each private and unlinkable to the others, anchored by one value |
| `credential revoke <id> <said>` | revokes it |
| `credential verify <said\|F> [--trust ISSUER]...` | the credential, its chain, its schema and its state, and with `--trust` that it leads back to an issuer you trust |
| `credential list`, `show`, `export`, `import` | credentials held, as streams |

Each registry event is anchored by a seal in an interaction event of its
issuer and goes out with the place of that event. Where the issuer has
witnesses, the registry event waits until the anchoring event is
witnessed: `--wait` waits for that, `pending` lists what still waits, and
`receipts gather <id>` lets it through. The issuer's log and the
registry's events then go to each of its witnesses, as keripy's issuer
sends them.

A registry made with `--backer` has each event signed by its backers:
witnesses, named by alias or prefix, whose introductions are held. Once the anchor
holds, the event goes to each backer with the issuer's log and the
registry's events; a backer signs it, and it counts when the signatures
reach the threshold. Until then it waits: `pending` lists it, and
`receipts gather <id>` asks the backers again. While a registry's
rotation waits, no other event of the registry is made, since each names
the management event in force. keripy 1.3.6 has no service that signs as
a backer; this crate's witness does.

A registry of the ACDC specification (`--spec`, `--blindable`) is
written in version 2, and so are the credentials issued from it, which
name it in `rd`. Its events are anchored by a seal of their sequence
number and digest, as the specification has it, and they go to no
witness. keripy 1.3.6 has no such registry.

A blindable registry belongs to one credential, as the specification's
examples have it: a placeholder update follows its inception, so the
registry is in use before the credential exists, and every update after
states the credential's state in a block whose digest alone is
published. The block's nonce comes from a salt the registry keeps, at
the update's sequence number. Where the controller holds the
recipient's log, the block is bound to the recipient's latest key event.
Whoever is given a block reads the state it hides: a credential's export
holds the blocks of its registry, and a holder's export passes on the
blocks it holds. `registry refresh` publishes the same state under a new
blind, so that neither the first use of the registry nor its disuse
shows. The salt is kept in the store file with the registry's record,
sealed to the key the keeper holds for witness codes, so the passcode
guards it. The blocks the store holds are not sealed: the file still shows
the states they hold. An earlier version kept the salt in the clear. Such
a store works as before, and the next command that changes the registry,
such as `registry refresh`, seals the salt. A copy of the old record may
stay in unused parts of the file, and in any backup.

`registry salt <registry> --out FILE` writes the salt, a secret, for the
credential's holder: a JSON map whose `registrySalts` lists `registry`,
`credential` and `salt`. The holder runs `credential salts FILE`, which
reads the state with it and keeps it sealed. Run it again once later
updates are taken in, to read those.

`--private` gives a credential a nonce at its top and another in its
attributes, as keripy's `kli vc create --private` does, so that neither
digest gives away what it covers. It works with either kind of registry;
the schema must allow `u` in both places.

`--copies N` issues a set in bulk, as the specification's annex has it.
Every nonce of every copy comes from one salt, so each copy has digests
of its own and showing one copy in each place links none of them. One
value anchors the set: the aggregate of the copies' blinded digests. A
registry of the specification states it as the set's state (`--spec` or
`--blindable`); with no `--registry`, a digest seal in the issuer's log
anchors it, and nothing can revoke it then. A registry as keripy keeps
it states each credential by its own digest, so it takes no set.
Revoking any copy revokes the set.

A copy is shown with its blinding factor and the blinded digest of every
copy; the other copies' digests cannot be worked out from these. CESR has no code for
that proof, so `credential export` writes a copy as a JSON map of the
stream and the proof (`stream`, `copy`), and `credential import` and
`credential verify` take that map. keripy has no bulk issuance.

`credential export` writes what `kli vc export --full` writes, and
`credential import` takes that: the issuer's log, the registry's events,
and the credential with the place of the event that anchors its
issuance. `credential verify` with a file checks the credential in it
and keeps nothing.

A credential that verifies is one whose chain holds, and anyone can make
a chain that holds. `--trust` names an issuer you trust, by identifier,
alias or contact, and may be repeated: the credential must then have been
issued by one, or lead back to one through edges that give its issuer
authority. An `NI2I` edge gives none. A delegator does not vouch for what
its delegate issues, so name the issuer itself: for a vLEI, the GLEIF
External Delegated AID that issues the QVI's credential. Without `--trust`
the answer states that no trusted root was checked. It lists, too, each
schema that was not run, and each registry whose latest state is of an
unknown age, since a later revocation would not show.

### vLEIs

| command | does |
|---|---|
| `vlei verify <said\|F> --root ID --external ID...` | whether a credential held, or the last one of the chain in a stream, is a valid vLEI |
| `... --accept TYPE... --role ROLE... --lei LEI...` | only of these types (`qvi`, `le`, `oor-auth`, `oor`, `ecr-auth`, `ecr`), roles and LEIs |
| `... --max-age SECONDS --asked TIME` | refuses where the registries were last asked for longer ago |
| `... --report-key-rules` | reports a broken rule on how issuers keep their keys, and does not refuse for it |

`credential verify` shows that a chain holds. `vlei verify` shows that it is a
vLEI, by the rules of [`openkeri-vlei`](../openkeri-vlei/README.md). `--root` is
GLEIF's root identifier and `--external` the GLEIF External Delegated AID that
issues QVI credentials. The command holds neither, so take both from GLEIF. The
root's log is taken in first, with `log import` or `oobi resolve`.

The answer names each rule that failed, with its place in the governance
framework, and what was not checked. With `--json` it has every rule. The
command fails where the credential is not a valid vLEI. The store does not
record when a registry was last asked for, so `--asked` states it.

A chain issued with GLEIF's current scripts is refused, since its rules
sections state a wrong digest.

### did:webs

| command | does |
|---|---|
| `did webs alias <id> <did>... --registry R` | designates each `did:webs` of the identifier, with its `did:web` form, in a designated aliases credential |
| `did webs publish <id> <did> --out DIR` | writes `did.json` and `keri.cesr` of a designated `did:webs` into a directory |
| `... --delegator-oobi URL` | for a delegated identifier: the introduction of its delegator, for the document's service. Without it the introduction is made from the first witness of the delegator whose signed location the store holds |
| `did webs resolve <did>` | fetches the two files over HTTPS, verifies them, and prints the result of DID Resolution |
| `... --did-json FILE --keri-cesr FILE` | resolves from two files on disk and fetches nothing |

A `did:webs` is an identifier published at a web address:
`did:webs:example.com:<prefix>`, with a port as `example.com%3A8443` and a path
as `example.com:users:alice:<prefix>`. [`openkeri-webs`](../openkeri-webs/README.md)
has the method, and [`openkeri-webs-net`](../openkeri-webs-net/README.md) the
fetching.

`alias` issues a credential from a registry of the identifier, with backers or
without. The schema of the method comes with the command. To take an address
away, revoke the credential with `credential revoke`.

`publish` reads what the store holds as a resolver would read it, so nothing is
written that does not verify, and checks that the two files resolve before it
writes them. Serve the directory at the address of the identifier, with
`keri.cesr` as `application/cesr`. Run `publish` again after each new event of
the identifier: a rotation, an interaction, a new alias or a revocation. A
resolver refuses a document that the stream beside it does not give.

`resolve` needs no store and no passcode. It asks over HTTPS only. Where the
address redirects to another address of the same identifier, it resolves that
one, and the result names it as `redirect`. It then fetches the stream of each
other address the identifier designated, and fails where two of them have
another event at one sequence number. `?versionId=N` gives the document as it
stood at event `N`. `?transformKeys=` gives the keys as `CesrKey`, `Multikey`
or `Ed25519VerificationKey2020`. The command fails where the resolution fails,
with the error of DID Resolution in its message. It asks no watcher.

### Exchange

| command | does |
|---|---|
| `exchange apply <id> --to P --schema S [--attributes JSON]` | asks another party for a credential of a schema |
| `exchange offer <id> <credential> [--to P] [--answers APPLY] [--metadata]` | offers a credential held; `--metadata` offers its metadata form, for a credential of version 2 |
| `exchange agree <id> <offer>` | agrees to an offer, which commits the identifier to its rules |
| `exchange grant <id> <credential> [--to P] [--answers AGREE] [--state-only]` | gives a credential held, with proof of its issuance, after the issuer's log and the credential's registry; `--state-only` shows a blindable registry's state now, and gives no salt |
| `exchange admit <id> <grant> [--trust ISSUER]...` | admits a grant once the credential verifies, and with `--trust` only where it leads back to an issuer you trust, as `credential verify` has it; holds the credential |
| `exchange spurn <id> <said>` | refuses a message, which ends the exchange |
| `exchange list`, `exchange show <said>` | the messages sent and received, the thread of each, the note it came with, and whose turn it is |
| `--note T`, `--version 1\|2` on each step | a note for the other party; the version of the messages, 1 as keripy sends them by default, and an answer in the version of what it answers |
| `exchange join <group> <said>` | the controller's member signs a step of the exchange that another member proposed for the group |

Each step is one message, signed by the identifier and sent to the other
party's mailbox, as keripy sends it. What the other party sends back
arrives with `mailbox read`, which keeps each message for `exchange list`
and takes the parts a grant embeds. `pending` lists every message whose
answer is the controller's, with the commands that answer it. A message
is answered once.

A credential of a blindable registry is granted without the blocks that
open its state, since they would pass through the other party's mailbox
host, which would then learn the state. Instead, the grant holds the
registry's salt in its attribute `salt`, sealed to the other party's
current key. This attribute is openkeri's own addition to keripy's grant.
`exchange admit` opens the salt with the keeper and reads the state with
it, and keeps the salt sealed with the credential. A holder that passes
the credential on seals the salt again, to the next party's key. The
salt is sealed to one key, so it goes to an identifier with one key.

Whoever has the salt reads every later state too. `--state-only` gives
less: the grant holds, in its attribute `blind`, only the nonce of the
registry's latest update, sealed the same way. The other party reads the
state now, as the specification has a state disclosed, and no later one.
Use it for a party that only checks the credential. A credential whose
salt is not held is always granted this way, such as one whose issuer
derives its nonces from no salt, which the specification allows. `blind`
is openkeri's own addition too.

A copy of a set is shown with its proof, which the exchange has no place
for, so it is not granted: give it with `credential export`.

A group of the controller's takes part as any identifier does: give its
alias as `<id>`. The controller's member signs the message and proposes
it to the other members, as keripy's `/multisig/exn`, with what verifies
it: for a grant, the issuer's log and the credential's registry. Each
other member reads its mailbox and runs `exchange join`, and `pending`
lists what waits for its signature. Once enough members have signed,
one member sends the message: the one whose key signed at the lowest
place among the group's keys, as keripy elects it. That member sends it
at once if its own signature made enough, or else at its next `mailbox
read`. Messages to the group arrive when a member runs `mailbox read`
with the group's alias.

A keripy member's grant comes without the credential's registry. `exchange
join` signs it all the same, as keripy does, and reports that the credential
could not be verified here. To verify it first, import the credential's
stream (`credential import`) before you join.

### Streams

| command | does |
|---|---|
| `stream annotate <F> [--out F]`, `stream deannotate <F> [--out F]` | a CESR stream with its codes named, one per line, and the stream again from that text |
| `stream verify <F> [--check SAID...]` | every log, registry and credential in a stream, verified |

A stream is read from a file, or from standard input where the file is
`-`. `stream verify` takes the stream in for the length of the command
only, alongside what the controller holds, such as a schema, and writes
nothing. It lists what became of each event, and each credential's
report and state. It fails if any event is refused or any credential
does not verify. A copy of a set, exported with its proof, is read as
`credential verify` reads it. It needs no passcode.

### The store file

| command | does |
|---|---|
| `seal` | seals the store file as it is, beside it as `<store>.seal` |
| `migrate` | brings the store file up to the format of this version, with a copy of it as it was beside it |
| `backup <file>` | writes a backup of the store to `<file>`: every table, in one file |
| `restore <file> [--forget]` | puts a backup back as the store, with its seal |

The store file is sealed after every write, and a file older than its
seal is refused as rolled back (see `openkeri-store`). `seal` is for a
store made by 0.1.1 or before, which is refused until it is sealed once,
and for a copy put back on purpose. Seal only the latest copy.

A store of an earlier format than this version's is refused until
`migrate` is run once; one of a later format is refused, and the later
version opens it. `migrate` leaves the store as it was beside it, as
`<store>.format-N`, and does nothing to a store that is up to date.

A backup holds what the store holds, the keeper among it, sealed or not as
the store has it, and has the permissions of the store's file. Keep it as
you keep the store. `restore` puts a backup back where it is at the count of
the store and its seal, or after it. A backup that is behind them, or one
put back where there is no store and no seal, needs `--forget`: the events
made after the backup are then no longer in the store, though witnesses and
others may hold them. The store counts on from after its highest count, so
the next backup is told from this one.

An identifier that had events after the backup is behind its witnesses
once the backup is put back. A new event made from it has a sequence number
the witnesses hold already, with another digest: a second version, which
witnesses do not sign and watchers keep as evidence. Take a backup after
each rotation, and use `--forget` for a store whose identifiers made no
event since.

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
event holds once the command line takes in keripy's log. For credentials,
keripy's holder takes in a credential the command line issues, and the
command line takes in and verifies one keripy's issuer made. A last step
runs this crate's witness with codes: the command line's events are
receipted with the secret it keeps and with codes that Python's standard
library computes from the `otpauth` URL, and keripy takes the log. Another
gives keripy a log whose rotations an offline key signs, one of them a
recovery.
[`tests/KERIPY.md`](../tests/KERIPY.md) lists every flow the job runs against
keripy, in each direction, and what is not run and why.

The `did:webs` tests designate, publish and resolve from disk, with a witnessed identifier and
after a rotation and a revocation.

The witness, code, introduction, watcher, delegation, group and credential tests run openkeri's own
witnesses and watchers (`openkeri-serve`) in the test process, on ports of
the machine's own, so they need to bind to `127.0.0.1`.

