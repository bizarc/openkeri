# openkeri-serve

Runnable KERI services on [`openkeri`](https://crates.io/crates/openkeri):
one binary, with a subcommand for each service.

| service | what it does |
|---|---|
| `witness` | signs the events of the identifiers that name it, tells the other witnesses of an event, and keeps a mailbox for its controllers. It signs as a backer the events of a registry of keripy's kind that names it, once the issuer's log anchors them |
| `watcher` | follows identifiers by their introductions, keeps the first version it sees of each log, and answers for what it holds |
| `registrar` | takes credential registries from their issuers and serves them |
| `observer` | keeps a copy of the registries it follows at registrars, so a verifier checks a credential's state without reaching its issuer |
| `ledger` | a registrar backer: anchors the events that name it on a ledger |

Each service is a party of the core crate behind the servers of
`openkeri-net`, with its state in one file of `openkeri-store`. What a
request changed is written to the file before the answer goes out, and a
service that is started again opens from its file, with every stored event
verified again. The tests in `tests/crash.rs` kill each service at random
points while it writes and start it again, and start a witness on copies
of its store that were damaged; `OPENKERI_CRASH_ROUNDS` runs them longer.

## Run one

```sh
openkeri-serve key witness.key          # makes a signing seed, prints the identifier
openkeri-serve witness witness.json     # runs until SIGINT or SIGTERM, then closes its store
openkeri-serve health witness.json      # asks the running service whether it is healthy
openkeri-serve backup witness.json witness.backup    # while it runs, or stopped
openkeri-serve restore witness.json witness.backup   # stopped: puts the backup back
openkeri-serve store witness.json       # lists the store: its tables and their sizes
openkeri-serve escrow witness.json      # lists what the service holds waiting; --clear drops it
openkeri-serve migrate witness.json     # once, after an upgrade that changes the store's format
openkeri-serve seal witness.json        # once, for a store made by 0.9.0 or before
```

`witness.json`:

```json
{
  "store": "witness.redb",
  "key": "witness.key",
  "http": "0.0.0.0:5642",
  "tcp": "0.0.0.0:5632",
  "urls": ["https://witness.example/", "tcp://witness.example:5632/"]
}
```

A controller is given the witness's introduction,
`https://witness.example/oobi/{identifier}/controller`, names the
identifier among its witnesses, and posts its events.

## Get it

- **From crates.io:** `cargo install openkeri-serve --locked`.
- **A binary**, for Linux (x86-64 and arm64, with glibc 2.35 or later) and
  macOS (Intel and Apple silicon, 11 or later), with each release after
  0.11.0: [see below](#a-binary-with-curl).
- **A container image**, `ghcr.io/bizarc/openkeri-serve`, for Linux on
  x86-64 and arm64, for each release after 0.11.0, with the version as its
  tag. `docker build .` at the top of the repository makes the same from
  the source.

### A binary with curl

```sh
VERSION=0.13.2
TARGET=aarch64-apple-darwin   # Apple silicon. See the list below
FILE=openkeri-serve-$VERSION-$TARGET.tar.gz
URL=https://github.com/bizarc/openkeri/releases/download/openkeri-serve-v$VERSION
curl -fLO "$URL/$FILE" -fLO "$URL/SHA256SUMS.txt"
grep "$FILE" SHA256SUMS.txt | shasum -a 256 -c -   # must say OK
tar -xzf "$FILE"
"./${FILE%.tar.gz}/openkeri-serve" key witness.key
```

`TARGET` is `aarch64-apple-darwin` or `x86_64-apple-darwin` for macOS on
Apple silicon or Intel, and `aarch64-unknown-linux-gnu` or
`x86_64-unknown-linux-gnu` for Linux on arm64 or x86-64. Where there is no
`shasum`, use `sha256sum -c -`. Move the binary to a directory on your
`PATH` to keep it.

The macOS binaries are not notarized by Apple. macOS runs one fetched with
`curl` as above, and blocks one downloaded with a browser until you allow
it in System Settings, under Privacy & Security.

## In a container

One image runs every service: the service is the first argument. The
image has no shell, and runs as the user 65532, not as root.

```sh
IMAGE=ghcr.io/bizarc/openkeri-serve:VERSION
docker volume create witness
docker run --rm -v witness:/data $IMAGE key witness.key   # prints the identifier
docker run -d --name witness --restart unless-stopped \
  -v witness:/data -v ./witness.json:/data/config.json:ro \
  -p 5642:5642 -p 5632:5632 $IMAGE witness config.json
```

- **Keep `/data` on a volume.** The key and the store are there. Without
  one they go with the container, and a witness that lost its store no
  longer knows which events it saw first. A directory of the host that is
  mounted there must be one the user 65532 can write to.
- **The configuration is `/data/config.json`** for the image's health
  check, which runs `openkeri-serve health /data/config.json`. With
  another path, give the container a health check of its own. The user
  65532 must be able to read it. `http` needs
  a fixed port.
- **Run one container on a store.** A second one cannot open it.
- **Stop it with time to close its store.** `docker stop` sends the
  SIGTERM it waits for.
- An orchestrator that does not use the image's health check can ask
  `GET /health` ([Health](#health)).

## A worked deployment

[`deploy/`](deploy) has a witness set up two ways, each with every file it
needs. CI runs both on each change (`tools/deploy/check.sh`): the witness
starts, turns healthy, is backed up while it runs, lists its store and its
escrow, and stops with its store closed. Before either, put the URL the
witness is reached at from outside in `urls` of its `witness.json`.

### Under Docker Compose

[`deploy/compose/`](deploy/compose) has `compose.yaml` and `witness.json`.
In that directory:

```sh
export OPENKERI_IMAGE=ghcr.io/bizarc/openkeri-serve:VERSION
docker compose run --rm witness key witness.key   # once: prints the identifier
docker compose up --detach --wait                 # returns when the witness is healthy
```

The key and the store are on the volume `data`. The witness listens on
5642, and its counters are on 9642 for the host alone. Docker starts it
again after a failure and after the host starts, gives it 30 seconds to
close its store when it is stopped, and keeps its log, 50 MB at most
(`docker compose logs witness`). The container's file system is read-only
apart from `/data`.

```sh
BIN=/usr/local/bin/openkeri-serve
docker compose exec witness $BIN backup config.json /data/witness.backup
docker compose cp witness:/data/witness.backup .   # then copy it off the host
docker compose exec witness $BIN store config.json
docker compose exec witness $BIN escrow config.json
```

### Under systemd

[`deploy/systemd/`](deploy/systemd) has a unit for the witness, a unit and
a timer for its backup, and `witness.json`. With the
[binary](#a-binary-with-curl) at `/usr/local/bin/openkeri-serve`, as root
in that directory:

```sh
useradd --system --home-dir /var/lib/openkeri --shell /usr/sbin/nologin openkeri
install -d -o openkeri -g openkeri -m 0700 /var/lib/openkeri
install -d -m 0755 /etc/openkeri
install -m 0644 witness.json /etc/openkeri/witness.json
sudo -u openkeri openkeri-serve key /var/lib/openkeri/witness.key   # once: prints the identifier
install -m 0644 openkeri-witness.service openkeri-witness-backup.service \
  openkeri-witness-backup.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now openkeri-witness.service openkeri-witness-backup.timer
```

The witness runs as the user `openkeri`, which owns `/var/lib/openkeri`:
the key, the store, its seal and the operator's socket. It can write
nowhere else. Its log is the journal (`journalctl -u openkeri-witness`).
systemd starts it again 5 seconds after a failure, and gives up after 5
tries in 5 minutes, so that a witness whose store is refused is a failed
unit and not one that starts for ever. It has 30 seconds to close its
store when it is stopped.

The timer backs the store up once a day, to
`/var/lib/openkeri/witness.backup` in place of the backup before it. The
witness makes the backup without stopping. Copy the file off the host
after each one: a backup beside its store is lost with it. The commands
that ask the running witness are run as its user:

```sh
systemctl start openkeri-witness-backup.service   # a backup now
sudo -u openkeri openkeri-serve store /etc/openkeri/witness.json
sudo -u openkeri openkeri-serve escrow /etc/openkeri/witness.json
sudo -u openkeri openkeri-serve health /etc/openkeri/witness.json
```

With `log_file` in the configuration, add its directory to the unit
(`LogsDirectory=openkeri` for `/var/log/openkeri`), and have `logrotate`
run `systemctl reload openkeri-witness` after it moved the file.

### What neither has

- **HTTPS.** The witness listens in plain HTTP. Give it a certificate with
  `tls`, or put a proxy that has one in front of it.
- **A copy of the backup off the host**, and a record of the store's
  position kept elsewhere
  ([below](#an-older-copy-of-the-store-and-its-seal)). Both are the
  deployer's: where they go is not this crate's to choose.
- **A watch on `/health` and on the counters.** Neither Docker nor systemd
  starts a service again because it answers `503`.
- **Another service.** A watcher, a registrar, an observer or a ledger
  registrar runs the same way, with its name in place of `witness` and
  its own [settings](#settings).

## Settings

The configuration is one JSON object. A relative path is under the
directory of the configuration file. A setting that is not listed here is
an error.

| setting | for | meaning |
|---|---|---|
| `store` | all | the file the state is kept in. Required |
| `http` | all | the address the HTTP server listens on, such as `0.0.0.0:5642`. Required |
| `key` | witness, ledger; a watcher may have one | the file with the signing seed, made by `openkeri-serve key`. A watcher with a key signs the key state notices it gives |
| `tcp` | witness, watcher | the address for direct connections |
| `tls` | all | `{"certificate": [files], "key": file}`, each in DER (the key in PKCS#8), to serve HTTPS |
| `urls` | witness, watcher | the URLs the service is reached at from outside. It signs them and gives them in its introduction |
| `serves` | witness | the identifiers the witness signs for. With no list, every identifier that names it |
| `codes` | witness | `true`: an event is signed only with a valid code in its `Authorization` header, as the KERI Foundation's witness (`witopnet`) asks and keripy's client sends. Without one it is held and not signed. `false` unless set |
| `admission` | witness with `codes` | the address of the admission port, where the operator admits controllers. Keep it off the public network. Where the operator cannot reach it privately, as for a witness at another host, leave it out and list the operator in `controllers` |
| `metrics` | all | the address of a port of its own for the service's counters, `GET /metrics`, in plain HTTP. Without it they are not given. Keep it off the public network |
| `fanout` | witness | how many other witnesses of an event are told in one round |
| `hold` | all | seconds a mailbox query's connection is kept open. 30 unless set |
| `watch` | watcher | the introductions (OOBI URLs) of the identifiers to follow |
| `controllers` | watcher with a key, observer, witness with `codes` | the identifiers whose signed requests it takes while it runs: keripy's `/watcher/{watcher}/add` and `/cut` for a watcher, openkeri's `/observer/add` and `/cut` for an observer, and openkeri's `/witness/{witness}/add` and `/cut` for a witness, whose operators they are. What they ask is kept in the store. With none, it follows only `watch` or `follow`, and a witness admits only on its admission port |
| `follow` | observer | the registrars to fetch from: `{"url", "issuers", "registries", "specification"}`, with the issuers' identifiers, the registries of keripy's kind, and the registries of the ACDC specification |
| `every` | watcher, observer | seconds between rounds of fetching. 60 unless set |
| `ledger` | ledger | the ledger file |
| `peers` | watcher | the URLs of the other watchers it compares what it holds with, on each round |
| `mailbox` | all | `{"days", "megabytes"}`: how long a message is kept, and how much is kept for one recipient, the oldest going first. 30 days and 10 megabytes unless set; 0 turns a limit off |
| `limits` | all | `{"connections", "head", "body", "send", "idle"}`: how many connections each server takes at once, and the seconds a request's head, a request's body, a write to a peer that takes nothing, and a direct connection with nothing on it may take. 1,024 connections, 30, 60, 30 and 300 seconds unless set. `openkeri_net::Limits` lists what each does when it is reached |
| `cache` | all | how many key event logs, and how many registries of each kind, have their latest event in memory. Everything else stays in the store and is read, and checked, when it is asked for: earlier events, receipts, credentials, signed replies, evidence and a mailbox's messages. The memory a log takes does not grow with its length. 10,000 unless set; 0 keeps everything in memory |
| `log` | all | how much the service writes to its log: `"errors"`, `"service"` or `"requests"`, each with the lines of the one before. `errors`: a request answered with a status of 500 or more, with the reason, and what the store did not give back. `service`: also where it listens, its identifier, and why it stops. `requests`: also each request, with the method, the path, the type and the route of each message in the body, the status, and the reason where it is refused. `true` is `requests` and `false` is `service`. `service` unless set |
| `log_file` | all | the file the log is added to, with the time before each line. Without it the log is standard error, with no time: what collects standard error adds one |

## What a service answers

The requests are keripy's, as the core crate's `http` module lists them.
In short:

- every service: `POST /` and `PUT /` take messages, `GET /query?typ=kel`
  gives a log, `GET /oobi/...` an introduction, and a signed `mbx` query
  reads a mailbox;
- a witness: `POST /receipts` and `GET /receipts` for receipts;
- a witness with `codes`: `POST /aids`, where an admitted controller posts
  its log (as a form with the field `kel`, as `kli witness authenticate`
  sends it, or as JSON) and gets back its secret sealed to its keys,
  `{"totp", "oobi"}`, with `totps` for an identifier of several keys. Its
  admission port answers `POST /witnesses` with `{"aid"}` (admit; the
  answer is `{"cid", "eid", "oobis"}`), `DELETE /witnesses/{aid}`
  (withdraw), `GET /witnesses` (those admitted) and `GET /health`, as
  witopnet's boot server does, except that one witness serves every
  controller and so `DELETE` names the controller;
- a witness with `codes` and `controllers`: a signed reply posted to `/`
  after the operator's log, at `/witness/{witness}/add` (`{"cid", "oid"}`:
  operator `cid` admits controller `oid`) or `/cut` (withdraws it), as
  the admission port does but over the public network, so a witness at
  another host needs no private network to its operator. A reply already
  acted on is not acted on again, so a withdrawal on the port stands;
  `openkeri_net::Client::admit` sends one;
- a watcher or an observer with `controllers`: a signed reply posted to
  `/` at `/watcher/{watcher}/add` (`{"cid", "oid", "oobi"}`) or
  `/observer/add` (`{"cid", "oid", "url", "issuer", "kind"}`, where `oid`
  is the registry, `url` its registrar and `kind` is `acdc` unless it is
  `keripy`) adds to what it follows on the next round; `/cut` stops it.
  A later request replaces an earlier one, by the rule of best available
  data;
- a watcher: `GET /duplicity?pre=` gives the evidence it holds that an
  identifier's controller showed two versions of an event, as a stream of
  pairs, and `204` where it holds none;
- a witness also takes the registry events its issuers send, and answers
  `GET /query?typ=tel&reg=&vcid=` and keripy's `tels` query for them;
- a registrar and an observer: `GET /query?typ=tel&reg=&vcid=` for a
  registry of keripy's kind, or `GET /query?typ=tel&reg=&limit=&after=`
  for at most `limit` of its credentials, in the order of their
  identifiers, from the one after `after`, `GET /registry/{rd}` and `PUT /registry` for
  one of the ACDC specification, and `GET` and `PUT` of
  `/registry/{rd}/proofs` for the Merkle proofs of its events, which an
  observer fetches before the events;
- a ledger registrar: `POST /receipts` registers an event, and
  `GET /ledger?pre=&sn=&said=` gives what its ledger holds for the event
  (the reference, and whether the entry is final), signed with the
  registrar's key in the header `Openkeri-Signature`. Its introduction
  gives the URLs in `urls`;
- a watcher that follows an identifier whose backers are ledger
  registrars asks each registrar it has a URL for, on each round, and
  holds an event once enough of their ledgers hold it for good.

## Health

Every service answers `GET /health` (and `HEAD`) on its HTTP port, a
witness on its admission port, and any service on its `metrics` port. The
answer is `204` where the service can do its work, and `503` with the
reason, `{"description"}`, where it cannot. It asks for no key or code.

| what is checked | for |
|---|---|
| the store took every write. After one it refused, a service answers nothing until it is started again | all |
| the store reads: its own record reads back, with the count of commits its seal has, and the file and its seal are still where they were | all |
| the task that trims the mailbox still runs | all, with a `mailbox` limit |
| the task that fetches in rounds still runs | watcher, registrar and observer that follow something |
| the ledger file can be read and added to, and was not cut short | ledger |

The check takes the same time however large the store is. It does not read
the records again: a record that was altered is found when it is asked
for, and answered with `500`. A peer, a registrar or a witness out of reach
does not make a service unhealthy, since starting it again would not help.

`openkeri-serve health <configuration.json>` asks the service that runs
from that configuration on the same host, and ends with the status 0 where
it is healthy and 1, with the reason, where it is not. It needs a fixed
port in `http`. Over HTTPS it takes the certificate the configuration
names, whatever host that certificate is for.

## Backup and restore

`openkeri-serve backup <configuration.json> <file>` writes the store to
`<file>`: every table, as one commit left it, in one file.

- **The running service makes it.** A store is held by one process, so the
  command asks the service, on a Unix socket beside the store
  (`<store>.control`) that only the service's user can open. The service
  reads its store in one transaction and goes on answering: writes made
  meanwhile are not held, and are not in the backup. Where no service runs
  on the store, the command reads the file itself. In a container:
  `docker exec witness /usr/local/bin/openkeri-serve backup config.json witness.backup`
  writes under `/data`.
- **What it costs.** On a Mac, a store file of 570 MB took 9.5 seconds with
  no writer and up to 59 MiB of memory, whatever the size; `RESULTS.md` of
  `openkeri-store` has the measurements. Each write made during a backup
  takes new pages, about 40 to 60 KB of file, and the file does not shrink
  after. A service whose store is too deep in directories for a socket's
  name (about 100 bytes) prints that at its start, and is backed up
  stopped.
- **Keep the backup off the host**, with the count of commits the command
  prints. It holds no key: the key file is backed up apart.

`openkeri-serve restore <configuration.json> <file>` puts a backup back as
the store, with its seal. Stop the service first: nothing is put back under
one that runs.

- **A backup is an earlier state.** A witness started on one no longer
  holds what it took since, and may receipt another version of an event it
  had receipted. So the command puts a backup back only where it is the
  latest: at the count of the seal beside the store, and of the store where
  it still opens, or after them. That is so after a disk fault that
  damaged the store and left its seal.
- **`--forget` gives up what came after.** A backup that is behind the
  seal or the store, or one put back where neither is left, as on a new
  host, needs `--forget`. The command prints how many commits are
  forgotten, where the count is known. Tell a witness's controllers
  first: they send their events again, and learn that a receipt given
  after the backup may be given again for another version. A registrar
  shows a credential revoked after the backup as not revoked until its
  issuer sends the registry again.
- **It leaves a mark.** A store put back with `--forget` counts on from
  one after the highest count that was shown, so no count is given twice.
  The service prints at each start that its store was put back, and the
  counter `openkeri_store_restores` gives how often.
- **Refused always:** a file that is not a backup, a damaged one, and a
  backup of another store than the seal's or the file's.

### An older copy of the store and its seal

A copy of both the store and its seal, as a snapshot of a volume holds
them, is a sound store of an earlier state: put back, it opens, and the
files alone do not show it. What shows it is the store's position, its
identifier and its count of commits, kept where the copy does not reach.
This crate gives the position and keeps no record of it; where the record
is kept is for whoever runs the service.

- **From the counters:** `openkeri_store_commits` has the count, with the
  store's identifier as a label. It never falls while one store is
  served. A monitor on another host that alerts when it is lower than it
  was, or when the identifier changed, sees an older copy after it
  started. In Prometheus, compare with `max_over_time`; `rate` hides a
  fall.
- **From a program:** `Running::position` gives the position, and a
  service started with it in `Config::known` refuses a store before it
  (`openkeri_store::File::open_at`). A program that keeps the position in a
  database or on another host, and starts the service with it, has the
  older copy refused before anything is served. The binary has no setting
  for it, since a configuration file does not change as the store does.

## What the store holds

`openkeri-serve store <configuration.json>` lists the store: its
identifier, its count of commits, the bytes of its file, and each table
with its entries, the bytes of its keys and values (`stored`), and the
bytes of the file's pages it takes (`bytes`).

```
store    witness.redb
id       28a2ea37e9803d7e3c26f05ddd98b822
commits  2
file     73728 bytes

table           entries        stored         bytes
bada.record           2          1273          4096
bada.tree             2           294          4096
kel.own               1            45          4096
```

That is a witness that has just started, with its two URLs signed. The
service that runs from the configuration reads its store, in one
transaction and without stopping, as it makes a backup: on the socket
beside the store, on Unix. Where no service runs, the command reads the
file. Every page of every table is read, so a large store takes as long to
list as to back up. The file is larger than its tables together: it keeps
the pages that were freed, and the pages of redb's own records. The size
of the file alone is among the counters, `openkeri_store_bytes`, and costs
nothing to read.

## What waits in escrow

A message that cannot be accepted yet waits in escrow: an event that came
before the one it follows, one with too few signatures or witness receipts
so far, a delegated event whose delegator has not anchored it, a registry
event whose anchor or registry is not held. Each is tried again when
something is accepted, and the counter `openkeri_escrowed` has how many
wait. `openkeri-serve escrow <configuration.json>` lists them:

```
key       EM-WFDLO6Nx-gmVMPl4VhiKRhssBndTQB3hoCOG8gIz5  2  ixn  EI5A90REFH_bMcz1tn6e-PqXj7kkbjzoBQCrPZ4GmRqI  waits for the event before it  (remote)
1 waiting messages
```

A line has the escrow (`key` for key events and receipts, `registry` for
the events of credential registries), the identifier of the event, its
sequence number, type and digest, what it waits for, and for a key event
whether it came from a local or a remote source. For an event of a
registry of the specification the identifier is the registry's. `--of
<identifier>` lists the messages of one identifier.

`--clear` drops what waits, all of it or with `--of` the messages of one
identifier, and prints how many went. Nothing that was accepted is
dropped, so no event is undone and no receipt is taken back: a message in
escrow was never accepted, and dropping it changes no key state and no
registry. What was dropped is checked as on its first arrival
when its sender sends it again. Until then an event that would have
followed it waits in its turn. A service has no timeout of its own for
what waits: a message stays until what it lacks arrives or nothing can
cure it any longer, and at the escrow's limit, 10,000 messages in the key
log, a new message that would wait is refused.

The running service answers both, on the socket a [backup](#backup-and-restore)
is asked for on, and writes a line to its log when it drops messages.
Where no service runs the store is opened as the service opens it at its
start, which reads every event again and can take as long as a start
does.

## Counters

With `metrics` set to an address, `GET /metrics` there gives the service's
counters in Prometheus's text format: one number a line, which `curl` shows
and any monitor that reads that format can collect. There are no traces and
no dashboards. Each line has the label `service`.

| name | labels | what it counts |
|---|---|---|
| `openkeri_info` | `version` | always 1 |
| `openkeri_healthy` | | 1 where `/health` is answered `204`, or 0 |
| `openkeri_requests_total` | `port` (`http` or `admission`), `status` | requests answered since the start. A status of 400 or more is a refusal. Those the server refuses by itself are among them, such as a connection over the count (`503`); `/health` is not |
| `openkeri_streams_total` | | streams taken on direct connections since the start |
| `openkeri_rounds_total` | | rounds of fetching made since the start: watcher, registrar, observer |
| `openkeri_logs` | | identifiers whose key event log is held |
| `openkeri_events_accepted_total` | `log` | events accepted since the store was made: `key` for key events, forks among them, and `registry` for registries of keripy's kind |
| `openkeri_escrowed` | `log` | messages held until what they lack arrives ([above](#what-waits-in-escrow)): `key`, and `registry` for the registries of both kinds |
| `openkeri_ledger_due` | | entries the ledger does not hold for good yet: ledger |
| `openkeri_store_commits` | `store`, the store's identifier | commits the store holds. It never falls: a lower count is an older copy of the store ([above](#an-older-copy-of-the-store-and-its-seal)) |
| `openkeri_store_bytes` | | bytes the store's file takes. It grows and never shrinks: pages that were freed are used again, and stay in the file |
| `openkeri_store_restores` | | times the store was put back from a backup with `--forget` |

Events of a registry of the ACDC specification have no counter of their
own; the requests that bring them are counted. A direct connection closed
because it was over the count is not counted.

## A key held elsewhere

`openkeri_serve::run_with_key(kind, &config, key)` starts a witness, a
watcher or a ledger registrar with any key that implements
`openkeri::keys::Sign`: its public key, and a signature over the bytes it
is given. The configuration then has no `key`. Such a key can fail, and
can be slow.

`tests/hardware_module.rs` is an example: a witness whose key is in a
PKCS#11 module, which CI runs with SoftHSM.

- **Where it does not sign, nothing goes out unsigned.** The answer is
  `503` with the reason, also in the counters, and the request is sent
  again. An event is held all the same, as the first version seen, so no
  other version is signed in its place. On a direct connection nothing
  comes back.
- **A signature is checked before it is used**, against the key's own
  public key. One that does not verify is an answer of `503`.
- **A service signs as it starts**, where `urls` are set, so one whose key
  does not sign then does not start.
- **One signature is made at a time.** A service signs under the lock of
  its state, so other requests wait for a slow key, and `GET /health` does
  not. The key sets its own limit on the time it takes; the service sets
  none.
- **Health does not ask the key.** A key that stops signing shows as `503`
  answers in `openkeri_requests_total`.
- **A witness with `codes` asks the key to open its secrets** too
  (`Sign::decrypt`). A key that cannot is of no use to one.

## Limits

- **The key file is plain.** The seed is in a file only its owner can
  read. It is not under a passcode: `openkeri::keep` encrypts keys at
  rest, and this binary does not use it yet. A program that keeps its key
  in a key service or a hardware module starts the service with
  `openkeri_serve::run_with_key` (see below); this binary comes with no
  such provider.
- **The ledger in a file is the reference, not a choice of ledger.** It
  is a chain of lines, each with the digest of the line before, with one
  writer. Whoever holds the file can rewrite it from any line on; the
  chain shows that only to someone who kept an earlier reference
  (`FileLedger::holds`). Another ledger is another implementation of
  `openkeri::ledger::Ledger`, tried with `openkeri::ledger::check`, behind
  `openkeri_net::RegistrarHost`; this binary runs the file ledger only.
- **Who may send events.** A witness signs for the identifiers that name
  it, or for its list, or, with `codes`, for the controllers its operator
  admitted, when their events have a code. A code can be used again for
  ten minutes after the time it names, as in witopnet. A registrar takes a registry from anyone, and
  keeps only what the issuer's own log anchors. Anything more, such as
  accounts or a charge, is for a proxy in front of the service.
- **A watcher reports what it finds, when asked.** It keeps the first
  version it sees, fetches its peers' copies of the logs it follows, and
  holds each fork as evidence. It tells no one by itself: a validator
  asks `/duplicity` and judges the evidence against logs of its own.
- **A service holds in memory what its settings allow.** That is the latest
  event of `cache` logs and registries, about 5 KB for each log; about 100
  bytes for the name of each identifier; the messages in escrow; up to 8
  MiB of the pages of its store; and the answers being sent. At the default
  of 10,000 that is up to about 50 MB for the logs, and a smaller `cache`
  costs a read of under a millisecond for a log that is not in memory. The
  rest is read from the store. A
  record that no longer is what the service wrote is an error: the request
  is answered with `500` and the reason, and never with a log or a status
  that leaves it out. A witness tells its peers of its latest 1,024 events
  only: a witness out of reach for longer gets the rest when a controller
  or a watcher sends it.
- **The ledger file is read whole for each entry.** The `ledger` service runs
  a reference ledger, one file. It holds none of it in memory, and reads and
  checks the whole chain before it writes an entry: about 3 milliseconds
  for every 1,000 entries the file holds.
- **An older copy of the store with its seal opens.** A service
  refuses a store that was damaged, with bits flipped or cut short, and one
  older than the seal beside it (`<store>.seal`, see `openkeri-store`): a
  whole older copy of the file put in its place, or a latest commit damaged
  after a kill. A missing seal is refused too. An older copy of both the
  store and its seal, put back together, is a sound store and seal of an
  earlier state: the binary opens it and serves that state, without what it
  took since. Nothing on one host shows that it is not the latest. The
  service gives its store's position for a record kept off the host, and
  keeps none itself: see [An older copy of the store and its
  seal](#an-older-copy-of-the-store-and-its-seal). Put a store back with
  `openkeri-serve restore`, which leaves a mark, and not by copying files.
- **Nothing is asked of a running service on Windows.** The socket is a
  Unix one. There, stop the service and run `backup`, `store` or `escrow`.
- **The escrow is listed and cleared, and no more.** No command accepts a
  message that waits, moves one to another service, or shows its body.
  The replies and queries a service holds waiting for a log are not in
  the listing. No command undoes an event that was accepted.
- **A store made by 0.9.0 or before is refused until it is sealed.** Stop the
  service, run `openkeri-serve seal <configuration.json>` once on the
  latest copy, and start it again.
- **A store of an earlier format is refused until it is migrated.** A
  version that changes what the store's file holds has a new format
  number, and its release notes state it. Stop the service, run
  `openkeri-serve migrate <configuration.json>` once, and start it again.
  The command leaves a copy of the store as it was beside it
  (`<store>.format-N`); to go back to the earlier version, before the
  service ran on the new one, move that copy over the store. A store of a
  later format than the binary's is refused, and no command changes that:
  run the later version. The format has not changed since stores were
  sealed, so no released version needs the command yet.
- **A mailbox forgets.** A message older than the limit, or beyond a
  recipient's share, is removed from the mailbox and from the file. A
  place in a topic is never given twice, so a reader that comes back is
  sent what is still held from its place on.
- **A query that waits.** A `logs` query that names a seal is held until
  the log anchors the seal, and its answer goes to the asker's mailbox.
  Up to 1,024 such queries are held, in memory alone: a restart forgets
  them, and the asker asks again.
- **Slow and silent peers.** A peer that sends a request slowly, stops in
  the middle of one, or takes nothing of its answer has its connection
  closed within the `limits` (a body that comes too slowly is answered
  `408`), and a connection over the count is answered `503`. Each server
  counts its own connections: a witness with `tcp` takes up to the count
  on each port. The count does not tell peers apart, so one peer may take
  every place; limits by address are for a proxy in front. A mailbox query
  holds its place for `hold`. A service that runs out of file descriptors
  goes on, and takes each waiting connection once one is free; give the
  process more descriptors than the counts of its servers add up to. A
  service verifies each request under one lock, so many requests that come
  at once are answered one after the other: in a debug build, about 6
  milliseconds each for signed mailbox queries, and 1,000 of them at once
  kept other requests waiting about six seconds.
- **Logging.** The log is lines of text, at one of three levels (`log`),
  on standard error or in a file (`log_file`). It has no fields for a
  program to read and no level by part of the service. A service does not
  move or cut its log file: after `logrotate` or the like moved it away,
  `SIGHUP` has the service open the file again by its name, and the lines
  that follow go to the new one. On Windows there is no such signal, and
  the file grows until the service is started again. A line that cannot be
  written is dropped, and no request waits for the log. What comes before
  the log is open, such as a configuration that is not right, goes to
  standard error.
- **keripy.** CI runs keripy 1.3.6's command line against the witness:
  an introduction, an inception, a rotation and an interaction, with the
  receipts read from the mailbox; a delegated inception approved by its
  delegator from the mailbox; and the inception of a group of two. A
  witness refuses registry events, so an issuer of keripy's is not
  served by one. CI also runs `kli witness authenticate` and `kli witness
  submit --authenticate` against a witness with `codes`. keripy ships no
  watcher, registrar or observer service, and those are tested against
  this crate's own client.
