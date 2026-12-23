# openkeri-stress

Load and soak for the services of `openkeri-serve`: the witness, the
watcher, the registrar and the observer (test plan 5.1 and 5.5). It is a
member of the workspace so that it builds with the crates it drives, and it
is not published (`publish = false`; the `openkeri` crate excludes `tools/`).

## What it does

`openkeri-stress run` starts the four services from the `openkeri-serve`
binary on this host, each with its own store and a configuration that sets
only what a test needs (addresses, keys, what the watcher and the observer
follow, and how often they fetch). Every other setting is the service's
default: `cache` (the latest event of 10,000 logs), `mailbox` (30 days, 10
MB), `hold` (30 seconds). `--setting cache=100` adds a setting to every
configuration.

It then drives traffic through `openkeri-net`'s client at a fixed rate, one
operation every 1/rate seconds, chosen by weight:

| weight | operation | what it does |
|---|---|---|
| 30 | `kel_event` | a live controller's next event: its inception, then interactions and rotations (one in four), receipted by every witness. Most go round-robin to `/receipts`; a share (`--mailbox`, 0.1) go to `/` as keripy sends them, with the receipts read from each witness's mailbox (`kel_event_mailbox`). After its inception the watch operator asks the watcher to follow it (`watcher_add`); after its last event it retires, the watcher is asked to stop (`watcher_cut`), and a new controller takes its place |
| 10 | `credential` | an issuer issues a credential, or revokes one (one in four), at the registrar: the interaction that anchors the event, then the event |
| 10 | `witness_kel` | a live controller's log from a witness, which must hold all of it |
| 5 | `witness_receipts` | the receipts of a controller's latest event, one from each witness |
| 5 | `witness_oobi` | a controller's introduction at a witness |
| 15 | `watcher_kel` | a controller's log from the watcher |
| 10 | `registrar_tel` | a credential's state at the registrar, which must be the last event written |
| 15 | `observer_tel` | a credential's state at the observer |

The latency of an operation is counted from when the schedule called for it,
so a service that falls behind shows as latency and is not hidden by a
schedule that waits for it. An operation that would take the count running
past `--concurrency` is dropped, and counted.

A read of the watcher or the observer that finds nothing yet is a *miss*
while the change is younger than the followers' lag (two rounds and 15
seconds), and an error after. When the load stops, the run waits for the
watcher to hold every live controller's latest event and the observer the
latest state of the last 500 credentials (`convergence`).

Every report interval it writes a row to `samples.csv`: the interval's
operations, drops, errors, misses, latency (all operations, and each one's
99th percentile), the events and bytes written so far, and for each service
its resident memory (`ps -o rss`), the size of its store file and how many
times it stopped. `summary.json` holds the run's settings, totals, each
operation's counts and latency percentiles, the first 50 errors and, at the
end, the verdict. Both are kept up to date as the run goes.

Every identifier comes from a seed: the issuers' and the watch operator's
from `--seed`, so a configuration can name them before the run; the
controllers' and credentials' from the seed and the time the run started, so
a run started again never signs a second version of an event the services
hold.

## The verdict

`judge` in `src/judge.rs` states the bar; each number can be set with
`--bound NAME=VALUE`.

- **No errors**: every operation succeeded, and the followers caught up.
- **No restarts**: no service stopped or was started again.
- **The rate held**: nothing was dropped, at least 99% of rate x time
  operations started, and each full interval started at least 95% of its
  share (`rate_share`, `interval_share`).
- **Latency held**: in every full interval after the warm-up, the 99th
  percentile of all operations is under 1 second (`p99_ms`).
- **Steady memory**: for each service, over the samples after the warm-up
  (the first quarter of the run, `--warmup`), the least-squares slope of its
  resident memory times the window is at most 10% of its median there, or 16
  MiB, whichever is larger (`rss_share`, `rss_floor_mib`).
- **Store growth in line with the events written**: for each service, its
  store's growth after the warm-up divided by the events written then: key
  events for the witnesses and the watcher, registry events and the
  interactions that anchor them for the registrar and the observer. At most
  8,192 bytes a key event for a witness and the watcher, and 4,096 bytes an
  event for the registrar and the observer (`*_bytes_per_event`). Healthy
  runs of 20 minutes on macOS stored 1,800 to 3,200 bytes a key event at the
  witness and the watcher, and 1,900 to 3,300 bytes an event at the registrar
  and the observer: the events, the index they are read back by, and redb's
  pages. The file grows in steps, so a short run can come out at either end.

The process exits 0 on a pass and 1 on a fail. `openkeri-stress judge DIR`
judges a run again from what it wrote, with other bounds, or a soak while it
runs.

## Run it

```sh
cargo build --release -p openkeri-serve -p openkeri-stress
target/release/openkeri-stress run --rate 20 --duration 10m --out stress-10m
target/release/openkeri-stress judge stress-10m --bound p99_ms=500
```

The binary looks for `openkeri-serve` beside itself; `--serve PATH` names
another. `openkeri-stress help` lists the options.

To find the rate a host holds, start low and double it in runs of a few
minutes until the rate or the latency does not hold, then run at the last
rate that held for the length you want.

## The soak (test plan 5.5)

A soak is the same run, long, at a low rate: `--soak` starts a service that
stopped again (it is still counted, and the verdict fails), and writes a row
a minute. Interrupting it (Ctrl-C, or `kill -INT`) stops the load, waits for
the followers, and judges what ran.

On a staging host, with the services run by the host's own supervisor rather
than by this tool:

```sh
# 1. Configurations, keys and the file that names the services, for this host.
openkeri-stress configs --dir /srv/openkeri-soak --host 127.0.0.1 --seed soak-1

# 2. Run each service under systemd, as openkeri-<name>, from the configuration
#    printed for it, for example:
#      ExecStart=/usr/local/bin/openkeri-serve witness /srv/openkeri-soak/witness0/config.json
#      Restart=always
#    external.json finds each one's process with
#    `systemctl show -p MainPID --value openkeri-<name>`: a new process id is a
#    restart, and counted.

# 3. The load, for a week, a row a minute.
openkeri-stress run --external /srv/openkeri-soak/external.json \
  --rate 5 --duration 7d --soak --out /srv/openkeri-soak/report

# During the week, from another shell:
openkeri-stress judge /srv/openkeri-soak/report
```

The tool must run on the same host as the services to read their memory and
store sizes; the URLs in the configurations are the addresses it reaches them
at. If the load itself is stopped and started again, use the same `--seed`
(the issuers resume where the registrar's copy of their logs ends) and a new
`--out`.

## In CI

The `stress` workflow runs a three-minute run on each pull request and push
to `main`. The `stress-long` workflow runs five hours a week, the longest a
hosted job holds, and on request with another length. Each keeps its report
as an artifact.
