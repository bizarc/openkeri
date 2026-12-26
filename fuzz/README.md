# Fuzzing openkeri

This folder holds libFuzzer targets for openkeri and `openkeri-store`, built with
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz). It is a crate of its own, with its own
workspace and lock file. It is excluded from the published package and from the main build:
`cargo build` and `cargo test` at the top of the repository never compile it.

The property tests live with the ordinary tests, `tests/properties.rs` and
`openkeri-store/tests/properties.rs`, and the limit tests in `tests/limits.rs`. They run on
stable under `cargo test`.

## Set up

The targets need a nightly toolchain. The one in CI is pinned by date; use the same one:

```sh
rustup toolchain install nightly-2026-12-18
cargo +nightly-2026-12-18 install cargo-fuzz --version 0.13.2 --locked
```

On macOS, openkeri builds as a `cdylib` as well as an `rlib`, and the `cdylib` will not link
against libFuzzer's symbols. Set this for every `cargo fuzz` command there; Linux needs nothing:

```sh
export RUSTFLAGS="-Clink-arg=-Wl,-undefined,dynamic_lookup"
```

## Seed the corpora

Each target starts from inputs built from the repository's own test vectors (`tests/vectors/`)
and from a fixed set of signed logs, registries, credentials and replies (`src/world.rs`). From
this folder:

```sh
cargo +nightly-2026-12-18 run --release --example seed
```

It writes `corpus/<target>/seed-*`. The corpora are not committed; libFuzzer adds to them as it
runs.

## Run a target

```sh
cargo +nightly-2026-12-18 fuzz list
cargo +nightly-2026-12-18 fuzz run -O kel -- -max_total_time=600 -rss_limit_mb=2048 -timeout=10
```

The `redb_file` target reads whole database files; give it `-max_len=262144`. Without
`--sanitizer`, cargo-fuzz builds with AddressSanitizer, as CI does; `-s none` builds faster.

Always pass `-O`. Overflow checks and debug assertions are on in the fuzz build's release
profile (`Cargo.toml`), except in redb: see finding 4 below. Without `-O`, cargo-fuzz turns
debug assertions on for every crate through `RUSTFLAGS`, which overrides the profile, and
`redb_file` stops at once on redb's debug-only check.

| Target | What it is given | What fails it |
| --- | --- | --- |
| `cesr_primitive` | one primitive, indexed signature or count code, text or binary. In a build with the ML-DSA-65 experiment (feature `ml-dsa` and `--cfg openkeri_unstable`; the `unstable` job of `fuzz.yml`), also the bytes as an ML-DSA-65 signature, the text as a key, and the first 32 bytes as a seed that signs the rest | a panic; a primitive that does not read back as itself in both domains; with the experiment, bytes the key never signed that verify, or a signature the seed made that does not |
| `cesr_stream` | a stream | a panic; frames that do not cover the stream; annotation that does not read back |
| `event_body` | a field map in JSON, CBOR, MessagePack or CESR | a panic; a body that does not read back in each kind |
| `cesr_native` | a native field map | a panic; a map that does not read back as itself |
| `kel` | a key event stream, alone and after a known log | a panic; a log whose replay reaches another state |
| `tel` | registry events | a panic; a registry history with events the world never made |
| `acdc` | a credential | a panic; a compacted credential with another digest |
| `schema` | a schema and a value | a panic |
| `api_call` | one call to each operation of the JSON interface | a panic; a reply without a boolean `ok` |
| `http_party` | an HTTP request to a witness, watcher, observer or registrar | a panic |
| `store` | store records | a panic; a log opened from them that holds an event the world never signed |
| `redb_file` | a redb database file | a panic |
| `never_accepts_kel` | a stream after a known world of logs | a log that accepts an event the world never signed, or with fewer valid signatures or receipts than its thresholds need |
| `never_accepts_acdc` | a credential and a stream | a credential verified that is not byte for byte one the world issued |
| `routed` | queries, replies, exchanges, proposals and introductions | a panic |
| `never_accepts_reply` | a stream of replies and exchanges | a reply or exchange authenticated that the world did not sign; a record taken that is older or by another author |
| `small_parsers` | ciphertexts (sealed boxes and HPKE), OOBIs, seals, thresholds, Merkle proofs, SAD paths | a panic; a value that does not read back as itself |
| `tsp_message` | a message of the Trust Spanning Protocol in bytes and in text, an identifier, a `did:peer:4`. In a build with the protocol's post-quantum suite (feature `pq` and `--cfg openkeri_unstable`; the `unstable` job of `fuzz.yml`), the message is also opened with the keys of a second world, whose two parties have ML-DSA-65 keys and keys of the hybrid KEM | a panic; a message that opens and that the world did not sign; with the suite, one that opens and that the second world did not sign |
| `tsp_payload` | the fields of a payload of the Trust Spanning Protocol, signed and sealed as a good one: an invite, an accept, a decline, a padding message, a generic control message | a panic; a payload read by the reader of another type; a table with no relationships that takes anything but an invite or a padding message, or that a refusal changes |
| `tsp_hop` | the fields of a nested or routed payload of the Trust Spanning Protocol, signed and sealed as a good one: the hop list, the padding and the message inside | a panic; a message taken inside that the world did not make; a table that changes |
| `tsp_wire` | what a peer of a transport of the Trust Spanning Protocol sends, apart from any connection: an address, the frames of a connection over TCP or TLS, the events of a subscription | a panic; an address that does not read back as itself; a frame read that was not sent, or of a length that is not taken; events that differ with where the stream is cut, a message of no bytes, or an id that does not grow |
| `webs` | what a resolver of a `did:webs` is given before anything is verified: the identifier as text, alone or with its parameters, and a `did.json` to transform | a panic; an identifier that does not read back as itself, or whose URLs are not HTTPS URLs that end in its KERI identifier and the file; a document transformed with other fields, without the other form of its subject, or that the same transformation takes twice |
| `webs_resolve` | what a resolver of a `did:webs` is given, after an identifier that was published: the identifier asked for, `did.json` and `keri.cesr`, each alone or all three | a panic; a document resolved for another identifier, or one that the published files do not give; a failure with a document, or without the error object of DID Resolution; a document, with the input as the stream of another location, that is not the one resolved without it |

The `never_accepts_*` targets recount signatures themselves, with `keys::verify`, and do not
trust the log's own count (`src/oracle.rs`).

## Reproduce and minimise a finding

When a target fails, libFuzzer writes the input to `artifacts/<target>/crash-<sha1>` (or
`timeout-`, `oom-`, `leak-`). Run it again:

```sh
cargo +nightly-2026-12-18 fuzz run -O kel artifacts/kel/crash-<sha1>
```

Shrink it:

```sh
cargo +nightly-2026-12-18 fuzz tmin -O kel artifacts/kel/crash-<sha1>
```

Every target is also an ordinary function in `src/targets.rs`, so an input can be replayed on
stable, under a debugger:

```sh
cargo test --release --test targets
```

## Commit a finding

Every crash, hang, excess allocation or forgery is committed as a test that runs on stable.

1. Put the minimised input in `regressions/<target>/<what-it-is>`, named for what it shows.
   `tests/targets.rs` replays every file there through its target on every `cargo test` of this
   crate.
2. Where the fix is in openkeri, also add a test to `../tests/fuzz_findings.rs`, on openkeri's
   own functions, so that `cargo test` at the top of the repository holds it.
3. Fix the code, unless the specification leaves the right behaviour open. In that case, mark
   the test in `fuzz_findings.rs` `#[ignore]`, say why, and list the finding below as open.

The corpora are not committed. The findings are.

## Findings

| # | Target | What | Status |
| --- | --- | --- | --- |
| 1 | `cesr_primitive`, every stream target | A variable-size primitive too short for its lead bytes (`6FAA`) panicked on a slice in `Primitive::parse_ascii`. | Fixed: refused with an error. `regressions/cesr_primitive/`, `fuzz_findings.rs`. |
| 2 | `cesr_stream` | A native message whose version tag held a multibyte character panicked when `native_genus` sliced the string. | Fixed. `regressions/cesr_stream/`, `fuzz_findings.rs`. |
| 3 | `cesr_native` | The native writer reduced threshold weights (`0/2` was written `0`, `1/1` was written `1`); the reader kept them as written, and passed weights above 1 through unchecked. A native map with an unreduced weight did not read back as itself. | Fixed: the reader checks and reduces each weight, as keripy's `Tholder` does. `fuzz_findings.rs` holds the 652-byte input. The target never compares the size in the version string, which is the size of the bytes read: the reader also takes forms the writer does not write, such as `340000.00` for a number. |
| 4 | `redb_file` | redb 5.0.1 panics on a damaged file in `mark_allocated_page_for_debug` (`table_tree.rs:212`). That check is compiled only with debug assertions. | Fixed with 8: `openkeri_store::File::open` checks the whole file first and refuses a damaged one. The fuzz build still turns redb's debug assertions off (with `-O`). Input: `findings/redb_file/`. |
| 5 | limits (`tests/limits.rs`) | Nested groups overflowed the stack. A 116 KB stream of `-F` groups each nested in the last, or 4 KB of nested `-V`/`-C` attachment groups, aborted any thread with a 2 MiB stack in `body_size`, `annotate` and `Message::attach`. So did a native map of nested lists, and 1,000 levels of MessagePack. | Fixed. A signature group must end with controller signatures, as the attachment reader already required. Groups nest at most `stream::MAX_NESTING` (32) deep. MessagePack nests at most 128 deep, as JSON does. |
| 6 | limits | Each copy of a repeated signature was verified again. A 16 MiB stream of one signature attached 182,357 times took about 24 minutes in a debug build. | Fixed: repeated signatures, receipts and endorsing signatures are dropped as a stream is read. The same stream now takes about 11 s in debug. |
| 7 | `cesr_stream` (a timeout) | A field map whose version string states a size of zero (`{"KERI10JSON000000_",oK`, 23 bytes) was framed as a message of no bytes, and the reader read it again for ever. | Fixed: a size short of the version string itself is refused. `regressions/cesr_stream/`, `fuzz_findings.rs`. |
| 8 | `redb_file` | redb 5.0.1 reaches `unreachable!()` in `btree_cursor.rs:167` while listing the tables of a damaged file (`openkeri_store::File::tables`), in release builds too: a store file damaged on disk stopped the process that opened it. | Fixed: `File::open` sets redb's `set_check_integrity_on_open`, which verifies every page's checksum and refuses a file altered outside redb with an error instead of panicking. The cost is a read of the whole file at each open. `openkeri-store/tests/file.rs` opens both reproducers. `redb_file` is back in both CI workflows; it ran 10 minutes clean locally (41,354 runs), where it failed within a few hundred before. |
| 9 | limits | A key event escrow full at its limit, 10,000 events delivered newest first, took 23 s to fill and 177 s to drain once the inception came (release, on a machine also fuzzing). Every event received is compared with every one held, and every acceptance tries every held event again, so the cost grows faster than the escrow. Anyone can fill an escrow: the events of an identifier nobody holds wait for its inception. | Fixed. The escrow is indexed by identifier and digest, so an arrival no longer reads every held event, and a sweep tries held events by identifier and sequence number, so a run that waited for its inception is taken in one pass. Filling now takes 0.09 s and draining 0.5 s (release, 19 December 2026). `the_fullest_escrow_fills_and_drains_in_bounded_time` holds the two under 30 s. |
| 10 | `small_parsers` (the first long run, 19 December 2026) | `threshold::meets` summed a clause's weights as a fraction in `u128`. Weights with large denominators that share no factors (`1622/22622202026222222` beside `1/222622222` and others) overflowed it: the fuzz build panicked, and a release build, which has no overflow checks, wrapped and could judge whether signatures meet a weighted threshold wrongly. | Fixed: the sum stays in `u128` while it fits and goes on exactly in as many 64-bit words as it needs, so no weight is refused or misread. `regressions/small_parsers/` and `fuzz_findings.rs` hold the input; `fuzz_findings.rs` also holds two thresholds whose sums need about 188 bits, one just short of one and one just over. |
| 11 | `tsp_payload` (its first run in CI, 25 December 2026) | The target cut its input to whole groups of four characters before it checked that every character was Base64, and panicked on a cut inside a character of two bytes. The fault was in the target and not in openkeri-tsp, which the input did not reach. | Fixed in the target: the characters are checked first. `regressions/tsp_payload/`. |

## CI

- `.github/workflows/fuzz.yml` runs on every push to `main` and every pull request. It replays
  `regressions/` on stable, runs the property tests with 10,000 cases and the full-size limit
  tests in release, builds every target with AddressSanitizer on the pinned nightly, and runs
  each for 60 seconds from the seeds. A failing target uploads its artifacts.
- `.github/workflows/fuzz-long.yml` runs every target for 24 hours each week, on GitHub's hosted
  runners (Sundays at 02:00 UTC), and also when started by hand with a number of hours. It never
  runs on a pull request. A hosted job stops at 6 hours, so each target runs in five stages of
  4.8 hours, one after another (`fuzz-stage.yml`), each handing its corpus to the next as an
  artifact. The last stage keeps the corpus in the Actions cache for the next week's run. A
  target that finds something uploads it as `finding-<target>-stage-<n>`; the stages after go
  on. Beside the stages, two jobs look for undefined behaviour and overflow (test plan 2.6):
  `careful` runs the whole test suite under `cargo careful`, and `miri` runs Miri on the unit
  tests and on openkeri-store's tests, the path into redb, with the store's property test at 4
  cases.

  The run takes about a day of wall-clock time. Its 17 stage jobs at once, and for the first
  stage's first half hour the Miri job too, use most of the 20 hosted jobs a free account runs
  together, so pull request checks that start during it wait in the
  queue. The Actions cache drops an entry not used for 7 days, and the corpus is read again 6
  days after it is saved; if a week is skipped, the next run starts from the seeds.
