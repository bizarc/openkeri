# Results: fetching, serving and dependencies of openkeri-webs-net

What was checked in openkeri-webs-net, with the command for each result and what the check does not show.
26 December 2026, with rustc 1.101.0. The method itself is in openkeri-webs, and
[its page](../openkeri-webs/RESULTS.md) has the results on the identifier, the document and the procedure
of a resolver. These are the checks of the project itself, and not an independent audit.

## Fetching and serving

**Result: an identifier published at this crate's site resolves over HTTPS, and no answer that is not the
two files gives a document.**

| Check | Command |
|---|---|
| 9 tests over sockets on the loopback address | `cargo test -p openkeri-webs-net --test net` |
| The two examples of the guide compile | `cargo test -p openkeri-webs-net --doc` |

| What a host does | What the resolver gives |
|---|---|
| Serves both files over HTTPS, at the root or under a path, by name or by IP address | The derived document, also with `versionId` and `transformKeys` |
| Has a certificate the resolver's roots do not have, or one that does not name the host | `NOT_FOUND`, and no file is fetched |
| Speaks plain HTTP on the port | `NOT_FOUND`: the resolver asks over HTTPS only |
| Is not there | `NOT_FOUND` |
| Answers 201, 203, 206, 404 or 500, with the file as the body | `NOT_FOUND` |
| Answers 302 to the stream of the identifier elsewhere, to the document of another identifier, to a place without HTTPS, or to what is no URL | `NOT_FOUND`, with one request for each file and none to that place |
| Redirects the stream alone | `NOT_FOUND` |
| Redirects both files to another location of the identifier, which has them | The document of the new identifier, with `redirect` in the resolution metadata; also with `versionId` and `transformKeys` |
| Redirects through three locations to the files | The same |
| Redirects through four | `NOT_FOUND` |
| Redirects with a path as the `Location` | The identifier at that path of the same host is resolved |
| Serves a stream, while another location of the identifier serves a longer or a shorter one | The derived document |
| Serves a stream, while another location serves one with another event at a sequence number | `INVALID_DID_DOCUMENT`, at either location. A resolver made with `without_equivalents` gives the document |
| Serves a stream, while another location is gone or serves what is no stream | The derived document |

A key state notice of the last event of the stream leaves the resolution as it is. A notice of another
event at that sequence number gives `INVALID_DID_DOCUMENT`.
| Answers with no body | `NOT_FOUND` |
| Serves the stream as `application/octet-stream`, `text/plain`, `application/json`, `application/cesr+json` or with no type | `INVALID_DID_DOCUMENT` |
| Serves the document of the same identifier as published at another port, or the stream of it | `INVALID_DID_DOCUMENT` |

A text that is not a `did:webs` is refused with no request: the test counts the requests a host receives.
The site answers a `GET` for a file it holds and gives `404` or `405` for anything else, with 8 paths and 5
methods tried.

### Limits

- Every test runs on the loopback address with a certificate made for the tests. No public host was
  asked, and no file was fetched through a proxy.
- The check of a certificate is rustls with the aws-lc-rs provider, as in openkeri-net. It was not
  examined here. It asks no authority whether a certificate was revoked.
- A host that answers slowly, or never ends its answer, is cut off by the thirty seconds a request has
  and by the 16 MiB a body has. Both limits are openkeri-net's, and its tests show them. They were not
  tried again through this crate.
- No file made by another implementation was fetched. The exchange with the reference implementation
  reads files from disk: [openkeri-webs](../openkeri-webs/RESULTS.md) has its results.
- The site keeps its files in memory. How many identifiers it holds at what cost was not measured.

## Dependencies

**Result: the crate adds no dependency.** It uses openkeri, openkeri-net, openkeri-webs and `tokio`, which
openkeri-net uses too.

| Fact | Command |
|---|---|
| 116 crates of other people in a build on every platform | `cargo tree -p openkeri-webs-net -e normal,build --target all --all-features --prefix none \| sed 's/ (.*//' \| sort -u \| grep -vc '^openkeri'` |
| Each crate in a lock file has a row in [DEPENDENCIES.md](../DEPENDENCIES.md) | `python3 tools/check-dependencies.py` |
| No known vulnerability, no other registry, no license outside the list | `cargo deny --locked check` |

CI runs the last two on each change.

## What these results do not show

- That a host serves the newest files. A host can serve old files that belong together, and a resolver
  then gives the document of that time. A watcher's notice of a later event shows it to the caller, who
  asks the watcher: no watcher was asked in these tests, and each notice was made in the test.
- That every location of an identifier was compared. The locations are the `equivalentId` of the
  stream that was fetched, so a location that the stream does not designate is not asked.
- That a resolution is private. The host learns which identifier is resolved, and so does anyone who
  reads the name of the host from the connection.
