# openkeri-webs-net

The `did:webs` DID method over the web: the two files of an identifier fetched over HTTPS and
resolved, and the two files served.

The sibling crate [`openkeri-webs`](../openkeri-webs/README.md) has the method itself and no
network code. It resolves an identifier from the bytes of `did.json` and `keri.cesr`. This
crate gets the bytes: `Resolver` fetches them, and `Site` answers the requests for them.

## Resolve an identifier

```rust,no_run
use openkeri_webs_net::Resolver;

#[tokio::main]
async fn main() {
    let did = "did:webs:example.com:EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR";
    let resolution = Resolver::new().resolve(did).await;
    // The result as DID Resolution writes it: the document, or an error and no document.
    println!("{}", resolution.to_json());
}
```

`Resolver::resolve` takes a `did:webs`, with the parameters `versionId` and `transformKeys`
or without. It fetches `did.json` and `keri.cesr` from the URLs the identifier gives and
follows the procedure of `openkeri_webs::resolve` over their bytes. The result is a
`Resolution` of that crate.

After a resolution succeeds, the resolver fetches the `keri.cesr` of each `equivalentId`, which
are the other locations of the identifier, and holds each stream to the one it resolved. Of two
streams of one identifier the smaller is a prefix of the larger. Two that diverge are a fork,
and the resolution fails with `INVALID_DID_DOCUMENT` at either location. A location that does
not answer, or serves what does not verify, is passed over. `Resolver::without_equivalents`
gives a resolver that makes the two requests and no others.

### An identifier that moved

A controller that moves an identifier designates the new location and lets the old one
redirect to it. Where `did.json` redirects to the `did.json` of another `did:webs` with the
same KERI identifier, the resolver fetches both files of that identifier from its own URLs and
resolves it. The document is the new identifier's, and `Resolution::redirect` names it, as
`redirect` in the `didResolutionMetadata` of the result. At most three redirects are followed.
The stream of the new location is what proves the move: it must designate the new identifier,
by the same steps as any resolution. The identifier is read from the URL with the colon of a
port as `%3A`, so a new location with a port is designated in that spelling.

### Watchers

A watcher keeps the log of an identifier as it first saw it, and answers a signed query with a
key state notice: the last event it holds. `Resolver::resolve_watched` takes the notices a
caller got from its watchers, with `openkeri_net::Client::key_state`, and holds the stream to
each. A notice of another event at a sequence number the stream has is a fork, and the
resolution fails with `INVALID_DID_DOCUMENT`. A notice of a later event than the stream ends
with does not fail the resolution: the caller reads from its sequence number, beside the
`versionId` of the result, that the host serves an old stream.

## Serve the files

```rust,no_run
use openkeri_webs::{Did, Published};
use openkeri_webs_net::rustls::ServerConfig;
use openkeri_webs_net::{serve, Site};
use std::sync::Arc;
use tokio::net::TcpListener;

async fn run(did: Did, files: Published, tls: Arc<ServerConfig>) -> std::io::Result<()> {
    let site = Arc::new(Site::new());
    // Both files at once, under the path the identifier gives.
    site.publish(&did, &files);
    let listener = TcpListener::bind("0.0.0.0:443").await?;
    serve(listener, site, tls).await
}
```

`openkeri_webs::publish` makes the two files from what a controller holds. `Site::publish`
puts both in at once, in place of the ones held, so no request finds the document of one time
beside the stream of another. After each new event of the identifier the files are made and
published again: a resolver refuses a document that the stream beside it does not give.

A site answers a `GET` for a file it holds, with `application/json` for `did.json` and
`application/cesr` for `keri.cesr`. Every other path is `404`, and every other method `405`.

`Site::redirect` moves an identifier: the two files of the old location are answered with the
status 308 and the URL of the same file at the new location. The specification has a
controller keep the old location among the designated aliases, so that it stays an
`equivalentId` of the new one.

## The rules

- **HTTPS only.** The method has no URL for a file that is not HTTPS. The resolver asks over
  HTTPS and nothing else, and `serve` takes a TLS configuration and has no plain form. A site
  behind a proxy that ends TLS is a `Handler` for `openkeri_net::serve`.
- **The certificate is checked** against the certificate authorities of Mozilla's root
  program, or against the roots given to `Resolver::with_roots`. There is no setting that
  leaves the check out.
- **A file is the body of an answer with the status 200.** Any other status, an answer with
  no body, no connection or no answer in thirty seconds is the error `NOT_FOUND`, with the
  URL and the reason in its detail.
- **The stream has the media type `application/cesr`,** as the specification requires. A
  stream served with another is the error `INVALID_DID_DOCUMENT`.
- **A redirect is followed only from one location of an identifier to another.** It is the
  redirect of a `did.json` to the HTTPS URL of the `did.json` of a `did:webs` with the same
  KERI identifier. Any other redirect is `NOT_FOUND`, and its detail names the place the host
  redirects to. A redirect of `keri.cesr` alone is not followed.
- **A file is 16 MiB at most.**

## Where the specification is silent

- **A redirect.** The specification lets a controller use web redirects for an identifier
  that moved, and lets a resolver take a newly named identifier with the same KERI identifier
  whose stream verifies it. It does not state which redirects a resolver follows. Followed
  without a check, a redirect would let a host send a resolver anywhere, so the one above is
  followed and no other. The specification has the resolver note the move in the resolution
  metadata and names no property for it: here it is `redirect`, with the new identifier.
- **The other locations.** The specification has two streams of one identifier that diverge
  invalid, and does not state where a resolver finds the second stream. Here it is each
  `equivalentId`. A location that cannot be fetched does not fail the resolution: a host that
  is down would otherwise take every other location down with it.
- **The media type of `did.json`.** The specification names none. The site serves
  `application/json`, as the reference implementation does, and the resolver reads the body
  whatever type is stated.
- **Plain HTTP.** The reference implementation asks over HTTP where HTTPS fails. This crate
  does not: a document fetched over HTTP is still verified against its stream, but
  everyone on the path of the request reads which identifier is being resolved.

## What is not built

- **The HTTP form of a resolver** (`GET /1.0/identifiers/<did>`, the HTTPS binding of DID
  Resolution). `openkeri did webs resolve` prints the same result.
- **Asking a watcher.** The query to a watcher is signed by an identifier of the caller, and
  this crate has no keys. The caller asks with `openkeri_net::Client::key_state` and gives
  the notices to `Resolver::resolve_watched`.
- **Finding a moved identifier with no redirect.** Where the old location is gone, the caller
  resolves another location it knows of.
- **A cache.** Each resolution fetches both files.

## What this depends on

- **The host can refuse to answer, and can serve old files.** It cannot serve a document that
  the identifier's keys did not make: see the guide of `openkeri-webs`.
- **The certificate authorities.** They decide which server is asked. They do not decide what
  document is accepted.
- **The controller names the other hosts.** The other locations are in a credential the
  controller signed, and a redirect is to a place the host names. A resolver asks each over
  HTTPS for one file. A service that must not ask hosts of another party's choosing uses
  `Resolver::without_equivalents`, and then follows a redirect still.

## Testing

`cargo test -p openkeri-webs-net` runs the resolver against the site over HTTPS on the
loopback address, and against hosts that answer with another status, another media type, a
redirect, an empty body, plain HTTP, an untrusted certificate, and the files of another
identifier. It follows an identifier that moved, over one redirect and over a chain of them,
holds the streams of two locations to each other, and holds a stream to a watcher's notice. Results are in [`RESULTS.md`](RESULTS.md).
