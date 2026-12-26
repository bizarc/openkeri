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
- **A redirect is not followed.** The answer is `NOT_FOUND`, and its detail names the place
  the host redirects to.
- **A file is 16 MiB at most.**

## Where the specification is silent

- **A redirect.** The specification lets a controller use web redirects for an identifier
  that moved, and does not state what a resolver does with one. Followed without a check, a
  redirect would let a host send a resolver anywhere. The designated aliases are the proof
  that another location is the same identifier, and following them is a later stage.
- **The media type of `did.json`.** The specification names none. The site serves
  `application/json`, as the reference implementation does, and the resolver reads the body
  whatever type is stated.
- **Plain HTTP.** The reference implementation asks over HTTP where HTTPS fails. This crate
  does not: a document fetched over HTTP is still verified against its stream, but
  everyone on the path of the request reads which identifier is being resolved.

## What is not built

- **The HTTP form of a resolver** (`GET /1.0/identifiers/<did>`, the HTTPS binding of DID
  Resolution). `openkeri did webs resolve` prints the same result.
- **Following a designated alias** to another location, and **asking watchers** whether a
  host serves an old stream. Both are the last stage of roadmap row K28.
- **A cache.** Each resolution fetches both files.

## What this depends on

- **The host can refuse to answer, and can serve old files.** It cannot serve a document that
  the identifier's keys did not make: see the guide of `openkeri-webs`.
- **The certificate authorities.** They decide which server is asked. They do not decide what
  document is accepted.

## Testing

`cargo test -p openkeri-webs-net` runs the resolver against the site over HTTPS on the
loopback address, and against hosts that answer with another status, another media type, a
redirect, an empty body, plain HTTP, an untrusted certificate, and the files of another
identifier. Results are in [`RESULTS.md`](RESULTS.md).
