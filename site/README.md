# The openkeri.dev site

The website of the crate: what openkeri is for, the concepts behind it, and
chapters that teach it step by step. It is a Next.js app that builds to plain
static files (`next build` writes `out/`), so any static host serves it.

## What is true by construction

- **The reference pages are the repository's own files.** The modules, the
  crates, the JSON interface, the conformance tables and the roadmap are
  rendered at build time from `README.md`, `Cargo.toml`, each sibling crate's
  `Cargo.toml`, `src/api.rs`, `CONFORMANCE.md`, `conformance/*.md` and
  `ROADMAP.md`, one directory up. The conformance
  counts on the home page are read from `CONFORMANCE.md`. A table whose shape
  changes stops the build.
- **Every Rust sample ran.** A chapter's Rust code is a file in
  `samples/rust/examples/`, and the output beside it is the file of the same
  name in `samples/rust/expected/`. CI compiles each sample against the crate
  at the commit and holds its output to that file.
- **Every shell session ran.** A chapter's session is a file in
  `samples/shell/`, and the page shows the file of the same name in
  `samples/shell/expected/`: the commands and what each answered. CI runs
  each file with `openkeri` and `openkeri-serve` built at the commit and
  holds the session to that text.
- **Every browser step ran.** A chapter's browser steps are a file in
  `samples/browser/`: a list of calls to the JSON interface, with what each
  must answer. CI runs each file in Node against the released WebAssembly
  build; the page runs the same file against the same build.
- **The WebAssembly build is the released one.** `scripts/fetch-openkeri.mjs`
  downloads the archive of the release named in
  `scripts/openkeri-version.mjs` and checks it against the release's
  `SHA256SUMS.txt`. It is never committed.
- **The install lines ran.** `scripts/check-install.mjs` runs the commands
  that the home page and chapter 1 show, in an empty directory.

## Layout

| path | holds |
|---|---|
| `content/concepts/`, `content/chapters/` | the pages, as MDX named `NN-slug.mdx`. A file is in the navigation by existing. `status: planned` in the front matter marks a chapter that has a title and one paragraph |
| `lib/nav.ts` | the navigation. `PARTS` puts each chapter in a part by its number: the core, "Run it" and "Build on it". Only the chapters of the first part have browser steps |
| `lib/crates.ts`, `lib/packages.ts`, `lib/readme.ts` | the sibling crates and the packages for other languages, each with a page rendered from its README. A package is listed by having a directory in `../packages/` |
| `samples/rust/` | a Cargo package of its own, outside the crate's workspace, with the crate as a path dependency |
| `samples/shell/` | the shell sessions, as blocks of commands with an empty line between them. the head of `scripts/run-shell-samples.sh` gives how a block is shown and run |
| `samples/browser/` | the browser steps, and the first call from Node |
| `app/`, `components/`, `lib/` | the pages and what renders them. `lib/repo.ts` reads the repository's files |
| `scripts/` | the fetch, the sample runners and the checks |

In MDX, `<Sample name="..."/>` shows a Rust sample with its output,
`<Session name="..."/>` shows a shell session,
`<Run sample="..."/>` shows browser steps a reader can change and run,
`<File path="..."/>` shows a file of the site, `<Install kind="..."/>`
shows the install lines, and `<Release />` writes the release in
`scripts/openkeri-version.mjs`. A sentence that states what the JSON interface
of that release does not do is read again when the release moves.

## Run it

```
npm ci
npm run dev                      # http://localhost:3210
npm run build                    # writes out/
scripts/run-rust-samples.sh      # the Rust samples against the crate here
scripts/run-shell-samples.sh     # the shell sessions with the binaries built here
npm run samples:browser          # the browser steps against the release
node scripts/check-install.mjs   # the install lines
npm run check:prose && npm run lint
```

To add a Rust sample, add `samples/rust/examples/<name>.rs` and run
`scripts/run-rust-samples.sh --write`, then read the expected file it wrote.
To move the site to a new release of the WebAssembly build, change
`scripts/openkeri-version.mjs`.

The prose follows the repository's controlled English, stated in
`../tools/english/README.md`: US spellings, short sentences in the active
voice, no contractions, and no claim that a sample does not show.
`../tools/check-english.py` holds the part of that a machine can check, and
`npm run check:prose` runs it.
