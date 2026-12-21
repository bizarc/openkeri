# keri-kel fixtures

These files come from keri-kel:

- Upstream: https://github.com/AABelkhiria/keri-kel
- Commit: e5d848bbbd9d06867215d98fff4c2bec03b3c4be
- Licence: Apache-2.0 OR MIT (`LICENSE-APACHE`, `LICENSE-MIT`)

Each folder holds one fixture, `v1.json`, and its `README.md`. The files are
unchanged. openkeri uses them under Apache-2.0.

Each fixture records what keripy 1.3.6 did with a series of messages.
`tests/keri_kel.rs` runs them through this crate, and `tests/KERI-KEL.md` says
where the two differ and why.

The files are left out of the published crate (`exclude` in `Cargo.toml`).
