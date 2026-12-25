# Test data of openkeri-tsp

## `tsp_sdk-vectors.json`

The test vectors of Appendix A of the Trust Spanning Protocol (Trust over IP, Release 1.0), in the
file its reference implementation generates them into: `tsp_sdk/test_vectors/rev3.json` of
[openwallet-foundation-labs/tsp](https://github.com/openwallet-foundation-labs/tsp) at commit
`2b708069b77721fdcbe33d88c08097eb22aed878` (21 December 2026), copied unchanged. That repository is
under the Apache License 2.0.

The file has nine `did:peer:4` identifiers with their private keys, and eleven messages. For each
message it gives the 32 bytes its one-time key was made from, so a message can be made again and not
only opened. `tests/vectors.rs` reads it.

The private keys in it are published. They are for checking these vectors and nothing else.
