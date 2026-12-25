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

### The inner messages of `nested-direct` and `routed`

For these two the file gives the 32 bytes of the outer message alone. The inner message of each
was made from its own 32 bytes, which the generator drew from a seed it does not publish as a
key: the first 32 bytes of `rand`'s `StdRng` seeded with 32 bytes that are zero but for the
first, which is 4 for `nested-direct` and 6 for `routed`
(`tsp_sdk/examples/generate_test_vectors.rs` at that commit). `tests/vectors.rs` has the two
values as `INNER_IKM`. They were printed by this program, run as an example inside a checkout of
`tsp_sdk` at that commit:

```rust
use base64ct::{Base64UrlUnpadded, Encoding};
use rand::{RngCore, SeedableRng};

fn main() {
    for n in [4_u8, 6] {
        let mut seed = [0_u8; 32];
        seed[0] = n;
        let mut drawn = [0_u8; 32];
        rand::rngs::StdRng::from_seed(seed).fill_bytes(&mut drawn);
        println!("{n} {}", Base64UrlUnpadded::encode_string(&drawn));
    }
}
```

Nothing rests on trust in those two values: the test makes each inner message from them and
compares the whole vector with the file, byte for byte.
