//! The seed of a key file leaves nothing in memory that was given back, when it is made and when
//! it is read.

#[path = "../../tests/support/freed.rs"]
mod freed;

use freed::{freed_by, holds, Freed};
use openkeri::cesr;

#[global_allocator]
static ALLOCATOR: Freed = Freed;

#[test]
fn the_seed_of_a_key_file() {
    let path = std::env::temp_dir().join(format!("openkeri-serve-wiped-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let (made, first) = freed_by(|| openkeri_serve::new_key(&path));
    let (read, second) = freed_by(|| drop(openkeri_serve::read_key(&path).map(Box::new)));
    let seed = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    made.unwrap();
    let () = read;
    let seed = seed.trim();
    let raw = cesr::decode_as("A", seed).unwrap();
    for (what, held) in [("made", first), ("read", second)] {
        let left = holds(&held, seed.as_bytes()) || holds(&held, &raw);
        assert!(!left, "the seed is left in memory where the key was {what}");
    }
}
