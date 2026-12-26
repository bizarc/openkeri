//! The parts of this crate that parse what a peer sent, apart from any connection, for the
//! property tests and the fuzz target. Not part of the crate's interface: it may change in
//! any release.

use std::sync::OnceLock;

use crate::{Arrival, LIMITS};

/// The frames at the head of `bytes`, read as a receiver over TCP reads a connection that
/// sent them and then closed, and the fault that ended the reading, where one did.
pub fn frames(bytes: &[u8]) -> (Vec<Vec<u8>>, Option<String>) {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    let runtime = RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime with a timer")
    });
    runtime.block_on(async {
        let mut stream = bytes;
        let mut frames = Vec::new();
        loop {
            match crate::frame::read_frame(&mut stream, LIMITS).await {
                Ok(Some(frame)) => frames.push(frame),
                Ok(None) => return (frames, None),
                Err(why) => return (frames, Some(why)),
            }
        }
    })
}

/// What a subscription gives for a stream of events that arrives in these pieces, after
/// the event with the id `after`, and the fault that ended the reading, where one did.
pub fn events(pieces: &[&[u8]], after: Option<u64>) -> (Vec<Arrival>, Option<String>) {
    let mut events = crate::http::Events::new("peer".into(), after);
    let mut arrivals = Vec::new();
    for piece in pieces {
        if let Err(why) = events.feed(piece, &mut arrivals) {
            return (arrivals, Some(why));
        }
    }
    (arrivals, None)
}
