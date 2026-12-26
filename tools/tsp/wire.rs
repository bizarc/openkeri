//! The other side of openkeri-tsp-net's exchange over the wire with `tsp_sdk`, the reference
//! implementation of the Trust Spanning Protocol (OpenWallet Foundation Labs).
//!
//! This file is not built in this repository. CI copies it into a checkout of `tsp_sdk` at a
//! pinned commit, as one of that crate's examples, and builds it there with that crate's own
//! lock file (`.github/workflows/ci.yml`, job `tsp`). The test `tests/tsp_sdk.rs` of
//! openkeri-tsp-net starts it, once for each transport and each way:
//!
//! ```text
//! openkeri_wire send ADDRESS LENGTH...
//! openkeri_wire receive ADDRESS LENGTH...
//! ```
//!
//! `send` gives one message of each length to `tsp_sdk::transport::send_message`. `receive`
//! takes as many from `tsp_sdk::transport::receive_messages`, writes `listening` once it
//! listens, and stops unless each is the message expected, in order. The bytes of a message
//! are set by its place and its length, so both sides make the same ones: the transport is
//! what is exchanged here, and the messages of the protocol are exchanged by
//! `tools/tsp/exchange.rs`.

use futures::StreamExt;
use std::io::Write;
use url::Url;

/// The message at `place` of `length` bytes: the same in `tests/tsp_sdk.rs`.
fn message(place: usize, length: usize) -> Vec<u8> {
    (0..length).map(|at| (at * 7 + place * 13 + 1) as u8).collect()
}

#[tokio::main]
async fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [mode, address, lengths @ ..] = arguments.as_slice() else {
        panic!("send or receive, an address, and the length of each message");
    };
    let address = Url::parse(address).expect("the address is a URL");
    let lengths: Vec<usize> = lengths
        .iter()
        .map(|length| length.parse().expect("a length is a number"))
        .collect();
    match mode.as_str() {
        "send" => {
            for (place, length) in lengths.iter().enumerate() {
                tsp_sdk::transport::send_message(&address, &message(place, *length))
                    .await
                    .unwrap_or_else(|e| panic!("tsp_sdk could not send message {place}: {e}"));
            }
            println!("tsp_sdk sent {} messages to {address}", lengths.len());
        }
        "receive" => {
            let mut messages = tsp_sdk::transport::receive_messages(&address)
                .await
                .expect("tsp_sdk listens at the address");
            println!("listening");
            std::io::stdout().flush().unwrap();
            for (place, length) in lengths.iter().enumerate() {
                let arrived = messages
                    .next()
                    .await
                    .expect("a message arrives")
                    .unwrap_or_else(|e| panic!("tsp_sdk could not receive message {place}: {e}"));
                assert_eq!(
                    arrived.as_ref(),
                    message(place, *length).as_slice(),
                    "message {place} is not the one that was sent"
                );
            }
            println!("tsp_sdk received {} messages at {address}", lengths.len());
        }
        other => panic!("send or receive, not {other}"),
    }
}
