//! The limits of what a reader takes in (section 2.5 of the test plan): the largest count code,
//! the deepest nesting, the longest stream and the fullest escrow. Each is refused with a named
//! error, or is taken in a time that grows with the input and no faster.
//!
//! The readers run on a thread with a stack of 2 MiB, the size Rust gives a thread it spawns,
//! as a server's workers have. The tests at full size, 16 MiB of stream and an escrow of
//! 10,000 events, are slow in a debug build; they are `#[ignore]`d here and run in release by
//! the fuzz workflow:
//!
//! ```text
//! cargo test --release --test limits -- --include-ignored
//! ```

use std::time::{Duration, Instant};

use openkeri::event::{incept, interact, Event, Inception, Message};
use openkeri::kel::{Log, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::said::Kind;
use openkeri::stream::{self, MAX_NESTING};
use openkeri::{cesr, native, tel};
use serde_json::json;

/// Runs `f` on a thread with a stack of 2 MiB and gives what it gives. A stack overflow aborts
/// the whole test binary, so a reader that recursed without bound fails loudly.
fn on_a_small_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(f)
        .expect("spawns")
        .join()
        .expect("does not panic")
}

fn refused<T: std::fmt::Debug>(result: openkeri::Result<T>, says: &str) {
    match result {
        Ok(value) => panic!("expected an error that says {says:?}, got {value:?}"),
        Err(e) => assert!(e.0.contains(says), "expected {says:?}, got {:?}", e.0),
    }
}

fn signer(seed: u8) -> Signer {
    Signer::from_seed(&[seed; 32], true)
}

/// An inception and `n` interactions after it, each signed by the one key.
fn chain(n: usize) -> Vec<Message> {
    let icp = incept(&Inception::single(
        &signer(1).public_key(),
        &key_digest(&signer(2).public_key()),
    ))
    .expect("incepts");
    let pre = icp.pre().to_string();
    let mut prior = icp.said().to_string();
    let mut out = vec![Message::new(
        icp.clone(),
        vec![signer(1).sign_indexed(&icp.raw, 0)],
    )];
    for sn in 1..=n as u128 {
        let event = interact(&pre, sn, &prior, vec![]).expect("interacts");
        prior = event.said().to_string();
        out.push(Message::new(
            event.clone(),
            vec![signer(1).sign_indexed(&event.raw, 0)],
        ));
    }
    out
}

/// The inception's bytes with its signature attached.
fn signed_inception() -> Vec<u8> {
    let icp = &chain(0)[0];
    let mut out = icp.event.raw.clone();
    let signature = icp.signatures[0].encode().expect("encodes");
    out.extend_from_slice(format!("-AAB{signature}").as_bytes());
    out
}

/// `inner` wrapped in `levels` groups of `letter`, a code whose count is of quadlets.
fn wrapped(letter: char, inner: &str, levels: usize) -> String {
    let mut text = inner.to_string();
    for _ in 0..levels {
        let quadlets = text.len() as u64 / 4;
        text = if quadlets < 64 * 64 {
            let count = cesr::int_to_b64(quadlets, 2).expect("fits");
            format!("-{letter}{count}{text}")
        } else {
            let count = cesr::int_to_b64(quadlets, 5).expect("fits");
            format!("--{letter}{count}{text}")
        };
    }
    text
}

/// The signed inception, then attachment groups nested `depth` deep in all: version 1's `-V`
/// or version 2's `-C`, around an empty group of controller signatures.
fn nested_attachments(version: u8, depth: usize) -> Vec<u8> {
    let mut out = signed_inception();
    let groups = match version {
        1 => wrapped('V', "-AAA", depth - 1),
        _ => format!("-_AAACAA{}", wrapped('C', "-KAA", depth - 1)),
    };
    out.extend_from_slice(groups.as_bytes());
    out
}

// ---- The largest count codes ----

#[test]
fn the_largest_count_codes_are_refused_at_once() {
    let largest = "_____"; // 2^30 - 1, the most a five-character count holds.
    let streams = [
        // Counts of quadlets, under both tables.
        format!("--V{largest}"),
        format!("-_AAACAA--C{largest}"),
        format!("-_AAACAA--A{largest}"),
        // Counts of items, each read before the next.
        format!("--A{largest}"),
        format!("-A__{}", "A".repeat(88)),
        format!("-F__E{}", "A".repeat(43)),
    ];
    for text in streams {
        let started = Instant::now();
        let bytes = text.into_bytes();
        let (frames, annotated) = on_a_small_stack({
            let bytes = bytes.clone();
            move || (stream::frames(&bytes), stream::annotate(&bytes))
        });
        assert!(frames.is_err(), "{}", String::from_utf8_lossy(&bytes));
        assert!(annotated.is_err());
        // The same in the binary domain, where the text is whole quadlets.
        if let Ok(binary) = cesr::to_binary(&String::from_utf8_lossy(&bytes)) {
            assert!(stream::frames(&binary).is_err());
        }
        assert!(Log::new().process_bytes(&bytes).is_err());
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }
    // A native field map that claims the most quadlets.
    refused(native::read(format!("--I{largest}").as_bytes()), "");
}

// ---- The deepest nesting ----

#[test]
fn a_signature_group_ends_with_controller_signatures_and_nothing_nests_in_it() {
    // A transferable signature group nested in another, again and again: each holds a group of
    // controller signatures and nothing else, so the second is refused where it starts.
    let item = format!("E{}0A{}E{}", "A".repeat(43), "A".repeat(22), "A".repeat(43));
    let mut text = String::new();
    for _ in 0..100_000 {
        text.push_str("-FAB");
        text.push_str(&item);
    }
    text.push_str("-AAA");
    let (frames, annotated, logged) = on_a_small_stack(move || {
        let bytes = text.as_bytes();
        (
            stream::frames(bytes).map(|f| f.len()),
            stream::annotate(bytes).map(|a| a.len()),
            Log::new().process_bytes(bytes).map(|o| o.len()),
        )
    });
    for result in [frames, annotated, logged] {
        refused(result, "ends with a group of controller indexed signatures");
    }
}

#[test]
fn groups_nest_no_deeper_than_the_limit_in_every_reader() {
    for version in [1, 2] {
        for depth in [MAX_NESTING + 1, 1_000, 100_000] {
            let bytes = nested_attachments(version, depth);
            let (frames, annotated, parsed, logged) = on_a_small_stack(move || {
                (
                    stream::frames(&bytes).map(|f| f.len()),
                    stream::annotate(&bytes).map(|a| a.len()),
                    Message::parse_bytes(&bytes).map(|m| m.len()),
                    Log::new().process_bytes(&bytes).map(|o| o.len()),
                )
            });
            let says = format!("nests groups deeper than {MAX_NESTING}");
            refused(frames, &says);
            refused(annotated, &says);
            refused(parsed, &says);
            refused(logged, &says);
        }
        // At the limit, the stream is read and the event accepted.
        let bytes = nested_attachments(version, MAX_NESTING);
        let (parsed, logged) = on_a_small_stack(move || {
            (
                Message::parse_bytes(&bytes).map(|m| m.len()),
                Log::new().process_bytes(&bytes).map(|o| o.len()),
            )
        });
        assert_eq!(parsed.expect("reads"), 1, "version {version}");
        assert_eq!(logged.expect("accepts"), 1, "version {version}");
    }
}

#[test]
fn a_native_field_map_nests_no_deeper_than_the_limit() {
    // Lists in lists, under one label.
    let nested = |depth: usize| {
        let mut value = String::from("6HABAAA1");
        for _ in 0..depth {
            value = wrapped('J', &value, 1);
        }
        wrapped('I', &format!("0J_a{value}"), 1)
    };
    let deep = nested(100_000);
    let read = on_a_small_stack(move || native::read(deep.as_bytes()).map(|m| m.len()));
    refused(read, &format!("nests groups deeper than {MAX_NESTING}"));
    let read = on_a_small_stack(move || {
        let read = native::read(nested(MAX_NESTING - 1).as_bytes())?;
        Ok::<_, openkeri::Error>(read)
    });
    assert_eq!(
        read.expect("reads")["a"].to_string().matches('[').count(),
        MAX_NESTING - 1
    );
}

#[test]
fn a_field_map_nests_no_deeper_than_its_decoder_allows() {
    // JSON, CBOR and MessagePack: a map of one label that holds lists in lists.
    let depth = 100_000;
    let mut json = String::from("{\"a\":");
    json.push_str(&"[".repeat(depth));
    json.push_str(&"]".repeat(depth));
    json.push('}');
    let cbor: Vec<u8> = [0xa1, 0x61, b'a']
        .into_iter()
        .chain(std::iter::repeat_n(0x81, depth))
        .chain([0xf6])
        .collect();
    let mgpk: Vec<u8> = [0x81, 0xa1, b'a']
        .into_iter()
        .chain(std::iter::repeat_n(0x91, depth))
        .chain([0xc0])
        .collect();
    let read = on_a_small_stack(move || {
        [
            Event::body(Kind::Json, json.as_bytes()).map(|_| ()),
            Event::body(Kind::Cbor, &cbor).map(|_| ()),
            Event::body(Kind::Mgpk, &mgpk).map(|_| ()),
        ]
    });
    for (result, says) in read
        .into_iter()
        .zip(["recursion limit", "RecursionLimit", "depth limit"])
    {
        refused(result, says);
    }
}

// ---- The longest stream ----

/// The signed inception, then its one signature attached again and again to `size` bytes.
fn one_signature_repeated(size: usize) -> Vec<u8> {
    let mut bytes = signed_inception();
    let group = bytes[bytes.len() - 92..].to_vec();
    while bytes.len() + group.len() <= size {
        bytes.extend_from_slice(&group);
    }
    bytes
}

fn a_long_stream_is_read_once_per_signature(size: usize, within: Duration) {
    let bytes = one_signature_repeated(size);
    let started = Instant::now();
    let parsed = Message::parse_bytes(&bytes).expect("reads");
    assert_eq!(parsed.len(), 1);
    assert_eq!(
        parsed[0].signatures.len(),
        1,
        "a repeated signature is held once"
    );
    let mut log = Log::new();
    assert_eq!(log.process_bytes(&bytes).expect("accepts").len(), 1);
    let pre = parsed[0].event.pre();
    let held = log
        .kel(pre)
        .expect("holds the log")
        .replay_messages(0)
        .map(Result::unwrap)
        .collect::<Vec<_>>();
    assert_eq!(held[0].signatures.len(), 1);
    assert!(
        started.elapsed() < within,
        "{} bytes took {:?}",
        bytes.len(),
        started.elapsed()
    );
}

#[test]
fn a_stream_of_one_signature_repeated_costs_one_verification() {
    a_long_stream_is_read_once_per_signature(1 << 20, Duration::from_secs(60));
}

/// 16 MiB, the most openkeri-net takes in one body. Before repeats were dropped, each of its
/// 182,357 copies of the signature was verified: about 24 minutes in a debug build.
#[test]
#[ignore = "16 MiB: run in release"]
fn the_longest_stream_is_read_in_bounded_time() {
    a_long_stream_is_read_once_per_signature(16 << 20, Duration::from_secs(60));
}

// ---- The fullest escrow ----

/// A chain delivered from its end back, so that every event but the inception waits; one more
/// than the escrow holds is refused, and the inception lets every waiting event in.
fn an_escrow_fills_refuses_and_drains(limit: usize) -> (Duration, Duration) {
    let messages = chain(limit + 1);
    let mut log = Log::new();
    log.escrow_limit = limit;
    let started = Instant::now();
    for message in messages[1..=limit].iter().rev() {
        log.receive(message.clone(), Source::Remote).expect("waits");
    }
    let filled = started.elapsed();
    assert_eq!(log.escrowed().len(), limit);
    refused(
        log.receive(messages[limit + 1].clone(), Source::Remote),
        "the escrow is full",
    );
    let started = Instant::now();
    log.receive(messages[0].clone(), Source::Remote)
        .expect("accepts");
    let drained = started.elapsed();
    assert!(log.escrowed().is_empty());
    let pre = messages[0].event.pre();
    assert_eq!(
        log.kel(pre)
            .expect("holds")
            .replay_messages(0)
            .map(Result::unwrap)
            .collect::<Vec<_>>()
            .len(),
        limit + 1
    );
    (filled, drained)
}

#[test]
fn a_full_escrow_refuses_the_next_event_and_drains() {
    an_escrow_fills_refuses_and_drains(200);
}

/// At the default limit, 10,000 events. Times are printed for the report. On 18 December 2026,
/// in release, filling took 23 s and draining 177 s (fuzz/README.md, finding 9): every arrival
/// was compared with every waiting event, and every sweep tried each again. With the escrow
/// indexed, on 19 December filling took 0.09 s and draining 0.5 s. The bound holds them there,
/// with room for a slower machine.
#[test]
#[ignore = "10,000 events: run in release"]
fn the_fullest_escrow_fills_and_drains_in_bounded_time() {
    let limit = Log::new().escrow_limit;
    assert_eq!(limit, 10_000);
    let (filled, drained) = an_escrow_fills_refuses_and_drains(limit);
    eprintln!("{limit} escrowed in {filled:?}, drained in {drained:?}");
    assert!(filled + drained < Duration::from_secs(30));
}

#[test]
fn a_full_registry_escrow_refuses_the_next_event() {
    // Issuances in a registry that is not held each wait for it.
    let mut registries = tel::Registries::new();
    registries.escrow_limit = 100;
    let log = Log::new();
    let registry = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";
    let issuance = |n: u64| {
        let mut raw = [0u8; 32];
        raw[..8].copy_from_slice(&n.to_be_bytes());
        let credential = cesr::encode("E", &raw).expect("encodes");
        let event =
            tel::issue(&credential, registry, "2027-01-01T00:00:00.000000+00:00").expect("issues");
        Message::new(event, vec![])
    };
    for n in 0..100 {
        assert!(matches!(
            registries.receive(issuance(n), &log).expect("waits"),
            tel::Outcome::Waits(_)
        ));
    }
    refused(
        registries.receive(issuance(100), &log),
        "the escrow is full",
    );
    assert_eq!(registries.escrowed().count(), 100);

    // The caller drops one that waits, and there is room for the next. The rest still wait.
    let first = issuance(0).event.said().to_string();
    registries.retain_escrowed(|wait, message| {
        assert_eq!(wait, tel::Wait::Registry);
        message.event.said() != first
    });
    assert_eq!(registries.escrowed().count(), 99);
    assert!(registries.escrowed().all(|(_, m)| m.event.said() != first));
    assert!(matches!(
        registries.receive(issuance(100), &log).expect("waits"),
        tel::Outcome::Waits(_)
    ));
}

#[test]
fn a_mailbox_holds_no_more_than_its_waiting_queries() {
    use openkeri::mailbox::{Mailbox, WAITING};
    // Queries wait for seals the log has not anchored; past the limit the oldest go.
    let messages = chain(0);
    let pre = messages[0].event.pre().to_string();
    let seal = |n: usize| json!({"i": pre, "s": "0", "d": format!("E{n:0>43}")});
    let mut mailbox = Mailbox::new();
    for n in 0..=WAITING {
        mailbox.wait("asker", &pre, &seal(n));
    }
    // An interaction that anchors the oldest seal and the newest.
    let mut log = Log::new();
    log.receive(messages[0].clone(), Source::Remote)
        .expect("accepts");
    let ixn = interact(
        &pre,
        1,
        messages[0].event.said(),
        vec![seal(0), seal(WAITING)],
    )
    .expect("interacts");
    let signed = Message::new(ixn.clone(), vec![signer(1).sign_indexed(&ixn.raw, 0)]);
    log.receive(signed, Source::Remote).expect("accepts");
    let answered = mailbox
        .answer(&log, &pre, "2027-01-01T00:00:00.000000+00:00")
        .expect("answers");
    assert_eq!(answered, 1, "the oldest query went past the limit");
}
