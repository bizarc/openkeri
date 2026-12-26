//! Properties of the parts that parse what a peer sent: an address, the frames of a
//! connection, and the events of a subscription. Whatever the bytes, nothing panics, nothing
//! is read that was not sent, and what was written is what is read.

use openkeri_tsp_net::parts::{events, frames};
use openkeri_tsp_net::{Address, Arrival, Scheme, MAX_MESSAGE};
use proptest::prelude::*;

fn framed(messages: &[Vec<u8>]) -> Vec<u8> {
    let mut wire = Vec::new();
    for message in messages {
        wire.extend_from_slice(&(message.len() as u32).to_be_bytes());
        wire.extend_from_slice(message);
    }
    wire
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let held = chunk
            .iter()
            .fold(0u32, |held, b| (held << 8) | u32::from(*b))
            << (8 * (3 - chunk.len()));
        for place in 0..=chunk.len() {
            text.push(ALPHABET[(held >> (18 - 6 * place)) as usize & 63] as char);
        }
    }
    text
}

fn messages() -> impl Strategy<Value = Vec<Vec<u8>>> {
    prop::collection::vec(prop::collection::vec(any::<u8>(), 1..300), 0..8)
}

/// Text made of the characters an address is made of, so that many are near a good one.
fn nearly_an_address() -> impl Strategy<Value = String> {
    let part = prop_oneof![
        Just("tcp"),
        Just("tls"),
        Just("http"),
        Just("https"),
        Just("://"),
        Just(":"),
        Just("/"),
        Just("?"),
        Just("#"),
        Just("@"),
        Just("["),
        Just("]"),
        Just("::1"),
        Just("localhost"),
        Just("example.com"),
        Just("127.0.0.1"),
        Just("80"),
        Just("65536"),
        Just("a"),
        Just(" "),
        Just("%20"),
        Just("\r\n"),
        Just("é"),
        Just("0"),
    ];
    prop::collection::vec(part, 0..9).prop_map(|parts| parts.concat())
}

proptest! {
    #[test]
    fn an_address_that_is_read_is_written_back_as_one_that_reads_the_same(
        text in prop_oneof![nearly_an_address(), ".{0,40}"],
    ) {
        let Ok(address) = Address::parse(&text) else { return Ok(()) };
        // What is read is what a request can name: no space, no control character.
        prop_assert!(address.host.bytes().all(|b| b.is_ascii_graphic()));
        prop_assert!(address.path.starts_with('/'));
        prop_assert!(address.path.bytes().all(|b| b.is_ascii_graphic() && b != b'#'));
        if matches!(address.scheme, Scheme::Tcp | Scheme::Tls) {
            prop_assert_eq!(address.path.as_str(), "/");
        }
        prop_assert_eq!(Address::parse(&address.to_string()), Ok(address));
    }

    #[test]
    fn a_good_address_is_read_as_its_parts(
        scheme in 0usize..4,
        host in prop_oneof!["[a-z][a-z0-9.-]{0,20}", Just("127.0.0.1".to_string()), Just("[::1]".to_string())],
        port in any::<u16>(),
        path in "(/[a-zA-Z0-9:._~-]{0,12}){0,3}(\\?[a-z0-9=&]{0,8})?",
    ) {
        let (name, kind) = [("tcp", Scheme::Tcp), ("tls", Scheme::Tls), ("http", Scheme::Http), ("https", Scheme::Https)][scheme];
        let path = if scheme < 2 { String::new() } else { path };
        let address = Address::parse(&format!("{name}://{host}:{port}{path}")).unwrap();
        prop_assert_eq!(address.scheme, kind);
        prop_assert_eq!(address.host.as_str(), host.trim_matches(['[', ']']));
        prop_assert_eq!(address.port, port);
        let expected = match path.as_str() {
            "" => "/".to_string(),
            query if query.starts_with('?') => format!("/{query}"),
            path => path.to_string(),
        };
        prop_assert_eq!(address.path, expected);
    }

    #[test]
    fn frames_that_were_written_are_the_frames_read(messages in messages()) {
        prop_assert_eq!(frames(&framed(&messages)), (messages, None));
    }

    #[test]
    fn any_bytes_read_as_frames_give_only_what_was_sent(
        bytes in prop::collection::vec(any::<u8>(), 0..600),
        messages in messages(),
        cut in any::<prop::sample::Index>(),
    ) {
        // Bytes of any kind, and good frames cut short at any place.
        let whole = framed(&messages);
        let short = &whole[..cut.index(whole.len() + 1)];
        for wire in [bytes.as_slice(), short] {
            let (read, fault) = frames(wire);
            // What is read is a head of what was sent, frame for frame.
            let again = framed(&read);
            prop_assert!(wire.starts_with(&again));
            prop_assert!(read.iter().all(|m| !m.is_empty() && m.len() <= MAX_MESSAGE));
            // With no fault, all of it was read. With one, what is left is no whole frame.
            let rest = &wire[again.len()..];
            match fault {
                None => prop_assert!(rest.is_empty()),
                Some(_) => {
                    prop_assert!(!rest.is_empty());
                    let whole_frame = rest.len() >= 4 && {
                        let length = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
                        length != 0 && length <= MAX_MESSAGE && rest.len() >= 4 + length
                    };
                    prop_assert!(!whole_frame);
                }
            }
        }
    }

    #[test]
    fn events_that_were_written_are_the_messages_read_however_the_stream_is_cut(
        messages in messages(),
        first in 0u64..1000,
        cuts in prop::collection::vec(any::<prop::sample::Index>(), 0..6),
        ending in prop_oneof![Just("\n"), Just("\r\n"), Just("\r")],
    ) {
        let mut stream = String::from(": a comment\n\n");
        for (place, message) in messages.iter().enumerate() {
            stream += &format!("id: {}{ending}data: {}{ending}{ending}", first + place as u64, base64(message));
        }
        // A carriage return at the very end waits for what follows it: something does.
        stream += ":\n";
        let expected: Vec<Arrival> = messages.iter().enumerate().map(|(place, message)| Arrival::Message {
            bytes: message.clone(),
            peer: "peer".into(),
            path: None,
            id: Some(first + place as u64),
        }).collect();
        prop_assert_eq!(events(&[stream.as_bytes()], None), (expected.clone(), None));

        let mut places: Vec<usize> = cuts.iter().map(|cut| cut.index(stream.len() + 1)).collect();
        places.sort_unstable();
        let mut pieces = Vec::new();
        let mut from = 0;
        for place in places {
            pieces.push(&stream.as_bytes()[from..place]);
            from = place;
        }
        pieces.push(&stream.as_bytes()[from..]);
        prop_assert_eq!(events(&pieces, None), (expected.clone(), None));

        // Subscribed after an id, the events up to it are not given again.
        let after = first + (messages.len() as u64) / 2;
        let later: Vec<Arrival> = expected.into_iter().filter(|arrival| {
            matches!(arrival, Arrival::Message { id: Some(id), .. } if *id > after)
        }).collect();
        prop_assert_eq!(events(&pieces, Some(after)), (later, None));
    }

    #[test]
    fn any_bytes_read_as_events_give_the_same_however_they_are_cut(
        bytes in prop_oneof![
            prop::collection::vec(any::<u8>(), 0..300),
            "((id|data|retry|x)?:? ?[A-Za-z0-9_= -]{0,12}(\r\n|\n|\r)){0,12}".prop_map(String::into_bytes),
        ],
        cut in any::<prop::sample::Index>(),
        after in prop::option::of(0u64..50),
    ) {
        let whole = events(&[&bytes], after);
        let at = cut.index(bytes.len() + 1);
        prop_assert_eq!(&events(&[&bytes[..at], &bytes[at..]], after), &whole);
        // No message of no bytes, and ids only grow.
        let mut last = after;
        for arrival in whole.0 {
            if let Arrival::Message { bytes, id, .. } = arrival {
                prop_assert!(!bytes.is_empty());
                if let Some(id) = id {
                    prop_assert!(last.is_none_or(|last| id > last));
                    last = Some(id);
                }
            }
        }
    }
}
