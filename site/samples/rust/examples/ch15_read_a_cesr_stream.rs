// Chapter 15: read a CESR stream. A signed event with a witness receipt is one
// run of text. This sample takes it apart code by code, converts its
// attachments to binary and back, and finds where a stream that was cut short
// can be read up to.

use openkeri::cesr::{self, Counter, Primitive};
use openkeri::event::{incept, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::stream::{self, Element, Frame};

fn main() -> openkeri::Result<()> {
    let first = Signer::from_seed(&[1; 32], true);
    let second = Signer::from_seed(&[2; 32], true);
    let witness = Signer::from_seed(&[100; 32], false);

    // An inception with one witness, signed by the controller and by the witness.
    let icp = incept(&Inception {
        witnesses: vec![witness.public_key()],
        witness_threshold: 1,
        ..Inception::single(&first.public_key(), &key_digest(&second.public_key()))
    })?;
    let mut message = Message::new(icp.clone(), vec![first.sign_indexed(&icp.raw, 0)]);
    message.witness_signatures = vec![witness.sign_indexed(&icp.raw, 0)];
    let text = message.encode()?;
    println!("the stream, in characters  {}", text.len());

    // ---- frames: one message, then its attachments ----

    for frame in stream::frames(text.as_bytes())? {
        match frame {
            Frame::Message(body) => println!(
                "message   {} {}.{}, {:?}, {} characters",
                body.version.protocol,
                body.version.major,
                body.version.minor,
                body.version.kind,
                body.version.size
            ),
            Frame::Group(group) => {
                println!(
                    "group     {}  count {}  {}  {} characters",
                    group.counter.code,
                    group.counter.count,
                    group.name().unwrap_or("not in the table"),
                    group.text.len()
                );
                for element in group.elements()? {
                    match element {
                        Element::Indexed(signature) => println!(
                            "            code {}, key {}, {} bytes",
                            signature.code,
                            signature.index,
                            signature.raw.len()
                        ),
                        other => println!("            {other:?}"),
                    }
                }
            }
            Frame::GenusVersion(counter) => println!("version   {:?}", counter.version()),
        }
    }

    // ---- one primitive, read by hand ----

    // The first key of the event. Its first character is its code.
    let key = first.public_key();
    let sizes = cesr::sizes(&key[..1])?;
    println!("the key                    {key}");
    println!(
        "its code                   {}, and the code gives the full size: {:?}",
        &key[..1],
        sizes.full
    );
    let (code, raw) = cesr::decode(&key)?;
    println!(
        "decoded                    code {code}, {} bytes",
        raw.len()
    );
    // The reader needs no separator: the code says where the primitive ends.
    let two = format!("{key}{}", icp.said());
    let (one, used) = Primitive::parse_text(&two)?;
    let (next, _) = Primitive::parse_text(&two[used..])?;
    println!(
        "two primitives in a row    {} characters, then code {}",
        used, next.code
    );
    println!("the first is the key       {}", one.text()? == key);

    // A count code: a dash, a letter for the kind of group, and a count.
    let (counter, used) = Counter::parse_text("-AAB")?;
    println!(
        "the count code -AAB        letter {}, count {}, {} characters",
        counter.letter(),
        counter.count,
        used
    );

    // ---- text and binary ----

    let size = message.event.raw.len();
    let attachments = &text[size..];
    let binary = cesr::to_binary(attachments)?;
    println!(
        "attachments                {} characters, or {} bytes",
        attachments.len(),
        binary.len()
    );
    println!(
        "back to the same text      {}",
        cesr::to_text(&binary)? == attachments
    );
    // The event with its attachments in binary is the same message.
    let mut bytes = message.event.raw.clone();
    bytes.extend_from_slice(&binary);
    println!(
        "read from binary, the same message  {}",
        Message::parse_bytes(&bytes)? == vec![message.clone()]
    );
    let mut log = Log::new();
    println!(
        "a log takes the binary form         {:?}",
        log.process_bytes(&bytes)?
    );

    // ---- a stream that was cut short ----

    // Two messages, and the second has lost its last 10 characters.
    let both = format!("{text}{text}");
    let arrived = &both[..both.len() - 10];
    let (last, end) = stream::cut(arrived.as_bytes());
    println!(
        "the last message starts at          {}",
        if last == text.len() {
            "the end of the first message"
        } else {
            "another place"
        }
    );
    println!(
        "whole frames end                    {} characters before the cut",
        arrived.len() - end
    );
    println!(
        "messages before that place          {}",
        Message::parse_stream(&arrived[..last])?.len()
    );
    match Message::parse_stream(arrived) {
        Ok(read) => println!(
            "the cut stream, read whole          {} messages",
            read.len()
        ),
        Err(refused) => println!("the cut stream, read whole          refused: {refused}"),
    }
    Ok(())
}
