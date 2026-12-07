//! Reading a stream. A stream is a run of frames with no delimiters between
//! them: field maps in JSON, CBOR or MessagePack, each sized by the version
//! string it starts with, and count code groups in text or in binary. The
//! first three bits at a frame boundary say which comes next:
//!
//! | bits | frame |
//! |---|---|
//! | `000` | annotated text: white space and `#` comments are removed |
//! | `001` | a count code in text (`-`) |
//! | `010` | an op code in text (`_`); none is defined |
//! | `011` | a JSON map |
//! | `100`, `110` | a MessagePack map |
//! | `101` | a CBOR map |
//! | `111` | a count code in binary |
//!
//! The reader frames; it does not act. A group it lifts off is handed back
//! with its count code, the table it was read under, and its body in the
//! text domain, whichever domain it arrived in. [`Group::elements`] reads
//! inside a group of primitives, indexed signatures and nested groups.
//! Groups for transport (datagram segments, ESSR wrappers and payloads) are
//! carried whole.

use crate::cesr::{self, Contents, Counter, Indexed, Primitive, Table};
use crate::error::{err, Result};
use crate::said::{Kind, Version};

/// A field map lifted off a stream: its version string and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body {
    pub version: Version,
    pub bytes: Vec<u8>,
}

/// A count code group: the code, the table it was read under, and what it frames, as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub counter: Counter,
    pub table: Table,
    pub text: String,
    /// Whether the group arrived in the binary domain.
    pub binary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Message(Body),
    Group(Group),
    /// A genus and version code: the count codes after it are read under the table it names.
    GenusVersion(Counter),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Element {
    Primitive(Primitive),
    Indexed(Indexed),
    Group(Group),
    GenusVersion(Counter),
}

fn table_of(counter: &Counter) -> Result<Table> {
    if counter.code != "-_AAA" {
        return err(format!(
            "the genus '{}' is not KERI/ACDC, the one this crate holds",
            &counter.code[2..]
        ));
    }
    Table::of_version(counter.version().0)
}

/// How much of `rest` the group under `counter` frames: characters of text, or bytes of binary.
fn body_size(table: Table, counter: &Counter, rest: &[u8], binary: bool) -> Result<usize> {
    let unit = if binary { 3 } else { 4 };
    let letter = counter.letter();
    let kind = match table.group(letter) {
        Some(kind) => kind,
        // Every version 2.00 count is of whole groups, so a code the table lacks is still lifted off.
        None if table == Table::V2 => return Ok(counter.count as usize * unit),
        None => {
            return err(format!(
                "the count code '{}' is not in the version 1.00 table",
                counter.code
            ))
        }
    };
    if kind.counts_groups {
        return Ok(counter.count as usize * unit);
    }
    let mut at = 0;
    let next = |at: usize| rest.get(at..).unwrap_or(&[]);
    for _ in 0..counter.count {
        for _ in 0..kind.item {
            at += match (kind.contents, binary) {
                (Contents::Indexed, false) => Indexed::parse_ascii(next(at))?.1,
                (Contents::Indexed, true) => Indexed::parse_binary(next(at))?.1,
                (_, false) => Primitive::parse_ascii(next(at))?.1,
                (_, true) => Primitive::parse_binary(next(at))?.1,
            };
        }
        if kind.contents == Contents::Quadruples {
            at += if binary {
                Indexed::parse_binary(next(at))?.1
            } else {
                Indexed::parse_ascii(next(at))?.1
            };
        }
        if kind.nested {
            let (inner, used) = if binary {
                Counter::parse_binary(next(at))?
            } else {
                Counter::parse_ascii(next(at))?
            };
            at += used;
            at += body_size(table, &inner, next(at), binary)?;
        }
    }
    Ok(at)
}

impl Group {
    /// The name the group's table gives its count code.
    pub fn name(&self) -> Option<&'static str> {
        self.table.group(self.counter.letter()).map(|k| k.name)
    }

    /// What the group holds: indexed signatures, or primitives and nested groups, each told by its
    /// own code. A group that is carried whole, or that the table does not list, has no elements
    /// to give.
    pub fn elements(&self) -> Result<Vec<Element>> {
        let Some(kind) = self.table.group(self.counter.letter()) else {
            return err(format!(
                "the count code '{}' is not in the table; its group is carried whole",
                self.counter.code
            ));
        };
        let text = self.text.as_bytes();
        let mut table = self.table;
        let mut out = Vec::new();
        let mut at = 0;
        while at < text.len() {
            let rest = &text[at..];
            match kind.contents {
                Contents::Opaque => {
                    return err(format!(
                        "a group of the kind '{}' is carried whole and not read inside",
                        kind.name
                    ))
                }
                Contents::Indexed => {
                    let (indexed, used) = Indexed::parse_ascii(rest)?;
                    out.push(Element::Indexed(indexed));
                    at += used;
                }
                Contents::Mixed if rest[0] == b'-' => {
                    let (counter, used) = Counter::parse_ascii(rest)?;
                    at += used;
                    if counter.is_genus_version() {
                        if out.is_empty() && kind.allows_override {
                            table = table_of(&counter)?;
                        }
                        out.push(Element::GenusVersion(counter));
                        continue;
                    }
                    let size = body_size(table, &counter, &text[at..], false)?;
                    let Some(body) = text.get(at..at + size) else {
                        return err("a nested group runs past the end of the group that holds it");
                    };
                    out.push(Element::Group(Group {
                        counter,
                        table,
                        text: String::from_utf8_lossy(body).into_owned(),
                        binary: self.binary,
                    }));
                    at += size;
                }
                Contents::Quadruples if out.len() % 4 == 3 => {
                    let (indexed, used) = Indexed::parse_ascii(rest)?;
                    out.push(Element::Indexed(indexed));
                    at += used;
                }
                Contents::Mixed | Contents::Quadruples => {
                    let (primitive, used) = Primitive::parse_ascii(rest)?;
                    out.push(Element::Primitive(primitive));
                    at += used;
                }
            }
        }
        Ok(out)
    }

    /// The group as it is written in the text domain: its count code, then its body.
    pub fn to_text(&self) -> Result<String> {
        Ok(format!("{}{}", self.counter.text()?, self.text))
    }

    /// The group as it is written in the binary domain.
    pub fn to_binary(&self) -> Result<Vec<u8>> {
        cesr::to_binary(&self.to_text()?)
    }
}

/// Annotated text with the annotation removed: on each line that does not hold a JSON map, a `#`
/// and what follows it, and all white space. The specification names annotated streams and does
/// not define their format; this is the form of its examples.
pub fn deannotate(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('{') {
            out += line;
        } else {
            let code = line.split('#').next().unwrap_or("");
            out.extend(code.chars().filter(|c| !c.is_whitespace()));
        }
    }
    out
}

/// A reader over the bytes of a stream.
pub struct Reader {
    bytes: Vec<u8>,
    at: usize,
    table: Table,
    /// Whether a genus and version code has set the table, which a version string then leaves be.
    stated: bool,
}

impl Reader {
    /// A reader that starts under the version 1.00 count code table, as a stream with no genus and
    /// version code and a version 1 version string is read.
    pub fn new(bytes: &[u8]) -> Self {
        Self::with_table(bytes, Table::V1)
    }

    pub fn with_table(bytes: &[u8], table: Table) -> Self {
        let annotated = bytes.first().is_some_and(|b| b >> 5 == 0);
        let bytes = match std::str::from_utf8(bytes) {
            Ok(text) if annotated => deannotate(text).into_bytes(),
            _ => bytes.to_vec(),
        };
        Self {
            bytes,
            at: 0,
            table,
            stated: false,
        }
    }

    /// The count code table in force for the next frame.
    pub fn table(&self) -> Table {
        self.table
    }

    /// How many bytes the frames read so far took.
    pub fn position(&self) -> usize {
        self.at
    }

    /// The bytes the reader reads: the stream, less the annotations of an annotated one.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The next frame, or nothing at the end of the stream.
    pub fn next_frame(&mut self) -> Result<Option<Frame>> {
        while self.bytes.get(self.at).is_some_and(|b| b >> 5 == 0) {
            self.at += 1;
        }
        let rest = &self.bytes[self.at..];
        let Some(&first) = rest.first() else {
            return Ok(None);
        };
        let frame = match first >> 5 {
            1 if first == b'-' => self.group(false)?,
            2 if first == b'_' => return err("the stream holds an op code, and none is defined"),
            3 if first == b'{' => self.message(Kind::Json)?,
            4 | 6 => self.message(Kind::Mgpk)?,
            5 => self.message(Kind::Cbor)?,
            7 => self.group(true)?,
            _ => {
                return err(format!(
                    "the stream does not start a frame at byte {}: a frame starts with a count code or a field map",
                    self.at
                ))
            }
        };
        Ok(Some(frame))
    }

    fn message(&mut self, kind: Kind) -> Result<Frame> {
        let rest = &self.bytes[self.at..];
        // The version string is the first field's value, a few bytes in whatever the kind.
        let Some(version) = (0..=12).find_map(|off| Version::at(rest.get(off..)?)) else {
            return err("the field map in the stream does not start with a version string");
        };
        if version.kind != kind {
            return err(format!(
                "the version string says {} and the bytes start as {}",
                version.kind.name(),
                kind.name()
            ));
        }
        let Some(bytes) = rest.get(..version.size) else {
            return err("the stream ends inside a field map");
        };
        if !self.stated {
            self.table = match version.genus {
                Some((major, _)) => Table::of_version(major)?,
                None => Table::V1,
            };
        }
        self.at += version.size;
        Ok(Frame::Message(Body {
            version,
            bytes: bytes.to_vec(),
        }))
    }

    fn group(&mut self, binary: bool) -> Result<Frame> {
        let rest = &self.bytes[self.at..];
        let (counter, used) = if binary {
            Counter::parse_binary(rest)?
        } else {
            Counter::parse_ascii(rest)?
        };
        if counter.is_genus_version() {
            self.table = table_of(&counter)?;
            self.stated = true;
            self.at += used;
            return Ok(Frame::GenusVersion(counter));
        }
        if !self.stated && matches!(counter.letter(), 'F' | 'G') {
            if let Some(major) = native_genus(&rest[used..], binary) {
                self.table = Table::of_version(major)?;
            }
        }
        let size = body_size(self.table, &counter, &rest[used..], binary)?;
        let Some(body) = rest.get(used..used + size) else {
            return err(format!(
                "the stream ends inside the group '{}'",
                counter.code
            ));
        };
        let text = if binary {
            cesr::b64_encode(body)
        } else {
            for &c in body {
                if !(c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
                    return err(format!(
                        "the group '{}' frames {size} characters, and they are not all Base64",
                        counter.code
                    ));
                }
            }
            String::from_utf8_lossy(body).into_owned()
        };
        self.at += used + size;
        Ok(Frame::Group(Group {
            counter,
            table: self.table,
            text,
            binary,
        }))
    }
}

/// The major version of the code table that a native message states, where `body` starts one: the
/// version primitive `0O`, the protocol, its version and the table's version, after the label `v`
/// in a field map message. A version 1.00 group under `-F` or `-G` starts with an identifier or
/// a sequence number, so the two do not collide.
fn native_genus(body: &[u8], binary: bool) -> Option<u8> {
    let head = if binary {
        cesr::b64_encode(body.get(..12)?)
    } else {
        String::from_utf8_lossy(body.get(..16)?).into_owned()
    };
    let head = head.strip_prefix("0J_v").unwrap_or(&head);
    let tag = head.strip_prefix("0O")?.get(..10)?;
    if !matches!(&tag[..4], "KERI" | "ACDC") {
        return None;
    }
    cesr::b64_to_int(&tag[7..8]).ok().map(|major| major as u8)
}

/// Where a stream that is still arriving can be cut: the start of its last message, and the end
/// of its last whole frame. Every message before the first place is whole, with all of its
/// attachments, since another message follows it. The last message may still have attachments
/// on the way, and the bytes after the second place are a frame cut short, or not a frame.
pub fn cut(bytes: &[u8]) -> (usize, usize) {
    let mut reader = Reader::new(bytes);
    if reader.bytes().len() != bytes.len() {
        // An annotated stream is read whole or not at all.
        return (0, 0);
    }
    let (mut last, mut end) = (0, 0);
    loop {
        let start = reader.position();
        match reader.next_frame() {
            Ok(Some(frame)) => {
                let message = match &frame {
                    Frame::Message(_) => true,
                    Frame::Group(group) => matches!(
                        (group.table, group.counter.letter()),
                        (Table::V2, 'F' | 'G' | 'H') | (Table::V1, 'W')
                    ),
                    Frame::GenusVersion(_) => false,
                };
                if message {
                    last = start;
                }
                end = reader.position();
            }
            _ => return (last, end),
        }
    }
}

/// Every frame of a stream.
pub fn frames(bytes: &[u8]) -> Result<Vec<Frame>> {
    let mut reader = Reader::new(bytes);
    let mut out = Vec::new();
    while let Some(frame) = reader.next_frame()? {
        out.push(frame);
    }
    Ok(out)
}
