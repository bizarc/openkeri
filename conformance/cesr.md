# CESR conformance

**Specification.** Composable Event Streaming Representation (CESR), Trust
over IP Foundation. Specification Status: **v1.1**. DOI
`https://doi.org/10.5281/zenodo.18879945`. The rendered page states
"Build Information: Generated: 2026-03-05T18:07:34.827Z".

**What was read, on 2026-12-06.**

- `https://trustoverip.github.io/tswg-cesr-specification/` returns 404. The
  repository was renamed from `tswg-` to `kswg-cesr-specification`.
- Rendered page read for title, status and build date:
  `https://trustoverip.github.io/kswg-cesr-specification/` (HTTP
  last-modified 2026-08-28).
- Text read in full, from the source at commit
  `bad6edd84f928fe1e77a722edbdd829e0878377f` (2026-08-28):
  `spec/spec-head.md`, `spec/spec-body.md` (last changed 2026-03-18, commit
  `7a6adca`, a revert that leaves the 2026-03-05 text), and every file in
  `spec/terms-definitions/`.
  `https://github.com/trustoverip/kswg-cesr-specification`

**Not read.**

- The version 1.00 count code table of the KERI/ACDC genus. This revision
  does not contain it: it says a version 1.00 stream is parsed "with a table
  from the original reference implementation not included in this
  specification". Rows about version 1 counters are marked `unverified`.
- The older snapshots under `/versions/v1`, `/v2`, `/v3` of the rendered
  site.
- The glossary entries that the terms files pull in by reference
  (`kerisuite-glossary`, `ctwg-main-glossary`, `ctwg-general-glossary`).
- `draft-ssmith-cesr.md` in the repository root (the superseded IETF draft).

**How to read the tables.** The specification's sections are not numbered,
so `§` holds the section heading, shortened. `level` is the specification's
own word (MUST, SHOULD, MAY) or `definition` where the text defines a format
without a requirement word. `status` is about the crate after roadmap row K4 (the version 2 formats). `evidence` names a test function (in `tests/`) or a source
file for `done` and `partial`, and says what is lacking. `row` is the roadmap
row that would build what is lacking; `-` means nothing is owed.

A code family row states how many codes the specification lists and how many
the crate reads and writes. "Reads" means `src/cesr.rs` knows the code's
size and the crate has a test for it.

## Composability and domains

| § | requirement | level | status | evidence | row |
|---|---|---|---|---|---|
| Composability | Every encoded primitive is self-framing: its code gives its type and size, so it is lifted off a stream with no delimiter. | MUST | done | `k2.rs every_primitive_code_is_carried_in_text_and_in_binary`: `Primitive::parse_text` and `parse_binary` take the primitive at the head of a longer run by its code; the message reader frames by code (`k2.rs version_1_groups_are_framed_by_the_codes_inside_them`) | - |
| Composability | Every primitive is composable: a set of concatenated primitives converts as a whole between text and binary and back without loss. | MUST | done | `k2.rs text_and_binary_convert_as_a_whole` | - |
| Composability | Every count code group is composable and self-framing. | MUST | done | `k2.rs the_version_2_count_table_is_read_when_the_stream_names_it` for version 2.00, where every count is a size; `k2.rs version_1_groups_are_framed_by_the_codes_inside_them` for version 1.00, where a count of items is framed by the codes of the items | - |
| Abstract domains | Three domains: text (T), binary (B), and raw (R) as the pair `(code, raw)`. | definition | done | `cesr::Primitive` holds `(code, raw)`, `text()` and `binary()`; `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` | - |
| Transformations | An implementation supports all six transformations: T(R), R(T), B(R), R(B), T(B), B(T). | MUST | done | `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` (T(R), R(T), B(R), R(B)); `k2.rs text_and_binary_convert_as_a_whole` (`cesr::to_binary`, `cesr::to_text`) | - |
| Concatenation composability | `T(cat(b[k])) = cat(T(b[k]))` and `B(cat(t[k])) = cat(B(t[k]))` hold for every primitive and count code group. | MUST | done | `k2.rs text_and_binary_convert_as_a_whole`, over the attachments of a message | - |
| Concrete domains | Text uses only the 64 characters of URL-safe Base64 and never `=`. | MUST | done | `primitives_round_trip_and_refuse_what_is_malformed` (a `!` is refused); `cesr::b64_decode`. | - |
| Conversions | A primitive is a whole number of four-character groups in text, at least one. | MUST | done | `cesr::encode` refuses a size that does not align; `cesr::full_size`; `primitives_round_trip_and_refuse_what_is_malformed` checks 44 and 88. | - |
| Conversions | A primitive is a whole number of three-byte groups in binary, at least one. | MUST | done | `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` checks the binary size of every code | - |
| Stable type encoding | The type part begins the code and takes a fixed whole number of characters in text. | MUST | done | `cesr::code_of` in `src/cesr.rs`; `primitives_round_trip_and_refuse_what_is_malformed`. | - |
| Stable value encoding | The value is right-aligned; any zero padding sits between the code and the value. | MUST | done | `cesr::encode` pads in front and writes the code over the pad characters; `cesr::decode` refuses non-zero pad bits (the `D_` case in `primitives_round_trip_and_refuse_what_is_malformed`). | - |
| Code characters and lead bytes | Every primitive uses mid-padding: zero bytes are put in front of the raw value before conversion. Where the code does not fill the pad, the rest stays as lead bytes. | MUST | done | `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` (`V`, and the variable codes with one and two lead bytes); `k2.rs primitives_match_keripy_in_both_domains` refuses a lead byte that is not zero | - |
| Multiple code tables | The first character of a code in text gives the code table it belongs to. | MUST | done | `cesr::hard_size`; `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` | - |

## Text coding scheme design

| § | requirement | level | status | evidence | row |
|---|---|---|---|---|---|
| Text code size | Pad size is `(3 - (N mod 3)) mod 3` for a raw value of N bytes; the code size is 4M plus the pad size. | MUST | done | `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` | - |
| Pre-padding, three-byte value | For pad size 0 the code is put in front of the conversion and is a whole number of four characters. | MUST | done | `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` (the four-character codes); `k2.rs primitives_match_keripy_in_both_domains` (`1AAG`) | - |
| Count or group framing codes | A count code is a primitive with no raw value; its length is a whole number of four characters and its pad size is 0. | MUST | done | `cesr::counter`, `cesr::parse_counter`; `numbers_and_counters_round_trip`. Small counters only; large ones are a row below. | - |
| Count or group framing codes | Count codes may group any mix of primitives, groups and enclosed non-native serializations, and groups may nest. | MAY | done | `stream::Group::elements`; `k2.rs the_version_2_count_table_is_read_when_the_stream_names_it` (a `-K` group inside `-X`, groups inside `-C`); `k2.rs version_1_groups_are_framed_by_the_codes_inside_them` | - |
| Interleaved non-CESR serializations | A CESR primitive may be the text of a key or a value inside JSON, CBOR or MessagePack. | definition | done | Events and credentials hold primitives as JSON text: `inception_events_match_byte_for_byte`. JSON only. | - |
| Interleaved non-CESR serializations | At the top level of a stream, JSON, CBOR and MessagePack messages may be interleaved with CESR-native ones. | definition | done | `k4.rs a_native_message_is_found_in_a_stream_without_a_code_table_stated`; `k4.rs a_log_runs_on_version_2_events_in_each_kind`: a native message is read as a message among JSON, CBOR and MessagePack ones | - |
| Interleaved non-CESR serializations | Inside a count code group, a non-native serialization is encoded as a CESR primitive and enclosed in the count code for non-native messages (`-H`). | MUST | done | `k7.rs a_message_inside_a_group_is_enclosed`: `Message::enclosed` writes it and `Message::parse_bytes` lifts the message out, under `-H` and the version 1.00 `-W` | - |
| Cold start: unique start bits | A stream parser supports three interleaved serializations: JSON, CBOR and MessagePack. | MUST | done | `k2.rs a_stream_starts_with_any_of_the_eight_cases`; `k2.rs cbor_and_messagepack_maps_match_keripy` | - |
| Cold start: unique start bits | The first three bits at a boundary tell the eight cases apart: `000` annotated text, `001` text count code (`-`), `010` text op code (`_`), `011` JSON, `100` MessagePack FixMap, `101` CBOR map, `110` MessagePack Map16 or Map32, `111` binary count code or op code. | MUST | done | `stream::Reader::next_frame` branches on the three bits; `k2.rs a_stream_starts_with_any_of_the_eight_cases` | - |
| Stream parsing rules | A stream starts or restarts with one of the eight cases. | MUST | done | `k2.rs a_stream_starts_with_any_of_the_eight_cases` (a count code first, an op code and other text refused); `k2.rs text_and_binary_convert_as_a_whole` (binary) | - |
| Stream parsing rules | A JSON, CBOR or MessagePack map in a stream has a version string as its first field, and the parser uses it to find the map's kind and length. | MUST | done | `stream::Reader` finds the version string within the first twelve bytes of the map and takes the size it states; `k2.rs cbor_and_messagepack_maps_match_keripy`, `k2.rs version_strings_come_in_two_forms`. The search is by position, not by regular expression | - |
| Stream parsing rules | After a frame, the stream resumes with a frame that starts with one of the eight cases. | MUST | done | `k2.rs a_stream_starts_with_any_of_the_eight_cases`; `k2.rs text_and_binary_convert_as_a_whole` | - |
| Cold start: unique start bits | A group that starts with `111` is in the binary domain; the parser switches domain in stride. | definition | done | `k2.rs text_and_binary_convert_as_a_whole`: one stream with a message in each domain | - |
| Cold start: unique start bits | A stream that starts with `000` (line feed, carriage return, tab) is annotated text; the parser removes the annotation and parses again. | MUST | done | `k2.rs a_stream_starts_with_any_of_the_eight_cases`: `stream::deannotate` removes white space and `#` comments and the stream is read again. `k15.rs a_stream_is_annotated_and_read_back`: `stream::annotate` writes a stream as annotated text, one frame to a line with each count code named, and the reader takes that text as it is. The specification does not define the annotation format; this is the form of its example | K15 |
| Compact fixed-size codes | A 32-byte value takes a one-character code and 44 characters; a 64-byte or 16-byte value takes a two-character code and 88 or 24 characters. | definition | done | `primitives_round_trip_and_refuse_what_is_malformed`, `numbers_and_counters_round_trip`. | - |
| Code table selectors | The first character is a one-character code (`A`-`Z`, `a`-`z`) or a selector: `0`-`9` for ten tables, `-` for count codes, `_` for op codes. | MUST | done | `cesr::hard_size` (letters and `0` to `9`), `Counter::parse_text` (`-`); an op code is refused by name (`k2.rs a_stream_starts_with_any_of_the_eight_cases`) | - |

## Table types and encoding schemes

| § | requirement | level | status | evidence | row |
|---|---|---|---|---|---|
| One-character fixed table | 52 codes, a letter each, for fixed raw sizes with pad size 1. | definition | done | All 27 codes the table lists, at sizes 4, 8, 12, 16, 20, 24, 44, 76 and 124: `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` | - |
| Two-character fixed table | Selector `0`, 64 codes, for fixed raw sizes with pad size 2. | definition | done | All 19 codes the table lists: `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` | - |
| Large fixed tables | Selectors `1`, `2`, `3`: four-character codes with 0, 1 or 2 lead bytes. | definition | done | All 16 codes under selector `1`: `k2.rs every_primitive_code_is_carried_in_text_and_in_binary`. The table lists no code under selector `2` or `3`; a fixed code with lead bytes is built (`V`) | - |
| Small variable tables | Selectors `4`, `5`, `6`: selector, one type character, two size characters; the size counts four-character groups of value, 0 to 4,095; 0, 1 or 2 lead bytes. | definition | done | `k2.rs every_primitive_code_is_carried_in_text_and_in_binary`; `k2.rs primitives_match_keripy_in_both_domains` | - |
| Large variable tables | Selectors `7`, `8`, `9`: selector, three type characters, four size characters, 0 to 16,777,215 groups. The same type letter means the same type in the small and large tables. | definition | done | `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` (12,286 to 12,288 bytes) | - |
| Count code tables | The count is the number of four-character groups (text) or three-byte groups (binary) in the group that follows. It is the same number in both domains. | MUST | done | `k2.rs the_version_2_count_table_is_read_when_the_stream_names_it` in text and in binary. Version 1.00 counts of items are kept for that table (`k2.rs version_1_groups_are_framed_by_the_codes_inside_them`) | - |
| Count code tables | A count code has a type and a size and no value; every element inside the group is aligned on 24 bits. | MUST | done | `cesr::Counter`; a group body is a whole number of groups of four and `Group::elements` reads it to its end (`k2.rs version_1_groups_are_framed_by_the_codes_inside_them` refuses a count that cuts a signature) | - |
| Count code tables | After `-`, a letter is a small count code; a digit, `-` or `_` selects another count code table or is an error. | MUST | done | `k2.rs count_codes_are_small_large_and_genus_version`: `-0` and `---` are refused | - |
| Small count code table | Four characters: `-`, a letter, a two-character count from 0 to 4,095. | MUST | done | `numbers_and_counters_round_trip` (`-AAB`, `-BAD`, and 5,000 refused). | - |
| Large count code table | Eight characters: `--`, one type character, a five-character count up to 1,073,741,823. | MUST | done | `k2.rs count_codes_are_small_large_and_genus_version`; `codes.rs numbers_and_counters_round_trip` | - |
| Protocol genus/version table | `-_GGGVVV`: three characters of genus, one of major version and two of minor version, in base 64. It has no count. | MUST | done | `k2.rs count_codes_are_small_large_and_genus_version` | - |
| Protocol genus/version table | A genus/version code changes the code table for the count codes that follow at the top level until the next such code, or inside the enclosing group where it comes first. | MUST | done | `k2.rs the_version_2_count_table_is_read_when_the_stream_names_it`: at the top level, and first inside an attachments group | - |
| Protocol genus/version table | A change to a code's meaning raises the major version; an added code raises the minor version. | MUST | done | `cesr::Table` holds one table per major version (1 and 2); a major version it does not hold is refused. `k15.rs a_later_minor_version_of_a_table_is_read_with_the_codes_held`: each code states the minor version that added it (`GroupKind::since`, all 0 in the tables as published), the reader keeps the minor version a stream states (`Reader::minor`), a code added after it is refused, and under a later minor version than the crate holds an unknown version 2 group is lifted off whole | K15 |
| Op code table | The `_` selector is reserved for op codes, which are not yet defined. | MUST | done | `k2.rs a_stream_starts_with_any_of_the_eight_cases` refuses `_` as an op code, by name | - |
| Encoding scheme table | A genus uses the sixteen schemes of the table: eleven for primitives, small count, large count, genus/version, other count tables (reserved), op codes (reserved). | MUST | done | Every scheme that has a code in the table: `k2.rs every_primitive_code_is_carried_in_text_and_in_binary`, `k2.rs count_codes_are_small_large_and_genus_version`. Other count tables and op codes are reserved and refused | - |
| Encoding scheme table | A special fixed-size code may hold its value in the size part of the code with an empty raw part (tags, small values). | MAY | done | `Primitive::tag`, `Primitive.soft`; `k2.rs primitives_match_keripy_in_both_domains` | - |
| Indexed codes | Four indexed schemes, read only where the context calls for an indexed signature: two characters (type, one index character); four (selector `0`, type, index, other index); six (selector `2`, type, two characters each); eight (selector `3`, type, three characters each). | definition | done | `k2.rs indexed_codes_of_every_algorithm_are_carried` | - |
| Indexed codes | A dual-indexed signature holds the key's place in the current key list and its place ("ondex") in the prior next-key list; a current-only code holds one. | definition | done | `IndexedSignature` in `src/cesr.rs`; `indexed_signatures_take_the_short_form_when_they_can` covers both-same, current-only, and different indices. | - |
| Parsing via table design | One parse size table gives, per code, the hard size, soft size, value size, full size and lead size, and serves both domains. | definition | done | `cesr::sizes` gives hard, soft, extra, full and lead size per code and serves both domains; `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` | - |

## Annex A: universal code tables

| § | requirement | level | status | evidence | row |
|---|---|---|---|---|---|
| Universal genus/version codes | Every genus implements the genus/version code `-_AAA###`. | MUST | done | `k2.rs count_codes_are_small_large_and_genus_version` | - |
| Universal count codes with override, small (3 codes) | `-A` generic pipeline group, `-B` message plus attachments group, `-C` attachments only group. | MUST | done | Framed, named and read inside under the 2.00 table: `k2.rs the_version_2_count_table_is_read_when_the_stream_names_it`, `k2.rs count_codes_are_small_large_and_genus_version`. `-C` is acted on; `-A` and `-B` are framed | - |
| Universal count codes with override, large (3 codes) | `--A`, `--B`, `--C`. | MUST | done | A count above 4,095 takes the large form of any letter (`Counter::new`); `k2.rs count_codes_are_small_large_and_genus_version` | - |
| Genus/version override | If the first code inside `-A`, `-B` or `-C` (small or large) is a genus/version code, the parser switches to that table for the group. | MUST | done | `k2.rs the_version_2_count_table_is_read_when_the_stream_names_it`, in both directions (2.00 inside 1.00 and 1.00 inside 2.00) | - |
| Genus/version override | A genus/version code that comes first inside any other group has no override meaning. | MUST | done | `k2.rs the_version_2_count_table_is_read_when_the_stream_names_it`: a code first inside `-J` changes nothing | - |
| Universal count codes without override, small (7 codes) | `-D` datagram stream segment, `-E` ESSR wrapper, `-F` CESR-native message with fixed fields, `-G` CESR-native message as a field map, `-H` enclosed non-native message, `-I` generic field map, `-J` generic list. | MUST | done | All seven are framed and named (`k2.rs count_codes_are_small_large_and_genus_version`). `-F` and `-G` are read and written as messages and `-I` and `-J` as maps and lists (`k4.rs the_specifications_version_2_events_read_and_write_back_to_the_same_bytes`, `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry`). `-D` and `-E` are carried whole by decision | - |
| Universal count codes without override, large (7 codes) | `--D` to `--J`. | MUST | done | As the small forms | - |

## Annex A: KERI/ACDC genus, count codes

| § | requirement | level | status | evidence | row |
|---|---|---|---|---|---|
| Genus version table (2 codes) | `-_AAABAA` is KERI/ACDC code table 1.00; `-_AAACAA` is 2.00. | MUST | done | `k2.rs count_codes_are_small_large_and_genus_version`; `k2.rs the_version_2_count_table_is_read_when_the_stream_names_it` | - |
| Count codes, version 1.00 | A 2.00 implementation may receive `-_AAABAA` and then parses with the version 1.00 table, which this revision does not list. | definition | done | `unverified` against the specification. `Table::V1` holds keripy's table: `-A`, `-B`, `-C`, `-E`, `-F`, `-G`, `-H`, `-I` by items, `-L`, `-T`, `-U`, `-V`, `-W`, `-Z` by size, and `-D` from keripy 1.0.0. `k2.rs version_1_groups_are_framed_by_the_codes_inside_them`; `keripy_logs.rs every_message_reads_and_writes_back_to_the_same_bytes` | - |
| Count codes, 2.00: signatures and receipts, small (4 codes) | `-K` controller indexed signatures, `-L` witness indexed signatures, `-M` non-transferable receipt couples (prefix, signature), `-N` transferable receipt quadruples (prefix, sequence number, digest, signature). | MUST | done | `-K`, `-L` and `-M`: `k2.rs the_version_2_count_table_is_read_when_the_stream_names_it`. `-N`: read as an endorsement by an identifier whose keys rotate and checked against its log (`k5.rs a_validator_whose_keys_rotate_endorses_an_event_under_the_keys_it_held`, with the version 1.00 `-D`) | - |
| Count codes, 2.00: replay and paths, small (2 codes) | `-O` first seen replay couples (first seen number, date-time), `-P` pathed material group (path, mixed types). | MUST | done | `-O`: `k5.rs each_accepted_event_has_a_first_seen_number_and_the_log_replays_in_that_order`. `-P`: `k7.rs signatures_on_a_part_of_a_message_move_with_the_part`, with the version 1.00 `-L` | - |
| Count codes, 2.00: seals, small (7 codes) | `-Q` digest seals, `-R` Merkle tree root seals, `-S` seal source couples (sequence number, digest), `-T` seal source triples (prefix, sequence number, digest), `-U` last event seals, `-V` backer registrar seal couples, `-W` typed digest seal couples. | MUST | done | `k5.rs every_kind_of_seal_is_built_read_anchored_and_found`: each of the seven is written and read as an attachment; `-S` and `-T` are acted on, on a delegated event and on a receipt (`k5.rs a_delegated_event_waits_for_its_delegators_seal`). Inside a native key event: `k4.rs the_specifications_version_2_events_read_and_write_back_to_the_same_bytes` | - |
| Count codes, 2.00: signature groups, small (2 codes) | `-X` transferable indexed signature groups (prefix, sequence number, digest, then a `-K` group), `-Y` the same against the signer's last event (prefix, then a `-K` group). | MUST | done | `k5.rs a_validator_whose_keys_rotate_endorses_an_event_under_the_keys_it_held`: both are written, read and checked against the signer's log, with the version 1.00 `-F` and `-H` | - |
| Count codes, 2.00: ESSR payload, small (1 code) | `-Z` ESSR (TSP) payload. | MUST | done | Framed and carried whole, by decision (`k2.rs the_version_2_count_table_is_read_when_the_stream_names_it`) | - |
| Count codes, 2.00: blinded state, small (3 codes) | `-a` blinded state quadruples, `-b` bound blinded state sextuples, `-c` typed and blinded media type quadruples. | MUST | done | `-a` and `-b` are written, read and checked against a registry (`registry::Blinded`; `k6.rs blinded_blocks_match_the_specification`). `k15.rs typed_and_blinded_media_values_are_attached_and_read`: `-c` is written and read as quadruples of digest, nonce, media type and value (`registry::TypedMedia`), each held to its digest. Neither the KERI nor the ACDC specification gives `-c` a use or a digest rule; the block is made as a blinded state block is | K15 |
| Count codes, 2.00: large forms (19 codes) | `--K` to `--Z` and `--a` to `--c`, the large form of each code above. | MUST | done | A large count takes the same table entry as the small one (`Counter::letter`); `k2.rs count_codes_are_small_large_and_genus_version` | - |
| Examples | A `-X` group holds a prefix, a sequence number, a digest and a nested `-K` group of indexed signatures; counts are in groups of four. | definition | done | `k2.rs the_version_2_count_table_is_read_when_the_stream_names_it` | - |

## Annex A: KERI/ACDC genus, primitive codes

The specification lists 104 primitive codes: 27 of one character, 19 of two,
16 fixed codes of four, and 42 variable-size codes (7 types, 6 codes each).
The crate reads and writes all 104 in both domains, and computes with 6:
the Ed25519 and Blake3-256 codes and the 128-bit number.

| § | requirement | level | status | evidence | row |
|---|---|---|---|---|---|
| One-character: Ed25519 and Blake3-256 (4 codes) | `A` Ed25519 seed, `B` Ed25519 non-transferable key, `D` Ed25519 key, `E` Blake3-256 digest. | MUST | done | 4 of 4. `primitives_round_trip_and_refuse_what_is_malformed`, `keys_and_next_key_digests_match`. | - |
| One-character: other 256-bit digests (4 codes) | `F` Blake2b-256, `G` Blake2s-256, `H` SHA3-256, `I` SHA2-256. | MUST | done | `k3.rs each_digest_code_names_its_algorithm` (`digest::digest`), against values from Python's hashlib | - |
| One-character: other seeds (3 codes) | `J` ECDSA secp256k1 seed, `K` Ed448 seed, `Q` ECDSA secp256r1 seed. | MUST | partial | `k3.rs ecdsa_keys_and_signatures_match_keripy`: the secp256k1 and secp256r1 seeds make keripy's keys. The Ed448 seed `K` is carried and makes no signer (`k15.rs ed448_keys_and_signatures_match_rfc_8032`): the code holds 56 bytes, an Ed448 private key is the 57 bytes of RFC 8032, and neither the specification nor keripy says how one becomes the other. An Ed448 signer is made from the 57 bytes | K3 |
| One-character: encryption keys and ciphers (4 codes) | `C` X25519 public key, `L` X448 public key, `O` X25519 private key, `P` X25519 cipher of a seed. | MUST | partial | `k3.rs a_sealed_box_opens_only_with_the_private_key`: `C` and `O` are derived from an Ed25519 key pair and `P` is sealed and opened (`cipher`). `k15.rs the_x25519_keys_of_an_ed25519_pair_are_libsodiums`: the derivation gives the keys of libsodium's own conversion test. The X448 key `L` is carried: no reference says what an X448 key is derived from or sealed with | K3 |
| One-character: numbers (6 codes) | `M` 2 bytes, `N` 8, `R` 5, `S` 11, `T` 14, `U` 17. | MUST | done | `k2.rs every_primitive_code_is_carried_in_text_and_in_binary`; `k2.rs primitives_match_keripy_in_both_domains` (`M`, `R`) | - |
| One-character: labels and tags (5 codes) | `V` Label1, `W` Label2, `X` Tag3, `Y` Tag7, `Z` Tag11. | MUST | done | `k2.rs every_primitive_code_is_carried_in_text_and_in_binary`; `k2.rs primitives_match_keripy_in_both_domains` (`X`) | - |
| One-character: blinding factor (1 code) | `a` 256-bit blinding factor. | MUST | done | `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` | - |
| Two-character: number and Ed25519 signature (2 codes) | `0A` 128-bit salt, seed, nonce or sequence number; `0B` Ed25519 signature. | MUST | done | 2 of 2. `numbers_and_counters_round_trip`, `a_signature_matches_and_verifies`. | - |
| Two-character: other signatures (2 codes) | `0C` ECDSA secp256k1, `0I` ECDSA secp256r1. | MUST | done | `k3.rs ecdsa_keys_and_signatures_match_keripy`, against keripy's published signatures; `k3.rs a_log_runs_on_ecdsa_keys_and_other_digests` | - |
| Two-character: 512-bit digests (4 codes) | `0D` Blake3-512, `0E` Blake2b-512, `0F` SHA3-512, `0G` SHA2-512. | MUST | done | `k3.rs each_digest_code_names_its_algorithm` | - |
| Two-character: number (1 code) | `0H` 4 bytes. | MUST | done | `k2.rs primitives_match_keripy_in_both_domains` | - |
| Two-character: tags (6 codes) | `0J` Tag1, `0K` Tag2, `0L` Tag5, `0M` Tag6, `0N` Tag9, `0O` Tag10. | MUST | done | `k2.rs primitives_match_keripy_in_both_domains` (`0J`, `0K`, `0O`); `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` | - |
| Two-character: datagram heads (4 codes) | `0P` gram head with neck, `0Q` gram head, `0R` gram head with AID and neck, `0S` gram head with AID. | MUST | done | Carried at the sizes the table gives (`k2.rs every_primitive_code_is_carried_in_text_and_in_binary`). The specification does not describe their use, and the crate does not act on them | - |
| Four-character: ECDSA keys (4 codes) | `1AAA`, `1AAB` secp256k1 non-transferable key and key; `1AAI`, `1AAJ` secp256r1 non-transferable key and key. | MUST | done | `k3.rs ecdsa_keys_and_signatures_match_keripy`; `k3.rs a_log_runs_on_ecdsa_keys_and_other_digests` (a witness and an identifier named by a non-transferable ECDSA key) | - |
| Four-character: Ed448 keys and signature (3 codes) | `1AAC` non-transferable key, `1AAD` key, `1AAE` signature. | MUST | done | `k15.rs ed448_keys_and_signatures_match_rfc_8032`: keys and signatures under the three codes against the test vectors of RFC 8032, section 7.4; `k15.rs a_log_runs_on_ed448_keys`: a log whose keys and witness are Ed448. keripy does not compute Ed448, so there is no other KERI implementation to check against | K15 |
| Four-character: tags (2 codes) | `1AAF` Tag4, `1AAN` Tag8. | MUST | done | `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` | - |
| Four-character: date-time (1 code) | `1AAG` ISO-8601 date-time in 32 characters, custom Base64 encoding. | MUST | done | `k2.rs primitives_match_keripy_in_both_domains`, against keripy's value. The crate reads and writes the 24 bytes; it does not convert to and from ISO-8601 text | - |
| Four-character: cipher of a salt (1 code) | `1AAH` X25519 cipher of a salt. | MUST | done | `k3.rs a_sealed_box_opens_only_with_the_private_key` | - |
| Four-character: values with no raw part (5 codes) | `1AAK` null, `1AAL` no, `1AAM` yes, `1AAO` escape for map field values, `1AAP` empty. | MUST | done | `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` | - |
| Variable: Base64 text (6 codes) | `4A`, `5A`, `6A`, `7AAA`, `8AAA`, `9AAA`. Also the encoding of a SAD path. | MUST | done | `Primitive::base64_text`; `k2.rs sad_paths_resolve_and_encode_as_the_specification_shows`; `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` | - |
| Variable: bytes (6 codes) | `4B`, `5B`, `6B`, `7AAB`, `8AAB`, `9AAB`. | MUST | done | `k2.rs primitives_match_keripy_in_both_domains`; `k2.rs every_primitive_code_is_carried_in_text_and_in_binary` | - |
| Variable: X25519 sealed box ciphers (18 codes) | Types `C` (sniffable plaintext), `D` (text-domain plaintext), `E` (binary-domain plaintext), six codes each. | MUST | done | `k3.rs a_sealed_box_opens_only_with_the_private_key`: the three families are sealed and opened | - |
| Variable: HPKE base cipher (6 codes) | `4F`, `5F`, `6F`, `7AAF`, `8AAF`, `9AAF`. | MUST | done | `hpke.rs each_of_the_six_codes_is_computed_and_read_back`, `sealing_and_opening_match_rfc_9180`. The specification names no suite; the one computed is the Trust Spanning Protocol's for these codes, to X25519 keys (`the_trust_spanning_protocols_vector_is_made_again_and_opens`). By the owner's decision of 16 December 2026 | K24 |
| Variable: decimal number text (6 codes) | `4H`, `5H`, `6H`, `7AAH`, `8AAH`, `9AAH`. | MUST | done | `k2.rs every_primitive_code_is_carried_in_text_and_in_binary`. The crate reads and writes the bytes; it does not convert to and from a number | - |

## Annex A: KERI/ACDC genus, indexed signature codes

The specification lists 12 indexed codes. The crate reads and writes all 12, and
four more of keripy's for secp256r1, and verifies the 4 Ed25519 ones.

| § | requirement | level | status | evidence | row |
|---|---|---|---|---|---|
| Indexed: Ed25519 (4 codes) | `A#` both lists same index, `B#` current only, `2A####` big dual, `2B####` big current only. | MUST | done | 4 of 4. `indexed_signatures_take_the_short_form_when_they_can`, `every_message_reads_and_writes_back_to_the_same_bytes`. | - |
| Indexed: ECDSA secp256k1 (4 codes) | `C#`, `D#`, `2C####`, `2D####`. | MUST | done | `k3.rs a_log_runs_on_ecdsa_keys_and_other_digests`: written under the code of the key's algorithm, read back and verified. keripy's secp256r1 codes `E`, `F`, `2E`, `2F` likewise | - |
| Indexed: Ed448 (4 codes) | `0A##` dual, `0B##` current only, `3A######` big dual, `3B######` big current only. | MUST | done | `k15.rs ed448_keys_and_signatures_match_rfc_8032`: an Ed448 signature is written and read under each of the four codes and verifies; `k15.rs a_log_runs_on_ed448_keys`: a log is accepted on `0A` signatures | K15 |

## Annex A: version string

| § | requirement | level | status | evidence | row |
|---|---|---|---|---|---|
| Version string field | A JSON, CBOR or MessagePack map interleaved in a stream has the version string as its first field, labeled `v`. | MUST | done | Written first by every builder; found at the head of a JSON, CBOR or MessagePack map by `stream::Reader` (`k2.rs cbor_and_messagepack_maps_match_keripy`) | - |
| Version 2 format | `PPPPMmmGggKKKKBBBB.`: 19 characters; protocol, protocol version (major, two minor, base 64), genus table version (the same form), kind, length as four base 64 characters, terminator `.`. | MUST | done | `said::Version`; `k2.rs version_strings_come_in_two_forms` | - |
| Version 2 format | The parser uses the version string to lift any field map off the stream without reading inside it; each map may be a different kind. | MUST | done | `k2.rs a_stream_starts_with_any_of_the_eight_cases`; `k2.rs cbor_and_messagepack_maps_match_keripy`; `k2.rs version_strings_come_in_two_forms` (a version 2 map is lifted whole) | - |
| Version 2 format | Kinds are `JSON`, `CBOR`, `MGPK` and `CESR`. | MUST | done | `k4.rs a_log_runs_on_version_2_events_in_each_kind` | - |
| Version 2 format | The length is the whole serialization in characters or bytes, at most 16,777,216. | definition | done | `Version::text` refuses a size of 16,777,216 or more; `k2.rs version_strings_come_in_two_forms` | - |
| Version 2 format | A CESR-native field map has no version string in its bytes; its count code (`-G` or `--G`) gives kind and size and a protocol version field gives protocol and version. The object in memory may hold a `v` with kind `CESR` so it is written back the same way. | definition | done | `k4.rs a_version_2_credential_is_written_natively_and_verifies_against_its_registry`; `k4.rs the_specifications_version_2_events_read_and_write_back_to_the_same_bytes`: the object in memory holds a `v` with kind `CESR` and the size read, and writes back to the same bytes | - |
| Legacy version 1 format | A version 2 implementation supports the version 1 string `PPPPvvKKKKllllll_`: 17 characters; protocol, major and minor version as one hex digit each, kind, length as six lowercase hex digits, terminator `_`. | MUST | done | `k2.rs version_strings_come_in_two_forms`: any protocol of four capital letters, any version, the four kinds; uppercase hex is refused | - |

## Annex A: self-addressing identifiers

| § | requirement | level | status | evidence | row |
|---|---|---|---|---|---|
| SAID | A SAID is a CESR primitive whose code names the digest algorithm. | MUST | done | `cesr::digest`, `said::saidify`; `a_block_digest_matches`, `a_map_gets_its_own_digest_under_the_label_asked_for`. | - |
| Generation and verification | To verify: copy the SAID, put `#` characters of the same length in its place, digest the serialization with the algorithm the copied SAID's code names, encode, and compare. | MUST | done | `k3.rs a_said_is_checked_with_the_algorithm_its_code_names`: the placeholder takes the length of the SAID in the data and the digest is made by the algorithm its code names. `said::verify` also recomputes the `v` size, which this section does not ask for | - |
| Generation and verification | The serialization keeps fields in insertion order, with no added white space in JSON. | definition | done | `said::serialize` over `serde_json` with `preserve_order`; `inception_events_match_byte_for_byte`, `a_credential_with_a_registry_and_a_source_matches_byte_for_byte`. | - |
| Generation and verification | The same protocol applies to CBOR, MessagePack and fixed-field serializations. | definition | done | `k2.rs cbor_and_messagepack_maps_match_keripy`; `said::saidify_text` for a serialization that is not a map (`k2.rs the_specifications_said_examples_hold`) | - |
| Generation and verification | The specification's worked examples: the 76-character fixed-field text gives `ENI2bDYg...5IIH`; the `said`/`first`/`last`/`role` map gives `EJymtAC4...XIVJ`; the JSON Schema with `$id` gives `EGU_SHY-...UCDW`. | definition | done | `k2.rs the_specifications_said_examples_hold`: all three published values | - |
| SAID | Each serialization may use a different digest algorithm, shown by its code. | definition | done | `k3.rs a_said_is_checked_with_the_algorithm_its_code_names` (`said::saidify_as`) | - |

## Annex A: SAD path signatures

| § | requirement | level | status | evidence | row |
|---|---|---|---|---|---|
| SAD path language | A path is `-` (the whole SAD) followed by components separated by `-`. A component is a field label, or an integer that is the place of a field in a map or of an element in a list. A trailing `-` is ignored. No wildcards. | definition | done | `path::resolve`; `k2.rs sad_paths_resolve_and_encode_as_the_specification_shows` | - |
| SAD path language | In a list, every path component is an integer. | MUST | done | `k2.rs sad_paths_resolve_and_encode_as_the_specification_shows` | - |
| SAD path language | It is an error for any part of a path short of its end to resolve to a value that is not a map or a list. | definition | done | `k2.rs sad_paths_resolve_and_encode_as_the_specification_shows` | - |
| CESR encoding of a path | A path is a variable-size Base64 text primitive: `4A##`, `5A##` or `6A##` by lead size, with `A` characters in front to fill a group of four. | definition | done | `path::encode`, `path::decode`; `k2.rs sad_paths_resolve_and_encode_as_the_specification_shows`: the eight examples of the specification's table | - |
| Nested partial signatures | A count code groups a path with the signatures on the part of the SAD at that path (`-P` pathed material in the 2.00 table). Several signed parts go under one attachment. | definition | done | `k7.rs signatures_on_a_part_of_a_message_move_with_the_part`: `event::Pathed` and `routed::authenticate_part`. What is signed is the part at the path, serialized in the kind of the message that holds it | - |
| Transposable attachments | A signature group moves to an enclosing SAD by changing only its root path. | definition | done | `k7.rs signatures_on_a_part_of_a_message_move_with_the_part`: `Pathed::under` | - |
| Streamable SADs | A signed SAD in JSON, CBOR or MessagePack streams in line with other CESR content, in text or binary. | definition | done | `k15.rs signed_credentials_stream_in_line_with_other_messages`: `acdc::Signed` is a credential with attachments of its own (signatures under an event of its issuer's log, signatures by keys that cannot rotate, or the place in the log that seals it), in JSON, CBOR, MessagePack or CESR-native, in one stream with key events, read by `acdc::read_stream` and checked by `Signed::authenticate`. The attachments are written in text | K15 |

## Annex A: post-quantum security

| § | requirement | level | status | evidence | row |
|---|---|---|---|---|---|
| Post-quantum security | A pre-rotated key is committed to as the digest of the key primitive, with the digest algorithm in the code. | definition | done | `keys::key_digest`; `keys_and_next_key_digests_match`. Blake3-256 only; other digests are the digest rows above. | - |

## Totals

Counted over the 113 rows above.

| status | rows |
|---|---|
| done | 111 |
| partial | 2 |
| missing | 0 |

By code count in the KERI/ACDC 2.00 tables: all 104 primitive codes, all 12
indexed signature codes and all 60 count codes (10 universal and 19 genus
codes, each small and large, plus 2 genus/version codes) are framed in text
and in binary. The crate computes with the Ed25519, ECDSA, Ed448 and X25519 key codes, every
digest code, the sealed box cipher codes and the HPKE cipher codes; the Ed448 seed and the
X448 key are carried. It and acts on 5 count codes of the 2.00 table (`-C`, `-K`, `-L`, `-M`,
`-S`); the rest are carried.

A row that is `partial` with a `-` in the last column is one where this
revision of the specification gives nothing more to build from.

## What the roadmap missed or misordered

Written at row K0, before any of this was built. Row K2 has since built
what items 1, 2, 3 and 8 ask of the reader and the tables, the path language
of item 6, and the framing of the groups in item 7.

1. **The count codes the crate reads are not in this specification.** The
   revision lists one count code table, version 2.00. In it `-A`, `-B` and
   `-C` are generic groups, `-G` is a CESR-native message, and a count is a
   number of four-character groups. The crate reads `-A`, `-B`, `-C` and
   `-G` as controller signatures, witness signatures, receipt couples and
   seal source couples, counted in items. That is the version 1.00 table,
   which the specification leaves to "the original reference
   implementation". Two results. First, version 1 counter conformance can
   only be measured against keripy, and ROADMAP.md should say so for the
   CESR part as it does for the vectors. Second, the same four characters
   mean different things by table version, so the crate today would misread
   a version 2.00 stream, not refuse it.

2. **K1 and K8 overlap on count codes; the table version switch belongs in
   K1.** K1 is "the full code tables" and K8 is "CESR counters, version 2".
   Measured against this revision, the full count code table *is* the
   version 2 table. What K1's stream reader must already understand from
   version 2:
   - the genus/version code `-_AAABAA` / `-_AAACAA`, at the top level and
     as an override inside `-A`, `-B`, `-C` groups, to pick the table;
   - the two version string forms, told apart by terminator (`_` or `.`)
     and length (17 or 19), and the genus version inside the version 2
     string, which also picks the table;
   - counts in groups of four, so an unknown group can be skipped whole;
   - large count codes (`--`);
   - a stream or frame that starts with a count code and not a JSON map
     (`-F`, `-G` native messages, `-B` message plus attachments).
   A suggested split: K1 builds the reader over a table keyed by genus
   version, holding both the 1.00 and the 2.00 count tables as data. K8
   keeps what is a message format: the version 2 event fields and the
   CESR-native serialization.

3. **K1 against K2: the tables are organized by size and shape, not by
   algorithm.** The one- and two-character tables mix Ed25519, ECDSA,
   Ed448, X25519, digests, numbers, tags and labels. A reader must know
   the size of every code to frame a stream, including codes whose
   algorithm it cannot compute. So the split works only if it is drawn as:
   K1 holds the size entry of all 104 primitive codes and 12 indexed codes
   (hard size, soft size, full size, lead size) and can carry any of them
   as `(code, raw)`; K2 adds signing, verifying and digesting behind the
   codes. Counted that way, 49 of the 98 missing primitive codes are
   non-cryptographic (numbers, tags, labels, date-time, text, bytes,
   values with no raw part, gram heads, blinding factor) and are K1 in
   full; 49 are algorithm codes whose sizes are K1 and whose operations
   are K2. The four- and eight-character indexed schemes (Ed448) are
   framing too.

4. **Encryption has no row.** K2 names keys, signatures and digests. The
   table requires X25519 and X448 encryption keys, the X25519 ciphers of a
   seed and of a salt, three families of X25519 sealed box ciphers and an
   HPKE cipher: 29 codes. K9 (encryption at rest) uses two of them. Marked
   K2 above; K2's text should name encryption, or a row is `new`.

5. **CESR-native serialization is only half in this specification.** It
   defines the count codes (`-F`, `-G`, `-I`, `-J`, `-H`), the tag, label,
   escape, null, yes/no and empty codes, and the rule that a native map
   has no version string. It does not define the field order or the
   encoding of each field of a native KERI or ACDC message. K8 needs the
   KERI and ACDC tables for that, and K8 depends on K1 holding every
   primitive code first.

6. **SAD path signatures are in the gap list and in no row's text.** Marked
   K1 (path language and path encoding) and K8 (`-P` group). The
   specification says new attachment codes "are detailed in this
   specification"; the 2.00 table holds `-P` and nothing states the order
   of a pathed group's contents, so keripy is again the reference.

7. **Required codes for things the roadmap puts out of scope.** The
   KERI/ACDC genus "MUST have" `-D` and the four gram head codes (datagram
   segmentation), `-E` and `-Z` (ESSR wrapper and TSP payload). "Decided"
   in ROADMAP.md keeps transport and the Trust Spanning Protocol out. The
   crate still has to frame these groups and carry the codes to be
   conformant with the table. Marked K1 and K8; say in ROADMAP.md that
   they are framed and not acted on.

8. **Not in any row:** annotated text streams (start bits `000`); a read
   function that takes the primitive at the head of a longer text by its
   code (the present reader uses fixed lengths); the specification's three
   published SAID examples as test vectors; a test for the version 1 `-V`
   group, whose count the reader ignores today.

9. **Rows that touch other tables.** Blinded state groups (`-a`, `-b`,
   `-c`) and the blinding factor code serve ACDC and registries (K4, K5).
   First seen replay couples (`-O`) and the date-time code serve K3.
   Transferable receipt quadruples (`-N`) and signature groups (`-X`, `-Y`)
   serve K3 and K6. The codes are K1 or K8 here; their meaning is in the
   KERI and ACDC tables.

10. **Defects in the specification text**, to check against keripy before
    building, not to copy:
    - the large form of `-S` is printed `-S#####` (one dash);
    - the indexed scheme table gives code size 6 for selector `3` where the
      format and the code table give 8, and prints the four-character Ed448
      "current only" code with an other-index character;
    - two headings name the genus/version code `--AAACAA` where the code is
      `-_AAACAA`;
    - the selector `6` paragraph says "pad size of 0" and then 2;
    - the encoding scheme table's sentence says 15 tables and lists 16;
    - variable type `G` is skipped between `F` and `H` with no note;
    - no secp256r1 indexed signature codes are listed, though `0I` and the
      secp256r1 keys are (`unverified`: keripy may define them).
