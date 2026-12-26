# Results: the did:webs and Trust Spanning Protocol operations of openkeri-json

What was checked in openkeri-json, with the command for each result and what the check does not show. 26
December 2026. These are the checks of the project itself, and not an independent audit.

## did:webs

**Result: an identifier made through the interface designates its aliases, publishes its two files and
resolves them, and each answer is the one `openkeri-webs` gives for the same bytes.**

| What | Test |
|---|---|
| The three sample identifiers of the specification (section "Target System(s)") give its two URLs, are read back from the URL of the document, and are written again from their parts | `the_sample_identifiers_of_the_specification_give_its_urls` |
| An identifier of another method, a version with a leading zero, a fragment, a port above 65535 and a KERI identifier that is not one are each refused | `an_identifier_that_cannot_be_read_is_refused` |
| The schema of `webs.schema` has the digest of the specification, by `schema.said` | `the_schema_has_the_digest_of_the_specification` |
| The files of `webs.publish` resolve; the result is the one `openkeri_webs::resolve` gives; the published stream is taken again; the two transformations give `did.json` and the document back; a file as bytes is the file as text | `the_files_published_are_those_of_the_crate_and_resolve` |
| With a `versionId`, the document is the one of that key event; a version before the aliases were designated is refused; a version the stream does not have is `NOT_FOUND` | `a_document_is_derived_as_the_identifier_stood_at_a_version` |
| A file that was not fetched, a `did.json` that is not the derived document, a stream with no credential, an identifier of another method and one that is malformed are each an answer with the error of DID Resolution; arguments that cannot be read are a refusal | `a_failed_resolution_is_an_answer_and_bad_arguments_are_a_refusal` |
| A watcher's notice and a second stream that agree leave the resolution as it is; a second stream with another event at one sequence number fails it | `a_fork_found_elsewhere_fails_the_resolution` |

The command is `cargo test -p openkeri-json --test webs`.

## The Trust Spanning Protocol

**Result: each of the ten messages of the protocol's Appendix A that are signed with Ed25519 is read and
opened through the interface to the payload the appendix gives, and two tables form, use, keep and end a
relationship, a referral, a nested relationship and a route.**

| What | Test |
|---|---|
| The ten messages of Appendix A, from the file the reference implementation generates them into: `tsp.read` gives the sender, the receiver and the cipher the file gives; `tsp.open` gives the type and, for the three application messages, the content; the binary form opens to the same answer; another private key, no private key and another sender's keys are each refused. The message with post-quantum keys is refused | `the_vectors_of_appendix_a_are_read_and_opened` |
| A message sealed under HPKE and under the sealed box opens to its body, text or bytes; two calls give two messages; the text of a message is read as its bytes are; a signed-only message, to someone and to no one, opens with no private key; a padding message and a decline open as their types | `a_message_is_made_and_opened_under_either_cipher` |
| Fifteen sets of arguments that cannot be read or used are refused: no map, no seeds, a seed that is not the identifier's key, an index the identifier has no key at, a seed with no index, a private key where a seed goes, a threshold that does not fit the keys, an identifier that is no DID, no encryption key, a private key where the encryption key goes, no signing key, a body that is a number, padding below zero and above the limit, and a cipher that is not one of the two. No refusal quotes a seed or a private key | `what_cannot_be_read_is_refused_and_no_refusal_quotes_a_key` |
| A KERI identifier, written as a URN and as a `did:webs`, has the keys of its log, and a message is sealed to the X25519 form of its first key and opens; the log of another identifier gives no keys | `a_keri_identifier_sends_and_receives_with_the_keys_of_its_log` |
| A relationship: no application message before an invite; an invite, taken once and ignored the second time; messages one way until the accept; a generic control message; a message from a stranger refused with the table left as it was; a decline, the event that asks for a decline in answer, and that decline by `tsp.decline`. Both tables are written to their records and read back in the middle | `a_relationship_is_formed_used_kept_and_ended` |
| A referral waits in the records of both ends, with the new identifier's signatures, and is accepted after both tables were read back; keys that did not sign it are refused; a second referral is declined. Records with a state that is none of the three, a digest that is not one, two states for one pair, and records that are a list open no table | `a_referral_waits_in_the_records_and_is_answered_after_they_are_read_back` |
| A nested relationship is formed inside another and a message of it goes inside a message of the outer one; the message inside waits until it is taken with the right keys, is taken once, and can be forgotten; inside another relationship it is refused | `a_nested_relationship_is_formed_inside_another_and_used_there` |
| An invite goes over a route through one intermediary, which is given the next hop and sends the message on to no one else; a route that comes back to us is refused; the invite's reply path is kept, and the way back is made from it and written to the records | `a_message_goes_over_a_route_through_an_intermediary` |
| A table's number names no table on another thread; closing twice answers that it was closed already | `a_table_is_of_the_thread_that_opened_it` |

The command is `cargo test -p openkeri-json --test tsp`.

`openkeri-tsp` gained two functions for the records, `Referral::signed` and `Referral::kept`, by which a
store writes a referral that waits and reads it back. `cargo test -p openkeri-tsp --test relationships
a_referral_forms` puts a referral through them and answers the one read back.

## What is not a sibling crate's

| What | Test |
|---|---|
| An operation whose name starts with neither `webs.` nor `tsp.` is answered by `openkeri::api::call`, text for text, a refusal too | `every_other_operation_is_openkeris` |
| The WebAssembly export answers as `call` does | `cargo test -p openkeri-json --features wasm --lib` |

## In each language

`packages/cases.json` has fifteen did:webs calls with their answers, five of them refusals or failed
resolutions, and twenty-five calls of the Trust Spanning Protocol, seven of them refusals: identifiers and
their keys, a signed-only message made and opened, and the ten messages of Appendix A opened. Each package
also forms a relationship between two tables in a test, sends a message over it, and reads the records
into a new table. `cargo test -p openkeri-c --test cases` holds the file to this crate, and the tests of the
Python, Node, Swift and Kotlin packages make each call and compare the text of the answer.

## Limits

- The rules of the method have their own tests in openkeri-webs. Here the way in and out is tested, with
  one identifier that has one key and no witnesses.
- A delegated identifier, an identifier with witnesses, and replies behind a service were not tried
  through the interface. openkeri-webs tests each.
- The exchange with the reference implementation runs on openkeri-webs, and not through this crate.
- The rules of the Trust Spanning Protocol have their own tests in openkeri-tsp, and so has its exchange
  with `tsp_sdk`. Here the way in and out is tested, with identifiers that have one key. An identifier
  with several keys under a threshold, a route of two intermediaries, a nested relationship over a route,
  and relationship messages under the sealed box were not tried through the interface.
- A sealed message draws its random bytes inside the call, so the vectors are opened through the
  interface and not made again. openkeri-tsp makes each again byte for byte.
- No test watches freed memory for a seed, a private key or a body after an operation of the Trust
  Spanning Protocol. `tests/wiped.rs` of openkeri does that for the operations of openkeri alone.
- The Swift and Kotlin tests were not run on the computer this was written on: the continuous
  integration runs them.
