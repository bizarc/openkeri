# Results: the did:webs operations of openkeri-json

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

## What is not a sibling crate's

| What | Test |
|---|---|
| An operation whose name does not start with `webs.` is answered by `openkeri::api::call`, text for text, a refusal too | `every_other_operation_is_openkeris` |
| The WebAssembly export answers as `call` does | `cargo test -p openkeri-json --features wasm --lib` |

## In each language

`packages/cases.json` has fifteen did:webs calls with their answers, five of them refusals or failed
resolutions. `cargo test -p openkeri-c --test cases` holds the file to this crate, and the tests of the
Python, Node, Swift and Kotlin packages make each call and compare the text of the answer.

## Limits

- The rules of the method have their own tests in openkeri-webs. Here the way in and out is tested, with
  one identifier that has one key and no witnesses.
- A delegated identifier, an identifier with witnesses, and replies behind a service were not tried
  through the interface. openkeri-webs tests each.
- The exchange with the reference implementation runs on openkeri-webs, and not through this crate.
