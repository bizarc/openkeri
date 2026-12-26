# Results: the interface of openkeri-c

What was checked in openkeri-c, with the command for each result and what the check does not show. 24
December 2026. These are the checks of the project itself, and not an independent audit.

## From C and C++

**Result: a program in C11 makes an identifier, signs its inception and has the log verified, and each
refusal reaches it as an answer.** It is compiled with every warning an error, against the shared library
and the static one, and as C++17 against the shared one.

| What | Command |
|---|---|
| The program, on Linux (x86-64 and ARM), macOS (ARM) and Windows (x86-64, with clang) | `openkeri-c/tests/check.sh` |
| The same program under Valgrind: no error in the use of memory, and no memory lost | `VALGRIND=1 openkeri-c/tests/check.sh` |

## What crosses the interface

| What | Test |
|---|---|
| An answer is the one `openkeri::api::call` gives, and an operation of did:webs or of the Trust Spanning Protocol has the answer of `openkeri_json::call` | `an_answer_is_what_the_api_answers` |
| A NUL inside a value does not cut the answer short | `a_nul_in_a_value_does_not_end_the_answer` |
| A null pointer and text that is not UTF-8 are refused | `null_and_text_that_is_not_utf_8_are_refused` |
| A seed in an answer is in none of the memory given back after `openkeri_free` | `an_answer_is_wiped_when_it_is_freed` |
| A party's number names no party on another thread, though that thread has one of its own | `a_party_is_not_reached_from_another_thread` |
| Eight threads get the answers one thread gets, and an answer can be freed on another thread | `threads_call_at_the_same_time_and_an_answer_may_be_freed_on_another` |
| The header declares each function the library exports, and no other | `the_header_declares_what_the_library_exports` |

The command is `cargo test -p openkeri-c`.

## Limits

- The operations have their own tests in openkeri and openkeri-json. Here a few of them are run, to test the way in and out.
- A panic inside a call is caught and answered. No operation is known to panic, so no test shows it.
- The C program works with one thread. The tests in Rust are the ones with several.
- iOS, Android, 32-bit systems, musl and compilers other than GCC, Clang and Apple's were not tried.
