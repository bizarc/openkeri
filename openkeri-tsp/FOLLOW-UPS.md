# openkeri-tsp: what is left, for later

Written on 25 December 2026, at `openkeri-tsp` 0.4.0 and `openkeri-tsp-net` 0.1.0. The protocol
is the Trust Spanning Protocol, Trust over IP, Release 1.0. Nothing its normative text requires
is missing from the crate, but for the post-quantum suite, which is built only as an experiment.

Each item below is open. None has a date, and none holds another back. An item that needs the
maintainer's decision is named so.

## Required by the text, built only as an experiment

- **ML-DSA-65 signatures and the hybrid KEM MLKEM768-X25519 in an ordinary build.** They need
  the feature `pq` and `--cfg openkeri_unstable` together. The signature's code, `1AAQ`, is
  provisional by the text's own note, and pull request 88 of the protocol's repository would move the
  signature to an indexed code. It was open on 25 December 2026. Look again when that pull
  request is merged or closed, and when CESR has a code for the signature. Leaving the flag is
  the maintainer's decision.
- **A KERI identifier with post-quantum keys.** It is refused, since a KERI log publishes no key
  of the hybrid KEM. It waits on a code for such a key in CESR. The maintainer decided on
  25 December 2026 that only a `did:peer:4` has these keys.

## Identifiers

- **Resolving over a network.** The crate reads a `did:peer:4`, and a KERI identifier whose log
  the caller gives. Nothing of a `did:webs` is fetched.
- **`did:webvh` and `urn:said`.** Both are examples in the text, in a section that is
  informative. Neither is read. `tsp_sdk` reads `did:web` and `did:webvh`.
- **Reading a sender's key state again when a signature fails.** The text has this as a SHOULD.
  It is the caller's here: the caller gives the keys with each message, and gives the new key
  state after a rotation. No function of the crate does it for the caller.

## Out of the text's scope, and not built

- **Discovering a route.** A route is given to `Table::set_route`, or made from a reply path by
  `Table::set_route_back`.
- **Several receivers.** The text's section is informative and leaves it to the application:
  one message for each relationship. The crate has no function that sends one payload over a
  list of relationships.

## Limits of what is built

- **More than 64 signing keys.** The text gives an Ed25519 signature one character for the
  index of its key.
- **X448.** `openkeri` reads and writes the code and computes nothing with it, so no message is
  sealed to an X448 key.

## Built and tested here, and not exchanged with tsp_sdk

This crate's own tests cover each of these. What is not shown is that `tsp_sdk` reads them the
same way. None needs a decision.

- A referral, and two invites sent at the same time.
- A relationship formed over a route, and an invite with a reply path.
- Two or more intermediaries in one route.
- A nested relationship inside a nested one, and a decline of a nested invite.
- Relationships, nested messages and routed messages with post-quantum keys. Only direct
  messages were exchanged in that suite.
- A message with several signatures: `tsp_sdk` signs with one key.
- A KERI identifier: `tsp_sdk` at commit `2b708069b7` has none.

## Not shown about the post-quantum suite

- The message of the protocol's Appendix A is read and not made again. The file gives no
  randomness for its encapsulation, and its signing key is in an expanded form that `openkeri`
  does not import.
- No known answer from outside for an encapsulation. The test vectors of the KEM's draft were
  not run.
- No libFuzzer figure with the suite is in [`RESULTS.md`](RESULTS.md). The fuzz workflow runs
  `tsp_message` with the suite.

## In openkeri-tsp-net

- QUIC and WebSocket, which `tsp_sdk` has.
- A server that keeps messages for its subscribers and gives them as events. The crate
  subscribes to one and is not one.
- The acknowledgement that `tsp_sdk` posts to its example intermediary.
