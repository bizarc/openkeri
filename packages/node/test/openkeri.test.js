import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { Worker } from "node:worker_threads";
// By its name, as a program that installed it does.
import { call, callJson, OpenkeriError, Party, Table } from "@bizarc/openkeri";

const cases = JSON.parse(readFileSync(new URL("../../cases.json", import.meta.url), "utf8"));
const by = (what) => cases.find((c) => c.what === what);
const signed = JSON.parse(by("the signed message").answer).message;
const { pre } = JSON.parse(by("an inception").answer);

for (const { what, operation, arguments: args, answer } of cases) {
  test(`text: ${what}`, () => assert.equal(callJson(operation, args), answer));
  test(`values: ${what}`, () => {
    const { ok, ...expected } = JSON.parse(answer);
    if (ok) {
      // As text, so that the order of the fields counts.
      const got = call(operation, JSON.parse(args));
      assert.equal(JSON.stringify(got), JSON.stringify(expected));
    } else {
      assert.throws(
        () => call(operation, JSON.parse(args)),
        (e) => e instanceof OpenkeriError && e.message === expected.error,
      );
    }
  });
}

test("a party takes a log and shows it", () => {
  const party = new Party();
  party.call("take", { stream: signed });
  assert.ok(party.call("log", { pre }).stream.startsWith(signed.slice(0, 80)));
  party.close();
  assert.throws(() => party.call("log", { pre }), /no party/);
});

test("watchers are polled together", () => {
  const seed = () => call("keep.key", { salt: call("salt.new").salt, tier: "test" }).seed;
  const watchers = [0, 1].map(() => new Party({ kind: "watcher", seed: seed() }));
  assert.notEqual(watchers[0].pre, watchers[1].pre);
  const asked = watchers[0].call("poll", { parties: watchers, pre, quorum: 2 });
  assert.deepEqual(asked, { agreement: "unknown" });
});

test("a did:webs is resolved from its two files", () => {
  const { did } = JSON.parse(by("a did:webs written").answer);
  const files = JSON.parse(by("the two files of a did:webs").answer);
  const { resolved, resolution } = call("webs.resolve", { did, did_json: files.did_json, keri_cesr: files.keri_cesr });
  assert.equal(resolved, true);
  assert.equal(resolution.didDocument.id, did);
  assert.deepEqual(resolution.didDocument, files.document);
  const other = call("webs.resolve", { did, did_json: files.did_json.replace("OKP", "EC"), keri_cesr: files.keri_cesr });
  assert.equal(other.resolved, false);
  assert.match(other.resolution.didResolutionMetadata.error.type, /INVALID_DID_DOCUMENT$/);
});

test("an HPKE cipher is sealed and opened", () => {
  const keys = JSON.parse(by("the X25519 keys of a seed").answer);
  const seal = { public: keys.public, plain: "é 漢 🔑", info: "i", aad: "a" };
  const [first, second] = [call("hpke.seal", seal), call("hpke.seal", seal)];
  assert.notEqual(first.cipher, second.cipher);
  const open = { cipher: first.cipher, private: keys.private, info: "i", aad: "a" };
  assert.deepEqual(call("hpke.open", open), { plain: "é 漢 🔑" });
  assert.throws(() => call("hpke.open", { ...open, aad: undefined }), /does not open/);
});

// A did:peer:4 from a seed: its keys, the same under its long form, and its holder's.
function tspIdentifier(seed, port) {
  const x25519 = call("hpke.key", { seed });
  const signing = call("key", { seed }).key;
  const peer = call("tsp.peer", { signing, encryption: x25519.public, endpoint: `tcp://127.0.0.1:${port}` });
  const { keys } = call("tsp.keys", { did: peer.did });
  const ours = { ...keys, seeds: [{ index: 0, seed }], private: x25519.private };
  return { keys, long: { ...keys, vid: peer.did }, ours };
}

test("a relationship is formed and a message goes over it", () => {
  const seeds = ["a key from a salt", "the key after it"].map((what) => JSON.parse(by(what).answer).seed);
  const [a, b] = seeds.map((seed, at) => tspIdentifier(seed, 1337 + at));
  const [alice, bob] = [new Table(), new Table()];
  const hello = { sender: a.ours, receiver: b.keys, body: "é 漢 🔑" };
  assert.throws(() => alice.call("seal", hello), /starts with an invite/);
  // The invite introduces Alice by the long form of her identifier.
  const invite = alice.call("invite", { sender: { ...a.ours, vid: a.long.vid }, receiver: b.keys }).message;
  assert.deepEqual(call("tsp.read", { message: invite }), { sender: a.long.vid, receiver: b.keys.vid, suite: "hpke" });
  assert.equal(bob.call("receive", { message: invite, sender: a.long, local: b.ours }).event, "invited");
  const accept = bob.call("accept", { sender: b.ours, receiver: a.keys }).message;
  assert.equal(alice.call("receive", { message: accept, sender: b.keys, local: a.ours }).event, "accepted");
  const { message } = alice.call("seal", hello);
  assert.deepEqual(bob.call("receive", { message, sender: a.keys, local: b.ours }), {
    event: "application",
    body: "é 漢 🔑",
  });
  const { records } = alice.call("export");
  const state = alice.call("state", { local: a.keys.vid, remote: b.keys.vid });
  assert.equal(state.state, "both");
  alice.close();
  bob.close();
  assert.throws(() => alice.call("export"), /no table/);
  // A table that is read from the records goes on from them.
  const again = new Table(records);
  assert.deepEqual(again.call("state", { local: a.keys.vid, remote: b.keys.vid }), state);
  again.close();
});

test("a worker has parties of its own", async () => {
  const party = new Party();
  const worker = new Worker(new URL("worker.js", import.meta.url), { workerData: { party: party.number, pre } });
  const said = await new Promise((ok, no) => worker.once("message", ok).once("error", no));
  assert.match(said, /no party/);
});

test("arguments that are not text are refused", () => {
  assert.throws(() => callJson("salt.new", {}), TypeError);
});
