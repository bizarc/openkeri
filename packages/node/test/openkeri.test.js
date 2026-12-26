import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { Worker } from "node:worker_threads";
// By its name, as a program that installed it does.
import { call, callJson, OpenkeriError, Party } from "@bizarc/openkeri";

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

test("a worker has parties of its own", async () => {
  const party = new Party();
  const worker = new Worker(new URL("worker.js", import.meta.url), { workerData: { party: party.number, pre } });
  const said = await new Promise((ok, no) => worker.once("message", ok).once("error", no));
  assert.match(said, /no party/);
});

test("arguments that are not text are refused", () => {
  assert.throws(() => callJson("salt.new", {}), TypeError);
});
