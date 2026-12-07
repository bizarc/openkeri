#!/usr/bin/env node
// Runs every browser sample in samples/browser/ against the released
// WebAssembly build in public/openkeri/ (scripts/fetch-openkeri.mjs), in
// Node, and holds each step to what the sample says it expects. The pages run
// the same files with the same resolver (lib/steps.mjs).
//
//   node scripts/run-browser-samples.mjs [--print]
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve as resolvePath } from "node:path";
import { pathToFileURL } from "node:url";
import { failures, resolve } from "../lib/steps.mjs";

const site = resolvePath(import.meta.dirname, "..");
const wasmDir = join(site, "public", "openkeri");
const { default: init, call } = await import(pathToFileURL(join(wasmDir, "openkeri.js")).href);
await init({ module_or_path: readFileSync(join(wasmDir, "openkeri_bg.wasm")) });
const version = readFileSync(join(wasmDir, "VERSION"), "utf8").trim();

const print = process.argv.includes("--print");
const dir = join(site, "samples", "browser");
let failed = 0;
let steps = 0;
for (const name of readdirSync(dir).filter((n) => n.endsWith(".json")).sort()) {
  const sample = JSON.parse(readFileSync(join(dir, name), "utf8"));
  const answers = {};
  for (const step of sample.steps) {
    steps += 1;
    const args = resolve(step.arguments, answers);
    const answer = JSON.parse(call(step.operation, JSON.stringify(args)));
    answers[step.id] = answer;
    if (print) console.log(`${name} ${step.id}: ${JSON.stringify(answer, null, 2)}`);
    const wrong = failures({ ...step, expect: { ok: true, ...step.expect } }, answer, answers);
    for (const line of wrong) console.error(`${name}: ${line}`);
    failed += wrong.length;
  }
}
if (failed) {
  console.error(`run-browser-samples: ${failed} expectation(s) failed against openkeri ${version}`);
  process.exit(1);
}
console.log(`run-browser-samples: ${steps} steps hold against openkeri ${version}`);
