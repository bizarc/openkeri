// Test plan item 6.1 in Node: the crate's WebAssembly and Node's WebCrypto over every vector.
//
// Usage: node tools/same-keys/node.mjs [wasm-pack --target web output dir]
// The directory defaults to target/same-keys/web.

import { readFile } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";
import { check } from "./check.mjs";
import { report } from "./report.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const out = path.resolve(process.argv[2] ?? path.join(root, "target/same-keys/web"));
const vectors = JSON.parse(await readFile(path.join(root, "tests/data/same-keys/vectors.json"), "utf8"));

const wasm = await import(pathToFileURL(path.join(out, "openkeri.js")).href);
await wasm.default({ module_or_path: await readFile(path.join(out, "openkeri_bg.wasm")) });

const started = Date.now();
const result = await check(vectors, { call: wasm.call, subtle: globalThis.crypto.subtle });
result.engine = `Node ${process.versions.node} (V8 ${process.versions.v8}, OpenSSL ${process.versions.openssl})`;
result.seconds = (Date.now() - started) / 1000;
process.exitCode = report(result) ? 0 : 1;
