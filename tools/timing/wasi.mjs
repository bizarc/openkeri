// Runs the timing tool, built for wasm32-wasip1, in the engine of Node and Chromium.
//   node tools/timing/wasi.mjs openkeri-timing.wasm [the tool's arguments]
import { readFile } from "node:fs/promises";
import { WASI } from "node:wasi";

const [program, ...rest] = process.argv.slice(2);
const wasi = new WASI({ version: "preview1", args: ["openkeri-timing", ...rest], returnOnExit: true });
const { instance } = await WebAssembly.instantiate(await readFile(program), wasi.getImportObject());
process.exitCode = wasi.start(instance);
