// The first call from JavaScript, in Node. The directory `web/` is what the
// release archive unpacks to; pass another place as the first argument.
import { readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const web = resolve(process.argv[2] ?? "web");
const { default: init, call } = await import(pathToFileURL(join(web, "openkeri.js")).href);
await init({ module_or_path: await readFile(join(web, "openkeri_bg.wasm")) });

const answer = JSON.parse(call("said", JSON.stringify({ data: { d: "", note: "the first call" } })));
console.log(answer.said);
