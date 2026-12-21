// Test plan item 6.1 in browsers: page.html, served from 127.0.0.1, runs the checks in each
// engine named, through the crate's WebAssembly and the engine's WebCrypto.
//
// Usage: node tools/same-keys/browsers.mjs [chromium] [firefox] [webkit] [safari]
// chromium, firefox and webkit are Playwright's builds, pinned by package-lock.json. safari is
// the Safari app on macOS, driven by its safaridriver over WebDriver; it needs
// `sudo safaridriver --enable` once. WASM_DIR names the wasm-pack `--target web` output
// (default target/same-keys/web). Each engine has ten minutes.

import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { report } from "./report.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "../..");
const wasmDir = path.resolve(process.env.WASM_DIR ?? path.join(root, "target/same-keys/web"));
const LIMIT = 10 * 60 * 1000;

const files = {
  "/": [path.join(here, "page.html"), "text/html; charset=utf-8"],
  "/check.mjs": [path.join(here, "check.mjs"), "text/javascript"],
  "/vectors.json": [path.join(root, "tests/data/same-keys/vectors.json"), "application/json"],
  "/wasm/openkeri.js": [path.join(wasmDir, "openkeri.js"), "text/javascript"],
  "/wasm/openkeri_bg.wasm": [path.join(wasmDir, "openkeri_bg.wasm"), "application/wasm"],
};

const server = createServer(async (request, response) => {
  const file = files[new URL(request.url, "http://x").pathname];
  if (!file) {
    response.writeHead(404).end();
    return;
  }
  response.writeHead(200, { "content-type": file[1], "cache-control": "no-store" });
  response.end(await readFile(file[0]));
});
await new Promise((done) => server.listen(0, "127.0.0.1", done));
const url = `http://127.0.0.1:${server.address().port}/`;

async function playwright(name) {
  const engines = await import("playwright");
  const browser = await engines[name].launch();
  try {
    const page = await browser.newPage();
    page.on("console", (m) => m.type() === "error" && console.log(`  ${name} console: ${m.text()}`));
    await page.goto(url);
    await page.waitForFunction(() => window.sameKeys !== undefined, null, { timeout: LIMIT, polling: 500 });
    const result = await page.evaluate(() => window.sameKeys);
    result.browser = `${name} ${browser.version()}`;
    return result;
  } finally {
    await browser.close();
  }
}

// The Safari app through safaridriver, over the WebDriver protocol with no client library.
async function safari() {
  const port = 4000 + Math.floor(Math.random() * 1000);
  const driver = spawn("safaridriver", ["--port", String(port)], { stdio: "inherit" });
  const base = `http://127.0.0.1:${port}`;
  const send = async (method, route, body) => {
    const answer = await fetch(base + route, {
      method,
      headers: { "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const json = await answer.json();
    if (!answer.ok) throw new Error(`safaridriver ${method} ${route}: ${JSON.stringify(json)}`);
    return json.value;
  };
  try {
    let session;
    for (let i = 0; !session; i++) {
      try {
        session = await send("POST", "/session", { capabilities: { alwaysMatch: { browserName: "safari" } } });
      } catch (e) {
        if (i >= 20) throw e;
        await new Promise((done) => setTimeout(done, 500));
      }
    }
    const at = `/session/${session.sessionId}`;
    try {
      await send("POST", `${at}/url`, { url });
      const until = Date.now() + LIMIT;
      for (;;) {
        const text = await send("POST", `${at}/execute/sync`, {
          script: "return window.sameKeys === undefined ? null : JSON.stringify(window.sameKeys);",
          args: [],
        });
        if (text) {
          const result = JSON.parse(text);
          result.browser = `Safari ${session.capabilities.browserVersion} (${session.capabilities.platformName})`;
          return result;
        }
        if (Date.now() > until) throw new Error("Safari did not finish in ten minutes");
        await new Promise((done) => setTimeout(done, 1000));
      }
    } finally {
      await send("DELETE", at).catch(() => {});
    }
  } finally {
    driver.kill();
  }
}

const names = process.argv.slice(2);
let held = names.length > 0;
for (const name of names) {
  let result;
  try {
    result = name === "safari" ? await safari() : await playwright(name);
  } catch (e) {
    result = { error: String(e?.stack ?? e) };
  }
  if (result.error) {
    console.log(`${name}: ${result.error}`);
    held = false;
    continue;
  }
  result.engine = `${result.browser}: ${result.engine}`;
  held = report(result) && held;
}
server.close();
process.exitCode = held ? 0 : 1;
