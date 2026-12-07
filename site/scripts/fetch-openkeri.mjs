#!/usr/bin/env node
// Fetches openkeri compiled to WebAssembly at the pinned release (never
// committed) and checks the archive against the release's SHA256SUMS.txt.
// The pages load it from public/openkeri/, and the browser samples run
// against the same files in Node. The repository is public, so a build
// machine downloads over HTTPS with no credentials.
//
//   node scripts/fetch-openkeri.mjs
//
// To move to a new release, change scripts/openkeri-version.mjs.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { OPENKERI_VERSION as VERSION } from "./openkeri-version.mjs";

const RELEASES = "bizarc/openkeri";
const out = join(resolve(import.meta.dirname, ".."), "public", "openkeri");
const stamp = join(out, "VERSION");

if (existsSync(stamp) && readFileSync(stamp, "utf8").trim() === VERSION) {
  console.log(`fetch-openkeri: openkeri ${VERSION} already in public/openkeri/`);
  process.exit(0);
}

const asset = `openkeri-wasm-${VERSION}.tar.gz`;
const tmp = mkdtempSync(join(tmpdir(), "openkeri-"));
try {
  for (const name of [asset, "SHA256SUMS.txt"]) {
    const url = `https://github.com/${RELEASES}/releases/download/v${VERSION}/${name}`;
    const res = await fetch(url);
    if (!res.ok) {
      throw new Error(`fetch-openkeri: ${name} at v${VERSION}: ${res.status} ${res.statusText}`);
    }
    writeFileSync(join(tmp, name), Buffer.from(await res.arrayBuffer()));
  }
  const expected = readFileSync(join(tmp, "SHA256SUMS.txt"), "utf8")
    .split("\n")
    .map((line) => line.trim().split(/\s+/))
    .find(([, file]) => file === asset)?.[0];
  if (!expected) throw new Error(`fetch-openkeri: SHA256SUMS.txt names no ${asset}`);
  const actual = createHash("sha256").update(readFileSync(join(tmp, asset))).digest("hex");
  if (actual !== expected) {
    throw new Error(`fetch-openkeri: ${asset} is ${actual}, SHA256SUMS.txt says ${expected}`);
  }
  execFileSync("tar", ["xzf", join(tmp, asset), "-C", tmp]);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  cpSync(join(tmp, "web"), out, { recursive: true });
  writeFileSync(stamp, `${VERSION}\n`);
  console.log(`fetch-openkeri: openkeri ${VERSION} in public/openkeri/ (sha256 ${actual})`);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}
