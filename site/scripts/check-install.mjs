#!/usr/bin/env node
// Runs the install lines that the site shows (lib/install.mjs), each set in
// an empty directory, so the commands a reader copies are the commands CI ran.
// WebAssembly: download, check and unpack the release, then run
// samples/browser/first-call.mjs against what was unpacked. Rust: make the
// project of chapter 1 with the published crate, put the chapter's sample in
// it, and hold its output to the sample's expected output.
import { execFileSync, execSync } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { RUST_PROJECT_LINES, wasmInstallLines } from "../lib/install.mjs";

const dir = mkdtempSync(join(tmpdir(), "openkeri-install-"));
try {
  for (const line of wasmInstallLines()) {
    console.log(`$ ${line}`);
    execSync(line, { cwd: dir, stdio: "inherit" });
  }
  for (const file of ["web/openkeri.js", "web/openkeri_bg.wasm", "LICENSE"]) {
    if (!existsSync(join(dir, file))) throw new Error(`check-install: the archive holds no ${file}`);
  }
  const sample = resolve(import.meta.dirname, "..", "samples", "browser", "first-call.mjs");
  console.log("$ node first-call.mjs");
  execFileSync("node", [sample, join(dir, "web")], { stdio: "inherit" });

  for (const line of RUST_PROJECT_LINES) console.log(`$ ${line}`);
  execSync(RUST_PROJECT_LINES.join(" && "), { cwd: dir, stdio: "inherit" });
  const rust = resolve(import.meta.dirname, "..", "samples", "rust");
  copyFileSync(join(rust, "examples", "ch01_first_call.rs"), join(dir, "first-call", "src", "main.rs"));
  console.log("$ cargo run");
  const printed = execFileSync("cargo", ["run", "--quiet"], { cwd: join(dir, "first-call"), encoding: "utf8" });
  process.stdout.write(printed);
  if (printed !== readFileSync(join(rust, "expected", "ch01_first_call.txt"), "utf8")) {
    throw new Error("check-install: the first call against the published crate does not print what chapter 1 shows");
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
