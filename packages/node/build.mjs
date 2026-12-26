// Builds the WebAssembly of openkeri-json into pkg/. It needs Rust with the wasm32-unknown-unknown target, and
// wasm-pack 0.13.1.
import { execFileSync } from "node:child_process";
import { copyFileSync, rmSync } from "node:fs";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const root = fileURLToPath(new URL("../../", import.meta.url));
execFileSync(
  "wasm-pack",
  // prettier-ignore
  ["build", `${root}openkeri-json`, "--release", "--no-pack", "--target", "web", "--out-dir", `${here}pkg`,
    "--out-name", "openkeri", "--", "--locked", "--features", "wasm"],
  { stdio: "inherit" },
);
// wasm-pack tells git to ignore the directory, and npm would read that too.
rmSync(`${here}pkg/.gitignore`, { force: true });
copyFileSync(`${root}LICENSE`, `${here}LICENSE`);
