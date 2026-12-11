// The commands the home page and chapter 1 show for the WebAssembly build.
// scripts/check-install.mjs runs exactly these lines in CI.
import { OPENKERI_VERSION } from "../scripts/openkeri-version.mjs";

export function wasmInstallLines(version = OPENKERI_VERSION) {
  const base = `https://github.com/bizarc/openkeri/releases/download/v${version}`;
  return [
    `curl -fsSLO ${base}/openkeri-wasm-${version}.tar.gz`,
    `curl -fsSLO ${base}/SHA256SUMS.txt`,
    `grep openkeri-wasm-${version}.tar.gz SHA256SUMS.txt | shasum -a 256 -c`,
    `tar xzf openkeri-wasm-${version}.tar.gz`,
  ];
}

/** The Rust lines: the released crate, and the JSON crate the samples use beside it. */
export const RUST_INSTALL_LINES = ["cargo add openkeri", "cargo add serde_json"];

/** The lines of chapter 1 that make a project for the first call. */
export const RUST_PROJECT_LINES = ["cargo new first-call", "cd first-call", ...RUST_INSTALL_LINES];
