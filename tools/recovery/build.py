#!/usr/bin/env python3
"""Builds the recovery page: one HTML file that holds the crate's WebAssembly.

The input is a build of the crate by wasm-pack for `--target no-modules`,
which defines a global `wasm_bindgen`. The page inlines that script and the
WebAssembly in Base64, so it opens from a file with no server and no
network.

Usage:
  python3 tools/recovery/build.py <wasm-pack out dir> <version> <output.html>
"""

import base64
import pathlib
import sys


def main() -> None:
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    out_dir, version, target = pathlib.Path(sys.argv[1]), sys.argv[2], pathlib.Path(sys.argv[3])
    page = (pathlib.Path(__file__).parent / "recovery.html").read_text(encoding="utf-8")
    glue = (out_dir / "openkeri.js").read_text(encoding="utf-8")
    wasm = base64.b64encode((out_dir / "openkeri_bg.wasm").read_bytes()).decode("ascii")
    if "</script" in glue.lower() or "WASM_BASE64" in glue:
        sys.exit("the glue script holds '</script' or the marker WASM_BASE64, and cannot be inlined")
    for marker in ("/*GLUE*/", "WASM_BASE64", "VERSION"):
        if page.count(marker) != 1:
            sys.exit(f"the page holds the marker {marker} {page.count(marker)} times, not once")
    # The version first and the WebAssembly last, so no marker is looked for in what replaced another.
    page = page.replace("VERSION", version).replace("/*GLUE*/", glue).replace("WASM_BASE64", wasm)
    target.write_text(page, encoding="utf-8")
    print(f"{target}: {len(page)} bytes")


if __name__ == "__main__":
    main()
