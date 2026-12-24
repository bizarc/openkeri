#!/usr/bin/env python3
"""Hold what memcheck reports on each case of `secret-paths` to `allowed.toml`.

Each report is a branch, or a place in memory, that depends on a secret. It is
allowed only where `allowed.toml` names its source line, with the reason. The
first two cases are controls that must be reported, and the third must not be.

Usage, on Linux with Valgrind:
  CARGO_PROFILE_RELEASE_DEBUG=line-tables-only CARGO_PROFILE_RELEASE_STRIP=false \\
    cargo build --release --locked -p openkeri-timing --bin secret-paths
  python3 tools/timing/paths.py target/release/secret-paths
"""

import concurrent.futures
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib
import xml.etree.ElementTree as ET

HERE = pathlib.Path(__file__).resolve().parent
SYSROOT = subprocess.run(["rustc", "--print", "sysroot"], check=True, capture_output=True, text=True)
LIBRARY = SYSROOT.stdout.strip() + "/lib/rustlib/src/rust/library"
SORTS = ("always the same way", "the result is public", "by design")
KINDS = {"UninitCondition": "branch", "UninitValue": "address"}


def source(frame: ET.Element) -> tuple[str, str] | None:
    """The file, from the crate's name on, and the text of the line."""
    if at := frame.findtext("dir"):
        frame.find("dir").text = re.sub(r"^/rustc/[^/]+/library", LIBRARY, at)
    folder, name, line = (frame.findtext(k) for k in ("dir", "file", "line"))
    if not name or not line:
        return None
    path = pathlib.Path(name) if name.startswith("/") else pathlib.Path(folder or "") / name
    try:
        text = path.read_text().splitlines()[int(line) - 1].strip()
    except (OSError, IndexError):
        text = "?"
    short = re.sub(r"^.*/registry/src/[^/]+/", "", str(path))
    short = re.sub(r"^.*/library/", "std/", short)
    short = re.sub(r"^" + re.escape(str(HERE.parents[1])) + "/", "", short)
    return short, text


def run(program: str, case: str) -> list[tuple[str, list[tuple[str, str]]]]:
    with tempfile.NamedTemporaryFile(suffix=".xml") as out:
        done = subprocess.run(
            ["valgrind", "--quiet", "--error-limit=no", "--num-callers=40", "--xml=yes",
             f"--xml-file={out.name}", program, case],
            capture_output=True, text=True,
        )
        if done.returncode:
            sys.exit(f"{case}: exit {done.returncode}\n{done.stderr}")
        tree = ET.parse(out.name)
    found = []
    for error in tree.iter("error"):
        kind = error.findtext("kind")
        if kind not in KINDS:
            sys.exit(f"{case}: memcheck reported {kind}, which is not about a secret's path")
        frames = [source(f) for f in error.find("stack").iter("frame")]
        found.append((KINDS[kind], [f for f in frames if f]))
    return found


def main() -> int:
    program = sys.argv[1]
    cases = subprocess.run([program, "--list"], check=True, capture_output=True, text=True)
    cases = cases.stdout.splitlines()
    allowed = tomllib.loads((HERE / "allowed.toml").read_text()).get("allow", [])
    used: set[int] = set()
    failed = False
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        results = list(pool.map(lambda c: run(program, c), cases))
    print(f"| operation | reported | {' | '.join(SORTS)} | |\n|---|---|---|---|---|---|")
    refused = []
    for at, (case, found) in enumerate(zip(cases, results)):
        good = dict.fromkeys(SORTS, 0)
        for kind, frames in found:
            # The innermost line of a crate, and where there is none, of the standard library.
            place = next((f for f in frames if not f[0].startswith("std/")), None)
            match = next(
                (i for i, a in enumerate(allowed)
                 if place == (a["file"], a["line"]) and kind == a.get("kind", "branch")
                 and case.startswith(a.get("case", ""))), None)
            if at < 3 or match is None:
                if at >= 3:
                    refused.append((case, kind, place, frames[:6]))
                continue
            used.add(match)
            good[allowed[match]["sort"]] += 1
        right = bool(found) if at < 2 else sum(good.values()) == len(found)
        failed |= not right
        word = ("found" if at < 2 else "holds") if right else "FAILS"
        counts = " | ".join(str(n) for n in good.values())
        print(f"| {case} | {len(found)} | {counts} | {word} |")
    for case, kind, place, frames in refused:
        print(f"\n{case}: {kind}\n  at {place}")
        for file, line in frames:
            print(f"    {file}: {line}")
    for i in set(range(len(allowed))) - used:
        print(f"\nnot met on this machine: {allowed[i]['file']}: {allowed[i]['line']}")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
