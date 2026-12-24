#!/usr/bin/env python3
"""Hold every lock file to DEPENDENCIES.md.

Each crate in each lock file of this repository needs a row in one of the
tables of DEPENDENCIES.md, and each row needs a crate that a lock file holds.
A row names a crate and its version line: the part of the version that a
compatible update keeps (`1`, `0.14`, `0.0.6`). So `cargo update` passes, and a
new crate, or a new version line of a known one, fails until its row is there.

Usage: python3 tools/check-dependencies.py
It needs Python 3.11 or later and nothing else.
"""

import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parents[1]


def line(version: str) -> str:
    major, minor, patch = re.split(r"[-+]", version)[0].split(".")[:3]
    if major != "0":
        return major
    return f"0.{minor}" if minor != "0" else f"0.0.{patch}"


def locked() -> dict[tuple[str, str], set[str]]:
    listed = subprocess.run(
        ["git", "ls-files", "Cargo.lock", "**/Cargo.lock"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout.split()
    if not listed:
        sys.exit("no lock file found")
    crates: dict[tuple[str, str], set[str]] = {}
    for name in listed:
        for package in tomllib.loads((ROOT / name).read_text())["package"]:
            # A package without a source is one of this repository's own crates.
            if "source" in package:
                key = (package["name"], line(package["version"]))
                crates.setdefault(key, set()).add(name)
    return crates


def reviewed() -> set[tuple[str, str]]:
    text = (ROOT / "DEPENDENCIES.md").read_text()
    return set(re.findall(r"^\| `([\w-]+)` \| ([\d.]+) \|", text, re.MULTILINE))


def main() -> int:
    crates, rows = locked(), reviewed()
    for key in sorted(crates.keys() - rows):
        print(f"no row in DEPENDENCIES.md: {key[0]} {key[1]} ({', '.join(sorted(crates[key]))})")
    for key in sorted(rows - crates.keys()):
        print(f"row for a crate that no lock file holds: {key[0]} {key[1]}")
    if crates.keys() != rows:
        return 1
    print(f"{len(crates)} dependencies, each with its row")
    return 0


if __name__ == "__main__":
    sys.exit(main())
