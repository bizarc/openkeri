#!/usr/bin/env python3
"""Gather again the facts that DEPENDENCIES.md gives of each crate.

For each row it reads the owners, the last release and the downloads from the
crates.io API, and counts `unsafe` and finds build scripts and macros in the
source of the locked version. It prints each row whose facts are not the ones
written there. With --write it puts them in the file, and touches nothing
else: the other columns, and every decision, are written by a person.

Usage: python3 tools/dependency-facts.py [--write] [--cache FOLDER] [crate ...]

crates.io allows one request a second, so all of the crates take some minutes.
What it answered is kept in the folder of --cache, and is not asked for again.
Downloads change each day: they are reported only where they moved by half.
It needs Python 3.11 or later, cargo and curl.
"""

import argparse
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
API = "https://crates.io/api/v1/crates/"
# Accounts on crates.io that stand for an organization.
KNOWN = {
    "rust-lang-owner": "the Rust project",
    "wasmtime-publish": "Bytecode Alliance",
    "kennykerr": "kennykerr (Microsoft)",
}
ROW = re.compile(r"^\| `([\w-]+)` \| ([\d.]+) \|")
# The places of the facts in a row.
OWNERS, LAST, DOWNLOADS, UNSAFE, BUILDS = 4, 5, 6, 7, 8

spec = importlib.util.spec_from_file_location("check", ROOT / "tools/check-dependencies.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


def sources() -> dict[tuple[str, str], dict]:
    """The package of each crate and version line, the one of the main lock file first."""
    locks = subprocess.run(
        ["git", "ls-files", "Cargo.lock", "**/Cargo.lock"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout.split()
    found: dict[tuple[str, str], dict] = {}
    for lock in sorted(locks, key=len):
        manifest = (ROOT / lock).with_name("Cargo.toml")
        listed = subprocess.run(
            ["cargo", "metadata", "--locked", "--all-features", "--format-version", "1",
             "--manifest-path", str(manifest)],
            check=True, stdout=subprocess.PIPE, text=True,
        ).stdout
        for package in json.loads(listed)["packages"]:
            if package["source"]:
                key = (package["name"], check.line(package["version"]))
                found.setdefault(key, package)
    return found


def ask(name: str, cache: pathlib.Path) -> dict:
    kept = cache / f"{name}.json"
    if not kept.exists():
        answer = {}
        for label, url in [("crate", API + name), ("owners", f"{API}{name}/owners")]:
            time.sleep(1)
            text = subprocess.run(
                ["curl", "-sSf", "-m", "30", "--retry", "3", "-A", "dependency-facts-script/1.0", url],
                check=True, stdout=subprocess.PIPE, text=True,
            ).stdout
            answer[label] = json.loads(text)
        kept.write_text(json.dumps(answer))
    return json.loads(kept.read_text())


def owners(answer: dict) -> str:
    listed = answer["owners"]["users"]
    teams = [o["login"].split(":", 1)[1] for o in listed if o["kind"] == "team"]
    if teams:
        named = [t.replace("rustcrypto:", "RustCrypto/").replace(":", "/") for t in teams]
        return "team " + ", ".join(named[:2])
    people = [o["login"] for o in listed]
    names = [KNOWN.get(p, p) for p in people]
    more = f" and {len(names) - 3} more" if len(names) > 3 else ""
    alone = len(people) == 1 and people[0] not in KNOWN
    return ("one person: " if alone else "") + ", ".join(names[:3]) + more


def unsafe(package: dict) -> str:
    count = 0
    forbidden = False
    for path in (pathlib.Path(package["manifest_path"]).parent / "src").rglob("*.rs"):
        text = path.read_text(errors="ignore")
        forbidden |= bool(re.search(r"#!\[forbid\([^)]*unsafe_code", text))
        text = re.sub(r"//[^\n]*", "", text)
        text = re.sub(r'"(\\.|[^"\\])*"', '""', text)
        count += len(re.findall(r"\bunsafe\s*(\{|fn|impl|trait|extern)", text))
    return "forbidden" if forbidden else str(count or "none")


def builds(package: dict) -> str:
    kinds = {kind for target in package["targets"] for kind in target["kind"]}
    named = [("custom-build", "build script"), ("proc-macro", "macro")]
    return " and ".join(word for kind, word in named if kind in kinds)


def millions(count: int) -> str:
    return f"{count / 1e6:.1f} M" if count < 1e8 else f"{count / 1e6:.0f} M"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--cache", type=pathlib.Path)
    parser.add_argument("crates", nargs="*")
    wanted = parser.parse_args()
    cache = wanted.cache or pathlib.Path(tempfile.mkdtemp(prefix="crates-io-"))
    cache.mkdir(parents=True, exist_ok=True)
    print(f"answers of crates.io are kept in {cache}", file=sys.stderr)

    packages = sources()
    page = ROOT / "DEPENDENCIES.md"
    lines = page.read_text().split("\n")
    read = differ = 0
    for at, text in enumerate(lines):
        row = ROW.match(text)
        if not row or (wanted.crates and row[1] not in wanted.crates):
            continue
        package = packages.get((row[1], row[2]))
        if package is None:
            print(f"{row[1]} {row[2]}: no lock file holds it")
            differ += 1
            continue
        answer = ask(row[1], cache)
        live = [v["created_at"] for v in answer["crate"]["versions"] if not v["yanked"]]
        recent = answer["crate"]["crate"]["recent_downloads"]
        cells = [cell.strip() for cell in text.split("|")]
        # What stands behind the owners in brackets, such as "(fork of ...)", was written by a
        # person, and stays.
        remark = re.search(r" \(fork of [^)]*\)$", cells[OWNERS])
        facts = {
            OWNERS: owners(answer) + (remark[0] if remark else ""),
            LAST: max(live)[:10] if live else "all yanked",
            DOWNLOADS: millions(recent),
            UNSAFE: unsafe(package),
            BUILDS: builds(package),
        }
        read += 1
        before = float(cells[DOWNLOADS].split()[0]) * 1e6
        changed = {
            place: fact for place, fact in facts.items()
            if fact != cells[place]
            and (place != DOWNLOADS or not before / 2 <= recent <= before * 1.5)
        }
        for place, fact in changed.items():
            print(f"{row[1]} {row[2]}: {cells[place] or 'nothing'} -> {fact or 'nothing'}")
        differ += bool(changed)
        if wanted.write:
            for place, fact in facts.items():
                cells[place] = fact
            lines[at] = " | ".join(cells).strip()
    if wanted.write:
        page.write_text("\n".join(lines))
    print(f"{read} crates read, {differ} with facts that are not the ones written")
    return 1 if differ and not wanted.write else 0


if __name__ == "__main__":
    sys.exit(main())
