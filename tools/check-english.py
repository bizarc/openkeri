#!/usr/bin/env python3
"""The controlled English gate of openkeri.

The site and the repository's own documents are written in a controlled
English: US spelling, no contractions, no marketing words, no idiom, no
personified software, and the license named exactly. `tools/english/README.md`
states the rules. This program holds the part of them that a machine can
check, with the word lists and the file list of `tools/english/terms.toml`.

What is deliberately not here: voice, tense and whether a sentence says
something. Those are judgment, and a gate that flags judgment gets turned off.

TWO MODES. A gate rule fails the check. A review rule is reported with
`--report` and never fails. A rule starts in review and moves to gate once
its findings are worked through.

WHAT IS READ. Prose only. In Markdown and MDX: not fenced code, not inline
code, not a component tag, and of the front matter only the title and the
description. In a browser sample (JSON): each `title` and `note`. In a Rust
file: the module documentation at its head (`//!`), which the site renders.

THE WAIVER. A line that ends with a comment `ce-allow: <rule id> <reason>`
is not held to that one rule. The comment is `<!-- ... -->` in Markdown,
`{/* ... */}` in MDX. A rule id the register does not have is itself a
failure, since a misspelled waiver would waive nothing and say nothing.

Usage:
  python3 tools/check-english.py             gate: fails on a gate finding
  python3 tools/check-english.py --report    every finding, gate and review
  python3 tools/check-english.py --selftest  the rules against pinned cases
"""

from __future__ import annotations

import glob
import json
import pathlib
import re
import sys
import tomllib
from dataclasses import dataclass

ROOT = pathlib.Path(__file__).resolve().parents[1]
REGISTER = ROOT / "tools" / "english" / "terms.toml"
GATE, REVIEW = "gate", "review"

# A sentence past this many words is reported for review (rule S2). The
# standard asks for 25; between 25 and 35 a sentence is usually one thought
# with a qualifier, and a report on each would be noise.
LONG_SENTENCE = 35


@dataclass(frozen=True)
class Rule:
    id: str
    mode: str
    why: str
    pattern: re.Pattern[str]


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: Rule
    text: str


def words(terms) -> str:
    ordered = sorted(terms, key=len, reverse=True)
    return r"(?<![\w-])(?:" + "|".join(re.escape(t) for t in ordered) + r")(?![\w-])"


def rules(register: dict) -> list[Rule]:
    """Every rule: the ones this file states, then the lists of the register."""
    out = [
        Rule(
            "W1",
            GATE,
            "uses a spelling that is not US English (terms.toml [spelling.map])",
            re.compile(words(register["spelling"]["map"]), re.I),
        ),
        Rule(
            "V6",
            GATE,
            "uses a contraction; write the words out",
            re.compile(
                r"\b\w+n[’']t\b"
                r"|\b(?:it|that|there|here|what|let|who|they)[’']s\b"
                r"|\b\w+[’'](?:re|ve|ll)\b"
                r"|\b(?:I|you|we|they|he|she)[’']d\b",
                re.I,
            ),
        ),
        Rule("X3", GATE, "holds a non-breaking hyphen (U+2011); use a plain hyphen", re.compile("‑")),
        Rule(
            "X4",
            GATE,
            "holds an em dash or a spaced en dash; use a comma, a colon or two sentences",
            re.compile("—|\\s–\\s"),
        ),
    ]
    for entry in register.get("rule", []):
        mode = entry.get("mode", GATE)
        if mode not in (GATE, REVIEW):
            raise SystemExit(f"check-english: rule {entry['id']} has mode {mode!r}")
        if "terms" in entry:
            pattern = re.compile(words(entry["terms"]), re.I)
        elif "subjects" in entry and "verbs" in entry:
            subjects = "|".join(re.escape(s) for s in entry["subjects"])
            verbs = "|".join(re.escape(v) for v in sorted(entry["verbs"], key=len, reverse=True))
            lead = r"(?:the|a|an|every|each|no|this|that|these|those|its|their|our|your)"
            rel = r"(?:that|which|who)"
            guard = ""
            if entry.get("not_before"):
                guard = r"(?!\s+(?:" + "|".join(map(re.escape, entry["not_before"])) + r")\b)"
            pattern = re.compile(
                rf"\b(?:{lead}\s+(?:{subjects})s?\s+(?:{rel}\s+)?"
                rf"|(?:{subjects})s?\s+{rel}\s+)(?:{verbs})\b{guard}",
                re.I,
            )
        else:
            raise SystemExit(f"check-english: rule {entry['id']} has neither terms nor subjects and verbs")
        out.append(Rule(entry["id"], mode, entry["why"], pattern))
    return out


S2 = Rule("S2", REVIEW, f"is a sentence of more than {LONG_SENTENCE} words", re.compile("$^"))

WAIVER = re.compile(r"(?:<!--|\{/\*)\s*ce-allow:\s*(\S+)\s+\S.*?(?:-->|\*/\})\s*$")
INLINE_CODE = re.compile(r"`[^`\n]*`")
LINK_TARGET = re.compile(r"\]\([^)]*\)")
TAG = re.compile(r"</?[A-Za-z][^>]*>")
URL = re.compile(r"https?://\S+")


def prose(line: str) -> str:
    """A line with what is not prose taken out: code, link targets, tags, addresses."""
    line = INLINE_CODE.sub(" ", line)
    line = LINK_TARGET.sub("]", line)
    line = TAG.sub(" ", line)
    return URL.sub(" ", line)


def markdown_lines(text: str) -> list[tuple[int, str]]:
    """The prose lines of a Markdown or MDX file, each with its line number."""
    out = []
    lines = text.split("\n")
    i = 0
    if lines and lines[0].strip() == "---":
        i = 1
        while i < len(lines) and lines[i].strip() != "---":
            if re.match(r"(title|description):", lines[i]):
                out.append((i + 1, lines[i].split(":", 1)[1]))
            i += 1
        i += 1
    fenced = False
    for n in range(i, len(lines)):
        if lines[n].lstrip().startswith("```"):
            fenced = not fenced
            continue
        if not fenced:
            out.append((n + 1, lines[n]))
    return out


def rust_lines(text: str) -> list[tuple[int, str]]:
    """The module documentation at the head of a Rust file."""
    out = []
    for n, line in enumerate(text.split("\n")):
        if not line.startswith("//!"):
            break
        out.append((n + 1, line[3:]))
    return out


def json_lines(text: str) -> list[tuple[int, str]]:
    """The titles and notes of a browser sample, each at the line that holds it."""
    out = []
    for n, line in enumerate(text.split("\n")):
        match = re.match(r'\s*"(?:title|note)":\s*(".*"),?\s*$', line)
        if match:
            out.append((n + 1, json.loads(match.group(1))))
    return out


def read(path: pathlib.Path) -> list[tuple[int, str]]:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".rs":
        return rust_lines(text)
    if path.suffix == ".json":
        return json_lines(text)
    return markdown_lines(text)


def long_sentences(lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Sentences past the limit, in running text: not in a table, a list of links or a heading."""
    out = []
    for n, line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith(("|", "#", "<", "import ")):
            continue
        for sentence in re.split(r"(?<=[.?!])\s+", prose(stripped)):
            if len(re.findall(r"[A-Za-z0-9'’-]+", sentence)) > LONG_SENTENCE:
                out.append((n, sentence))
    return out


def check_lines(label: str, lines, all_rules, exempt, ids) -> list[Finding]:
    found = []
    for n, line in lines:
        waived = set()
        waiver = WAIVER.search(line)
        if waiver:
            if waiver.group(1) not in ids:
                found.append(Finding(label, n, Rule("ce-allow", GATE, f"waives a rule the register does not have: {waiver.group(1)}", S2.pattern), line.strip()))
            waived.add(waiver.group(1))
            line = line[: waiver.start()]
        text = prose(line)
        for rule in all_rules:
            if rule.id in exempt or rule.id in waived:
                continue
            match = rule.pattern.search(text)
            if match:
                found.append(Finding(label, n, rule, match.group(0)))
    if "S2" not in exempt:
        for n, sentence in long_sentences(lines):
            found.append(Finding(label, n, S2, sentence[:70] + "..."))
    return found


def run(report: bool) -> int:
    register = tomllib.loads(REGISTER.read_text(encoding="utf-8"))
    all_rules = rules(register)
    ids = {r.id for r in all_rules} | {"S2"}
    findings: list[Finding] = []
    seen: dict[str, str] = {}
    files = 0
    for scope in register["scope"]:
        unknown = set(scope.get("exempt", [])) - ids
        if unknown:
            raise SystemExit(f"check-english: scope {scope['name']} exempts unknown rules: {sorted(unknown)}")
        for pattern in scope["globs"]:
            matched = sorted(glob.glob(str(ROOT / pattern), recursive=True))
            if not matched:
                raise SystemExit(f"check-english: the glob '{pattern}' of scope {scope['name']} matches no file")
            for name in matched:
                label = str(pathlib.Path(name).relative_to(ROOT))
                if label in seen:
                    raise SystemExit(f"check-english: {label} is in two scopes: {seen[label]} and {scope['name']}")
                seen[label] = scope["name"]
                files += 1
                findings += check_lines(label, read(pathlib.Path(name)), all_rules, set(scope.get("exempt", [])), ids)

    gated = [f for f in findings if f.rule.mode == GATE]
    reviewed = [f for f in findings if f.rule.mode == REVIEW]
    for f in gated:
        print(f"{f.path}:{f.line}: {f.rule.id} {f.rule.why}: \"{f.text}\"")
    if report:
        for f in reviewed:
            print(f"{f.path}:{f.line}: review {f.rule.id} {f.rule.why}: \"{f.text}\"")
    tail = f"{files} files, {len(gated)} gate finding(s), {len(reviewed)} for review"
    if gated:
        print(f"check-english: FAILED. {tail}", file=sys.stderr)
        return 1
    print(f"check-english: the prose holds. {tail}" + ("" if report else " (--report lists them)"))
    return 0


# Each rule against a line it must find and a line it must leave alone.
CASES = [
    ("W1", "The behaviour of a log.", "The behavior of a log."),
    ("V6", "It doesn't verify.", "It does not verify."),
    ("V6", "That's the key state.", "The identifier's log holds it."),
    ("X3", "a non‑breaking hyphen", "a non-breaking hyphen"),
    ("X4", "The log — signed — holds it.", "The log, signed, holds it."),
    ("W2", "the whole estate of logs", "the logs a verifier holds"),
    ("W6", "a seamless and blazing verifier", "a verifier with no keys"),
    ("L1", "openkeri is open source", "openkeri is licensed Apache-2.0"),
    ("C6", "The log knows its keys.", "The log holds its keys."),
    ("C6", "Each code tells the reader how far to read.", "Each code gives the length to read."),
    ("C6", "The page says what each module holds.", "The page lists what each module holds."),
    ("C6", "The signature carries the index of its key.", "The signature has the index of its key."),
    ("C7", "The crate validates what a caller hands it.", "The crate validates what a caller gives it."),
    ("C7", "Under the hood, the stream is text.", "The stream is text."),
    ("C7", "Nobody assigns the identifier.", "No authority assigns the identifier."),
    ("N8", "It is faster than a registry.", "It needs no registry."),
    ("N9", "The crate does not yet send messages.", "The crate opens no connection."),
]


def selftest() -> int:
    register = tomllib.loads(REGISTER.read_text(encoding="utf-8"))
    all_rules = rules(register)
    by_id: dict[str, list[Rule]] = {}
    for rule in all_rules:
        by_id.setdefault(rule.id, []).append(rule)
    failed = 0
    for rid, bad, good in CASES:
        hit = any(r.pattern.search(prose(bad)) for r in by_id[rid])
        clean = not any(r.pattern.search(prose(good)) for r in by_id[rid])
        if not (hit and clean):
            failed += 1
            print(f"selftest: {rid} {'misses' if not hit else 'wrongly finds'}: {bad if not hit else good!r}")
    untested = set(by_id) - {c[0] for c in CASES}
    if untested:
        failed += 1
        print(f"selftest: no case for {sorted(untested)}")
    # Code, link targets and waivers are not prose.
    if any(r.pattern.search(prose("Call `doesn't_matter()` at [the page](/behaviour/).")) for r in all_rules):
        failed += 1
        print("selftest: a rule read inside code or a link target")
    waived = check_lines("t", [(1, "Under the hood. <!-- ce-allow: C7 a chapter title -->")], all_rules, set(), {r.id for r in all_rules})
    typo = check_lines("t", [(1, "Under the hood. <!-- ce-allow: C77 a chapter title -->")], all_rules, set(), {r.id for r in all_rules})
    if waived or not any(f.rule.id == "ce-allow" for f in typo):
        failed += 1
        print("selftest: the waiver does not behave")
    long = "word " * (LONG_SENTENCE + 1)
    if not long_sentences([(1, long.strip() + ".")]) or long_sentences([(1, "A short sentence.")]):
        failed += 1
        print("selftest: S2 does not behave")
    print("check-english: selftest " + ("FAILED" if failed else f"passed, {len(CASES)} cases"))
    return 1 if failed else 0


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    sys.exit(run("--report" in sys.argv))
