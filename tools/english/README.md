# openkeri controlled English

The site at openkeri.dev and the repository's own documents are written in a
controlled English. A reader may be new to KERI, may read English as a second
language, or may be a program. One form for each thing serves all three.

This file states the rules. `terms.toml` beside it holds the word lists and
the list of files. `../check-english.py` checks the part of the rules that a
machine can check, and it loads `terms.toml` when it runs. A word is retired
by a change to `terms.toml` and nowhere else.

## Run it

```
python3 tools/check-english.py             # the gate: fails on a gate finding
python3 tools/check-english.py --report    # every finding, gate and review
python3 tools/check-english.py --selftest  # each rule against pinned cases
```

It needs Python 3.11 or later and nothing else. The `site` workflow runs the
self-test and the gate on every pull request.

## The rules a person holds

The checker does not read these. A writer and a reviewer do.

- Write one thought to a sentence. Aim for 25 words or fewer.
- Use the active voice and name who acts: "the verifier checks the seal".
- Use the present tense for what the crate does.
- Say what a thing does. Do not say what it is not, unless the reader holds
  that belief.
- Show a claim with a sample that runs. Make no claim that a sample does not
  show.
- Use the crate's own names: key event log, identifier, controller, verifier,
  witness, seal, credential, registry. Use one name for one thing.
- Do not name another implementation to compare with it. A conformance
  document names the implementation that a test vector comes from.

## The rules the checker holds

A gate rule fails the check. A review rule is listed by `--report` and does
not fail. A rule starts in review. It moves to gate when its findings are
worked through and its word list is calibrated. The examples in the table
are set as code, since the checker does not read code.

| Rule | Mode | What it finds | Write instead |
|---|---|---|---|
| W1 | gate | a spelling that is not US English | the US spelling in `[spelling.map]` |
| W2 | gate | a word this project retired, such as `estate` for a collection | the name of what the collection holds |
| W6 | gate | a marketing word: `seamless`, `blazing`, `battle-tested` | what the crate does |
| L1 | gate | the license in words other than its name | `licensed Apache-2.0` |
| V6 | gate | a contraction | the words in full |
| C6 | gate | a thing with a mind or a motive: `the log knows` | what happens: holds, checks, refuses, reports |
| C7 | gate | an idiom or a flourish: `under the hood`, `nobody` | the fact in plain words |
| X3 | gate | a non-breaking hyphen (U+2011) | a plain hyphen |
| X4 | gate | an em dash, or an en dash with spaces | a comma, a colon or two sentences |
| N8 | review | a claim of superiority: `faster than` | the behavior, with no comparison |
| N9 | review | a statement on a page that teaches that something is not built | what the step does today; the roadmap holds what is owed |
| S2 | review | a sentence of more than 35 words | two sentences |

Rule C6 leaves the parties of the protocols alone. A controller, a verifier,
a witness and an issuer each act, and "a verifier trusts neither log" is the
exact statement. The rule also leaves "refuses", "rejects" and "accepts"
alone: a log refuses an event, and that is the precise word.

## What is read

The checker reads prose and nothing else.

- In Markdown and MDX it skips fenced code, inline code, component tags, link
  targets and web addresses. Of the front matter it reads the title and the
  description.
- In a browser sample (`site/samples/browser/*.json`) it reads each `title`
  and each `note`.
- In a Rust file it reads the module documentation at the head (`//!`). The
  site renders that text.

`terms.toml` lists the files in two scopes.

| Scope | Files | Rules it does not hold |
|---|---|---|
| site | the concept pages, the chapters, the browser samples, `site/README.md` | none |
| repository | `README.md`, `ROADMAP.md`, `CONFORMANCE.md`, `conformance/*.md`, the READMEs of the `openkeri-*` crates, `src/api.rs`, this file | N9 and S2 |

The repository scope does not hold N9, because a roadmap exists to say what
is not built. It does not hold S2, because a conformance table holds one
requirement to a cell. Each glob must match a file, so a moved file stops the
check. A file in two scopes stops it too.

## The waiver

A line that must break a rule carries a comment at its end with the rule and
the reason:

```
The specification says "open source" in its title. <!-- ce-allow: L1 the title of a cited document -->
```

In MDX the comment is `{/* ce-allow: L1 the reason */}`. A waiver covers one
rule on one line. A waiver that names a rule the register does not have fails
the check.

## Change a rule

To retire a word, add it to the list of its rule in `terms.toml`. To add a
rule, add a `[[rule]]` entry with `mode = "review"`, then add a case for it to
`CASES` in `check-english.py`: a line the rule must find and a line it must
leave alone. The self-test fails for a rule with no case.
