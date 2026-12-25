import { repoFile, section, tableRows } from "@/lib/repo";

export interface Module {
  name: string;
  holds: string;
}

/** The modules of the README's "What is built" table. */
export function modules(): Module[] {
  return tableRows(section(repoFile("README.md"), "What is built")).map(([name, holds]) => ({
    name: name.replace(/`/g, ""),
    holds,
  }));
}

/**
 * The module groups of the home page. The grouping is the site's; the modules
 * are the README's. A module that the README gains and no group names is
 * shown in a last group, "More", so a new module never stops the build of a
 * change that does not touch the site; give it a group when the site is next
 * edited. A name here that the README no longer has is not shown.
 */
const GROUPS: { title: string; summary: string; names: string[] }[] = [
  {
    title: "Encoding",
    summary: "CESR codes in text and binary, streams, self-addressing identifiers, and the digests behind them.",
    names: ["cesr", "stream", "path", "said", "native", "digest", "namespace"],
  },
  {
    title: "Keys",
    summary: "Signers, thresholds, sealed boxes, and a keeper that makes an identifier's keys from one salt.",
    names: ["keys", "cipher", "keep", "threshold", "salt"],
  },
  {
    title: "Key event logs",
    summary: "Inception, rotation and interaction events, the log that checks them, witnesses and their codes, delegation, groups, watchers, and backers on a ledger.",
    names: ["event", "seal", "kel", "witness", "codes", "delegation", "group", "watch", "registrar", "ledger", "notice"],
  },
  {
    title: "Messages",
    summary: "Queries, replies and exchanges, introductions by URL, the credential exchange protocol, messages as HTTP, and the mailbox.",
    names: ["routed", "bada", "endpoint", "ipex", "http", "mailbox"],
  },
  {
    title: "Credentials",
    summary: "ACDC credentials, schemas, registries of both kinds and what their registrars and observers hold, bulk issuance, and a report on a whole chain.",
    names: ["acdc", "schema", "registry", "tel", "tsn", "observer", "bulk", "merkle", "verify"],
  },
  {
    title: "Hosts and storage",
    summary: "One function over JSON for a host that is not Rust, and storage behind a trait.",
    names: ["api", "store"],
  },
];

export function moduleGroups(): { title: string; summary: string; modules: Module[] }[] {
  const all = modules();
  const grouped = GROUPS.flatMap((g) => g.names);
  const groups = GROUPS.map((g) => ({
    title: g.title,
    summary: g.summary,
    modules: all.filter((m) => g.names.includes(m.name)).sort((a, b) => g.names.indexOf(a.name) - g.names.indexOf(b.name)),
  }));
  const unplaced = all.filter((m) => !grouped.includes(m.name));
  if (unplaced.length) {
    groups.push({ title: "More", summary: "Modules that the crate gained since this page was last arranged.", modules: unplaced });
  }
  return groups;
}

export interface Feature {
  name: string;
  /** The comment above it in `Cargo.toml`. */
  note: string;
  byDefault: boolean;
}

/** The features of `Cargo.toml`, each with the comment above it. */
export function features(): Feature[] {
  const text = repoFile("Cargo.toml");
  const block = /\n\[features\]\n([\s\S]*?)\n\[/.exec(text)?.[1];
  if (!block) throw new Error("Cargo.toml has no [features] table");
  const lines = block.split("\n");
  const defaults = /^default = \[(.*)\]/m.exec(block)?.[1].replace(/"/g, "").split(/,\s*/) ?? [];
  const found: Feature[] = [];
  let note = "";
  for (const line of lines) {
    if (line.startsWith("#")) {
      note = line.replace(/^#\s*/, "");
      continue;
    }
    const name = /^([a-z0-9_-]+) = /.exec(line)?.[1];
    if (name && name !== "default") {
      found.push({ name, note, byDefault: defaults.includes(name) });
    } else if (name === "default") {
      continue;
    }
    if (line.trim() === "") note = "";
  }
  return found;
}

/** The crate's version in `Cargo.toml` at the commit the site is built from. */
export function crateVersion(): string {
  const version = /^version = "([^"]+)"/m.exec(repoFile("Cargo.toml"))?.[1];
  if (!version) throw new Error("Cargo.toml has no version");
  return version;
}

/** The module documentation of `src/api.rs`: the `//!` lines at its head, as Markdown. */
export function apiDocumentation(): string {
  const lines = repoFile("src/api.rs").split("\n");
  const end = lines.findIndex((line) => !line.startsWith("//!"));
  return lines
    .slice(0, end)
    .map((line) => line.replace(/^\/\/! ?/, ""))
    .join("\n");
}

/**
 * One item of the README's "What is left out" list, by its bold title, or
 * null once the README no longer has it: the item goes when its row is built.
 */
export function leftOut(title: string): string | null {
  const items = section(repoFile("README.md"), "What is left out").split(/\n(?=- \*\*)/);
  const item = items.find((text) => text.startsWith(`- **${title}.**`));
  return item ? item.replace(/^- /, "").replace(/\n\s+/g, " ") : null;
}
