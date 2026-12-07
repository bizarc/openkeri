import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

/**
 * The crate's own files, one directory above the site. The reference pages
 * and the figures on the home page are read from them when the site is
 * built, so the site cannot say something the repository does not.
 */
export const REPO_ROOT = path.join(process.cwd(), "..");
export const REPOSITORY = "bizarc/openkeri";
export const REPOSITORY_URL = `https://github.com/${REPOSITORY}`;

export function repoFile(relative: string): string {
  return fs.readFileSync(path.join(REPO_ROOT, relative), "utf8");
}

let commit: string | null | undefined;

/** The commit the site is built from: the host's variable where there is one, else git. */
export function buildCommit(): string | null {
  if (commit !== undefined) return commit;
  const named = process.env.VERCEL_GIT_COMMIT_SHA || process.env.CF_PAGES_COMMIT_SHA || process.env.GITHUB_SHA;
  if (named) return (commit = named);
  try {
    commit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: REPO_ROOT, encoding: "utf8" }).trim();
  } catch {
    commit = null;
  }
  return commit;
}

/** The address of a repository file at the commit the site is built from. */
export function sourceUrl(relative: string): string {
  return `${REPOSITORY_URL}/blob/${buildCommit() ?? "main"}/${relative}`;
}

/** The text under a `## heading` of a Markdown file, up to the next heading of that level. */
export function section(markdown: string, heading: string): string {
  const lines = markdown.split("\n");
  const start = lines.findIndex((line) => line.trim() === `## ${heading}`);
  if (start === -1) throw new Error(`no section '## ${heading}' in the file`);
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((line) => /^##? /.test(line));
  return (end === -1 ? rest : rest.slice(0, end)).join("\n").trim();
}

/** The rows of the first Markdown table in a text, as cells, without the header and the rule. */
export function tableRows(markdown: string): string[][] {
  const rows = markdown
    .split("\n")
    .filter((line) => line.trim().startsWith("|"))
    .map((line) =>
      line
        .trim()
        .replace(/^\||\|$/g, "")
        .split("|")
        .map((cell) => cell.trim()),
    );
  return rows.slice(2);
}

/** A Markdown file's first `# title` and the rest of it. */
export function titled(markdown: string): { title: string; body: string } {
  const match = /^# (.+)\n/.exec(markdown);
  if (!match) return { title: "", body: markdown };
  return { title: match[1].trim(), body: markdown.slice(match[0].length).replace(/^\n+/, "") };
}
