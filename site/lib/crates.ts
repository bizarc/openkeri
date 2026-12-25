import path from "node:path";
import { repoFile, titled } from "@/lib/repo";

export interface Crate {
  /** The directory of the crate in the repository; empty for the crate at its root. */
  dir: string;
  name: string;
  version: string;
  description: string;
  /** The binary the crate builds, where it builds one. */
  binary: string | null;
  readme: string;
}

function field(manifest: string, name: string): string {
  const value = new RegExp(`^${name} = "((?:[^"\\\\]|\\\\.)*)"`, "m").exec(manifest)?.[1];
  if (!value) throw new Error(`a Cargo.toml has no ${name}`);
  return value.replace(/\\"/g, '"');
}

/**
 * The crate at the root of the repository and each sibling crate that its
 * workspace names, read from their `Cargo.toml` files. The tools of the
 * repository are members of the workspace too, and are not listed.
 */
export function crates(): Crate[] {
  const root = repoFile("Cargo.toml");
  const members = /^members = \[(.*)\]/m.exec(root)?.[1];
  if (!members) throw new Error("Cargo.toml names no workspace members");
  const dirs = members
    .split(",")
    .map((member) => member.trim().replace(/"/g, ""))
    .filter((member) => member.startsWith("openkeri-"));
  return ["", ...dirs].map((dir) => {
    const manifest = dir ? repoFile(`${dir}/Cargo.toml`) : root;
    const head = manifest.split(/\n\[(?!package\])/)[0];
    const binary = /\n\[\[bin\]\]\nname = "([^"]+)"/.exec(manifest)?.[1] ?? null;
    return {
      dir,
      name: field(head, "name"),
      version: field(head, "version"),
      description: field(head, "description"),
      binary,
      readme: dir ? `${dir}/README.md` : "README.md",
    };
  });
}

/** The sibling crates: every crate but the one at the root. */
export function siblings(): Crate[] {
  return crates().filter((crate) => crate.dir);
}

/** The page of this site that renders a sibling crate's README. */
export function crateHref(crate: Crate): string {
  return crate.dir ? `/reference/crates/${crate.name}/` : "/reference/modules/";
}

/**
 * A sibling crate's README as the site renders it: without its title, and
 * with each link to a file of the repository made a link to that file at the
 * commit the site is built from, or to the page that renders it.
 */
export function readme(crate: Crate, source: (relative: string) => string): string {
  const { body } = titled(repoFile(crate.readme));
  const pages = new Map(siblings().map((other) => [other.readme, crateHref(other)]));
  return body.replace(/\]\((?!https?:|#|mailto:)([^)\s#]+)(#[^)\s]*)?\)/g, (_, target: string, anchor = "") => {
    const file = path.posix.normalize(path.posix.join(crate.dir, target));
    const page = pages.get(file);
    return `](${page ? page + anchor : source(file) + anchor})`;
  });
}
