import { repoFile } from "@/lib/repo";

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
