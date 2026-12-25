import fs from "node:fs";
import path from "node:path";
import { REPO_ROOT, repoFile, titled } from "@/lib/repo";

export interface Package {
  /** The directory under `packages/`, which is also the page's name. */
  dir: string;
  /** The README's own title, for example "openkeri for Python". */
  title: string;
  readme: string;
}

export const PACKAGES_README = "packages/README.md";

/**
 * The packages for other languages: each directory of `packages/` that holds
 * a README. A package is listed by existing, so one that a later change adds
 * has a page without a change to the site.
 */
export function packages(): Package[] {
  const root = path.join(REPO_ROOT, "packages");
  if (!fs.existsSync(root)) return [];
  return fs
    .readdirSync(root, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && fs.existsSync(path.join(root, entry.name, "README.md")))
    .map((entry) => {
      const readme = `packages/${entry.name}/README.md`;
      return { dir: entry.name, title: titled(repoFile(readme)).title, readme };
    })
    .sort((a, b) => a.dir.localeCompare(b.dir));
}

export function packageHref(pkg: Package): string {
  return `/reference/packages/${pkg.dir}/`;
}
