import path from "node:path";
import { crateHref, siblings } from "@/lib/crates";
import { PACKAGES_README, packageHref, packages } from "@/lib/packages";
import { repoFile, sourceUrl, titled } from "@/lib/repo";

/** The READMEs that a page of this site renders, each with its page. */
function rendered(): Map<string, string> {
  return new Map([
    ...siblings().map((crate) => [crate.readme, crateHref(crate)] as const),
    ...packages().map((pkg) => [pkg.readme, packageHref(pkg)] as const),
    [PACKAGES_README, "/reference/packages/"] as const,
  ]);
}

/**
 * A README of the repository as the site renders it: without its title, and
 * with each link to a file of the repository made a link to the page that
 * renders that file, or to the file at the commit the site is built from.
 */
export function readme(file: string): { title: string; body: string } {
  const { title, body } = titled(repoFile(file));
  const pages = rendered();
  const dir = path.posix.dirname(file);
  const linked = body.replace(/\]\((?!https?:|#|mailto:)([^)\s#]+)(#[^)\s]*)?\)/g, (_, target: string, anchor = "") => {
    const to = path.posix.normalize(path.posix.join(dir, target));
    return `](${(pages.get(to) ?? sourceUrl(to)) + anchor})`;
  });
  return { title, body: linked };
}
