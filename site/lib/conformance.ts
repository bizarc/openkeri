import { repoFile, tableRows } from "@/lib/repo";

export interface Count {
  specification: string;
  /** `keri`, `cesr` or `acdc`: the table's file name and its page. */
  slug: string;
  requirements: number;
  done: number;
  partial: number;
  missing: number;
}

export const SPECIFICATIONS = ["keri", "cesr", "acdc"] as const;

/**
 * The counts of `CONFORMANCE.md`, read from its first table when the site is
 * built. A figure on a page is never typed in by hand; a table whose shape
 * changes stops the build.
 */
export function conformanceCounts(): Count[] {
  const rows = tableRows(repoFile("CONFORMANCE.md").split("\n## ")[0]);
  const counts = rows.map((cells) => {
    const [specification, , requirements, done, partial, missing] = cells;
    const numbers = [requirements, done, partial, missing].map(Number);
    if (cells.length !== 6 || numbers.some((n) => !Number.isInteger(n))) {
      throw new Error(`CONFORMANCE.md: the count row '${cells.join(" | ")}' is not as expected`);
    }
    return {
      specification,
      slug: specification.toLowerCase(),
      requirements: numbers[0],
      done: numbers[1],
      partial: numbers[2],
      missing: numbers[3],
    };
  });
  const slugs = counts.map((c) => c.slug).join(",");
  if (slugs !== SPECIFICATIONS.join(",")) {
    throw new Error(`CONFORMANCE.md: the count table names '${slugs}', not KERI, CESR and ACDC`);
  }
  return counts;
}

/** The sentence under the count table, for example "Two ACDC requirements are out of scope." */
export function conformanceNote(): string {
  // The first paragraph after the count table, and no later one.
  const lines = repoFile("CONFORMANCE.md").split("\n");
  let end = lines.findIndex((line) => line.startsWith("|"));
  while (end >= 0 && lines[end]?.startsWith("|")) end += 1;
  const after = end < 0 ? "" : lines.slice(end).join("\n").trim().split(/\n\s*\n/)[0];
  if (!after || after.startsWith("#")) throw new Error("CONFORMANCE.md has no sentence under its count table");
  return after.replace(/\s+/g, " ").trim();
}
