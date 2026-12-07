import fs from "node:fs";
import path from "node:path";

export interface PageMeta {
  /** Route path, for example `/chapters/create-an-identifier`. */
  href: string;
  slug: string;
  title: string;
  description: string;
  order: number;
  /** A chapter that is planned has a title and one paragraph, and no steps yet. */
  status: "written" | "planned";
}

export interface Page extends PageMeta {
  body: string;
}

export type Collection = "concepts" | "chapters";

function parseFrontmatter(raw: string): { data: Record<string, string>; body: string } {
  if (!raw.startsWith("---")) return { data: {}, body: raw };
  const end = raw.indexOf("\n---", 3);
  if (end === -1) return { data: {}, body: raw };
  const data: Record<string, string> = {};
  for (const line of raw.slice(4, end).split("\n")) {
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    let value = line.slice(idx + 1).trim();
    if (/^".*"$/.test(value)) value = value.slice(1, -1);
    data[line.slice(0, idx).trim()] = value;
  }
  return { data, body: raw.slice(end + 4).replace(/^\n+/, "") };
}

const cache = new Map<Collection, Page[]>();

/** The pages of a collection, in reading order. A new file is in the navigation by existing. */
export function pages(collection: Collection): Page[] {
  const held = cache.get(collection);
  if (held && process.env.NODE_ENV === "production") return held;
  const root = path.join(process.cwd(), "content", collection);
  const found = fs
    .readdirSync(root)
    .filter((name) => name.endsWith(".mdx"))
    .map((name) => {
      const { data, body } = parseFrontmatter(fs.readFileSync(path.join(root, name), "utf8"));
      const match = /^(\d+)-(.+)\.mdx$/.exec(name);
      if (!match) throw new Error(`content/${collection}/${name}: name a page NN-slug.mdx`);
      if (!data.title || !data.description) {
        throw new Error(`content/${collection}/${name}: a page needs a title and a description`);
      }
      return {
        href: `/${collection}/${match[2]}/`,
        slug: match[2],
        title: data.title,
        description: data.description,
        order: Number(match[1]),
        status: data.status === "planned" ? ("planned" as const) : ("written" as const),
        body,
      };
    })
    .sort((a, b) => a.order - b.order);
  cache.set(collection, found);
  return found;
}

export function page(collection: Collection, slug: string): Page | undefined {
  return pages(collection).find((p) => p.slug === slug);
}

export function meta({ href, slug, title, description, order, status }: Page): PageMeta {
  return { href, slug, title, description, order, status };
}
