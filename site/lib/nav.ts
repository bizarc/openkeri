import { SPECIFICATIONS } from "@/lib/conformance";
import { meta, pages } from "@/lib/content";
import { crateHref, siblings } from "@/lib/crates";

export interface NavItem {
  href: string;
  title: string;
  /** A number shown before the title, for the chapters. */
  number?: number;
  planned?: boolean;
  /** One level of indent, for the three conformance tables and the sibling crates. */
  nested?: boolean;
}

export interface NavSection {
  title: string;
  items: NavItem[];
}

export const REFERENCE: NavItem[] = [
  { href: "/reference/modules/", title: "Modules and features" },
  { href: "/reference/crates/", title: "The crates" },
  ...siblings().map((crate) => ({ href: crateHref(crate), title: crate.name, nested: true })),
  { href: "/reference/json-interface/", title: "The JSON interface" },
  { href: "/reference/conformance/", title: "Conformance" },
  ...SPECIFICATIONS.map((slug) => ({
    href: `/reference/conformance/${slug}/`,
    title: `${slug.toUpperCase()} table`,
    nested: true,
  })),
  { href: "/reference/roadmap/", title: "Roadmap and what is not built" },
];

/** The one navigation of the site: the sidebar and the previous and next links both read it. */
export function navigation(): NavSection[] {
  return [
    {
      title: "Concepts",
      items: pages("concepts").map((p) => ({ href: p.href, title: p.title })),
    },
    {
      title: "Step by step",
      items: pages("chapters")
        .map(meta)
        .map((p) => ({ href: p.href, title: p.title, number: p.order, planned: p.status === "planned" })),
    },
    { title: "Reference", items: REFERENCE },
  ];
}

export function neighbors(href: string): { prev?: NavItem; next?: NavItem } {
  const all = navigation().flatMap((s) => s.items);
  const idx = all.findIndex((item) => item.href === href);
  if (idx === -1) return {};
  return { prev: all[idx - 1], next: all[idx + 1] };
}
