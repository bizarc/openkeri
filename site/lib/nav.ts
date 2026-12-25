import { SPECIFICATIONS } from "@/lib/conformance";
import { meta, pages } from "@/lib/content";
import { crateHref, siblings } from "@/lib/crates";
import { packageHref, packages } from "@/lib/packages";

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
  { href: "/reference/packages/", title: "Packages for other languages" },
  ...packages().map((pkg) => ({ href: packageHref(pkg), title: pkg.title.replace(/^openkeri for /, ""), nested: true })),
  { href: "/reference/json-interface/", title: "The JSON interface" },
  { href: "/reference/conformance/", title: "Conformance" },
  ...SPECIFICATIONS.map((slug) => ({
    href: `/reference/conformance/${slug}/`,
    title: `${slug.toUpperCase()} table`,
    nested: true,
  })),
  { href: "/reference/roadmap/", title: "Roadmap and what is not built" },
];

/**
 * The parts of the step-by-step chapters, each from its first chapter to the
 * chapter before the next part's. A chapter is in a part by its number, so a
 * new file is in the navigation by existing.
 */
export const PARTS: { title: string; from: number; about: string }[] = [
  { title: "Step by step: the core", from: 1, about: "The core crate, in Rust and in the browser." },
  { title: "Run it", from: 16, about: "Messages over a network, the services, and the command line." },
  { title: "Build on it", from: 19, about: "The rules of a vLEI, and openkeri from other languages." },
];

/** The part a chapter is in. */
export function partOf(order: number): (typeof PARTS)[number] {
  return PARTS.findLast((part) => order >= part.from) ?? PARTS[0];
}

/** The one navigation of the site: the sidebar and the previous and next links both read it. */
export function navigation(): NavSection[] {
  return [
    {
      title: "Concepts",
      items: pages("concepts").map((p) => ({ href: p.href, title: p.title })),
    },
    ...PARTS.map((part) => ({
      title: part.title,
      items: pages("chapters")
        .map(meta)
        .filter((p) => partOf(p.order) === part)
        .map((p) => ({ href: p.href, title: p.title, number: p.order, planned: p.status === "planned" })),
    })).filter((section) => section.items.length),
    { title: "Reference", items: REFERENCE },
  ];
}

export function neighbors(href: string): { prev?: NavItem; next?: NavItem } {
  const all = navigation().flatMap((s) => s.items);
  const idx = all.findIndex((item) => item.href === href);
  if (idx === -1) return {};
  return { prev: all[idx - 1], next: all[idx + 1] };
}
