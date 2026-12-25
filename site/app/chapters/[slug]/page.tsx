import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { DocShell } from "@/components/DocShell";
import { page, pages } from "@/lib/content";
import { render } from "@/lib/mdx";
import { partOf } from "@/lib/nav";
import { extractToc } from "@/lib/toc";

type Params = { slug: string };

export const dynamicParams = false;

export function generateStaticParams(): Params[] {
  return pages("chapters").map((p) => ({ slug: p.slug }));
}

export async function generateMetadata({ params }: { params: Promise<Params> }): Promise<Metadata> {
  const found = page("chapters", (await params).slug);
  return found ? { title: found.title, description: found.description } : {};
}

export default async function ChapterPage({ params }: { params: Promise<Params> }) {
  const found = page("chapters", (await params).slug);
  if (!found) notFound();
  const all = pages("chapters");
  return (
    <DocShell
      href={found.href}
      eyebrow={`${partOf(found.order).title} · Chapter ${found.order} of ${all.length}${found.status === "planned" ? " · Planned" : ""}`}
      title={found.title}
      lead={found.description}
      toc={extractToc(found.body)}
    >
      {found.status === "planned" && (
        <p className="mt-6 rounded-lg border border-default bg-surface-sunken px-4 py-3 text-sm text-secondary">
          This chapter is planned. The paragraph below lists what it will teach. Its steps are not written yet.
        </p>
      )}
      {await render(found.body, "mdx")}
    </DocShell>
  );
}
