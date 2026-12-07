import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { DocShell } from "@/components/DocShell";
import { page, pages } from "@/lib/content";
import { render } from "@/lib/mdx";
import { extractToc } from "@/lib/toc";

type Params = { slug: string };

export const dynamicParams = false;

export function generateStaticParams(): Params[] {
  return pages("concepts").map((p) => ({ slug: p.slug }));
}

export async function generateMetadata({ params }: { params: Promise<Params> }): Promise<Metadata> {
  const found = page("concepts", (await params).slug);
  return found ? { title: found.title, description: found.description } : {};
}

export default async function ConceptPage({ params }: { params: Promise<Params> }) {
  const found = page("concepts", (await params).slug);
  if (!found) notFound();
  const all = pages("concepts");
  return (
    <DocShell
      href={found.href}
      eyebrow={`Concepts · ${found.order} of ${all.length}`}
      title={found.title}
      lead={found.description}
      toc={extractToc(found.body)}
    >
      {await render(found.body, "mdx")}
    </DocShell>
  );
}
