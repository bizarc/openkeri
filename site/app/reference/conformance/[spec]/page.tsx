import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { DocShell } from "@/components/DocShell";
import { Rendered } from "@/components/Rendered";
import { SPECIFICATIONS } from "@/lib/conformance";
import { render } from "@/lib/mdx";
import { repoFile, titled } from "@/lib/repo";
import { extractToc } from "@/lib/toc";

type Params = { spec: string };

export const dynamicParams = false;

export function generateStaticParams(): Params[] {
  return SPECIFICATIONS.map((spec) => ({ spec }));
}

function table(spec: string) {
  if (!(SPECIFICATIONS as readonly string[]).includes(spec)) return null;
  const file = `conformance/${spec}.md`;
  return { file, ...titled(repoFile(file)) };
}

export async function generateMetadata({ params }: { params: Promise<Params> }): Promise<Metadata> {
  const found = table((await params).spec);
  return found
    ? { title: found.title, description: `The ${found.title} table of openkeri, one row per requirement.` }
    : {};
}

export default async function ConformanceTablePage({ params }: { params: Promise<Params> }) {
  const { spec } = await params;
  const found = table(spec);
  if (!found) notFound();
  return (
    <DocShell
      href={`/reference/conformance/${spec}/`}
      eyebrow="Reference · Conformance"
      title={found.title}
      toc={extractToc(found.body).filter((entry) => entry.depth === 2)}
    >
      <Rendered files={[found.file]} />
      {await render(found.body, "md")}
    </DocShell>
  );
}
