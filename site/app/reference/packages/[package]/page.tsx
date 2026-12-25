import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { DocShell } from "@/components/DocShell";
import { Rendered } from "@/components/Rendered";
import { render } from "@/lib/mdx";
import { packages } from "@/lib/packages";
import { readme } from "@/lib/readme";
import { extractToc } from "@/lib/toc";

type Params = { package: string };

export const dynamicParams = false;

export function generateStaticParams(): Params[] {
  return packages().map((pkg) => ({ package: pkg.dir }));
}

export async function generateMetadata({ params }: { params: Promise<Params> }): Promise<Metadata> {
  const { package: dir } = await params;
  const found = packages().find((pkg) => pkg.dir === dir);
  return found ? { title: found.title, description: `${found.title}: the package, how to use it and how to build it.` } : {};
}

export default async function PackagePage({ params }: { params: Promise<Params> }) {
  const { package: dir } = await params;
  const pkg = packages().find((candidate) => candidate.dir === dir);
  if (!pkg) notFound();
  const { title, body } = readme(pkg.readme);
  return (
    <DocShell
      href={`/reference/packages/${pkg.dir}/`}
      eyebrow="Reference · Packages for other languages"
      title={title}
      toc={extractToc(body).filter((entry) => entry.depth === 2)}
    >
      <Rendered files={[pkg.readme]} />
      {await render(body, "md")}
    </DocShell>
  );
}
