import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { DocShell } from "@/components/DocShell";
import { Rendered } from "@/components/Rendered";
import { mdxComponents as M } from "@/components/docs/mdx-components";
import { readme, siblings } from "@/lib/crates";
import { render } from "@/lib/mdx";
import { sourceUrl } from "@/lib/repo";
import { extractToc } from "@/lib/toc";

type Params = { crate: string };

export const dynamicParams = false;

export function generateStaticParams(): Params[] {
  return siblings().map((crate) => ({ crate: crate.name }));
}

export async function generateMetadata({ params }: { params: Promise<Params> }): Promise<Metadata> {
  const { crate: name } = await params;
  const found = siblings().find((crate) => crate.name === name);
  return found ? { title: found.name, description: found.description } : {};
}

export default async function CratePage({ params }: { params: Promise<Params> }) {
  const { crate: name } = await params;
  const crate = siblings().find((candidate) => candidate.name === name);
  if (!crate) notFound();
  const body = readme(crate, sourceUrl);
  return (
    <DocShell
      href={`/reference/crates/${crate.name}/`}
      eyebrow="Reference · The crates"
      title={crate.name}
      lead={crate.description}
      toc={extractToc(body).filter((entry) => entry.depth === 2)}
    >
      <Rendered files={[crate.readme, `${crate.dir}/Cargo.toml`]} />
      <M.p>
        Version <M.code>{crate.version}</M.code> at the commit this site is built from.
        {crate.binary && (
          <>
            {" "}
            Its binary is <M.code>{crate.binary}</M.code>.
          </>
        )}
      </M.p>
      {await render(body, "md")}
    </DocShell>
  );
}
