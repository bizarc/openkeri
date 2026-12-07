import type { Metadata } from "next";
import { DocShell } from "@/components/DocShell";
import { Rendered } from "@/components/Rendered";
import { mdxComponents as M } from "@/components/docs/mdx-components";
import { render } from "@/lib/mdx";
import { repoFile, section, titled } from "@/lib/repo";
import { extractToc } from "@/lib/toc";

export const metadata: Metadata = {
  title: "Roadmap and what is not built",
  description: "The rows that take openkeri to a full implementation of KERI, CESR and ACDC, and what it does not do today.",
};

export default async function RoadmapPage() {
  const { body } = titled(repoFile("ROADMAP.md"));
  const readme = repoFile("README.md");
  const leftOut = section(readme, "What is left out");
  const limits = section(readme, "Limits");
  return (
    <DocShell
      href="/reference/roadmap/"
      eyebrow="Reference"
      title="Roadmap and what is not built"
      toc={[
        { id: "what-the-crate-leaves-out", text: "What the crate leaves out", depth: 2 },
        { id: "limits", text: "Limits", depth: 2 },
        { id: "the-roadmap", text: "The roadmap", depth: 2 },
        ...extractToc(body)
          .filter((entry) => entry.depth === 2)
          .map((entry) => ({ ...entry, depth: 3 })),
      ]}
    >
      <Rendered files={["README.md", "ROADMAP.md"]} />
      <M.h2 id="what-the-crate-leaves-out">What the crate leaves out</M.h2>
      {await render(leftOut, "md")}
      <M.h2 id="limits">Limits</M.h2>
      {await render(limits, "md")}
      <M.h2 id="the-roadmap">The roadmap</M.h2>
      {await render(body, "md")}
    </DocShell>
  );
}
