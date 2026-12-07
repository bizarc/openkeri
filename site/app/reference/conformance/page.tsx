import type { Metadata } from "next";
import { DocShell } from "@/components/DocShell";
import { Rendered } from "@/components/Rendered";
import { render } from "@/lib/mdx";
import { repoFile, titled } from "@/lib/repo";
import { extractToc } from "@/lib/toc";

export const metadata: Metadata = {
  title: "Conformance",
  description: "How openkeri stands against the KERI, CESR and ACDC specifications, one row per requirement.",
};

export default async function ConformancePage() {
  const { title, body } = titled(repoFile("CONFORMANCE.md"));
  return (
    <DocShell href="/reference/conformance/" eyebrow="Reference" title={title} toc={extractToc(body)}>
      <Rendered files={["CONFORMANCE.md"]} />
      {await render(body, "md")}
    </DocShell>
  );
}
