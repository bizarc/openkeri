import type { Metadata } from "next";
import { DocShell } from "@/components/DocShell";
import { Rendered } from "@/components/Rendered";
import { mdxComponents as M } from "@/components/docs/mdx-components";
import { render } from "@/lib/mdx";
import { features } from "@/lib/modules";
import { repoFile, section } from "@/lib/repo";

export const metadata: Metadata = {
  title: "Modules and features",
  description: "Each module of openkeri and what it holds, the rules a log enforces, and the features of the crate.",
};

export default async function ModulesPage() {
  const built = section(repoFile("README.md"), "What is built");
  return (
    <DocShell
      href="/reference/modules/"
      eyebrow="Reference"
      title="Modules and features"
      lead="What each module holds, the rules a key event log enforces, and the features that turn parts of the crate on and off."
      toc={[
        { id: "modules", text: "Modules", depth: 2 },
        { id: "features", text: "Features", depth: 2 },
      ]}
    >
      <Rendered files={["README.md", "Cargo.toml"]} />
      <M.h2 id="modules">Modules</M.h2>
      {await render(built, "md")}
      <M.h2 id="features">Features</M.h2>
      <M.p>
        A plain dependency on the crate turns on every feature marked as default. A constrained build turns off what it
        does not need.
      </M.p>
      <M.table>
        <thead>
          <tr>
            <M.th>feature</M.th>
            <M.th>turns on</M.th>
            <M.th>default</M.th>
          </tr>
        </thead>
        <tbody>
          {features().map((feature) => (
            <tr key={feature.name}>
              <M.td>
                <M.code>{feature.name}</M.code>
              </M.td>
              <M.td>{feature.note}</M.td>
              <M.td>{feature.byDefault ? "yes" : "no"}</M.td>
            </tr>
          ))}
        </tbody>
      </M.table>
    </DocShell>
  );
}
