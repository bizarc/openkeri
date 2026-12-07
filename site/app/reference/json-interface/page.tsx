import type { Metadata } from "next";
import { DocShell } from "@/components/DocShell";
import { Rendered } from "@/components/Rendered";
import { mdxComponents as M } from "@/components/docs/mdx-components";
import { render } from "@/lib/mdx";
import { apiDocumentation, leftOut } from "@/lib/modules";

export const metadata: Metadata = {
  title: "The JSON interface",
  description: "The operations of the one function that openkeri exports to a host that is not Rust.",
};

export default async function JsonInterfacePage() {
  const notExposed = leftOut("The JSON interface");
  return (
    <DocShell
      href="/reference/json-interface/"
      eyebrow="Reference"
      title="The JSON interface"
      lead="One function takes the name of an operation and its arguments as JSON, and answers in JSON. The WebAssembly build exports exactly this function."
      toc={[
        { id: "operations", text: "Operations", depth: 2 },
        ...(notExposed ? [{ id: "not-exposed", text: "What it does not expose", depth: 2 }] : []),
      ]}
    >
      <Rendered files={["src/api.rs", "README.md"]} />
      <M.h2 id="operations">Operations</M.h2>
      {await render(apiDocumentation(), "md")}
      {notExposed && (
        <>
          <M.h2 id="not-exposed">What it does not expose</M.h2>
          {await render(notExposed, "md")}
          <M.p>
            The <M.a href="/reference/roadmap/">roadmap</M.a> has the row that builds the rest. Until then, a step of
            this site that needs one of those modules is shown as Rust.
          </M.p>
        </>
      )}
    </DocShell>
  );
}
