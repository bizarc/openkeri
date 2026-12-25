import type { Metadata } from "next";
import { DocShell } from "@/components/DocShell";
import { Rendered } from "@/components/Rendered";
import { mdxComponents as M } from "@/components/docs/mdx-components";
import Link from "next/link";
import { crateHref, crates } from "@/lib/crates";

export const metadata: Metadata = {
  title: "The crates",
  description: "openkeri and its sibling crates: storage, transport, services, the command line, vLEI rules and the C interface.",
};

export default function CratesPage() {
  const all = crates();
  return (
    <DocShell
      href="/reference/crates/"
      eyebrow="Reference"
      title="The crates"
      lead="The core crate validates each message that a caller gives it. Each sibling crate adds one thing around it, and depends on the core."
    >
      <Rendered files={all.map((crate) => (crate.dir ? `${crate.dir}/Cargo.toml` : "Cargo.toml"))} />
      <M.table>
        <thead>
          <tr>
            <M.th>crate</M.th>
            <M.th>version</M.th>
            <M.th>what it is</M.th>
          </tr>
        </thead>
        <tbody>
          {all.map((crate) => (
            <tr key={crate.name}>
              <M.td className="whitespace-nowrap">
                <Link href={crateHref(crate)} className="font-medium text-accent-text underline underline-offset-2">
                  <M.code>{crate.name}</M.code>
                </Link>
              </M.td>
              <M.td className="font-mono whitespace-nowrap">{crate.version}</M.td>
              <M.td className="min-w-64">
                {crate.description}
                {crate.binary && (
                  <>
                    {" "}
                    Its binary is <M.code>{crate.binary}</M.code>.
                  </>
                )}
              </M.td>
            </tr>
          ))}
        </tbody>
      </M.table>
      <M.p>
        Each sibling crate has a page here, rendered from its README. The versions are those of the commit this site is
        built from.
      </M.p>
    </DocShell>
  );
}
