import type { Metadata } from "next";
import { DocShell } from "@/components/DocShell";
import { Rendered } from "@/components/Rendered";
import { mdxComponents as M } from "@/components/docs/mdx-components";
import { crates } from "@/lib/crates";
import { sourceUrl } from "@/lib/repo";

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
      lead="The core crate validates what a caller hands it. Each sibling crate adds one thing around it, and depends on the core."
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
              <M.td>
                <M.a href={sourceUrl(crate.readme)}>
                  <M.code>{crate.name}</M.code>
                </M.a>
              </M.td>
              <M.td className="font-mono whitespace-nowrap">{crate.version}</M.td>
              <M.td>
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
        Each name leads to the README of the crate, which says how to use it. The versions are those of the commit this
        site is built from. The chapters of this site teach the core crate, and chapter 14 uses{" "}
        <M.code>openkeri-store</M.code>.
      </M.p>
    </DocShell>
  );
}
