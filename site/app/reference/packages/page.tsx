import type { Metadata } from "next";
import { DocShell } from "@/components/DocShell";
import { Rendered } from "@/components/Rendered";
import { render } from "@/lib/mdx";
import { PACKAGES_README } from "@/lib/packages";
import { readme } from "@/lib/readme";

export const metadata: Metadata = {
  title: "Packages for other languages",
  description: "openkeri for other languages, each through the one function of the JSON interface.",
};

export default async function PackagesPage() {
  const { title, body } = readme(PACKAGES_README);
  return (
    <DocShell href="/reference/packages/" eyebrow="Reference" title={title}>
      <Rendered files={[PACKAGES_README]} />
      {await render(body, "md")}
    </DocShell>
  );
}
