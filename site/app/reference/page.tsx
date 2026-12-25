import type { Metadata } from "next";
import Link from "next/link";
import { DocShell } from "@/components/DocShell";
import { REFERENCE } from "@/lib/nav";

export const metadata: Metadata = {
  title: "Reference",
  description: "The modules, the crates, the JSON interface, the conformance tables and the roadmap of openkeri.",
};

const ABOUT: Record<string, string> = {
  "/reference/modules/": "Each module and what it holds, the rules a log enforces, and the features of the crate.",
  "/reference/crates/": "The core crate and its sibling crates, each with its version and what it adds.",
  "/reference/packages/": "openkeri for Python, Node, Swift and other languages, through the one function of the JSON interface.",
  "/reference/json-interface/": "The operations of the one function that the WebAssembly build exports, with arguments and answers.",
  "/reference/conformance/": "How the crate stands against the KERI, CESR and ACDC specifications, one row per requirement.",
  "/reference/roadmap/": "The rows that take the crate to a full implementation, and everything it does not do today.",
};

export default function ReferenceIndex() {
  return (
    <DocShell
      href="/reference/"
      eyebrow="Reference"
      title="Reference"
      lead="Each page here is rendered from a file of the repository when the site is built. The repository is the source of truth."
    >
      <ul className="mt-8 grid gap-4 sm:grid-cols-2">
        {REFERENCE.filter((item) => !item.nested).map((item) => (
          <li key={item.href}>
            <Link href={item.href} className="group block h-full rounded-lg border border-default p-4 transition-colors hover:border-strong">
              <span className="font-medium text-primary group-hover:text-accent-text">{item.title}</span>
              <span className="mt-1 block text-sm text-secondary">{ABOUT[item.href]}</span>
            </Link>
          </li>
        ))}
      </ul>
    </DocShell>
  );
}
