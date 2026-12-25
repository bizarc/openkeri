import Link from "next/link";
import { ArrowRight } from "lucide-react";
import { conformanceCounts, conformanceNote } from "@/lib/conformance";
import { meta, pages } from "@/lib/content";
import { RUST_INSTALL_LINES, wasmInstallLines } from "@/lib/install.mjs";
import { siblings } from "@/lib/crates";
import { crateVersion, moduleGroups } from "@/lib/modules";
import { PARTS, partOf } from "@/lib/nav";
import { packages } from "@/lib/packages";
import { REPOSITORY_URL } from "@/lib/repo";
import { highlight } from "@/lib/shiki";
import { OPENKERI_VERSION } from "@/scripts/openkeri-version.mjs";

async function Shell({ lines }: { lines: string[] }) {
  const html = await highlight(lines.join("\n"), "bash");
  return (
    <div
      className="overflow-x-auto rounded-lg border border-default bg-surface-code p-4 font-mono text-code leading-relaxed"
      dangerouslySetInnerHTML={{ __html: html }}
    />
  );
}

export default function Home() {
  const counts = conformanceCounts();
  const groups = moduleGroups();
  const others = siblings();
  const languages = packages();
  const chapters = pages("chapters").map(meta);
  const concepts = pages("concepts").map(meta);
  const written = chapters.filter((c) => c.status === "written").length;

  return (
    <div>
      <section className="relative border-b border-subtle">
        <div aria-hidden className="pointer-events-none absolute inset-0" style={{ background: "var(--ok-hero-glow)" }} />
        <div className="relative mx-auto max-w-5xl px-4 pt-20 pb-16 sm:px-6">
          <p className="font-mono text-sm text-accent-text">KERI · CESR · ACDC, in Rust</p>
          <h1 className="mt-3 max-w-3xl text-4xl font-semibold tracking-tight text-primary sm:text-5xl">
            Prove who signed it.
          </h1>
          <p className="mt-5 max-w-3xl text-lg leading-relaxed text-secondary">
            openkeri is a Rust crate that implements KERI, CESR and ACDC from the specifications. A controller proves
            and rotates an identifier with its own keys, with no registry and no ledger. A credential chains to other
            credentials, and a verifier checks the whole chain with no keys of its own.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <Link
              href={chapters[0].href}
              className="inline-flex items-center gap-2 rounded-md bg-accent px-4 py-2 text-sm font-medium text-accent-fg transition-colors hover:bg-accent-hover"
            >
              Start step by step
              <ArrowRight className="h-4 w-4" aria-hidden />
            </Link>
            <Link
              href={concepts[0].href}
              className="inline-flex items-center rounded-md border border-default px-4 py-2 text-sm font-medium text-primary transition-colors hover:border-strong"
            >
              Read the concepts
            </Link>
          </div>
        </div>
      </section>

      <div className="mx-auto max-w-5xl space-y-20 px-4 py-16 sm:px-6">
        <section aria-labelledby="install">
          <h2 id="install" className="text-2xl font-semibold tracking-tight text-primary">
            Install
          </h2>
          {/* One grid of three rows, so that the two headings, the two paragraphs and the two blocks line up. */}
          <div className="mt-6 grid gap-x-6 gap-y-8 lg:grid-cols-2 lg:grid-rows-[auto_auto_1fr] lg:gap-y-0">
            <div className="grid min-w-0 lg:row-span-3 lg:grid-rows-subgrid">
              <h3 className="text-sm font-semibold text-primary">Rust</h3>
              <p className="mt-1 mb-3 text-sm text-secondary">
                The crate is on crates.io. The repository is at version {crateVersion()}.
              </p>
              <Shell lines={RUST_INSTALL_LINES} />
            </div>
            <div className="grid min-w-0 lg:row-span-3 lg:grid-rows-subgrid">
              <h3 className="text-sm font-semibold text-primary">WebAssembly</h3>
              <p className="mt-1 mb-3 text-sm text-secondary">
                Each release has the crate compiled to WebAssembly, with its checksum. This site runs release{" "}
                {OPENKERI_VERSION}.
              </p>
              <Shell lines={wasmInstallLines()} />
            </div>
          </div>
          <p className="mt-6 max-w-3xl text-secondary">
            Next, make the first call in Rust and in the browser:{" "}
            <Link href={chapters[0].href} className="font-medium text-accent-text underline underline-offset-2">
              chapter 1, {chapters[0].title}
            </Link>
            .
          </p>
        </section>

        <section aria-labelledby="built">
          <h2 id="built" className="text-2xl font-semibold tracking-tight text-primary">
            What is built
          </h2>
          <p className="mt-2 max-w-3xl text-secondary">
            The crate validates each message that a caller gives it. It holds no network code, and it keeps storage
            behind a trait. Each protocol is a state machine: it takes a message in, and its answer lists what to do
            next.
          </p>
          <p className="mt-3 max-w-3xl text-secondary">
            Six sibling crates add the rest: a store in one file, transport, the services, a command line, the rules
            of a vLEI, and the JSON interface for C. Each is listed with its version on the page{" "}
            <Link href="/reference/crates/" className="font-medium text-accent-text underline underline-offset-2">
              The crates
            </Link>
            .
          </p>
          <ul className="mt-4 flex max-w-3xl flex-wrap gap-1.5">
            {others.map((crate) => (
              <li key={crate.name}>
                <code className="rounded-sm border border-subtle bg-surface-sunken px-1.5 py-0.5 font-mono text-xs text-primary">
                  {crate.name}
                </code>
              </li>
            ))}
          </ul>
          {languages.length > 0 && (
            <p className="mt-4 max-w-3xl text-secondary">
              From another language, the crate is one function over JSON. There is a package for each of these:{" "}
              {languages.map((pkg) => pkg.title.replace(/^openkeri for /, "")).join(", ")}. The page{" "}
              <Link href="/reference/packages/" className="font-medium text-accent-text underline underline-offset-2">
                Packages for other languages
              </Link>{" "}
              links to each one.
            </p>
          )}
          <ul className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {groups.map((group) => (
              <li key={group.title} className="rounded-lg border border-default bg-surface-raised p-4">
                <h3 className="font-semibold text-primary">{group.title}</h3>
                <p className="mt-1 text-sm text-secondary">{group.summary}</p>
                <p className="mt-3 flex flex-wrap gap-1.5">
                  {group.modules.map((m) => (
                    <code
                      key={m.name}
                      className="rounded-sm border border-subtle bg-surface-sunken px-1.5 py-0.5 font-mono text-xs text-primary"
                    >
                      {m.name}
                    </code>
                  ))}
                </p>
              </li>
            ))}
          </ul>
          <p className="mt-4 max-w-3xl text-secondary">
            What each module holds is on the page{" "}
            <Link href="/reference/modules/" className="font-medium text-accent-text underline underline-offset-2">
              Modules and features
            </Link>
            . The main branch can be ahead of the latest release. The{" "}
            <Link href="/reference/roadmap/" className="font-medium text-accent-text underline underline-offset-2">
              roadmap
            </Link>{" "}
            marks the rows that are in a release.
          </p>
        </section>

        <section aria-labelledby="stands">
          <h2 id="stands" className="text-2xl font-semibold tracking-tight text-primary">
            Where it stands
          </h2>
          <p className="mt-2 max-w-3xl text-secondary">
            The repository holds one table per specification, with one row per requirement. Each row names the test or
            the source file that shows it. These counts are read from <code className="font-mono text-sm">CONFORMANCE.md</code>{" "}
            when this site is built.
          </p>
          <div className="mt-6 overflow-x-auto rounded-lg border border-default">
            <table className="w-full border-collapse text-sm">
              <thead>
                <tr className="bg-surface-sunken text-left">
                  {["Specification", "Requirements", "Done", "Partial", "Missing"].map((h, i) => (
                    <th key={h} className={`border-b border-default px-4 py-2.5 font-semibold text-primary ${i ? "text-right" : ""}`}>
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {counts.map((c) => (
                  <tr key={c.slug}>
                    <td className="border-b border-subtle px-4 py-2.5">
                      <Link
                        href={`/reference/conformance/${c.slug}/`}
                        className="font-medium text-accent-text underline underline-offset-2"
                      >
                        {c.specification}
                      </Link>
                    </td>
                    {[c.requirements, c.done, c.partial, c.missing].map((n, i) => (
                      <td key={i} className="border-b border-subtle px-4 py-2.5 text-right font-mono text-secondary tabular-nums">
                        {n}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="mt-4 max-w-3xl text-secondary">
            {conformanceNote()} The goal is a full implementation of the three specifications. The{" "}
            <Link href="/reference/roadmap/" className="font-medium text-accent-text underline underline-offset-2">
              roadmap
            </Link>{" "}
            lists every row that is partial or missing, and what the crate does not do today.
          </p>
        </section>

        <section aria-labelledby="learn">
          <h2 id="learn" className="text-2xl font-semibold tracking-tight text-primary">
            Learn it step by step
          </h2>
          <p className="mt-2 max-w-3xl text-secondary">
            Each chapter ends with something you ran. The Rust samples are files that the repository compiles and runs
            on every change. The browser steps of the first part run the released WebAssembly build in the page. {written === chapters.length
              ? `All ${chapters.length} chapters are written.`
              : `${written} of ${chapters.length} chapters are written; the rest are listed with what they will teach.`}
          </p>
          <div className="mt-6 grid gap-8 lg:grid-cols-[1fr_2fr]">
            <div>
              <h3 className="text-sm font-semibold text-primary">Concepts</h3>
              <ul className="mt-2 space-y-1 text-sm">
                {concepts.map((c) => (
                  <li key={c.href}>
                    <Link href={c.href} className="text-secondary underline-offset-2 hover:text-primary hover:underline">
                      {c.title}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
            <div className="space-y-6">
              {PARTS.map((part) => {
                const inPart = chapters.filter((c) => partOf(c.order) === part);
                if (!inPart.length) return null;
                return (
                  <div key={part.title}>
                    <h3 className="text-sm font-semibold text-primary">{part.title}</h3>
                    <p className="mt-1 text-sm text-muted">{part.about}</p>
                    <ol className="mt-2 grid gap-x-6 gap-y-1 text-sm sm:grid-cols-2">
                      {inPart.map((c) => (
                        <li key={c.href} className="flex items-baseline gap-2">
                          <span className="w-5 shrink-0 text-right font-mono text-xs text-muted">{c.order}</span>
                          <Link href={c.href} className="text-secondary underline-offset-2 hover:text-primary hover:underline">
                            {c.title}
                          </Link>
                          {c.status === "planned" && (
                            <span className="shrink-0 rounded-full border border-default px-1.5 text-micro text-muted">planned</span>
                          )}
                        </li>
                      ))}
                    </ol>
                  </div>
                );
              })}
            </div>
          </div>
        </section>

        <section aria-labelledby="links">
          <h2 id="links" className="text-2xl font-semibold tracking-tight text-primary">
            The project
          </h2>
          <ul className="mt-6 grid gap-4 sm:grid-cols-3">
            {[
              { href: REPOSITORY_URL, title: "GitHub", about: "The source, the tests and the releases." },
              { href: "https://crates.io/crates/openkeri", title: "crates.io", about: "The published crate." },
              { href: "https://docs.rs/openkeri", title: "docs.rs", about: "The documentation of every public item." },
            ].map((link) => (
              <li key={link.href}>
                <a
                  href={link.href}
                  target="_blank"
                  rel="noreferrer"
                  className="group block h-full rounded-lg border border-default p-4 transition-colors hover:border-strong"
                >
                  <span className="font-medium text-primary group-hover:text-accent-text">{link.title}</span>
                  <span className="mt-1 block text-sm text-secondary">{link.about}</span>
                </a>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
}
