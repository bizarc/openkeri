import Link from "next/link";
import { REPOSITORY_URL, buildCommit } from "@/lib/repo";

export function SiteFooter() {
  const commit = buildCommit();
  const links = [
    { href: REPOSITORY_URL, label: "GitHub" },
    { href: "https://crates.io/crates/openkeri", label: "crates.io" },
    { href: "https://docs.rs/openkeri", label: "docs.rs" },
    { href: `${REPOSITORY_URL}/releases`, label: "Releases" },
  ];
  return (
    <footer className="mt-16 border-t border-subtle">
      <div className="mx-auto flex max-w-7xl flex-col gap-4 px-4 py-8 text-sm text-muted sm:flex-row sm:items-center sm:px-6">
        <p className="flex-1">
          openkeri is licensed Apache-2.0.{" "}
          {commit && (
            <>
              This site is built from commit{" "}
              <a href={`${REPOSITORY_URL}/commit/${commit}`} className="font-mono text-secondary hover:text-primary">
                {commit.slice(0, 7)}
              </a>
              .
            </>
          )}
        </p>
        <nav aria-label="Project links" className="flex flex-wrap gap-x-5 gap-y-2">
          <Link href="/reference/roadmap/" className="hover:text-primary">
            Roadmap
          </Link>
          {links.map((link) => (
            <a key={link.href} href={link.href} target="_blank" rel="noreferrer" className="hover:text-primary">
              {link.label}
            </a>
          ))}
        </nav>
      </div>
    </footer>
  );
}
