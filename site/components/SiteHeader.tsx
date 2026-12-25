import Link from "next/link";
import { Logo } from "@/components/Logo";
import { ThemeToggle } from "@/components/ThemeToggle";
import { pages } from "@/lib/content";
import { REPOSITORY_URL } from "@/lib/repo";

export function SiteHeader() {
  const nav = [
    { href: pages("concepts")[0].href, label: "Concepts" },
    { href: pages("chapters")[0].href, label: "Step by step" },
    { href: "/reference/", label: "Reference" },
  ];
  return (
    <header className="sticky top-0 z-[100] border-b border-subtle bg-surface-page/85 backdrop-blur">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:rounded-md focus:bg-surface-page focus:px-3 focus:py-1.5 focus:text-sm"
      >
        Skip to the content
      </a>
      <div className="mx-auto flex h-14 max-w-7xl items-center gap-2 px-4 sm:gap-4 sm:px-6">
        <Link href="/" className="shrink-0" aria-label="openkeri, home">
          <Logo />
        </Link>
        <nav aria-label="Sections" className="flex items-center gap-1 overflow-x-auto [scrollbar-width:none]">
          {nav.map((item) => (
            <Link
              key={item.href}
              href={item.href}
              className="rounded-md px-2 py-1.5 text-sm whitespace-nowrap text-secondary transition-colors hover:bg-surface-sunken hover:text-primary sm:px-3"
            >
              {item.label}
            </Link>
          ))}
        </nav>
        <div className="ml-auto flex items-center gap-1">
          <a
            href={REPOSITORY_URL}
            target="_blank"
            rel="noreferrer"
            className="hidden rounded-md px-3 py-1.5 text-sm text-secondary transition-colors hover:bg-surface-sunken hover:text-primary sm:inline-flex"
          >
            GitHub
          </a>
          <ThemeToggle />
        </div>
      </div>
    </header>
  );
}
