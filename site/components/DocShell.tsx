import Link from "next/link";
import type { ReactNode } from "react";
import { ArrowLeft, ArrowRight } from "lucide-react";
import { Sidebar } from "@/components/Sidebar";
import { navigation, neighbors } from "@/lib/nav";
import type { TocEntry } from "@/lib/toc";

/**
 * The frame of every page under the home page: the site's list of pages on
 * the left, the page, and its own headings on the right.
 */
export function DocShell({
  href,
  eyebrow,
  title,
  lead,
  toc = [],
  children,
}: {
  href: string;
  eyebrow: string;
  title: string;
  lead?: ReactNode;
  toc?: TocEntry[];
  children: ReactNode;
}) {
  const sections = navigation();
  const { prev, next } = neighbors(href);
  return (
    <div className="mx-auto flex w-full max-w-7xl flex-1 gap-8 px-4 sm:px-6">
      <aside className="hidden w-64 shrink-0 lg:block">
        <div className="sticky top-14 max-h-[calc(100vh-3.5rem)] overflow-y-auto py-8 pr-2">
          <Sidebar sections={sections} />
        </div>
      </aside>

      <div className="min-w-0 flex-1 py-8">
        <details className="mb-6 rounded-lg border border-default lg:hidden">
          <summary className="cursor-pointer px-3 py-2 text-sm font-medium text-secondary">All pages</summary>
          <div className="border-t border-subtle px-3 py-3">
            <Sidebar sections={sections} />
          </div>
        </details>

        <p className="text-xs font-semibold tracking-wider text-muted uppercase">{eyebrow}</p>
        <article className="mt-2">
          <h1 className="text-3xl font-semibold tracking-tight text-primary">{title}</h1>
          {lead && <div className="mt-3 text-lg leading-relaxed text-secondary">{lead}</div>}
          {children}
        </article>

        {(prev || next) && (
          <nav aria-label="Previous and next page" className="mt-16 grid gap-4 border-t border-subtle pt-6 sm:grid-cols-2">
            {prev ? (
              <Link href={prev.href} className="group rounded-lg border border-default p-4 transition-colors hover:border-strong">
                <span className="flex items-center gap-1.5 text-xs text-muted">
                  <ArrowLeft className="h-3 w-3" aria-hidden />
                  Previous
                </span>
                <span className="mt-1 block font-medium text-primary group-hover:text-accent-text">{prev.title}</span>
              </Link>
            ) : (
              <span />
            )}
            {next && (
              <Link
                href={next.href}
                className="group rounded-lg border border-default p-4 text-right transition-colors hover:border-strong"
              >
                <span className="flex items-center justify-end gap-1.5 text-xs text-muted">
                  Next
                  <ArrowRight className="h-3 w-3" aria-hidden />
                </span>
                <span className="mt-1 block font-medium text-primary group-hover:text-accent-text">{next.title}</span>
              </Link>
            )}
          </nav>
        )}
      </div>

      <aside className="hidden w-52 shrink-0 xl:block">
        <div className="sticky top-14 max-h-[calc(100vh-3.5rem)] overflow-y-auto py-8">
          {toc.length > 0 && (
            <nav aria-label="On this page" className="text-sm">
              <p className="text-xs font-semibold tracking-wider text-muted uppercase">On this page</p>
              <ul className="mt-2 space-y-1.5">
                {toc.map((entry) => (
                  <li key={entry.id} className={entry.depth === 3 ? "pl-3" : undefined}>
                    <a href={`#${entry.id}`} className="text-secondary transition-colors hover:text-primary">
                      {entry.text}
                    </a>
                  </li>
                ))}
              </ul>
            </nav>
          )}
        </div>
      </aside>
    </div>
  );
}
