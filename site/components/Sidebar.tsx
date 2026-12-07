"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { cn } from "@/lib/cn";
import type { NavSection } from "@/lib/nav";

/** The whole site in one list. A planned chapter is listed from the first day, and marked. */
export function Sidebar({ sections }: { sections: NavSection[] }) {
  const pathname = usePathname() ?? "/";
  const here = pathname.endsWith("/") ? pathname : pathname + "/";
  return (
    <nav aria-label="Pages" className="space-y-6 text-sm">
      {sections.map((section) => (
        <div key={section.title}>
          <p className="text-xs font-semibold tracking-wider text-muted uppercase">{section.title}</p>
          <ul className="mt-2 space-y-0.5">
            {section.items.map((item) => {
              const active = here === item.href;
              return (
                <li key={item.href}>
                  <Link
                    href={item.href}
                    aria-current={active ? "page" : undefined}
                    className={cn(
                      "flex items-baseline gap-2 rounded-md px-2 py-1.5 transition-colors",
                      item.nested && "ml-3",
                      active
                        ? "bg-accent-soft font-medium text-accent-text"
                        : "text-secondary hover:bg-surface-sunken hover:text-primary",
                    )}
                  >
                    {item.number !== undefined && (
                      <span className="w-4 shrink-0 text-right font-mono text-xs text-muted">{item.number}</span>
                    )}
                    <span className="min-w-0 flex-1">{item.title}</span>
                    {item.planned && (
                      <span className="shrink-0 rounded-full border border-default px-1.5 text-[10px] text-muted">
                        planned
                      </span>
                    )}
                  </Link>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </nav>
  );
}
