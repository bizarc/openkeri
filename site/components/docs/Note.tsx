import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

/** A boxed aside. `tone="limit"` marks a statement of what the crate does not do today. */
export function Note({
  title,
  tone = "note",
  children,
}: {
  title?: string;
  tone?: "note" | "limit";
  children: ReactNode;
}) {
  return (
    <aside
      className={cn(
        "my-6 rounded-lg border px-4 py-3 text-sm [&>p]:my-2",
        tone === "limit" ? "border-warn/40 bg-warn-soft" : "border-default bg-surface-sunken",
      )}
    >
      {title && <p className="font-semibold text-primary">{title}</p>}
      {children}
    </aside>
  );
}
