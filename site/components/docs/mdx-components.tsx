import Link from "next/link";
import type { ComponentPropsWithoutRef } from "react";
import { cn } from "@/lib/cn";

/**
 * A link written in one of the repository's own files, turned into the page
 * of this site that renders the file it names.
 */
function local(href: string): string {
  const table = /^(?:\.\/)?(?:conformance\/)?(keri|cesr|acdc)\.md(#.*)?$/.exec(href);
  if (table) return `/reference/conformance/${table[1]}/${table[2] ?? ""}`;
  if (/^(?:\.\.\/)?ROADMAP\.md/.test(href)) return "/reference/roadmap/";
  if (/^(?:\.\.\/)?CONFORMANCE\.md/.test(href)) return "/reference/conformance/";
  return href;
}

/** Element overrides for rendered MDX and Markdown. Everything reads the design tokens. */
export const mdxComponents = {
  h1: (p: ComponentPropsWithoutRef<"h1">) => (
    <h1 {...p} className={cn("mt-0 mb-6 scroll-mt-24 text-3xl font-semibold tracking-tight text-primary", p.className)} />
  ),
  h2: (p: ComponentPropsWithoutRef<"h2">) => (
    <h2
      {...p}
      className={cn(
        "mt-12 mb-4 scroll-mt-24 border-b border-subtle pb-2 text-xl font-semibold tracking-tight text-primary",
        p.className,
      )}
    />
  ),
  h3: (p: ComponentPropsWithoutRef<"h3">) => (
    <h3 {...p} className={cn("mt-8 mb-3 scroll-mt-24 text-base font-semibold text-primary", p.className)} />
  ),
  h4: (p: ComponentPropsWithoutRef<"h4">) => (
    <h4 {...p} className={cn("mt-6 mb-2 scroll-mt-24 font-semibold text-primary", p.className)} />
  ),
  p: (p: ComponentPropsWithoutRef<"p">) => (
    <p {...p} className={cn("my-4 leading-relaxed text-secondary", p.className)} />
  ),
  a: ({ href = "", ...p }: ComponentPropsWithoutRef<"a">) => {
    const to = local(href);
    const className = cn(
      "font-medium text-accent-text underline decoration-accent-text/30 underline-offset-2 transition-colors hover:decoration-accent-text",
      p.className,
    );
    if (/^https?:\/\//.test(to)) {
      return <a href={to} target="_blank" rel="noreferrer" {...p} className={className} />;
    }
    if (to.startsWith("#")) return <a href={to} {...p} className={className} />;
    return <Link href={to} {...p} className={className} />;
  },
  ul: (p: ComponentPropsWithoutRef<"ul">) => (
    <ul {...p} className={cn("my-4 list-disc space-y-2 pl-6 text-secondary", p.className)} />
  ),
  ol: (p: ComponentPropsWithoutRef<"ol">) => (
    <ol {...p} className={cn("my-4 list-decimal space-y-2 pl-6 text-secondary", p.className)} />
  ),
  li: (p: ComponentPropsWithoutRef<"li">) => (
    <li {...p} className={cn("leading-relaxed [&>ul]:my-2 [&>ol]:my-2", p.className)} />
  ),
  strong: (p: ComponentPropsWithoutRef<"strong">) => (
    <strong {...p} className={cn("font-semibold text-primary", p.className)} />
  ),
  blockquote: (p: ComponentPropsWithoutRef<"blockquote">) => (
    <blockquote
      {...p}
      className={cn(
        "my-6 rounded-r-md border-l-2 border-accent bg-surface-sunken px-4 py-3 text-sm text-secondary [&>p]:my-1",
        p.className,
      )}
    />
  ),
  hr: (p: ComponentPropsWithoutRef<"hr">) => <hr {...p} className={cn("my-10 border-subtle", p.className)} />,
  table: (p: ComponentPropsWithoutRef<"table">) => (
    // tabIndex lets a keyboard user scroll a wide table; the role and label name the stop.
    <div
      tabIndex={0}
      role="region"
      aria-label="Table, scrolls horizontally"
      className="my-6 overflow-x-auto rounded-lg border border-default"
    >
      <table {...p} className={cn("w-full border-collapse text-sm", p.className)} />
    </div>
  ),
  th: (p: ComponentPropsWithoutRef<"th">) => (
    <th
      {...p}
      className={cn(
        "border-b border-default bg-surface-sunken px-3 py-2.5 text-left font-semibold whitespace-nowrap text-primary",
        p.className,
      )}
    />
  ),
  td: (p: ComponentPropsWithoutRef<"td">) => (
    <td {...p} className={cn("border-b border-subtle px-3 py-2.5 align-top text-secondary", p.className)} />
  ),
  pre: (p: ComponentPropsWithoutRef<"pre">) => (
    <pre
      {...p}
      className={cn(
        "my-6 overflow-x-auto rounded-lg border border-default bg-surface-code p-4 font-mono text-[13px] leading-relaxed",
        p.className,
      )}
    />
  ),
  code: (p: ComponentPropsWithoutRef<"code">) => {
    // A fenced block's code sits in a highlighted <pre>; only inline code gets the chip.
    const inBlock = typeof p.className === "string" && p.className.includes("language-");
    const block = inBlock || (p as { "data-language"?: string })["data-language"];
    if (block) return <code {...p} />;
    return (
      <code
        {...p}
        className={cn(
          "rounded-sm border border-subtle bg-surface-sunken px-1 py-0.5 font-mono text-[0.85em] break-words text-primary [pre_&]:border-0 [pre_&]:bg-transparent [pre_&]:p-0 [pre_&]:text-[1em] [pre_&]:break-normal",
          p.className,
        )}
      />
    );
  },
};
