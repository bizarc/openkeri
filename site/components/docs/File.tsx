import fs from "node:fs";
import path from "node:path";
import { RUST_PROJECT_LINES, wasmInstallLines } from "@/lib/install.mjs";
import { sourceUrl } from "@/lib/repo";
import { highlight } from "@/lib/shiki";

async function Block({ code, lang, caption, href }: { code: string; lang: string; caption?: string; href?: string }) {
  const html = await highlight(code, lang);
  return (
    <figure className="my-6 overflow-hidden rounded-lg border border-default">
      {caption && (
        <figcaption className="flex items-center justify-between gap-3 border-b border-default bg-surface-sunken px-4 py-2 text-xs text-muted">
          <span className="font-mono">{caption}</span>
          {href && (
            <a href={href} target="_blank" rel="noreferrer" className="font-medium text-accent-text hover:underline">
              Source
            </a>
          )}
        </figcaption>
      )}
      <div
        className="overflow-x-auto bg-surface-code p-4 font-mono text-[13px] leading-relaxed"
        dangerouslySetInnerHTML={{ __html: html }}
      />
    </figure>
  );
}

/** A file of the site, shown as it stands: a sample that CI runs, or a page that the site serves. */
export function File({ path: relative, lang }: { path: string; lang: string }) {
  const code = fs.readFileSync(path.join(/* turbopackIgnore: true */ process.cwd(), relative), "utf8");
  return <Block code={code} lang={lang} caption={path.basename(relative)} href={sourceUrl(`site/${relative}`)} />;
}

/** The install lines, from lib/install.mjs, which scripts/check-install.mjs runs in CI. */
export function Install({ kind }: { kind: "rust" | "wasm" }) {
  const lines = kind === "rust" ? RUST_PROJECT_LINES : wasmInstallLines();
  return <Block code={lines.join("\n")} lang="bash" />;
}
