import fs from "node:fs";
import path from "node:path";
import { highlight } from "@/lib/shiki";
import { sourceUrl } from "@/lib/repo";

const ROOT = path.join(process.cwd(), "samples", "rust");

/**
 * A Rust sample and what it printed. The source is the file CI compiles and
 * runs against the crate at this commit, and the output is the file CI holds
 * that run to, so a page cannot show code that did not run.
 */
export async function Sample({ name }: { name: string }) {
  const file = `examples/${name}.rs`;
  const source = fs.readFileSync(path.join(ROOT, file), "utf8");
  const output = fs.readFileSync(path.join(ROOT, "expected", `${name}.txt`), "utf8");
  const html = await highlight(source, "rust");
  return (
    <figure className="my-6 overflow-hidden rounded-lg border border-default">
      <figcaption className="flex items-center justify-between gap-3 border-b border-default bg-surface-sunken px-4 py-2 text-xs text-muted">
        <span className="font-mono">{file}</span>
        <a
          href={sourceUrl(`site/samples/rust/${file}`)}
          target="_blank"
          rel="noreferrer"
          className="font-medium text-accent-text hover:underline"
        >
          Source
        </a>
      </figcaption>
      <div
        className="overflow-x-auto bg-surface-code p-4 font-mono text-[13px] leading-relaxed"
        dangerouslySetInnerHTML={{ __html: html }}
      />
      <div className="border-t border-default bg-surface-raised">
        <p className="px-4 pt-3 text-xs font-semibold tracking-wider text-muted uppercase">
          <code className="font-mono normal-case">cargo run --example {name}</code> prints
        </p>
        <pre className="overflow-x-auto px-4 pt-2 pb-4 font-mono text-[13px] leading-relaxed text-primary">
          {output.trimEnd()}
        </pre>
      </div>
    </figure>
  );
}
