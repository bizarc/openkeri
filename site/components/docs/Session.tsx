import fs from "node:fs";
import path from "node:path";
import { sourceUrl } from "@/lib/repo";

const ROOT = path.join(process.cwd(), "samples", "shell");

/**
 * A shell sample: the commands of a file, and what each answered. CI runs the
 * file with the binaries built at this commit and holds the session to the
 * text shown here, so a page cannot show a command that did not run.
 */
export function Session({ name }: { name: string }) {
  const file = `${name}.sh`;
  const session = fs.readFileSync(path.join(ROOT, "expected", `${name}.txt`), "utf8");
  return (
    <figure className="my-6 overflow-hidden rounded-lg border border-default">
      <figcaption className="flex items-center justify-between gap-3 border-b border-default bg-surface-sunken px-4 py-2 text-xs text-muted">
        <span className="font-mono">{file}</span>
        <a
          href={sourceUrl(`site/samples/shell/${file}`)}
          target="_blank"
          rel="noreferrer"
          className="font-medium text-accent-text hover:underline"
        >
          Source
        </a>
      </figcaption>
      <pre className="overflow-x-auto bg-surface-code p-4 font-mono text-code leading-relaxed text-primary">
        {session.trimEnd().split("\n").map((line, i) => (
          <span key={i} className={line.startsWith("#") ? "text-muted" : line.startsWith("$ ") ? "font-semibold" : undefined}>
            {line}
            {"\n"}
          </span>
        ))}
      </pre>
    </figure>
  );
}
