import { sourceUrl } from "@/lib/repo";

/** The line that says which file of the repository a page is rendered from. */
export function Rendered({ files }: { files: string[] }) {
  return (
    <p className="mt-4 rounded-lg border border-default bg-surface-sunken px-4 py-2.5 text-sm text-secondary">
      This page is rendered from{" "}
      {files.map((file, i) => (
        <span key={file}>
          {i > 0 && (i === files.length - 1 ? " and " : ", ")}
          <a href={sourceUrl(file)} target="_blank" rel="noreferrer" className="font-mono font-medium text-accent-text hover:underline">
            {file}
          </a>
        </span>
      ))}{" "}
      at the commit this site is built from. Nothing on it is typed in by hand.
    </p>
  );
}
