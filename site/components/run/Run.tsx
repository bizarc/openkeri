import fs from "node:fs";
import path from "node:path";
import { RunCells, type Step } from "@/components/run/RunCells";
import { OPENKERI_VERSION } from "@/scripts/openkeri-version.mjs";

/**
 * The browser steps of a chapter. The sample is the file CI runs in Node
 * against the released WebAssembly build; the page runs the same file against
 * the same build, in the reader's browser.
 */
export function Run({ sample }: { sample: string }) {
  const file = path.join(process.cwd(), "samples", "browser", `${sample}.json`);
  const { title, steps } = JSON.parse(fs.readFileSync(file, "utf8")) as { title: string; steps: Step[] };
  return <RunCells title={title} steps={steps} version={OPENKERI_VERSION} />;
}
