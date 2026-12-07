"use client";

import { useCallback, useState } from "react";
import { Play, RotateCcw } from "lucide-react";
import { cn } from "@/lib/cn";
import { loadOpenkeri } from "@/lib/openkeri-wasm";
import { failures, needs, resolve } from "@/lib/steps.mjs";

export interface Step {
  id: string;
  title: string;
  note: string;
  operation: string;
  arguments: Record<string, unknown>;
  expect?: Record<string, unknown>;
}

type Answers = Record<string, unknown>;

interface Shown {
  answer?: unknown;
  /** A fault of the page or of the arguments as typed, not an answer of the crate. */
  fault?: string;
  /** What the sample expected and did not get. Absent while a step's arguments are changed. */
  differs?: string[];
  /** The arguments, as typed, that gave this answer. */
  ranWith?: string;
}

function pretty(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

/** A note's text with `code` spans. */
function Words({ text }: { text: string }) {
  return (
    <>
      {text.split("`").map((part, i) =>
        i % 2 ? (
          <code key={i} className="rounded-sm border border-subtle bg-surface-sunken px-1 font-mono text-[0.9em] text-primary">
            {part}
          </code>
        ) : (
          part
        ),
      )}
    </>
  );
}

/**
 * The steps of a browser sample, each a call to the JSON interface that the
 * reader can change and run. A step's arguments may name an earlier step's
 * answer as `${id.path}`; a step runs the steps it names first.
 */
export function RunCells({ title, steps, version }: { title: string; steps: Step[]; version: string }) {
  const [texts, setTexts] = useState<string[]>(() => steps.map((s) => pretty(s.arguments)));
  const [shown, setShown] = useState<Record<string, Shown>>({});
  const [busy, setBusy] = useState(false);
  const [loadFault, setLoadFault] = useState<string | null>(null);

  const run = useCallback(
    async (targets: number[], fresh: boolean) => {
      setBusy(true);
      setLoadFault(null);
      try {
        const call = await loadOpenkeri();
        const answers: Answers = {};
        const next: Record<string, Shown> = fresh ? {} : { ...shown };
        if (!fresh) {
          for (const [id, s] of Object.entries(shown)) if (s.answer !== undefined) answers[id] = s.answer;
        }
        // One pass: a step runs when it is asked for, has no answer, has arguments that were
        // changed since it ran, or reads a step that ran again in this pass.
        const done = new Map<number, { ok: boolean; ran: boolean }>();
        const runOne = (index: number, forced: boolean): { ok: boolean; ran: boolean } => {
          const before = done.get(index);
          if (before) return before;
          const step = steps[index];
          const fail = (fault: string) => {
            next[step.id] = { fault };
            delete answers[step.id];
            const result = { ok: false, ran: true };
            done.set(index, result);
            return result;
          };
          let args: unknown;
          try {
            args = JSON.parse(texts[index]);
          } catch (e) {
            return fail(`The arguments are not JSON: ${(e as Error).message}`);
          }
          let stale = forced || !(step.id in answers) || next[step.id]?.ranWith !== texts[index];
          for (const id of needs(args)) {
            const dep = steps.findIndex((s) => s.id === id);
            if (dep === -1 || dep >= index) return fail(`No earlier step is named '${id}'.`);
            const read = runOne(dep, false);
            if (!read.ok) return fail(`The step '${id}', which this step reads, did not run.`);
            stale = stale || read.ran;
          }
          if (!stale) {
            const result = { ok: true, ran: false };
            done.set(index, result);
            return result;
          }
          try {
            const answer = JSON.parse(call(step.operation, JSON.stringify(resolve(args, answers))));
            answers[step.id] = answer;
            next[step.id] = { answer, ranWith: texts[index] };
            const result = { ok: true, ran: true };
            done.set(index, result);
            return result;
          } catch (e) {
            return fail((e as Error).message);
          }
        };
        for (const index of targets) runOne(index, true);
        // A step is held to what the chapter says only while every step is as the chapter wrote it.
        const asWritten = steps.every((s, i) => texts[i] === pretty(s.arguments));
        for (const step of steps) {
          const held = next[step.id];
          if (held?.answer === undefined) continue;
          held.differs = asWritten
            ? failures({ ...step, expect: { ok: true, ...step.expect } }, held.answer, answers)
            : undefined;
        }
        setShown(next);
      } catch (e) {
        setLoadFault(`The WebAssembly build did not load: ${(e as Error).message}`);
      } finally {
        setBusy(false);
      }
    },
    [shown, steps, texts],
  );

  const reset = () => {
    setTexts(steps.map((s) => pretty(s.arguments)));
    setShown({});
    setLoadFault(null);
  };

  return (
    <section aria-label={title} className="my-8 rounded-xl border border-default bg-surface-raised">
      <header className="flex flex-wrap items-center gap-3 border-b border-default px-4 py-3">
        <div className="min-w-0 flex-1">
          <p className="font-semibold text-primary">{title}</p>
          <p className="text-xs text-muted">
            Runs in this page: openkeri {version} as WebAssembly. Nothing leaves your browser.
          </p>
        </div>
        <button
          type="button"
          onClick={reset}
          className="inline-flex items-center gap-1.5 rounded-md border border-default px-3 py-1.5 text-sm text-secondary transition-colors hover:border-strong hover:text-primary"
        >
          <RotateCcw className="h-3.5 w-3.5" aria-hidden />
          Reset
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => run(steps.map((_, i) => i), true)}
          className="inline-flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-sm font-medium text-accent-fg transition-colors hover:bg-accent-hover disabled:opacity-60"
        >
          <Play className="h-3.5 w-3.5" aria-hidden />
          Run all {steps.length} steps
        </button>
      </header>

      {loadFault && (
        <p role="alert" className="border-b border-default bg-err-soft px-4 py-2 text-sm text-err">
          {loadFault}
        </p>
      )}

      <ol className="divide-y divide-subtle">
        {steps.map((step, index) => {
          const result = shown[step.id];
          const answer = result?.answer as { ok?: boolean } | undefined;
          const rows = Math.min(14, texts[index].split("\n").length);
          return (
            <li key={step.id} className="px-4 py-4">
              <div className="flex items-start gap-3">
                <span className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-accent-soft text-xs font-semibold text-accent-text">
                  {index + 1}
                </span>
                <div className="min-w-0 flex-1">
                  <p className="font-medium text-primary">{step.title}</p>
                  <p className="mt-0.5 text-sm text-secondary">
                    <Words text={step.note} />
                  </p>
                  <div className="mt-3 overflow-hidden rounded-lg border border-default bg-surface-code">
                    <div className="flex items-center justify-between gap-2 border-b border-subtle px-3 py-1.5">
                      <label htmlFor={`${title}-${step.id}`} className="font-mono text-xs text-muted">
                        <span className="text-secondary">{step.id}</span> = call(
                        <span className="text-accent-text">&quot;{step.operation}&quot;</span>, arguments)
                      </label>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => run([index], false)}
                        className="inline-flex items-center gap-1 rounded-md border border-default bg-surface-page px-2 py-1 text-xs font-medium text-primary transition-colors hover:border-strong disabled:opacity-60"
                      >
                        <Play className="h-3 w-3" aria-hidden />
                        Run
                      </button>
                    </div>
                    <textarea
                      id={`${title}-${step.id}`}
                      value={texts[index]}
                      onChange={(e) => setTexts((old) => old.map((t, i) => (i === index ? e.target.value : t)))}
                      rows={rows}
                      spellCheck={false}
                      className="block w-full resize-y bg-transparent px-3 py-2 font-mono text-[13px] leading-relaxed text-primary outline-none"
                    />
                  </div>

                  {result?.fault && (
                    <p role="alert" className="mt-2 rounded-md bg-err-soft px-3 py-2 text-sm text-err">
                      {result.fault}
                    </p>
                  )}
                  {answer !== undefined && (
                    <div className="mt-2 overflow-hidden rounded-lg border border-default">
                      <p
                        className={cn(
                          "border-b border-subtle px-3 py-1.5 text-xs font-medium",
                          answer.ok ? "bg-ok-soft text-ok" : "bg-warn-soft text-warn",
                        )}
                      >
                        {answer.ok ? "Answered" : "Refused"}
                        {result?.differs?.length === 0 && step.expect && " · as this chapter says"}
                      </p>
                      <pre className="max-h-96 overflow-auto bg-surface-page px-3 py-2 font-mono text-[13px] leading-relaxed break-all whitespace-pre-wrap text-primary">
                        {pretty(answer)}
                      </pre>
                      {result?.differs && result.differs.length > 0 && (
                        <ul className="border-t border-subtle bg-err-soft px-3 py-2 text-xs text-err">
                          {result.differs.map((line) => (
                            <li key={line}>Not as this chapter says: {line}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  )}
                </div>
              </div>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
