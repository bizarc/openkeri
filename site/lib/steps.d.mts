export function at(value: unknown, path: string): unknown;
export function resolve<T>(value: T, answers: Record<string, unknown>): T;
export function needs(value: unknown, found?: Set<string>): Set<string>;
export function failures(
  step: { id: string; expect?: Record<string, unknown> },
  answer: unknown,
  answers?: Record<string, unknown>,
): string[];
