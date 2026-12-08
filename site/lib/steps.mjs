// The browser samples are data: a list of calls to the JSON interface, where
// a later call's arguments may name an earlier call's answer as `${id.path}`.
// This file resolves those names and reads a path out of an answer. The page
// (components/run/RunCells.tsx) and the CI runner
// (scripts/run-browser-samples.mjs) both use it, so what CI checks is what
// the page runs.

/** The value at a dotted path, for example `identifiers.0.keys.0`. `length` reads a list's length. */
export function at(value, path) {
  let here = value;
  for (const part of path.split(".")) {
    if (here === null || here === undefined) return undefined;
    here = here[part];
  }
  return here;
}

const WHOLE = /^\$\{([^}]+)\}$/;
const PART = /\$\{([^}]+)\}/g;

function lookup(name, answers) {
  const dot = name.indexOf(".");
  const id = dot === -1 ? name : name.slice(0, dot);
  if (!(id in answers)) throw new Error(`the step '${id}' has not run`);
  const found = dot === -1 ? answers[id] : at(answers[id], name.slice(dot + 1));
  if (found === undefined) throw new Error(`'${name}' is not in the answer of the step '${id}'`);
  return found;
}

/**
 * Arguments with every `${id.path}` replaced. A string that is one name alone
 * takes the value as it is (a number stays a number); inside longer text the
 * value is written as text.
 */
export function resolve(value, answers) {
  if (typeof value === "string") {
    const whole = WHOLE.exec(value);
    if (whole) return lookup(whole[1], answers);
    return value.replace(PART, (_, name) => {
      const found = lookup(name, answers);
      return typeof found === "string" ? found : JSON.stringify(found);
    });
  }
  if (Array.isArray(value)) return value.map((v) => resolve(v, answers));
  if (value && typeof value === "object") {
    // A key may name an answer too, as where a map is keyed by an identifier a step made.
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [String(resolve(k, answers)), resolve(v, answers)]),
    );
  }
  return value;
}

/** The ids of the steps whose answers these arguments name. */
export function needs(value, found = new Set()) {
  if (typeof value === "string") {
    for (const match of value.matchAll(PART)) found.add(match[1].split(".")[0]);
  } else if (Array.isArray(value)) {
    value.forEach((v) => needs(v, found));
  } else if (value && typeof value === "object") {
    Object.entries(value).forEach(([k, v]) => {
      needs(k, found);
      needs(v, found);
    });
  }
  return found;
}

/** What a step expected and did not get, as sentences; empty when it holds. */
export function failures(step, answer, answers = {}) {
  const out = [];
  for (const [path, named] of Object.entries(step.expect ?? {})) {
    const want = resolve(named, answers);
    const got = at(answer, path);
    if (JSON.stringify(got) !== JSON.stringify(want)) {
      out.push(`${step.id}: ${path} is ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`);
    }
  }
  return out;
}
