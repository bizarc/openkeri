// Prints what one engine's run of the checks found, and whether every vector held.

export function report(result) {
  console.log(`${result.engine}`);
  console.log(`  Ed25519 by ${result.ed25519}; ${result.checks} checks in ${result.seconds} s`);
  for (const [kind, by] of Object.entries(result.counts)) {
    console.log(`  ${kind}: ${Object.entries(by).map(([via, n]) => `${n} by ${via}`).join(", ")}`);
  }
  for (const f of result.failures) {
    console.log(`  DIFFERS ${f.kind} "${f.name}" by ${f.via}, ${f.what}: got ${JSON.stringify(f.got)}, want ${JSON.stringify(f.want)}`);
  }
  const held = result.failures.length === 0 && result.checks > 0;
  console.log(held ? "  every vector holds" : `  ${result.failures.length} difference(s)`);
  return held;
}
