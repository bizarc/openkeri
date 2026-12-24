#!/usr/bin/env bash
# Compiles and runs every Rust sample of the site against the crate at this
# commit, and holds what each prints to the file of the same name in
# samples/rust/expected/. A chapter shows both files, so a page cannot show
# code that did not run or output that the code did not print.
#
#   scripts/run-rust-samples.sh            check
#   scripts/run-rust-samples.sh --write    write the expected files again
set -euo pipefail
cd "$(dirname "$0")/../samples/rust"

failed=0
for source in examples/*.rs; do
  name="$(basename "${source}" .rs)"
  printed="$(cargo run --locked --quiet --example "${name}")"
  if [[ "${1:-}" == "--write" ]]; then
    printf '%s\n' "${printed}" > "expected/${name}.txt"
    echo "wrote expected/${name}.txt"
  elif [[ "${printed}" == "$(cat "expected/${name}.txt")" ]]; then
    echo "ok    ${name}"
  else
    echo "FAIL  ${name}: the output is not expected/${name}.txt"
    diff <(printf '%s\n' "${printed}") "expected/${name}.txt" || true
    failed=1
  fi
done
exit "${failed}"
