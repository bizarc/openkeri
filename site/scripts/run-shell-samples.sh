#!/usr/bin/env bash
# Runs every shell sample of the site with the binaries built from this
# commit, and holds what each prints to the file of the same name in
# samples/shell/expected/. A chapter shows that file: the commands and what
# they answered.
#
# A sample is a list of blocks with an empty line between them. Each block is
# printed after an empty line, its first comment lines as they are, with "$ " before its first command line, and
# then run. A block whose last command fails ends the sample as failed. A block
# whose first line is "# hidden" is run and not printed: it holds what a
# reader does by hand, such as waiting for a service to start. Each sample
# runs in an empty directory, with `openkeri` and `openkeri-serve` on its
# PATH and the repository named by OPENKERI, with the library of `openkeri-c`
# built in its target/debug. The services it started are stopped when it ends.
#
#   scripts/run-shell-samples.sh            check
#   scripts/run-shell-samples.sh --write    write the expected files again
set -euo pipefail
site="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "${site}/.." && pwd)"

(cd "${repo}" && cargo build --locked --quiet -p openkeri-cli -p openkeri-serve -p openkeri-c)
bin="${repo}/target/debug"

# Runs one sample and prints its session.
session() {
  local work
  work="$(mktemp -d)"
  (
    cd "${work}"
    export PATH="${bin}:${PATH}" HOME="${work}" OPENKERI="${repo}"
    unset OPENKERI_HOME OPENKERI_STORE OPENKERI_PASSCODE OPENKERI_PASSCODE_FILE
    trap 'kill $(jobs -p) 2>/dev/null || true; wait 2>/dev/null || true' EXIT
    block=""
    shown=0
    run() {
      [[ -z "${block}" ]] && return 0
      if [[ "${block}" != "# hidden"* ]]; then
        local first=1 line
        [[ "${shown}" == 1 ]] && printf '\n'
        shown=1
        while IFS= read -r line; do
          if [[ "${first}" == 1 && "${line}" == "#"* ]]; then
            printf '%s\n' "${line}"
          elif [[ "${first}" == 1 ]]; then
            printf '$ %s\n' "${line}"
            first=0
          else
            printf '  %s\n' "${line}"
          fi
        done <<< "${block}"
      fi
      eval "${block}" || exit 1
      block=""
    }
    while IFS= read -r line || [[ -n "${line}" ]]; do
      if [[ -z "${line}" ]]; then
        run
      elif [[ -z "${block}" ]]; then
        block="${line}"
      else
        block+=$'\n'"${line}"
      fi
    done < "$1"
    run
  ) 2>&1
  local status=$?
  rm -rf "${work}"
  return "${status}"
}

failed=0
for source in "${site}"/samples/shell/*.sh; do
  name="$(basename "${source}" .sh)"
  expected="${site}/samples/shell/expected/${name}.txt"
  printed="$(session "${source}")" || { echo "FAIL  ${name}: a command failed"; printf '%s\n' "${printed}"; failed=1; continue; }
  if [[ "${1:-}" == "--write" ]]; then
    printf '%s\n' "${printed}" > "${expected}"
    echo "wrote expected/${name}.txt"
  elif [[ "${printed}" == "$(cat "${expected}")" ]]; then
    echo "ok    ${name}"
  else
    echo "FAIL  ${name}: the session is not expected/${name}.txt"
    diff <(printf '%s\n' "${printed}") "${expected}" || true
    failed=1
  fi
done
exit "${failed}"
