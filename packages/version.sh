#!/usr/bin/env bash
# The packages have one version. An error where one of them has another, or where it is not the
# version given.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
python="$(sed -n 's/^version = "\(.*\)"$/\1/p' python/pyproject.toml)"
node="$(sed -n 's/^  "version": "\(.*\)",$/\1/p' node/package.json)"
kotlin="$(sed -n 's/^ *version = "\(.*\)"$/\1/p' kotlin/build.gradle.kts)"
for one in "$node" "$kotlin" "${1:-$python}"; do
  [[ "$one" == "$python" ]] || { echo "versions differ: $python, $node, $kotlin, ${1:-}" >&2; exit 1; }
done
echo "$python"
