#!/usr/bin/env bash
# The version of a crate of the workspace, from its manifest. With a tag, an error where the tag
# is not that crate's tag for that version.
#
#   tools/release/version.sh <crate> [tag]
set -euo pipefail
cd "$(dirname "$0")/../.."
version="$(grep -m1 '^version' "$1/Cargo.toml" | cut -d'"' -f2)"
if [[ $# -gt 1 && "$2" != "$1-v${version}" ]]; then
  echo "tag $2 does not match the version ${version} in $1/Cargo.toml" >&2
  exit 1
fi
echo "${version}"
