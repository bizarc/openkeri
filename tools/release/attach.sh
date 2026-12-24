#!/usr/bin/env bash
# Adds the files of a directory to a tag's release, then downloads them and checks them against
# their SHA256SUMS.txt. The release may have been made by hand, with its notes, before this runs
# or during it; where there is none, it makes one, not marked Latest. GH_REPO names the
# repository.
#
#   tools/release/attach.sh <tag> <directory>
set -euo pipefail
tag="$1" from="$2"

gh release view "${tag}" > /dev/null 2>&1 \
  || gh release create "${tag}" --verify-tag --latest=false \
    --title "${tag%-v*} ${tag##*-v}" \
    --notes "Binaries for Linux and macOS. Check each file against SHA256SUMS.txt." \
  || gh release view "${tag}" > /dev/null
gh release upload "${tag}" "${from}"/*

back="$(mktemp -d)"
trap 'rm -rf "${back}"' EXIT
gh release download "${tag}" --dir "${back}"
(cd "${back}" && sha256sum --check --strict SHA256SUMS.txt)
