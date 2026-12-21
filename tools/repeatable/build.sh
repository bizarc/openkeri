#!/usr/bin/env bash
# Builds what a release publishes, so that two builds of one commit are the
# same bytes: the WebAssembly package (openkeri-wasm-<version>.tar.gz), the
# recovery page (openkeri-recovery-<version>.html) and SHA256SUMS.txt.
# release.yml runs this script, and so does repeatable.yml, twice.
#
# Usage: tools/repeatable/build.sh [out-dir]    (default: dist)
#
# It needs the Rust version in tools/repeatable/rust-version with the
# wasm32-unknown-unknown target, wasm-pack 0.13.1 and python3. Each build
# fixes what would differ between machines:
# - the time: SOURCE_DATE_EPOCH, by default the time of the last commit;
# - paths in the WebAssembly: the checkout, the target directory and
#   CARGO_HOME are remapped to /openkeri, /target and /cargo;
# - the tarball: tools/repeatable/pack.py writes it, with fixed order,
#   times, owners and modes.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${root}"

out="${1:-dist}"
if [[ -e "${out}" && -n "$(ls -A "${out}")" ]]; then
  echo "${out} is not empty: give an empty or new directory" >&2
  exit 1
fi
mkdir -p "${out}"
out="$(cd "${out}" && pwd)"

fail() { echo "$*" >&2; exit 1; }

version="$(grep -m1 '^version' Cargo.toml | cut -d'"' -f2)"

rust="$(tr -d '[:space:]' < tools/repeatable/rust-version)"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-${rust}}"
have="$(rustc --version | cut -d' ' -f2)"
[[ "${have}" == "${rust}" ]] || fail "rustc is ${have}; a repeatable build uses ${rust} (tools/repeatable/rust-version)"
pack="$(wasm-pack --version)"
[[ "${pack}" == "wasm-pack 0.13.1" ]] || fail "${pack}: a repeatable build uses wasm-pack 0.13.1"

# Flags of the caller's would change the build, and cargo would drop them for
# the ones set here without a word.
[[ -z "${RUSTFLAGS:-}" && -z "${CARGO_ENCODED_RUSTFLAGS:-}" ]] || fail "unset RUSTFLAGS and CARGO_ENCODED_RUSTFLAGS: a repeatable build sets its own"

export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
cargo_home="${CARGO_HOME:-${HOME}/.cargo}"
target="${CARGO_TARGET_DIR:-${root}/target}"
# Where several match, rustc applies the last, so the target directory wins
# over the checkout that holds it. The unit separator keeps paths with spaces whole.
sep=$'\x1f'
export CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${root}=/openkeri${sep}--remap-path-prefix=${target}=/target${sep}--remap-path-prefix=${cargo_home}=/cargo"

echo "openkeri ${version}, rustc ${have}, ${pack}, SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"

# One build for a page and for Node: an ES module that takes the compiled
# bytes, or their address, when it starts.
wasm-pack build --release --target web --out-dir "${out}/stage/web" --out-name openkeri -- --locked --features wasm
rm -f "${out}/stage/web/.gitignore" "${out}/stage/web/README.md" "${out}/stage/web/LICENSE"
cat > "${out}/stage/web/package.json" <<EOF
{
  "name": "openkeri-wasm",
  "version": "${version}",
  "private": true,
  "type": "module",
  "main": "openkeri.js",
  "types": "openkeri.d.ts"
}
EOF
cp LICENSE "${out}/stage/LICENSE"

# The recovery page: one HTML file that holds the WebAssembly, so it opens
# from a file with the network off.
wasm-pack build --release --target no-modules --out-dir "${out}/nomodules" --out-name openkeri -- --locked --features wasm
python3 tools/recovery/build.py "${out}/nomodules" "${version}" "${out}/openkeri-recovery-${version}.html"

python3 tools/repeatable/pack.py "${out}/stage" "${out}/openkeri-wasm-${version}.tar.gz"

sha256() { if command -v sha256sum > /dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
(cd "${out}" && sha256 "openkeri-wasm-${version}.tar.gz" "openkeri-recovery-${version}.html" > SHA256SUMS.txt)
cat "${out}/SHA256SUMS.txt"
