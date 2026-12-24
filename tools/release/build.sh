#!/usr/bin/env bash
# Builds the binary of openkeri-serve or openkeri-cli for the machine it runs on, tries it, and
# puts it in an archive with its README and the licence. It publishes nothing.
#
#   tools/release/build.sh <crate> <target> <directory>
#
# gives <directory>/<crate>-<version>-<target>.tar.gz. `target` is a Rust target triple.
set -euo pipefail
cd "$(dirname "$0")/../.."
crate="$1" target="$2" out="$3"
case "${crate}" in
  openkeri-serve) binary=openkeri-serve ;;
  openkeri-cli) binary=openkeri ;;
  *) echo "no binary is released for '${crate}'" >&2; exit 1 ;;
esac
version="$(tools/release/version.sh "${crate}")"

# The oldest macOS the binary runs on. On Linux that is set by the C library of the machine.
export MACOSX_DEPLOYMENT_TARGET=11.0
CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --locked --release -p "${crate}" --target "${target}"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
name="${crate}-${version}-${target}"
mkdir -p "${work}/${name}" "${out}"
cp "target/${target}/release/${binary}" LICENSE "${crate}/README.md" "${work}/${name}/"

# The binary runs.
case "${crate}" in
  openkeri-serve) "${work}/${name}/${binary}" key "${work}/try.key" > /dev/null ;;
  openkeri-cli) "${work}/${name}/${binary}" --help > /dev/null ;;
esac

tar -czf "${out}/${name}.tar.gz" -C "${work}" "${name}"
echo "${out}/${name}.tar.gz"
