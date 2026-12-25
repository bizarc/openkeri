#!/usr/bin/env bash
# Builds the shared library of openkeri-c for this machine, and puts it where the JVM library takes
# it from, in a directory with JNA's name for the platform.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
# As old a macOS as the other packages.
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"
cargo build --locked --release -p openkeri-c
case "$(rustc -vV | sed -n 's/^host: //p')" in
  x86_64-*-linux-gnu) platform=linux-x86-64 name=libopenkeri_c.so ;;
  aarch64-*-linux-gnu) platform=linux-aarch64 name=libopenkeri_c.so ;;
  x86_64-apple-darwin) platform=darwin-x86-64 name=libopenkeri_c.dylib ;;
  aarch64-apple-darwin) platform=darwin-aarch64 name=libopenkeri_c.dylib ;;
  x86_64-pc-windows-*) platform=win32-x86-64 name=openkeri_c.dll ;;
  *) echo "no name for this platform" >&2; exit 1 ;;
esac
to="packages/kotlin/openkeri/build/native/$platform"
mkdir -p "$to"
cp "${CARGO_TARGET_DIR:-target}/release/$name" "$to/"
echo "$to/$name"
