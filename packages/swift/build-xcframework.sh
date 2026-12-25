#!/usr/bin/env bash
# Builds OpenKERIC.xcframework: the native library for iPhone, the simulator and the Mac. It needs
# Xcode, and Rust with the five targets below.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$here/../.."
target="${CARGO_TARGET_DIR:-$PWD/target}"
# As old as Package.swift says.
export IPHONEOS_DEPLOYMENT_TARGET=13.0 MACOSX_DEPLOYMENT_TARGET=11.0
targets=(aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios aarch64-apple-darwin x86_64-apple-darwin)
for one in "${targets[@]}"; do
  cargo rustc --locked --release -p openkeri-c --crate-type staticlib --target "$one"
done

work="$(mktemp -d "${TMPDIR:-/tmp}/openkeri-xc.XXXXXX")"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work"/{headers,ios,simulator,mac}
cp openkeri-c/include/openkeri.h "$work/headers/"
printf 'module COpenKERI {\n    header "openkeri.h"\n    export *\n}\n' > "$work/headers/module.modulemap"
built() { echo "$target/$1/release/libopenkeri_c.a"; }
lipo -create "$(built aarch64-apple-ios)" -output "$work/ios/libopenkeri_c.a"
lipo -create "$(built aarch64-apple-ios-sim)" "$(built x86_64-apple-ios)" -output "$work/simulator/libopenkeri_c.a"
lipo -create "$(built aarch64-apple-darwin)" "$(built x86_64-apple-darwin)" -output "$work/mac/libopenkeri_c.a"

arguments=()
for slice in ios simulator mac; do
  strip -S "$work/$slice/libopenkeri_c.a" 2> /dev/null
  arguments+=(-library "$work/$slice/libopenkeri_c.a" -headers "$work/headers")
done
rm -rf "$here/OpenKERIC.xcframework"
xcodebuild -create-xcframework "${arguments[@]}" -output "$here/OpenKERIC.xcframework"
du -sh "$here/OpenKERIC.xcframework"
