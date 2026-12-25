#!/usr/bin/env bash
# Builds the shared library of openkeri-c for each Android ABI, or for those named, and puts them
# where the Android library takes them from. It needs the Android NDK (ANDROID_NDK_HOME), and Rust
# with the targets below.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
tools="$(echo "${ANDROID_NDK_HOME:?the directory of the Android NDK}"/toolchains/llvm/prebuilt/*/bin)"
# As old as minSdk in openkeri-android/build.gradle.kts.
api=24
for abi in "${@:-arm64-v8a armeabi-v7a x86_64 x86}"; do
  for one in $abi; do
    case "$one" in
      arm64-v8a) target=aarch64-linux-android clang=aarch64-linux-android ;;
      armeabi-v7a) target=armv7-linux-androideabi clang=armv7a-linux-androideabi ;;
      x86_64) target=x86_64-linux-android clang=x86_64-linux-android ;;
      x86) target=i686-linux-android clang=i686-linux-android ;;
      *) echo "$one is not an ABI" >&2; exit 1 ;;
    esac
    name="${target//-/_}"
    upper="$(echo "$name" | tr '[:lower:]' '[:upper:]')"
    # Android 15 has devices with memory pages of 16 KB, and a library must be aligned for them.
    env "CC_$name=$tools/$clang$api-clang" "AR_$name=$tools/llvm-ar" \
      "CARGO_TARGET_${upper}_LINKER=$tools/$clang$api-clang" \
      "CARGO_TARGET_${upper}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384" \
      cargo build --locked --release -p openkeri-c --target "$target"
    to="packages/kotlin/openkeri-android/build/native/$one"
    mkdir -p "$to"
    cp "${CARGO_TARGET_DIR:-target}/$target/release/libopenkeri_c.so" "$to/"
    echo "$to"
  done
done
