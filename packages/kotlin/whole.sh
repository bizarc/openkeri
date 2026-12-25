#!/usr/bin/env bash
# Runs a publishing task of Gradle, once the libraries of all platforms are in place: a jar that
# lacks one works on the machine that made it and fails on another.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
for one in \
  openkeri/build/native/{linux-x86-64,linux-aarch64}/libopenkeri_c.so \
  openkeri/build/native/{darwin-x86-64,darwin-aarch64}/libopenkeri_c.dylib \
  openkeri/build/native/win32-x86-64/openkeri_c.dll \
  openkeri-android/build/native/{arm64-v8a,armeabi-v7a,x86_64,x86}/libopenkeri_c.so; do
  test -s "$one" || { echo "no $one" >&2; exit 1; }
done
: "${ANDROID_HOME:?the Android library needs the Android SDK}"
gradle "$@"
