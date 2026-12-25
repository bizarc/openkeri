#!/usr/bin/env bash
# Builds interface.c against the shared library and the static one, as C11 and as C++17, and runs
# each. On Linux and macOS, and on Windows in Git's bash with clang. `CARGO_TARGET_DIR`, `CC` and
# `CXX` are read as usual. `VALGRIND=1` runs the program linked with the static library under
# Valgrind, which must find no error and no leak.
set -euo pipefail
cd "$(dirname "$0")/../.."
target="${CARGO_TARGET_DIR:-target}"
[[ "$target" = /* || "$target" = [A-Za-z]:* ]] || target="$PWD/$target"
out="$target/release"
work="$(mktemp -d "${TMPDIR:-/tmp}/openkeri-c.XXXXXX")"
trap 'rm -rf "$work"' EXIT

# The system libraries that a program linked with the static library names too.
CARGO_TERM_COLOR=never cargo rustc --locked --release -p openkeri-c --crate-type staticlib -- --print native-static-libs \
  2> "$work/libraries" || { cat "$work/libraries"; exit 1; }
libraries="$(sed -n 's/^note: native-static-libs: //p' "$work/libraries" | tr -d '\r')"
[[ -n "$libraries" ]] || { echo "no list of system libraries"; cat "$work/libraries"; exit 1; }
cargo build --locked --release -p openkeri-c

source=openkeri-c/tests/interface.c
strict=(-Wall -Wextra -Werror -pedantic -I openkeri-c/include)
case "$(uname -s)" in
  MINGW* | MSYS*)
    cc="${CC:-clang}" cxx="${CXX:-clang++}"
    # Rust's libraries use the shared C runtime. clang links the static one too unless told not to.
    strict+=(-fms-runtime-lib=dll "-Wl,/nodefaultlib:libcmt")
    shared=("$out/openkeri_c.dll.lib")
    static=("$out/openkeri_c.lib")
    for library in $libraries; do
      case "$library" in
        /*) static+=("-Wl,$library") ;;
        *) static+=("-l${library%.lib}") ;;
      esac
    done
    # Git's bash rewrites an argument that starts like a path.
    export MSYS2_ARG_CONV_EXCL='-Wl,'
    # Windows finds a shared library by the search path of programs.
    export PATH="$PATH:$(cygpath -u "$out")"
    ;;
  *)
    cc="${CC:-cc}" cxx="${CXX:-c++}"
    shared=(-L "$out" -lopenkeri_c "-Wl,-rpath,$out")
    # shellcheck disable=SC2206  # the names are separate arguments
    static=("$out/libopenkeri_c.a" $libraries)
    ;;
esac
# The names a compiler takes for C++ go by the end of the file name.
cp "$source" "$work/interface.cpp"
"$cc" -std=c11 "${strict[@]}" "$source" "${shared[@]}" -o "$work/c-shared.exe"
"$cc" -std=c11 "${strict[@]}" "$source" "${static[@]}" -o "$work/c-static.exe"
"$cxx" -std=c++17 "${strict[@]}" "$work/interface.cpp" "${shared[@]}" -o "$work/cxx-shared.exe"
for program in c-shared c-static cxx-shared; do
  echo "$program"
  "$work/$program.exe"
done
if [[ "${VALGRIND:-}" = 1 ]]; then
  valgrind --error-exitcode=1 --leak-check=full --errors-for-leak-kinds=definite \
    "$work/c-static.exe"
fi
