#!/usr/bin/env bash
# Compare rustc and Apple stripping on a host that actually loads the dylib.
set -euo pipefail
if [[ $(uname -s) != Darwin ]]; then
  echo 'Untested. This check needs a Mac.' >&2
  exit 77
fi
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CARGO_TARGET_DIR="$work/target"
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-12.0}"
target=$(rustc -vV | awk '/^host:/ {print $2}')
echo "Testing $target on macOS $(sw_vers -productVersion), deployment target $MACOSX_DEPLOYMENT_TARGET"
rustc --version
cat >"$work/load.c" <<'C'
#include <dlfcn.h>
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    void *lib = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "%s\n", dlerror());
        return 1;
    }
    return dlclose(lib) != 0;
}
C
xcrun clang -Wall -Werror "$work/load.c" -o "$work/load"
failed=0
for mode in debuginfo none; do
  cargo rustc --locked --release --lib --target "$target" -- -C "strip=$mode"
  file="$work/$mode.dylib"
  cp "$CARGO_TARGET_DIR/$target/release/libpubkycore.dylib" "$file"
  if [[ $mode == none ]]; then
    echo 'Checking rustc strip=none followed by Apple strip -x'
    xcrun strip -x "$file"
  else
    echo 'Checking rustc strip=debuginfo'
  fi
  if "$work/load" "$file"; then
    echo 'PASS'
  else
    echo 'FAIL'
    failed=1
  fi
done
exit "$failed"
