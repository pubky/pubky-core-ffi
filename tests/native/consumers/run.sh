#!/usr/bin/env bash
# Real UniFFI consumers of the locked library. No production service required.
set -euo pipefail
ulimit -c 0
cd "$(dirname "$0")/../../.."
dir=tests/native/consumers
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo build --locked --lib
lib=$(cd "$CARGO_TARGET_DIR/debug" && pwd)
case $(uname -s) in
  Linux) ext=so ;;
  Darwin) ext=dylib ;;
  *) echo "Unsupported platform" >&2; exit 77 ;;
esac
export NATIVE_OUT="$out" NATIVE_LIB="$lib/libpubkycore.$ext"
case ${LANGUAGE_DRIVER:-both} in
  swift|kotlin|both) ;;
  *) echo 'Use LANGUAGE_DRIVER=swift, kotlin or both' >&2; exit 2 ;;
esac
if [[ ${LANGUAGE_DRIVER:-both} != kotlin ]]; then
  swiftc -swift-version 5 -I bindings/ios -L "$lib" -lpubkycore -Xlinker -rpath -Xlinker "$lib" \
    bindings/ios/pubkycore.swift "$dir/main.swift" -o "$out/swift-driver"
fi
if [[ ${LANGUAGE_DRIVER:-both} != swift ]]; then
  : "${JNA_JAR:?set JNA_JAR to the JVM JNA 5.18.1 jar}"
  : "${COROUTINES_JAR:?set COROUTINES_JAR to the kotlinx-coroutines-core-jvm 1.10.2 jar}"
  export JNA_JAR COROUTINES_JAR
  kotlinc -classpath "$JNA_JAR:$COROUTINES_JAR" bindings/android/pubkycore.kt "$dir/Consumer.kt" -include-runtime -d "$out/driver.jar"
fi
# Attach only to this copy of the isolated runner. No changes to its default cases.
mkdir -p "$out/tests/native"
cp -R src Cargo.toml "$out/"
cp -R tests/native/{mobile,grants.rs,mobile-testnet.sh} "$out/tests/native/"
cp "$dir/coordinator.rs" "$out/tests/native/mobile/consumers.rs"
echo 'mod consumers;' >>"$out/tests/native/mobile/mod.rs"
export CARGO_TARGET_DIR="${lib%/debug}/mobile"
export LANGUAGE_DRIVER="${LANGUAGE_DRIVER:-both}"
if [[ $# == 0 ]]; then
  if [[ $LANGUAGE_DRIVER == both ]]; then set -- consumers::; else set -- "consumers::${LANGUAGE_DRIVER}_"; fi
fi
bash "$out/tests/native/mobile-testnet.sh" "$@"
