#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${JNA_JAR:?Set JNA_JAR to the JNA jar used by the Kotlin bindings}"
: "${COROUTINES_JAR:?Set COROUTINES_JAR to the kotlinx-coroutines-core-jvm jar}"
kotlin_cp="$JNA_JAR:$COROUTINES_JAR"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target}"
cargo build --locked --lib
lib="$(cd "$CARGO_TARGET_DIR/debug" && pwd)"

swiftc -I bindings/ios -L "$lib" -lpubkycore bindings/ios/pubkycore.swift tests/native/main.swift -o "$out/swift-grants"
kotlinc -classpath "$kotlin_cp" bindings/android/pubkycore.kt tests/native/Grants.kt -d "$out/grants.jar"

DYLD_LIBRARY_PATH="$lib" cargo run --locked --example native-grant-test -- "$out/swift-grants"
cargo run --locked --example native-grant-test -- kotlin \
    "-J-Duniffi.component.pubkycore.libraryOverride=$lib/libpubkycore.dylib" \
    -classpath "$out/grants.jar:$kotlin_cp" GrantsKt
