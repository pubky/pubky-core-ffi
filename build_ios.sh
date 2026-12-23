#!/bin/bash

set -e  # Exit immediately if a command exits with a non-zero status.

# Keep the paths of the machine that builds out of the libraries.
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=$HOME=/build"

echo "Starting iOS build process..."

# Renames the bundled SQLite's symbols below. Checked first, while the previous build is in place.
sysroot="$(rustc --print sysroot)"
objcopy="$sysroot/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/rust-objcopy"
if ! DYLD_FALLBACK_LIBRARY_PATH="$sysroot/lib" "$objcopy" --version > /dev/null 2>&1; then
    echo "rust-objcopy is missing. Install it with: rustup component add llvm-tools-preview"; exit 1
fi

# Remove previous builds and ensure clean state
echo "Cleaning previous builds..."
rm -rf bindings/ios/*
rm -rf ios/

# Create necessary directories
echo "Creating build directories..."
mkdir -p bindings/ios/

# Set iOS deployment target
export IPHONEOS_DEPLOYMENT_TARGET=13.4

# Cargo Build
echo "Building Rust libraries..."
cargo build

# Modify Cargo.toml
echo "Updating Cargo.toml..."
sed -i '' 's/crate[-_]type = .*/crate-type = ["cdylib", "staticlib"]/' Cargo.toml

# Build release
echo "Building release version..."
cargo build --release

# Add iOS targets
echo "Adding iOS targets..."
rustup target add aarch64-apple-ios-sim aarch64-apple-ios

# Build for iOS simulator and device
echo "Building for iOS targets..."
cargo build --release --target=aarch64-apple-ios-sim
cargo build --release --target=aarch64-apple-ios

# Give the bundled SQLite names of its own: an app that links its own SQLite or SQLCipher
# statically would otherwise fail to link on duplicate sqlite3_* symbols, or share one copy.
# The archive keeps its separate members, so the app's linker still drops what it doesn't use.
echo "Renaming bundled SQLite symbols..."
rename_sqlite() {
    local lib="target/$1/release/libpubkycore.a" out="target/$1/release/renamed"
    rm -rf "$out" && mkdir -p "$out"
    # `nm` also fails for members with a newer compiler's bitcode. What it lists decides.
    nm -gU "$lib" 2>/dev/null | awk '$3 ~ /^_sqlite3/ { print $3, "_pubkycore" $3 }' | sort -u > "$out/names.txt"
    if [ ! -s "$out/names.txt" ]; then
        echo "No SQLite symbols found in $lib"; exit 1
    fi
    # Without debug information and bitcode, which no app links: with them a slice comes close to
    # GitHub's file size limit.
    DYLD_FALLBACK_LIBRARY_PATH="$sysroot/lib" "$objcopy" --strip-debug \
        --remove-section=__LLVM,__bitcode --remove-section=__LLVM,__cmdline \
        --redefine-syms="$out/names.txt" "$lib" "$out/libpubkycore.a"
    nm -g "$out/libpubkycore.a" > "$out/after.txt" 2>/dev/null || true
    if ! grep -q ' _pubkycore_sqlite3' "$out/after.txt" || grep -q ' _sqlite3' "$out/after.txt"; then
        echo "SQLite symbols keep their names in $1"; exit 1
    fi
}
rename_sqlite aarch64-apple-ios-sim
rename_sqlite aarch64-apple-ios

# Generate Swift bindings
echo "Generating Swift bindings..."
# First, ensure any existing generated files are removed
rm -rf ./bindings/ios/pubkycore.swift
rm -rf ./bindings/ios/pubkycoreFFI.h
rm -rf ./bindings/ios/pubkycoreFFI.modulemap
rm -rf ./bindings/ios/Headers
rm -rf ./bindings/ios/ios-arm64
rm -rf ./bindings/ios/ios-arm64-sim

cargo run --bin uniffi-bindgen generate \
    --library ./target/release/libpubkycore.dylib \
    --language swift \
    --out-dir ./bindings/ios \
    || { echo "Failed to generate Swift bindings"; exit 1; }

# Fail to compile when C or Objective-C code mixes this header with UniFFI 0.25
# headers, which share its guard but use a smaller RustBuffer. Runs before the
# header is copied into the XCFramework.
python3 ./scripts/patch_swift_header.py bindings/ios/pubkycoreFFI.h

# Handle modulemap file
echo "Handling modulemap file..."
if [ -f bindings/ios/pubkycoreFFI.modulemap ]; then
    mv bindings/ios/pubkycoreFFI.modulemap bindings/ios/module.modulemap
else
    echo "Warning: modulemap file not found"
fi

# Clean up any existing XCFramework and temporary directories
echo "Cleaning up existing XCFramework..."
rm -rf "bindings/ios/PubkyCore.xcframework"
rm -rf "bindings/ios/Headers"
rm -rf "bindings/ios/ios-arm64"
rm -rf "bindings/ios/ios-arm64-sim"

# Xcode copies static library headers into one include directory. Keep
# this module map alongside its header under a unique subdirectory.
for slice in ios-arm64 ios-arm64-sim; do
    headers="bindings/ios/$slice/Headers/pubkycoreFFI"
    mkdir -p "$headers"
    cp bindings/ios/pubkycoreFFI.h bindings/ios/module.modulemap "$headers/"
done

# Create XCFramework
echo "Creating XCFramework..."
xcodebuild -create-xcframework \
    -library ./target/aarch64-apple-ios-sim/release/renamed/libpubkycore.a -headers "bindings/ios/ios-arm64-sim/Headers" \
    -library ./target/aarch64-apple-ios/release/renamed/libpubkycore.a -headers "bindings/ios/ios-arm64/Headers" \
    -output "bindings/ios/PubkyCore.xcframework" \
    || { echo "Failed to create XCFramework"; exit 1; }

# Clean up temporary directories
echo "Cleaning up temporary directories..."
rm -rf "bindings/ios/ios-arm64"
rm -rf "bindings/ios/ios-arm64-sim"

echo "iOS build process completed successfully!"
