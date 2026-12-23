#!/bin/bash

set -e  # Exit immediately if a command exits with a non-zero status.

# Keep the paths of the machine that builds out of the libraries.
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }--remap-path-prefix=$HOME=/build"

echo "Starting Python build process..."

# Define output directories
BASE_DIR="./bindings/python"
PACKAGE_DIR="$BASE_DIR/pubkycore"

# Create output directories
mkdir -p "$BASE_DIR"
mkdir -p "$PACKAGE_DIR"

# Remove previous build
echo "Removing previous build..."
# shellcheck disable=SC2115
rm -rf "$PACKAGE_DIR"/*

# Cargo Build
echo "Building Rust libraries..."
cargo build

# Modify Cargo.toml to ensure correct crate type
echo "Updating Cargo.toml..."
if [[ "$OSTYPE" == "darwin"* ]]; then
    # macOS
    sed -i '' 's/crate[-_]type = .*/crate-type = ["cdylib"]/' Cargo.toml
else
    # Linux and others
    sed -i 's/crate[-_]type = .*/crate-type = ["cdylib"]/' Cargo.toml
fi

# Build release
echo "Building release version..."
if [[ "$OSTYPE" == "darwin"* ]]; then
    # Avoid unloadable Mach-O dylibs from rustc's stripping step.
    # https://github.com/rust-lang/rust/issues/157750
    # The linker leaves debug information out instead: it names folders of this machine.
    # So would the library's own name, which is the path it is built at unless given.
    cargo rustc --release --lib -- -C strip=none -C link-arg=-Wl,-S \
        -C link-arg=-Wl,-install_name,@rpath/libpubkycore.dylib
else
    cargo build --release
fi

# Generate Python bindings
echo "Generating Python bindings..."

# Determine library name based on platform
case "$(uname)" in
    "Darwin")
        LIBRARY_PATH="./target/release/libpubkycore.dylib"
        LIBRARY_NAME="libpubkycore.dylib"
        ;;
    "Linux")
        LIBRARY_PATH="./target/release/libpubkycore.so"
        LIBRARY_NAME="libpubkycore.so"
        ;;
    "MINGW"*|"MSYS"*|"CYGWIN"*)
        LIBRARY_PATH="./target/release/pubkycore.dll"
        LIBRARY_NAME="pubkycore.dll"
        ;;
    *)
        echo "Unsupported platform: $(uname)"
        exit 1
        ;;
esac

# Debug information
echo "Looking for library in target/release directory..."
ls -la ./target/release/

# Check if the library file exists
if [ ! -f "$LIBRARY_PATH" ]; then
    echo "Error: Library file not found at $LIBRARY_PATH"
    echo "Available files in target/release:"
    ls -l ./target/release/
    exit 1
fi

# Generate the Python bindings
cargo run --bin uniffi-bindgen generate \
    --library "$LIBRARY_PATH" \
    --language python \
    --out-dir "$PACKAGE_DIR"

# Create __init__.py
touch "$PACKAGE_DIR/__init__.py"

# Create setup.py
cat > "$BASE_DIR/setup.py" << EOL
from setuptools import setup, find_packages

setup(
    name="pubkycore",
    version="0.1.0",
    packages=find_packages(),
    package_data={
        "pubkycore": ["*.so", "*.dylib", "*.dll"],
    },
    install_requires=[],
    author="Pubky",
    author_email="",
    description="Python bindings for the Pubky Mobile SDK",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    url="",
    classifiers=[
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.8",
)
EOL

# Create README.md
cat > "$BASE_DIR/README.md" << EOL
# Pubky Mobile Python Bindings

Python bindings for the Pubky Mobile SDK.

## Installation

\`\`\`bash
pip install .
\`\`\`

## Usage

\`\`\`python
import json

from pubkycore.pubkycore import generate_secret_key

# generate_secret_key returns [error, payload]. error is "false" on success
# and "true" on failure.
error, payload = generate_secret_key()
if error == "false":
    keypair = json.loads(payload)
    # The payload holds the secret key. Store it securely; never print or log it.
    secret_key = keypair["secret_key"]
    print("Generated a new keypair")
else:
    # Handle the failure without printing the payload.
    print("Key generation failed")
\`\`\`
EOL

# Copy necessary library files
echo "Copying library files..."
case "$(uname)" in
    "Darwin")
        cp "$LIBRARY_PATH" "$PACKAGE_DIR/"
        ;;
    "Linux")
        cp "./target/release/libpubkycore.so" "$PACKAGE_DIR/"
        ;;
    "MINGW"*|"MSYS"*|"CYGWIN"*)
        cp "./target/release/pubkycore.dll" "$PACKAGE_DIR/"
        ;;
esac

# Let account and quota values compare with None and other types instead of
# raising. Runs once the package is complete, so a failure leaves it usable.
python3 ./scripts/patch_python_eq.py "$PACKAGE_DIR/pubkycore.py"

# Accept record fields positionally as well as by keyword, as bindings before
# UniFFI 0.29 did.
python3 ./scripts/patch_python_record_init.py "$PACKAGE_DIR/pubkycore.py"

# Clone an object's handle only after its method arguments are lowered, so a
# rejected argument cannot leave a native reference behind.
python3 ./scripts/patch_python_object_calls.py "$PACKAGE_DIR/pubkycore.py"

# Keep enum values numbered from 1, as bindings before UniFFI 0.29 did, so
# saved values still map to the same members.
python3 ./scripts/patch_python_enum_values.py "$PACKAGE_DIR/pubkycore.py"

# Fail at import if the library's function signatures differ from the
# wrapper's, as bindings before UniFFI 0.29 did.
python3 ./scripts/patch_python_api_checksums.py "$PACKAGE_DIR/pubkycore.py"

# Format after patching, so the patches see the generated layout. The patches
# also accept output that uniffi-bindgen already formatted with yapf.
if command -v yapf >/dev/null 2>&1; then
    echo "Formatting Python code with yapf..."
    yapf -i "$PACKAGE_DIR"/*.py
else
    echo "Note: yapf not found. Skipping Python code formatting."
fi

echo "Python build process completed successfully!"
echo "To install the package, cd into $BASE_DIR and run: pip install ."
