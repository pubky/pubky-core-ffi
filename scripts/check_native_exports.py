#!/usr/bin/env python3
"""Check all shipped native symbols and generated UniFFI checksums using llvm-nm."""
import argparse
import ctypes
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1] / "bindings"
SYMBOL = r"(?:uniffi|ffi)_pubkycore_\w+"


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nm", default="llvm-nm", help="e.g. the Android NDK llvm-nm")
    parser.add_argument("--load", type=Path, help="trusted host library to check checksum values")
    args = parser.parse_args()
    header = (ROOT / "ios/pubkycoreFFI.h").read_text()
    expected = set(re.findall(rf"\b({SYMBOL})\(", header))
    checks = {name for name in expected if "_checksum_" in name}
    require(checks, "No UniFFI checksums in header")
    reference = None
    for name in ("ios/pubkycore.swift", "android/pubkycore.kt", "python/pubkycore/pubkycore.py"):
        pairs = re.findall(r"(uniffi_pubkycore_checksum_\w+)\(\) != (\d+)", (ROOT / name).read_text())
        values = dict(pairs)
        require(values.keys() == checks and len(pairs) == len(checks), f"{name}: checksum list differs")
        if reference is not None:
            require(values == reference, f"{name}: checksum values differ")
        reference = values
    if args.load:
        lib = ctypes.CDLL(str(args.load.resolve()))
        for name, value in reference.items():
            fn = getattr(lib, name)
            fn.restype = ctypes.c_uint16
            fn.argtypes = []
            require(fn() == int(value), f"{name}: native checksum differs")
    print(f"{len(checks)} checksums agree")
    libraries = [ROOT / f"android/jniLibs/{abi}/libpubkycore.so"
                 for abi in ("arm64-v8a", "armeabi-v7a", "x86", "x86_64")]
    libraries.append(ROOT / "python/pubkycore/libpubkycore.dylib")
    for arch in ("ios-arm64", "ios-arm64-simulator"):
        directory = ROOT / "ios/PubkyCore.xcframework" / arch
        require((directory / "Headers/pubkycoreFFI/pubkycoreFFI.h").read_text() == header, f"{arch}: stale header")
        libraries.append(directory / "libpubkycore.a")
    for lib in libraries:
        flags = ["-D"] if lib.suffix == ".so" else []
        output = subprocess.check_output([args.nm, *flags, "--no-llvm-bc", "-g", "--defined-only", str(lib)], text=True)
        found = set(re.findall(rf"\s_?({SYMBOL})$", output, re.MULTILINE))
        require(found == expected, f"{lib}: missing {expected-found}, extra {found-expected}")
        print(f"{lib.relative_to(ROOT)}: {len(found)} symbols")


if __name__ == "__main__":
    main()
