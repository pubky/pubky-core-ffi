#!/usr/bin/env python3
"""Check function signatures when the generated Python module loads.

Bindings before UniFFI 0.29 called `_uniffi_check_api_checksums` at import, so
a library whose exported functions differ from the wrapper's failed to import
with `UniFFI API checksum mismatch`. UniFFI 0.29's Python template leaves the
call commented out. This restores it, matching the Kotlin and Swift bindings.

Safe to run more than once. Exits non-zero if the generated code no longer has
the expected shape.
"""

import sys

DISABLED = "\n# _uniffi_check_api_checksums(_UniffiLib)\n"
ENABLED = "\n_uniffi_check_api_checksums(_UniffiLib)\n"


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: patch_python_api_checksums.py <pubkycore.py>")
    path = sys.argv[1]
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    if "\ndef _uniffi_check_api_checksums(lib):\n" not in source:
        raise SystemExit("No API checksum check found in {}".format(path))
    if source.count(DISABLED) == 1 and ENABLED not in source:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(source.replace(DISABLED, ENABLED))
        print("Enabled the API checksum check.")
    elif source.count(ENABLED) == 1 and DISABLED not in source:
        print("API checksum check already enabled.")
    else:
        raise SystemExit("Unexpected API checksum call in {}".format(path))


if __name__ == "__main__":
    main()
