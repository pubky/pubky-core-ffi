#!/usr/bin/env python3
"""Keep the Kotlin object converters' lifetime check.

UniFFI 0.29 lowers an object with `value.uniffiClonePointer()`, which skips the
check in `callWithPointer`. Lowering a closed `PubkyStorageLock` or
`EventNotifier` then hands Rust a freed pointer to clone, where bindings before
UniFFI 0.29 threw `IllegalStateException`. This lowers through
`callWithPointer`, which throws for a closed object and keeps it alive while
cloning.

Safe to run more than once. Exits non-zero if the generated code no longer has
the expected shape.
"""

import re
import sys

CLONE_LOWER = re.compile(
    r"(override fun lower\(value: \w+\): Pointer \{\s*return value\.)uniffiClonePointer\(\)(\s*\})"
)
CHECKED_LOWER = re.compile(
    r"override fun lower\(value: \w+\): Pointer \{\s*return value\.callWithPointer \{ it \}\s*\}"
)


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: patch_kotlin_object_lower.py <pubkycore.kt>")
    path = sys.argv[1]
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    patched_source, patched = CLONE_LOWER.subn(r"\1callWithPointer { it }\2", source)
    already = len(CHECKED_LOWER.findall(source))
    if patched == 0 and already == 0:
        raise SystemExit("No object converters found in {}".format(path))
    if "return value.uniffiClonePointer()" in patched_source:
        raise SystemExit("An object converter still lowers without its lifetime check")
    if patched:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(patched_source)
    print("Patched {} object converters ({} already patched).".format(patched, already))


if __name__ == "__main__":
    main()
