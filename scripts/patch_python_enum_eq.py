#!/usr/bin/env python3
"""Make generated Python enum variants compare safely with other values.

UniFFI 0.25's Python template compares data-carrying enum variants with
`if not other.is_<variant>():`. Comparing a variant with `None`, such as an
optional quota limit that is absent in one account snapshot and set in the
next, raises `AttributeError`. This rewrites each such check to first require
an instance of the same enum, so those comparisons return `False`.

build_python.sh runs this after every generation. It fails when a generated
enum class no longer matches the expected template, so a UniFFI upgrade cannot
silently drop the fix. Running it again on patched output changes nothing.
"""
import re
import sys

CLASS = re.compile(r"^class (\w+)\b")
CHECK = re.compile(r"^(\s+)if not other\.(is_\w+)\(\):$")
PATCHED = re.compile(r"^\s+if not isinstance\(other, \w+\) or not other\.is_\w+\(\):$")


def main(path):
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().split("\n")

    enum, patched, already = None, 0, 0
    for index, line in enumerate(lines):
        if (match := CLASS.match(line)) is not None:
            enum = match.group(1)
        if PATCHED.match(line):
            already += 1
        elif (match := CHECK.match(line)) is not None:
            indent, method = match.groups()
            lines[index] = f"{indent}if not isinstance(other, {enum}) or not other.{method}():"
            patched += 1

    # Every data-carrying enum has at least one variant check.
    enums = sum(1 for line in lines if "cannot be instantiated directly" in line)
    if enums and patched + already == 0:
        sys.exit(f"{path}: no enum variant comparisons found; check the UniFFI template")

    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
    print(f"Patched {patched} enum variant comparisons ({already} already patched).")


if __name__ == "__main__":
    main(sys.argv[1])
