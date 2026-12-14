#!/usr/bin/env python3
"""Make generated Python account and quota types compare safely with other values.

UniFFI 0.25's Python template reads the other operand in `__eq__` before
checking its type: records compare `other.<field>` and data-carrying enum
variants call `other.is_<variant>()`. Comparing such a value with `None`, such
as a previous account snapshot initialised to `None` or an optional quota limit
that changes between absent and set, raises `AttributeError`.

This adds `if not isinstance(other, <Type>): return False` at the start of every
`__eq__` in the types listed below, including the variant classes nested in the
enums. Other generated types keep the template's behaviour.

build_python.sh runs this after every generation. It fails when a listed type or
its `__eq__` is missing, so a rename or a UniFFI upgrade cannot silently drop the
fix. Running it again on patched output changes nothing. Compatible with
Python 3.6 and later.
"""
import re
import sys

PATCHED_TYPES = (
    "AccountInfo",
    "AccountQuota",
    "QuotaLimits",
    "RateQuotaLimit",
    "StorageQuotaLimit",
)

CLASS = re.compile(r"^class (\w+)\b")
EQ = re.compile(r"^(\s+)def __eq__\(self, other\):$")


def main(path):
    with open(path, encoding="utf-8") as handle:
        lines = handle.read().split("\n")

    out = []
    current = None
    found = {name: 0 for name in PATCHED_TYPES}
    patched = already = 0
    index = 0
    while index < len(lines):
        line = lines[index]
        out.append(line)
        match = CLASS.match(line)
        if match is not None:
            current = match.group(1)
        match = EQ.match(line)
        if match is not None and current in found:
            found[current] += 1
            body = match.group(1) + "    "
            guard = "{}if not isinstance(other, {}):".format(body, current)
            if index + 1 < len(lines) and lines[index + 1] == guard:
                already += 1
            else:
                out.append(guard)
                out.append(body + "    return False")
                patched += 1
        index += 1

    missing = [name for name, count in found.items() if count == 0]
    if missing:
        sys.exit("{}: no __eq__ found for {}; check the generated types and the UniFFI "
                 "template".format(path, ", ".join(missing)))

    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(out))
    print("Patched {} __eq__ methods ({} already patched).".format(patched, already))


if __name__ == "__main__":
    main(sys.argv[1])
