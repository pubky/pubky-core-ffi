#!/usr/bin/env python3
"""Let generated Python records take their fields positionally again.

UniFFI 0.29 makes record constructors keyword-only
(`def __init__(self, *, a, b)`), which breaks callers written against earlier
bindings, such as `PubkyClientConfig(True, None, ...)`. Removing the `*`
accepts both positional and keyword arguments. Fields keep their declaration
order, as in earlier bindings.

Refuses a constructor with defaulted fields, where dropping the `*` could put
a default before a required field. Safe to run more than once. Exits non-zero
if the generated code no longer has the expected shape.
"""

import re
import sys

KEYWORD_ONLY_INIT = re.compile(r"^(\s*)def __init__\(self, \*, (.*)$")


def patch(source):
    lines = source.split("\n")
    patched = 0
    for index, line in enumerate(lines):
        match = KEYWORD_ONLY_INIT.match(line)
        if not match:
            continue
        if "_DEFAULT" in match.group(2):
            raise SystemExit(
                "Record constructor on line {} has defaulted fields; "
                "update {} before regenerating.".format(index + 1, sys.argv[0])
            )
        lines[index] = "{}def __init__(self, {}".format(match.group(1), match.group(2))
        patched += 1
    return "\n".join(lines), patched


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: patch_python_record_init.py <pubkycore.py>")
    path = sys.argv[1]
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    patched_source, patched = patch(source)
    already = len(re.findall(r"^\s*def __init__\(self, (?!\*)\w+: ", source, re.MULTILINE))
    if patched == 0 and already == 0:
        raise SystemExit("No record constructors found in {}".format(path))
    if patched:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(patched_source)
    print("Patched {} record constructors ({} already positional).".format(patched, already))


if __name__ == "__main__":
    main()
