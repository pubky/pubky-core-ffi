#!/usr/bin/env python3
"""Let generated Python records take their fields positionally again.

UniFFI 0.29 makes record constructors keyword-only
(`def __init__(self, *, a, b)`), which breaks callers written against earlier
bindings, such as `PubkyClientConfig(True, None, ...)`. Removing the `*`
accepts both positional and keyword arguments. Fields keep their declaration
order, as in earlier bindings.

Accepts signatures that a formatter wrapped across lines. Refuses a
constructor with defaulted fields, where dropping the `*` could put
a default before a required field. Safe to run more than once. Exits non-zero
if the generated code no longer has the expected shape.
"""

import re
import sys

# Matches the keyword-only marker whether or not a formatter (bindgen runs
# YAPF when it is installed) wrapped the signature across lines.
KEYWORD_ONLY_INIT = re.compile(r"(def __init__\(\s*self\s*,)(\s*)\*\s*,\s*")
POSITIONAL_INIT = re.compile(r"def __init__\(\s*self\s*,\s*(?!\*)\w+\s*:")


def patch(source):
    patched = 0
    parts = []
    position = 0
    for match in KEYWORD_ONLY_INIT.finditer(source):
        signature_end = source.find("):", match.end())
        if "_DEFAULT" in source[match.end():signature_end]:
            raise SystemExit(
                "Record constructor on line {} has defaulted fields; "
                "update {} before regenerating.".format(
                    source.count("\n", 0, match.start()) + 1, sys.argv[0])
            )
        parts.append(source[position:match.start()])
        parts.append(match.group(1) + (match.group(2) or " "))
        position = match.end()
        patched += 1
    parts.append(source[position:])
    return "".join(parts), patched


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: patch_python_record_init.py <pubkycore.py>")
    path = sys.argv[1]
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    patched_source, patched = patch(source)
    already = len(POSITIONAL_INIT.findall(source))
    if patched == 0 and already == 0:
        raise SystemExit("No record constructors found in {}".format(path))
    if patched:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(patched_source)
    print("Patched {} record constructors ({} already positional).".format(patched, already))


if __name__ == "__main__":
    main()
