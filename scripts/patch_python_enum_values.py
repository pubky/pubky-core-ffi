#!/usr/bin/env python3
"""Keep the numeric values of generated Python enums starting at 1.

Bindings before UniFFI 0.29 numbered flat enum members from 1, as in
`GrantApprovalMode.BARE_GRANT = 1`. UniFFI 0.29 numbers them from 0, so a
saved `.value` would map to a different member or to none. This shifts each
flat enum back to 1, 2, 3, ... The values are Python-side only: the converters
compare members, not values, so what reaches Rust is unchanged.

Fails if an enum's values are neither 0, 1, 2, ... nor already 1, 2, 3, ...,
which would mean explicit discriminants this patch does not expect. Safe to
run more than once.
"""

import re
import sys

ENUM_CLASS = re.compile(r"^class (\w+)\(enum\.Enum\):$")
MEMBER = re.compile(r"^(    )([A-Z][A-Z0-9_]*)( = )(\d+)$")


def patch(source):
    lines = source.split("\n")
    shifted = already = 0
    index = 0
    while index < len(lines):
        match = ENUM_CLASS.match(lines[index])
        index += 1
        if not match:
            continue
        members = []
        while index < len(lines) and (not lines[index] or lines[index][0] in " \t"):
            member = MEMBER.match(lines[index])
            if member:
                members.append((index, member))
            index += 1
        values = [int(member.group(4)) for _, member in members]
        if values == list(range(len(values))):
            for line, member in members:
                lines[line] = "{}{}{}{}".format(
                    member.group(1), member.group(2), member.group(3), int(member.group(4)) + 1)
            shifted += 1
        elif values == list(range(1, len(values) + 1)):
            already += 1
        else:
            raise SystemExit("Enum {} has unexpected values {}".format(match.group(1), values))
    return "\n".join(lines), shifted, already


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: patch_python_enum_values.py <pubkycore.py>")
    path = sys.argv[1]
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    patched_source, shifted, already = patch(source)
    if shifted == 0 and already == 0:
        raise SystemExit("No enums found in {}".format(path))
    if shifted:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(patched_source)
    print("Numbered {} enums from 1 ({} already numbered from 1).".format(shifted, already))


if __name__ == "__main__":
    main()
