#!/usr/bin/env python3
"""Reject C headers from UniFFI versions with a different RustBuffer layout.

UniFFI 0.25 and 0.29 headers share the `UNIFFI_SHARED_HEADER_V4` guard but
declare `RustBuffer` with 32-bit and 64-bit length fields respectively. When a
C or Objective-C file includes headers from both, whichever comes first
declares `RustBuffer`, and calls through the other header silently use the
wrong layout. This adds two compile-time checks after the shared definitions:

- A static assertion that the `RustBuffer` in effect has 64-bit fields, which
  fails when a UniFFI 0.25 header was included first.
- A declaration of `UniFfiRustFutureContinuation`, which every UniFFI 0.25
  header redeclares as a different type outside its guard, so including one
  afterwards fails too.

Headers from UniFFI 0.26 and later, including other 0.29.5 headers, declare
the same 64-bit layout and never declare `UniFfiRustFutureContinuation`, so
they still combine with this one. Safe to run more than once. Exits non-zero
if the generated header no longer has the expected shape.
"""

import sys

ANCHOR = "#endif // def UNIFFI_SHARED_H\n"
MARKER = "// pubkycore: reject UniFFI headers with a different RustBuffer layout."
CHECK = """{marker}
// UniFFI 0.25 headers use the same UNIFFI_SHARED_HEADER_V4 guard with 32-bit
// RustBuffer fields. Mixing them with this header in one C or Objective-C file
// would silently pass buffers with the wrong layout, so it fails to compile.
#ifdef __cplusplus
static_assert(
#else
_Static_assert(
#endif
    sizeof(((RustBuffer *)0)->capacity) == sizeof(uint64_t) &&
        sizeof(((RustBuffer *)0)->len) == sizeof(uint64_t),
    "RustBuffer comes from a UniFFI header older than 0.26, which cannot be "
    "combined with pubkycoreFFI.h (UniFFI 0.29.5)");
// UniFFI 0.25 headers declare UniFfiRustFutureContinuation as a function
// pointer. A "typedef redefinition with different types" error that points
// here means such a header was included after this one.
typedef struct pubkycore_requires_uniffi_0_26_or_newer_headers
    *UniFfiRustFutureContinuation;
""".format(marker=MARKER)


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: patch_swift_header.py <pubkycoreFFI.h>")
    path = sys.argv[1]
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    if MARKER in source:
        print("Header layout check already present.")
        return
    if source.count(ANCHOR) != 1:
        raise SystemExit("Expected one shared UniFFI definitions block in {}".format(path))
    if "uint64_t capacity;" not in source:
        raise SystemExit("Expected a 64-bit RustBuffer in {}".format(path))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(source.replace(ANCHOR, ANCHOR + CHECK))
    print("Added header layout check.")


if __name__ == "__main__":
    main()
