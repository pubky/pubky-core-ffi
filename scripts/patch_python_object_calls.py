#!/usr/bin/env python3
"""Clone an object's handle only once its method arguments are lowered.

UniFFI 0.29 passes `self._uniffi_clone_pointer()` as the first argument of
each object method call, so the handle is cloned before the other arguments
are lowered. If lowering raises, or ctypes rejects an argument, Rust never
receives the clone and nothing frees it. For a storage lock that leftover
reference keeps the native lock object alive.

The patch routes these calls through `_UniffiClonedHandleCall`, which clones
the handle after the arguments are lowered and frees the clone if ctypes
rejects an argument before the call reaches Rust.

Run before any formatter. Safe to run more than once. Exits non-zero if the
generated code no longer has the expected shape.
"""

import re
import sys

MARKER = "class _UniffiClonedHandleCall:"
ANCHOR = "def _uniffi_rust_call_with_error("
HELPER = '''class _UniffiClonedHandleCall:
    # Clones the object's handle after its method arguments are lowered, and
    # frees the clone if ctypes rejects an argument before Rust receives it.
    def __init__(self, fn, obj):
        self._fn = fn
        self._obj = obj

    def __call__(self, *args):
        pointer = self._obj._uniffi_clone_pointer()
        try:
            return self._fn(pointer, *args)
        except ctypes.ArgumentError:
            type(self._obj)._make_instance_(pointer)
            raise

'''
METHOD_CALL = re.compile(
    r"(_UniffiLib\.uniffi_\w+_fn_method_\w+)\s*,\s*self\._uniffi_clone_pointer\(\)\s*,"
)
UNPATCHED = re.compile(r"_fn_method_\w+\s*,\s*self\._uniffi_clone_pointer\(\)")


def patch(source):
    if MARKER not in source:
        if source.count(ANCHOR) != 1:
            raise SystemExit("Expected one {!r} in the generated code".format(ANCHOR))
        source = source.replace(ANCHOR, HELPER + ANCHOR)
    source, patched = METHOD_CALL.subn(r"_UniffiClonedHandleCall(\1, self),", source)
    # Async methods construct the Rust future directly, without rust_call.
    source, async_count = re.subn(
        r"(_UniffiLib\.uniffi_\w+_fn_method_\w+)\(\s*self\._uniffi_clone_pointer\(\)\s*,",
        r"_UniffiClonedHandleCall(\1, self)(",
        source,
    )
    patched += async_count
    if UNPATCHED.search(source):
        raise SystemExit("An object method call still clones its handle first")
    return source, patched


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: patch_python_object_calls.py <pubkycore.py>")
    path = sys.argv[1]
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    patched_source, patched = patch(source)
    already = source.count("_UniffiClonedHandleCall(_UniffiLib.")
    if patched == 0 and already == 0:
        raise SystemExit("No object method calls found in {}".format(path))
    if patched_source != source:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(patched_source)
    print("Patched {} object method calls ({} already patched).".format(patched, already))


if __name__ == "__main__":
    main()
