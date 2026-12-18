"""Offline checks that the Python patches accept raw and YAPF-formatted output.

python3 -I -B tests/bindings/test_python_patches.py

uniffi-bindgen formats its output with YAPF when YAPF is installed, so each
patch has to handle both layouts.
"""

import importlib.util
import os
import unittest

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "scripts")


def load(name):
    spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPTS, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


record_init = load("patch_python_record_init")
object_calls = load("patch_python_object_calls")
enum_values = load("patch_python_enum_values")
api_checksums = load("patch_python_api_checksums")

RAW_INIT = '''class Pair:
    def __init__(self, *, first: "str", second: "int"):
        self.first = first
'''
WRAPPED_INIT = '''class Pair:
    def __init__(self, *, first: "str", second: "typing.Optional[int]",
                 third: "typing.List[str]"):
        self.first = first
'''
FULLY_WRAPPED_INIT = '''class Pair:
    def __init__(
        self,
        *,
        first: "str",
        second: "int",
    ):
        self.first = first
'''
DEFAULTED_INIT = '''class Pair:
    def __init__(self, *,
                 first: "str" = _DEFAULT):
        pass
'''

CALL_PRELUDE = '''import ctypes

def _uniffi_rust_call_with_error(error_ffi_converter, fn, *args):
    pass
'''
RAW_CALL = CALL_PRELUDE + '''
    def put(self, content):
        _uniffi_rust_call_with_error(_UniffiConverterTypePubkyCoreError,_UniffiLib.uniffi_pubkycore_fn_method_pubkystoragelock_put,self._uniffi_clone_pointer(),
        _UniffiConverterBytes.lower(content))
'''
YAPF_CALL = CALL_PRELUDE + '''
    def put(self, content):
        _uniffi_rust_call_with_error(
            _UniffiConverterTypePubkyCoreError,
            _UniffiLib.uniffi_pubkycore_fn_method_pubkystoragelock_put,
            self._uniffi_clone_pointer(), _UniffiConverterBytes.lower(content))

    def unlock(self, ):
        _uniffi_rust_call_with_error(
            _UniffiConverterTypePubkyCoreError,
            _UniffiLib.uniffi_pubkycore_fn_method_pubkystoragelock_unlock,
            self._uniffi_clone_pointer(),
        )
'''


class RecordInitPatchTest(unittest.TestCase):
    def check(self, source, expected_count):
        patched, count = record_init.patch(source)
        self.assertEqual(count, expected_count)
        self.assertNotRegex(patched, r"self\s*,\s*\*")
        self.assertRegex(patched, r"def __init__\(\s*self,\s+first: \"str\"")
        compile(patched, "<patched>", "exec")
        self.assertEqual(record_init.patch(patched), (patched, 0))
        return patched

    def test_raw_signature(self):
        self.assertIn('def __init__(self, first: "str", second: "int"):',
                      self.check(RAW_INIT, 1))

    def test_signature_wrapped_after_the_marker(self):
        self.check(WRAPPED_INIT, 1)

    def test_signature_wrapped_one_parameter_per_line(self):
        self.assertIn('        self,\n        first: "str",',
                      self.check(FULLY_WRAPPED_INIT, 1))

    def test_defaulted_fields_are_refused(self):
        with self.assertRaises(SystemExit):
            record_init.patch(DEFAULTED_INIT)


class ObjectCallPatchTest(unittest.TestCase):
    def check(self, source, expected_count):
        patched, count = object_calls.patch(source)
        self.assertEqual(count, expected_count)
        self.assertNotIn("self._uniffi_clone_pointer(),", patched.split("class _UniffiClonedHandleCall")[0])
        self.assertEqual(patched.count("_UniffiClonedHandleCall(_UniffiLib."), expected_count)
        self.assertEqual(patched.count("class _UniffiClonedHandleCall:"), 1)
        compile(patched, "<patched>", "exec")
        self.assertEqual(object_calls.patch(patched), (patched, 0))

    def test_async_future_lowers_arguments_before_cloning(self):
        self.check(CALL_PRELUDE + """
async def put(self, path):
    return await _uniffi_rust_call_async(
        _UniffiLib.uniffi_pubkycore_fn_method_nativesession_upload_file(
            self._uniffi_clone_pointer(),
            _UniffiConverterString.lower(path)
        )
    )
""", 1)

    def test_raw_call(self):
        self.check(RAW_CALL, 1)

    def test_yapf_formatted_calls(self):
        self.check(YAPF_CALL, 2)

    def test_an_unrecognised_call_is_refused(self):
        source = CALL_PRELUDE + (
            "x = (_UniffiLib.uniffi_pubkycore_fn_method_pubkystoragelock_put,"
            " self._uniffi_clone_pointer())\n")
        with self.assertRaises(SystemExit):
            object_calls.patch(source)


RAW_ENUM = '''class Mode(enum.Enum):
    """
    A mode.
    """

    FIRST = 0
    """
    The first.
    """

    SECOND = 1
    


class _UniffiConverterTypeMode(_UniffiConverterRustBuffer):
    pass
'''
YAPF_ENUM = '''class Mode(enum.Enum):
    """
    A mode.
    """

    FIRST = 0
    """
    The first.
    """

    SECOND = 1


class _UniffiConverterTypeMode(_UniffiConverterRustBuffer):
    FIRST = 0
'''


class EnumValuePatchTest(unittest.TestCase):
    def check(self, source):
        patched, shifted, already = enum_values.patch(source)
        self.assertEqual((shifted, already), (1, 0))
        self.assertIn("    FIRST = 1\n", patched)
        self.assertIn("    SECOND = 2\n", patched)
        # Members of other classes are left alone.
        self.assertEqual(patched.count(" = 0\n"), source.count(" = 0\n") - 1)
        self.assertEqual(enum_values.patch(patched), (patched, 0, 1))

    def test_raw_enum(self):
        self.check(RAW_ENUM)

    def test_yapf_formatted_enum(self):
        self.check(YAPF_ENUM)

    def test_unexpected_values_are_refused(self):
        with self.assertRaises(SystemExit):
            enum_values.patch(RAW_ENUM.replace("SECOND = 1", "SECOND = 5"))


class ApiChecksumPatchTest(unittest.TestCase):
    SOURCE = ("import ctypes\n\ndef _uniffi_check_api_checksums(lib):\n    pass\n\n"
              "_uniffi_check_contract_api_version(_UniffiLib)\n"
              "# _uniffi_check_api_checksums(_UniffiLib)\n\n")

    def run_patch(self, source):
        import sys
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pubkycore.py")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(source)
            argv, sys.argv = sys.argv, ["patch", path]
            try:
                api_checksums.main()
            finally:
                sys.argv = argv
            with open(path, encoding="utf-8") as handle:
                return handle.read()

    def test_enables_the_check_once(self):
        patched = self.run_patch(self.SOURCE)
        self.assertIn("\n_uniffi_check_api_checksums(_UniffiLib)\n", patched)
        self.assertNotIn("# _uniffi_check_api_checksums", patched)
        self.assertEqual(self.run_patch(patched), patched)

    def test_missing_check_is_refused(self):
        with self.assertRaises(SystemExit):
            self.run_patch("x = 1\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
