"""Offline checks of the generated Python bindings.

python3 -I -B tests/bindings/test_python_bindings.py bindings/python

Loads the shipped package with its library. Native lock calls are replaced
with ctypes functions that keep the real argument types, so argument
conversion fails exactly where it would against Rust. No network is used.
"""

import ctypes
import sys
import unittest

sys.path.insert(0, sys.argv.pop(1) if len(sys.argv) > 1 else "bindings/python")
from pubkycore import pubkycore as pc  # noqa: E402

LIB = pc._UniffiLib


class FakeLockNative:
    """Counts lock handles that are cloned, freed, or handed to Rust.

    Each fake method first calls a ctypes function with the real argtypes, so
    an argument that ctypes rejects raises ctypes.ArgumentError before the
    handle is counted as handed over, just as it would before reaching Rust.
    """

    PREFIX = "uniffi_pubkycore_fn_"
    OBJECT = "pubkystoragelock"

    def __init__(self):
        self.live = set()
        self.next_handle = 0x1000
        self.saved = {}
        self.calls = []

    def new_handle(self):
        self.next_handle += 8
        self.live.add(self.next_handle)
        return self.next_handle

    def install(self):
        self._replace("clone_" + self.OBJECT, lambda handle, status: self.new_handle())
        self._replace("free_" + self.OBJECT, lambda handle, status: self.live.discard(handle))
        self._method("put", lambda content: None)
        self._method("refresh", lambda timeout: _lock_info(timeout))
        self._method("info", lambda: _lock_info(30))

    def uninstall(self):
        for symbol, real in self.saved.items():
            setattr(LIB, symbol, real)

    def _replace(self, name, fake):
        symbol = self.PREFIX + name
        self.saved[symbol] = getattr(LIB, symbol)
        setattr(LIB, symbol, fake)

    def _method(self, name, result):
        symbol = self.PREFIX + "method_{}_{}".format(self.OBJECT, name)
        real = getattr(LIB, symbol)
        received = []
        convert = ctypes.CFUNCTYPE(None, *real.argtypes)(lambda *args: received.append(args))

        def fake(*args):
            del received[:]
            convert(*args)
            handle, values = received[0][0], received[0][1:-1]
            # Rust takes ownership of the handle passed to a method.
            self.live.discard(handle)
            self.calls.append(name)
            return result(*values)

        fake.keepalive = convert
        self._replace("method_{}_{}".format(self.OBJECT, name), fake)


def _lock_info(timeout):
    return pc._UniffiConverterTypeStorageLockInfo.lower(
        pc.StorageLockInfo("/pub/x", "token", timeout))


class ChangingIndex:
    """Passes the timeout check, then fails when ctypes converts it."""

    def __init__(self):
        self.calls = 0

    def __index__(self):
        self.calls += 1
        if self.calls > 1:
            raise OverflowError("timeout changed")
        return 30


class LockHandleTest(unittest.TestCase):
    def setUp(self):
        self.native = FakeLockNative()
        self.native.install()
        self.addCleanup(self.native.uninstall)
        # The wrapper's own handle; dropping the wrapper frees it.
        self.lock = pc.PubkyStorageLock._make_instance_(self.native.new_handle())

    def drop_lock(self):
        del self.lock
        return set(self.native.live)

    def test_successful_calls_hand_their_handle_to_rust(self):
        self.lock.put(b"content")
        self.assertEqual(self.lock.refresh(45).timeout_seconds, 45)
        self.assertEqual(self.lock.info().path, "/pub/x")
        self.assertEqual(self.native.calls, ["put", "refresh", "info"])
        self.assertEqual(self.drop_lock(), set())

    def test_put_with_an_unlowerable_buffer_leaves_no_handle(self):
        two_dimensional = memoryview(bytes(6)).cast("B", [2, 3])
        with self.assertRaises(Exception):
            self.lock.put(two_dimensional)
        self.assertEqual(self.native.calls, [])
        self.assertEqual(self.drop_lock(), set())

    def test_refresh_with_an_unconvertible_timeout_leaves_no_handle(self):
        with self.assertRaises(Exception):
            self.lock.refresh(ChangingIndex())
        self.assertEqual(self.native.calls, [])
        self.assertEqual(self.drop_lock(), set())


class RecordTest(unittest.TestCase):
    def test_records_take_fields_positionally_and_by_keyword(self):
        positional = pc.PubkyClientConfig(True, None, 5000, None, None, None, "test")
        keyword = pc.PubkyClientConfig(
            use_testnet=True, testnet_host=None, request_timeout_ms=5000,
            read_timeout_ms=None, pool_max_idle_per_host=None,
            max_error_body_bytes=None, user_agent_extra="test")
        self.assertEqual(positional, keyword)

    def test_account_records_compare_with_none(self):
        limits = pc.QuotaLimits(None, pc.RateQuotaLimit.UNLIMITED(), None, None, None, None)
        info = pc.AccountInfo("p", "t", False, 0, pc.AccountQuota(limits, limits))
        self.assertFalse(info == None)  # noqa: E711
        self.assertTrue(None != info)  # noqa: E711
        self.assertNotEqual(limits.rate_read, 1)


class ApiChecksumTest(unittest.TestCase):
    def test_import_checks_signatures_against_the_shipped_library(self):
        # The module imported above, so the shipped library's checksums matched.
        with open(pc.__file__, encoding="utf-8") as handle:
            self.assertIn("\n_uniffi_check_api_checksums(_UniffiLib)\n", handle.read())
        pc._uniffi_check_api_checksums(LIB)

    def test_a_changed_signature_fails(self):
        class ChangedSignature:
            def __getattr__(self, name):
                return getattr(LIB, name)

            @staticmethod
            def uniffi_pubkycore_checksum_func_session_lock():
                return LIB.uniffi_pubkycore_checksum_func_session_lock() ^ 1

        with self.assertRaisesRegex(pc.InternalError, "API checksum mismatch"):
            pc._uniffi_check_api_checksums(ChangedSignature())


class EnumValueTest(unittest.TestCase):
    """Values match bindings before UniFFI 0.29, which callers may have saved."""

    def test_grant_approval_mode_values(self):
        self.assertEqual(pc.GrantApprovalMode.BARE_GRANT.value, 1)
        self.assertEqual(pc.GrantApprovalMode.SIGNED_APPROVAL_V1.value, 2)
        self.assertIs(pc.GrantApprovalMode(1), pc.GrantApprovalMode.BARE_GRANT)

    def test_values_do_not_change_what_reaches_rust(self):
        for enum, converter in (
                (pc.GrantApprovalMode, pc._UniffiConverterTypeGrantApprovalMode),
                (pc.TransportErrorKind, pc._UniffiConverterTypeTransportErrorKind)):
            for position, member in enumerate(enum, start=1):
                self.assertEqual(member.value, position)
                with pc._UniffiRustBuffer.alloc_with_builder() as builder:
                    converter.write(member, builder)
                    buffer = builder.finalize()
                with buffer.consume_with_stream() as stream:
                    self.assertEqual(stream.read_i32(), position)
                with pc._UniffiRustBuffer.alloc_with_builder() as builder:
                    converter.write(member, builder)
                    buffer = builder.finalize()
                with buffer.consume_with_stream() as stream:
                    self.assertIs(converter.read(stream), member)


if __name__ == "__main__":
    unittest.main(verbosity=2)
