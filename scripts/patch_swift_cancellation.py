"""Route Swift task cancellation to UniFFI 0.29's Rust future cancel hook."""
import re
import sys
from pathlib import Path


def patch(source):
    if "private final class PubkyFutureCancellation" in source:
        return source
    source, count = re.subn(
        r"^( +)pollFunc: (ffi_pubkycore_rust_future_)poll_(\w+),$",
        r"\g<0>\n\1cancelFunc: \2cancel_\3,",
        source, flags=re.MULTILINE,
    )
    if not count or count != source.count("await uniffiRustCallAsync("):
        raise ValueError("Unexpected UniFFI async call sites")

    def change(old, new):
        nonlocal source
        if source.count(old) != 1:
            raise ValueError("Unexpected UniFFI Swift helper: " + old)
        source = source.replace(old, new)

    change("fileprivate func uniffiRustCallAsync<F, T>(", """// A cancellation handler may run concurrently with the operation. Disarm
// it before freeing the native handle, even if cancellation arrives late.
private final class PubkyFutureCancellation: @unchecked Sendable {
    private let lock = NSLock()
    private var action: (() -> Void)?

    init(_ action: @escaping () -> Void) { self.action = action }

    func cancel() {
        lock.lock()
        defer { lock.unlock() }
        action?()
    }

    func disarm() {
        lock.lock()
        action = nil
        lock.unlock()
    }
}

fileprivate func uniffiRustCallAsync<F, T>(""")
    change("    completeFunc: (UInt64,", """    cancelFunc: @escaping (UInt64) -> (),
    completeFunc: (UInt64,""")
    change("""    defer {
        freeFunc(rustFuture)
    }
    var pollResult: Int8;""", """    let cancellation = PubkyFutureCancellation { cancelFunc(rustFuture) }
    defer {
        cancellation.disarm()
        freeFunc(rustFuture)
    }
    await withTaskCancellationHandler(operation: {
        var pollResult: Int8""")
    start = source.index("    repeat {", source.index("let cancellation = PubkyFutureCancellation"))
    end = source.index("\n\n    return try liftFunc", start)
    loop = source[start:end]
    change(loop, "\n".join("    " + line for line in loop.splitlines()) + """
    }, onCancel: { cancellation.cancel() })""")
    # Rust reports a future cancelled before it finished as CALL_CANCELLED,
    # which UniFFI's status check treats as fatal. A result that finished
    # first is still lifted and returned: dropping it unlifted would leak the
    # object or buffer it owns.
    change("""    return try liftFunc(makeRustCall(
        { completeFunc(rustFuture, $0) },
        errorHandler: errorHandler
    ))""", """    var callStatus = RustCallStatus.init()
    let value = completeFunc(rustFuture, &callStatus)
    if callStatus.code == CALL_CANCELLED {
        throw CancellationError()
    }
    try uniffiCheckCallStatus(callStatus: callStatus, errorHandler: errorHandler)
    return try liftFunc(value)""")
    return source


if __name__ == "__main__":
    path = Path(sys.argv[1])
    path.write_text(patch(path.read_text()))
