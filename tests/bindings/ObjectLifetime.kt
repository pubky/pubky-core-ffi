// Offline check that lowering a closed object throws, as bindings before
// UniFFI 0.29 did. The objects hold no native pointer, so the native library
// is never loaded. See README for how to run it.

import com.sun.jna.Pointer
import uniffi.pubkycore.*

private fun expectClosedLowerThrows(name: String, lower: () -> Pointer) {
    try {
        lower()
    } catch (error: IllegalStateException) {
        check("already been destroyed" in error.message.orEmpty()) { "$name: $error" }
        println("PASS $name: lowering a closed object throws IllegalStateException")
        return
    } catch (error: Throwable) {
        throw AssertionError("$name: expected IllegalStateException, got $error", error)
    }
    throw AssertionError("$name: lowering a closed object returned a pointer")
}

fun main() {
    val lock = PubkyStorageLock(NoPointer)
    lock.close()
    expectClosedLowerThrows("PubkyStorageLock") { FfiConverterTypePubkyStorageLock.lower(lock) }

    val notifier = EventNotifier(NoPointer)
    notifier.close()
    expectClosedLowerThrows("EventNotifier") { FfiConverterTypeEventNotifier.lower(notifier) }
}
