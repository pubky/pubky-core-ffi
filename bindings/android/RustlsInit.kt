package uniffi.pubkycore

import android.content.Context

/**
 * Prepares Android certificate verification before the first Pubky network call.
 *
 * Call [ensure] once at startup, for example in `Application.onCreate`, before any
 * other function in this package. Later calls return immediately.
 *
 * The native library verifies some TLS certificates through
 * `rustls-platform-verifier`, which calls Android's certificate verifier through JNI.
 * It needs the application context and the `rustls:rustls-platform-verifier` AAR; see
 * `bindings/android/README.md`. Without this call, the first such handshake panics with
 * "Expect rustls-platform-verifier to be initialized".
 */
object RustlsInit {
    @JvmStatic
    private external fun initPlatformVerifier(context: Context)

    @Volatile
    private var initialized = false

    @JvmStatic
    @Synchronized
    fun ensure(context: Context) {
        if (initialized) return
        // The generated bindings load the library through JNA, which does not bind
        // JNI methods. Load it through the JVM as well so this method resolves.
        System.loadLibrary("pubkycore")
        initPlatformVerifier(context.applicationContext)
        initialized = true
    }
}
