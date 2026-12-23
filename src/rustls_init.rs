//! Android initialization for `rustls-platform-verifier`.
//!
//! reqwest 0.13's `rustls` feature verifies certificates with `rustls-platform-verifier`
//! for every client that is not given its own TLS configuration. Here that is the client
//! `get_signup_token` builds. On Android that crate must be handed the `JavaVM` +
//! application `Context` once, before any TLS handshake, or the first verification panics
//! with "Expect rustls-platform-verifier to be initialized". iOS/macOS use
//! Security.framework and need no initialization, so this is Android-only.
//!
//! The SDK's own ICANN client has not used the platform verifier since pubky 0.9.3
//! (pubky-core#456). pkarr's relay requests would use it by default, but on Android
//! this crate passes pkarr a dedicated relay client through
//! `ClientBuilder::reqwest_client` that trusts bundled roots instead (see `relay_tls`).
//! The signup-token client still uses the platform verifier, so this init remains
//! required.
//!
//! The uniffi bindings load `libpubkycore.so` via JNA, so `JNI_OnLoad` never fires and
//! we can't capture the `JavaVM` automatically. Instead we expose a plain JNI entrypoint
//! that the shipped Kotlin wrapper (`bindings/android/RustlsInit.kt`, called as
//! `RustlsInit.ensure(context)`) binds via `external fun` after
//! `System.loadLibrary("pubkycore")`, passing the application `Context`. The verifier's
//! JVM half (`org.rustls.platformverifier.CertificateVerifier`) ships separately in the
//! `rustls:rustls-platform-verifier` AAR; see `bindings/android/README.md`.
//!
//! `init_with_env` is backed by a `OnceCell`, so this is idempotent and safe to call more
//! than once.

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_uniffi_pubkycore_RustlsInit_initPlatformVerifier<'caller>(
    mut env: jni::EnvUnowned<'caller>,
    _class: jni::objects::JClass<'caller>,
    context: jni::objects::JObject<'caller>,
) {
    // `with_env` upgrades the FFI-safe `EnvUnowned` into an `Env` and wraps the closure in
    // `catch_unwind`, so a JNI failure here can't unwind across the FFI boundary. We
    // deliberately discard the outcome: a failed init leaves the verifier uninitialized and
    // surfaces later as the original handshake error, which is the most we can do here.
    let _ = env.with_env(|env| -> Result<(), jni::errors::Error> {
        rustls_platform_verifier::android::init_with_env(env, context)
    });
}
