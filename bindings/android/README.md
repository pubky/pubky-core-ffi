# Android integration

An Android app needs six pieces from this repository and its dependencies. Take
them from the same build.

| Piece | Source |
| --- | --- |
| Native libraries | `bindings/android/jniLibs/<abi>/libpubkycore.so` |
| Generated bindings | `bindings/android/pubkycore.kt` |
| TLS initialization helper | `bindings/android/RustlsInit.kt` |
| JNA | `net.java.dev.jna:jna:5.18.1@aar` or a compatible newer release |
| Certificate verifier JVM component | `rustls:rustls-platform-verifier:0.1.1` AAR |
| R8 / ProGuard rules | `bindings/android/consumer-rules.pro` |

## Why the initialization is needed

Some HTTPS connections made by the native library, such as `get_signup_token`,
verify certificates with Android's own verifier through
[`rustls-platform-verifier`](https://github.com/rustls/rustls-platform-verifier).
That crate calls `org.rustls.platformverifier.CertificateVerifier` through JNI and
needs the application `Context` before the first handshake.

The two setup mistakes fail differently:

- Without `RustlsInit.ensure(context)`, the first such handshake panics with
  `Expect rustls-platform-verifier to be initialized`. The call does not return
  an error result; the generated bindings throw `InternalException` instead. An
  app that only checks the first element of the returned list crashes.
- Without the AAR, or when R8 removes its classes, the handshake fails with
  `ClassNotFoundException: org.rustls.platformverifier.CertificateVerifier`.
  This reaches callers as a transport error that looks like a connectivity
  problem.

## Certificate checks for pkarr relays

On Android, and only for pkarr relay requests (resolving and publishing records
through `https://pkarr.pubky.app`, `https://pkarr.pubky.org` or configured
relays), the library does not use Android's verifier. Android rejects both
default relays' Let's Encrypt certificates as `Revoked` because they list a CRL
but no OCSP responder, so every relay request failed.

Relay requests instead verify certificates against the Mozilla roots bundled in
the library (`webpki-roots`). The chain, signatures, validity period and
hostname are checked; revocation is not. pkarr also checks the signature of
every record a relay returns, so a relay cannot forge records. This is the
policy the Pubky SDK already uses for its ICANN HTTPS client.

The tradeoff: a revoked but unexpired relay certificate is still accepted until
it expires, and CA changes made in the device's trust store (user-added or
removed roots) do not apply to relays. New roots arrive with a library update.
Other connections, including the homeserver and `get_signup_token`, and the iOS
and Python libraries keep their certificate checks.

## Setup

1. Copy the contents of `bindings/android/jniLibs` to `app/src/main/jniLibs`.
2. Copy `bindings/android/pubkycore.kt` and `bindings/android/RustlsInit.kt` into
   your Kotlin sources. Both use the package `uniffi.pubkycore`.
3. Add the verifier AAR. It is not published to Maven Central; it ships inside
   the `rustls-platform-verifier-android` crate as a local Maven repository.
   After `cargo fetch` in this repository, print its location with:

   ```sh
   cargo metadata --format-version 1 --filter-platform aarch64-linux-android \
     | python3 -c 'import json,sys,os; m=json.load(sys.stdin); print(next(os.path.join(os.path.dirname(p["manifest_path"]), "maven") for p in m["packages"] if p["name"]=="rustls-platform-verifier-android"))'
   ```

   Point Gradle at that directory, or at a copy of it in your project, and add
   the dependencies:

   ```kotlin
   // settings.gradle.kts
   dependencyResolutionManagement {
       repositories {
           google()
           mavenCentral()
           maven {
               url = uri("/path/to/rustls-platform-verifier-android-0.1.1/maven")
               metadataSources { mavenPom(); artifact() }
           }
       }
   }

   // app/build.gradle.kts
   dependencies {
       implementation("net.java.dev.jna:jna:5.18.1@aar")
       implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
       implementation("rustls:rustls-platform-verifier:0.1.1")
   }
   ```

   The verifier version must match the `rustls-platform-verifier-android` entry
   in this repository's `Cargo.lock`. The AAR declares `minSdk` 22.
4. Add the R8 rules. In an app module:

   ```kotlin
   android {
       buildTypes {
           release {
               isMinifyEnabled = true
               proguardFiles(
                   getDefaultProguardFile("proguard-android-optimize.txt"),
                   "consumer-rules.pro", // a copy of bindings/android/consumer-rules.pro
               )
           }
       }
   }
   ```

   A library module that wraps these bindings adds the file with
   `consumerProguardFiles("consumer-rules.pro")` instead, so apps that depend on
   it receive the rules. Without them, R8 removes the verifier classes, which
   only native code calls, and renames the JNA structures the bindings use.
5. Call `RustlsInit.ensure` once before any other call into `uniffi.pubkycore`,
   for example in your `Application`:

   ```kotlin
   class App : Application() {
       override fun onCreate() {
           super.onCreate()
           RustlsInit.ensure(this)
       }
   }
   ```

   Register the `Application` class in your manifest, or Android never creates it
   and `ensure` never runs. The library also needs network access:

   ```xml
   <!-- app/src/main/AndroidManifest.xml -->
   <manifest xmlns:android="http://schemas.android.com/apk/res/android">
       <uses-permission android:name="android.permission.INTERNET" />

       <application android:name=".App">
           <!-- activities and other components -->
       </application>
   </manifest>
   ```

   `ensure` loads `libpubkycore.so` and keeps only the application context. Later
   calls return immediately.
