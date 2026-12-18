# Swift and Kotlin consumers of pubky-core-ffi

18 December 2026 · [upstream 395e894](https://github.com/pubky/pubky-core-ffi/tree/395e894d80a04ae9d66a0fcc49d2d29897a076b9) · Pubky SDK 0.20.0 · UniFFI 0.29.5

## What the clients see

The Swift and Kotlin clients use the checked-in generated wrappers and the unmodified host library built from the shipping lockfile. A separate process runs the [local testnet](../mobile-testnet.sh). This complements the [Rust and Loopky comparison](../mobile-results.md). Only upstream was exercised through these two languages.

**10 of 14 cases passed.** The same two contracts failed through both generated wrappers. The opt-in suite exits with status 1 to keep those failures visible.

| Case | Swift on Linux | Kotlin on JVM |
|---|---|---|
| Pending sign-in, approval, session restart and verified sign-out | Passed | Passed |
| Distinguish missing content from rejected credentials | Passed | Passed |
| Release listener registrations, 500 cycles | Passed | Passed |
| 20 MiB byte round trip | Passed | Passed |
| 100 MiB byte round trip | Passed | Passed |
| Reuse one credential across serial and parallel operations | Failed, 3 serial and 5 parallel exchanges | Failed, 3 serial and 4 parallel exchanges |
| Cancel an active wait before approval | Failed, late approval returned success | Failed, late approval returned success |

**Session ownership.** Both clients wrote, read and deleted the same resource in a single process. Four parallel writes then landed and were read back byte for byte. The homeserver counted committed credential exchanges after the sequential calls and again before the parallel readback. The target is one initial exchange and no additional exchanges with an unrotated session. Parallel counts can vary with timing. The current [typed API](../../../src/storage.rs) restores the session on each call. The next check is whether a Rust migration reader can share that same session with the generated clients ([#30](https://github.com/pubky/pubky-core-ffi/issues/30), [#41](https://github.com/pubky/pubky-core-ffi/issues/41), [#56](https://github.com/pubky/pubky-core-ffi/issues/56)).

**Sign-in.** The first process saves the pending record and checks that cancellation clears the pending slot. A second process reopens the serialized record and checks its URL before approval by the disposable signer. A third process uses the approved credential for a write, read and sign-out. The coordinating SDK then independently checks that restoration is refused. This checks serialization and process boundaries. Keychain, Android Keystore and real wallets require separate tests.

**Cancellation.** A second thread starts a blocking wait. The driver waits for the pending slot to report a state error, cancels and then asks the signer to approve. The current wait returns success after cancellation. The test fails if the wait returns success. An error from the wait alone cannot confirm why it stopped. A caller still needs to check which attempt is current ([#32](https://github.com/pubky/pubky-core-ffi/issues/32), [#40](https://github.com/pubky/pubky-core-ffi/issues/40)).

**Errors and lifetime.** A missing file produces a typed Server 404 with no retry delay. Restoring a revoked grant on the next existence check produces Server 401. The SDK's automatic refresh path has its own CredentialRefresh case. Sign-out still returns a string vector. Each client registers and removes 500 event listeners. Swift checks a weak reference and Kotlin checks the generated handle count after every removal. This covers callback retention only. Native session object disposal and whole-process leak detection remain open.

## Client memory

| Client | Payload (MiB) | Baseline | Through upload | Through readback |
|---|---:|---:|---:|---:|
| Swift | 20 | 31.2 | 91.1 | 144.9 |
| Swift | 100 | 31.2 | 331.5 | 565.4 |
| Kotlin | 20 | 83.1 | 142.9 | 225.7 |
| Kotlin | 100 | 80.4 | 379.4 | 499.9 |

Each row is a fresh Linux client. Values are cumulative peak resident memory in MiB, from the client's VmHWM before allocating the payload, after upload, and after readback and comparison. The original source stays available for comparison. The coordinator, database and homeserver run separately. These are single-run host measurements with debug Rust and a JVM heap ceiling of 768 MiB. They include runtime overhead and allocator effects. Use the measurements to assess the cost of buffering. Device memory use requires a separate measurement.

The transfer tests check byte correctness and report memory. A pass sets no memory guarantee. The results support file-backed uploads and bounded downloads ([#54](https://github.com/pubky/pubky-core-ffi/issues/54), [#55](https://github.com/pubky/pubky-core-ffi/issues/55)). The earlier Linux SDK streaming result used a different client and workload. Social attachment hashing also needs a file-backed path in the app.

## Platform coverage

These checks run on a Linux host. The [macOS loading comparison](../macos-load.sh) returned 77 because it requires a Mac. The host suite does not exercise the shipped XCFramework, Android packaging, device TLS or mobile memory limits.

## Reproduce

Run from the repository root. A sparse checkout needs `src`, `tests`, `bindings/ios` and `bindings/android`. The run used Ubuntu x86_64, Rust 1.99.1, Swift 6.2.3 in Swift 5 mode, Temurin 17, Kotlin 2.2.21, JNA 5.18.1, PostgreSQL 18 with pg_config and server tools, Python 3 and OpenSSL. Run as an ordinary user. Allow enough RAM for the full-body cases and a private PostgreSQL cluster.

Stop any existing local testnet first. Run **one invocation at a time**. The production testnet configuration expects loopback UDP 6881 and TCP 15411. The coordinator reserves the bootstrap port and serves the two signed test records locally, including requests with a policy query. The database, signer and relay are disposable. The drivers exchange fixture data over anonymous pipes. Never supply real accounts. Each case has a 120-second limit.

```sh
export RUSTUP_TOOLCHAIN=1.99.1 CARGO_PROFILE_DEV_DEBUG=0
mkdir -p target
export JNA_JAR="$PWD/target/jna-5.18.1.jar"
curl -fsSL https://repo.maven.apache.org/maven2/net/java/dev/jna/jna/5.18.1/jna-5.18.1.jar -o "$JNA_JAR"
echo "260c4b1e22b1db9e110ee441c4f13ce115f841fa48c41d78750986214b395557  $JNA_JAR" | shasum -a 256 -c -
export COROUTINES_JAR="$PWD/target/kotlinx-coroutines-core-jvm-1.10.2.jar"
curl -fsSL https://repo.maven.apache.org/maven2/org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.10.2/kotlinx-coroutines-core-jvm-1.10.2.jar -o "$COROUTINES_JAR"
echo "5ca175b38df331fd64155b35cd8cae1251fa9ee369709b36d42e0a288ccce3fd  $COROUTINES_JAR" | shasum -a 256 -c -
bash tests/native/consumers/run.sh
```

The runner continues after failed contracts and exits nonzero if any fail. Use `LANGUAGE_DRIVER=swift` or `LANGUAGE_DRIVER=kotlin` for one language. Optional arguments match substrings of case names. On a Mac, with the Xcode command line tools selected, try the following from the repository root. The Swift-only run needs no JNA or JVM. Linux memory sampling is skipped on macOS.

```sh
export RUSTUP_TOOLCHAIN=1.99.1 CARGO_PROFILE_DEV_DEBUG=0
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
bash tests/native/macos-load.sh
LANGUAGE_DRIVER=swift bash tests/native/consumers/run.sh swift_auth swift_errors swift_callbacks
LANGUAGE_DRIVER=swift bash tests/native/consumers/run.sh
```
