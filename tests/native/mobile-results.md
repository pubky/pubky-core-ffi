# Pubky mobile regression report

17 December 2026 · Linux · [pubky-core-ffi 395e894](https://github.com/pubky/pubky-core-ffi/tree/395e894d80a04ae9d66a0fcc49d2d29897a076b9) · Rust SDK, homeserver and testnet 0.20.0 · UniFFI 0.29.5

## Decision for maintainers

Start with the lifetime of a login and its pending approval in the bindings. Keep the existing SDK session alive across operations and make cancellation specific to the attempt. Decide how downstream Rust code can use that same session before choosing a public API. Discuss file retries separately with the SDK team. No protocol change is established by these tests.

## Results

**37 checks ran, 32 passed and 5 failed.** The run included 29 mobile scenarios and eight existing error and cursor checks. The four binding failures cover session reuse and active cancellation. The fifth concerns SDK behaviour with a streamed request body after credential rotation.

| Failing check | What failed |
|---|---|
| [ffi_serial_reuses_grant](mobile/sessions.rs) | Three exchanges for three operations, with at most one expected. |
| [ffi_parallel_reuses_grant](mobile/sessions.rs) | Four exchanges for four concurrent writes, with at most one expected. |
| [ffi_and_rust_consumer_share_refresh](mobile/sessions.rs) | Two exchanges where the app expected to reuse an already authenticated session. |
| [ffi_cancel_active_wait](mobile/auth_cases.rs) | An approval received after cancellation still returned a session. |
| [sdk_stream_after_rotation](mobile/transfers.rs) | The SDK could not automatically recover a streamed upload at any of the four sizes tested. |

The suite calls the Rust functions exported through UniFFI. A pass in a Rust control means the building blocks work. A capability missing from the Swift and Kotlin interfaces stays marked missing even when its SDK control passes. The failing checks express desired mobile behaviour. They are opt-in and return a nonzero exit code so a regression stays visible.

| Area | Observed behaviour | Recommended owner |
|---|---|---|
| [Session reuse #30](https://github.com/pubky/pubky-core-ffi/issues/30) and [concurrent refresh #41](https://github.com/pubky/pubky-core-ffi/issues/41) | One held SDK session handled four byte writes with zero new credentials. Five subsequent rounds each needed one refresh after a separate restore. Serial FFI PUT, GET and DELETE issued three credentials. All four concurrent FFI writes landed in this run and triggered four new credentials. | Bindings. Reuse a session and coordinate refresh across its callers. |
| [Downstream consumers #56](https://github.com/pubky/pubky-core-ffi/issues/56) | Two Rust consumers sharing an SDK session needed one refresh after rotation. Cancelling one consumer left the session usable. After sign-out the old handle could not write as the next user. A binding write overlapping the Rust consumer required two exchanges including private readback, even without deliberate rotation. | Bindings and mobile maintainers. Agree on a supported build and ownership model. Keep social migration rules downstream. |
| [Cancellation #32](https://github.com/pubky/pubky-core-ffi/issues/32) and [flow ownership #40](https://github.com/pubky/pubky-core-ffi/issues/40) | Cancelling before waiting worked. After a blocking wait took A out of the global slot, cancellation followed by a late approval still returned success for A. B remained independently usable. Dropping the SDK wait before approval produced just one exchange for B. | Bindings. Tie each wait to its attempt and suppress stale completion. Applications should also check the active attempt before installing a session. |
| [File upload #54](https://github.com/pubky/pubky-core-ffi/issues/54) | The SDK streamed 100 MiB from disk and verified every byte on readback. Peak client RSS was 32,748 KiB (about 32 MiB). The existing FFI accepts an entire byte buffer. Cancelling a stalled SDK PUT preserved the old object. | Bindings. Add file-backed I/O and cancellation. The memory measurement covers the Linux Rust client only. |
| Stream recovery | After rotation the 1, 32 and 100 MiB PUTs returned HTTP 401. The 8 MiB PUT reported a transport failure. All four had zero refreshes and independent reads found no stored object. The error varied between runs, including an earlier run with four HTTP 401 responses. A separate small-file control recovered after a confirmed 401 with one explicit restore and reopening the same file. | SDK design question. The [send path](https://docs.rs/crate/pubky/0.20.0/source/src/actors/auth/grant/credential.rs#821-844) retries cloneable bodies. Decide who supplies a fresh stream and coordinates refresh. An ambiguous transport failure gives no assurance that replay is safe. |
| [Bounded downloads #55](https://github.com/pubky/pubky-core-ffi/issues/55) | Both FFI getters returned 1,025 bytes with a 1,024-byte **error-body** limit. That setting applies only to errors. A test-side reader over successful SDK responses enforced an inclusive limit without a new grant exchange. Separate HTTP fixtures verified unknown length, chunk crossing, cancellation, partial-file cleanup and preservation of the old destination. | Bindings. Expose a successful-response limit and cancellation. The test-side reader demonstrates a possible consumer policy. |
| [PKARR discovery #57](https://github.com/pubky/pubky-core-ffi/issues/57) | Fresh signed packets resolved through the SDK in each mode. Linux strace observed seven UDP and zero TCP sockets in the DHT-only case, zero UDP and two TCP in the relay-only case. Counts include local fixtures. Invalid relay schemes and disabling both routes were rejected. FFI homeserver and HTTPS record lookup worked with the injected test client. | Bindings. Expose existing SDK options and define when configuration changes take effect. Default production traffic and trust changes were outside this run. |
| [Errors #31](https://github.com/pubky/pubky-core-ffi/issues/31) and [#34](https://github.com/pubky/pubky-core-ffi/issues/34) | Malformed input, offline restore and rejected sessions were distinguishable. An expired saved grant produced SDK authentication validation and binding Authentication.expired=false. That flag maps request expiry, so callers cannot infer stored-grant freshness from it. Legacy revalidation and sign-out still return string vectors. | SDK and bindings. Agree on the expiry distinction, then preserve the types at the boundary. |
| [Revocation #42](https://github.com/pubky/pubky-core-ffi/issues/42) | An already-held SDK session signed out after rotation with zero new exchanges. Binding sign-out with a restorable secret succeeded. Restore and further writes were rejected. | Keep proof-based sign-out from a held session separate from revocation using saved credentials alone when restoration already fails. The latter remains open. |

**SDK load check.** In 60 seconds the shared SDK session completed 3,483 writes with zero 401 responses, 281 forced refreshes and 30 independent restores. The database recorded 334 credential exchanges in total. The test read back each writer’s final value. This is one local concurrency run, with no mobile performance claim.

## Reproduce

Run as a regular user with Rust 1.99.1, a native compiler, Python 3, OpenSSL and PostgreSQL server tools on PATH. The Linux run used PostgreSQL 18. Socket tracing requires strace on Linux. Omit the tracing switch on other hosts.

```sh
export RUSTUP_TOOLCHAIN=1.99.1
bash tests/native/mobile-testnet.sh --trace-discovery
bash tests/native/mobile-testnet.sh ffi_cancel_active_wait ffi_parallel_reuses_grant
bash tests/native/mobile-testnet.sh --clippy
```

The [runner](mobile-testnet.sh) builds a temporary copy of the current binding sources with the [mobile tests](mobile/mod.rs). It appends test dependencies using an isolated lockfile because the testnet needs time 0.3.55 while the shipping crate locks 0.3.47. The only binding source change injects the ephemeral client under cfg(test). No production manifest or lockfile change is required.

Each [selected test](mobile/run.py) runs in its own process with a 120-second deadline. Network cases use disposable identities, an isolated DHT, a local relay where needed and a temporary loopback PostgreSQL cluster. The runner stops the cluster on exit. The counter tracks committed inserts into grant_sessions rather than active rows or raw HTTP calls. The disk client runs separately from the in-memory homeserver to keep server allocations out of peak RSS.

## Coverage and limits

- [Authentication](mobile/auth_cases.rs) covers sign-in and signup links for a provisioned test signer, callback parameter preservation, pending restore, permissions, cancellation, malformed and expired credentials, and offline restore. This does not exercise a wallet, app restart, Keychain or Keystore.
- [Sessions](mobile/sessions.rs) checks concurrent writes, credential rotation, revocation, consumer cancellation and account switching. The downstream example is a small Rust consumer in the same build. It does not import the product's social schemas or perform the full application migration.
- [Storage](mobile/storage_cases.rs) checks binary and UTF-8 data, public and private access, owner matching, metadata, deletion, missing files, forward and reverse cursors, shallow lists and cancellation of an authenticated event stream.
- [Transfers](mobile/transfers.rs), [downloads](mobile/downloads.rs) and [discovery](mobile/discovery.rs) cover the remaining I/O and networking cases. The JPEG, PNG, MP4 and PDF [fixtures](mobile/fixtures/) are byte-for-byte copies from the [iOS suite](https://github.com/pubky/pubky-mobile-app-ios/tree/95dd27899c97e60b93b068727561008a5bf3c421/rust/pubky-app-specs-ffi/fixtures). Buffered and streamed content types and readback matched.
- The [iOS source suite](https://github.com/pubky/pubky-mobile-app-ios/blob/95dd27899c97e60b93b068727561008a5bf3c421/rust/pubky-app-specs-ffi/src/auth/testnet.rs) targets 0.17.1. The 0.20 SDK no longer has the same cookie signup helper, so the legacy cookie case needs a separate compatibility fixture. The mobile app's custom recovery, product migration and UI are outside this binding suite.
- [Swift](https://github.com/pubky/pubky-core-ffi/blob/395e894d80a04ae9d66a0fcc49d2d29897a076b9/bindings/ios/pubkycore.swift#L1634-L1642) and [Kotlin](https://github.com/pubky/pubky-core-ffi/blob/395e894d80a04ae9d66a0fcc49d2d29897a076b9/bindings/android/pubkycore.kt#L2925-L2933) were inspected as source. Generated wrapper execution, Android TLS initialization, packaging, minification, device memory and signed releases need platform validation.
- In the earlier ten-run comparison, four parallel FFI writes triggered 4–7 exchanges per run. Two of 40 PUTs returned HTTP 401 and the corresponding files were absent. This is a local reproduction, not a field failure rate. The default homeserver permits four simultaneous uploads per user. Testing eight at once also produced a 429, so the comparison uses four.
