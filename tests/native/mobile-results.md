# Pubky mobile regression report

17 December 2026 · Linux · [pubky-core-ffi 395e894](https://github.com/pubky/pubky-core-ffi/tree/395e894d80a04ae9d66a0fcc49d2d29897a076b9) · Rust SDK, homeserver and testnet 0.20.0 · UniFFI 0.29.5

## Decision for maintainers

Review the [Loopky fork at e3f6831](https://github.com/jvsena42/pubky-core-ffi-fork/tree/e3f6831ab5741ef22b665a2d339dc94fe90c530a/src) with its maintainers before writing new code. Its session cache, sign-in flow IDs and bounded reader each passed focused tests. The main integration question is whether one live SDK session can serve the typed storage API, the older functions and downstream Rust consumers. A mixed write, read and delete still caused **three credential exchanges** in the fork.

## Shared Linux comparison

**Upstream passed 34 of 41 checks. Loopky passed 36 of the same 41.** The original 37 checks had five failures upstream. Four new shared checks cover two older storage paths and two error cases. Both new error checks passed on both sides. The two new storage checks passed only on the fork.

The [session tests](mobile/sessions.rs) count credential exchanges by observing committed inserts on a disposable homeserver. Each row starts fresh. Counts can vary when operations overlap. Every concurrent write in this comparison was read back successfully.

| Shared scenario | Upstream | Loopky |
|---|---|---|
| Two text writes and a delete through `*_with_session` | 3 exchanges | 1 exchange |
| Four concurrent `put_with_session` calls | 5 exchanges | 1 exchange |
| Typed `session_*` PUT, GET and DELETE | 3 exchanges | 3 exchanges |
| Four concurrent `session_put_bytes` calls | 5 exchanges | 4 exchanges |
| Typed FFI write with an existing Rust consumer and private readback | 2 exchanges | 2 exchanges |
| Cancel an active single-slot wait | Late approval returned a session | Same |
| SDK file upload after rotation | No automatic recovery | Same |
| Automatic refresh following revocation on the testnet | `CredentialRefresh(401)` | Same |
| Synthetic refresh 404 and file 404 | Distinct typed errors | Same |

The opt-in runner exits nonzero for the unmet expectations. These checks call Rust entry points exported through UniFFI. The comparison covers behaviour with an injected testnet client. The fork's platform TLS setup, default resolver policy and packaged binaries are outside this run.

## Swift and Kotlin consumers on Linux

On 18 December, [the generated wrapper tests](consumers/README.md) passed **10 of 14 cases** against upstream. This is a separate suite from the Rust comparison above. Both clients restored a pending sign-in and an approved grant across process restarts. Both also reproduced the session reuse and active cancellation failures. Each typed write, read and delete sequence required three exchanges. After cancellation, a late approval still returned success.

The 100 MiB byte round trips peaked at 565.4 MiB of resident memory for Swift and 499.9 MiB for Kotlin/JVM. The client retained the source buffer during readback. The report includes the baseline, upload and readback measurements for both payload sizes. These are Linux process measurements.

## Six additional Loopky checks

[Five passed and one failed](loopky/cases.rs). These results are separate from the shared count.

- **Failed** — A cached binary write, a typed read and a cached delete cost three exchanges. All three operations completed. The fork's [typed storage path](https://github.com/jvsena42/pubky-core-ffi-fork/blob/e3f6831ab5741ef22b665a2d339dc94fe90c530a/src/storage.rs) still calls restore directly.
- **Passed** — Four simultaneous cached binary writes used one exchange. A second burst after independent rotation needed one refresh. All eight objects matched.
- **Passed** — Cancelling an active wait by ID stopped it. A timed-out second flow stayed pending and subsequently returned one approval. Save and restore by ID remain open.
- **Passed** — A process-wide 1,024-byte cap accepted exactly 1,024 bytes and rejected 1,025 on public and authenticated reads. Per-call limits and a file destination remain open.
- **Passed** — The fork marked a synthetic refresh 404 as a session rejection and kept an ordinary file 404 separate.
- **Passed** — With normal discovery, a second session observed the grant disappear after revocation and an independent restore was refused. The observer also caught a simulated success reply with no state change. The lookup failure in [Loopky #676](https://github.com/jvsena42/loopky/issues/676) remains **unverified**. The negative control checks the observer only.

## Original upstream measurements

The following details come from the [first 37-check run](https://github.com/pubky/pubky-core-ffi/blob/bffaebf8727631293210cc6b52ae73a86236bd08/tests/native/mobile-results.md). The five original unmet expectations were serial reuse, concurrent reuse, sharing with a Rust consumer, cancelling an active wait and recovering a stream after rotation.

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

To compare the fork, pass a local checkout containing commit `e3f6831ab5741ef22b665a2d339dc94fe90c530a`. The [adapter](loopky/compare.sh) exports that revision into a temporary directory, injects the same testnet client and adds a read-only check for a waiting flow. It starts with the mobile lockfile, resolves the fork's extra dependencies in the temporary copy and uses the resulting lock for the build. Both runs used Pubky 0.20.0 and UniFFI 0.29.5. Neither checkout is modified.

```sh
bash tests/native/loopky/compare.sh /path/to/pubky-core-ffi-fork --trace-discovery
bash tests/native/loopky/compare.sh /path/to/pubky-core-ffi-fork loopky::
```

The full fork command includes all six fork-specific cases. The focused run is useful to isolate them. The original full comparison ran five of these cases. We then reran the group with the mixed-path test and the independent revocation observer.

On macOS, run [the separate dylib check](macos-load.sh) with `bash tests/native/macos-load.sh`. It loads both a rustc-stripped library and one built with stripping disabled followed by Apple `strip -x` in separate processes. See [rust-lang/rust#157750](https://github.com/rust-lang/rust/issues/157750). The script exits 77 on Linux. No macOS result was available for this report.

The [runner](mobile-testnet.sh) builds a temporary copy of the current binding sources with the [mobile tests](mobile/mod.rs). It appends test dependencies using an isolated lockfile because the testnet needs time 0.3.55 while the shipping crate locks 0.3.47. The only binding source change injects the ephemeral client under cfg(test). No production manifest or lockfile change is required.

Each [selected test](mobile/run.py) runs in its own process with a 120-second deadline. Network cases use disposable identities, an isolated DHT, a local relay where needed and a temporary loopback PostgreSQL cluster. The runner stops the cluster on exit. The counter tracks committed inserts into grant_sessions rather than active rows or raw HTTP calls. The disk client runs separately from the in-memory homeserver to keep server allocations out of peak RSS.

## Coverage and limits

- [Authentication](mobile/auth_cases.rs) covers sign-in and signup links for a provisioned test signer, callback parameter preservation, pending restore, permissions, cancellation, malformed and expired credentials, and offline restore. This does not exercise a wallet, app restart, Keychain or Keystore.
- [Sessions](mobile/sessions.rs) checks concurrent writes, credential rotation, revocation, consumer cancellation and account switching. The downstream example is a small Rust consumer in the same build. It does not import the product's social schemas or perform the full application migration.
- [Storage](mobile/storage_cases.rs) checks binary and UTF-8 data, public and private access, owner matching, metadata, deletion, missing files, forward and reverse cursors, shallow lists and cancellation of an authenticated event stream.
- [Transfers](mobile/transfers.rs), [downloads](mobile/downloads.rs) and [discovery](mobile/discovery.rs) cover the remaining I/O and networking cases. The JPEG, PNG, MP4 and PDF [fixtures](mobile/fixtures/) are byte-for-byte copies from the [iOS suite](https://github.com/pubky/pubky-mobile-app-ios/tree/95dd27899c97e60b93b068727561008a5bf3c421/rust/pubky-app-specs-ffi/fixtures). Buffered and streamed content types and readback matched.
- The [iOS source suite](https://github.com/pubky/pubky-mobile-app-ios/blob/95dd27899c97e60b93b068727561008a5bf3c421/rust/pubky-app-specs-ffi/src/auth/testnet.rs) targets 0.17.1. The 0.20 SDK no longer has the same cookie signup helper, so the legacy cookie case needs a separate compatibility fixture. The mobile app's custom recovery, product migration and UI are outside this binding suite.
- The [Swift and Kotlin suite](consumers/README.md) exercises the upstream wrappers on Linux. Platform packaging, device TLS, mobile memory limits and signed releases are outside this suite.
- In the earlier ten-run comparison, four parallel FFI writes triggered 4–7 exchanges per run. Two of 40 PUTs returned HTTP 401 and the corresponding files were absent. This is a local reproduction, not a field failure rate. The default homeserver permits four simultaneous uploads per user. Testing eight at once also produced a 429, so the comparison uses four.
