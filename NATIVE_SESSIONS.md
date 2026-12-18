# Native sessions and transfers

Use the wrappers and binaries from the same revision. Kotlin consumers also need
kotlinx-coroutines-core. Swift clients need Swift concurrency. Existing blocking
entry points keep their signatures. Exhaustive error switches need cases for
`Cancelled` and `FileIo`.

## Keep one session per signed-in grant

Restore the saved secret once and share the returned object between operations.
Keep exported secrets and saved approval state in protected storage. Do not log
them or include them in analytics.

```swift
let session = try await openSession(sessionSecret: savedSecret)
let data = try await session.getBytes(path: "/priv/app/profile", maxBytes: 65_536)
try await session.uploadFile(path: "/pub/app/video", source: localURL.path)
```

```kotlin
openSession(savedSecret).use { session ->
    val data = session.getBytes("/priv/app/profile", 65_536uL)
    session.downloadFile("/pub/app/video", destination.absolutePath, 100_000_000uL)
}
```

```python
session = await open_session(saved_secret)
data = await session.get_bytes("/priv/app/profile", 65536)
await session.put_bytes("/priv/app/copy", data)
```

Each handle owns a reference to a live SDK session on the client that created
it. Release all references when switching accounts. Kotlin's close releases a
reference. Dropping or closing a handle does not sign out remotely.

- Concurrent imports of the same grant on one client share one restore and its
  result, including a failure, so a stalled homeserver costs one timeout and
  not one per waiting call. The restore runs on its own: cancelling a caller
  neither aborts it nor starts another. The next call after a failure starts a
  fresh restore. The SDK coordinates refresh on the shared session.
- When the homeserver refuses the grant (a credential refresh answered with
  401, 403 or 404), the secret-based calls stop reusing that session. The next
  call restores again and reports the refusal as `Failed to import session`, as
  before this cache existed. The call that saw the refusal reports the error of
  its own operation.
- The existing secret-based storage calls retain up to eight recently used
  grant sessions per client. This keeps credential material in memory beyond an
  individual call. Indexes use a digest of the exported secret. A live handle,
  lock or event subscription can keep a session alive past eviction.
  Explicit handles alone do not populate the recent list. Cookie secrets
  continue to restore independently.
- Call `forget_session` to detach a secret from future lookups, including when
  unlinking locally. Stop streams, unlock locks and release handles separately.
  Existing holders and in-flight work are unaffected. A fresh import may rotate
  the bearer for another holder. A cache hit does not prove remote validity.
- `sign_out` evicts first and still restores before remote sign-out. Stop new
  calls for that account before signing out. Preserve the secret for retry if
  logout fails. Revocation without restore is under discussion in
  [SDK #950](https://github.com/pubky/pubky-homeserver/issues/950).
- Changing client configuration starts a new lookup scope. It cannot redirect
  old sessions to a different network. Independently restored sessions in
  other processes or devices are outside this coordination.

Rust modules in the same library can depend on the rlib and borrow
`NativeSession::sdk_session()` for the duration of a migration. A module that
already holds a live grant session can pass it to `NativeSession::adopt`,
together with the client from `get_pubky_client()` that created it. While the
returned handle is alive, the secret-based calls reuse that session. A session
from a client that has since been replaced is rejected. Pass the
existing handle to the module. Do not restore again or exchange Rust pointers
between separately compiled dynamic libraries. See [the downstream compile
test](tests/rust_consumer.rs).

## Independent approvals

Call `begin_auth_flow(config)` for each attempt. Call `save()` while pending
to get the authorization URL and local keys. After a restart, use
`resume_auth_flow(state)` on the intended network. Only one listener should own
a given saved attempt at once.

Choose either `poll_approval()` (returns no session while pending) or
`wait_for_approval()` (consumes the pending attempt). Both return a live
session on approval. Use `export_secret()` to persist it. A concurrent second
wait or save during a wait returns a state error. Explicit `cancel()` stops
that attempt, including an active wait. A cancelled wait cannot be continued.
For a UI that only pauses waiting, poll and retain the pending object. A local
cancellation cannot retract approval already sent by a signer.

A poll that finds the approval takes it from the relay and then exchanges it
for a session. If that poll is cancelled during the exchange, the attempt ends
and the user must approve again. Let a poll that has started finish.

Task cancellation propagates through the async bindings. Swift uses a
generator patch in [the iOS build](build_ios.sh). A call that has already
finished when its Swift task is cancelled still returns its result, so the
object or buffer it carries is released normally. The blocking legacy auth
functions still share one slot. Cancelling or replacing it now wakes the
previous active wait.

## Transfer limits and interrupted writes

Use `get_bytes` or `download_file` on a session, or
`public_get_bytes_limited` and `public_download_file` for public addresses.
The per-call byte bound is inclusive. Zero permits only an empty body.
The reader checks known lengths and counts bytes as they arrive. A limit
violation yields `Oversized`. An incomplete download leaves an existing
destination intact. A temporary file beside the destination is renamed on
success. Cancellation after this rename cannot undo it.

Use a stable, app-owned regular file for `upload_file`. The client streams
64 KiB chunks. It does not retry the file after credential rotation. On a
transport failure or cancellation the server may already have accepted the
write. Check remote state before retrying. A refresh error's status describes
the credential exchange, not the file. See [SDK #948](https://github.com/pubky/pubky-homeserver/issues/948)
and [#949](https://github.com/pubky/pubky-homeserver/issues/949).

## Check a build

Run `python3 scripts/check_native_exports.py --nm /path/to/llvm-nm` with
the Android NDK toolchain. On an Apple Silicon Mac, add
`--load bindings/python/pubkycore/libpubkycore.dylib` to compare actual
checksum values against all three wrappers. Only load a trusted local build.

`python3 -IB tests/bindings/native_flow.py` starts a loopback listener for
the Python cancellation check. Pass a compiled Swift or Kotlin smoke command
as arguments to use the same local listener for that consumer. The harness
appends the listener URL as the last argument. See [Swift](tests/bindings/NativeFlow.swift)
and [Kotlin](tests/bindings/NativeFlow.kt).
