# Pubky Core Mobile SDK

The Pubky Core Mobile SDK provides native bindings for iOS and Android platforms to interact with Pubky. This SDK allows you to perform operations like publishing content, retrieving data and managing authentication.

## String Contracts

These output formats are intentional and relied upon by downstream consumers
(react-native-pubky, Pubky Ring, Bitkit). Do not change them without
coordinating a migration across those apps.

- **Public keys are always bare z-base32** (52 chars, no prefix) in every
  output: `public_key` fields, the session `pubky` field, `get_homeserver`,
  and the `publish`/`publish_https` return values. The underlying
  `pubky` crate (0.16 and later) renders `PublicKey::to_string()` as
  `pubky<z32>`, so all output sites must use `.z32()` instead — pubky's own
  storage URL parser rejects `pubky://pubky<z32>/...`, and downstream apps
  build `pubky://<key>/...` URLs from these values. Inputs accept either form.
- **`uri` fields** use the pkarr URI form `pk:<z32>`.
- **Response vectors** are `[error, data]` where `error` is the string
  `"true"` or `"false"`.
- **`parse_auth_url`** returns `relay`, `capabilities`, and `kind`
  (`"signin"`, `"signup"`, `"signin_grant"`, `"signup_grant"`, or
  `"parent_grant"`; legacy `pubkyauth:///?...` URLs are `"signin"`). Links
  that use a shared relay secret include `secret`. Signup links can include
  `homeserver` (bare z32) and `signup_token`. Grant links include
  `client_id`, `client_public_key` (bare z32), and `approval_format`, and
  signed approval links include `ephemeral_public_key`. A `signin_grant` link
  with `spk` includes the account's bare z32 key as `expected_signer`. `parse_deep_link`
  returns the same fields plus `scheme` and `url`. See
  [Parent and child grants](#parent-and-child-grants) for the
  `parent_grant` fields.
- **Authentication uses grants.** Grant auth is exposed through
  `sign_up_grant`, `sign_in_grant`, `start_grant_auth_flow`, and
  `await_grant_auth_approval`; these return `grant_secret` in session JSON.
  The unqualified `sign_up`, `sign_in`, `start_auth_flow`, and
  `await_auth_approval` names are Grant aliases for downstream migration.
- **Signer approval can be narrowed.** `auth` approves every capability in an
  auth request, while `auth_with_capabilities` accepts the user-approved
  comma-separated `scope:actions` subset. A parent grant requires at least
  one capability and accepts up to 4096 bytes in the comma-separated list.
  Other auth requests can approve an empty set.
- **SDK 0.20 storage paths and list cursors use plain names.** When upgrading
  from 0.16, percent-decode the path portion of saved list entries and cursors
  once. Pass new paths and cursors through as received, including literal `%`
  characters. The SDK encodes the path for HTTP.
- **Cookie session creation was removed in SDK 0.20.** The bindings no longer
  expose `sign_up_cookie`, `sign_in_cookie`, `sign_in_cookie_blocking`,
  `start_cookie_auth_flow`, or `await_cookie_auth_approval`. Use the Grant
  entry points above. Parsing and signer approval of legacy auth links remain
  supported, as does restoring existing cookie sessions.
- **Session-token APIs accept either strategy.** `sign_out`,
  `revalidate_session`, `put_with_session`, and `delete_with_session` call
  `Pubky::restore_session`, so they accept a Grant `grant_secret` or a legacy
  cookie `session_secret`.
- **Grant management requires a root-capability session.** `list_grants`
  returns the account's active grants and `revoke_grant` revokes a grant by
  id, invalidating all sessions minted from it. Each listed grant has a
  `kind` (`direct`, `parent`, or `child`), and a child has the `parent_id` of
  its parent. Revoking a parent also revokes its children.
- **Typed APIs use native errors.** Existing string-vector functions keep the
  `[error, data]` vector contract. The additive storage, event, lock, client
  configuration, blocking-signin, and advanced Grant-flow APIs return native
  `Result` values with `PubkyCoreError` variants instead.
  `PubkyCoreError.CredentialRefresh` reports a failed automatic Grant
  credential refresh. Its optional `status` is the refresh endpoint's HTTP
  status; it's absent when no response arrived, such as after a transport
  failure. Native code that switches exhaustively over `PubkyCoreError` must
  handle this case.
  `PubkyCoreError.Oversized` reports a response exceeding the SDK's byte limit,
  including credential refresh responses; `limit` is the maximum byte count
  and `details` identifies the response. Exhaustive error switches must also
  handle this case.

## Client bindings

The following Pubky client capabilities are available to generated Swift,
Kotlin, and Python bindings:

- Client configuration: request/read timeouts, connection pooling, bounded
  error bodies, user-agent suffixes, mainnet, and custom-host testnet.
  `configure_client` replaces every setting. `switch_network` changes only the
  network, between mainnet and the `localhost` testnet, and keeps the other
  settings from `configure_client`. If the new client cannot be built, both
  return an error and the current client stays in use.
- Storage: public and authenticated reads, public and private paths, raw bytes,
  existence checks, metadata, paginated listings, writes, and deletes.
- Authentication: Grant signin and signup flows, relay and callback
  configuration, save/restore, non-blocking polling, cancellation, blocking
  signin, session revalidation, Grant management, signed approvals, scoped
  encryption keys, and custom offline-verifiable proofs.
- Events: historical and live streams, multiple users, cursors, path filters,
  private authenticated streams, reverse order, limits, and cancellation.
- Locks: acquire, inspect, refresh, write, delete, and unlock.
- Account: storage used, disabled state, and effective and overridden quotas
  for a Grant session (`session_account`).
- Structured failures: transport errors with a cause (timeout, connection, TLS
  certificate rejection, upload body, decoding, invalid request), server status
  with the `Retry-After` wait, validation, JSON decoding, PKARR retryability,
  parsing, authentication expiry, build, binding-state, response size limits,
  and Grant credential refresh errors.

See [BINDING_PARITY.md](BINDING_PARITY.md) for the SDK-to-FFI mapping and the
small set of Rust-specific low-level primitives intentionally kept internal.

## Network configuration

The process-wide client starts on first use. Call `configure_client` first
to avoid starting the default network. An explicit `testnet_host` uses
the SDK's testnet DHT bootstrap and PKARR relay for that host, including
loopback. Local test environments must allow the SDK to open a UDP socket.

## Parent and child grants

A parent grant lets a trusted holder, such as Pubky Accounts, sign in
first-party apps with child grants without asking the user to approve each app.
`parse_auth_url` and `parse_deep_link` return `kind: "parent_grant"` with the
holder's app-chosen `client_id` (for example, `pubky-accounts`), `client_public_key`,
`ephemeral_public_key`, `relay`, and requested `capabilities`. Parent requests
omit `secret` and `approval_format`.

Before showing consent, call `grant_delegation_support` off the UI thread with
the user's public key. Continue on `supported`, prompt for a homeserver upgrade on `unsupported`,
and offer a retry on `unknown`. Pass the user's selection to
`auth_with_capabilities`. An approved `e` on a directory lets the holder
derive keys for every descendant. To withhold a file's key, remove `e` from
the file and every approved directory covering it. Revocation cannot erase
keys already delivered.

SDK 0.20.0 confirms delivery to the relay. The signer can first discover the
parent's ID through `list_grants` after a successful child exchange or
reconnect. Each child has a `parent_id`. Revoking a child blocks that app
under its parent until the parent app reconnects it. Revoking a parent
revokes all its children. `list_grants` collects one JSON array, with limits
of 1 MiB per page and 16 MiB total. On older homeservers the entire list
must fit in 1 MiB. If one grant or the combined list exceeds the applicable
limit, the call returns an error. The homeserver exposes individual pages
through the [grant-list HTTP endpoint](https://github.com/pubky/pubky-homeserver/blob/v0.20.0/docs/delegated-grants.md#list-grants).

```kotlin
// The user approved storage under /pub/ and /priv/ and declined encryption keys.
val approval = authWithCapabilities(requestUrl, secretKey, "/pub/:rw,/priv/:rw")

// In grant management, use the child or parent grant_id selected by the user.
val grants = listGrants(rootSessionSecret)
val removal = revokeGrant(rootSessionSecret, selectedGrantId)
```

## Asking a signer for Paykit enrollment

1. Start one shared-secret `signin_grant` using a retained HTTP(S) inbox
   ending in `/inbox` or `/inbox/`. Synchronous `/link` URLs cannot deliver
   an approval. Use the grant's client ID, public key,
   capabilities and secret with Paykit's `prepareEnrollment`. Pass the grant
   URL, original signed request bytes and optional Dispatch origin to
   `dispatch_auth_url`. Save the pending grant state, returned link and
   enrollment reference in protected storage before opening the signer.
   Keep the link, derived channel IDs and relay channel URLs out of logs
   and backups. Disable or redact SDK logs that include full URLs.
2. Save the sign-in session as soon as it arrives. Independently call
   `dispatch_await_approval` off the UI thread with the saved link and a
   positive timeout in seconds. An empty result means the approval is still
   pending. A timeout before headers or while reading the body, a relay
   timeout (408) and a busy waiter (503 without a retry delay) all return
   an empty result. Allow time for the relay's long poll (25 seconds by
   default). Back off between calls and honor `retry_after_secs` on 429
   or 503. Stop at the request deadline. Retry reads on the same link
   after a restart. A matching `dispatch-refused/`
   callback ends that request.
3. Have Paykit verify and store the bytes with `acceptApproval` for the
   selected identity and original enrollment. Only then call
   `dispatch_ack_approval` with the saved link. Retrying the acknowledgment
   is safe. Finish enrollment with the saved session.

The signer sends one encrypted approval up to 2,048 bytes. For larger
approvals it posts the pieces first, then the encrypted index. It saves the
encrypted body before sending so an interrupted upload can refresh the
same channels. A retry needs the signer to release the same claim and
capabilities. The signer checks the release again after the whole upload
succeeds and before sending the grant. A confirmed grant leaves only the
delivery notification and cleanup to finish on restart.

Use a relay with the default five-minute retention or longer. The signer
limits delivery to one minute from the first post, including suspension.
Resume checks each saved approval separately. The signer rechecks the
one-hour confirmation before signing and uploading. Starting a grant
requires at least five seconds left on both the confirmation and delivery
window. Each poll checks elapsed and wall time. A request already
handed to the network can still arrive later. If delivery is uncertain,
check the requesting app before reconnecting. The signer budgets
100 outstanding messages, including the index and grant, so it can send
up to 98 pieces (200,704 encrypted bytes). Larger approvals fail before
upload. Other senders sharing the network can still exhaust the quota.

A companion POST returning 429 or 503, or a grant POST rejected for
quota (429), defers the approval. Resume honors the relay's retry delay
in seconds and refreshes the whole companion before another grant attempt.
An ambiguous grant result stays unconfirmed.

An approval that cannot fit, or a companion POST rejected as too large
(413), stops automatic delivery. When an unsent approval is abandoned,
expires or is revoked, the signer tries to delete the piece channels for
its saved body across all attempts. It leaves the original channel alone
because the relay has no conditional delete. It also leaves all messages
alone if a grant may have gone out. Leftover messages expire.

Resume tries queued revocations first and retires expired approvals
locally. It finishes the live work and releases the signer before waiting
on relay cleanup. Each resume, approval or revocation call shares one
cleanup pass across all uploads it retired, even on error. The pass
interleaves uploads with up to six deletes in flight. It gets five
seconds plus two seconds per batch of up to six pieces, capped at 39
seconds in total. Stalled deletes can still occupy all six slots.
Abandoned messages still on the relay count against the sender's quota.
A live approval can get a 429 even if cleanup frees space later in the
same call. The retry delay can outlast the confirmation.

Stopping delivery leaves the published App ID in place. If a new app
cannot receive its approval and never delivered its app record, it cannot
renew. Offer the user to revoke it, then the app asks again with a new App
ID. In this order: revoking goes by client ID, so later it would remove the
new enrollment too. A revoked App ID cannot be reused.

The client reads up to six pieces at once under one timeout, enforcing
each expected length as bytes arrive. The original channel must return
40 to 2,048 bytes including the nonce and tag. The format allows reading up to
1 MiB. A missing piece leaves the request pending while the messages
remain available. An acknowledgment checks the index, deletes the pieces
and deletes the index last. The initial read and final delete each have a
five-second limit. Piece deletions have five seconds plus two seconds per
batch of six. Retrying repeats the idempotent deletes while the index is
present. Retry a failed acknowledgment separately without repeating installation.

The approval and sign-in grant have separate inboxes. The sign-in listener
can consume the grant before the app saves the session. Neither the saved
request nor a retrievable approval can restore that grant. If no usable
session or credential survives, leave enrollment incomplete and require
an explicit reconnect with a new request.

## Pubky Dispatch enrollment signing

`dispatch_review_request`, `dispatch_approve_request`, `dispatch_resume`,
`dispatch_app_enrolled`, `dispatch_revoke_app` and `dispatch_install_id` let a
signer app approve an app's Pubky Dispatch enrollment carried by a Pubky Auth
link (Paykit). Their doc comments in `src/dispatch_signer.rs` say what each does.

- Keep `store_key` (64 hex characters, generated once) in device-only secure
  storage, apart from the identity key, and keep `store_dir` (an absolute
  folder) out of backups.
- `dispatch_install_id` returns 16 bytes in lowercase hex. `signer` in the
  pubky's `identity.json` has them as base64url without padding: decode both and
  compare the bytes.
- A refusal's error details start with `dispatch-refused/<code>: `, where
  `<code>` is one of `no-dispatch`, `other-pubky`, `outside-paths`,
  `signature`, `link`, `origin`, `request`, `first-enrollment-held`,
  `first-enrollment-expired`, `first-enrollment-changed`,
  `first-account-present` or `other-signer`. Show the user why; no approval is
  kept.
- An approval kept after a failure that may clear up starts with
  `dispatch-pending/<code>: `, where `<code>` is `retry` or `clock` (ask the
  user to correct the device clock). `dispatch_resume` can retry delivery
  for one hour after confirmation, measured on the device clock. Correcting
  the clock can cause the confirmation to expire. Once it expires, the user
  must approve again.
- If the signer stops while sending the grant or loses the relay's reply,
  repeating the approval returns `dispatch-pending/unconfirmed`. Check the
  requesting app before starting a new sign-in. `dispatch_resume` skips this
  approval without counting it as delivered, and keeps it past its hour: only
  revoking the app removes it.
- After `first-enrollment-held`, approving again tries the first enrollment once
  more. `first-enrollment-expired`, `first-enrollment-changed`,
  `first-account-present` and `other-signer` don't clear up on this device yet:
  tell the user instead of offering the approval again.
- `other-signer` means that another app or device signs for the pubky. After
  `first-enrollment-changed` that is likely but not certain: the Dispatch also
  answers so when its accounts were replaced and nobody signs for the pubky.
- Approving the same request again within its hour succeeds without sending
  anything. The app reads the first answer while the relay has it. After that hour,
  approving it again signs and sends a new answer. An app that never registered with
  the first one can't get another: it is refused with `request`. Revoke the app and
  let it ask again with a new App ID, as described above.
- When the user revokes an app, call `dispatch_revoke_app` first, then revoke
  the app's Homeserver grants by the exact grant IDs the user chose. A grant sent
  just before the revocation can appear in `list_grants` later, once the app uses
  it. Never pick grants to revoke by `client_id` and time: a newer approval of the
  same app can have the same `issued_at`. The user revokes such a grant like any
  other in the list. The revoked approval's App ID stays revoked at the Dispatch.
- `dispatch_revoke_app` refused with `other-signer` leaves the app enrolled: the
  user revokes it on the device or in the app that manages the pubky. The
  revocation stays kept here. `dispatch_resume` returns the same refusal until
  this device signs for the pubky again, then finishes it.

## Building the SDK

Ship each native library with the generated bindings from the same build:
`PubkyCore.xcframework` with `pubkycore.swift`, the `jniLibs` with
`pubkycore.kt`, and `libpubkycore.dylib` with `pubkycore.py`.

The bindings are generated with UniFFI 0.29.5, whose native interface differs
from the UniFFI 0.25 releases before it. A wrapper and a library from opposite
sides of that change fail before any call reaches Rust: the Python module fails
to import, Kotlin throws `UniFFI contract version mismatch` on its first call,
and Swift fails to link against, or launch with, the mismatched library.

Builds on the same UniFFI version still load together, but UniFFI's startup
checks compare function signatures only, not the fields of error and record
types. A wrapper from an older build therefore loads against a newer library,
but it cannot decode a changed type. For example, an older wrapper reports a
binding error in place of a typed `Transport` or `Server` error from a newer
library.

`pubkycoreFFI.h` refuses to compile in a C or Objective-C file that also
includes a UniFFI header older than 0.26, whose `RustBuffer` has a different
layout. Headers from UniFFI 0.26 or newer can be combined with it.

The Kotlin bindings use `com.sun.jna.internal.Cleaner`, which older JNA releases
lack. They are tested with JNA 5.18.1 (`net.java.dev.jna:jna:5.18.1@aar` on
Android). JNA 5.6.0 cannot compile them.

### To build both iOS and Android bindings:
```
./build.sh all
```

### To build only iOS bindings:
```
./build.sh ios
```

The iOS build needs `rust-objcopy` from the Rust toolchain. If the build says that
it is missing, install it with `rustup component add llvm-tools-preview`.

### To build only Android bindings:
```
./build.sh android
```

The Android build is pinned to the NDK version in `.ndk-version` (currently
r29) and requires NDK r28 or newer. Install the pinned version with
`sdkmanager "ndk;$(cat .ndk-version)"`. NDK r28+ emits ELF `LOAD` segments
compatible with Android's 16 KB page size by default. After building all four
shipped ABIs, the build runs `scripts/verify_android_page_size.sh` and fails if
any 64-bit shared library has a `LOAD` alignment below `0x4000`.

To verify already-built Android bindings without rebuilding them:

```
ANDROID_NDK_HOME="$ANDROID_SDK_ROOT/ndk/$(cat .ndk-version)" \
  ./scripts/verify_android_page_size.sh
```

### To build only Python bindings:
```
./build.sh python
```

The generated Python package requires Python 3.8 or newer.

## Running tests

```
cargo test -- --test-threads=1
```

To check the generated bindings offline, without a homeserver:

```sh
bash tests/bindings/check_header_layouts.sh
python3 tests/bindings/test_python_patches.py
python3 tests/bindings/test_python_bindings.py bindings/python
kotlinc -cp "$JNA_JAR" -d /tmp/pubkycore-lifetime \
  bindings/android/pubkycore.kt tests/bindings/ObjectLifetime.kt
kotlin -cp "/tmp/pubkycore-lifetime:$JNA_JAR" ObjectLifetimeKt
```

To test the shipped Swift and Kotlin bindings on macOS, start the default
[SDK 0.20 local testnet](https://github.com/pubky/pubky-homeserver/tree/v0.20.0/pubky-testnet)
and run the following with Swift and Kotlin installed. Each run creates a
fresh local account to test approval, key scopes, listing and revocation.

```sh
JNA_JAR=/path/to/jna-5.18.1.jar bash tests/native/run.sh
```

## iOS Integration

### Installation
1. Add the XCFramework to your Xcode project:

   - Drag bindings/ios/PubkyCore.xcframework into your Xcode project
     Ensure "Copy items if needed" is checked
     Add the framework to your target


2. Copy the Swift bindings:

   - Add bindings/ios/pubkycore.swift to your project

### Basic Usage
```swift
import PubkyCore

class PubkyManager {
    // Generate a new secret key
    func generateNewAccount() throws -> String {
        let result = try generateSecretKey()
        guard let jsonData = result[1].data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: jsonData) as? [String: Any],
              let secretKey = json["secret_key"] as? String else {
            throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: "Failed to parse response"])
        }
        return secretKey
    }
    
    // Get a signup token
    func getSignupToken(homeserverPubky: String, adminPassword: String) async throws -> String {
        let result = try getSignupToken(homeserverPubky: homeserverPubky, adminPassword: adminPassword)
        if result[0] == "true" {
            throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
        }
        return result[1]
    }
    
    // Sign up with a homeserver (with optional signup token)
    func signUp(secretKey: String, homeserver: String, signupToken: String? = nil) async throws -> String {
        let result = try signUp(secretKey: secretKey, homeserver: homeserver, signupToken: signupToken)
        if result[0] == "true" {
            throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
        }
        return result[1]
    }
    
    // Get the homeserver for a Pubky public key
    func getHomeserver(pubky: String) async throws -> String {
        let result = try getHomeserver(pubky: pubky)
        if result[0] == "true" {
            throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
        }
        return result[1]
    }
    
    // Publish content
    func publishContent(recordName: String, content: String, secretKey: String) async throws -> String {
        let result = try publish(recordName: recordName, recordContent: content, secretKey: secretKey)
        if result[0] == "true" {
            throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
        }
        return result[1]
    }
    
    // Retrieve content
    func getContent(url: String) async throws -> String {
        let result = try get(url: url)
        if result[0] == "true" {
            throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
        }
        return result[1]
    }
}
```

### Example Implementation
```swift
class ViewController: UIViewController {
    let pubkyManager = PubkyManager()
    
    func setupAccount() async {
        do {
            // Generate new account
            let secretKey = try pubkyManager.generateNewAccount()
            
            // Sign up with homeserver
            let homeserver = "pubky://8pinxxgqs41n4aididenw5apqp1urfmzdztr8jt4abrkdn435ewo"
            
            // For servers requiring signup tokens
            // let adminPassword = "your-admin-password"
            // let signupToken = try await pubkyManager.getSignupToken(homeserverPubky: homeserver, adminPassword: adminPassword)
            // let publicKey = try await pubkyManager.signUp(secretKey: secretKey, homeserver: homeserver, signupToken: signupToken)
            
            // For servers without token requirements
            let publicKey = try await pubkyManager.signUp(secretKey: secretKey, homeserver: homeserver)
            
            // Publish content
            let content = "Hello, Pubky!"
            let recordName = "example.com"
            let publishResult = try await pubkyManager.publishContent(
                recordName: recordName,
                content: content,
                secretKey: secretKey
            )
            
            print("Published with public key: \(publishResult)")
            
            // Get homeserver for a public key
            let foundHomeserver = try await pubkyManager.getHomeserver(pubky: publishResult)
            print("Homeserver for this key: \(foundHomeserver)")
        } catch {
            print("Error: \(error.localizedDescription)")
        }
    }
}
```

## Android Integration

### Installation
See [bindings/android/README.md](bindings/android/README.md) for the Gradle and
R8 snippets.

1. Add the JNI libraries to your project:

   - Copy the contents of bindings/android/jniLibs to your project's app/src/main/jniLibs directory


2. Add the Kotlin bindings:

   - Copy bindings/android/pubkycore.kt and bindings/android/RustlsInit.kt to your project's source directory

3. Add JNA 5.18.1 or a compatible newer release:

   - `implementation("net.java.dev.jna:jna:5.18.1@aar")`

4. Add the certificate verifier's JVM component, the
   `rustls:rustls-platform-verifier` AAR. It is not on Maven Central; it ships
   inside the `rustls-platform-verifier-android` crate. The version must match
   `Cargo.lock` (currently 0.1.1).

5. Add bindings/android/consumer-rules.pro to your R8 / ProGuard rules
   (`proguardFiles` in an app, `consumerProguardFiles` in a library).

6. Call `RustlsInit.ensure(context)` once, before any other call into
   `uniffi.pubkycore`, for example in `Application.onCreate`. Without it, or
   without the AAR, HTTPS connections that use Android's certificate verifier
   fail.

On Android, pkarr relay requests check certificates against roots bundled in the
library, without revocation checks, because Android rejects the relays'
certificates. See
[Certificate checks for pkarr relays](bindings/android/README.md#certificate-checks-for-pkarr-relays)
for the policy and its tradeoff.

### Basic Usage
```kotlin
class PubkyManager(context: Context) {
    init {
        // Load the library and initialize certificate verification
        RustlsInit.ensure(context)
    }
    
    fun generateNewAccount(): String {
        val result = generateSecretKey()
        if (result[0] == "true") {
            throw Exception(result[1])
        }
        val json = JSONObject(result[1])
        return json.getString("secret_key")
    }
    
    suspend fun getSignupToken(homeserverPubky: String, adminPassword: String): String {
        val result = getSignupToken(homeserverPubky, adminPassword)
        if (result[0] == "true") {
            throw Exception(result[1])
        }
        return result[1]
    }
    
    suspend fun signUp(secretKey: String, homeserver: String, signupToken: String? = null): String {
        val result = signUp(secretKey, homeserver, signupToken)
        if (result[0] == "true") {
            throw Exception(result[1])
        }
        return result[1]
    }
    
    suspend fun getHomeserver(pubky: String): String {
        val result = getHomeserver(pubky)
        if (result[0] == "true") {
            throw Exception(result[1])
        }
        return result[1]
    }
    
    suspend fun publishContent(recordName: String, content: String, secretKey: String): String {
        val result = publish(recordName, content, secretKey)
        if (result[0] == "true") {
            throw Exception(result[1])
        }
        return result[1]
    }
    
    suspend fun getContent(url: String): String {
        val result = get(url)
        if (result[0] == "true") {
            throw Exception(result[1])
        }
        return result[1]
    }
}
```

### Example Implementation
```kotlin   
class MainActivity : AppCompatActivity() {
    private lateinit var pubkyManager: PubkyManager
    
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        pubkyManager = PubkyManager(this)
        
        lifecycleScope.launch {
            try {
                // Generate new account
                val secretKey = pubkyManager.generateNewAccount()
                
                // Sign up with homeserver
                val homeserver = "pubky://8pinxxgqs41n4aididenw5apqp1urfmzdztr8jt4abrkdn435ewo"
                
                // For servers requiring signup tokens
                // val adminPassword = "your-admin-password"
                // val signupToken = pubkyManager.getSignupToken(homeserver, adminPassword)
                // val publicKey = pubkyManager.signUp(secretKey, homeserver, signupToken)
                
                // For servers without token requirements
                val publicKey = pubkyManager.signUp(secretKey, homeserver)
                
                // Publish content
                val content = "Hello, Pubky!"
                val recordName = "example.com"
                val publishResult = pubkyManager.publishContent(
                    recordName = recordName,
                    content = content,
                    secretKey = secretKey
                )
                
                Log.d("Pubky", "Published with public key: $publishResult")
                
                // Get homeserver for a public key
                val foundHomeserver = pubkyManager.getHomeserver(publishResult)
                Log.d("Pubky", "Homeserver for this key: $foundHomeserver")
            } catch (e: Exception) {
                Log.e("Pubky", "Error: ${e.message}")
            }
        }
    }
}
```

## Advanced Features

### Working with HTTPS Records

```swift
// iOS
func publishHttps(recordName: String, target: String, secretKey: String) async throws -> String {
    let result = try publishHttps(recordName: recordName, target: target, secretKey: secretKey)
    if result[0] == "true" {
        throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
    }
    return result[1]
}
```

```kotlin
// Android
suspend fun publishHttps(recordName: String, target: String, secretKey: String): String {
    val result = publishHttps(recordName, target, secretKey)
    if (result[0] == "true") {
        throw Exception(result[1])
    }
    return result[1]
}
```

### User Authentication with Signup Tokens

For servers that require authentication control:

```swift
// iOS
// 1. Admin generates a signup token
func getServerSignupToken(homeserverPubky: String, adminPassword: String) async throws -> String {
    let result = try getSignupToken(homeserverPubky: homeserverPubky, adminPassword: adminPassword)
    if result[0] == "true" {
        throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
    }
    return result[1]
}

// 2. User signs up with the token
func signUpWithToken(secretKey: String, homeserver: String, token: String) async throws -> String {
    let result = try signUp(secretKey: secretKey, homeserver: homeserver, signupToken: token)
    if result[0] == "true" {
        throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
    }
    return result[1]
}
```

```kotlin
// Android
// 1. Admin generates a signup token
suspend fun getServerSignupToken(homeserverPubky: String, adminPassword: String): String {
    val result = getSignupToken(homeserverPubky, adminPassword)
    if (result[0] == "true") {
        throw Exception(result[1])
    }
    return result[1]
}

// 2. User signs up with the token
suspend fun signUpWithToken(secretKey: String, homeserver: String, token: String): String {
    val result = signUp(secretKey, homeserver, token)
    if (result[0] == "true") {
        throw Exception(result[1])
    }
    return result[1]
}
```

### Getting and Using Homeserver Information

You can retrieve the homeserver information for a Pubky:

```swift
// iOS
func findHomeserver(pubkyKey: String) async throws -> String {
    let result = try getHomeserver(pubky: pubkyKey)
    if result[0] == "true" {
        throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
    }
    return result[1]
}

// Usage example
func checkAndReconnect(pubkyKey: String) async {
    do {
        let homeserver = try await findHomeserver(pubkyKey: pubkyKey)
        print("Found homeserver: \(homeserver)")
    } catch {
        print("Failed to find homeserver: \(error.localizedDescription)")
    }
}
```

```kotlin
// Android
suspend fun findHomeserver(pubkyKey: String): String {
    val result = getHomeserver(pubkyKey)
    if (result[0] == "true") {
        throw Exception(result[1])
    }
    return result[1]
}

// Usage example
suspend fun checkAndReconnect(pubkyKey: String) {
    try {
        val homeserver = findHomeserver(pubkyKey)
        Log.d("Pubky", "Found homeserver: $homeserver")
    } catch (e: Exception) {
        Log.e("Pubky", "Failed to find homeserver: ${e.message}")
    }
}
```

### Recovery File Management
```swift
// iOS
func createRecoveryFile(secretKey: String, passphrase: String) throws -> String {
    let result = try createRecoveryFile(secretKey: secretKey, passphrase: passphrase)
    if result[0] == "true" {
        throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
    }
    return result[1]
}
```

```kotlin
// Android
fun createRecoveryFile(secretKey: String, passphrase: String): String {
    val result = createRecoveryFile(secretKey, passphrase)
    if (result[0] == "true") {
        throw Exception(result[1])
    }
    return result[1]
}
```

## Error Handling

String-vector methods return `["false", data]` on success and `["true", message]`
on failure. Typed methods such as `grant_delegation_support` throw a
`PubkyCoreError` on failure.

## Network Configuration

You can switch between default and testnet. Pass `true` for testnet and `false`
for the default network. A failed switch keeps the current client and returns
the reason:
```swift
// iOS
func useTestnet(_ enabled: Bool) throws {
    let result = switchNetwork(useTestnet: enabled)
    if result[0] == "true" {
        throw NSError(domain: "PubkyError", code: -1, userInfo: [NSLocalizedDescriptionKey: result[1]])
    }
}
```

```kotlin
// Android
fun useTestnet(enabled: Boolean) {
    val result = switchNetwork(enabled)
    if (result[0] == "true") {
        throw Exception(result[1])
    }
}
```
