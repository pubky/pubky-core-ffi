# Pubky binding parity

This project binds Pubky's high-level client capabilities rather than exposing
Rust implementation types such as `RequestBuilder`, generic serde helpers, or
builder closures. Generated Swift, Kotlin, and Python APIs are produced from
the same UniFFI surface.

| Pubky capability | FFI surface |
| --- | --- |
| Shared native sessions | `open_session`, `NativeSession`, `forget_session` |
| Independent approval attempts | `begin_auth_flow`, `resume_auth_flow`, `NativeAuthFlow` |
| Cancellable file transfers | `NativeSession.upload_file`, `NativeSession.download_file`, `public_download_file` |
| Per-call byte limits | `NativeSession.get_bytes`, `public_get_bytes_limited` |
| PKARR discovery | `configure_client_discovery`, `DiscoveryConfig` |
| Mainnet/testnet and HTTP configuration | `configure_client`, `switch_network` |
| Android certificate verifier initialization | `RustlsInit.ensure` (`bindings/android/RustlsInit.kt`) |
| Public byte reads | `public_get_bytes` |
| Public existence and metadata | `public_exists`, `public_stats` |
| Public pagination | `public_list`, `StorageListOptions`, `StorageListPage` |
| Authenticated public/private byte reads | `session_get_bytes` |
| Authenticated existence and metadata | `session_exists`, `session_stats` |
| Authenticated pagination | `session_list` |
| Authenticated binary writes/deletes | `session_put_bytes`, `session_delete` |
| Grant signin/signup flow | `start_grant_auth_flow_with_config` |
| Grant flow persistence | `save_grant_auth_flow`, `restore_grant_auth_flow` |
| Blocking/non-blocking Grant completion | `await_grant_auth_flow`, `poll_grant_auth_flow` |
| Grant flow cancellation | `cancel_grant_auth_flow` |
| Signed/HPKE grant approvals | `GrantApprovalMode`, `GrantAuthFlowConfig.approval_format` |
| User-selected auth approval | `auth_with_capabilities` |
| Parent request inspection | `parse_auth_url`, `parse_deep_link` (`kind: "parent_grant"`) |
| Homeserver support for parent and child grants | `grant_delegation_support` |
| Parent approval with separate storage and encryption consent | `auth_with_capabilities` |
| Parent and child grouping | `list_grants` (`kind`, `parent_id`) |
| Child removal and cascading parent removal | `revoke_grant` |
| Scoped encryption-key recovery | `grant_encryption_key_scopes`, `derive_grant_encryption_key`, `grant_signed_approval` |
| Custom Grant proofs | `create_custom_grant_proof`, `verify_custom_grant_proof` |
| Blocking direct signin | `sign_in_grant_blocking` |
| Historical/live event streams | `start_event_stream`, `stop_event_stream`, `stop_all_event_streams` |
| Private event streams | `EventStreamConfig.session_secret` |
| WebDAV locks | `session_lock`, `PubkyStorageLock` methods |
| Account usage and quota (`GET /account`) | `session_account`, `AccountInfo` |
| Typed failures | `PubkyCoreError` |
| Request failure categories (`RequestError::kind`) | `PubkyCoreError::Transport { kind }`, `TransportErrorKind` |
| Server `Retry-After` (`RequestError::retry_after`) | `PubkyCoreError::Server { retry_after_secs }` |
| Grant credential refresh failures | `PubkyCoreError::CredentialRefresh { status }` |
| Response byte limits | `PubkyCoreError::Oversized { limit, details }` |

Existing string-vector APIs return `[error, data]`. For the cookie APIs removed
in SDK 0.20, see [String Contracts](README.md#string-contracts).

## Intentionally internal Rust primitives

The following are implementation mechanisms rather than missing mobile client
capabilities:

- `reqwest::RequestBuilder`, `Response`, and generic request bodies
- Generic `get_json<T>` / `put_json<T>` (mobile callers encode and decode their
  own bytes or JSON)
- PKARR builder closures (network selection remains exposed)
- Raw encrypted relay channel actors used underneath authentication flows
- Delegated browser proof-of-possession callbacks; the mobile bindings expose
  local-key Grant flows
- Filesystem-path session and recovery helpers; mobile apps persist returned
  secrets and recovery bytes in platform-managed storage
