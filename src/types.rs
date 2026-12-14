use serde::Serialize;

/// Configuration used when rebuilding the process-wide Pubky client.
///
/// All timeout values are milliseconds. `None` preserves Pubky's default for
/// that setting. Reconfiguration affects subsequently created sessions and
/// requests; sessions already restored by a call are not retained globally.
#[derive(Clone, Debug, Default, uniffi::Record)]
pub struct PubkyClientConfig {
    pub use_testnet: bool,
    pub testnet_host: Option<String>,
    pub request_timeout_ms: Option<u64>,
    pub read_timeout_ms: Option<u64>,
    pub pool_max_idle_per_host: Option<u64>,
    pub max_error_body_bytes: Option<u64>,
    pub user_agent_extra: Option<String>,
}

#[derive(Clone, Debug, Default, uniffi::Record)]
pub struct StorageListOptions {
    pub reverse: bool,
    pub shallow: bool,
    pub limit: Option<u16>,
    pub cursor: Option<String>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct StorageListPage {
    pub entries: Vec<String>,
    /// Pass this value as `cursor` to retrieve the next page.
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct StorageResourceStats {
    pub content_length: Option<u64>,
    pub content_type: Option<String>,
    /// Milliseconds since the Unix epoch.
    pub last_modified_ms: Option<u64>,
    pub etag: Option<String>,
}

/// Complete configuration for a local Grant authentication flow.
#[derive(Clone, Debug, Default, uniffi::Record)]
pub struct GrantAuthFlowConfig {
    pub capabilities: String,
    pub client_id: String,
    /// Presence selects a signup flow; absence selects signin.
    pub homeserver: Option<String>,
    pub signup_token: Option<String>,
    pub relay: Option<String>,
    /// Exactly 32 bytes. A random relay secret is used when omitted.
    pub client_secret: Option<Vec<u8>>,
    /// Exactly 32 bytes. A random proof-of-possession key is used when omitted.
    pub client_key_secret: Option<Vec<u8>>,
    /// Approval payload format. Omitted keeps the legacy bare-grant flow.
    pub approval_format: Option<GrantApprovalMode>,
    pub x_source: Option<String>,
    pub x_success: Option<String>,
    pub x_error: Option<String>,
    pub x_cancel: Option<String>,
}

/// Sensitive, temporary state for resuming a pending local Grant flow.
#[derive(Clone, Debug, uniffi::Record)]
pub struct GrantAuthFlowStateRecord {
    pub authorization_url: String,
    pub client_key_secret: Vec<u8>,
    /// Temporary HPKE recipient secret used by signed approval flows.
    pub approval_key_secret: Option<Vec<u8>>,
}

/// Grant approval payload format requested by an app.
#[derive(Clone, Debug, uniffi::Enum)]
pub enum GrantApprovalMode {
    BareGrant,
    SignedApprovalV1,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct EventStreamUser {
    pub public_key: String,
    pub cursor: Option<u64>,
}

#[derive(Clone, Debug, Default, uniffi::Record)]
pub struct EventStreamConfig {
    pub users: Vec<EventStreamUser>,
    pub homeserver: Option<String>,
    pub paths: Vec<String>,
    pub limit: Option<u16>,
    pub max_event_bytes: Option<u64>,
    pub live: bool,
    pub reverse: bool,
    /// Required for private `/priv/...` paths.
    pub session_secret: Option<String>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct PubkyStorageEvent {
    /// `PUT` or `DEL`.
    pub event_type: String,
    pub resource: String,
    pub cursor: u64,
    /// Blake3 hash in hexadecimal for `PUT`; absent for `DEL`.
    pub content_hash: Option<String>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct StorageLockInfo {
    pub path: String,
    pub token: String,
    pub timeout_seconds: u64,
}

/// A root-signed Grant together with a custom proof signed by its client key.
#[derive(Clone, Debug, uniffi::Record)]
pub struct CustomGrantProof {
    pub grant: String,
    pub proof: String,
}

/// Claims returned after verifying a custom Grant proof offline.
#[derive(Clone, Debug, uniffi::Record)]
pub struct VerifiedCustomGrantProof {
    pub identity: String,
    pub client_id: String,
    pub client_public_key: String,
    pub grant_id: String,
    pub capabilities: Vec<Capability>,
    pub grant_issued_at: u64,
    pub grant_expires_at: u64,
    pub proof_issued_at: u64,
    pub nonce: String,
    pub data_json: String,
}

#[derive(Clone, Debug, Serialize, uniffi::Record)]
pub struct Capability {
    pub path: String,
    pub permission: String,
}

#[derive(Debug, Serialize)]
pub struct PubkyAuthDetails {
    pub relay: String,
    pub capabilities: Vec<Capability>,
    /// Legacy relay shared secret. Signed approval links use an HPKE public key instead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Auth URL intent. Legacy URLs (`pubkyauth:///?...`) have no intent host
    /// and are treated as "signin".
    pub kind: String,
    /// Homeserver public key (bare z-base32) from the `hs` param of signup links.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub homeserver: Option<String>,
    /// Signup token from the `st` param of signup links.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signup_token: Option<String>,
    /// Grant client id from the `cid` param of grant auth links.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Grant client public key from the `cpk` param of grant auth links.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_public_key: Option<String>,
    /// Account requested by the `spk` parameter of a grant sign-in link (bare z32).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_signer: Option<String>,
    /// Grant approval format (`bare_grant` or `signed_approval_v1`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_format: Option<String>,
    /// HPKE recipient public key from signed approval links.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ephemeral_public_key: Option<String>,
    /// x-callback-url source app name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_source: Option<String>,
    /// x-callback-url success callback.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_success: Option<String>,
    /// x-callback-url error callback.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_error: Option<String>,
    /// x-callback-url cancel callback.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_cancel: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PubkyDeepLinkDetails {
    pub scheme: String,
    pub kind: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Vec<Capability>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub homeserver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signup_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_signer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_format: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ephemeral_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_success: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x_cancel: Option<String>,
}

/// A user's account as the homeserver reports it from `GET /account`.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AccountInfo {
    /// The account's public key as bare z32.
    pub pubky: String,
    /// When the user signed up, as an ISO 8601 date and time without a UTC
    /// offset, e.g. `2026-10-22T10:11:12.123456`.
    pub created_at: String,
    /// Disabled accounts can read and delete but not write.
    pub disabled: bool,
    /// Bytes of storage currently used.
    pub used_bytes: u64,
    pub quota: AccountQuota,
}

/// A user's quota, as it applies and as it was customised for them.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AccountQuota {
    /// Per-user overrides merged with the homeserver defaults. `storage_quota_mb`,
    /// `rate_read` and `rate_write` are always present. A burst is the user's
    /// burst, or else the homeserver's default burst while the matching rate
    /// also uses the homeserver default. `allowed_write_paths` appears only when
    /// set for the user.
    pub effective: QuotaLimits,
    /// Only the per-user overrides. An absent limit uses the homeserver default.
    /// A burst here means one was set for the user.
    pub overrides: QuotaLimits,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct QuotaLimits {
    pub storage_quota_mb: Option<StorageQuotaLimit>,
    /// Read bandwidth limit, e.g. `100mb/m`.
    pub rate_read: Option<RateQuotaLimit>,
    /// Write bandwidth limit, e.g. `50mb/s`.
    pub rate_write: Option<RateQuotaLimit>,
    /// Read burst allowance, in the rate's unit. In `overrides`, present only
    /// when set for the user. In `effective`, the user's burst, or else the
    /// homeserver's default burst while `rate_read` uses the homeserver default.
    /// When absent from `effective`, the homeserver still applies its default
    /// burst if it has one, even to a per-user rate; otherwise the burst equals
    /// the rate.
    pub rate_read_burst: Option<u32>,
    /// Write burst allowance, in the rate's unit, reported as for
    /// `rate_read_burst` with `rate_write`.
    pub rate_write_burst: Option<u32>,
    /// Path prefixes the user may write to. Absent means unrestricted; an empty
    /// list means read-only.
    pub allowed_write_paths: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum StorageQuotaLimit {
    Unlimited,
    Megabytes { value: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RateQuotaLimit {
    Unlimited,
    Rate { value: String },
}

impl From<pubky::AccountInfo> for AccountInfo {
    fn from(info: pubky::AccountInfo) -> Self {
        Self {
            pubky: info.pubky.z32(),
            created_at: info.created_at,
            disabled: info.disabled,
            used_bytes: info.used_bytes,
            quota: AccountQuota {
                effective: info.quota.effective.into(),
                overrides: info.quota.overrides.into(),
            },
        }
    }
}

impl From<pubky::QuotaLimits> for QuotaLimits {
    fn from(limits: pubky::QuotaLimits) -> Self {
        Self {
            storage_quota_mb: limits.storage_quota_mb.map(|limit| match limit {
                pubky::QuotaLimit::Unlimited => StorageQuotaLimit::Unlimited,
                pubky::QuotaLimit::Value(value) => StorageQuotaLimit::Megabytes { value },
            }),
            rate_read: limits.rate_read.map(rate_limit),
            rate_write: limits.rate_write.map(rate_limit),
            rate_read_burst: limits.rate_read_burst,
            rate_write_burst: limits.rate_write_burst,
            allowed_write_paths: limits
                .allowed_write_paths
                .map(|paths| paths.iter().map(ToString::to_string).collect()),
        }
    }
}

fn rate_limit(limit: pubky::QuotaLimit<String>) -> RateQuotaLimit {
    match limit {
        pubky::QuotaLimit::Unlimited => RateQuotaLimit::Unlimited,
        pubky::QuotaLimit::Value(value) => RateQuotaLimit::Rate { value },
    }
}

#[cfg(test)]
mod account_tests {
    use super::*;

    #[test]
    fn converts_account_info() {
        let pubky = "o1gg96ewuojmopcjbz8895478wdtxtzzuxnfjjz8o8e77csa1ngo";
        let info: pubky::AccountInfo = serde_json::from_value(serde_json::json!({
            "pubky": pubky,
            "created_at": "2026-10-22T11:03:41.120394",
            "disabled": false,
            "used_bytes": 134217728,
            "quota": {
                "effective": {
                    "storage_quota_mb": 500,
                    "rate_read": "100mb/m",
                    "rate_write": "unlimited",
                    "rate_read_burst": 50,
                    "allowed_write_paths": ["/pub/tokens/"]
                },
                "overrides": { "storage_quota_mb": "unlimited" }
            }
        }))
        .unwrap();

        let account = AccountInfo::from(info);
        assert_eq!(account.pubky, pubky);
        assert_eq!(account.used_bytes, 134_217_728);
        assert_eq!(
            account.quota.effective,
            QuotaLimits {
                storage_quota_mb: Some(StorageQuotaLimit::Megabytes { value: 500 }),
                rate_read: Some(RateQuotaLimit::Rate {
                    value: "100mb/m".into()
                }),
                rate_write: Some(RateQuotaLimit::Unlimited),
                rate_read_burst: Some(50),
                rate_write_burst: None,
                allowed_write_paths: Some(vec!["/pub/tokens/".into()]),
            }
        );
        assert_eq!(
            account.quota.overrides.storage_quota_mb,
            Some(StorageQuotaLimit::Unlimited)
        );
        assert_eq!(account.quota.overrides.rate_read, None);
    }
}
