use crate::storage::restore_session;
use crate::{
    get_pubky_client, get_pubky_http_client, AccountInfo, Capability, CustomGrantProof,
    PubkyCoreError, VerifiedCustomGrantProof, TOKIO_RUNTIME,
};
use once_cell::sync::Lazy;
use pubky::custom_pop::{verify_custom_grant_pop, CustomPop};
use pubky::{FeatureSupport, GrantCredential, PubkySession, PublicKey, StoragePath};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::OnceCell;

fn validation_error(details: impl ToString) -> PubkyCoreError {
    PubkyCoreError::Validation {
        details: details.to_string(),
    }
}

fn capability_record(capability: &pubky::Capability) -> Capability {
    let capability = capability.to_string();
    let (path, permission) = capability
        .rsplit_once(':')
        .unwrap_or((capability.as_str(), ""));
    Capability {
        path: path.to_string(),
        permission: permission.to_string(),
    }
}

fn local_grant_session(secret: &str) -> Result<PubkySession, PubkyCoreError> {
    let credential = GrantCredential::from_shared_secret(secret)?;
    Ok(PubkySession::from_grant_credential(
        get_pubky_http_client(),
        credential,
    ))
}

/// Check whether the user's homeserver supports parent and child grants.
/// Returns `supported`, `unsupported`, or `unknown` when the check can be retried.
#[uniffi::export]
pub fn grant_delegation_support(user_public_key: String) -> Result<String, PubkyCoreError> {
    let key = PublicKey::try_from(user_public_key.as_str()).map_err(validation_error)?;
    let support =
        TOKIO_RUNTIME.block_on(async { get_pubky_client().grant_delegation_support(&key).await });
    let status = match support {
        FeatureSupport::Supported => "supported",
        FeatureSupport::Unsupported => "unsupported",
        FeatureSupport::Unknown => "unknown",
    };
    Ok(status.to_owned())
}

/// Create an application-defined proof using a Grant session's proof-of-possession key.
/// This operation is local and does not contact the homeserver.
#[uniffi::export]
pub fn create_custom_grant_proof(
    session_secret: String,
    data_json: String,
) -> Result<CustomGrantProof, PubkyCoreError> {
    let data = serde_json::from_str(&data_json).map_err(validation_error)?;
    let session = local_grant_session(&session_secret)?;
    let grant = session.as_grant().ok_or_else(|| PubkyCoreError::State {
        details: "Session is not grant-backed".to_string(),
    })?;

    TOKIO_RUNTIME.block_on(async {
        let proof = grant.create_custom_pop(data).await.map_err(|error| {
            PubkyCoreError::Authentication {
                expired: matches!(error, pubky::custom_pop::CustomPopError::GrantExpired),
                details: error.to_string(),
            }
        })?;
        Ok(CustomGrantProof {
            grant: proof.grant,
            proof: proof.pop,
        })
    })
}

/// Verify a custom Grant proof without contacting a homeserver.
/// The caller remains responsible for application-level freshness and replay checks.
#[uniffi::export]
pub fn verify_custom_grant_proof(
    proof: CustomGrantProof,
    clock_skew_seconds: u64,
) -> Result<VerifiedCustomGrantProof, PubkyCoreError> {
    let proof = CustomPop {
        grant: proof.grant,
        pop: proof.proof,
    };
    let verified = verify_custom_grant_pop(&proof, Duration::from_secs(clock_skew_seconds))
        .map_err(validation_error)?;
    let claims = verified.grant_claims();

    Ok(VerifiedCustomGrantProof {
        identity: verified.identity().z32(),
        client_id: claims.client_id.to_string(),
        client_public_key: claims.cnf.z32(),
        grant_id: claims.jti.to_string(),
        capabilities: claims.caps.iter().map(capability_record).collect(),
        grant_issued_at: claims.iat,
        grant_expires_at: claims.exp,
        proof_issued_at: verified.iat(),
        nonce: verified.nonce().to_string(),
        data_json: serde_json::to_string(verified.data())?,
    })
}

/// Return the approved encryption-key scopes stored in a Grant credential.
/// `None` identifies a legacy bare Grant; an empty vector is a signed approval with no keys.
#[uniffi::export]
pub fn grant_encryption_key_scopes(
    session_secret: String,
) -> Result<Option<Vec<String>>, PubkyCoreError> {
    Ok(GrantCredential::restore_encryption_keys(&session_secret)?
        .map(|(_, keys)| keys.scopes().map(ToString::to_string).collect()))
}

/// Derive a 32-byte content key for a file covered by an approved encryption-key scope.
/// `None` identifies a legacy bare Grant that has no signed approval.
#[uniffi::export]
pub fn derive_grant_encryption_key(
    session_secret: String,
    path: String,
) -> Result<Option<Vec<u8>>, PubkyCoreError> {
    let path = StoragePath::new(&path).map_err(validation_error)?;
    let Some((_, keys)) = GrantCredential::restore_encryption_keys(&session_secret)? else {
        return Ok(None);
    };
    let key = keys.derive_for_path(&path).map_err(validation_error)?;
    Ok(Some(key.to_vec()))
}

/// Prefix shared by every exported Grant session secret. The SDK routes secrets
/// with this prefix to Grant restore and all others to cookie restore
/// (`GrantCredential::is_secret_token`, which is crate-private).
const GRANT_SECRET_PREFIX: &str = "pubky-grant-credential-";

/// Sessions restored for `session_account`, shared by calls for the same secret
/// that overlap. Restoring mints a new bearer that replaces the previous one on
/// the homeserver, so two independently restored sessions can invalidate each
/// other. A shared session serializes its refreshes instead. An entry is
/// removed when its last call returns, so no secret outlives its calls.
static ACCOUNT_SESSIONS: Lazy<Mutex<HashMap<String, Arc<OnceCell<PubkySession>>>>> =
    Lazy::new(Default::default);

/// One call's hold on a shared account session.
struct AccountSessionLease<'a> {
    secret: &'a str,
    cell: Option<Arc<OnceCell<PubkySession>>>,
}

impl<'a> AccountSessionLease<'a> {
    fn acquire(secret: &'a str) -> Self {
        let mut sessions = ACCOUNT_SESSIONS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let cell = sessions.entry(secret.to_owned()).or_default().clone();
        Self {
            secret,
            cell: Some(cell),
        }
    }

    async fn session(&self) -> Result<&PubkySession, PubkyCoreError> {
        let cell = self
            .cell
            .as_ref()
            .expect("lease holds its session until dropped");
        // Overlapping calls wait for one restore. If it fails, the next waiting
        // call restores again.
        cell.get_or_try_init(|| restore_session(self.secret)).await
    }
}

impl Drop for AccountSessionLease<'_> {
    fn drop(&mut self) {
        let mut sessions = ACCOUNT_SESSIONS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Release this hold under the lock, so the last call always sees only
        // the map's own reference and removes the entry.
        drop(self.cell.take());
        if sessions
            .get(self.secret)
            .is_some_and(|cell| Arc::strong_count(cell) == 1)
        {
            sessions.remove(self.secret);
        }
    }
}

/// Fetch the account behind a Grant session: storage used, whether it is
/// disabled, and the quota that applies.
///
/// The session needs read permission on the root scope (`/:r`, `/:rw`, ...);
/// the homeserver answers path-scoped sessions with `403`. Cookie sessions fail
/// with `Validation` before any network request, because the homeserver only
/// serves this to Grant sessions. Overlapping calls with the same secret share
/// one restored session.
#[uniffi::export]
pub fn session_account(session_secret: String) -> Result<AccountInfo, PubkyCoreError> {
    if !session_secret.starts_with(GRANT_SECRET_PREFIX) {
        return Err(validation_error(
            "Account info requires a Grant session, not a cookie session",
        ));
    }
    TOKIO_RUNTIME.block_on(async {
        let lease = AccountSessionLease::acquire(&session_secret);
        let session = lease.session().await?;
        let grant = session.as_grant().ok_or_else(|| {
            validation_error("Account info requires a Grant session, not a cookie session")
        })?;
        Ok(grant.account().await?.into())
    })
}

/// Return the confidential signed approval embedded in a V2 Grant credential.
#[uniffi::export]
pub fn grant_signed_approval(session_secret: String) -> Result<Option<String>, PubkyCoreError> {
    let credential = GrantCredential::from_shared_secret(&session_secret)?;
    Ok(credential.signed_approval().map(ToString::to_string))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_grant_account_secrets_before_network_work() {
        // A cookie session secret is `<pubky>:<cookie>`; neither input below
        // reaches the network, and neither leaves a shared session behind.
        for secret in [
            "o1gg96ewuojmopcjbz8895478wdtxtzzuxnfjjz8o8e77csa1ngo:c29tZS1jb29raWU",
            "not-a-session-secret",
        ] {
            let error = session_account(secret.into()).expect_err("non-Grant secret must fail");
            assert!(
                matches!(error, PubkyCoreError::Validation { ref details } if details.contains("cookie")),
                "{error:?}"
            );
            assert!(!ACCOUNT_SESSIONS.lock().unwrap().contains_key(secret));
        }
    }

    #[test]
    fn overlapping_account_calls_share_one_session_until_the_last_returns() {
        let secret = "pubky-grant-credential-v1:lease-test";
        let first = AccountSessionLease::acquire(secret);
        let second = AccountSessionLease::acquire(secret);
        assert!(Arc::ptr_eq(
            first.cell.as_ref().unwrap(),
            second.cell.as_ref().unwrap()
        ));
        let other = AccountSessionLease::acquire("pubky-grant-credential-v1:other-test");
        assert!(!Arc::ptr_eq(
            first.cell.as_ref().unwrap(),
            other.cell.as_ref().unwrap()
        ));

        drop(first);
        assert!(ACCOUNT_SESSIONS.lock().unwrap().contains_key(secret));
        drop(second);
        assert!(!ACCOUNT_SESSIONS.lock().unwrap().contains_key(secret));
        drop(other);
        assert!(!ACCOUNT_SESSIONS
            .lock()
            .unwrap()
            .contains_key("pubky-grant-credential-v1:other-test"));
    }

    #[test]
    fn rejects_non_json_custom_proof_data_before_using_credentials() {
        let error = create_custom_grant_proof("not-a-credential".into(), "not-json".into())
            .expect_err("invalid JSON must fail");
        assert!(matches!(error, PubkyCoreError::Validation { .. }));
    }
}
