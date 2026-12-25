//! Whether the identity's Dispatch lost its account (Dispatch spec 6.5 and 12.6, signer host guide
//! 2.9). An outage is no loss, however long it lasts: only an answer that the Dispatch signed for
//! this question counts.

use pubky_dispatch_client::client::answers::AppsAnswer;
use pubky_dispatch_client::{ClientError, Credentials, DispatchClient};
use pubky_dispatch_core::http::{ErrorCode, NoticeReason, RecoveryNotice};
use pubky_dispatch_core::keys::IdentityKey;
use pubky_dispatch_core::records::{IdentityDoc, SignerBackup, IDENTITY_PATH, SIGNER_BACKUP_PATH};

use super::*;

/// What became of the account that the newest copy of `identity.json` names.
pub(super) enum Loss {
    /// It is gone for good, so it only goes on at a later generation. `origin` is its Dispatch, and
    /// the install `signer` signed for it.
    ForGood { origin: String, signer: [u8; 16] },
    /// The operator of its Dispatch may still bring it back.
    ForNow,
}

/// Whether `error` is the Dispatch's word that it lost the account for good.
pub(super) fn lost_for_good(error: &ClientError) -> bool {
    match error {
        ClientError::Dispatch {
            code: ErrorCode::RecoveryRequired,
            current,
            ..
        } => RecoveryNotice::from_current(current).is_ok_and(|notice| notice.permanent),
        error => error.is_not_hosted(),
    }
}

/// Whether `signer` started the account again and its Dispatch hasn't taken that yet.
pub(super) fn is_starting(signer: &Signer) -> bool {
    matches!(signer.status(), SignerStatus::Recovering { .. })
}

/// The refusal code when the start that `signer` has under way stopped with `error` and can't go
/// on, or `None` when the next call goes on with it.
///
/// A start is made for the account as the Dispatch had it then (Dispatch account binding 3), and
/// the signer keeps to it. Why the Dispatch doesn't take it any more is what became of the account
/// since, and its answer to the start doesn't tell that: after five minutes it only says that the
/// start expired.
pub(super) async fn start_refused(
    signer: &Signer,
    env: &SignerEnv,
    keypair: &Keypair,
    error: &SignerError,
) -> Option<&'static str> {
    let SignerError::Dispatch(error) = error else {
        return None;
    };
    let refused = match error {
        ClientError::Dispatch { code, .. } => matches!(
            code,
            ErrorCode::Conflict | ErrorCode::NotFound | ErrorCode::RecoveryRequired
        ),
        // Its key may have changed.
        ClientError::BadServiceSignature { status } => *status < 500,
        _ => false,
    };
    if !refused || !is_starting(signer) {
        return None;
    }
    match loss(Some(signer), env, keypair).await {
        // Another install started it before.
        Ok(None) => Some(REFUSED_OTHER_SIGNER),
        Ok(Some(Loss::ForGood { .. })) => Some(REFUSED_ACCOUNT_LOST),
        Ok(Some(Loss::ForNow)) | Err(_) => None,
    }
}

/// Ask the Dispatch about the account. `None` when it isn't lost, or was never set up. `here` is
/// this install's signer, if its records can be used.
pub(super) async fn loss(
    here: Option<&Signer>,
    env: &SignerEnv,
    keypair: &Keypair,
) -> Result<Option<Loss>, SignerError> {
    let key = || IdentityKey::from_secret(keypair.secret());
    let identity = key().public();
    let published: Option<SignedDoc> = read(&env.homeserver, IDENTITY_PATH).await?;
    let published = published.and_then(|doc| IdentityDoc::verify(&doc, &identity).ok());
    let backup: Option<SignerBackup> = read(&env.homeserver, SIGNER_BACKUP_PATH).await?;
    let backup = backup.and_then(|backup| backup.open(&key()).ok());
    let backup = backup.map(|records| records.identity_doc().clone());
    let own = here.map(Signer::identity_doc).transpose()?.flatten();
    // The Dispatch took the version that is published, and the signer's newest one if this install
    // signed it. The backup is written before that, and a restore makes the backup's version, of
    // another install, the signer's newest.
    let signed_here = own.as_ref().filter(|doc| {
        let signer = doc.body().signer;
        here.is_some_and(|here| here.install_id() == signer)
    });
    let delivered = published.iter().chain(signed_here).map(place).max();
    // Of two at the same place, the published one counts.
    let copies: Vec<IdentityDoc> = [backup, own, published].into_iter().flatten().collect();
    let Some(newest) = copies.iter().max_by_key(|doc| place(doc)) else {
        return Ok(None);
    };
    let origin = &newest.inbox().url;
    let lost = Loss::ForGood {
        origin: origin.clone(),
        signer: newest.body().signer,
    };

    let client = |service_key| {
        let key = Arc::new(key());
        let credentials = Credentials::Signer { identity, key };
        let (transport, clock) = (env.transport.clone(), env.clock.clone());
        DispatchClient::new(origin, identity, credentials, service_key, transport, clock)
    };
    let account = client(None)?.observe_account().await?;
    let Some(created) = account.body().created else {
        return Ok(Some(lost));
    };
    let mut answer = apps(client(Some(account.body().service_key)), created).await;
    // An account that hasn't followed a change of the service's key still answers with the one from
    // before (Dispatch spec 12.5).
    for copy in copies.iter().filter(|copy| copy.inbox().url == *origin) {
        if matches!(answer, Err(ClientError::BadServiceSignature { .. })) {
            answer = apps(client(Some(copy.inbox().service_key)), created).await;
        }
    }
    let gone = match answer {
        // It went back to a version from before the newest one that it took.
        Ok(AppsAnswer {
            identity: Some(served),
            ..
        }) => {
            let served = IdentityDoc::verify(&served, &identity);
            Some(place(&served.map_err(SignerError::InvalidData)?)) < delivered
        }
        // It waits for a version, which is no loss while the first one is under way.
        Ok(_)
        | Err(ClientError::Dispatch {
            code: ErrorCode::Staged,
            ..
        }) => delivered.is_some() || newest.version() > 1,
        Err(ClientError::Dispatch {
            code: ErrorCode::RecoveryRequired,
            current,
            ..
        }) => {
            let known = delivered.map_or(0, |(generation, _)| generation);
            let gone = RecoveryNotice::from_current(&current).is_ok_and(|notice| {
                let is_current =
                    notice.generation >= known || notice.reason == NoticeReason::MarkLost;
                notice.permanent && is_current
            });
            return Ok(Some(if gone { lost } else { Loss::ForNow }));
        }
        Err(error) if error.is_not_hosted() => true,
        Err(error) => return Err(error.into()),
    };
    Ok(gone.then_some(lost))
}

/// What the Dispatch says of the account that was created at `created`.
async fn apps(
    client: Result<DispatchClient, ClientError>,
    created: u64,
) -> Result<AppsAnswer, ClientError> {
    client?.with_account_created(created)?.apps().await
}

/// The generation and version of `doc`.
fn place(doc: &IdentityDoc) -> (u64, u64) {
    (doc.generation(), doc.version())
}

/// The file at `path`, if it reads.
async fn read<T: serde::de::DeserializeOwned>(
    home: &Arc<dyn Homeserver>,
    path: &str,
) -> Result<Option<T>, SignerError> {
    let file = home.get(path).await.map_err(SignerError::Homeserver)?;
    Ok(file.and_then(|file| serde_json::from_slice(&file).ok()))
}
