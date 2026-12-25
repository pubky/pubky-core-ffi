//! Whether the identity's Dispatch lost its account (Dispatch spec 6.5 and 12.6, signer host guide
//! 2.9). An outage is no loss, however long it lasts: only an answer that the Dispatch signed for
//! this question counts.

use pubky_dispatch_client::client::answers::AppsAnswer;
use pubky_dispatch_client::{ClientError, Credentials, DispatchClient};
use pubky_dispatch_core::http::{ErrorCode, NoticeReason, RecoveryNotice};
use pubky_dispatch_core::keys::IdentityKey;
use pubky_dispatch_core::records::{IdentityDoc, SignerBackup, IDENTITY_PATH, SIGNER_BACKUP_PATH};

use super::*;

/// The identity's account, as its Dispatch and the signed copies of `identity.json` have it.
pub(super) struct Account {
    /// The Dispatch that the newest copy names.
    pub(super) origin: String,
    /// The install that signed the version served, or the newest one of a lost account.
    pub(super) signer: [u8; 16],
    /// The generation of the newest version.
    pub(super) generation: u64,
    /// The generation of the version served, if any is.
    served: Option<u64>,
    pub(super) lost: Option<Loss>,
}

/// How the Dispatch lost an account.
pub(super) enum Loss {
    /// For good, so it only goes on at a later generation.
    ForGood,
    /// The operator of its Dispatch may still bring it back.
    ForNow,
}

impl Account {
    /// Whether the Dispatch has the account from before the start that `signer` has under way, and
    /// nothing later was signed: its operator brought that one back.
    pub(super) fn is_back(&self, signer: &Signer) -> Result<bool, SignerError> {
        let before = signer.identity_doc()?.map(|doc| doc.generation());
        let is_newest = self.served == Some(self.generation);
        Ok(is_starting(signer) && is_newest && self.served == before)
    }

    /// Whether the Dispatch has the account from before a start that was signed since. It takes no
    /// other start then: one goes on from the generation served, and that one is used.
    pub(super) fn is_before_start(&self) -> bool {
        self.served.is_some_and(|served| served < self.generation)
    }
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

/// Whether the Dispatch refused the start that `signer` has under way with `error`, so that the
/// start can't go on.
///
/// A start is made for the account as the Dispatch had it then (Dispatch account binding 3), and
/// the signer keeps to it. Why the Dispatch doesn't take it any more is what became of the account
/// since, and its answer to the start doesn't tell that: after five minutes it only says that the
/// start expired.
fn is_start_refused(signer: &Signer, error: &SignerError) -> bool {
    let SignerError::Dispatch(error) = error else {
        return false;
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
    refused && is_starting(signer)
}

/// The refusal code when the start that `signer` has under way stopped with `error` and can't go
/// on, or `None` when the next call goes on with it.
pub(super) async fn start_refused(
    signer: &Signer,
    env: &SignerEnv,
    keypair: &Keypair,
    error: &SignerError,
) -> Option<&'static str> {
    if !is_start_refused(signer, error) {
        return None;
    }
    let Ok(account) = account(Some(signer), env, keypair).await else {
        return None;
    };
    match account {
        Some(account) => match account.lost {
            Some(Loss::ForGood) => Some(REFUSED_ACCOUNT_LOST),
            Some(Loss::ForNow) => None,
            // Not even one made for the account as it is now is taken ([`start_over`]).
            None if account.signer == signer.install_id() => Some(REFUSED_RESTORE),
            // It started the account before, or signs for the one that is back.
            None => Some(REFUSED_OTHER_SIGNER),
        },
        None => Some(REFUSED_OTHER_SIGNER),
    }
}

/// Whether the start that `signer` has under way stopped with `error` because the operator of the
/// Dispatch brought back the account from before, for which this install signed.
pub(super) async fn starts_over(
    signer: &Signer,
    env: &SignerEnv,
    keypair: &Keypair,
    error: &SignerError,
) -> bool {
    if !is_start_refused(signer, error) {
        return false;
    }
    let account = account(Some(signer), env, keypair).await;
    account.ok().flatten().is_some_and(|account| {
        account.signer == signer.install_id() && account.is_back(signer).unwrap_or(false)
    })
}

/// Make the start that `signer` has under way for the account as its Dispatch has it now. The
/// signer has no way to give a start up, and nothing of this one was signed: the account goes on
/// one generation later, as it would have. It never displaces an install that signed since.
pub(super) async fn start_over(signer: &mut Signer, origin: &str) -> Result<(), SignerError> {
    // The user confirmed the start, and the Dispatch shows which install signs.
    let confirmed = UserConfirmed::shown_and_confirmed();
    let started = signer.declare_provider_loss_confirming_records(origin, confirmed);
    started.await?;
    // The account that is back still has the apps that the start left out.
    if signer.status() == SignerStatus::Signing {
        signer.complete_removals().await?;
    }
    Ok(())
}

/// Ask the Dispatch about the account. `None` when it was never set up. `here` is this install's
/// signer, if its records can be used.
pub(super) async fn account(
    here: Option<&Signer>,
    env: &SignerEnv,
    keypair: &Keypair,
) -> Result<Option<Account>, SignerError> {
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
    let mut account = Account {
        origin: origin.clone(),
        signer: newest.body().signer,
        generation: newest.generation(),
        served: None,
        lost: Some(Loss::ForGood),
    };

    let client = |service_key| {
        let key = Arc::new(key());
        let credentials = Credentials::Signer { identity, key };
        let (transport, clock) = (env.transport.clone(), env.clock.clone());
        DispatchClient::new(origin, identity, credentials, service_key, transport, clock)
    };
    let observed = client(None)?.observe_account().await?;
    let Some(created) = observed.body().created else {
        return Ok(Some(account));
    };
    let mut answer = apps(client(Some(observed.body().service_key)), created).await;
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
            let served = served.map_err(SignerError::InvalidData)?;
            account.served = Some(served.generation());
            let went_back = Some(place(&served)) < delivered;
            if !went_back {
                account.signer = served.body().signer;
            }
            went_back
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
            if !gone {
                account.lost = Some(Loss::ForNow);
            }
            return Ok(Some(account));
        }
        Err(error) if error.is_not_hosted() => true,
        Err(error) => return Err(error.into()),
    };
    if !gone {
        account.lost = None;
    }
    Ok(Some(account))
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
