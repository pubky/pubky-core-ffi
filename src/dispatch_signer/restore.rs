//! Making this install the identity's signer, for [`dispatch_restore`] (Dispatch account binding 3
//! and spec 12.8, signer host guide 2.1 and 2.13).

use pubky::{GrantInfo, GrantManager};
use pubky_dispatch_core::records::app_record_path;
use pubky_dispatch_signer::{
    KeyRecoveryConfirmed, KeyRecoveryStop, KeyRecoverySurvey, RestoreConfirmed,
};

use super::*;

/// Who signs for the identity after [`restore`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Signs {
    /// Nobody: the identity has no Dispatch account.
    None,
    /// Another install, as before.
    Other,
    This,
}

/// The whole of [`dispatch_restore`], with its sign-in to the Homeserver.
pub(super) async fn restore_signer(
    secret_key: String,
    store_dir: String,
    store_key: String,
    remembered: Option<String>,
) -> Result<String, PubkyCoreError> {
    let keypair = keypair(&secret_key)?;
    let store = open_store(&store_dir, &store_key)?;
    let identity = keypair.public_key().z32();
    let home = Arc::new(RootHomeserver::new(keypair.clone()));
    let mut signer = None;
    let outcome = async {
        // Read first: they say which client each app belongs to, for its later revocation.
        let session = home.session().await.map_err(SignerError::Homeserver);
        let grants = GrantManager::new(session.map_err(signer_error)?);
        let grants = grants.list().await.map_err(sdk_error);
        let grants = grants.map_err(pending_error)?;
        let env = signer_env(&store, &home)?;
        let signs = restore(&mut signer, &env, &keypair, remembered.as_deref()).await?;
        let (state, reconnect) = match (signs, &signer) {
            (Signs::This, Some(signer)) => (
                "signing",
                note_restored(&store, &identity, signer, &grants)?,
            ),
            (Signs::Other, _) => ("other", Vec::new()),
            _ => ("none", Vec::new()),
        };
        Ok(serde_json::json!({ "state": state, "reconnect": reconnect }).to_string())
    }
    .await;
    match signer {
        Some(signer) => close(signer, home, &store, &identity, outcome).await,
        None => {
            sign_out(home).await;
            outcome
        }
    }
}

/// Make the signer in `here`, or a new one put there, the identity's signer in place of the
/// install `remembered` names, or of itself. `here` stays empty as long as this store holds no
/// records.
pub(super) async fn restore(
    here: &mut Option<Signer>,
    env: &SignerEnv,
    keypair: &Keypair,
    remembered: Option<&str>,
) -> Result<Signs, PubkyCoreError> {
    *here = match Signer::open(env.clone(), keyring(keypair)?).await {
        Ok(signer) => Some(signer),
        Err(SignerError::Refused(Refusal::NotSetUp)) => None,
        Err(error) => return Err(restore_error(error)),
    };
    let mut signing = false;
    if let Some(signer) = here {
        let resumed = signer.resume().await;
        match signer.status() {
            // Its own work comes first. Whether it still is the signer, the survey says.
            SignerStatus::Signing => {
                resumed.map_err(restore_error)?;
                signing = true;
            }
            SignerStatus::ManagedBy { .. }
            | SignerStatus::FirstAccountPresent
            | SignerStatus::RecordsBehind { .. } => {}
            _ => return Err(stopped(signer, resumed.err())),
        }
    }
    let own = here.as_ref().map(Signer::install_id);
    let may_replace = |survey: &KeyRecoverySurvey| {
        own == Some(survey.signer) || remembered.is_some_and(|id| id == hex::encode(survey.signer))
    };
    match survey(here, env, keypair).await? {
        Ok(survey) if signing && own == Some(survey.signer) => return Ok(Signs::This),
        Ok(survey) if may_replace(&survey) => {}
        Ok(_) => return Ok(Signs::Other),
        Err(SignerError::Refused(Refusal::KeyRecovery(KeyRecoveryStop::NoCopy))) => {
            return Ok(Signs::None);
        }
        Err(error) => return Err(restore_error(error)),
    }
    let mut stale = false;
    loop {
        let confirmed = UserConfirmed::shown_and_confirmed();
        match carry_out(here, env, keypair, confirmed.into()).await? {
            Ok(()) => return Ok(Signs::This),
            // Another delivery may have been under way: read both once more.
            Err(SignerError::Refused(Refusal::StaleBackup)) if !stale => stale = true,
            Err(SignerError::Refused(
                Refusal::NoBackup | Refusal::UnreadableBackup | Refusal::StaleBackup,
            )) => break,
            Err(error) => return Err(restore_error(error)),
        }
    }
    // With the key alone. Any other failure than those above never gets here.
    let mut changed = false;
    loop {
        let survey = survey(here, env, keypair).await?.map_err(restore_error)?;
        if !may_replace(&survey) {
            return Ok(Signs::Other);
        }
        let confirmed = KeyRecoveryConfirmed::shown_and_confirmed(&survey, &[]);
        match carry_out(here, env, keypair, confirmed.into()).await? {
            Ok(()) => return Ok(Signs::This),
            Err(error) if !changed && survey_changed(&error) => changed = true,
            Err(error) => return Err(restore_error(error)),
        }
    }
}

/// Why the signer in this store doesn't get as far as a restore, after its resume.
fn stopped(signer: &Signer, error: Option<SignerError>) -> PubkyCoreError {
    let status = signer.status();
    let unfinished = Refusal::FlowInProgress.into();
    match stopped_for_user(signer, error.as_ref().unwrap_or(&unfinished)) {
        Some(code) => refused(code, &format!("signer: {status:?}")),
        None => match error {
            Some(error) => restore_error(error),
            None => refused(REFUSED_RESTORE, &format!("signer: {status:?}")),
        },
    }
}

fn survey_changed(error: &SignerError) -> bool {
    matches!(
        error,
        SignerError::Refused(Refusal::KeyRecovery(KeyRecoveryStop::SurveyChanged))
    )
}

/// Damaged records and a Dispatch that needs a newer signer don't pass by waiting.
pub(super) fn restore_error(error: SignerError) -> PubkyCoreError {
    match &error {
        SignerError::Records(_)
        | SignerError::StoredData(_)
        | SignerError::Refused(Refusal::KeyRecovery(KeyRecoveryStop::UnknownMembers)) => {
            refused(REFUSED_RESTORE, &format!("signer: {error}"))
        }
        _ => signer_error(error),
    }
}

/// What the identity's Dispatch, Homeserver and backup hold now.
async fn survey(
    here: &mut Option<Signer>,
    env: &SignerEnv,
    keypair: &Keypair,
) -> Result<Result<KeyRecoverySurvey, SignerError>, PubkyCoreError> {
    Ok(match here {
        Some(signer) => signer.survey_key_recovery().await,
        None => Signer::survey_key_recovery_new(env.clone(), keyring(keypair)?).await,
    })
}

async fn carry_out(
    here: &mut Option<Signer>,
    env: &SignerEnv,
    keypair: &Keypair,
    confirmed: RestoreConfirmed,
) -> Result<Result<(), SignerError>, PubkyCoreError> {
    if let Some(signer) = here {
        return Ok(signer.restore(confirmed).await.map(|_| ()));
    }
    let restored = Signer::restore_new(env.clone(), keyring(keypair)?, confirmed).await;
    Ok(restored.map(|signer| *here = Some(signer)))
}

/// Note what approvals on this device would have noted: the enrollment, and the App IDs of each
/// client. Returns the clients whose app has a grant and isn't enrolled any more.
pub(super) fn note_restored(
    store: &Arc<SqliteStore>,
    identity: &str,
    signer: &Signer,
    grants: &[GrantInfo],
) -> Result<Vec<String>, PubkyCoreError> {
    mark_enrolled(store, identity)?;
    save_origin(store, identity, signer, None)?;
    let mut reconnect = Vec::new();
    for app in signer.apps().map_err(signer_error)? {
        let Some(client_id) = owner(grants, &app.app_id) else {
            continue;
        };
        if app.standing == AppStanding::Listed {
            remember_app(store, identity, client_id, app.app_id)?;
        } else if !reconnect.iter().any(|known| known == client_id) {
            reconnect.push(client_id.to_owned());
        }
    }
    Ok(reconnect)
}

/// The client that got the first grant naming the app's record. Clients choose the paths they ask
/// for, and an App ID is known to no other before its app asks.
fn owner<'a>(grants: &'a [GrantInfo], app_id: &[u8; 16]) -> Option<&'a str> {
    let named = format!("{}:", app_record_path(app_id));
    grants
        .iter()
        .filter(|grant| {
            let mut capabilities = grant.capabilities.split(',');
            capabilities.any(|capability| capability.starts_with(&named))
        })
        .min_by_key(|grant| grant.issued_at)
        .map(|grant| grant.client_id.as_str())
}
