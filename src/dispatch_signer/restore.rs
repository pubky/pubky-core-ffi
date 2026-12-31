//! Making this install the identity's signer, for [`dispatch_restore`] and
//! [`dispatch_take_over_signing`] (Dispatch account binding 3 and spec 12.8, signer host guide 2.1
//! and 2.13).

use pubky::GrantManager;
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_core::enc::zbase32_decode;
use pubky_dispatch_core::records::{app_record_path, SIGNER_BACKUP_PATH};
use pubky_dispatch_signer::{
    AppFate, AppSummary, BackupFound, KeyRecoveryConfirmed, KeyRecoveryStop, KeyRecoverySurvey,
    RestoreConfirmed,
};

use super::account_loss::{
    account, forget_start, give_up_start, go_on_with_start, is_starting, may_come_back,
    start_refused, started_for, Loss,
};
use super::*;

/// The App IDs that recoveries with the key alone revoked, 16 bytes each, by identity, until their
/// clients are connected again.
const LOST_NS: &str = "pubky-core-ffi/dispatch-lost";
/// Each of them with an app that stayed when it was lost, 32 bytes a pair, by identity.
const STAYED_NS: &str = "pubky-core-ffi/dispatch-lost-stayed";
/// Those that the recovery under way revokes, or none for a restore from the backup, by identity.
/// It stays after an interruption, for whichever call finds this install signing.
pub(super) const RESTORING_NS: &str = "pubky-core-ffi/dispatch-restoring";

/// Which install's place this one may take, besides its own.
#[derive(Clone, Debug)]
pub(super) enum Replaces {
    /// The one with this ID: this install, before its records got lost.
    Remembered(Option<String>),
    /// The same, because the user asked for it.
    RememberedByUser(Option<String>),
    /// Any, because the user asked for it.
    Any,
}

/// Who signs for the identity after [`restore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Signs {
    /// Nobody: the identity has no Dispatch account.
    None,
    /// Another install, as before.
    Other,
    This,
    /// Whoever did before: going on revokes the apps `lost`, once the user confirmed that. The
    /// next call takes `survey` for their answer.
    Losing {
        lost: Vec<[u8; 16]>,
        survey: String,
    },
}

/// The Homeserver for one [`restore`]. It gives the signer only the backup that the survey before
/// read: another install that took over since wrote its own, and the next survey names it.
struct SurveyedBackup {
    home: Arc<dyn Homeserver>,
    seen: std::sync::Mutex<Seen>,
}

#[derive(Default)]
struct Seen {
    surveyed: Option<Vec<u8>>,
    /// The next read is the restore's.
    restoring: bool,
    changed: bool,
}

impl SurveyedBackup {
    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        let seen = self.seen.lock();
        seen.unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Homeserver for SurveyedBackup {
    fn get(&self, path: &str) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        let read = self.home.get(path);
        if path != SIGNER_BACKUP_PATH {
            return read;
        }
        Box::pin(async move {
            let backup = read.await?;
            let mut seen = self.seen();
            if !std::mem::take(&mut seen.restoring) {
                seen.surveyed.clone_from(&backup);
            } else if seen.surveyed != backup {
                seen.changed = true;
                let changed = "the signer's backup changed after the survey";
                return Err(TransportError::Other(changed.into()));
            }
            Ok(backup)
        })
    }
    fn put(&self, path: &str, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>> {
        self.home.put(path, bytes)
    }
    fn delete(&self, path: &str) -> BoxFuture<'_, Result<(), TransportError>> {
        self.home.delete(path)
    }
}

/// The whole of both calls, with their sign-in to the Homeserver.
pub(super) async fn restore_signer(
    secret_key: String,
    store_dir: String,
    store_key: String,
    replaces: Replaces,
    confirmed: Option<String>,
) -> Result<String, PubkyCoreError> {
    let keypair = keypair(&secret_key)?;
    let store = open_store(&store_dir, &store_key)?;
    let identity = keypair.public_key().z32();
    let home = Arc::new(RootHomeserver::new(keypair.clone()));
    let mut signer = None;
    let outcome = async {
        let env = signer_env(&store, &home)?;
        let (signs, grants) = restore(
            &mut signer,
            &env,
            &store,
            &keypair,
            &replaces,
            async || active_grants(&home).await,
            confirmed.as_deref(),
        )
        .await?;
        let answer = answer(signs, signer.as_ref(), &store, &identity, &grants)?;
        Ok(answer.to_string())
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

/// What [`restore_signer`] answers when [`restore`] ended with `signs`.
pub(super) fn answer(
    signs: Signs,
    signer: Option<&Signer>,
    store: &Arc<SqliteStore>,
    identity: &str,
    grants: &[GrantInfo],
) -> Result<serde_json::Value, PubkyCoreError> {
    Ok(match (signs, signer) {
        (Signs::This, Some(signer)) => {
            let reconnect = note_restored(store, identity, signer, grants)?;
            serde_json::json!({ "state": "signing", "reconnect": reconnect })
        }
        (Signs::Losing { lost, survey }, _) => {
            let lost = names_of(grants, &lost);
            serde_json::json!({
                "state": "confirm", "reconnect": [], "lost": lost, "survey": survey,
            })
        }
        (Signs::Other, _) => serde_json::json!({ "state": "other", "reconnect": [] }),
        _ => serde_json::json!({ "state": "none", "reconnect": [] }),
    })
}

pub(super) async fn active_grants(home: &RootHomeserver) -> Result<Vec<GrantInfo>, PubkyCoreError> {
    let session = home.session().await.map_err(SignerError::Homeserver);
    let grants = GrantManager::new(session.map_err(signer_error)?);
    let grants = grants.list().await.map_err(sdk_error);
    grants.map_err(pending_error)
}

/// Before any other work with the signer: finish a call of [`restore_signer`] that was interrupted.
/// Its caller may never repeat it.
pub(super) async fn finish_restored(
    store: &Arc<SqliteStore>,
    env: &SignerEnv,
    keypair: &Keypair,
    signer: &mut Signer,
    grants: impl AsyncFnOnce() -> Result<Vec<GrantInfo>, PubkyCoreError>,
) -> Result<(), PubkyCoreError> {
    let identity = &keypair.public_key().z32();
    // A start of a lost account goes on only here, also without a note: a restore that is done can
    // have brought one that the signer still sends.
    if !is_starting(signer) && !restoring(store, identity, signer)? {
        return Ok(());
    }
    let resumed = go_on(signer, env, store, keypair, true).await?;
    if signer.pending_key_recovery().is_none() {
        // Before an approval that may follow connects one of them again.
        keep_lost(store, identity, signer)?;
        // Another install took over since the recovery ended: the user manages the apps there. Those
        // it revoked are still named, should this install sign again.
        if matches!(signer.status(), SignerStatus::ManagedBy { .. }) {
            end_unfinished(store, identity, &[])?;
        }
    }
    if let Err(error) = resumed {
        // On the heap, as it is rarely needed.
        let code = Box::pin(start_refused(signer, env, store, keypair, &error)).await;
        return Err(match code {
            Some(code) => refused(code, &format!("signer: {error}")),
            None => signer_error(error),
        });
    }
    if signer.status() == SignerStatus::Signing {
        note_restored(store, identity, signer, &grants().await?)?;
    }
    Ok(())
}

/// Whether a call of [`restore_signer`] began and none has finished since.
pub(super) fn unfinished(store: &Arc<SqliteStore>, identity: &str) -> Result<bool, PubkyCoreError> {
    Ok(apps_in(RESTORING_NS, store, identity)?.is_some())
}

/// Whether a call of [`restore_signer`] was interrupted once the signer's records had it. Until it
/// is finished, the clients of the apps it took over aren't known.
pub(super) fn restoring(
    store: &Arc<SqliteStore>,
    identity: &str,
    signer: &Signer,
) -> Result<bool, PubkyCoreError> {
    let begun = matches!(
        signer.status(),
        SignerStatus::Signing
            | SignerStatus::Recovering { .. }
            | SignerStatus::RecoveryRefused { .. }
    );
    let begun = begun || signer.pending_key_recovery().is_some();
    Ok(begun && unfinished(store, identity)?)
}

/// A client and the App ID of one of its apps.
type ClientApp = (String, [u8; 16]);

/// What a call of [`restore_signer`] noted when it began.
struct Begun {
    /// Whether the next call goes on with it after an error: it is an earlier call's, or this one
    /// got further than its survey.
    goes_on: bool,
    /// Whether this install's start of a lost account stays under way: without the note nothing
    /// tells later why it can't end.
    starts: bool,
    /// The revocations kept before that, unless an earlier call's note was there: they don't wait
    /// for this call.
    known: Vec<ClientApp>,
}

/// Before anything else, the Homeserver's grants included: a revocation from now on looks up the
/// apps that this call may bring.
fn begin(store: &Arc<SqliteStore>, identity: &str) -> Result<Begun, PubkyCoreError> {
    let _kept = kept_lock();
    if unfinished(store, identity)? {
        return Ok(Begun {
            goes_on: true,
            starts: false,
            known: Vec::new(),
        });
    }
    let known = revoking_signed(store, identity)?;
    put_apps(RESTORING_NS, store, identity, Some(&[]))?;
    Ok(Begun {
        goes_on: false,
        starts: false,
        known,
    })
}

/// The kept revocations of apps whose approval was signed. One without a signed approval needs no
/// restore.
fn revoking_signed(
    store: &Arc<SqliteStore>,
    identity: &str,
) -> Result<Vec<ClientApp>, PubkyCoreError> {
    let mut signed = Vec::new();
    for client_id in revoking_apps(store, identity)? {
        for app_id in enrolled_apps(store, identity, &client_id)? {
            if was_signed(store, identity, &client_id, &app_id)? {
                signed.push((client_id.clone(), app_id));
            }
        }
    }
    Ok(signed)
}

/// Nothing of an unfinished call goes on, and the user may leave it at that. Only a revocation that
/// came since, and isn't in `known`, goes on waiting until a restore is finished: before that
/// nobody knows whether its app is still enrolled.
fn end_unfinished(
    store: &Arc<SqliteStore>,
    identity: &str,
    known: &[ClientApp],
) -> Result<(), PubkyCoreError> {
    let _kept = kept_lock();
    let waits = unfinished(store, identity)?
        && revoking_signed(store, identity)?
            .iter()
            .any(|revoked| !known.contains(revoked));
    // It revokes no app any more.
    let lost: Option<&[[u8; 16]]> = waits.then_some(&[]);
    put_apps(RESTORING_NS, store, identity, lost)
}

/// Finish the signer's own work and, when that is `restoring`, what an uninterrupted recovery with
/// the key alone ends with: the lost apps go from the Dispatch, and only then the signer can write
/// its backup. A recovery that no longer fits the account hasn't signed anything: it is ended, and
/// the signer stands where it did before.
async fn go_on(
    signer: &mut Signer,
    env: &SignerEnv,
    store: &Arc<SqliteStore>,
    keypair: &Keypair,
    restoring: bool,
) -> Result<Result<(), SignerError>, PubkyCoreError> {
    let identity = &keypair.public_key().z32();
    let recovering = signer.pending_key_recovery().is_some();
    let mut resumed = match is_starting(signer) {
        // On the heap, as it is rarely needed.
        true => Box::pin(go_on_with_start(signer, env, store, keypair)).await?,
        false => signer.resume().await,
    };
    if resumed.as_ref().is_err_and(outdated) && !is_starting(signer) {
        // Unless the signer ended it itself.
        if signer.pending_key_recovery().is_some() {
            let confirmed = UserConfirmed::shown_and_confirmed();
            if let Err(error) = signer.cancel_key_recovery(confirmed).await {
                return Ok(Err(error));
            }
        }
        if recovering {
            end_unfinished(store, identity, &[])?;
        }
        resumed = signer.resume().await;
    }
    if resumed.is_ok() && restoring && signer.status() == SignerStatus::Signing {
        resumed = signer.complete_removals().await.map(|_| ());
    }
    Ok(resumed)
}

/// Make the signer in `here`, or a new one put there, the identity's signer in place of the one
/// `replaces` allows, or of itself. `here` stays empty as long as this store holds no records.
/// `confirmed` is the survey whose losses the user accepted, with the names that `grants` gave them.
/// `grants` are read before anything changes and returned too: they say which client each app
/// belongs to, for its later revocation.
pub(super) async fn restore(
    here: &mut Option<Signer>,
    env: &SignerEnv,
    store: &Arc<SqliteStore>,
    keypair: &Keypair,
    replaces: &Replaces,
    grants: impl AsyncFnOnce() -> Result<Vec<GrantInfo>, PubkyCoreError>,
    confirmed: Option<&str>,
) -> Result<(Signs, Vec<GrantInfo>), PubkyCoreError> {
    let identity = &keypair.public_key().z32();
    // Two calls at once would share one note, and the first to fail would take it from the other.
    let turn = turn(identity.clone(), RESTORING_NS.into());
    let _turn = turn.lock().await;
    let mut begun = begin(store, identity)?;
    let made = async {
        let grants = grants().await?;
        let begun = &mut begun;
        let made = make_signer(
            here, env, store, keypair, replaces, &grants, confirmed, begun,
        )
        .await;
        let signs = match made {
            Err(error) => {
                let past = past_a_loss(
                    here, env, store, keypair, replaces, &grants, confirmed, begun, error,
                );
                // On the heap, as it is rarely needed and would add to the stack of every restore.
                Box::pin(past).await?
            }
            Ok(signs) => signs,
        };
        if signs == Signs::None {
            end_without_account(here, env, store, keypair).await?;
        }
        Ok((signs, grants))
    }
    .await;
    match &made {
        Ok((Signs::This | Signs::None, _)) => {}
        Err(_) if begun.goes_on => {}
        Ok(_) if begun.starts => {}
        _ => end_unfinished(store, identity, &begun.known)?,
    }
    made
}

/// The work of [`restore`]. It notes in `begun` what an interruption leaves unfinished.
#[allow(clippy::too_many_arguments)]
async fn make_signer(
    here: &mut Option<Signer>,
    env: &SignerEnv,
    store: &Arc<SqliteStore>,
    keypair: &Keypair,
    replaces: &Replaces,
    grants: &[GrantInfo],
    confirmed: Option<&str>,
    begun: &mut Begun,
) -> Result<Signs, PubkyCoreError> {
    let backup = Arc::new(SurveyedBackup {
        home: env.homeserver.clone(),
        seen: Default::default(),
    });
    let mut env = env.clone();
    env.homeserver = backup.clone();
    let env = &env;
    let identity = &keypair.public_key().z32();
    *here = match Signer::open(env.clone(), keyring(keypair)?).await {
        Ok(signer) => Some(signer),
        Err(SignerError::Refused(Refusal::NotSetUp)) => None,
        Err(error) => return Err(restore_error(error)),
    };
    let mut resumed = Ok(());
    if let Some(signer) = here {
        // Neither call enrolls the identity: that takes an approval. Only a take-over goes on, with
        // the account that another install set up meanwhile.
        if enrolls_first(signer)?
            && (!matches!(replaces, Replaces::Any)
                || !set_up_elsewhere(signer, env, keypair).await?)
        {
            return Ok(Signs::None);
        }
        let restoring = begun.goes_on && restoring(store, identity, signer)?;
        resumed = go_on(signer, env, store, keypair, restoring).await?;
        // What an ended recovery revoked is still named. The next one notes only its own.
        if signer.pending_key_recovery().is_none() {
            keep_lost(store, identity, signer)?;
        }
    }
    // The recovery it ended, or another call beside this one, took the note away.
    if !unfinished(store, identity)? {
        *begun = begin(store, identity)?;
    }
    // The recovery it ended was all that this store held.
    if matches!(resumed, Err(SignerError::Refused(Refusal::NotSetUp))) {
        close_here(here).await?;
    }
    let signing = match here {
        None => false,
        Some(signer) => match signer.status() {
            // Its own work comes first. Whether it still is the signer, the survey says.
            SignerStatus::Signing => {
                resumed.map_err(restore_error)?;
                true
            }
            // One whose first enrollment met the account of another install stands as if it had no
            // records.
            SignerStatus::ManagedBy { .. }
            | SignerStatus::FirstAccountPresent
            | SignerStatus::FirstEnrollmentHeld
            | SignerStatus::RecordsBehind { .. }
            | SignerStatus::RecoveryRefused { .. } => {
                // The interrupted recovery comes before a new one: it knows which apps it revokes.
                if signer.pending_key_recovery().is_some() {
                    resumed.map_err(restore_error)?;
                }
                false
            }
            _ => return Err(stopped(signer, env, store, keypair, resumed.err()).await),
        },
    };
    let own = here.as_ref().map(Signer::install_id);
    let (mut stale, mut changed, mut key_alone) = (false, false, false);
    loop {
        let survey = match survey(here, env, keypair).await? {
            Ok(survey) if signing && own == Some(survey.signer) => return Ok(Signs::This),
            Ok(survey) if may_replace(replaces, own, survey.signer) => survey,
            Ok(_) => return Ok(Signs::Other),
            Err(SignerError::Refused(Refusal::KeyRecovery(KeyRecoveryStop::NoCopy))) => {
                return Ok(Signs::None);
            }
            Err(error) => return Err(restore_error(error)),
        };
        // The backup loses no app. Only when there is none to use, the key alone goes on.
        let (accepted, lost) = if key_alone {
            let lost = lost_in(&survey);
            if let Some(losing) = unconfirmed(&survey, &lost, grants, confirmed) {
                return Ok(losing);
            }
            let accepted = KeyRecoveryConfirmed::shown_and_confirmed(&survey, &[]);
            (accepted.into(), lost)
        } else {
            (UserConfirmed::shown_and_confirmed().into(), Vec::new())
        };
        forget_start(store, identity)?;
        put_apps(RESTORING_NS, store, identity, Some(&lost))?;
        begun.goes_on = true;
        backup.seen().restoring = true;
        let restored = carry_out(here, env, keypair, accepted).await?;
        let other_backup = {
            let mut seen = backup.seen();
            seen.restoring = false;
            std::mem::take(&mut seen.changed)
        };
        match restored {
            Ok(()) => return Ok(Signs::This),
            Err(error) if !changed && (other_backup || survey_changed(&error)) => changed = true,
            // Another delivery may have been under way: read both once more.
            Err(error) if !key_alone && !stale && is_stale(&survey, &error) => stale = true,
            Err(error) if !key_alone && (is_stale(&survey, &error) || no_backup(&error)) => {
                key_alone = true;
            }
            Err(error) => return Err(restore_error(error)),
        }
    }
}

/// What [`restore`] does after [`make_signer`] failed with `error`. When the Dispatch lost the
/// account for good, the user's own action starts it again, and nothing else does. Such an action
/// also goes on past an alarm about a copy of `identity.json` that contradicted the signer's: it is
/// raised again if that still does. Neither takes the place of an install that `replaces` doesn't
/// allow.
#[allow(clippy::too_many_arguments)]
async fn past_a_loss(
    here: &mut Option<Signer>,
    env: &SignerEnv,
    store: &Arc<SqliteStore>,
    keypair: &Keypair,
    replaces: &Replaces,
    grants: &[GrantInfo],
    confirmed: Option<&str>,
    begun: &mut Begun,
    error: PubkyCoreError,
) -> Result<Signs, PubkyCoreError> {
    // Records of this install that can't be read stay as they are.
    if here.is_none() {
        let records = Signer::open(env.clone(), keyring(keypair)?).await;
        if !matches!(records, Err(SignerError::Refused(Refusal::NotSetUp))) {
            return Err(error);
        }
    }
    let own = here.as_ref().map(Signer::install_id);
    let by_user = !matches!(replaces, Replaces::Remembered(_));
    let start = match here.as_ref().map(Signer::status) {
        Some(SignerStatus::Recovering { origin }) => Some(origin),
        _ => None,
    };
    let mut codes = [REFUSED_OTHER_SIGNER, REFUSED_ACCOUNT_LOST].into_iter();
    begun.starts = start.is_some();
    // Unless it was refused, the start under way goes on by itself, or waits.
    if begun.starts && !codes.any(|code| is_refused_as(&error, code)) {
        return Err(error);
    }
    // Without an answer nothing says that it is lost.
    let Ok(account) = account(here.as_ref(), env, keypair).await else {
        return Err(error);
    };
    let (is_replaced, is_back) = match (&account, here.as_ref()) {
        (Some(account), Some(signer)) if begun.starts => {
            let is_replaced = account.is_replaced(signer)?;
            (is_replaced, account.is_back(signer, store)?)
        }
        _ => (false, false),
    };
    // Whether this install stopped for another one that signed in place of what it has.
    let is_displaced = match (&account, here.as_ref()) {
        (Some(account), Some(signer))
            if matches!(signer.status(), SignerStatus::ManagedBy { .. }) =>
        {
            account.is_other(signer)?
        }
        _ => false,
    };
    // The start that a backup brought, until another one replaces it.
    let brought = match here.as_ref().filter(|_| begun.starts) {
        Some(signer) if started_for(signer, store)?.is_none() => own,
        _ => None,
    };
    let is_lost = account.as_ref().and_then(|account| account.lost.as_ref());
    // Every app is cut off until a lost account starts again, and one that nobody has the
    // certificate of doesn't come back without the start either: nobody is asked about it.
    let (origin, lost_at) = match (is_lost, &account, start) {
        (Some(Loss::ForNow), ..) => return Err(may_come_back()),
        (Some(Loss::ForGood), Some(account), _) if !may_replace(replaces, own, account.signer) => {
            return Ok(Signs::Other);
        }
        // Nobody published that start, so the account may go on without it, with another device
        // signing.
        (_, Some(account), _) if account.is_before_start() => {
            let why = "the Dispatch has the account from before it started again";
            return Err(refused(REFUSED_RESTORE, why));
        }
        (Some(Loss::ForGood), Some(account), _) if by_user => {
            (account.origin.clone(), account.newest)
        }
        (Some(Loss::ForGood), ..) => {
            return Err(refused(REFUSED_ACCOUNT_LOST, "the account can start again"));
        }
        // Another install signs since this one's start, and its apps are connected.
        (None, _, Some(_)) if !matches!(replaces, Replaces::Any) => return Ok(Signs::Other),
        // Only the backup has the signer give its start up. Without it a later one goes on, unless
        // the Dispatch has the account from before the start.
        (None, _, Some(_)) if is_back && !is_replaced => {
            let why = "the Dispatch has the account from before its start back";
            return Err(refused(REFUSED_RESTORE, why));
        }
        (None, _, Some(origin)) if !is_replaced => (origin, (0, 0)),
        // That one can't be restored here, as it isn't later. Only another start goes past both.
        (None, Some(account), _) if is_displaced && !may_replace(replaces, own, account.signer) => {
            return Ok(Signs::Other);
        }
        (None, Some(account), _) if is_displaced && by_user => (account.origin.clone(), (0, 0)),
        (None, _, start) if by_user => {
            let gave_up = match (start, here.as_mut()) {
                (Some(_), Some(signer)) => {
                    give_up_start(signer).await.map_err(restore_error)?;
                    begun.starts = false;
                    true
                }
                _ => false,
            };
            // A start leaves an alarm from before it in place.
            if !clear_alarms(here).await? && !gave_up {
                return Err(error);
            }
            close_here(here).await?;
            return make_signer(
                here, env, store, keypair, replaces, grants, confirmed, begun,
            )
            .await;
        }
        (None, ..) => return Err(error),
    };
    let stops = |survey: &KeyRecoverySurvey, lost: &[[u8; 16]]| {
        // Another one may have started it since, or signed for it once it was back.
        if !may_replace(replaces, own, survey.signer) {
            return Ok(Some(Signs::Other));
        }
        let is_later = (survey.generation, survey.version) > lost_at;
        let losing = is_later.then(|| unconfirmed(survey, lost, grants, confirmed));
        let losing = losing.flatten();
        if let (None, Some(account)) = (&losing, &account) {
            account.note_start(store, &keypair.public_key().z32(), brought)?;
        }
        Ok(losing)
    };
    start_again(here, env, store, keypair, &origin, stops, begun).await
}

/// Start the account again at its Dispatch `origin`, one generation on (Dispatch spec 12.6). Once
/// the signer's records have the start, [`Signer::resume`] finishes it, in whichever call.
///
/// Nothing is started when `stops` has an answer for the account as it is now and the apps that
/// nobody has the certificate of.
async fn start_again(
    here: &mut Option<Signer>,
    env: &SignerEnv,
    store: &Arc<SqliteStore>,
    keypair: &Keypair,
    origin: &str,
    stops: impl FnOnce(&KeyRecoverySurvey, &[[u8; 16]]) -> Result<Option<Signs>, PubkyCoreError>,
    begun: &mut Begun,
) -> Result<Signs, PubkyCoreError> {
    let identity = &keypair.public_key().z32();
    close_here(here).await?;
    let survey = Signer::survey_provider_loss_with_key(env.clone(), keyring(keypair)?, origin);
    let survey = survey.await.map_err(restore_error)?;
    let lost = lost_in(&survey);
    if let Some(signs) = stops(&survey, &lost)? {
        return Ok(signs);
    }
    put_apps(RESTORING_NS, store, identity, Some(&lost))?;
    begun.goes_on = true;
    let accepted = KeyRecoveryConfirmed::shown_and_confirmed(&survey, &[]);
    let started =
        Signer::declare_provider_loss_with_key(env.clone(), keyring(keypair)?, accepted).await;
    *here = Some(started.map_err(restore_error)?);
    // An alarm about the Homeserver's copy kept the new version from it.
    if clear_alarms(here).await? {
        if let Some(signer) = here {
            signer.resume().await.map_err(restore_error)?;
        }
    }
    // Another install took over since: the signer had nothing to resume then.
    if let Some(SignerStatus::ManagedBy { install }) = here.as_ref().map(Signer::status) {
        return Err(restore_error(SignerError::NotNamed { install }));
    }
    Ok(Signs::This)
}

/// Clear the alarms that the signer in `here` holds about copies of `identity.json`, which stop it.
/// Returns whether there were any, also when an earlier call cleared them and was cut off before it
/// read the Dispatch's copy again. One that this copy raises again is the error.
async fn clear_alarms(here: &mut Option<Signer>) -> Result<bool, PubkyCoreError> {
    let Some(signer) = here else {
        return Ok(false);
    };
    let mut alarms = signer.alert_occurrences();
    alarms.retain(|told| {
        matches!(
            told.alert,
            Alert::Rollback { .. } | Alert::Equivocation { .. }
        )
    });
    // Whether another install signs by now is for the caller to find out.
    let unless_replaced = |error: SignerError| match error {
        SignerError::NotNamed { .. } => Ok(()),
        error => Err(restore_error(error)),
    };
    if alarms.is_empty() && signer.status() == SignerStatus::Alarm {
        let ran = signer.run_due().await.map(drop);
        ran.or_else(unless_replaced)?;
        return Ok(true);
    }
    for told in &alarms {
        let cleared = signer.clear_alert(told).await;
        cleared.or_else(unless_replaced)?;
    }
    Ok(!alarms.is_empty())
}

/// The next call opens the records itself.
async fn close_here(here: &mut Option<Signer>) -> Result<(), PubkyCoreError> {
    match here.take() {
        Some(signer) => signer.close().await.map_err(restore_error),
        None => Ok(()),
    }
}

/// Whether this install, `own` by its records, may take the place of the install `named`.
fn may_replace(replaces: &Replaces, own: Option<[u8; 16]>, named: [u8; 16]) -> bool {
    let allowed = match replaces {
        Replaces::Remembered(id) | Replaces::RememberedByUser(id) => {
            *id == Some(hex::encode(named))
        }
        Replaces::Any => true,
    };
    allowed || own == Some(named)
}

/// Whether the backup is of no use because the account went on without it. The Dispatch that a stale
/// one names may be a former one, which can't tell that any more.
fn is_stale(survey: &KeyRecoverySurvey, error: &SignerError) -> bool {
    let former = matches!(survey.backup, BackupFound::Stale { .. });
    matches!(error, SignerError::Refused(Refusal::StaleBackup))
        || former && matches!(error, SignerError::Dispatch(_))
}

fn no_backup(error: &SignerError) -> bool {
    matches!(
        error,
        SignerError::Refused(Refusal::NoBackup | Refusal::UnreadableBackup)
    )
}

/// The apps that a recovery with the key alone revokes, because nobody has their certificates any
/// more.
fn lost_in(survey: &KeyRecoverySurvey) -> Vec<[u8; 16]> {
    let lost = |fate: &AppFate| *fate == AppFate::CertificateNotFound;
    let apps = survey.apps.iter().filter(|(_, fate)| lost(fate));
    apps.map(|(app_id, _)| *app_id).collect()
}

/// The answer before `lost` are lost, unless the user accepted that for exactly this survey and the
/// names that `grants` give them.
///
/// The signer host guide (2.13, 3.10) has the host show the whole survey: the service, the install
/// that stops signing, and what becomes of each app. This contract is simpler on purpose. The user
/// asked for this device to sign, which already says that the other one stops, so they are asked
/// only about the apps they would lose, and not at all when there are none.
fn unconfirmed(
    survey: &KeyRecoverySurvey,
    lost: &[[u8; 16]],
    grants: &[GrantInfo],
    confirmed: Option<&str>,
) -> Option<Signs> {
    // Its debug text has every field, the signer's own digest of the survey among them. The names
    // are what the user reads, and a grant can come or go without a change at the Dispatch.
    let shown = format!("{survey:?}{:?}", names_of(grants, lost));
    let survey = blake3::hash(shown.as_bytes()).to_string();
    let accepted = lost.is_empty() || confirmed == Some(survey.as_str());
    let lost = lost.to_vec();
    (!accepted).then_some(Signs::Losing { lost, survey })
}

/// End a call that answers [`Signs::None`]. Without an account there is no app of one, nor anything
/// left to revoke. After an error the revocations wait, and so does the note of one that came since
/// this call began: the next call looks again.
async fn end_without_account(
    here: &Option<Signer>,
    env: &SignerEnv,
    store: &Arc<SqliteStore>,
    keypair: &Keypair,
) -> Result<(), PubkyCoreError> {
    let identity = &keypair.public_key().z32();
    let mut has_account = false;
    loop {
        let waiting = {
            // Under one lock, so that a revocation that still finds the note is seen here.
            let _kept = kept_lock();
            let waiting = revoking_apps(store, identity)?;
            if waiting.is_empty() || has_account {
                return put_apps(RESTORING_NS, store, identity, None);
            }
            waiting
        };
        has_account = !no_account(here, env, keypair).await?;
        if !has_account {
            for client_id in waiting {
                let apps = enrolled_apps(store, identity, &client_id)?;
                finish_unsigned_revocation(store, identity, &client_id, Some(&apps))?;
            }
        }
    }
}

/// Whether [`Signs::None`] means that the identity has no account at all. The signer in `here` that
/// has yet to enroll it can be left alone before anything was looked up.
async fn no_account(
    here: &Option<Signer>,
    env: &SignerEnv,
    keypair: &Keypair,
) -> Result<bool, PubkyCoreError> {
    // The survey that found no account had this store to itself: no approval set one up meanwhile.
    let Some(signer) = here else {
        return Ok(true);
    };
    if has_signed(signer).map_err(signer_error)? {
        return Ok(false);
    }
    match set_up_elsewhere(signer, env, keypair).await {
        Ok(elsewhere) => Ok(!elsewhere),
        // There is one that `signer` can't go on with.
        Err(error) if is_refusal(&error) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Whether the Dispatch that `signer` has yet to enroll the identity at serves its account already.
/// Going on with `signer` would send that enrollment, so a survey without its records asks.
async fn set_up_elsewhere(
    signer: &Signer,
    env: &SignerEnv,
    keypair: &Keypair,
) -> Result<bool, PubkyCoreError> {
    let env = SignerEnv {
        store: StoreHandle::inline(Arc::new(MemoryStore::new())),
        ..env.clone()
    };
    match Signer::survey_key_recovery_new(env, keyring(keypair)?).await {
        Ok(account) => {
            let origin = signer.first_enrollment_origin().map_err(signer_error)?;
            match origin == Some(account.origin.as_str()) {
                true => Ok(true),
                false => Err(restore_error(Refusal::FirstEnrollmentUnavailable.into())),
            }
        }
        Err(SignerError::Refused(Refusal::KeyRecovery(KeyRecoveryStop::NoCopy))) => Ok(false),
        Err(error) => Err(restore_error(error)),
    }
}

/// Why the signer in this store doesn't get as far as a restore, after its resume.
async fn stopped(
    signer: &Signer,
    env: &SignerEnv,
    store: &Arc<SqliteStore>,
    keypair: &Keypair,
    error: Option<SignerError>,
) -> PubkyCoreError {
    let status = signer.status();
    let code = match &error {
        Some(error) => Box::pin(start_refused(signer, env, store, keypair, error))
            .await
            .or_else(|| stopped_for_user(signer, error)),
        None => stopped_for_user(signer, &Refusal::FlowInProgress.into()),
    };
    match (code, error) {
        (Some(code), _) => refused(code, &format!("signer: {status:?}")),
        (None, Some(error)) => restore_error(error),
        (None, None) => refused(REFUSED_RESTORE, &format!("signer: {status:?}")),
    }
}

fn survey_changed(error: &SignerError) -> bool {
    matches!(
        error,
        SignerError::Refused(Refusal::KeyRecovery(KeyRecoveryStop::SurveyChanged))
    )
}

/// Whether an interrupted recovery with the key alone can only start over.
fn outdated(error: &SignerError) -> bool {
    let replaced = matches!(
        error,
        SignerError::Refused(Refusal::FirstEnrollmentUnavailable)
    );
    replaced || survey_changed(error)
}

/// Here some more things don't pass by waiting: an account that its Dispatch doesn't serve as the
/// signed copies say, and one that needs a newer signer.
pub(super) fn restore_error(error: SignerError) -> PubkyCoreError {
    use KeyRecoveryStop::{DispatchCopy, NotServing, ServiceBehind};
    match &error {
        SignerError::Refused(
            Refusal::FirstEnrollmentUnavailable
            | Refusal::KeyRecovery(DispatchCopy | NotServing | ServiceBehind { .. }),
        ) => refused(REFUSED_RESTORE, &format!("signer: {error}")),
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

/// Note what approvals and revocations on this device would have noted: the enrollment, and the App
/// IDs of each client, or an app by its App ID alone when neither a grant nor the signer names its
/// client. A client ID in the form of [`unnamed_app`] names none: it could be another app's. Returns
/// the names of the apps that a recovery with the key alone revoked, until the user connects them
/// again.
pub(super) fn note_restored(
    store: &Arc<SqliteStore>,
    identity: &str,
    signer: &Signer,
    grants: &[GrantInfo],
) -> Result<Vec<String>, PubkyCoreError> {
    mark_enrolled(store, identity)?;
    save_origin(store, identity, signer, None)?;
    let apps = signer.apps().map_err(signer_error)?;
    let listed = apps
        .iter()
        .filter(|app| app.standing == AppStanding::Listed);
    let listed: Vec<&AppSummary> = listed.collect();
    for app in &listed {
        let app_id = &app.app_id;
        // The listed certificate may be a renewal's, under a new client ID. Its grant went out
        // within the hour of that approval.
        let renewed = app.cert.as_ref().and_then(|cert| {
            let approved = cert.issued_at() / 1000;
            first_granted(grants, app_id, approved..=approved + PENDING_TTL_SECS)
        });
        let known = app
            .client_id
            .as_deref()
            .filter(|id| !id.starts_with(UNNAMED_APP));
        for client_id in owner(grants, app_id)
            .into_iter()
            .chain(renewed)
            .chain(known)
        {
            remember_app(store, identity, client_id, *app_id)?;
        }
        if clients_of(store, identity, app_id)?.is_empty() {
            remember_app(store, identity, &unnamed_app(app_id), *app_id)?;
        }
    }
    let listed: Vec<[u8; 16]> = listed.iter().map(|app| app.app_id).collect();
    forget_gone(signer, store, identity)?;
    keep_lost(store, identity, signer)?;
    let stayed = apps_in(STAYED_NS, store, identity)?.unwrap_or_default();
    let mut unconnected = Vec::new();
    let mut unanswered = Vec::new();
    for app_id in apps_in(LOST_NS, store, identity)?.unwrap_or_default() {
        // Without a grant the user removed the app since.
        let Some(client_id) = name_of(grants, &app_id) else {
            continue;
        };
        let mut known = enrolled_apps(store, identity, &client_id)?;
        known.retain(|other| {
            listed.contains(other) && !stayed.chunks(2).any(|pair| pair == [app_id, *other])
        });
        // An approval under this client ID may never have reached its app. The Homeserver lists its
        // grant once the app used it: only that says that the client is connected again.
        if known.iter().any(|app_id| {
            let mut grants = grants.iter().filter(|grant| grant.client_id == client_id);
            grants.any(|grant| grants_record(grant, app_id))
        }) {
            continue;
        }
        unconnected.push(app_id);
        // Until then the kept approval says that the grant was sent, and the app may still take it.
        let kept = kept_for_app(store, identity, &client_id, &[])?;
        let is_sent = kept.iter().any(|(_, app_id, kept)| {
            known.contains(app_id) && kept.grant == GrantDelivery::Sent && kept.stands(unix_now())
        });
        if !is_sent {
            unanswered.push(app_id);
        }
    }
    let stayed = stayed.chunks(2);
    let stayed = stayed.filter(|pair| unconnected.contains(&pair[0]));
    let stayed: Vec<_> = stayed.flatten().copied().collect();
    put_apps(LOST_NS, store, identity, Some(&unconnected))?;
    put_apps(STAYED_NS, store, identity, Some(&stayed))?;
    put_apps(RESTORING_NS, store, identity, None)?;
    Ok(names_of(grants, &unanswered))
}

/// Name the apps that the recovery revoked also after its own note is gone, and note which others
/// stayed: they say nothing about whether the client was connected again. Every approval does this
/// before it signs, or its own app would count as one that stayed.
pub(super) fn keep_lost(
    store: &Arc<SqliteStore>,
    identity: &str,
    signer: &Signer,
) -> Result<(), PubkyCoreError> {
    let mut lost = apps_in(LOST_NS, store, identity)?.unwrap_or_default();
    let mut newly = apps_in(RESTORING_NS, store, identity)?.unwrap_or_default();
    newly.retain(|app_id| !lost.contains(app_id));
    if newly.is_empty() {
        return Ok(());
    }
    let mut stayed = apps_in(STAYED_NS, store, identity)?.unwrap_or_default();
    for app in signer.apps().map_err(signer_error)? {
        if app.standing == AppStanding::Listed {
            let others = newly.iter().filter(|app_id| **app_id != app.app_id);
            stayed.extend(others.flat_map(|app_id| [*app_id, app.app_id]));
        }
    }
    lost.append(&mut newly);
    put_apps(STAYED_NS, store, identity, Some(&stayed))?;
    put_apps(LOST_NS, store, identity, Some(&lost))
}

/// The App IDs whose record the client `client_id` got the first grant for.
pub(super) fn apps_of(grants: &[GrantInfo], client_id: &str) -> Vec<[u8; 16]> {
    let capabilities = grants
        .iter()
        .flat_map(|grant| grant.capabilities.split(','));
    let named = capabilities.filter_map(|capability| {
        let path = capability.split(':').next()?;
        let app_id = path.rsplit('/').next()?.strip_suffix(".json")?;
        let app_id = zbase32_decode(app_id).ok()?;
        (app_record_path(&app_id) == path).then_some(app_id)
    });
    named
        .filter(|app_id| owner(grants, app_id) == Some(client_id))
        .collect()
}

/// The client that got the first grant to write the app's record, as an approval gives it. Clients
/// choose the paths they ask for, and an App ID is known to no other before its app asks.
fn owner<'a>(grants: &'a [GrantInfo], app_id: &[u8; 16]) -> Option<&'a str> {
    first_granted(grants, app_id, 0..=u64::MAX)
}

/// What the user knows the app by: its [`owner`], or [`unnamed_app`] when the grant names none.
/// `None` without a grant.
fn name_of(grants: &[GrantInfo], app_id: &[u8; 16]) -> Option<String> {
    let is_granted = grants.iter().any(|grant| grants_record(grant, app_id));
    let name = || owner(grants, app_id).map_or_else(|| unnamed_app(app_id), str::to_owned);
    is_granted.then(name)
}

/// The client that got the first grant to write the app's record in the time `issued`.
fn first_granted<'a>(
    grants: &'a [GrantInfo],
    app_id: &[u8; 16],
    issued: std::ops::RangeInclusive<u64>,
) -> Option<&'a str> {
    grants
        .iter()
        .filter(|grant| issued.contains(&grant.issued_at) && grants_record(grant, app_id))
        .min_by_key(|grant| grant.issued_at)
        .map(|grant| grant.client_id.as_str())
        .filter(|client_id| !client_id.starts_with(UNNAMED_APP))
}

/// Whether `grant` lets its client write the app's record.
fn grants_record(grant: &GrantInfo, app_id: &[u8; 16]) -> bool {
    let named = format!("{}:rw", app_record_path(app_id));
    let mut capabilities = grant.capabilities.split(',');
    capabilities.any(|capability| capability == named)
}

/// The names of these apps, each once. Only active grants are known: an app without one has no
/// name here.
fn names_of(grants: &[GrantInfo], app_ids: &[[u8; 16]]) -> Vec<String> {
    let mut names = Vec::new();
    for name in app_ids.iter().filter_map(|app_id| name_of(grants, app_id)) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

fn apps_in(
    ns: &str,
    store: &Arc<SqliteStore>,
    identity: &str,
) -> Result<Option<Vec<[u8; 16]>>, PubkyCoreError> {
    let apps = store.get(ns, identity.as_bytes()).map_err(store_error)?;
    Ok(apps.map(|apps| apps.as_chunks::<16>().0.to_vec()))
}

pub(super) fn put_apps(
    ns: &str,
    store: &Arc<SqliteStore>,
    identity: &str,
    apps: Option<&[[u8; 16]]>,
) -> Result<(), PubkyCoreError> {
    let mut batch = WriteBatch::new();
    let key = identity.as_bytes().to_vec();
    match apps {
        Some(apps) => batch.put(ns, key, apps.concat()),
        None => batch.delete(ns, key),
    }
    .map_err(|error| validation(format!("restored apps: {error}")))?;
    store.commit(batch).map_err(store_error)
}
