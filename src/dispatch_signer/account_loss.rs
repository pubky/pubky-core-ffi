//! Whether the identity's Dispatch lost its account (Dispatch spec 6.5 and 12.6, signer host guide
//! 2.9). An outage is no loss, however long it lasts: only an answer that the Dispatch signed for
//! this question counts.

use pubky_dispatch_client::client::answers::AppsAnswer;
use pubky_dispatch_client::{ClientError, Credentials, DispatchClient};
use pubky_dispatch_core::http::{ErrorCode, NoticeReason, RecoveryNotice};
use pubky_dispatch_core::keys::IdentityKey;
use pubky_dispatch_core::records::{IdentityDoc, SignerBackup, IDENTITY_PATH, SIGNER_BACKUP_PATH};

use super::*;

/// What this install's last start was made for, by identity ([`Started`]). There is no note for a
/// start that a backup brought.
const STARTED_NS: &str = "pubky-core-ffi/dispatch-started";

/// What a start of the account was made for: the account as the Dispatch had it then.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Started {
    /// The creation of the account and the hash of the version served, if any was.
    served: Option<(u64, [u8; 32])>,
    /// The note is written before the signer has the start. So when that is to replace one that a
    /// backup brought, this is the ID of its signer, and the note doesn't count as long as that is
    /// the signer.
    replaced: Option<[u8; 16]>,
}

impl Started {
    /// Whether it was made for the `account` that the Dispatch has now. That can have gone on to the
    /// newest version that `signer` knows.
    fn is_for(&self, account: &Account, signer: &Signer) -> Result<bool, PubkyCoreError> {
        let Some((created, version)) = self.served else {
            return Ok(false);
        };
        let is_same = account.served.as_ref().map(IdentityDoc::hash) == Some(version);
        Ok(account.created == Some(created) && (is_same || account.has_newest(signer)?))
    }
}

/// The identity's account, as its Dispatch and the signed copies of `identity.json` have it.
pub(super) struct Account {
    /// The Dispatch that the newest copy names.
    pub(super) origin: String,
    /// The install that signed the version served, or the newest one of a lost account.
    pub(super) signer: [u8; 16],
    /// The generation of the newest version.
    pub(super) generation: u64,
    /// The version served, if any is.
    served: Option<IdentityDoc>,
    /// When the account at the Dispatch was created.
    created: Option<u64>,
    /// Whether the Dispatch signs with another key than the newest version names.
    has_new_key: bool,
    /// Whether the signer's backup holds that version.
    pub(super) backed_up: bool,
    /// Whether it is before the published copy, which names this Dispatch, and of an earlier
    /// generation. A version is published once the Dispatch took it, so its operator went back
    /// behind a start.
    ///
    /// Neither the backup nor this install's records say that: a start can be in them that the
    /// Dispatch never had, or that another one had, while the account goes on without it. A start
    /// can also be published late, once the account is back. So it isn't said either once a later
    /// version was signed for that one, or while the backup holds the version served, as a start
    /// writes its backup first.
    is_behind_published: bool,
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
    /// Whether the Dispatch has the account from before a start that was signed since and that is
    /// not published. Another device may sign for that account.
    pub(super) fn is_before_start(&self) -> bool {
        let served = self.served.as_ref();
        !self.is_behind_published
            && served.is_some_and(|served| served.generation() < self.generation)
    }

    /// Whether the Dispatch has the account from before the start that `signer` has under way, and
    /// that isn't what the start was made for.
    ///
    /// The newest version that the signer knows is the one before a start that it made itself. A
    /// start that a backup brought is that version.
    pub(super) fn is_back(
        &self,
        signer: &Signer,
        store: &Arc<SqliteStore>,
    ) -> Result<bool, PubkyCoreError> {
        let known = signer.identity_doc().map_err(signer_error)?;
        let known = known.as_ref().map(IdentityDoc::generation);
        let served = self.served.as_ref().map(IdentityDoc::generation);
        Ok(served.is_some()
            && match started_for(signer, store)? {
                Some(started) => served <= known && !started.is_for(self, signer)?,
                None => served < known,
            })
    }

    /// Whether the Dispatch has a later version than the newest one that `signer` knows.
    fn is_ahead(&self, signer: &Signer) -> Result<bool, PubkyCoreError> {
        let known = signer.identity_doc().map_err(signer_error)?;
        Ok(self.served.as_ref().map(place) > known.as_ref().map(place))
    }

    /// Whether another install signed since the newest version that `signer` knows, and the backup
    /// shows it. The signer looks there before it declares a loss, and stops for that install.
    pub(super) fn is_replaced(&self, signer: &Signer) -> Result<bool, PubkyCoreError> {
        Ok(self.backed_up && self.signer != signer.install_id() && self.is_ahead(signer)?)
    }

    /// Whether the Dispatch has another version in the place of the newest one that `signer` knows, or
    /// before it. The signer restores no such version.
    pub(super) fn is_other(&self, signer: &Signer) -> Result<bool, PubkyCoreError> {
        Ok(self.served.is_some() && !self.has_newest(signer)? && !self.is_ahead(signer)?)
    }

    /// Note before this install starts it again what it does that for ([`Started`]).
    pub(super) fn note_start(
        &self,
        store: &Arc<SqliteStore>,
        identity: &str,
        replaced: Option<[u8; 16]>,
    ) -> Result<(), PubkyCoreError> {
        let served = self.served.as_ref().map(IdentityDoc::hash);
        let started = Started {
            served: self.created.zip(served),
            replaced,
        };
        let error = |error: String| validation(format!("start: {error}"));
        let note = serde_json::to_vec(&started).map_err(|failed| error(failed.to_string()))?;
        let mut batch = WriteBatch::new();
        batch
            .put(STARTED_NS, identity.as_bytes().to_vec(), note)
            .map_err(|failed| error(failed.to_string()))?;
        store.commit(batch).map_err(store_error)
    }

    /// Whether the Dispatch has the start that a backup brought to `signer`. It had arrived then, as
    /// the survey before each restore stops at any other.
    fn has_restored(
        &self,
        signer: &Signer,
        store: &Arc<SqliteStore>,
    ) -> Result<bool, PubkyCoreError> {
        Ok(self.has_newest(signer)? && started_for(signer, store)?.is_none())
    }

    /// Whether the Dispatch has the newest version that `signer` knows.
    fn has_newest(&self, signer: &Signer) -> Result<bool, PubkyCoreError> {
        let known = signer.identity_doc().map_err(signer_error)?;
        let known = known.as_ref().map(IdentityDoc::hash);
        Ok(known.is_some() && known == self.served.as_ref().map(IdentityDoc::hash))
    }
}

/// What `signer` made its start for. `None` for a start that a backup brought.
pub(super) fn started_for(
    signer: &Signer,
    store: &Arc<SqliteStore>,
) -> Result<Option<Started>, PubkyCoreError> {
    let identity = zbase32_encode(&signer.identity());
    let note = store.get(STARTED_NS, identity.as_bytes());
    let Some(note) = note.map_err(store_error)? else {
        return Ok(None);
    };
    let started: Started =
        serde_json::from_slice(&note).map_err(|error| validation(format!("start: {error}")))?;
    Ok((started.replaced != Some(signer.install_id())).then_some(started))
}

/// Before this install restores the account: no start that its records have then is its own.
pub(super) fn forget_start(store: &Arc<SqliteStore>, identity: &str) -> Result<(), PubkyCoreError> {
    let mut batch = WriteBatch::new();
    batch
        .delete(STARTED_NS, identity.as_bytes().to_vec())
        .map_err(|error| validation(format!("start: {error}")))?;
    store.commit(batch).map_err(store_error)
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

/// Whether the Dispatch went back behind the start that is published
/// ([`Account::is_behind_published`]). Without an answer nothing says so.
pub(super) async fn went_back(signer: &Signer, env: &SignerEnv, keypair: &Keypair) -> bool {
    let account = account(Some(signer), env, keypair).await;
    account.is_ok_and(|account| account.is_some_and(|account| account.is_behind_published))
}

/// Whether `signer` started the account again and its Dispatch hasn't taken that yet.
pub(super) fn is_starting(signer: &Signer) -> bool {
    matches!(signer.status(), SignerStatus::Recovering { .. })
}

/// Go on with the start that `signer` has under way, unless the operator of the Dispatch brought
/// back the account from before it.
///
/// The start isn't for that account. The Dispatch refuses it, or takes it in the place of what was
/// signed since. So nothing is sent, and this install waits until another one signs a version for
/// the account that is back, or until the user starts it once more if a start is published.
pub(super) async fn go_on_with_start(
    signer: &mut Signer,
    env: &SignerEnv,
    store: &Arc<SqliteStore>,
    keypair: &Keypair,
) -> Result<Result<(), SignerError>, PubkyCoreError> {
    let account = account(Some(signer), env, keypair).await;
    let Some(account) = account.map_err(signer_error)? else {
        return Ok(signer.resume().await);
    };
    if matches!(account.lost, Some(Loss::ForNow)) {
        return Err(may_come_back());
    }
    if account.is_back(signer, store)? {
        let code = match account.is_replaced(signer)? {
            true => REFUSED_OTHER_SIGNER,
            false if account.is_behind_published => REFUSED_ACCOUNT_LOST,
            false => REFUSED_RESTORE,
        };
        let why = "the Dispatch has the account from before its start back";
        return Err(refused(code, why));
    }
    Ok(signer.resume().await)
}

/// Have `signer` give its start up for the install that signed since ([`Account::is_replaced`]).
///
/// The signer does so when it is to declare a loss and reads that in the backup. No Dispatch has
/// an empty address, so the signer goes no further when the backup says something else by now.
pub(super) async fn give_up_start(signer: &mut Signer) -> Result<(), SignerError> {
    let confirmed = UserConfirmed::shown_and_confirmed();
    match signer.declare_provider_loss("", confirmed).await {
        Err(SignerError::NotNamed { .. }) => Ok(()),
        declared => declared.and(Err(Refusal::Recovering.into())),
    }
}

/// The operator of the Dispatch may still bring the account back: the next call asks again.
pub(super) fn may_come_back() -> PubkyCoreError {
    let waits = "the operator of the Dispatch may still bring the account back";
    pending_error(validation(waits))
}

/// The refusal code when the Dispatch refused the start that `signer` has under way with `error`,
/// so that it can't go on, or `None` when the next call goes on with it.
///
/// A start is made for the account as the Dispatch had it then (Dispatch account binding 3), and
/// the signer keeps to it. Why the Dispatch doesn't take it any more is what became of the account
/// since, and its answer to the start doesn't tell that: after five minutes it only says that the
/// start expired.
pub(super) async fn start_refused(
    signer: &Signer,
    env: &SignerEnv,
    store: &Arc<SqliteStore>,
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
        ClientError::BadServiceSignature { .. } => true,
        _ => false,
    };
    if !refused || !is_starting(signer) {
        return None;
    }
    let Ok(account) = account(Some(signer), env, keypair).await else {
        return None;
    };
    // Something before the Dispatch can fail like that too. A start made here doesn't tell the two
    // apart, as its account is lost until it arrives.
    let may_be_down =
        matches!(error, ClientError::BadServiceSignature { status } if *status >= 500);
    if may_be_down
        && started_for(signer, store).ok()?.is_some()
        && !account.as_ref().is_some_and(|account| account.has_new_key)
    {
        return None;
    }
    match account {
        Some(account) => match account.lost {
            Some(Loss::ForGood) => Some(REFUSED_ACCOUNT_LOST),
            Some(Loss::ForNow) => None,
            // Nothing became of the account, so the error was about something else.
            None if account.has_restored(signer, store).ok()? => None,
            // It came back just now.
            None if account.signer == signer.install_id()
                || account.is_back(signer, store).ok()? && !account.is_replaced(signer).ok()? =>
            {
                Some(REFUSED_RESTORE)
            }
            // It started the account before.
            None => Some(REFUSED_OTHER_SIGNER),
        },
        None => Some(REFUSED_OTHER_SIGNER),
    }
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
    let published_at = published
        .as_ref()
        .map(|doc| (doc.inbox().url.clone(), place(doc)));
    // Of two at the same place, the published one counts.
    let backed_up = backup.as_ref().map(IdentityDoc::hash);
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
        created: None,
        has_new_key: false,
        backed_up: false,
        is_behind_published: false,
        lost: Some(Loss::ForGood),
    };

    let client = |service_key| {
        let key = Arc::new(key());
        let credentials = Credentials::Signer { identity, key };
        let (transport, clock) = (env.transport.clone(), env.clock.clone());
        DispatchClient::new(origin, identity, credentials, service_key, transport, clock)
    };
    let observed = client(None)?.observe_account().await?;
    account.created = observed.body().created;
    account.has_new_key = observed.body().service_key != newest.inbox().service_key;
    let Some(created) = account.created else {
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
            account.backed_up = backed_up == Some(served.hash());
            let (generation, version) = place(&served);
            account.is_behind_published = !account.backed_up
                && published_at.is_some_and(|(url, published)| {
                    url == *origin && generation < published.0 && version < published.1
                });
            let went_back = Some(place(&served)) < delivered;
            if !went_back {
                account.signer = served.body().signer;
            }
            account.served = Some(served);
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
