use pubky_dispatch_client::testing::Fault;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::records::{app_record_path, Limits, IDENTITY_PATH, SIGNER_BACKUP_PATH};
use pubky_dispatch_signer::{Alert, BackupFound, KeyRecoveryStop};

use super::*;
use crate::dispatch_signer::restore::{
    answer, finish_restored, note_restored, put_apps, restore_error, unfinished, Replaces, Signs,
    RESTORING_NS,
};

pub(super) type Read = Result<Option<Vec<u8>>, TransportError>;
/// A fault of the Dispatch at a path, after that many requests.
type MakeFault = fn(String, usize) -> Fault;

/// How a write fails.
#[derive(Clone, Copy, Debug)]
pub(super) enum Failed {
    /// It never arrived.
    Unsent,
    /// It arrived, and its answer was lost.
    AnswerLost,
}

/// The Homeserver, with some of its answers replaced.
pub(super) struct Faulty<R, W> {
    pub(super) real: Arc<dyn Homeserver>,
    pub(super) read: R,
    pub(super) write: W,
}

impl<R, W> Homeserver for Faulty<R, W>
where
    R: Fn(&str) -> Option<Read> + Send + Sync,
    W: Fn(&str) -> Option<Failed> + Send + Sync,
{
    fn get(&self, path: &str) -> BoxFuture<'_, Read> {
        match (self.read)(path) {
            Some(answer) => Box::pin(std::future::ready(answer)),
            None => self.real.get(path),
        }
    }
    fn put(&self, path: &str, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>> {
        match (self.write)(path) {
            None => self.real.put(path, bytes),
            Some(Failed::Unsent) => Box::pin(std::future::ready(Err(offline()))),
            Some(Failed::AnswerLost) => {
                let put = self.real.put(path, bytes);
                Box::pin(async move { put.await.and(Err(offline())) })
            }
        }
    }
    fn delete(&self, path: &str) -> BoxFuture<'_, Result<(), TransportError>> {
        self.real.delete(path)
    }
}

pub(super) fn offline() -> TransportError {
    TransportError::Other("offline".into())
}

/// What [`dispatch_restore`] and [`dispatch_take_over_signing`] do with the grants listed.
pub(super) async fn restore(
    here: &mut Option<Signer>,
    env: &SignerEnv,
    store: &Arc<SqliteStore>,
    keypair: &Keypair,
    replaces: &Replaces,
    grants: &[GrantInfo],
    confirmed: Option<&str>,
) -> Result<Signs, PubkyCoreError> {
    let listed = async || Ok(grants.to_vec());
    restore_listing(here, env, store, keypair, replaces, listed, confirmed).await
}

/// [`restore`], with the grants as the Homeserver lists them then.
async fn restore_listing(
    here: &mut Option<Signer>,
    env: &SignerEnv,
    store: &Arc<SqliteStore>,
    keypair: &Keypair,
    replaces: &Replaces,
    grants: impl AsyncFnOnce() -> Result<Vec<GrantInfo>, PubkyCoreError>,
    confirmed: Option<&str>,
) -> Result<Signs, PubkyCoreError> {
    use crate::dispatch_signer::restore::restore;

    let restored = restore(here, env, store, keypair, replaces, grants, confirmed).await;
    restored.map(|(signs, _)| signs)
}

pub(super) fn grant_of(client_id: &str, app_id: &[u8; 16]) -> GrantInfo {
    GrantInfo {
        grant_id: pubky::GrantId::generate(),
        client_id: client_id.into(),
        capabilities: format!("/pub/x/:r,{}:rw", app_record_path(app_id)),
        issued_at: 10,
        expires_at: 0,
        kind: Default::default(),
        parent_id: None,
    }
}

/// An identity that the install `first` enrolled at its Dispatch, with one app connected. Another
/// install becomes its signer, because it remembers the ID of `first` or because the user has it
/// take over.
pub(super) struct Enrolled {
    pub(super) scripted: Scripted,
    pub(super) keypair: Keypair,
    dir: PathBuf,
    pub(super) first: Signer,
    pub(super) app_id: [u8; 16],
    pub(super) grants: Vec<GrantInfo>,
    take_over: bool,
}

impl Enrolled {
    pub(super) async fn new(take_over: bool) -> Self {
        let keypair = Keypair::random();
        let scripted = Scripted::new(&keypair);
        Self::on(scripted, keypair, take_over).await
    }

    /// [`Enrolled::new`] at a Dispatch that takes no more than `app_limit` apps.
    pub(super) async fn with_app_limit(app_limit: u64, take_over: bool) -> Self {
        let keypair = Keypair::random();
        let scripted = Scripted::new(&keypair);
        scripted.dispatch.set_enroll_limits(Limits {
            app_limit,
            ..Limits::default()
        });
        Self::on(scripted, keypair, take_over).await
    }

    pub(super) async fn on(scripted: Scripted, keypair: Keypair, take_over: bool) -> Self {
        let dir = std::env::temp_dir().join(format!("dispatch-restore-{}", unix_now_nanos()));
        let store = open_store(dir.join("first").to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let mut first = scripted.create(&store, &keypair).await;
        first.resume().await.unwrap();
        let mut enrolled = Self {
            scripted,
            keypair,
            dir,
            first,
            app_id: [0; 16],
            grants: Vec::new(),
            take_over,
        };
        enrolled.app_id = enrolled.connect("to.bitkit").await;
        let mut copied = enrolled.grants[0].clone();
        copied.client_id = "copies.the.path".into();
        copied.issued_at += 10;
        enrolled.grants.insert(0, copied);
        enrolled
    }

    /// The app `client_id` connects at the install `first`, with a new App ID. Neither the
    /// Homeserver nor the Dispatch shows its certificate, so a recovery with the key alone loses it.
    pub(super) async fn connect(&mut self, client_id: &str) -> [u8; 16] {
        let (relay, _) = loopback_relay().await;
        let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
        let (link, _) = app_link(&keys, client_id, &["paykit_pay", "paykit_contacts"]);
        let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
        let store = self.store("first");
        confirm_and_approve(&mut self.first, &self.keypair, &store, &link)
            .await
            .unwrap();
        join(&self.scripted.dispatch, &keys, &self.first);
        let app_id = keys.app_id_bytes();
        let dispatch = &self.scripted.dispatch;
        dispatch.show_listed_cert(app_id, serde_json::Value::Null);
        self.grants.push(grant_of(client_id, &app_id));
        app_id
    }

    /// [`Enrolled::connect`] by a signer that takes any client ID.
    async fn connect_named(&mut self, client_id: &str) -> [u8; 16] {
        let keys = AppKeys::generate().unwrap();
        let app_id = keys.app_id_bytes();
        let auth = AuthRequest {
            client_id: client_id.into(),
            client_key: Keypair::random().public_key().to_bytes(),
            caps: format!("{}:rw", app_record_path(&app_id)),
            secret: [5; 32],
        };
        let scopes = ["paykit_pay", "paykit_contacts"].map(String::from);
        let body = AppRequestBody::new(&keys, scopes.to_vec(), &auth);
        let request = AppRequest::sign(&keys, body).unwrap();
        let review = self.first.review(request.signed(), &auth).unwrap();
        self.first.approve(review).await.unwrap();
        self.first.resume().await.unwrap();
        join(&self.scripted.dispatch, &keys, &self.first);
        self.grants.push(grant_of(client_id, &app_id));
        app_id
    }

    /// The signer that `store` holds.
    pub(super) async fn open(&self, store: &Arc<SqliteStore>) -> Result<Signer, SignerError> {
        let env = self.scripted.env(store);
        Signer::open(env, keyring(&self.keypair).unwrap()).await
    }

    /// The signer that `store` holds, while there is still no backup, as for
    /// [`Enrolled::key_alone`]. With one, a recovery with the key alone would be outdated.
    pub(super) async fn open_key_alone(
        &self,
        store: &Arc<SqliteStore>,
    ) -> Result<Signer, SignerError> {
        let env = self.env(store, no_backup, |_| None);
        Signer::open(env, keyring(&self.keypair).unwrap()).await
    }

    pub(super) fn env(
        &self,
        store: &Arc<SqliteStore>,
        read: impl Fn(&str) -> Option<Read> + Send + Sync + 'static,
        write: impl Fn(&str) -> Option<Failed> + Send + Sync + 'static,
    ) -> SignerEnv {
        let mut env = self.scripted.env(store);
        env.homeserver = Arc::new(Faulty {
            real: env.homeserver.clone(),
            read,
            write,
        });
        env
    }

    /// The next start of the app: what [`dispatch_resume`] does with the signer it opened. Returns
    /// how many approvals it delivered.
    pub(super) async fn resumed(
        &self,
        store: &Arc<SqliteStore>,
        signer: &mut Signer,
    ) -> Result<u32, PubkyCoreError> {
        let (env, keypair) = (self.scripted.env(store), &self.keypair);
        let grants = async || Ok(self.grants.clone());
        let (mut tried, pieces) = (Vec::new(), &mut Vec::new());
        resume_signer(signer, &env, keypair, store, grants, &mut tried, pieces).await?;
        delivered(tried)
    }

    /// [`finish_restored`], with the apps' `grants`.
    pub(super) async fn finishes(
        &self,
        store: &Arc<SqliteStore>,
        signer: &mut Signer,
        grants: impl AsyncFnOnce() -> Result<Vec<GrantInfo>, PubkyCoreError>,
    ) -> Result<(), PubkyCoreError> {
        let env = self.scripted.env(store);
        finish_restored(store, &env, &self.keypair, signer, grants).await
    }

    /// What [`dispatch_app_enrolled`] answers for the install whose records are in `name`.
    pub(super) fn says_enrolled(&self, name: &str, client_id: &str) -> bool {
        let path = self.dir.join(name).to_str().unwrap().to_owned();
        let key = "ab".repeat(32);
        dispatch_app_enrolled(client_id.into(), self.identity(), path, key).unwrap()
    }

    /// What [`dispatch_enrolled_apps`] answers for it.
    pub(super) fn lists(&self, name: &str) -> Vec<String> {
        let path = self.dir.join(name).to_str().unwrap().to_owned();
        dispatch_enrolled_apps(self.identity(), path, "ab".repeat(32)).unwrap()
    }

    /// What [`dispatch_name_app`] answers for it.
    fn names(&self, name: &str, app_id: &[u8; 16], client_id: &str) -> bool {
        let path = self.dir.join(name).to_str().unwrap().to_owned();
        let (app_id, key) = (hex::encode(app_id), "ab".repeat(32));
        dispatch_name_app(app_id, client_id.into(), self.identity(), path, key).unwrap()
    }

    /// What [`dispatch_install_id`] answers for it.
    pub(super) async fn install_id(&self, name: &str) -> Option<String> {
        install_id(&self.keypair, self.dir.join(name)).await
    }

    /// The user revokes the app `client_id` with the signer that `store` holds.
    pub(super) async fn revokes(
        &self,
        store: &Arc<SqliteStore>,
        client_id: &str,
    ) -> Result<bool, PubkyCoreError> {
        let env = self.scripted.env(store);
        let grants = || std::future::ready(Ok(self.grants.clone()));
        let pieces = &mut Vec::new();
        revoke_app(env, store, &self.keypair, client_id, grants, pieces).await
    }

    pub(super) fn store(&self, name: &str) -> Arc<SqliteStore> {
        open_store(self.dir.join(name).to_str().unwrap(), &"ab".repeat(32)).unwrap()
    }

    /// The signer the Dispatch names now.
    pub(super) async fn named(&self) -> [u8; 16] {
        let env = self.scripted.env(&self.store("reader"));
        let survey = Signer::survey_key_recovery_new(env, keyring(&self.keypair).unwrap()).await;
        survey.unwrap().signer
    }

    pub(super) fn identity(&self) -> String {
        self.keypair.public_key().z32()
    }

    /// Restore on `store`, with some answers of the Homeserver replaced.
    pub(super) async fn restore(
        &self,
        store: &Arc<SqliteStore>,
        read: impl Fn(&str) -> Option<Read> + Send + Sync + 'static,
        write: impl Fn(&str) -> Option<Failed> + Send + Sync + 'static,
    ) -> (Option<Signer>, Result<Signs, PubkyCoreError>) {
        self.restore_confirmed(store, None, read, write).await
    }

    /// [`Enrolled::restore`] without a backup. `confirmed` is the survey the user accepted.
    pub(super) async fn key_alone(
        &self,
        store: &Arc<SqliteStore>,
        confirmed: Option<&str>,
    ) -> (Option<Signer>, Result<Signs, PubkyCoreError>) {
        self.restore_confirmed(store, confirmed, no_backup, |_| None)
            .await
    }

    /// What lets another install become the signer.
    pub(super) fn replaces(&self) -> Replaces {
        match self.take_over {
            true => Replaces::Any,
            false => Replaces::Remembered(Some(hex::encode(self.first.install_id()))),
        }
    }

    async fn restore_confirmed(
        &self,
        store: &Arc<SqliteStore>,
        confirmed: Option<&str>,
        read: impl Fn(&str) -> Option<Read> + Send + Sync + 'static,
        write: impl Fn(&str) -> Option<Failed> + Send + Sync + 'static,
    ) -> (Option<Signer>, Result<Signs, PubkyCoreError>) {
        let env = self.env(store, read, write);
        let mut here = None;
        let signs = restore(
            &mut here,
            &env,
            store,
            &self.keypair,
            &self.replaces(),
            &self.grants,
            confirmed,
        )
        .await;
        (here, signs)
    }

    /// Restore on `store`, which signs then. Returns the clients to connect again.
    pub(super) async fn restored(&self, store: &Arc<SqliteStore>, label: &str) -> Vec<String> {
        let (signer, signs) = self.restore(store, |_| None, |_| None).await;
        assert_eq!(signs.unwrap(), Signs::This, "{label}");
        self.signs(store, signer.unwrap(), label).await
    }

    /// [`Enrolled::restored`] with nothing but the key, while the Dispatch shows every certificate:
    /// no app is lost, but the signer doesn't know the client IDs they were approved for.
    async fn restored_by_the_key(&self, store: &Arc<SqliteStore>, label: &str) -> Vec<String> {
        for cert in self.first.certificates().unwrap() {
            let shown = serde_json::to_value(cert.signed()).unwrap();
            let dispatch = &self.scripted.dispatch;
            dispatch.show_listed_cert(cert.app_id(), shown);
        }
        let (signer, signs) = self.key_alone(store, None).await;
        assert_eq!(signs.unwrap(), Signs::This, "{label}");
        self.signs(store, signer.unwrap(), label).await
    }

    pub(super) async fn signs(
        &self,
        store: &Arc<SqliteStore>,
        signer: Signer,
        label: &str,
    ) -> Vec<String> {
        assert_eq!(signer.status(), SignerStatus::Signing, "{label}");
        assert_eq!(self.named().await, signer.install_id(), "{label}");
        let answer = self.answers(store, Signs::This, Some(&signer));
        assert_eq!(answer["state"], "signing", "{label}");
        self.assert_backed_up(label).await;
        signer.close().await.unwrap();
        serde_json::from_value(answer["reconnect"].clone()).unwrap()
    }

    /// What [`dispatch_restore`] answers for `signs`.
    fn answers(
        &self,
        store: &Arc<SqliteStore>,
        signs: Signs,
        signer: Option<&Signer>,
    ) -> serde_json::Value {
        answer(signs, signer, store, &self.identity(), &self.grants).unwrap()
    }

    /// The backup is the one of the signer's newest version, so the next restore can use it.
    async fn assert_backed_up(&self, label: &str) {
        let env = self.scripted.env(&self.store("reader"));
        let survey = Signer::survey_key_recovery_new(env, keyring(&self.keypair).unwrap()).await;
        assert_eq!(survey.unwrap().backup, BackupFound::Matches, "{label}");
    }

    /// The Dispatch serves the app no more, and `identity.json` doesn't list it.
    pub(super) fn assert_removed(&self, app_id: &[u8; 16], label: &str) {
        let dispatch = &self.scripted.dispatch;
        assert!(dispatch.app(app_id).revoked_at.is_some(), "{label}");
        let doc = dispatch.identity_doc().unwrap();
        assert!(doc.listed_cert(app_id).is_none(), "{label}");
    }

    /// The app is as it was: the Dispatch serves it, and the install on `store` can revoke it.
    pub(super) fn assert_connected(&self, store: &Arc<SqliteStore>, label: &str) {
        let departed = self.scripted.dispatch.app(&self.app_id).departed;
        assert!(!departed, "{label}");
        let known = enrolled_apps(store, &self.identity(), "to.bitkit").unwrap();
        assert_eq!(known, [self.app_id], "{label}");
    }

    pub(super) async fn end(self) {
        self.first.close().await.unwrap();
        let _ = std::fs::remove_dir_all(self.dir);
    }
}

#[tokio::test]
async fn only_the_remembered_install_is_restored_and_its_app_stays_connected() {
    let enrolled = Enrolled::new(false).await;
    let store = enrolled.store("after");
    let env = enrolled.scripted.env(&store);
    let first = enrolled.first.install_id();
    let applied = enrolled.scripted.dispatch.applied().len();
    for remembered in [None, Some("00".repeat(16))] {
        let (mut here, replaces) = (None, Replaces::Remembered(remembered));
        let signs = restore(
            &mut here,
            &env,
            &store,
            &enrolled.keypair,
            &replaces,
            &[],
            None,
        )
        .await;
        assert_eq!(signs.unwrap(), Signs::Other);
        assert!(here.is_none());
        assert_eq!(enrolled.scripted.dispatch.applied().len(), applied);
        assert_eq!(enrolled.named().await, first);
    }

    assert!(enrolled.restored(&store, "remembered").await.is_empty());
    enrolled.assert_connected(&store, "remembered");
    // Revoking the app finds it by the client that got the grant first.
    let identity = enrolled.identity();
    let copied = enrolled_apps(&store, &identity, "copies.the.path").unwrap();
    assert!(copied.is_empty());
    assert!(is_enrolled(&store, &identity).unwrap());
    let named = enrolled.named().await;
    assert_ne!(named, first);
    // The next time there is nothing left to do.
    let applied = enrolled.scripted.dispatch.applied().len();
    assert!(enrolled.restored(&store, "again").await.is_empty());
    assert_eq!(enrolled.scripted.dispatch.applied().len(), applied);

    // The one from before, still there with its records and its ID, takes nothing back.
    let store = enrolled.store("first");
    enrolled.first.close().await.unwrap();
    let env = enrolled.scripted.env(&store);
    let (mut here, replaces) = (None, Replaces::Remembered(Some(hex::encode(first))));
    let signs = restore(
        &mut here,
        &env,
        &store,
        &enrolled.keypair,
        &replaces,
        &[],
        None,
    )
    .await;
    assert_eq!(signs.unwrap(), Signs::Other);
    here.unwrap().close().await.unwrap();
    let _ = std::fs::remove_dir_all(enrolled.dir);
}

#[tokio::test]
async fn an_install_has_an_id_only_once_it_signed_a_version() {
    // A new pubky: before its first enrollment, and with a version whose delivery failed.
    let keypair = Keypair::random();
    let scripted = Scripted::new(&keypair);
    let dir = std::env::temp_dir().join(format!("dispatch-id-{}", unix_now_nanos()));
    let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
    let signer = scripted.create(&store, &keypair).await;
    assert_eq!(signer.status(), SignerStatus::Enrolling);
    signer.close().await.unwrap();
    assert_eq!(install_id(&keypair, dir.clone()).await, None);
    scripted.lose_next_version();
    let env = scripted.env(&store);
    let mut signer = Signer::open(env, keyring(&keypair).unwrap()).await.unwrap();
    signer.resume().await.unwrap_err();
    assert_eq!(signer.status(), SignerStatus::Enrolling);
    let id = hex::encode(signer.install_id());
    signer.close().await.unwrap();
    assert_eq!(install_id(&keypair, dir.clone()).await, Some(id));
    let _ = std::fs::remove_dir_all(dir);

    // An approval after a reinstall, for a Dispatch that doesn't have the pubky's account.
    let enrolled = Enrolled::new(true).await;
    let elsewhere = Scripted {
        files: enrolled.scripted.files.clone(),
        ..Scripted::new(&enrolled.keypair)
    };
    let store = enrolled.store("elsewhere");
    let mut signer = elsewhere.create(&store, &enrolled.keypair).await;
    let _ = signer.resume().await;
    assert_eq!(signer.status(), SignerStatus::FirstEnrollmentHeld);
    signer.close().await.unwrap();
    assert_eq!(enrolled.install_id("elsewhere").await, None);

    // A take-over with the key alone, interrupted before it signed.
    let store = enrolled.store("after");
    let (signer, signs) = enrolled.key_alone(&store, None).await;
    close_any(signer).await;
    let survey = shown(signs, enrolled.app_id);
    enrolled.scripted.dispatch.fail_next(Fault::Unreachable {
        path: "/v1/enroll".into(),
        after: 0,
    });
    for signed in [false, true] {
        let (signer, signs) = enrolled.key_alone(&store, Some(&survey)).await;
        assert_eq!(signs.is_ok(), signed, "{signs:?}");
        close_any(signer).await;
        let signer = enrolled.open_key_alone(&store).await.unwrap();
        assert_eq!(signer.pending_key_recovery().is_none(), signed);
        let id = signed.then(|| hex::encode(signer.install_id()));
        signer.close().await.unwrap();
        assert_eq!(enrolled.install_id("after").await, id);
    }
    enrolled.end().await;
}

#[tokio::test]
async fn an_account_that_was_never_published_is_restored_and_published() {
    // The first approval stopped between the signer's backup and `identity.json`, and the records
    // got lost. Nobody else can finish it, and no approval can: the account is there.
    for take_over in [false, true] {
        let keypair = Keypair::random();
        let (scripted, identity) = (Scripted::new(&keypair), keypair.public_key());
        let dir = std::env::temp_dir().join(format!("dispatch-restore-{}", unix_now_nanos()));
        let store = |name| open_store(dir.join(name).to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let (first, other) = (store("first"), store("other"));
        scripted
            .create(&first, &keypair)
            .await
            .close()
            .await
            .unwrap();
        let mut env = scripted.env(&first);
        env.homeserver = Arc::new(Faulty {
            real: env.homeserver.clone(),
            read: |_: &str| None,
            write: |path: &str| (path == IDENTITY_PATH).then_some(Failed::Unsent),
        });
        let mut signer = Signer::open(env, keyring(&keypair).unwrap()).await.unwrap();
        signer.resume().await.unwrap_err();
        let first = signer.install_id();
        signer.close().await.unwrap();
        let published = || scripted.files.file(identity.to_bytes(), IDENTITY_PATH);
        assert!(published().is_none());

        let mut signer = scripted.create(&other, &keypair).await;
        let _ = signer.resume().await;
        assert_eq!(signer.status(), SignerStatus::FirstAccountPresent);
        signer.close().await.unwrap();

        let store = store("after");
        let env = scripted.env(&store);
        let (mut here, unknown) = (None, Replaces::Remembered(None));
        let signs = restore(&mut here, &env, &store, &keypair, &unknown, &[], None).await;
        assert_eq!(signs.unwrap(), Signs::Other);
        let replaces = match take_over {
            true => Replaces::Any,
            false => Replaces::Remembered(Some(hex::encode(first))),
        };
        let signs = restore(&mut here, &env, &store, &keypair, &replaces, &[], None).await;
        assert_eq!(signs.unwrap(), Signs::This);
        assert!(published().is_some());
        here.unwrap().close().await.unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[tokio::test]
async fn an_identity_without_a_dispatch_account_has_nothing_to_restore() {
    let dir = std::env::temp_dir().join(format!("dispatch-restore-{}", unix_now_nanos()));
    let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
    let keypair = Keypair::random();
    let env = Scripted::new(&keypair).env(&store);
    let mut here = None;
    for replaces in [Replaces::Remembered(None), Replaces::Any] {
        let signs = restore(&mut here, &env, &store, &keypair, &replaces, &[], None).await;
        assert_eq!(signs.unwrap(), Signs::None);
        assert!(here.is_none());
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_restore_or_take_over_leaves_a_first_enrollment_to_an_approval() {
    // The approval that made the signer ended before the identity was enrolled: before it asked the
    // Dispatch anything, or while it enrolled.
    for signed in [false, true] {
        for replaces in [Replaces::Remembered(None), Replaces::Any] {
            let label = format!("signed: {signed}, {replaces:?}");
            let dir = std::env::temp_dir().join(format!("dispatch-restore-{}", unix_now_nanos()));
            let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
            let keypair = Keypair::random();
            let scripted = Scripted::new(&keypair);
            let mut signer = scripted.create(&store, &keypair).await;
            if signed {
                scripted.dispatch.fail_next(Fault::Unreachable {
                    path: "/v1/enroll".into(),
                    after: 0,
                });
                signer.resume().await.unwrap_err();
            }
            signer.close().await.unwrap();
            // The user revoked the app that it was for.
            let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
            let identity = keypair.public_key().z32();
            save_pending(&store, &identity, &hash, &Pending::confirmed(&link)).unwrap();
            let grants = || std::future::ready(Ok(Vec::new()));
            let (env, pieces) = (scripted.env(&store), &mut Vec::new());
            let revoked = revoke_app(env, &store, &keypair, "to.bitkit", grants, pieces).await;
            assert!(revoked.unwrap(), "{label}");
            let enrolls = || {
                let sent = scripted.transport.requests();
                let enrolls = sent.iter().filter(|r| r.path_and_query.contains("/enroll"));
                enrolls.count()
            };
            let before = enrolls();
            let mut here = None;
            let env = scripted.env(&store);
            let signs = restore(&mut here, &env, &store, &keypair, &replaces, &[], None).await;
            assert_eq!(signs.unwrap(), Signs::None, "{label}");
            assert_eq!(enrolls(), before, "{label}");
            assert!(scripted.dispatch.identity_doc().is_none(), "{label}");
            here.unwrap().close().await.unwrap();
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[tokio::test]
async fn a_revocation_leaves_a_first_enrollment_to_an_approval() {
    let dir = std::env::temp_dir().join(format!("dispatch-revoke-{}", unix_now_nanos()));
    let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
    let keypair = Keypair::random();
    let (scripted, identity) = (Scripted::new(&keypair), keypair.public_key().z32());
    // The app came with a take-over that didn't get far, and an approval made the signer since.
    remember_app(&store, &identity, "app.example", [7; 16]).unwrap();
    put_revoking(&store, &identity, "app.example", true).unwrap();
    let mut signer = scripted.create(&store, &keypair).await;
    let pieces = &mut Vec::new();
    let revoked = revoke_open(&mut signer, &store, &identity, "app.example", pieces).await;
    let error = revoked.unwrap_err().to_string();
    assert!(error.contains("dispatch-pending/retry: "), "{error}");
    assert!(revoking(&store, &identity, "app.example").unwrap());
    assert!(scripted.dispatch.identity_doc().is_none());
    signer.close().await.unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

pub(super) fn no_backup(path: &str) -> Option<Read> {
    (path == SIGNER_BACKUP_PATH).then_some(Ok(None))
}

/// What the user is shown before the key alone goes on: the app would be lost.
pub(super) fn shown(signs: Result<Signs, PubkyCoreError>, app_id: [u8; 16]) -> String {
    match signs.unwrap() {
        Signs::Losing { lost, survey } => {
            assert_eq!(lost, [app_id]);
            survey
        }
        signs => panic!("{signs:?}"),
    }
}

/// While all tests run, the store can be too busy for a moment. A host tries again then, too.
fn store_busy<T>(result: &Result<T, PubkyCoreError>) -> bool {
    let error = result.as_ref().err().map(ToString::to_string);
    error.is_some_and(|error| {
        error.contains("dispatch-pending/retry: ") && error.contains("the store is unavailable")
    })
}

/// The deepest calls run on the library's runtime, as they do for a host. In a debug build they
/// don't fit the stack of a test's thread.
pub(super) async fn on_runtime(test: impl std::future::Future<Output = ()> + Send + 'static) {
    crate::TOKIO_RUNTIME.spawn(test).await.unwrap();
}

pub(super) async fn close_any(signer: Option<Signer>) {
    if let Some(signer) = signer {
        signer.close().await.unwrap();
    }
}

#[tokio::test]
async fn without_a_usable_backup_the_key_alone_restores_only_once_the_user_accepted_the_loss() {
    on_runtime(without_a_usable_backup(false)).await;
}

pub(super) async fn without_a_usable_backup(take_over: bool) {
    for backup in [None, Some(b"damaged".to_vec())] {
        let mut enrolled = Enrolled::new(take_over).await;
        let identity = enrolled.identity();
        let store = enrolled.store("after");
        let read = move |path: &str| (path == SIGNER_BACKUP_PATH).then(|| Ok(backup.clone()));
        let applied = enrolled.scripted.dispatch.applied().len();
        let mut survey = None;
        for confirmed in [None, Some("another survey")] {
            let restored = enrolled.restore_confirmed(&store, confirmed, read.clone(), |_| None);
            let (signer, signs) = restored.await;
            assert!(signer.is_none());
            let now = shown(signs, enrolled.app_id);
            assert!(survey.is_none_or(|before| before == now));
            survey = Some(now);
        }
        assert_eq!(enrolled.scripted.dispatch.applied().len(), applied);
        assert_eq!(enrolled.named().await, enrolled.first.install_id());

        // Another app connects meanwhile, so the user didn't see all of it.
        let (relay, _) = loopback_relay().await;
        let link = |client_id: &str| {
            let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
            let (link, _) = app_link(&keys, client_id, &["paykit_pay", "paykit_contacts"]);
            link.replace("https://httprelay.pubky.app/inbox/", &relay)
        };
        let (first, keypair) = (&mut enrolled.first, &enrolled.keypair);
        let before = open_store(
            enrolled.dir.join("first").to_str().unwrap(),
            &"ab".repeat(32),
        );
        confirm_and_approve(first, keypair, &before.unwrap(), &link("late.example"))
            .await
            .unwrap();
        let old = survey.as_deref();
        let restored = enrolled.restore_confirmed(&store, old, read.clone(), |_| None);
        let Ok(Signs::Losing { lost, survey }) = restored.await.1 else {
            panic!("it went on with what the user saw before");
        };
        assert_eq!(lost.len(), 2);
        assert_eq!(enrolled.named().await, enrolled.first.install_id());

        let restored = enrolled.restore_confirmed(&store, Some(&survey), read, |_| None);
        let (signer, signs) = restored.await;
        assert_eq!(signs.unwrap(), Signs::This);
        // The one without a grant can't be named.
        let reconnect = enrolled.signs(&store, signer.unwrap(), "key alone").await;
        assert_eq!(reconnect, ["to.bitkit"]);
        let known = enrolled_apps(&store, &identity, "to.bitkit").unwrap();
        assert!(known.is_empty());

        // Until the user connects it again.
        assert_eq!(enrolled.restored(&store, "again").await, ["to.bitkit"]);
        let env = enrolled.scripted.env(&store);
        let mut signer = Signer::open(env, keyring(&enrolled.keypair).unwrap())
            .await
            .unwrap();
        confirm_and_approve(&mut signer, &enrolled.keypair, &store, &link("to.bitkit"))
            .await
            .unwrap();
        signer.close().await.unwrap();
        assert!(enrolled.restored(&store, "connected").await.is_empty());
        enrolled.end().await;
    }
}

#[tokio::test]
async fn a_lost_app_is_named_although_another_one_of_its_client_stays_connected() {
    on_runtime(async {
        for take_over in [false, true] {
            lost_beside_another(take_over).await;
        }
    })
    .await;
}

/// The user has the app on two devices, and the Dispatch shows the certificate of the second one
/// only. Returns the survey that a restore on the store "after" with the key alone shows.
async fn on_two_devices(take_over: bool) -> (Enrolled, String) {
    let mut enrolled = Enrolled::new(take_over).await;
    let second = enrolled.connect("to.bitkit").await;
    let certs = enrolled.first.certificates().unwrap();
    let cert = certs.iter().find(|cert| cert.app_id() == second).unwrap();
    let cert = serde_json::to_value(cert.signed()).unwrap();
    enrolled.scripted.dispatch.show_listed_cert(second, cert);
    let (_, signs) = enrolled.key_alone(&enrolled.store("after"), None).await;
    let survey = shown(signs, enrolled.app_id);
    (enrolled, survey)
}

async fn lost_beside_another(take_over: bool) {
    let (enrolled, survey) = on_two_devices(take_over).await;
    let store = enrolled.store("after");
    let (signer, signs) = enrolled.key_alone(&store, Some(&survey)).await;
    assert_eq!(signs.unwrap(), Signs::This);
    let reconnect = enrolled.signs(&store, signer.unwrap(), "lost").await;
    assert_eq!(reconnect, ["to.bitkit"]);
    assert_eq!(enrolled.lists("after"), ["to.bitkit"]);

    // Until the user connects it again.
    assert_eq!(enrolled.restored(&store, "again").await, ["to.bitkit"]);
    enrolled.approves(&store, "to.bitkit").await.1.unwrap();
    assert!(enrolled.restored(&store, "connected").await.is_empty());
    enrolled.end().await;
}

#[tokio::test]
async fn a_lost_app_connected_again_before_its_restore_was_finished_is_named_no_more() {
    on_runtime(async {
        for resumes in [false, true] {
            connected_before_the_restore_finished(resumes).await;
        }
    })
    .await;
}

/// The user approves the app again, or a resume goes on with that.
async fn connected_before_the_restore_finished(resumes: bool) {
    let (enrolled, survey) = on_two_devices(false).await;
    let (store, identity) = (enrolled.store("after"), enrolled.identity());
    // The Dispatch can't be reached for the restore, nor when the app starts again.
    let unreachable = || {
        enrolled.scripted.dispatch.fail_next(Fault::Unreachable {
            path: "/v1/enroll".into(),
            after: 0,
        });
    };
    unreachable();
    let (signer, signs) = enrolled.key_alone(&store, Some(&survey)).await;
    signs.unwrap_err();
    close_any(signer).await;
    unreachable();
    let mut signer = enrolled.open_key_alone(&store).await.unwrap();
    assert!(signer.pending_key_recovery().is_some());
    let (keys, (relay, _)) = (AppKeys::generate().unwrap(), loopback_relay().await);
    let (link, _) = app_link(&keys, "to.bitkit", &["paykit_pay", "paykit_contacts"]);
    let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
    if resumes {
        confirm(&signer, &store, &identity, &link).unwrap();
        enrolled.resumed(&store, &mut signer).await.unwrap_err();
    } else {
        let grants = async || Ok(enrolled.grants.clone());
        let finished = enrolled.finishes(&store, &mut signer, grants).await;
        finished.unwrap_err();
        let approved = confirm_and_approve(&mut signer, &enrolled.keypair, &store, &link).await;
        approved.unwrap();
    }
    signer.close().await.unwrap();
    let doc = enrolled.scripted.dispatch.identity_doc().unwrap();
    assert!(doc.listed_cert(&keys.app_id_bytes()).is_some());
    let reconnect = enrolled.restored(&store, "connected").await;
    assert!(reconnect.is_empty(), "resumes: {resumes}, {reconnect:?}");
    enrolled.end().await;
}

#[tokio::test]
async fn a_lost_app_is_named_until_an_approval_reached_the_one_that_replaces_it() {
    on_runtime(async {
        for renews in [false, true] {
            replaced_without_a_grant(renews).await;
        }
    })
    .await;
}

/// The replacement is a new app, or one with another client ID that asks for the lost one's.
async fn replaced_without_a_grant(renews: bool) {
    let (mut enrolled, survey) = on_two_devices(false).await;
    let (store, identity) = (enrolled.store("after"), enrolled.identity());
    let (signer, _) = enrolled.key_alone(&store, Some(&survey)).await;
    let reconnect = enrolled.signs(&store, signer.unwrap(), "lost").await;
    assert_eq!(reconnect, ["to.bitkit"]);

    let keys = AppKeys::generate().unwrap();
    let link = |client: &str, relay: &str| {
        let (link, hash) = app_link(&keys, client, &["paykit_pay", "paykit_contacts"]);
        let link = link.replace("https://httprelay.pubky.app/inbox/", relay);
        (link, hash)
    };
    let keypair = &enrolled.keypair;
    let mut signer = enrolled.open(&store).await.unwrap();
    if renews {
        let (link, _) = link("other.example", &loopback_relay().await.0);
        let approved = confirm_and_approve(&mut signer, keypair, &store, &link).await;
        approved.unwrap();
        join(&enrolled.scripted.dispatch, &keys, &signer);
        let granted = grant_of("other.example", &keys.app_id_bytes());
        enrolled.grants.push(granted);
    }
    let (relay, _) = answering_relay("500 Internal Server Error", |_| {}).await;
    let (link, hash) = link("to.bitkit", &relay);
    let approved = confirm_and_approve(&mut signer, keypair, &store, &link).await;
    let error = approved.unwrap_err().to_string();
    assert!(error.contains("dispatch-pending/retry: "), "{error}");
    signer.close().await.unwrap();
    let doc = enrolled.scripted.dispatch.identity_doc().unwrap();
    assert!(doc.listed_cert(&keys.app_id_bytes()).is_some());
    assert_eq!(enrolled.restored(&store, "kept").await, ["to.bitkit"]);
    // Its hour is over.
    drop_pending(&store, &identity, &hash).unwrap();
    assert_eq!(enrolled.restored(&store, "dropped").await, ["to.bitkit"]);

    let granted = grant_of("to.bitkit", &keys.app_id_bytes());
    enrolled.grants.push(granted);
    assert!(enrolled.restored(&store, "connected").await.is_empty());
    enrolled.end().await;
}

#[tokio::test]
async fn a_lost_app_is_named_again_when_nobody_took_the_grant_that_was_sent() {
    on_runtime(replaced_by_an_app_that_never_came()).await;
}

async fn replaced_by_an_app_that_never_came() {
    let (mut enrolled, survey) = on_two_devices(false).await;
    let (store, identity) = (enrolled.store("after"), enrolled.identity());
    let (signer, _) = enrolled.key_alone(&store, Some(&survey)).await;
    let reconnect = enrolled.signs(&store, signer.unwrap(), "lost").await;
    assert_eq!(reconnect, ["to.bitkit"]);

    let (next, approved) = enrolled.approves(&store, "to.bitkit").await;
    approved.unwrap();
    // The app may still take it.
    assert!(enrolled.restored(&store, "sent").await.is_empty());
    let kept = kept_for_app(&store, &identity, "to.bitkit", &[]).unwrap();
    let [(hash, _, mut sent)] = <[_; 1]>::try_from(kept).ok().unwrap();
    sent.saved_at -= PENDING_TTL_SECS;
    put_pending(&store, &identity, &hash, &sent).unwrap();
    let mut signer = enrolled.open(&store).await.unwrap();
    enrolled.resumed(&store, &mut signer).await.unwrap();
    signer.close().await.unwrap();
    assert_eq!(enrolled.restored(&store, "expired").await, ["to.bitkit"]);

    // The app had it all the same, and used it only now.
    enrolled.grants.push(grant_of("to.bitkit", &next));
    assert!(enrolled.restored(&store, "used").await.is_empty());
    enrolled.end().await;
}

#[tokio::test]
async fn the_key_alone_restores_at_once_when_the_dispatch_shows_every_certificate() {
    let enrolled = Enrolled::new(false).await;
    let cert = enrolled.first.certificates().unwrap().remove(0);
    let shown = serde_json::to_value(cert.signed()).unwrap();
    let dispatch = &enrolled.scripted.dispatch;
    dispatch.show_listed_cert(enrolled.app_id, shown);
    let store = enrolled.store("after");
    let (signer, signs) = enrolled.key_alone(&store, None).await;
    assert_eq!(signs.unwrap(), Signs::This);
    let reconnect = enrolled.signs(&store, signer.unwrap(), "key alone").await;
    assert!(reconnect.is_empty());
    enrolled.assert_connected(&store, "key alone");
    enrolled.end().await;
}

#[tokio::test]
async fn records_that_cannot_be_read_are_left_as_they_are() {
    for (take_over, later) in [(false, false), (false, true), (true, false), (true, true)] {
        let enrolled = Enrolled::new(take_over).await;
        let store = enrolled.store("after");
        enrolled.restored(&store, "before").await;
        // As records of an earlier layout, which lack what a later one added, or of a later version,
        // which may have anything else in another form.
        if later {
            write_by_later_version(&store, &enrolled.identity());
        } else {
            edit_state(&store, &enrolled.identity(), |state| {
                state.remove("backed_up").unwrap();
            });
        }
        let saved = || {
            let identity = enrolled.identity();
            let records = [records_ns(&identity), apps_ns(&identity)];
            records.map(|ns| scan_all(&store, &ns).unwrap())
        };
        let (before, sent) = (saved(), enrolled.scripted.transport.requests().len());
        let refusal = match later {
            true => "dispatch-refused/update-required: ",
            false => "dispatch-refused/restore: ",
        };

        let env = enrolled.scripted.env(&store);
        let opened = open_signer(env, &enrolled.keypair).await;
        let error = opened.err().unwrap().to_string();
        assert!(error.contains(refusal), "{error}");
        let (signer, signs) = enrolled.restore(&store, |_| None, |_| None).await;
        let error = signs.unwrap_err().to_string();
        assert!(error.contains(refusal), "{error}");
        assert!(signer.is_none());

        assert_eq!(saved(), before);
        assert_eq!(enrolled.scripted.transport.requests().len(), sent);
        enrolled.assert_connected(&store, "unread");
        enrolled.end().await;
    }
}

#[tokio::test]
async fn an_app_revoked_before_a_restore_is_not_to_connect_again() {
    let mut enrolled = Enrolled::new(false).await;
    let (app_id, confirmed) = (enrolled.app_id, UserConfirmed::shown_and_confirmed());
    enrolled
        .first
        .revoke(app_id, None, confirmed)
        .await
        .unwrap();
    let store = enrolled.store("after");
    // Nothing is lost, so nothing is asked.
    let (signer, signs) = enrolled.key_alone(&store, None).await;
    assert_eq!(signs.unwrap(), Signs::This);
    let reconnect = enrolled.signs(&store, signer.unwrap(), "revoked").await;
    assert!(reconnect.is_empty());
    enrolled.end().await;
}

#[tokio::test]
async fn an_accepted_loss_that_was_interrupted_is_finished_or_asked_again() {
    on_runtime(accepted_loss_interrupted(false, false)).await;
}

/// `signed_before` as for [`dispatch_lost`]: an app that connected since would be lost.
pub(super) async fn accepted_loss_interrupted(take_over: bool, signed_before: bool) {
    let unreachable = |path, after| Fault::Unreachable { path, after };
    let answer_lost = |path, after| Fault::LoseAnswerAfter { path, after };
    let faults: [(&str, MakeFault); 2] =
        [("unreachable", unreachable), ("answer lost", answer_lost)];
    // Whether the app starts again or the user taps again, all of it is finished. Each has its own
    // interrupted recovery: after a start that found nothing to finish, only the tap is left.
    let ways: [&[bool]; 2] = [&[true, false], &[false]];
    let tries = faults.map(|fault| ways.map(|way| (fault, way)));
    for ((name, fault), way) in tries.into_iter().flatten() {
        let (mut stopped, mut pending) = (0, 0);
        // At each of its requests in turn. The next try fails at its first one, too.
        for after in 0.. {
            let mut enrolled = Enrolled::new(take_over).await;
            let store = enrolled.store("after");
            let mut lost = (enrolled.app_id, "to.bitkit");
            if signed_before {
                assert!(enrolled.restored(&store, name).await.is_empty());
                enrolled = super::take_over::take_back(enrolled).await;
                lost = (enrolled.connect("late.example").await, "late.example");
                // It knows that it doesn't sign any more.
                let mut signer = enrolled.open(&store).await.unwrap();
                signer.run_due().await.unwrap_err();
                signer.close().await.unwrap();
            }
            let (signer, signs) = enrolled.key_alone(&store, None).await;
            let survey = shown(signs, lost.0);
            close_any(signer).await;
            let fault = fault(String::new(), after);
            enrolled.scripted.dispatch.fail_next(fault);
            let (signer, signs) = enrolled.key_alone(&store, Some(&survey)).await;
            close_any(signer).await;
            if signs.is_ok() {
                enrolled.end().await;
                break;
            }
            stopped += 1;
            let fault = unreachable(String::new(), 0);
            enrolled.scripted.dispatch.fail_next(fault);
            let (signer, _) = enrolled.key_alone(&store, Some(&survey)).await;
            let recovery = signer.as_ref().and_then(Signer::pending_key_recovery);
            pending += usize::from(recovery.is_some());
            close_any(signer).await;

            for &starts in way {
                let label = format!("{name} at {after}, starts: {starts}");
                let signer = match starts {
                    true => match enrolled.open_key_alone(&store).await {
                        Ok(mut signer) => {
                            let mut resumed = enrolled.resumed(&store, &mut signer).await;
                            if store_busy(&resumed) {
                                resumed = enrolled.resumed(&store, &mut signer).await;
                            }
                            // Success says that this install signs.
                            let signs = signer.status() == SignerStatus::Signing;
                            assert_eq!(resumed.is_ok(), signs, "{label}: {resumed:?}");
                            signer
                        }
                        // Stopped before anything was kept.
                        Err(SignerError::Refused(Refusal::NotSetUp)) => continue,
                        Err(error) => panic!("{label}: {error}"),
                    },
                    false => {
                        let (mut signer, mut signs) =
                            enrolled.key_alone(&store, Some(&survey)).await;
                        if store_busy(&signs) {
                            close_any(signer).await;
                            (signer, signs) = enrolled.key_alone(&store, Some(&survey)).await;
                        }
                        assert_eq!(signs.unwrap(), Signs::This, "{label}");
                        signer.unwrap()
                    }
                };
                // Stopped before anything was kept, too.
                if starts && matches!(signer.status(), SignerStatus::ManagedBy { .. }) {
                    signer.close().await.unwrap();
                    continue;
                }
                enrolled.assert_removed(&lost.0, &label);
                let reconnect = enrolled.signs(&store, signer, &label).await;
                assert_eq!(reconnect, [lost.1], "{label}");
            }
            enrolled.end().await;
        }
        assert!(stopped > 2, "{name}: {stopped}");
        assert!(
            pending > 0,
            "{name}: no try failed before the recovery signed"
        );
    }
}

#[tokio::test]
async fn a_restore_that_fails_leaves_what_another_one_noted() {
    let enrolled = Enrolled::new(true).await;
    let (store, keypair) = (enrolled.store("after"), &enrolled.keypair);
    let (signer, signs) = enrolled.key_alone(&store, None).await;
    close_any(signer).await;
    let survey = shown(signs, enrolled.app_id);

    // While the first one waits for the grants, the other one is cut off with an app to lose.
    let env = enrolled.scripted.env(&store);
    let (lists, cut_off) = (tokio::sync::Notify::new(), tokio::sync::Notify::new());
    let grants = async || {
        lists.notify_one();
        let _ = tokio::time::timeout(Duration::from_secs(1), cut_off.notified()).await;
        Err(validation("offline"))
    };
    let (mut here, any) = (None, Replaces::Any);
    let first = restore_listing(&mut here, &env, &store, keypair, &any, grants, None);
    let other = async {
        lists.notified().await;
        enrolled.scripted.dispatch.fail_next(Fault::Unreachable {
            path: "/v1/enroll".into(),
            after: 0,
        });
        let (signer, signs) = enrolled.key_alone(&store, Some(&survey)).await;
        cut_off.notify_one();
        close_any(signer).await;
        signs
    };
    let (first, other) = tokio::join!(first, other);
    first.unwrap_err();
    other.unwrap_err();

    let (signer, signs) = enrolled.key_alone(&store, Some(&survey)).await;
    assert_eq!(signs.unwrap(), Signs::This);
    enrolled.assert_removed(&enrolled.app_id, "finished");
    let reconnect = enrolled.signs(&store, signer.unwrap(), "finished").await;
    assert_eq!(reconnect, ["to.bitkit"]);
    enrolled.end().await;
}

#[tokio::test]
async fn a_loss_the_user_declined_leaves_nothing_to_finish() {
    for take_over in [false, true] {
        let enrolled = Enrolled::new(take_over).await;
        let store = enrolled.store("after");
        let (signer, signs) = enrolled.key_alone(&store, None).await;
        close_any(signer).await;
        shown(signs, enrolled.app_id);
        assert!(!enrolled.says_enrolled("after", "to.bitkit"));
        enrolled.end().await;
    }
}

#[tokio::test]
async fn a_loss_that_got_another_name_since_is_shown_again() {
    for take_over in [false, true] {
        let mut enrolled = Enrolled::new(take_over).await;
        let store = enrolled.store("after");
        // The app's grant isn't there yet, so the user is told of no name.
        let grants = std::mem::take(&mut enrolled.grants);
        let survey = shown(enrolled.key_alone(&store, None).await.1, enrolled.app_id);
        enrolled.grants = grants;
        let (_, signs) = enrolled.key_alone(&store, Some(&survey)).await;
        let survey = shown(signs, enrolled.app_id);
        assert_eq!(enrolled.named().await, enrolled.first.install_id());
        let (signer, signs) = enrolled.key_alone(&store, Some(&survey)).await;
        assert_eq!(signs.unwrap(), Signs::This);
        let reconnect = enrolled.signs(&store, signer.unwrap(), "shown").await;
        assert_eq!(reconnect, ["to.bitkit"]);
        enrolled.end().await;
    }
}

#[tokio::test]
async fn a_restore_leaves_an_install_that_took_over_meanwhile_alone() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    let enrolled = Enrolled::new(false).await;
    let store = enrolled.store("after");
    let env = enrolled.scripted.env(&enrolled.store("other"));
    let keypair = enrolled.keypair.clone();
    let reads = AtomicUsize::new(0);
    let read = move |path: &str| {
        // After the survey read the backup, before the restore does.
        if path == SIGNER_BACKUP_PATH && reads.fetch_add(1, SeqCst) == 1 {
            let (env, keyring) = (env.clone(), keyring(&keypair).unwrap());
            let other = std::thread::spawn(move || {
                let runtime = tokio::runtime::Runtime::new().unwrap();
                runtime.block_on(async {
                    let confirmed = UserConfirmed::shown_and_confirmed();
                    let other = Signer::restore_new(env, keyring, confirmed).await;
                    let mut other = other.unwrap();
                    other.resume().await.unwrap();
                    other.close().await.unwrap();
                });
            });
            other.join().unwrap();
        }
        None
    };
    let (signer, signs) = enrolled.restore(&store, read, |_| None).await;
    assert_eq!(signs.unwrap(), Signs::Other);
    assert!(signer.is_none());
    assert_ne!(enrolled.named().await, enrolled.first.install_id());
    // Nothing is left to finish.
    assert!(!enrolled.says_enrolled("after", "to.bitkit"));
    enrolled.end().await;
}

#[tokio::test]
async fn an_install_that_takes_over_at_any_moment_of_a_restore_keeps_signing() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    // Whether it wrote its own backup as well.
    for backs_up in [true, false] {
        let mut moment = 0;
        loop {
            let enrolled = Enrolled::new(false).await;
            let store = enrolled.store("after");
            let env = enrolled.scripted.env(&enrolled.store("other"));
            let keypair = enrolled.keypair.clone();
            let (reads, other) = (AtomicUsize::new(0), Arc::new(std::sync::Mutex::new(None)));
            let taken = other.clone();
            let read = move |_: &str| {
                if reads.fetch_add(1, SeqCst) == moment {
                    let (env, keyring) = (env.clone(), keyring(&keypair).unwrap());
                    let takes = std::thread::spawn(move || {
                        let runtime = tokio::runtime::Runtime::new().unwrap();
                        runtime.block_on(async {
                            let confirmed = UserConfirmed::shown_and_confirmed();
                            let mut other = match Signer::restore_new(env, keyring, confirmed).await
                            {
                                // The restore has signed, and is about to write its backup.
                                Err(SignerError::Refused(Refusal::StaleBackup)) => return None,
                                other => other.unwrap(),
                            };
                            if backs_up {
                                other.resume().await.unwrap();
                            }
                            let install = other.install_id();
                            other.close().await.unwrap();
                            Some(install)
                        })
                    });
                    *taken.lock().unwrap() = takes.join().unwrap();
                }
                None
            };
            let (signer, signs) = enrolled.restore(&store, read, |_| None).await;
            close_any(signer).await;
            let Some(other) = *other.lock().unwrap() else {
                assert_eq!(signs.unwrap(), Signs::This);
                assert!(moment > 2);
                enrolled.end().await;
                break;
            };
            let label = format!("moment: {moment}, backs up: {backs_up}, {signs:?}");
            assert_eq!(enrolled.named().await, other, "{label}");
            enrolled.end().await;
            moment += 1;
        }
    }
}

#[tokio::test]
async fn a_restore_that_finds_another_install_or_no_account_ends_the_one_before() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    // Whether the user revoked an app since: only a finished restore can say what became of it.
    for waits in [false, true] {
        let enrolled = Enrolled::new(false).await;
        let (store, identity) = (enrolled.store("after"), enrolled.identity());
        // The first one stops at its second read of the backup, before the signer has it.
        let reads = AtomicUsize::new(0);
        let unread = move |path: &str| {
            let later = path == SIGNER_BACKUP_PATH && reads.fetch_add(1, SeqCst) > 0;
            later.then(|| Err(offline()))
        };
        let (signer, signs) = enrolled.restore(&store, unread, |_| None).await;
        signs.unwrap_err();
        assert!(signer.is_none());
        assert!(enrolled.says_enrolled("after", "to.bitkit"));
        if waits {
            remember_app(&store, &identity, "to.bitkit", enrolled.app_id).unwrap();
            put_revoking(&store, &identity, "to.bitkit", true).unwrap();
        }
        let third = enrolled.store("third");
        let third = enrolled.scripted.take_over(&third, &enrolled.keypair).await;
        let (signer, signs) = enrolled.restore(&store, |_| None, |_| None).await;
        assert_eq!(signs.unwrap(), Signs::Other);
        assert!(signer.is_none());
        assert_eq!(unfinished(&store, &identity).unwrap(), waits);
        assert_eq!(revoking(&store, &identity, "to.bitkit").unwrap(), waits);
        third.close().await.unwrap();
        enrolled.end().await;
    }

    let dir = std::env::temp_dir().join(format!("dispatch-restore-{}", unix_now_nanos()));
    let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
    let keypair = Keypair::random();
    let (env, identity) = (
        Scripted::new(&keypair).env(&store),
        keypair.public_key().z32(),
    );
    put_apps(RESTORING_NS, &store, &identity, Some(&[[7; 16]])).unwrap();
    // Nothing was signed for the app of this one, so it needs no restore.
    remember_app_to_sign(&store, &identity, "late.example", [8; 16]).unwrap();
    put_revoking(&store, &identity, "late.example", true).unwrap();
    let (mut here, any) = (None, Replaces::Any);
    let signs = restore(&mut here, &env, &store, &keypair, &any, &[], None).await;
    assert_eq!(signs.unwrap(), Signs::None);
    assert!(!unfinished(&store, &identity).unwrap());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_revocation_that_meets_a_running_restore_is_carried_out_or_waits() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    // The user revokes the app during the survey, or once the restore began. That one ends with
    // this install signing, only asks, or finds that another one signs.
    for moment in [0, 1] {
        for ends in ["signing", "confirm", "other"] {
            let label = format!("moment: {moment}, ends: {ends}");
            let mut enrolled = Enrolled::new(ends != "other").await;
            let (store, identity) = (enrolled.store("after"), enrolled.identity());
            let revoke = {
                let (env, store) = (enrolled.scripted.env(&store), store.clone());
                let (keypair, grants) = (enrolled.keypair.clone(), enrolled.grants.clone());
                move |online: bool| {
                    let (env, store, keypair) = (env.clone(), store.clone(), keypair.clone());
                    let named = if online { grants.clone() } else { Vec::new() };
                    let revokes = std::thread::spawn(move || {
                        let runtime = tokio::runtime::Runtime::new().unwrap();
                        let grants = || std::future::ready(Ok(named.clone()));
                        let (client, pieces) = ("to.bitkit", &mut Vec::new());
                        let revoked = revoke_app(env, &store, &keypair, client, grants, pieces);
                        runtime.block_on(revoked).map_err(|error| error.to_string())
                    });
                    revokes.join().unwrap()
                }
            };
            let third = (ends == "other").then(|| {
                let env = enrolled.scripted.env(&enrolled.store("third"));
                (env, enrolled.keypair.clone())
            });
            let (reads, first) = (AtomicUsize::new(0), Arc::new(std::sync::Mutex::new(None)));
            let (revokes, revoked) = (revoke.clone(), first.clone());
            let read = move |path: &str| {
                if path != SIGNER_BACKUP_PATH {
                    return None;
                }
                if reads.fetch_add(1, SeqCst) == moment {
                    *revoked.lock().unwrap() = Some(revokes(true));
                    if let Some((env, keypair)) = third.clone() {
                        let takes = std::thread::spawn(move || {
                            let runtime = tokio::runtime::Runtime::new().unwrap();
                            runtime.block_on(async {
                                let confirmed = UserConfirmed::shown_and_confirmed();
                                let keyring = keyring(&keypair).unwrap();
                                let third = Signer::restore_new(env, keyring, confirmed).await;
                                let mut third = third.unwrap();
                                third.resume().await.unwrap();
                                third.close().await.unwrap();
                            })
                        });
                        takes.join().unwrap();
                    }
                }
                (ends == "confirm").then_some(Ok(None))
            };
            let (signer, signs) = enrolled.restore(&store, read, |_| None).await;
            let pending = |revoked: Result<bool, String>| {
                let error = revoked.expect_err(&label);
                assert!(
                    error.contains("dispatch-pending/retry: "),
                    "{label}: {error}"
                );
                assert!(revoking(&store, &identity, "to.bitkit").unwrap(), "{label}");
            };
            pending(first.lock().unwrap().take().unwrap());
            // The host goes on with the grants.
            enrolled.grants.clear();
            match ends {
                "signing" => {
                    assert_eq!(signs.unwrap(), Signs::This, "{label}");
                    enrolled.signs(&store, signer.unwrap(), &label).await;
                }
                "confirm" => {
                    shown(signs, enrolled.app_id);
                    pending(revoke(false));
                    enrolled.restored(&store, &label).await;
                }
                _ => {
                    assert_eq!(signs.unwrap(), Signs::Other, "{label}");
                    pending(revoke(false));
                    enrolled.take_over = true;
                    enrolled.restored(&store, &label).await;
                }
            }
            let mut signer = enrolled.open(&store).await.unwrap();
            enrolled.resumed(&store, &mut signer).await.unwrap();
            signer.close().await.unwrap();
            enrolled.assert_removed(&enrolled.app_id, &label);
            assert!(!enrolled.says_enrolled("after", "to.bitkit"), "{label}");
            enrolled.end().await;
        }
    }
}

#[tokio::test]
async fn a_revocation_while_a_restore_reads_the_grants_waits_for_it() {
    for take_over in [false, true] {
        let label = format!("take_over: {take_over}");
        let mut enrolled = Enrolled::new(take_over).await;
        let store = enrolled.store("after");
        let env = enrolled.scripted.env(&store);
        let replaces = match take_over {
            true => Replaces::Any,
            false => Replaces::Remembered(Some(hex::encode(enrolled.first.install_id()))),
        };
        let (mut here, mut revoked) = (None, None);
        let grants = async || {
            assert!(enrolled.says_enrolled("after", "to.bitkit"), "{label}");
            revoked = Some(enrolled.revokes(&store, "to.bitkit").await);
            Ok(enrolled.grants.clone())
        };
        let keypair = &enrolled.keypair;
        let signs = restore_listing(&mut here, &env, &store, keypair, &replaces, grants, None);
        assert_eq!(signs.await.unwrap(), Signs::This, "{label}");
        let error = revoked.unwrap().unwrap_err().to_string();
        assert!(
            error.contains("dispatch-pending/retry: "),
            "{label}: {error}"
        );
        // The host goes on with the grants.
        enrolled.grants.clear();
        enrolled.signs(&store, here.unwrap(), &label).await;
        let mut signer = enrolled.open(&store).await.unwrap();
        enrolled.resumed(&store, &mut signer).await.unwrap();
        signer.close().await.unwrap();
        enrolled.assert_removed(&enrolled.app_id, &label);
        assert!(!enrolled.says_enrolled("after", "to.bitkit"), "{label}");
        enrolled.end().await;
    }
}

#[tokio::test]
async fn a_revocation_during_a_restore_that_finds_no_account_is_done_with_it() {
    // This device has no signer, or one whose first enrollment didn't get to the Dispatch.
    for enrolling in [false, true] {
        for replaces in [Replaces::Remembered(None), Replaces::Any] {
            let label = format!("enrolling: {enrolling}, {replaces:?}");
            let dir = std::env::temp_dir().join(format!("dispatch-restore-{}", unix_now_nanos()));
            let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
            let keypair = Keypair::random();
            let identity = keypair.public_key().z32();
            let scripted = Scripted::new(&keypair);
            if enrolling {
                scripted.begin_enrolling(&store, &keypair).await;
            }
            let env = scripted.env(&store);
            // The grant of an app is left of a former account.
            let listed = vec![grant_of("to.bitkit", &[7; 16])];
            let mut revoked = None;
            let grants = async || {
                let grants = || std::future::ready(Ok(listed.clone()));
                let pieces = &mut Vec::new();
                let revokes =
                    revoke_app(env.clone(), &store, &keypair, "to.bitkit", grants, pieces);
                revoked = Some(revokes.await);
                Ok(listed.clone())
            };
            let mut here = None;
            let signs =
                restore_listing(&mut here, &env, &store, &keypair, &replaces, grants, None).await;
            assert_eq!(signs.unwrap(), Signs::None, "{label}");
            assert_eq!(here.is_some(), enrolling, "{label}");
            let error = revoked.unwrap().unwrap_err().to_string();
            assert!(error.contains("dispatch-pending/retry: "), "{error}");
            assert!(scan_all(&store, &apps_ns(&identity)).unwrap().is_empty());

            // The app can ask again, and is connected then.
            let (keys, (relay, _)) = (AppKeys::generate().unwrap(), loopback_relay().await);
            let (link, _) = app_link(&keys, "to.bitkit", &["paykit_pay", "paykit_contacts"]);
            let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
            let mut signer = match here {
                Some(signer) => signer,
                None => scripted.create(&store, &keypair).await,
            };
            let approved = confirm_and_approve(&mut signer, &keypair, &store, &link).await;
            approved.unwrap_or_else(|error| panic!("{label}: {error}"));
            let known = enrolled_apps(&store, &identity, "to.bitkit").unwrap();
            assert_eq!(known, [keys.app_id_bytes()], "{label}");
            signer.close().await.unwrap();
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[tokio::test]
async fn a_revocation_waits_for_the_next_restore_when_the_account_could_not_be_looked_for() {
    let dir = std::env::temp_dir().join(format!("dispatch-restore-{}", unix_now_nanos()));
    let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
    let keypair = Keypair::random();
    let (scripted, identity) = (Scripted::new(&keypair), keypair.public_key().z32());
    scripted.begin_enrolling(&store, &keypair).await;
    let env = scripted.env(&store);
    let mut offline_env = env.clone();
    offline_env.homeserver = Arc::new(Faulty {
        real: env.homeserver.clone(),
        read: |_: &str| Some(Err(offline())),
        write: |_: &str| None,
    });
    // The grant of an app is left of a former account, and the user revokes the app meanwhile.
    let listed = vec![grant_of("to.bitkit", &[7; 16])];
    let grants = async || {
        let grants = || std::future::ready(Ok(listed.clone()));
        let pieces = &mut Vec::new();
        let revokes = revoke_app(env.clone(), &store, &keypair, "to.bitkit", grants, pieces);
        revokes.await.unwrap_err();
        Ok(listed.clone())
    };
    let (mut here, replaces) = (None, Replaces::Remembered(None));
    let signs = restore_listing(
        &mut here,
        &offline_env,
        &store,
        &keypair,
        &replaces,
        grants,
        None,
    );
    let error = signs.await.unwrap_err().to_string();
    assert!(error.contains("dispatch-pending/retry: "), "{error}");
    assert!(revoking(&store, &identity, "to.bitkit").unwrap());
    here.take().unwrap().close().await.unwrap();

    // The host calls it again.
    let signs = restore(&mut here, &env, &store, &keypair, &replaces, &listed, None).await;
    assert_eq!(signs.unwrap(), Signs::None);
    assert!(!revoking(&store, &identity, "to.bitkit").unwrap());
    assert!(!unfinished(&store, &identity).unwrap());
    let known = enrolled_apps(&store, &identity, "to.bitkit").unwrap();
    assert!(known.is_empty());
    here.unwrap().close().await.unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

/// What a restore without a signer relies on when it finds no account.
#[tokio::test]
async fn no_approval_sets_up_the_account_while_a_restore_looks_for_it() {
    use futures_util::FutureExt;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    let dir = std::env::temp_dir().join(format!("dispatch-restore-{}", unix_now_nanos()));
    let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
    let keypair = Keypair::random();
    let scripted = Scripted::new(&keypair);
    let mut env = scripted.env(&store);
    let (approval, tries) = (
        (env.clone(), keypair.clone()),
        Arc::new(AtomicUsize::new(0)),
    );
    let tried = tries.clone();
    env.homeserver = Arc::new(Faulty {
        real: env.homeserver.clone(),
        read: move |_: &str| {
            let (env, keypair) = &approval;
            let origin = pubky_dispatch_client::testing::DISPATCH_ORIGIN;
            let creates = Signer::create(env.clone(), keyring(keypair).unwrap(), origin);
            let created = creates.now_or_never().unwrap().map(drop);
            assert!(
                matches!(created, Err(SignerError::Store(StoreError::InUse))),
                "{created:?}"
            );
            tried.fetch_add(1, SeqCst);
            None
        },
        write: |_: &str| None,
    });
    let (mut here, any) = (None, Replaces::Any);
    let signs = restore(&mut here, &env, &store, &keypair, &any, &[], None).await;
    assert_eq!(signs.unwrap(), Signs::None);
    assert!(here.is_none());
    assert!(tries.load(SeqCst) > 0);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_revocation_waits_when_the_account_of_another_install_was_not_looked_for() {
    let keypair = Keypair::random();
    let (scripted, identity) = (Scripted::new(&keypair), keypair.public_key().z32());
    let dir = std::env::temp_dir().join(format!("dispatch-restore-{}", unix_now_nanos()));
    let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
    scripted.begin_enrolling(&store, &keypair).await;
    let enrolled = Enrolled::on(scripted, keypair, false).await;
    remember_app(&store, &identity, "to.bitkit", enrolled.app_id).unwrap();
    put_revoking(&store, &identity, "to.bitkit", true).unwrap();
    let (env, keypair) = (enrolled.scripted.env(&store), &enrolled.keypair);
    let (mut here, unknown) = (None, Replaces::Remembered(None));
    let signs = restore(&mut here, &env, &store, keypair, &unknown, &[], None).await;
    assert_eq!(signs.unwrap(), Signs::None);
    assert!(revoking(&store, &identity, "to.bitkit").unwrap());
    let known = enrolled_apps(&store, &identity, "to.bitkit").unwrap();
    assert_eq!(known, [enrolled.app_id]);
    here.unwrap().close().await.unwrap();
    enrolled.end().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_restore_that_could_not_list_the_grants_leaves_nothing_to_finish() {
    let enrolled = Enrolled::new(true).await;
    let (store, identity) = (enrolled.store("after"), enrolled.identity());
    let env = enrolled.scripted.env(&store);
    // Unless an earlier one did.
    for earlier in [false, true] {
        if earlier {
            put_apps(RESTORING_NS, &store, &identity, Some(&[])).unwrap();
        }
        let (mut here, any) = (None, Replaces::Any);
        let failed = async || Err(validation("offline"));
        let keypair = &enrolled.keypair;
        let signs = restore_listing(&mut here, &env, &store, keypair, &any, failed, None);
        signs.await.unwrap_err();
        assert!(here.is_none());
        assert_eq!(unfinished(&store, &identity).unwrap(), earlier);
    }
    enrolled.end().await;
}

#[tokio::test]
async fn a_restore_that_changes_nothing_waits_only_for_revocations_that_came_meanwhile() {
    // Another install took over, and the user can't revoke the app here any more.
    let enrolled = Enrolled::new(false).await;
    let (store, identity) = (enrolled.store("after"), enrolled.identity());
    enrolled.restored(&store, "first").await;
    let third = enrolled.store("third");
    let third = enrolled.scripted.take_over(&third, &enrolled.keypair).await;
    let error = enrolled.revokes(&store, "to.bitkit").await.unwrap_err();
    let error = error.to_string();
    assert!(error.contains("dispatch-refused/other-signer: "), "{error}");
    let (signer, signs) = enrolled.restore(&store, |_| None, |_| None).await;
    assert_eq!(signs.unwrap(), Signs::Other);
    signer.unwrap().close().await.unwrap();
    assert!(!unfinished(&store, &identity).unwrap());
    assert!(!enrolled.says_enrolled("after", "other.example"));
    assert!(enrolled.says_enrolled("after", "to.bitkit"));
    third.close().await.unwrap();
    enrolled.end().await;

    // There is no account, and the grant of an app is left of a former one.
    let dir = std::env::temp_dir().join(format!("dispatch-restore-{}", unix_now_nanos()));
    let (path, key) = (dir.to_str().unwrap().to_owned(), "ab".repeat(32));
    let store = open_store(&path, &key).unwrap();
    let keypair = Keypair::random();
    let identity = keypair.public_key().z32();
    let mut env = Scripted::new(&keypair).env(&store);
    let (kept, revoked) = (store.clone(), identity.clone());
    env.homeserver = Arc::new(Faulty {
        real: env.homeserver.clone(),
        read: move |_: &str| {
            remember_app(&kept, &revoked, "to.bitkit", [7; 16]).unwrap();
            put_revoking(&kept, &revoked, "to.bitkit", true).unwrap();
            None
        },
        write: |_: &str| None,
    });
    let (mut here, any) = (None, Replaces::Any);
    let signs = restore(&mut here, &env, &store, &keypair, &any, &[], None).await;
    assert_eq!(signs.unwrap(), Signs::None);
    assert!(!unfinished(&store, &identity).unwrap());
    assert!(!dispatch_app_enrolled("other.example".into(), identity, path, key).unwrap());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_restore_that_could_not_look_leaves_nothing_to_finish() {
    let enrolled = Enrolled::new(true).await;
    let (store, identity) = (enrolled.store("after"), enrolled.identity());
    let unread = |path: &str| (path == SIGNER_BACKUP_PATH).then(|| Err(offline()));
    let (signer, signs) = enrolled.restore(&store, unread, |_| None).await;
    signs.unwrap_err();
    assert!(signer.is_none());
    assert!(!unfinished(&store, &identity).unwrap());

    // Nor does it end what an earlier one left, when it doesn't get that far.
    put_apps(RESTORING_NS, &store, &identity, Some(&[])).unwrap();
    let running = enrolled.scripted.create(&store, &enrolled.keypair).await;
    let (signer, signs) = enrolled.restore(&store, |_| None, |_| None).await;
    signs.unwrap_err();
    assert!(signer.is_none());
    assert!(unfinished(&store, &identity).unwrap());
    running.close().await.unwrap();
    enrolled.end().await;
}

#[tokio::test]
async fn an_install_that_took_over_since_ends_what_a_restore_left_to_finish() {
    let enrolled = Enrolled::new(true).await;
    let store = enrolled.store("after");
    let write = |to: &str| (to == IDENTITY_PATH).then_some(Failed::Unsent);
    let (signer, signs) = enrolled.restore(&store, |_| None, write).await;
    signs.unwrap_err();
    close_any(signer).await;
    // It signs at the next start, and the grants can't be read.
    let mut signer = enrolled.open(&store).await.unwrap();
    let failed = async || Err(validation("offline"));
    let finished = enrolled.finishes(&store, &mut signer, failed).await;
    finished.unwrap_err();
    assert_eq!(signer.status(), SignerStatus::Signing);
    assert!(enrolled.says_enrolled("after", "to.bitkit"));

    let third = enrolled.store("third");
    let third = enrolled.scripted.take_over(&third, &enrolled.keypair).await;
    let error = enrolled.resumed(&store, &mut signer).await.unwrap_err();
    let error = error.to_string();
    assert!(error.contains("dispatch-refused/other-signer: "), "{error}");
    assert!(!enrolled.says_enrolled("after", "to.bitkit"));
    signer.close().await.unwrap();
    third.close().await.unwrap();
    enrolled.end().await;
}

#[tokio::test]
async fn a_lost_app_is_still_named_after_another_install_took_over_in_between() {
    on_runtime(async {
        // The app starts once more before the user takes it back, or not.
        for starts in [true, false] {
            let label = format!("starts: {starts}");
            let enrolled = Enrolled::new(true).await;
            let store = enrolled.store("after");
            let (signer, signs) = enrolled.key_alone(&store, None).await;
            close_any(signer).await;
            let survey = shown(signs, enrolled.app_id);
            // The app starts again before the call could tell what was lost, and can't read the
            // grants.
            let (signer, signs) = enrolled.key_alone(&store, Some(&survey)).await;
            assert_eq!(signs.unwrap(), Signs::This, "{label}");
            let mut signer = signer.unwrap();
            let failed = async || Err(validation("offline"));
            let finished = enrolled.finishes(&store, &mut signer, failed).await;
            finished.unwrap_err();

            let third = enrolled.store("third");
            let third = enrolled.scripted.take_over(&third, &enrolled.keypair).await;
            if starts {
                enrolled.resumed(&store, &mut signer).await.unwrap_err();
                assert!(!enrolled.says_enrolled("after", "to.bitkit"), "{label}");
            }
            signer.close().await.unwrap();
            third.close().await.unwrap();
            let reconnect = enrolled.restored(&store, "taken back").await;
            assert_eq!(reconnect, ["to.bitkit"], "{label}");
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_resume_that_finishes_a_restore_knows_its_apps() {
    let enrolled = Enrolled::new(false).await;
    let (store, identity) = (enrolled.store("after"), enrolled.identity());
    let write = |to: &str| (to == IDENTITY_PATH).then_some(Failed::Unsent);
    let (signer, signs) = enrolled.restore(&store, |_| None, write).await;
    signs.unwrap_err();
    if let Some(signer) = signer {
        signer.close().await.unwrap();
    }
    let mut signer = enrolled.open(&store).await.unwrap();
    // The grants can't be read the first time. After that there is nothing left to finish.
    let failed = async || Err(validation("offline"));
    let finished = enrolled.finishes(&store, &mut signer, failed).await;
    finished.unwrap_err();
    enrolled.resumed(&store, &mut signer).await.unwrap();
    let again = async || panic!("it reads the grants again");
    let finished = enrolled.finishes(&store, &mut signer, again).await;
    finished.unwrap();
    signer.close().await.unwrap();
    enrolled.assert_connected(&store, "resumed");
    assert!(is_enrolled(&store, &identity).unwrap());
    enrolled.end().await;
}

#[test]
fn only_a_failure_that_may_clear_up_is_worth_another_try() {
    let damaged = pubky_dispatch_core::Error::Signature("x".into());
    let behind = KeyRecoveryStop::ServiceBehind {
        dispatch_version: 1,
        seen_version: 2,
    };
    let stops = [
        KeyRecoveryStop::NotServing,
        KeyRecoveryStop::DispatchCopy,
        behind,
    ];
    let mut stay: Vec<SignerError> = vec![
        SignerError::StoredData(damaged),
        SignerError::Alarm(Alert::BackupUnreadable),
        Refusal::Erased.into(),
        Refusal::FirstEnrollmentUnavailable.into(),
    ];
    stay.extend(stops.map(|stop| Refusal::KeyRecovery(stop).into()));
    for error in stay {
        let error = restore_error(error).to_string();
        assert!(error.contains("dispatch-refused/restore: "), "{error}");
    }
    let error = restore_error(SignerError::Homeserver(offline())).to_string();
    assert!(error.contains("dispatch-pending/retry: "), "{error}");
    let error = restore_error(Refusal::WrittenByLaterVersion.into()).to_string();
    assert!(
        error.contains("dispatch-refused/update-required: "),
        "{error}"
    );
}

#[tokio::test]
async fn a_homeserver_that_fails_for_a_moment_costs_no_app_its_connection() {
    homeserver_fails_for_a_moment(false).await;
}

pub(super) async fn homeserver_fails_for_a_moment(take_over: bool) {
    // With or without a backup that could be used.
    for (failing, backup) in [
        (SIGNER_BACKUP_PATH, true),
        (IDENTITY_PATH, true),
        (IDENTITY_PATH, false),
    ] {
        let enrolled = Enrolled::new(take_over).await;
        let store = enrolled.store("after");
        let read = move |path: &str| match path {
            _ if path == failing => Some(Err(offline())),
            _ if path == SIGNER_BACKUP_PATH && !backup => Some(Ok(None)),
            _ => None,
        };
        let (signer, signs) = enrolled.restore(&store, read, |_| None).await;
        let error = signs.unwrap_err().to_string();
        assert!(error.contains("dispatch-pending/retry: "), "{error}");
        assert!(signer.is_none());
        assert_eq!(enrolled.named().await, enrolled.first.install_id());
        assert!(enrolled.restored(&store, failing).await.is_empty());
        enrolled.assert_connected(&store, failing);
        enrolled.end().await;
    }
}

#[tokio::test]
async fn a_backup_that_keeps_changing_stops_the_restore() {
    backup_keeps_changing(false).await;
}

pub(super) async fn backup_keeps_changing(take_over: bool) {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    let enrolled = Enrolled::new(take_over).await;
    let reads = AtomicUsize::new(0);
    // Never a usable one, and another one at each read.
    let read = move |path: &str| {
        let changing = || match reads.fetch_add(1, SeqCst) % 2 {
            0 => Ok(None),
            _ => Ok(Some(b"damaged".to_vec())),
        };
        (path == SIGNER_BACKUP_PATH).then(changing)
    };
    let store = enrolled.store("after");
    let (signer, signs) = enrolled.restore(&store, read, |_| None).await;
    let error = signs.unwrap_err().to_string();
    assert!(error.contains("dispatch-pending/retry: "), "{error}");
    assert!(signer.is_none());
    assert_eq!(enrolled.named().await, enrolled.first.install_id());
    enrolled.end().await;
}

/// The next start after a restore stopped: resuming alone finishes a version that was signed and
/// starts nothing else. Restoring again then always ends with this install signing.
async fn assert_settles(
    enrolled: Enrolled,
    store: Arc<SqliteStore>,
    signed_before: bool,
    label: &str,
) {
    let env = enrolled.scripted.env(&store);
    let own = match Signer::open(env, keyring(&enrolled.keypair).unwrap()).await {
        Ok(mut signer) => {
            signer.resume().await.unwrap();
            let named = match signer.status() {
                SignerStatus::Signing => signer.install_id(),
                SignerStatus::ManagedBy { install } => install,
                status => panic!("{label}: {status:?}"),
            };
            signer.close().await.unwrap();
            named
        }
        Err(SignerError::Refused(Refusal::NotSetUp)) => enrolled.first.install_id(),
        Err(error) => panic!("{label}: {error}"),
    };
    let named = enrolled.named().await;
    // An install that signed before and has nothing to finish doesn't ask who signs now.
    if !(signed_before && named == enrolled.first.install_id()) {
        assert_eq!(named, own, "{label}");
    }
    assert!(enrolled.restored(&store, label).await.is_empty(), "{label}");
    enrolled.assert_connected(&store, label);
    enrolled.end().await;
}

#[tokio::test]
async fn a_restore_that_lost_the_dispatch_is_finished_or_undone_at_the_next_start() {
    dispatch_lost(false, false).await;
}

/// `signed_before`: the install that restores was the signer once, until the other took it back.
pub(super) async fn dispatch_lost(take_over: bool, signed_before: bool) {
    let unreachable = |path, after| Fault::Unreachable { path, after };
    let answer_lost = |path, after| Fault::LoseAnswerAfter { path, after };
    let faults: [(&str, MakeFault); 2] =
        [("unreachable", unreachable), ("answer lost", answer_lost)];
    for (name, fault) in faults {
        let mut stopped = 0;
        // At each of its requests in turn.
        for after in 0.. {
            let mut enrolled = Enrolled::new(take_over).await;
            let store = enrolled.store("after");
            if signed_before {
                assert!(enrolled.restored(&store, name).await.is_empty());
                enrolled = super::take_over::take_back(enrolled).await;
            }
            let fault = fault(String::new(), after);
            enrolled.scripted.dispatch.fail_next(fault);
            let (signer, signs) = enrolled.restore(&store, |_| None, |_| None).await;
            if let Some(signer) = signer {
                signer.close().await.unwrap();
            }
            if signs.is_ok() {
                enrolled.end().await;
                break;
            }
            stopped += 1;
            let label = format!("{name} at {after}");
            assert_settles(enrolled, store, signed_before, &label).await;
        }
        assert!(stopped > 2, "{name}: {stopped}");
    }
}

#[tokio::test]
async fn a_restore_that_could_not_publish_is_finished_at_the_next_start() {
    not_published(false).await;
}

pub(super) async fn not_published(take_over: bool) {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    for path in [IDENTITY_PATH, SIGNER_BACKUP_PATH] {
        for failed in [Failed::Unsent, Failed::AnswerLost] {
            let label = format!("{path} {failed:?}");
            let enrolled = Enrolled::new(take_over).await;
            let store = enrolled.store("after");
            let done = Arc::new(AtomicBool::new(false));
            let fails = done.clone();
            let write = move |to: &str| {
                let first = to == path && !fails.swap(true, SeqCst);
                first.then_some(failed)
            };
            let (signer, signs) = enrolled.restore(&store, |_| None, write).await;
            assert!(done.load(SeqCst), "{label}");
            assert!(signs.is_ok() || path == IDENTITY_PATH, "{label}: {signs:?}");
            if let Some(signer) = signer {
                signer.close().await.unwrap();
            }
            assert_ne!(
                enrolled.named().await,
                enrolled.first.install_id(),
                "{label}"
            );
            assert_settles(enrolled, store, false, &label).await;
        }
    }
}

#[tokio::test]
async fn a_signed_approval_goes_on_only_while_this_install_signs_for_its_app() {
    use std::sync::atomic::Ordering::SeqCst;

    #[derive(Clone, Copy, Debug)]
    enum Since {
        TakenOver,
        RevokedThere,
        RevokedThereAndTakenBack,
        Revoked,
        Unreachable,
    }
    use Since::*;

    for since in [
        TakenOver,
        RevokedThere,
        RevokedThereAndTakenBack,
        Revoked,
        Unreachable,
    ] {
        // Whether the next start goes on with it, or the user who opens the link again.
        for resumes in [true, false] {
            let label = format!("{since:?}, resumes: {resumes}");
            let mut enrolled = Enrolled::new(true).await;
            let (store, identity) = (enrolled.store("first"), enrolled.identity());
            let (relay, posts) = loopback_relay().await;
            let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
            let (link, hash) = app_link(&keys, "late.example", &["paykit_pay", "paykit_contacts"]);
            let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
            // The app closed right after its approval was signed and published.
            let request = confirm(&enrolled.first, &store, &identity, &link).unwrap();
            let review = enrolled.first.review(&request.signed, &request.auth);
            let review = review.unwrap();
            let mut kept = kept_approval(&store, &identity, &hash).unwrap().unwrap();
            kept.consent = Some(review.consent());
            save_pending(&store, &identity, &hash, &kept).unwrap();
            enrolled.first.approve(review).await.unwrap();

            let app_id = keys.app_id_bytes();
            let confirmed = UserConfirmed::shown_and_confirmed;
            if matches!(since, TakenOver | RevokedThere | RevokedThereAndTakenBack) {
                let there = enrolled.store("there");
                let mut there = enrolled.scripted.take_over(&there, &enrolled.keypair).await;
                if !matches!(since, TakenOver) {
                    there.revoke(app_id, None, confirmed()).await.unwrap();
                }
                there.close().await.unwrap();
            }
            match since {
                RevokedThereAndTakenBack => {
                    enrolled.first.resume().await.unwrap();
                    let _ = enrolled.first.run_due().await;
                    enrolled.first.restore(confirmed()).await.unwrap();
                }
                Revoked => enrolled.scripted.dispatch.revoke(app_id).unwrap(),
                Unreachable => enrolled.scripted.dispatch.fail_next(Fault::Unreachable {
                    path: "/apps".into(),
                    after: 0,
                }),
                TakenOver | RevokedThere => {}
            }

            let keypair = enrolled.keypair.clone();
            let signer = &mut enrolled.first;
            let went_on = match resumes {
                true => {
                    let pieces = &mut Vec::new();
                    resume_kept(signer, &keypair, &store, &identity, pieces).await
                }
                false => confirm_and_approve(signer, &keypair, &store, &link)
                    .await
                    .map(|()| 1),
            };
            let code = match since {
                TakenOver | RevokedThere => "dispatch-refused/other-signer: ",
                Unreachable => "dispatch-pending/retry: ",
                RevokedThereAndTakenBack | Revoked => "dispatch-refused/request: ",
            };
            let error = went_on.unwrap_err().to_string();
            assert!(error.contains(code), "{label}: {error}");
            // Neither the claim nor the grant went out.
            assert_eq!(posts.load(SeqCst), 0, "{label}");
            let kept = kept_approval(&store, &identity, &hash).unwrap();
            assert_eq!(kept.is_some(), matches!(since, Unreachable), "{label}");
            if let Some(kept) = kept {
                assert_eq!(kept.grant, GrantDelivery::Unsent, "{label}");
                let pieces = &mut Vec::new();
                let signer = &mut enrolled.first;
                let resumed = resume_kept(signer, &keypair, &store, &identity, pieces).await;
                assert_eq!(resumed.unwrap(), 1, "{label}");
                assert!(posts.load(SeqCst) > 0, "{label}");
            }
            enrolled.end().await;
        }
    }
}

/// The backup names the client ID it was approved for.
#[tokio::test]
async fn an_app_without_a_grant_keeps_its_client_id_after_a_restore() {
    let mut enrolled = Enrolled::new(false).await;
    let store = enrolled.store("after");
    enrolled.grants.clear();
    assert!(enrolled.restored(&store, "no grant").await.is_empty());
    assert_eq!(enrolled.lists("after"), ["to.bitkit"]);
    assert!(enrolled.revokes(&store, "to.bitkit").await.unwrap());
    enrolled.assert_removed(&enrolled.app_id, "by its client ID");
    assert!(enrolled.lists("after").is_empty());
    enrolled.end().await;
}

#[tokio::test]
async fn an_app_whose_client_id_stands_for_another_one_is_listed_by_its_own_app_id() {
    // The Homeserver's grant names that client ID, or the backup alone does.
    for granted in [true, false] {
        let mut enrolled = Enrolled::new(false).await;
        let store = enrolled.store("after");
        let first_by_id = unnamed_app(&enrolled.app_id);
        let other = enrolled.connect_named(&first_by_id).await;
        if !granted {
            enrolled.grants.clear();
        }
        assert!(enrolled.restored(&store, "named").await.is_empty());
        let other_by_id = unnamed_app(&other);
        let mut listed = enrolled.lists("after");
        listed.sort();
        assert_eq!(listed, [other_by_id.as_str(), "to.bitkit"], "{granted}");

        assert!(enrolled.revokes(&store, &first_by_id).await.unwrap());
        enrolled.assert_removed(&enrolled.app_id, "by its App ID");
        assert_eq!(enrolled.lists("after"), [other_by_id.as_str()], "{granted}");
        assert!(!enrolled.scripted.dispatch.app(&other).departed);
        assert!(enrolled.revokes(&store, &other_by_id).await.unwrap());
        enrolled.assert_removed(&other, "by its App ID");
        enrolled.end().await;
    }
}

#[tokio::test]
async fn a_lost_app_whose_client_id_stands_for_another_one_is_named_by_its_own_app_id() {
    on_runtime(async {
        let mut enrolled = Enrolled::new(false).await;
        let store = enrolled.store("after");
        let other = enrolled.connect_named(&unnamed_app(&enrolled.app_id)).await;
        let dispatch = &enrolled.scripted.dispatch;
        dispatch.show_listed_cert(other, serde_json::Value::Null);
        let named = |mut names: Vec<String>, label: &str| {
            names.sort();
            assert_eq!(
                names,
                [unnamed_app(&other).as_str(), "to.bitkit"],
                "{label}"
            );
        };
        // What the user accepts to lose.
        let losing = async |enrolled: &Enrolled| {
            let (here, signs) = enrolled.key_alone(&store, None).await;
            let answer = enrolled.answers(&store, signs.unwrap(), here.as_ref());
            assert_eq!(answer["state"], "confirm");
            assert_eq!(answer["reconnect"], serde_json::json!([]));
            let lost: Vec<String> = serde_json::from_value(answer["lost"].clone()).unwrap();
            (lost, answer["survey"].as_str().unwrap().to_owned())
        };
        let (lost, survey) = losing(&enrolled).await;
        named(lost, "shown");
        let its_grant = enrolled.grants.pop().unwrap();
        let (lost, without) = losing(&enrolled).await;
        assert_eq!(lost, ["to.bitkit"]);
        assert_ne!(survey, without);
        enrolled.grants.push(its_grant);

        let (signer, signs) = enrolled.key_alone(&store, Some(&survey)).await;
        assert_eq!(signs.unwrap(), Signs::This);
        let reconnect = enrolled.signs(&store, signer.unwrap(), "lost").await;
        named(reconnect, "lost");
        named(enrolled.restored(&store, "again").await, "again");
        // Until the user removes it.
        enrolled.grants.pop();
        assert_eq!(enrolled.restored(&store, "removed").await, ["to.bitkit"]);
        enrolled.end().await;
    })
    .await;
}

#[tokio::test]
async fn an_app_without_a_grant_is_listed_and_revoked_by_its_app_id_after_a_restore() {
    let mut enrolled = Enrolled::new(false).await;
    let (store, identity) = (enrolled.store("after"), enrolled.identity());
    let later = enrolled.connect("later.example").await;
    let [by_id, later_by_id] =
        [enrolled.app_id, later].map(|app_id| format!("dispatch-app:{}", zbase32_encode(&app_id)));
    // The user disconnected one offline, and that install was lost before it told the Dispatch. The
    // other hasn't used its approval yet.
    let grants = std::mem::take(&mut enrolled.grants);
    assert!(enrolled
        .restored_by_the_key(&store, "lost")
        .await
        .is_empty());
    let mut listed = enrolled.lists("after");
    listed.sort();
    let mut expected = [by_id.clone(), later_by_id.clone()];
    expected.sort();
    assert_eq!(listed, expected);
    assert!(enrolled.says_enrolled("after", &by_id));

    // Once a grant names an app, the next call knows it by its client ID.
    enrolled.grants = grants;
    enrolled
        .grants
        .retain(|grant| grant.client_id == "later.example");
    let signer = enrolled.open(&store).await.unwrap();
    note_restored(&store, &identity, &signer, &enrolled.grants).unwrap();
    let mut listed = enrolled.lists("after");
    listed.sort();
    assert_eq!(listed, [by_id.as_str(), "later.example"]);
    signer.close().await.unwrap();

    // A revocation that has to wait still finds the app when a grant names it meanwhile.
    enrolled.scripted.dispatch.fail_next(Fault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    let error = enrolled.revokes(&store, &by_id).await.unwrap_err();
    let error = error.to_string();
    assert!(error.contains("dispatch-pending/retry: "), "{error}");
    let mut grant = enrolled.grants[0].clone();
    grant.client_id = "to.bitkit".into();
    grant.capabilities = format!("{}:rw", app_record_path(&enrolled.app_id));
    enrolled.grants.push(grant);
    let mut signer = enrolled.open(&store).await.unwrap();
    note_restored(&store, &identity, &signer, &enrolled.grants).unwrap();
    enrolled.resumed(&store, &mut signer).await.unwrap();
    signer.close().await.unwrap();
    enrolled.assert_removed(&enrolled.app_id, "by its App ID");
    assert_eq!(enrolled.lists("after"), ["later.example"]);

    assert!(enrolled.revokes(&store, "later.example").await.unwrap());
    enrolled.assert_removed(&later, "by its client ID");
    assert!(enrolled.lists("after").is_empty());
    enrolled.end().await;
}

#[tokio::test]
async fn an_app_is_revoked_although_nobody_can_say_whose_another_one_is() {
    let mut enrolled = Enrolled::new(false).await;
    let store = enrolled.store("after");
    let later = enrolled.connect("later.example").await;
    let known = |grant: &GrantInfo| grant.client_id == "later.example";
    enrolled.grants.retain(known);
    assert!(enrolled
        .restored_by_the_key(&store, "one unnamed")
        .await
        .is_empty());
    let by_id = format!("dispatch-app:{}", zbase32_encode(&enrolled.app_id));

    let env = enrolled.scripted.env(&store);
    let failing = || std::future::ready(Err(validation("offline")));
    let (keypair, pieces) = (&enrolled.keypair, &mut Vec::new());
    let revoked = revoke_app(env, &store, keypair, "later.example", failing, pieces).await;
    enrolled.assert_removed(&later, "without the grants");
    assert_eq!(enrolled.lists("after"), [by_id.as_str()]);
    // The other one may be the client's too, so the host keeps the grants and the user tries again.
    let error = revoked.unwrap_err().to_string();
    assert!(!error.contains("dispatch-"), "{error}");
    assert!(!enrolled.revokes(&store, "later.example").await.unwrap());
    assert_eq!(enrolled.lists("after"), [by_id.as_str()]);
    enrolled.end().await;
}

#[tokio::test]
async fn a_revocation_that_is_refused_says_first_when_an_app_is_not_known() {
    let mut enrolled = Enrolled::new(false).await;
    let (store, there) = (enrolled.store("after"), enrolled.store("there"));
    enrolled.connect("later.example").await;
    let known = |grant: &GrantInfo| grant.client_id == "later.example";
    enrolled.grants.retain(known);
    let label = "one unnamed";
    assert!(enrolled.restored_by_the_key(&store, label).await.is_empty());
    let other = enrolled.scripted.take_over(&there, &enrolled.keypair).await;

    let env = enrolled.scripted.env(&store);
    let failing = || std::future::ready(Err(validation("offline")));
    let (keypair, pieces) = (&enrolled.keypair, &mut Vec::new());
    let revoked = revoke_app(env, &store, keypair, "later.example", failing, pieces).await;
    let error = revoked.unwrap_err().to_string();
    assert!(
        error.contains("the client's apps aren't known: "),
        "{error}"
    );
    assert!(!error.contains("dispatch-"), "{error}");
    let revoked = enrolled.revokes(&store, "later.example").await;
    let error = revoked.unwrap_err().to_string();
    assert!(error.contains("dispatch-refused/other-signer: "), "{error}");
    assert!(revoking(&store, &enrolled.identity(), "later.example").unwrap());
    other.close().await.unwrap();
    enrolled.end().await;
}

#[tokio::test]
async fn an_app_known_by_its_app_id_is_revoked_by_its_client_id_too_and_the_other_way_round() {
    // The app uses its approval only after the restore, so its grant comes late.
    for learned in [false, true] {
        let mut enrolled = Enrolled::new(false).await;
        let (store, identity) = (enrolled.store("after"), enrolled.identity());
        let by_id = format!("dispatch-app:{}", zbase32_encode(&enrolled.app_id));
        let grants = std::mem::take(&mut enrolled.grants);
        assert!(enrolled
            .restored_by_the_key(&store, "late")
            .await
            .is_empty());
        enrolled.grants = grants;
        // Another client is told apart by its grants, and nothing is recorded for it.
        assert!(!enrolled.revokes(&store, "copies.the.path").await.unwrap());
        assert_eq!(enrolled.lists("after"), [by_id.as_str()]);
        let revoked = if learned {
            let signer = enrolled.open(&store).await.unwrap();
            note_restored(&store, &identity, &signer, &enrolled.grants).unwrap();
            signer.close().await.unwrap();
            assert_eq!(enrolled.lists("after"), ["to.bitkit"]);
            by_id.as_str()
        } else {
            "to.bitkit"
        };
        assert!(enrolled.says_enrolled("after", revoked), "{revoked}");
        assert!(enrolled.revokes(&store, revoked).await.unwrap());
        enrolled.assert_removed(&enrolled.app_id, revoked);
        assert!(enrolled.lists("after").is_empty());
        assert!(!enrolled.says_enrolled("after", revoked), "{revoked}");
        enrolled.end().await;
    }
}

#[tokio::test]
async fn an_app_known_by_its_app_id_gets_the_client_id_that_the_host_learned() {
    let mut enrolled = Enrolled::new(false).await;
    let store = enrolled.store("after");
    let (first, second) = (enrolled.app_id, enrolled.connect("to.bitkit").await);
    let by_id = |app_id: &[u8; 16]| format!("dispatch-app:{}", zbase32_encode(app_id));
    enrolled.grants.clear();
    assert!(enrolled
        .restored_by_the_key(&store, "no grants")
        .await
        .is_empty());
    let mut expected = [by_id(&first), by_id(&second)];
    expected.sort();
    let listed = || {
        let mut listed = enrolled.lists("after");
        listed.sort();
        listed
    };
    assert_eq!(listed(), expected);

    // An app that this device doesn't know, and what is no client ID.
    assert!(!enrolled.names("after", &[7; 16], "to.bitkit"));
    assert!(!enrolled.names("after", &first, &by_id(&first)));
    assert!(!enrolled.names("after", &first, &by_id(&second)));
    assert_eq!(listed(), expected);

    assert!(enrolled.names("after", &first, "to.bitkit"));
    assert_eq!(listed(), [by_id(&second).as_str(), "to.bitkit"]);
    assert!(enrolled.says_enrolled("after", "to.bitkit"));
    // It keeps the client ID it has.
    for client_id in ["to.bitkit", "another.example"] {
        assert!(!enrolled.names("after", &first, client_id), "{client_id}");
    }
    assert_eq!(listed(), [by_id(&second).as_str(), "to.bitkit"]);

    // The client's other app comes to the first one, and one revocation ends both.
    assert!(enrolled.names("after", &second, "to.bitkit"));
    assert_eq!(listed(), ["to.bitkit"]);
    assert!(!enrolled.says_enrolled("after", "another.example"));
    assert!(enrolled.revokes(&store, "to.bitkit").await.unwrap());
    for app_id in [first, second] {
        enrolled.assert_removed(&app_id, "with its client");
        assert!(!enrolled.names("after", &app_id, "to.bitkit"));
    }
    assert!(listed().is_empty());
    enrolled.end().await;
}

#[tokio::test]
async fn a_revocation_that_waits_is_not_given_another_app_and_its_app_gets_no_client_id() {
    on_runtime(naming_during_a_revocation()).await;
}

async fn naming_during_a_revocation() {
    let mut enrolled = Enrolled::new(false).await;
    let (store, identity) = (enrolled.store("after"), enrolled.identity());
    let by_id = |app_id: &[u8; 16]| format!("dispatch-app:{}", zbase32_encode(app_id));
    let known = enrolled.grants.clone();
    let second = enrolled.connect("to.bitkit").await;
    let shop = enrolled.connect("shop.example").await;
    let club = enrolled.connect("club.example").await;
    let grants = std::mem::replace(&mut enrolled.grants, known);
    assert!(enrolled
        .restored_by_the_key(&store, "one grant")
        .await
        .is_empty());
    let clients = |app_id: &[u8; 16]| clients_of(&store, &identity, app_id).unwrap();
    let unreachable = || Fault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    };

    // The user confirmed it for the client's app that was listed by then, not for this one.
    enrolled.scripted.dispatch.fail_next(unreachable());
    let waits = enrolled.revokes(&store, "to.bitkit").await;
    waits.unwrap_err();
    assert!(!enrolled.names("after", &second, "to.bitkit"));
    assert_eq!(clients(&second), [by_id(&second)]);
    let mut signer = enrolled.open(&store).await.unwrap();
    enrolled.resumed(&store, &mut signer).await.unwrap();
    signer.close().await.unwrap();
    enrolled.assert_removed(&enrolled.app_id, "to.bitkit");
    assert!(enrolled.lists("after").contains(&by_id(&second)));
    assert!(enrolled.names("after", &second, "to.bitkit"));

    // By its App ID, or by the client ID that a grant told since.
    enrolled.grants = grants;
    for (app_id, revoked) in [(shop, by_id(&shop)), (club, "club.example".into())] {
        enrolled.scripted.dispatch.fail_next(unreachable());
        let waits = enrolled.revokes(&store, &revoked).await;
        waits.unwrap_err();
        let before = clients(&app_id);
        assert!(!enrolled.names("after", &app_id, "to.bitkit"), "{revoked}");
        assert_eq!(clients(&app_id), before, "{revoked}");
        let mut signer = enrolled.open(&store).await.unwrap();
        enrolled.resumed(&store, &mut signer).await.unwrap();
        signer.close().await.unwrap();
        enrolled.assert_removed(&app_id, &revoked);
    }
    assert_eq!(enrolled.lists("after"), ["to.bitkit"]);
    enrolled.end().await;
}

#[test]
fn an_app_gets_a_client_id_only_by_a_whole_app_id_and_for_a_pubky() {
    let dir = std::env::temp_dir().join(format!("dispatch-name-{}", unix_now_nanos()));
    let identity = Keypair::random().public_key().z32();
    let name = |app_id: &str, client_id: &str, public_key: &str, key: &str| {
        let path = dir.to_str().unwrap().to_owned();
        let (app_id, client_id) = (app_id.into(), client_id.into());
        dispatch_name_app(app_id, client_id, public_key.into(), path, key.into())
    };
    let (app_id, key) = ("07".repeat(16), "ab".repeat(32));
    assert!(!name(&app_id, "to.bitkit", &identity, "").unwrap());
    assert!(!dir.exists());
    for (app_id, client_id, public_key) in [
        (&app_id[2..], "to.bitkit", identity.as_str()),
        (&zbase32_encode(&[7; 16]), "to.bitkit", &identity),
        (&app_id, "", &identity),
        (&app_id, "to.bitkit", "no key"),
    ] {
        let refused = name(app_id, client_id, public_key, &key);
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains(": not a"), "{refused}");
    }
    assert!(!name(&app_id, "to.bitkit", &identity, &key).unwrap());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn an_app_revoked_before_the_restore_that_brings_it_is_listed_and_can_be_revoked() {
    let mut enrolled = Enrolled::new(false).await;
    let (relay, _) = loopback_relay().await;
    let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
    let app_id = keys.app_id_bytes();
    let link = || {
        let (link, hash) = app_link(&keys, "shop.example", &["paykit_pay", "paykit_contacts"]);
        let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
        (link, hash)
    };
    let first = enrolled.store("first");
    confirm_and_approve(&mut enrolled.first, &enrolled.keypair, &first, &link().0)
        .await
        .unwrap();
    join(&enrolled.scripted.dispatch, &keys, &enrolled.first);
    let mut grant = enrolled.grants[0].clone();
    grant.client_id = "shop.example".into();
    grant.capabilities = format!("{}:rw", app_record_path(&app_id));
    enrolled.grants.push(grant);

    // This install has no signer yet, so revoking the app only drops its new request here.
    let (store, identity) = (enrolled.store("after"), enrolled.identity());
    let (link, hash) = link();
    save_pending(&store, &identity, &hash, &Pending::confirmed(&link)).unwrap();
    assert!(enrolled.revokes(&store, "shop.example").await.unwrap());
    assert!(enrolled.restored(&store, "revoked before").await.is_empty());
    let mut signer = enrolled.open(&store).await.unwrap();
    enrolled.resumed(&store, &mut signer).await.unwrap();
    signer.close().await.unwrap();
    let mut listed = enrolled.lists("after");
    listed.sort();
    assert_eq!(listed, ["shop.example", "to.bitkit"]);

    // Not while the revocation is under way.
    enrolled.scripted.dispatch.fail_next(Fault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    let waits = enrolled.revokes(&store, "shop.example").await;
    waits.unwrap_err();
    assert_eq!(enrolled.lists("after"), ["to.bitkit"]);
    let mut signer = enrolled.open(&store).await.unwrap();
    enrolled.resumed(&store, &mut signer).await.unwrap();
    signer.close().await.unwrap();
    enrolled.assert_removed(&app_id, "after the restore");
    assert_eq!(enrolled.lists("after"), ["to.bitkit"]);
    enrolled.end().await;
}

#[tokio::test]
async fn a_restore_frees_what_an_app_held_that_was_revoked_before() {
    on_runtime(async {
        // The next app asks for its label, or for its place at the app limit. The user approves it
        // again, or a resume goes on with it.
        for (at_limit, resumes) in [(false, false), (false, true), (true, false), (true, true)] {
            restored_with_a_revoked_app(at_limit, resumes).await;
        }
    })
    .await;
}

async fn restored_with_a_revoked_app(at_limit: bool, resumes: bool) {
    let app_limit = if at_limit { 3 } else { 4 };
    let mut enrolled = Enrolled::with_app_limit(app_limit, false).await;
    let (relay, _) = loopback_relay().await;
    let [shop, other, back] = [(); 3].map(|()| AppKeys::generate().unwrap());
    let link = |keys: &AppKeys, client: &str, scopes: &[&str]| {
        let (link, _) = app_link(keys, client, scopes);
        link.replace("https://httprelay.pubky.app/inbox/", &relay)
    };
    let (first, identity) = (enrolled.store("first"), enrolled.identity());
    let shops = link(&shop, "shop.example", &SHOP);
    confirm_and_approve(&mut enrolled.first, &enrolled.keypair, &first, &shops)
        .await
        .unwrap();
    join(&enrolled.scripted.dispatch, &shop, &enrolled.first);
    // The user disconnects the shop, but the Dispatch can't be reached. The approval of
    // another app then brings that to the backup.
    put_revoking(&first, &identity, "shop.example", true).unwrap();
    let unreachable = || Fault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    };
    enrolled.scripted.dispatch.fail_next(unreachable());
    let pieces = &mut Vec::new();
    revoke_open(
        &mut enrolled.first,
        &first,
        &identity,
        "shop.example",
        pieces,
    )
    .await
    .unwrap_err();
    let others = link(&other, "other.example", &["paykit_pay", "paykit_contacts"]);
    confirm_and_approve(&mut enrolled.first, &enrolled.keypair, &first, &others)
        .await
        .unwrap();

    let store = enrolled.store("after");
    enrolled.restored(&store, "revoked before").await;
    let mut signer = enrolled.open(&store).await.unwrap();
    let apps = signer.apps().unwrap();
    let shop = shop.app_id_bytes();
    let standing = apps.iter().find(|app| app.app_id == shop).unwrap().standing;
    assert!(matches!(standing, AppStanding::Revoking { .. }));
    // The Dispatch still can't take it.
    enrolled.scripted.dispatch.fail_next(unreachable());
    let (client, scopes): (_, &[&str]) = match at_limit {
        true => ("next.example", &["paykit_pay", "paykit_contacts"]),
        false => ("shop.example", &SHOP),
    };
    let back = link(&back, client, scopes);
    let keypair = &enrolled.keypair;
    let waits = if resumes {
        confirm(&signer, &store, &identity, &back).unwrap();
        enrolled.resumed(&store, &mut signer).await.map(drop)
    } else {
        confirm_and_approve(&mut signer, keypair, &store, &back).await
    };
    let error = waits.unwrap_err().to_string();
    assert!(error.contains("dispatch-pending/retry: "), "{error}");
    if !resumes {
        confirm_and_approve(&mut signer, keypair, &store, &back)
            .await
            .unwrap();
    }
    let resumed = enrolled.resumed(&store, &mut signer).await;
    assert_eq!(resumed.unwrap(), u32::from(resumes));
    enrolled.assert_removed(&shop, "after the restore");
    signer.close().await.unwrap();
    assert!(enrolled.lists("after").contains(&client.to_owned()));
    enrolled.end().await;
}

#[tokio::test]
async fn a_client_that_may_only_read_an_apps_record_is_not_taken_for_the_app() {
    let mut enrolled = Enrolled::new(false).await;
    let apps = enrolled.first.apps().unwrap();
    let app = apps.iter().find(|app| app.app_id == enrolled.app_id);
    let mut reader = enrolled.grants[0].clone();
    reader.client_id = "reads.the.record".into();
    reader.capabilities = format!("{}:r", app_record_path(&enrolled.app_id));
    // Within the hour in which a renewal's grant would come.
    let issued_at = app.unwrap().cert.as_ref().unwrap().issued_at();
    reader.issued_at = issued_at / 1000 + 60;
    enrolled.grants.push(reader);
    let store = enrolled.store("after");
    assert!(enrolled.restored(&store, "reader").await.is_empty());
    assert_eq!(enrolled.lists("after"), ["to.bitkit"]);
    enrolled.end().await;
}

#[tokio::test]
async fn a_backup_of_a_former_dispatch_that_is_gone_does_not_stop_a_restore() {
    use pubky_dispatch_client::testing::{Router, ScriptedDispatch, DISPATCH_ORIGIN};
    use pubky_dispatch_core::records::{IdentityDoc, Inbox, SignerBackup, SignerRecords};

    const FORMER: &str = "https://former.example";
    let enrolled = Enrolled::new(false).await;
    let store = enrolled.store("after");
    let key = pubky_dispatch_core::keys::IdentityKey::from_secret(enrolled.keypair.secret());
    // The backup is as old as the version that named the former one.
    let (dispatch, files) = (&enrolled.scripted.dispatch, &enrolled.scripted.files);
    let backup = files.file(dispatch.identity(), SIGNER_BACKUP_PATH).unwrap();
    let backup: SignerBackup = serde_json::from_slice(&backup).unwrap();
    let created = backup.open(&key).unwrap().account_created();
    let clock = enrolled.scripted.clock.clone();
    let former = ScriptedDispatch::unenrolled_at(&key, [7; 32], clock, FORMER);
    let mut body = dispatch.identity_doc().unwrap().body().clone();
    body.version = 1;
    body.apps.clear();
    body.inbox = Inbox::new(FORMER, former.service_key());
    let doc = IdentityDoc::sign(&key, body).unwrap();
    let limits = Limits::default();
    let records = SignerRecords::new(key.clone(), doc, created, &[], &[], limits, &[], None);
    let backup = SignerBackup::seal(&key, &records.unwrap()).unwrap();
    let backup = serde_json::to_vec(&backup).unwrap();
    files.put(dispatch.identity(), SIGNER_BACKUP_PATH, backup);

    let router = Arc::new(Router::new());
    router.add(DISPATCH_ORIGIN, enrolled.scripted.transport.clone());
    let mut env = enrolled.scripted.env(&store);
    env.transport = router;
    let (keypair, grants) = (&enrolled.keypair, &enrolled.grants);
    let replaces = Replaces::Remembered(Some(hex::encode(enrolled.first.install_id())));
    let restore = async |confirmed: Option<&str>| {
        let mut here = None;
        let signs = restore(
            &mut here, &env, &store, keypair, &replaces, grants, confirmed,
        )
        .await;
        (here, signs)
    };
    // The key alone goes on, and asks first.
    let (signer, signs) = restore(None).await;
    assert!(signer.is_none());
    let survey = shown(signs, enrolled.app_id);
    let (signer, signs) = restore(Some(&survey)).await;
    assert_eq!(signs.unwrap(), Signs::This);
    let reconnect = enrolled.signs(&store, signer.unwrap(), "key alone").await;
    assert_eq!(reconnect, ["to.bitkit"]);
    enrolled.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revocation_that_meets_the_start_of_a_restore_is_kept() {
    let enrolled = Enrolled::new(true).await;
    let (store, identity) = (enrolled.store("after"), enrolled.identity());
    let env = enrolled.scripted.env(&store);
    let (grants, keypair) = (enrolled.grants.clone(), enrolled.keypair.clone());
    let revoking_store = store.clone();
    // It has seen no restore, and waits for its turn to write. The restore begins meanwhile.
    let kept = kept_lock();
    let revoked = std::thread::spawn(move || {
        let grants = || std::future::ready(Ok(grants.clone()));
        let pieces = &mut Vec::new();
        let revoked = revoke_app(env, &revoking_store, &keypair, "to.bitkit", grants, pieces);
        crate::TOKIO_RUNTIME.block_on(revoked)
    });
    std::thread::sleep(Duration::from_millis(500));
    put_apps(RESTORING_NS, &store, &identity, Some(&[])).unwrap();
    drop(kept);
    let error = revoked.join().unwrap().unwrap_err().to_string();
    assert!(error.contains("dispatch-pending/retry: "), "{error}");
    assert!(revoking(&store, &identity, "to.bitkit").unwrap());

    assert!(enrolled.restored(&store, "goes on").await.is_empty());
    let mut signer = enrolled.open(&store).await.unwrap();
    enrolled.resumed(&store, &mut signer).await.unwrap();
    signer.close().await.unwrap();
    enrolled.assert_removed(&enrolled.app_id, "after the restore");
    enrolled.end().await;
}

#[tokio::test]
async fn an_app_that_renewed_under_a_new_client_id_is_revoked_by_either_after_a_restore() {
    for (client, take_over) in [
        ("old.example", false),
        ("new.example", false),
        ("old.example", true),
        ("new.example", true),
    ] {
        let mut enrolled = Enrolled::new(take_over).await;
        let (relay, _) = loopback_relay().await;
        let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
        let app_id = keys.app_id_bytes();
        let first = enrolled.store("first");
        let grant = |client_id: &str, issued_at: u64| GrantInfo {
            grant_id: pubky::GrantId::generate(),
            client_id: client_id.into(),
            capabilities: format!("{}:rw", app_record_path(&app_id)),
            issued_at,
            expires_at: 0,
            kind: Default::default(),
            parent_id: None,
        };
        for client_id in ["old.example", "new.example"] {
            let (link, _) = app_link(&keys, client_id, &["paykit_pay", "paykit_contacts"]);
            let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
            confirm_and_approve(&mut enrolled.first, &enrolled.keypair, &first, &link)
                .await
                .unwrap();
            join(&enrolled.scripted.dispatch, &keys, &enrolled.first);
            let apps = enrolled.first.apps().unwrap();
            let app = apps.iter().find(|app| app.app_id == app_id).unwrap();
            let issued_at = app.cert.as_ref().unwrap().issued_at() / 1000;
            // Other apps copy the path, before the renewal and after it.
            enrolled
                .grants
                .push(grant("copies.the.path", issued_at + 5));
            enrolled.grants.push(grant(client_id, issued_at + 1));
            enrolled.scripted.clock.advance_ms(30 * 24 * 60 * 60 * 1000);
        }
        let store = enrolled.store("after");
        assert!(enrolled.restored(&store, client).await.is_empty());
        let mut listed = enrolled.lists("after");
        listed.sort();
        assert_eq!(listed, ["new.example", "old.example", "to.bitkit"]);
        assert!(enrolled.says_enrolled("after", client), "{client}");
        assert!(enrolled.revokes(&store, client).await.unwrap());
        enrolled.assert_removed(&app_id, client);
        assert_eq!(enrolled.lists("after"), ["to.bitkit"]);
        enrolled.end().await;
    }
}

#[tokio::test]
async fn an_app_approved_just_before_a_removal_gets_the_new_keys_before_it_joins() {
    on_runtime(approved_before_a_removal()).await;
}

async fn approved_before_a_removal() {
    let mut enrolled = Enrolled::new(true).await;
    enrolled.connect("shop.example").await;
    let ring = enrolled.store("ring");
    assert!(enrolled.restored(&ring, "ring").await.is_empty());
    // Approved and listed, but not joined.
    let (next, approved) = enrolled.approves(&ring, "next.example").await;
    approved.unwrap();

    assert!(enrolled.revokes(&ring, "shop.example").await.unwrap());

    let dispatch = &enrolled.scripted.dispatch;
    let epoch = dispatch.identity_doc().unwrap().data_epoch();
    let parts = dispatch.bundles_of(&next);
    assert!(
        parts.iter().any(|(_, last)| *last == epoch),
        "no keys of epoch {epoch}: {parts:?}"
    );
    enrolled.end().await;
}
