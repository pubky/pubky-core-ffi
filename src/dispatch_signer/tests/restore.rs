use pubky::GrantInfo;
use pubky_dispatch_client::testing::Fault;
use pubky_dispatch_core::records::{app_record_path, IDENTITY_PATH, SIGNER_BACKUP_PATH};
use pubky_dispatch_signer::KeyRecoveryStop;

use super::*;
use crate::dispatch_signer::restore::{note_restored, restore, restore_error, Replaces, Signs};

type Read = Result<Option<Vec<u8>>, TransportError>;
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
struct Faulty<R, W> {
    real: Arc<dyn Homeserver>,
    read: R,
    write: W,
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

fn offline() -> TransportError {
    TransportError::Other("offline".into())
}

/// An identity that the install `first` enrolled at its Dispatch, with one app connected. Another
/// install becomes its signer, because it remembers the ID of `first` or because the user has it
/// take over.
pub(super) struct Enrolled {
    pub(super) scripted: Scripted,
    pub(super) keypair: Keypair,
    dir: PathBuf,
    pub(super) first: Signer,
    app_id: [u8; 16],
    grants: Vec<GrantInfo>,
    take_over: bool,
}

impl Enrolled {
    pub(super) async fn new(take_over: bool) -> Self {
        let keypair = Keypair::random();
        let scripted = Scripted::new(&keypair);
        Self::on(scripted, keypair, take_over).await
    }

    pub(super) async fn on(scripted: Scripted, keypair: Keypair, take_over: bool) -> Self {
        let dir = std::env::temp_dir().join(format!("dispatch-restore-{}", unix_now_nanos()));
        let store = open_store(dir.join("first").to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let mut first = scripted.create(&store, &keypair).await;
        first.resume().await.unwrap();
        let (relay, _) = loopback_relay().await;
        let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
        let (link, _) = app_link(&keys, "to.bitkit", &["paykit_pay", "paykit_contacts"]);
        let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
        confirm_and_approve(&mut first, &keypair, &store, &link)
            .await
            .unwrap();
        join(&scripted.dispatch, &keys, &first);
        let app_id = keys.app_id_bytes();
        let grant = |client_id: &str, issued_at| GrantInfo {
            grant_id: pubky::GrantId::generate(),
            client_id: client_id.into(),
            capabilities: format!("/pub/x/:r,{}:rw", app_record_path(&app_id)),
            issued_at,
            expires_at: 0,
            kind: Default::default(),
            parent_id: None,
        };
        let grants = vec![grant("copies.the.path", 20), grant("to.bitkit", 10)];
        Self {
            scripted,
            keypair,
            dir,
            first,
            app_id,
            grants,
            take_over,
        }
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

    /// Restore on `store`, with some answers of the Homeserver replaced.
    async fn restore(
        &self,
        store: &Arc<SqliteStore>,
        read: impl Fn(&str) -> Option<Read> + Send + Sync + 'static,
        write: impl Fn(&str) -> Option<Failed> + Send + Sync + 'static,
    ) -> (Option<Signer>, Result<Signs, PubkyCoreError>) {
        let mut env = self.scripted.env(store);
        env.homeserver = Arc::new(Faulty {
            real: env.homeserver.clone(),
            read,
            write,
        });
        let mut here = None;
        let replaces = match self.take_over {
            true => Replaces::Any,
            false => Replaces::Remembered(Some(hex::encode(self.first.install_id()))),
        };
        let signs = restore(&mut here, &env, &self.keypair, &replaces).await;
        (here, signs)
    }

    /// Restore on `store`, which signs then. Returns the clients to connect again.
    pub(super) async fn restored(&self, store: &Arc<SqliteStore>, label: &str) -> Vec<String> {
        let (signer, signs) = self.restore(store, |_| None, |_| None).await;
        assert_eq!(signs.unwrap(), Signs::This, "{label}");
        self.signs(store, signer.unwrap(), label).await
    }

    async fn signs(&self, store: &Arc<SqliteStore>, signer: Signer, label: &str) -> Vec<String> {
        assert_eq!(signer.status(), SignerStatus::Signing, "{label}");
        assert_eq!(self.named().await, signer.install_id(), "{label}");
        let reconnect = note_restored(store, "me", &signer, &self.grants).unwrap();
        signer.close().await.unwrap();
        reconnect
    }

    /// The app is as it was: the Dispatch serves it, and the install on `store` can revoke it.
    pub(super) fn assert_connected(&self, store: &Arc<SqliteStore>, label: &str) {
        let departed = self.scripted.dispatch.app(&self.app_id).departed;
        assert!(!departed, "{label}");
        let known = enrolled_apps(store, "me", "to.bitkit").unwrap();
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
        let signs = restore(&mut here, &env, &enrolled.keypair, &replaces).await;
        assert_eq!(signs.unwrap(), Signs::Other);
        assert!(here.is_none());
        assert_eq!(enrolled.scripted.dispatch.applied().len(), applied);
        assert_eq!(enrolled.named().await, first);
    }

    assert!(enrolled.restored(&store, "remembered").await.is_empty());
    enrolled.assert_connected(&store, "remembered");
    // Revoking the app finds it by the client that got the grant first.
    let copied = enrolled_apps(&store, "me", "copies.the.path").unwrap();
    assert!(copied.is_empty());
    assert!(is_enrolled(&store, "me").unwrap());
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
    let signs = restore(&mut here, &env, &enrolled.keypair, &replaces).await;
    assert_eq!(signs.unwrap(), Signs::Other);
    here.unwrap().close().await.unwrap();
    let _ = std::fs::remove_dir_all(enrolled.dir);
}

#[tokio::test]
async fn an_identity_without_a_dispatch_account_has_nothing_to_restore() {
    let dir = std::env::temp_dir().join(format!("dispatch-restore-{}", unix_now_nanos()));
    let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
    let keypair = Keypair::random();
    let env = Scripted::new(&keypair).env(&store);
    let mut here = None;
    for replaces in [Replaces::Remembered(None), Replaces::Any] {
        let signs = restore(&mut here, &env, &keypair, &replaces).await;
        assert_eq!(signs.unwrap(), Signs::None);
        assert!(here.is_none());
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn without_a_usable_backup_the_key_alone_restores_and_names_the_apps_to_connect_again() {
    without_a_usable_backup(false).await;
}

pub(super) async fn without_a_usable_backup(take_over: bool) {
    for backup in [None, Some(b"damaged".to_vec())] {
        let enrolled = Enrolled::new(take_over).await;
        let store = enrolled.store("after");
        let read = move |path: &str| (path == SIGNER_BACKUP_PATH).then(|| Ok(backup.clone()));
        let (signer, signs) = enrolled.restore(&store, read, |_| None).await;
        assert_eq!(signs.unwrap(), Signs::This);
        let reconnect = enrolled.signs(&store, signer.unwrap(), "key alone").await;
        assert_eq!(reconnect, ["to.bitkit"]);
        let known = enrolled_apps(&store, "me", "to.bitkit").unwrap();
        assert!(known.is_empty());
        enrolled.end().await;
    }
}

#[test]
fn only_a_failure_that_may_clear_up_is_worth_another_try() {
    let damaged = pubky_dispatch_core::Error::Signature("x".into());
    let behind = KeyRecoveryStop::ServiceBehind {
        dispatch_version: 1,
        seen_version: 2,
    };
    let stops = [
        KeyRecoveryStop::UnknownMembers,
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
async fn assert_settles(enrolled: Enrolled, store: Arc<SqliteStore>, label: &str) {
    let env = enrolled.scripted.env(&store);
    let own = match Signer::open(env, keyring(&enrolled.keypair).unwrap()).await {
        Ok(mut signer) => {
            signer.resume().await.unwrap();
            assert_eq!(signer.status(), SignerStatus::Signing, "{label}");
            let own = signer.install_id();
            signer.close().await.unwrap();
            own
        }
        Err(SignerError::Refused(Refusal::NotSetUp)) => enrolled.first.install_id(),
        Err(error) => panic!("{label}: {error}"),
    };
    assert_eq!(enrolled.named().await, own, "{label}");
    assert!(enrolled.restored(&store, label).await.is_empty(), "{label}");
    enrolled.assert_connected(&store, label);
    enrolled.end().await;
}

#[tokio::test]
async fn a_restore_that_lost_the_dispatch_is_finished_or_undone_at_the_next_start() {
    dispatch_lost(false).await;
}

pub(super) async fn dispatch_lost(take_over: bool) {
    let unreachable = |path, after| Fault::Unreachable { path, after };
    let answer_lost = |path, after| Fault::LoseAnswerAfter { path, after };
    let faults: [(&str, MakeFault); 2] =
        [("unreachable", unreachable), ("answer lost", answer_lost)];
    for (name, fault) in faults {
        let mut stopped = 0;
        // At each of its requests in turn.
        for after in 0.. {
            let enrolled = Enrolled::new(take_over).await;
            let store = enrolled.store("after");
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
            assert_settles(enrolled, store, &format!("{name} at {after}")).await;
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
            assert_settles(enrolled, store, &label).await;
        }
    }
}
