//! Starting an account again that its Dispatch lost for good.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

use pubky_dispatch_client::testing::{Fault, Router, ScriptedDispatch, DISPATCH_ORIGIN};
use pubky_dispatch_client::transport::MockTransport;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::IdentityKey;
use pubky_dispatch_core::records::{IdentityDoc, SignerBackup, IDENTITY_PATH, SIGNER_BACKUP_PATH};
use pubky_dispatch_signer::KeyRecoveryConfirmed;

use super::restore::{
    close_any, grant_of, no_backup, offline, on_runtime, restore, shown, Enrolled, Failed, Read,
};
use super::*;
use crate::dispatch_signer::restore::{
    note_restored, put_apps, unfinished, Replaces, Signs, RESTORING_NS,
};

/// A Dispatch and the way to it.
type Before = (Arc<ScriptedDispatch>, Arc<MockTransport>);

/// What the operator of the Dispatch brings back.
enum Back {
    /// Another Dispatch, where the account was created at another time.
    Dispatch(Before),
    /// The same account at that version.
    Version(Box<IdentityDoc>),
}

const ACCOUNT_LOST: &str = "dispatch-refused/account-lost: ";
const RESTORE: &str = "dispatch-refused/restore: ";
const RETRY: &str = "dispatch-pending/retry: ";

/// The calls that go on with a start of the account.
const CALLS: [&str; 5] = ["run", "approve", "take over", "set up again", "revoke"];

/// What a start sends that doesn't arrive.
#[derive(Clone, Copy, Debug)]
enum Sent {
    Enrollment,
    Version,
    Backup,
    Publication,
}

/// What the Dispatch says of the account after it lost it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Lost {
    /// Its operator may still bring it back.
    ForNow,
    ForGood,
    /// It holds nothing of it, and doesn't know that it had one.
    Unknown,
}

impl Enrolled {
    /// [`Enrolled::new`], with the install on the store returned signing since.
    async fn on_ring() -> (Self, Arc<SqliteStore>) {
        let enrolled = Self::new(true).await;
        let ring = enrolled.store("ring");
        assert!(enrolled.restored(&ring, "on ring").await.is_empty());
        (enrolled, ring)
    }

    fn generation(&self) -> Option<u64> {
        let served = self.scripted.dispatch.identity_doc();
        served.map(|doc| doc.generation())
    }

    /// Returns the generation that is lost.
    fn lose(&self, lost: Lost) -> u64 {
        let dispatch = &self.scripted.dispatch;
        let generation = self.generation().unwrap();
        dispatch.lose_account();
        match lost {
            Lost::ForNow => {}
            Lost::ForGood => dispatch.retire(generation),
            Lost::Unknown => dispatch.lose_mark(),
        }
        self.scripted.clock.advance_ms(1_000);
        generation
    }

    /// The operator starts the Dispatch empty, with the key it had. Returns the one from before.
    fn starts_empty(&mut self) -> Before {
        let key = IdentityKey::from_secret(self.keypair.secret());
        let empty = ScriptedDispatch::unenrolled(&key, [9; 32], self.scripted.clock.clone());
        self.scripted.clock.advance_ms(1_000);
        self.is_back((empty.clone(), empty.transport()))
    }

    /// The operator has the Dispatch `before` back. Returns the one that it replaces.
    fn is_back(&mut self, before: Before) -> Before {
        self.scripted.clock.advance_ms(1_000);
        let (dispatch, transport) = before;
        (
            std::mem::replace(&mut self.scripted.dispatch, dispatch),
            std::mem::replace(&mut self.scripted.transport, transport),
        )
    }

    /// The operator brings `back` what was there before. Returns what it replaces.
    fn brings(&mut self, back: Back) -> Back {
        match back {
            Back::Dispatch(before) => Back::Dispatch(self.is_back(before)),
            Back::Version(doc) => {
                let dispatch = &self.scripted.dispatch;
                let replaced = dispatch.identity_doc().unwrap();
                dispatch.set_back_to(&doc);
                self.scripted.clock.advance_ms(1_000);
                Back::Version(Box::new(replaced))
            }
        }
    }

    /// The operator starts the Dispatch empty, and the start there is cut off as in
    /// [`Enrolled::fails_to_send`]. Returns the Dispatch from before.
    async fn is_cut_off(
        &mut self,
        store: &Arc<SqliteStore>,
        sent: Sent,
        again: bool,
        label: &str,
    ) -> Before {
        let before = self.starts_empty();
        self.fails_to_send(store, sent, again, label).await;
        before
    }

    /// The user starts the lost account with the install on `store`, whose `sent` doesn't arrive. An
    /// install that has a start under way sends that one `again` first.
    async fn fails_to_send(&self, store: &Arc<SqliteStore>, sent: Sent, again: bool, label: &str) {
        let fails = |path: &str| {
            self.scripted.dispatch.fail_next(Fault::Unreachable {
                path: path.into(),
                after: again.into(),
            });
            None
        };
        let file = match sent {
            Sent::Enrollment => fails("/v1/enroll"),
            Sent::Version => fails("/identity"),
            Sent::Backup => Some(SIGNER_BACKUP_PATH),
            Sent::Publication => Some(IDENTITY_PATH),
        };
        let is_unsent = move |path: &str| (Some(path) == file).then_some(Failed::Unsent);
        let (here, signs) = self.tap(store, self.env(store, |_| None, is_unsent)).await;
        close_any(here).await;
        match signs {
            Err(error) => assert!(error.to_string().contains(RETRY), "{label}: {error}"),
            // The Dispatch has the start before the backup is written, and the next run does that.
            Ok(_) => assert!(matches!(sent, Sent::Backup), "{label}"),
        }
    }

    /// The operator starts the Dispatch empty, and the start from "ring" arrives there, but neither
    /// its backup nor its publication reaches the Homeserver. Returns the Dispatch from before.
    async fn only_dispatch_has_start(&mut self, ring: &Arc<SqliteStore>) -> Before {
        let before = self.starts_empty();
        let is_unsent = |path: &str| {
            let is_file = [SIGNER_BACKUP_PATH, IDENTITY_PATH].contains(&path);
            is_file.then_some(Failed::Unsent)
        };
        let env = self.env(ring, |_| None, is_unsent);
        close_any(self.tap(ring, env).await.0).await;
        before
    }

    /// The version that the Dispatch serves, the signer's backup and the published version.
    fn stands(&self) -> [Option<Vec<u8>>; 3] {
        let identity = self.keypair.public_key().to_bytes();
        let served = self.scripted.dispatch.identity_doc();
        let file = |path| self.scripted.files.file(identity, path);
        [
            served.map(|doc| doc.hash().to_vec()),
            file(SIGNER_BACKUP_PATH),
            file(IDENTITY_PATH),
        ]
    }

    /// Whether neither the backup nor the published version is of a later generation than the one
    /// that the Dispatch serves, which takes a start from the next device then.
    fn fits(&self) -> bool {
        let identity = self.keypair.public_key().to_bytes();
        let backup = self.scripted.files.file(identity, SIGNER_BACKUP_PATH);
        let backup: SignerBackup = serde_json::from_slice(&backup.unwrap()).unwrap();
        let key = IdentityKey::from_secret(self.keypair.secret());
        let backup = backup.open(&key).unwrap().identity_doc().generation();
        let published = self.scripted.files.identity_doc(&identity).unwrap();
        Some(backup.max(published.generation())) <= self.generation()
    }

    /// The next run of the install on `store`, and then the user's tap there. Returns whether it
    /// signs since. If it doesn't, the user is told, and nothing was written.
    ///
    /// This is the one place that says how a device gets past a start that was cut off before the
    /// account came back.
    async fn gets_past(&self, store: &Arc<SqliteStore>, label: &str) -> bool {
        let (before, fits) = (self.stands(), self.fits());
        if let Ok(signer) = self.open(store).await {
            let starts = is_starting(&signer);
            signer.close().await.unwrap();
            if let Err(error) = self.runs(store).await {
                // One whose start arrived only finishes it, which changes nothing for the others.
                let may_finish = !starts && !fits;
                let same = self.stands() == before;
                assert!(same || may_finish, "{label}, a run: {error}");
            }
        }
        let before = self.stands();
        let (here, signs) = self.tap(store, self.scripted.env(store)).await;
        match signs.map_err(|error| error.to_string()) {
            Ok(signs) => {
                assert_eq!(signs, Signs::This, "{label}");
                self.signs(store, here.unwrap(), label).await;
                true
            }
            Err(error) => {
                close_any(here).await;
                assert!(error.contains(RESTORE), "{label}: {error}");
                assert!(self.stands() == before, "{label}: {error}");
                false
            }
        }
    }

    /// The different enrollments sent so far.
    fn enrollments(&self) -> usize {
        let sent = self.scripted.transport.requests();
        let sent = sent.iter().filter(|r| r.path_and_query.contains("/enroll"));
        let bodies: std::collections::HashSet<_> = sent.map(|r| r.body.clone()).collect();
        bodies.len()
    }

    /// The user has the install on `store` manage the pubky, through `env`.
    async fn tap(
        &self,
        store: &Arc<SqliteStore>,
        env: SignerEnv,
    ) -> (Option<Signer>, Result<Signs, PubkyCoreError>) {
        self.tap_confirmed(store, env, None).await
    }

    /// [`Enrolled::tap`], with the survey that the user accepted.
    async fn tap_confirmed(
        &self,
        store: &Arc<SqliteStore>,
        env: SignerEnv,
        confirmed: Option<&str>,
    ) -> (Option<Signer>, Result<Signs, PubkyCoreError>) {
        let (mut here, any) = (None, Replaces::Any);
        let (keypair, grants) = (&self.keypair, &self.grants);
        let signs = restore(&mut here, &env, store, keypair, &any, grants, confirmed).await;
        (here, signs)
    }

    /// The user has this device set up again, on `store` and through `env`. `remembered` is the ID
    /// that this install had before.
    async fn sets_up_again(
        &self,
        store: &Arc<SqliteStore>,
        env: SignerEnv,
        remembered: Option<[u8; 16]>,
    ) -> (Option<Signer>, Result<Signs, String>) {
        let mut here = None;
        let replaces = Replaces::RememberedByUser(remembered.map(hex::encode));
        let (keypair, grants) = (&self.keypair, &self.grants);
        let signs = restore(&mut here, &env, store, keypair, &replaces, grants, None).await;
        (here, signs.map_err(|error| error.to_string()))
    }

    /// The tap that can't go through now. Returns its error.
    async fn tap_fails(&self, store: &Arc<SqliteStore>, env: SignerEnv, label: &str) -> String {
        let (here, signs) = self.tap(store, env).await;
        close_any(here).await;
        match signs {
            Err(error) => error.to_string(),
            Ok(signs) => panic!("{label}: {signs:?}"),
        }
    }

    /// The tap goes through: the install on `store` signs for the account at `generation`, and the
    /// app is still connected.
    async fn tap_signs(&self, store: &Arc<SqliteStore>, generation: u64, label: &str) -> [u8; 16] {
        let (here, signs) = self.tap(store, self.scripted.env(store)).await;
        assert_eq!(signs.map_err(|e| e.to_string()), Ok(Signs::This), "{label}");
        self.assert_started(store, here.unwrap(), generation, label)
            .await
    }

    async fn assert_started(
        &self,
        store: &Arc<SqliteStore>,
        signer: Signer,
        generation: u64,
        label: &str,
    ) -> [u8; 16] {
        let named = signer.install_id();
        assert!(self.signs(store, signer, label).await.is_empty(), "{label}");
        assert_eq!(self.generation(), Some(generation), "{label}");
        let served = self.scripted.dispatch.identity_doc().unwrap();
        assert!(served.listed_cert(&self.app_id).is_some(), "{label}");
        let files = &self.scripted.files;
        let published = files.file(self.keypair.public_key().to_bytes(), IDENTITY_PATH);
        let published: SignedDoc = serde_json::from_slice(&published.unwrap()).unwrap();
        assert_eq!(&published, served.signed(), "{label}");
        self.assert_connected(store, label);
        assert!(!unfinished(store, &self.identity()).unwrap(), "{label}");
        named
    }

    /// [`Enrolled::on_ring`], where the start of the lost account never arrived. Another device
    /// started it since.
    async fn overtaken() -> (Self, Arc<SqliteStore>) {
        let (enrolled, ring) = Self::on_ring().await;
        let lost = enrolled.lose(Lost::ForGood);
        enrolled.scripted.dispatch.fail_next(unsent("/v1/enroll"));
        let env = enrolled.scripted.env(&ring);
        enrolled.tap_fails(&ring, env, "never arrived").await;
        let new = enrolled.store("new");
        enrolled.tap_signs(&new, lost + 1, "faster").await;
        (enrolled, ring)
    }

    /// "ring" started the account again, which is published, and then the Dispatch has the one from
    /// before back: the same account at that version when `in_place`. Also returns what that
    /// replaced, and the install that made the start.
    async fn went_back(in_place: bool, label: &str) -> (Self, Arc<SqliteStore>, Back, [u8; 16]) {
        let mut enrolled = Self::new(true).await;
        let earlier = enrolled.scripted.dispatch.identity_doc().unwrap();
        let ring = enrolled.store("ring");
        assert!(enrolled.restored(&ring, label).await.is_empty());
        let before = match in_place {
            true => enrolled.brings(Back::Version(Box::new(earlier))),
            false => Back::Dispatch(enrolled.starts_empty()),
        };
        let named = enrolled.tap_signs(&ring, 2, label).await;
        let after = enrolled.brings(before);
        (enrolled, ring, after, named)
    }

    /// "ring" started the account anew, and "new" restored that start from its backup, until the
    /// Dispatch was away. The version isn't published yet. Also returns the backup from before.
    async fn with_restored_start(label: &str) -> (Self, Arc<SqliteStore>, Vec<u8>) {
        let (mut enrolled, ring) = Self::on_ring().await;
        let earlier = enrolled.stands()[1].clone().unwrap();
        let sent = Sent::Publication;
        enrolled.is_cut_off(&ring, sent, false, label).await;
        for requests in 0.. {
            let new = enrolled.store(&format!("new {requests}"));
            let signs = enrolled.taps_until(&new, requests, false).await;
            if enrolled.has_start(&new).await {
                return (enrolled, new, earlier);
            }
            assert!(signs.is_err(), "{label}: {signs:?}");
        }
        unreachable!()
    }

    /// The Dispatch lost the start in the backup, and another device started the account. It had read
    /// the backup when that was still the `earlier` one, so its version is in the same place. When
    /// `is_later`, one more was signed since. The files `unsent` don't reach the Homeserver. Returns
    /// the store of the device that signs then.
    async fn is_displaced(
        &mut self,
        earlier: &[u8],
        is_later: bool,
        unsent: &'static [&'static str],
        label: &str,
    ) -> Arc<SqliteStore> {
        let backed_up = !unsent.contains(&SIGNER_BACKUP_PATH);
        self.starts_empty();
        let displaced = self.stands()[1].clone();
        let env = |store: &Arc<SqliteStore>| {
            let (files, identity) = (self.scripted.files.clone(), self.keypair.public_key());
            let (displaced, earlier) = (displaced.clone(), earlier.to_vec());
            let read = move |path: &str| -> Option<Read> {
                let is_displaced = path == SIGNER_BACKUP_PATH
                    && files.file(identity.to_bytes(), path) == displaced;
                is_displaced.then(|| Ok(Some(earlier.clone())))
            };
            let is_unsent = move |path: &str| unsent.contains(&path).then_some(Failed::Unsent);
            self.env(store, read, is_unsent)
        };
        let mut other = self.store("other");
        let (here, _) = self.takes_over(&other, env(&other)).await;
        close_any(here).await;
        if is_later && backed_up {
            self.approves(&other, "late.example").await.1.unwrap();
        } else if is_later {
            other = self.store("later");
            let (here, _) = self.takes_over(&other, env(&other)).await;
            close_any(here).await;
        }
        assert_eq!(self.stands()[1] == displaced, !backed_up, "{label}");
        other
    }

    /// [`Enrolled::tap`], where the user accepts what that loses.
    async fn takes_over(
        &self,
        store: &Arc<SqliteStore>,
        env: SignerEnv,
    ) -> (Option<Signer>, Result<Signs, String>) {
        let (mut here, mut signs) = self.tap(store, env.clone()).await;
        if let Ok(Signs::Losing { survey, .. }) = &signs {
            let survey = survey.clone();
            close_any(here).await;
            (here, signs) = self.tap_confirmed(store, env, Some(&survey)).await;
        }
        (here, signs.map_err(|error| error.to_string()))
    }

    /// The user has the install on `store` manage the pubky, whose Dispatch is away after so many
    /// `requests`. The app is `closed` before it notes that the call ended.
    async fn taps_until(
        &self,
        store: &Arc<SqliteStore>,
        requests: usize,
        closed: bool,
    ) -> Result<Signs, String> {
        let mut env = self.scripted.env(store);
        env.transport = Arc::new(CutOff {
            real: env.transport.clone(),
            left: AtomicUsize::new(requests),
        });
        let (here, signs) = self.tap(store, env).await;
        if let (Ok(Signs::This), Some(signer), false) = (&signs, &here, closed) {
            note_restored(store, &self.identity(), signer, &self.grants).unwrap();
        }
        close_any(here).await;
        signs.map_err(|error| error.to_string())
    }

    /// Whether the install on `store` has a start under way.
    async fn has_start(&self, store: &Arc<SqliteStore>) -> bool {
        let Ok(signer) = self.open(store).await else {
            return false;
        };
        let starts = is_starting(&signer);
        signer.close().await.unwrap();
        starts
    }

    /// What was there `before` is back, and the user makes `call` on "new", which has a start under
    /// way from the later one. It answers `restore`, and neither it nor one of the `others` writes
    /// anything. All goes on once the operator has the later one back.
    async fn stops(&mut self, call: &str, before: Back, others: &[&str], label: &str) {
        let after = self.brings(before);
        let stands = self.stands();
        let named = self.scripted.dispatch.identity_doc().unwrap().body().signer;
        let new = self.store("new");
        // A revocation goes through once this device signs again.
        let code = if call == "revoke" { RETRY } else { RESTORE };
        for _ in 0..2 {
            let error = self.calls(call, &new, named).await.unwrap_err();
            assert!(error.contains(code), "{label}: {error}");
            assert!(self.stands() == stands, "{label}: {error}");
        }
        for name in ["new"].iter().chain(others) {
            let store = self.store(name);
            let error = self
                .tap_fails(&store, self.scripted.env(&store), label)
                .await;
            assert!(error.contains(RESTORE), "{label}: {error}");
        }
        assert!(self.stands() == stands, "{label}");

        self.brings(after);
        let (here, signs) = self.tap(&new, self.scripted.env(&new)).await;
        assert_eq!(signs.map_err(|e| e.to_string()), Ok(Signs::This), "{label}");
        self.signs(&new, here.unwrap(), label).await;
    }

    /// One of [`CALLS`] on `store`. `remembered` is the ID that this install had before.
    async fn calls(
        &self,
        call: &str,
        store: &Arc<SqliteStore>,
        remembered: [u8; 16],
    ) -> Result<(), String> {
        let env = self.scripted.env(store);
        let (here, signs) = match call {
            "take over" => self.tap(store, env).await,
            "set up again" => {
                let (here, signs) = self.sets_up_again(store, env, Some(remembered)).await;
                (here, signs.map_err(validation))
            }
            "run" => return self.runs(store).await.map(|_| ()),
            "approve" => {
                let (_, approved) = self.approves(store, "late.example").await;
                return approved.map_err(|error| error.to_string());
            }
            _ => {
                let revoked = self.revokes(store, "to.bitkit").await;
                return revoked.map(|_| ()).map_err(|error| error.to_string());
            }
        };
        close_any(here).await;
        assert!(signs.is_err() || matches!(signs, Ok(Signs::This)), "{call}");
        signs.map(|_| ()).map_err(|error| error.to_string())
    }

    /// What the next run of the install on `store` answers.
    async fn runs(&self, store: &Arc<SqliteStore>) -> Result<u32, String> {
        let mut signer = self.open(store).await.unwrap();
        let resumed = self.resumed(store, &mut signer).await;
        signer.close().await.unwrap();
        resumed.map_err(|error| error.to_string())
    }

    /// The user approved an app on `store`, which nothing was signed for yet. Returns its request.
    async fn keeps(&self, store: &Arc<SqliteStore>) -> [u8; 32] {
        let (link, hash) = client_link("next.example", &["paykit_pay", "paykit_contacts"]);
        let signer = self.open(store).await.unwrap();
        confirm(&signer, store, &self.identity(), &link).unwrap();
        signer.close().await.unwrap();
        hash
    }

    fn still_keeps(&self, store: &Arc<SqliteStore>, request: &[u8; 32]) -> bool {
        let kept = kept_approval(store, &self.identity(), request);
        kept.unwrap().is_some()
    }

    /// Another body stands at the newest version on the Homeserver, which stops the install on
    /// `store` once it is to sign something.
    async fn contradict(&self, store: &Arc<SqliteStore>) {
        let served = self.scripted.dispatch.identity_doc().unwrap();
        let mut body = served.body().clone();
        body.record_max_age = Some(86_400);
        let other = IdentityDoc::sign(&IdentityKey::from_secret(self.keypair.secret()), body);
        let other = serde_json::to_vec(other.unwrap().signed()).unwrap();
        let identity = self.keypair.public_key().to_bytes();
        self.scripted.files.put(identity, IDENTITY_PATH, other);
        self.approves(store, "late.example").await.1.unwrap_err();
        let error = self.runs(store).await.unwrap_err();
        assert!(error.contains("dispatch-refused/restore: "), "{error}");
    }
}

#[tokio::test]
async fn a_lost_account_has_a_code_of_its_own() {
    on_runtime(async {
        for (lost, code) in [
            (Lost::ForNow, RETRY),
            (Lost::ForGood, ACCOUNT_LOST),
            (Lost::Unknown, ACCOUNT_LOST),
        ] {
            let (enrolled, ring) = Enrolled::on_ring().await;
            let named = enrolled.named().await;
            enrolled.lose(lost);
            let sent = enrolled.enrollments();
            for _ in 0..2 {
                let error = enrolled.runs(&ring).await.unwrap_err();
                assert!(error.contains(code), "{lost:?}, a run: {error}");
            }
            // Neither does a restore start it again, which nobody asked for that.
            let after = enrolled.store("after");
            let env = enrolled.scripted.env(&after);
            let restored = async |remembered: [u8; 16]| {
                let (mut here, keypair) = (None, &enrolled.keypair);
                let replaces = Replaces::Remembered(Some(hex::encode(remembered)));
                let signs = restore(&mut here, &env, &after, keypair, &replaces, &[], None).await;
                close_any(here).await;
                signs.map_err(|error| error.to_string())
            };
            let error = restored(named).await.unwrap_err();
            assert!(error.contains(code), "{lost:?}, a restore: {error}");
            if lost != Lost::ForNow {
                // An install that didn't sign has nothing to do with it.
                assert_eq!(restored([7; 16]).await, Ok(Signs::Other), "{lost:?}");
            }
            assert_eq!(enrolled.enrollments(), sent, "{lost:?}");
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_tap_starts_a_lost_account_again_and_a_healthy_one_goes_on() {
    on_runtime(async {
        for lost in [Lost::ForGood, Lost::Unknown] {
            let label = format!("{lost:?}");
            let (enrolled, ring) = Enrolled::on_ring().await;
            let named = enrolled.named().await;
            let first = enrolled.generation().unwrap();
            assert_eq!(enrolled.tap_signs(&ring, first, "healthy").await, named);

            enrolled.lose(lost);
            enrolled.runs(&ring).await.unwrap_err();
            let again = enrolled.tap_signs(&ring, first + 1, &label).await;
            assert_eq!(again, named, "{label}");
            assert_eq!(enrolled.runs(&ring).await, Ok(0), "{label}");
            let sent = enrolled.enrollments();
            enrolled.tap_signs(&ring, first + 1, &label).await;
            assert_eq!(enrolled.enrollments(), sent, "{label}");
            enrolled.end().await;
        }
    })
    .await;
}

/// The way to the Dispatch, where something else answers or nothing does.
struct Elsewhere(Option<u16>);

impl Transport for Elsewhere {
    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        assert!(!request.path_and_query.contains("/enroll"));
        let answer = self.0.ok_or_else(offline).map(|status| Response {
            status,
            headers: Vec::new(),
            body: br#"{"code":"not_found","message":"","current":{"hosted":false}}"#.to_vec(),
        });
        Box::pin(std::future::ready(answer))
    }

    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        Box::pin(tokio::time::sleep(std::time::Duration::from_millis(ms)))
    }
}

#[tokio::test]
async fn an_account_starts_again_only_when_its_dispatch_says_that_it_is_lost() {
    on_runtime(async {
        let (enrolled, ring) = Enrolled::on_ring().await;
        let lost = enrolled.lose(Lost::ForNow);
        let sent = enrolled.enrollments();
        let new = enrolled.store("new");
        for store in [&ring, &new] {
            let env = enrolled.scripted.env(store);
            let error = enrolled.tap_fails(store, env, "may come back").await;
            assert!(error.contains(RETRY), "{error}");
        }
        enrolled.scripted.dispatch.retire(lost);
        for answer in [None, Some(404), Some(503)] {
            for store in [&ring, &new] {
                let env = SignerEnv {
                    transport: Arc::new(Elsewhere(answer)),
                    ..enrolled.scripted.env(store)
                };
                let label = format!("{answer:?}");
                let error = enrolled.tap_fails(store, env, &label).await;
                assert!(!error.contains(ACCOUNT_LOST), "{label}: {error}");
                assert!(answer.is_some() || error.contains(RETRY), "{error}");
            }
        }
        assert_eq!(enrolled.enrollments(), sent);
        enrolled.tap_signs(&new, lost + 1, "lost").await;

        // The new one is lost only once the Dispatch says so of it.
        assert_eq!(enrolled.lose(Lost::ForNow), lost + 1);
        let sent = enrolled.enrollments();
        let env = enrolled.scripted.env(&new);
        let error = enrolled.tap_fails(&new, env, "again").await;
        assert!(error.contains(RETRY), "{error}");
        assert_eq!(enrolled.enrollments(), sent);
        enrolled.scripted.dispatch.retire(lost + 1);
        enrolled.tap_signs(&new, lost + 2, "lost again").await;
        enrolled.end().await;
    })
    .await;
}

/// The next request to `path` doesn't arrive.
fn unsent(path: &str) -> Fault {
    Fault::Unreachable {
        path: path.into(),
        after: 0,
    }
}

/// The next request to `path` arrives, and its answer doesn't come back.
fn answer_lost(path: &str) -> Fault {
    Fault::LoseAnswer { path: path.into() }
}

#[tokio::test]
async fn a_start_that_was_interrupted_is_finished_and_never_made_twice() {
    on_runtime(async {
        let faults = [
            Some(unsent("/v1/enroll")),
            Some(answer_lost("/v1/enroll")),
            Some(unsent("/identity")),
            Some(answer_lost("/identity")),
            // The Homeserver doesn't take the version.
            None,
        ];
        for fault in faults {
            // On the install that signed or a new one, and finished by its next run or the tap.
            for (signed, run) in [(true, true), (true, false), (false, true), (false, false)] {
                let label = format!("{fault:?}, signed: {signed}, run: {run}");
                let (enrolled, ring) = Enrolled::on_ring().await;
                let store = if signed { ring } else { enrolled.store("new") };
                let lost = enrolled.lose(Lost::ForGood);
                let sent = enrolled.enrollments();
                let env = match fault.clone() {
                    Some(fault) => {
                        enrolled.scripted.dispatch.fail_next(fault);
                        enrolled.scripted.env(&store)
                    }
                    None => enrolled.env(
                        &store,
                        |_| None,
                        |path| (path == IDENTITY_PATH).then_some(Failed::Unsent),
                    ),
                };
                let error = enrolled.tap_fails(&store, env, &label).await;
                assert!(error.contains(RETRY), "{label}: {error}");
                if run {
                    assert_eq!(enrolled.runs(&store).await, Ok(0), "{label}");
                }
                enrolled.tap_signs(&store, lost + 1, &label).await;
                assert_eq!(enrolled.enrollments(), sent + 1, "{label}");
                enrolled.end().await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn an_account_started_again_on_one_device_is_taken_over_on_the_other() {
    on_runtime(async {
        // How far the other device's own start got before, and how long ago that was: the Dispatch
        // takes one for five minutes.
        for (before, minutes) in [
            (None, 0),
            (Some(true), 0),
            (Some(true), 10),
            (Some(false), 0),
            (Some(false), 10),
        ] {
            let label = format!("{before:?}, {minutes} minutes");
            let (enrolled, ring) = Enrolled::on_ring().await;
            let lost = enrolled.lose(Lost::ForGood);
            if let Some(arrived) = before {
                enrolled.scripted.dispatch.fail_next(match arrived {
                    true => answer_lost("/v1/enroll"),
                    false => unsent("/v1/enroll"),
                });
                let env = enrolled.scripted.env(&ring);
                enrolled.tap_fails(&ring, env, &label).await;
            }
            let new = enrolled.store("new");
            let named = enrolled.tap_signs(&new, lost + 1, &label).await;
            enrolled.scripted.clock.advance_ms(minutes * 60_000);

            for _ in 0..2 {
                let kept = enrolled.keeps(&ring).await;
                let error = enrolled.runs(&ring).await.unwrap_err();
                assert!(error.contains("/other-signer: "), "{label}: {error}");
                assert_eq!(enrolled.named().await, named, "{label}");
                assert!(!enrolled.still_keeps(&ring, &kept), "{label}");
            }
            // It gives its own start up, and no other one is made.
            let sent = enrolled.enrollments();
            let taken_over = enrolled.tap_signs(&ring, lost + 1, &label).await;
            assert_ne!(taken_over, named, "{label}");
            assert_eq!(enrolled.enrollments(), sent, "{label}");
            let error = enrolled.runs(&new).await.unwrap_err();
            assert!(error.contains("/other-signer: "), "{label}: {error}");
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn an_account_whose_newest_version_never_arrived_is_not_lost() {
    on_runtime(async {
        // The tap on the install that signed before and on a new one, and a restore by the app.
        for (name, by_user) in [("before", true), ("new", true), ("new", false)] {
            let label = format!("{name}, by the user: {by_user}");
            let enrolled = Enrolled::new(true).await;
            for name in ["before", "ring"] {
                let store = enrolled.store(name);
                assert!(enrolled.restored(&store, &label).await.is_empty());
            }
            // The backup has the version, and the Dispatch doesn't.
            let dispatch = &enrolled.scripted.dispatch;
            dispatch.fail_next(unsent("/identity"));
            let ring = enrolled.store("ring");
            enrolled
                .approves(&ring, "late.example")
                .await
                .1
                .unwrap_err();
            let (generation, sent) = (enrolled.generation().unwrap(), enrolled.enrollments());

            let store = enrolled.store(name);
            let named = hex::encode(enrolled.named().await);
            let replaces = match by_user {
                true => Replaces::Any,
                false => Replaces::Remembered(Some(named)),
            };
            let call = async || {
                let (mut here, env) = (None, enrolled.scripted.env(&store));
                let (keypair, grants) = (&enrolled.keypair, &enrolled.grants);
                let signs = restore(&mut here, &env, &store, keypair, &replaces, grants, None);
                let signs = signs.await.map_err(|error| error.to_string());
                (here, signs)
            };
            // Nor is what this install makes of it, which doesn't arrive either.
            for _ in 0..2 {
                dispatch.fail_next(unsent("/identity"));
                let (here, signs) = call().await;
                close_any(here).await;
                let error = signs.unwrap_err();
                assert!(error.contains(RETRY), "{label}: {error}");
                assert_eq!(enrolled.generation(), Some(generation), "{label}");
            }
            let (here, signs) = call().await;
            assert_eq!(signs, Ok(Signs::This), "{label}");
            let here = here.unwrap();
            enrolled
                .assert_started(&store, here, generation, &label)
                .await;
            assert_eq!(enrolled.enrollments(), sent, "{label}");
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_start_that_came_too_late_asks_before_it_cuts_off_an_app() {
    on_runtime(async {
        for backup in [false, true] {
            let label = format!("backup: {backup}");
            let (mut enrolled, ring) = Enrolled::on_ring().await;
            let lost = enrolled.lose(Lost::ForGood);
            enrolled.scripted.dispatch.fail_next(unsent("/v1/enroll"));
            let env = enrolled.scripted.env(&ring);
            enrolled.tap_fails(&ring, env, &label).await;

            // The user started the account on another device, and connected an app there, whose
            // certificate only the backup has.
            let new = enrolled.store("new");
            enrolled.tap_signs(&new, lost + 1, &label).await;
            let (app_id, approved) = enrolled.approves(&new, "late.example").await;
            approved.unwrap();
            let dispatch = &enrolled.scripted.dispatch;
            dispatch.show_listed_cert(app_id, serde_json::Value::Null);
            enrolled.grants.push(grant_of("late.example", &app_id));
            let is_listed = || {
                let served = enrolled.scripted.dispatch.identity_doc().unwrap();
                served.listed_cert(&app_id).is_some()
            };
            let read = move |path: &str| -> Option<Read> {
                match backup {
                    true => None,
                    false => no_backup(path),
                }
            };
            let tap = async |confirmed: Option<&str>| {
                let env = enrolled.env(&ring, read, |_| None);
                let (here, signs) = enrolled.tap_confirmed(&ring, env, confirmed).await;
                close_any(here).await;
                signs
            };

            let mut confirmed = None;
            if !backup {
                let (kept, sent) = (enrolled.keeps(&ring).await, enrolled.enrollments());
                for _ in 0..2 {
                    let survey = shown(tap(None).await, app_id);
                    assert_eq!(enrolled.generation(), Some(lost + 1));
                    assert!(is_listed());
                    // Until then another device signs.
                    let error = enrolled.runs(&ring).await.unwrap_err();
                    assert!(error.contains("/other-signer: "), "{error}");
                    assert!(!enrolled.still_keeps(&ring, &kept));
                    let asked = confirmed.replace(survey.clone());
                    assert!(asked.is_none_or(|asked| asked == survey));
                }
                assert_eq!(enrolled.enrollments(), sent);
            }
            let signs = tap(confirmed.as_deref()).await;
            assert_eq!(signs.map_err(|e| e.to_string()), Ok(Signs::This), "{label}");
            // Without the backup the signer has no way back from its own start: a later one goes on.
            let generation = if backup { lost + 1 } else { lost + 2 };
            assert_eq!(enrolled.generation(), Some(generation), "{label}");
            assert_eq!(is_listed(), backup, "{label}");
            enrolled.assert_connected(&ring, &label);
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn setting_up_again_starts_only_what_this_install_signed_for() {
    on_runtime(async {
        for lost in [Lost::ForNow, Lost::ForGood, Lost::Unknown] {
            for signed in [true, false] {
                let label = format!("{lost:?}, signed: {signed}");
                let (enrolled, ring) = Enrolled::on_ring().await;
                let named = enrolled.named().await;
                let first = enrolled.generation().unwrap();
                let sent = enrolled.enrollments();
                let healthy = enrolled.scripted.env(&ring);
                let (here, signs) = enrolled.sets_up_again(&ring, healthy, Some(named)).await;
                assert_eq!(signs, Ok(Signs::This), "{label}");
                let still = enrolled
                    .assert_started(&ring, here.unwrap(), first, &label)
                    .await;
                assert_eq!(still, named, "{label}");
                let other = enrolled.store("other");
                let env = enrolled.scripted.env(&other);
                let (here, signs) = enrolled.sets_up_again(&other, env, Some([7; 16])).await;
                close_any(here).await;
                assert_eq!(signs, Ok(Signs::Other), "{label}");

                enrolled.lose(lost);
                for remembered in [None, Some([7; 16])] {
                    let env = enrolled.scripted.env(&other);
                    let (here, signs) = enrolled.sets_up_again(&other, env, remembered).await;
                    close_any(here).await;
                    match lost {
                        Lost::ForNow => assert!(signs.unwrap_err().contains(RETRY), "{label}"),
                        _ => assert_eq!(signs, Ok(Signs::Other), "{label}"),
                    }
                }
                let store = match signed {
                    true => ring,
                    false => enrolled.store("after"),
                };
                // Its records say it too.
                let remembered = (!signed).then_some(named);
                let offline = SignerEnv {
                    transport: Arc::new(Elsewhere(None)),
                    ..enrolled.scripted.env(&store)
                };
                let (here, signs) = enrolled.sets_up_again(&store, offline, remembered).await;
                close_any(here).await;
                assert!(signs.unwrap_err().contains(RETRY), "{label}");
                assert_eq!(enrolled.enrollments(), sent, "{label}");

                let env = enrolled.scripted.env(&store);
                let (here, signs) = enrolled.sets_up_again(&store, env, remembered).await;
                if lost == Lost::ForNow {
                    close_any(here).await;
                    assert!(signs.unwrap_err().contains(RETRY), "{label}");
                    assert_eq!(enrolled.enrollments(), sent, "{label}");
                } else {
                    assert_eq!(signs, Ok(Signs::This), "{label}");
                    enrolled
                        .assert_started(&store, here.unwrap(), first + 1, &label)
                        .await;
                    assert_eq!(enrolled.enrollments(), sent + 1, "{label}");
                }
                enrolled.end().await;
            }
        }
    })
    .await;
}

/// The way to the Dispatch, where something `happens` before the request that comes after `left`
/// others.
struct Meanwhile {
    real: Arc<dyn Transport>,
    left: AtomicUsize,
    happens: std::sync::Mutex<Option<BoxFuture<'static, ()>>>,
}

impl Transport for Meanwhile {
    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        let is_now = self.left.fetch_sub(1, Ordering::Relaxed) == 0;
        let happens = is_now.then(|| self.happens.lock().unwrap().take());
        Box::pin(async move {
            if let Some(happens) = happens.flatten() {
                happens.await;
            }
            self.real.send(request).await
        })
    }

    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.real.sleep(ms)
    }
}

/// An install in another process starts the lost account.
async fn starts_elsewhere(env: SignerEnv, keypair: Keypair) -> [u8; 16] {
    let keyring = || keyring(&keypair).unwrap();
    let survey = Signer::survey_provider_loss_with_key(env.clone(), keyring(), DISPATCH_ORIGIN);
    let confirmed = KeyRecoveryConfirmed::shown_and_confirmed(&survey.await.unwrap(), &[]);
    let started = Signer::declare_provider_loss_with_key(env, keyring(), confirmed).await;
    let signer = started.unwrap();
    let named = signer.install_id();
    signer.close().await.unwrap();
    named
}

/// An install in another process takes the account over.
async fn takes_over_elsewhere(env: SignerEnv, keypair: Keypair) -> [u8; 16] {
    let keyring = || keyring(&keypair).unwrap();
    let survey = Signer::survey_key_recovery_new(env.clone(), keyring()).await;
    let confirmed = KeyRecoveryConfirmed::shown_and_confirmed(&survey.unwrap(), &[]);
    let taken_over = Signer::restore_new(env, keyring(), confirmed).await;
    let signer = taken_over.unwrap();
    let named = signer.install_id();
    signer.close().await.unwrap();
    named
}

#[tokio::test]
async fn a_start_says_that_another_device_took_over_before_its_version_was_published() {
    on_runtime(async {
        // Another device takes over just before each request that comes after the start. Once this
        // one's version is published, it signed for the account, and the next call says the rest.
        for before in 0.. {
            let label = format!("before request {before}");
            let (enrolled, ring) = Enrolled::on_ring().await;
            let named = enrolled.named().await;
            // An alarm keeps the new version from the Homeserver at first.
            enrolled.contradict(&ring).await;
            let lost = enrolled.lose(Lost::ForGood);
            let taken_over = Arc::new(OnceLock::new());
            let happens = {
                let (taken_over, new) = (taken_over.clone(), enrolled.store("new"));
                let (env, keypair) = (enrolled.scripted.env(&new), enrolled.keypair.clone());
                let dispatch = enrolled.scripted.dispatch.clone();
                let files = enrolled.scripted.files.clone();
                async move {
                    let is_new = |doc: IdentityDoc| doc.generation() > lost;
                    let published = files.identity_doc(&dispatch.identity());
                    let is_published = published.is_some_and(is_new);
                    let by = match dispatch.identity_doc().is_some_and(is_new) {
                        true => Some((takes_over_elsewhere(env, keypair).await, is_published)),
                        false => None,
                    };
                    taken_over.set(by).unwrap();
                }
            };
            let real = enrolled.scripted.env(&ring);
            let env = SignerEnv {
                transport: Arc::new(Meanwhile {
                    real: real.transport.clone(),
                    left: AtomicUsize::new(before),
                    happens: std::sync::Mutex::new(Some(Box::pin(happens))),
                }),
                ..real
            };
            let (here, signs) = enrolled.sets_up_again(&ring, env, Some(named)).await;
            close_any(here).await;
            let Some(by) = taken_over.get() else {
                assert_eq!(signs, Ok(Signs::This), "{label}");
                assert!(before > 5, "{label}");
                enrolled.end().await;
                break;
            };
            let Some((by, is_published)) = by else {
                assert_eq!(signs, Ok(Signs::This), "{label}");
                enrolled.end().await;
                continue;
            };
            match signs {
                Ok(Signs::This) => assert!(*is_published, "{label}"),
                Ok(signs) => assert_eq!(signs, Signs::Other, "{label}"),
                Err(error) => assert!(error.contains("/other-signer: "), "{label}: {error}"),
            }
            let env = enrolled.scripted.env(&ring);
            let (here, signs) = enrolled.sets_up_again(&ring, env, Some(named)).await;
            close_any(here).await;
            assert_eq!(signs, Ok(Signs::Other), "{label}");
            assert_eq!(enrolled.named().await, *by, "{label}");
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn setting_up_again_never_displaces_a_device_that_was_faster() {
    on_runtime(async {
        // On the install that signed and after its records got lost, for each request that it makes
        // up to its own start: another device starts the account just before that.
        for signed in [true, false] {
            for before in 0.. {
                let label = format!("signed: {signed}, before request {before}");
                let (enrolled, ring) = Enrolled::on_ring().await;
                let named = enrolled.named().await;
                let lost = enrolled.lose(Lost::ForGood);
                let store = match signed {
                    true => ring,
                    false => enrolled.store("after"),
                };
                let faster = Arc::new(OnceLock::new());
                let happens = {
                    let (faster, new) = (faster.clone(), enrolled.store("new"));
                    let (env, keypair) = (enrolled.scripted.env(&new), enrolled.keypair.clone());
                    let transport = enrolled.scripted.transport.clone();
                    let enrolls = move || {
                        let sent = transport.requests();
                        let sent = sent.iter().filter(|r| r.path_and_query.contains("/enroll"));
                        sent.count()
                    };
                    let sent = enrolls();
                    async move {
                        if enrolls() == sent {
                            faster.set(starts_elsewhere(env, keypair).await).unwrap();
                        }
                    }
                };
                let real = enrolled.scripted.env(&store);
                let env = SignerEnv {
                    transport: Arc::new(Meanwhile {
                        real: real.transport.clone(),
                        left: AtomicUsize::new(before),
                        happens: std::sync::Mutex::new(Some(Box::pin(happens))),
                    }),
                    ..real
                };
                let (here, mut signs) = enrolled.sets_up_again(&store, env, Some(named)).await;
                close_any(here).await;
                let Some(faster) = faster.get() else {
                    assert_eq!(signs, Ok(Signs::This), "{label}");
                    assert!(before > 5, "{label}");
                    enrolled.end().await;
                    break;
                };
                if let Err(error) = &signs {
                    let refused = error.contains("dispatch-refused/restore: ");
                    assert!(refused || error.contains(RETRY), "{label}: {error}");
                    let env = enrolled.scripted.env(&store);
                    let (here, again) = enrolled.sets_up_again(&store, env, Some(named)).await;
                    close_any(here).await;
                    signs = again;
                }
                assert_eq!(signs, Ok(Signs::Other), "{label}");
                assert_eq!(enrolled.generation(), Some(lost + 1), "{label}");
                assert_eq!(enrolled.named().await, *faster, "{label}");

                // The user can still have this device take over.
                let (here, signs) = enrolled.tap(&store, enrolled.scripted.env(&store)).await;
                assert_eq!(signs.map_err(|e| e.to_string()), Ok(Signs::This), "{label}");
                let signer = here.unwrap();
                assert_eq!(enrolled.named().await, signer.install_id(), "{label}");
                signer.close().await.unwrap();
                enrolled.end().await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_start_that_came_too_late_is_no_claim_to_the_account() {
    on_runtime(async {
        let (enrolled, ring) = Enrolled::on_ring().await;
        let named = enrolled.named().await;
        let lost = enrolled.lose(Lost::ForGood);
        enrolled.scripted.dispatch.fail_next(unsent("/v1/enroll"));
        let env = enrolled.scripted.env(&ring);
        let (here, signs) = enrolled.sets_up_again(&ring, env, Some(named)).await;
        close_any(here).await;
        assert!(signs.unwrap_err().contains(RETRY));
        let new = enrolled.store("new");
        enrolled.tap_signs(&new, lost + 1, "faster").await;
        let sent = enrolled.enrollments();
        // Nor once it is lost again, which the other device signed for then.
        for (is_lost, code) in [(false, "/other-signer: "), (true, ACCOUNT_LOST)] {
            if is_lost {
                enrolled.lose(Lost::ForGood);
            }
            for _ in 0..2 {
                let env = enrolled.scripted.env(&ring);
                let (here, signs) = enrolled.sets_up_again(&ring, env, Some(named)).await;
                close_any(here).await;
                assert_eq!(signs, Ok(Signs::Other), "{code}");
                // Its own start can still not end, and a run says why.
                let error = enrolled.runs(&ring).await.unwrap_err();
                assert!(error.contains(code), "{error}");
            }
        }
        assert_eq!(enrolled.enrollments(), sent);
        enrolled.tap_signs(&ring, lost + 2, "taken over").await;
        enrolled.end().await;
    })
    .await;
}

#[tokio::test]
async fn an_account_that_is_lost_once_more_during_its_start_starts_again() {
    on_runtime(async {
        // How far the start got before, and whether the Dispatch still knows that it had one.
        for (fault, known) in [
            (unsent("/v1/enroll"), false),
            (answer_lost("/v1/enroll"), true),
            (answer_lost("/v1/enroll"), false),
            (unsent("/identity"), true),
            (unsent("/identity"), false),
            (answer_lost("/identity"), true),
            (answer_lost("/identity"), false),
        ] {
            let label = format!("{fault:?}, known: {known}");
            let (enrolled, ring) = Enrolled::on_ring().await;
            let lost = enrolled.lose(Lost::ForGood);
            let dispatch = &enrolled.scripted.dispatch;
            let arrived = matches!(&fault, Fault::LoseAnswer { path } if path == "/identity");
            dispatch.fail_next(fault);
            let env = enrolled.scripted.env(&ring);
            let error = enrolled.tap_fails(&ring, env, &label).await;
            assert!(error.contains(RETRY), "{label}: {error}");

            dispatch.lose_account();
            match known {
                true if arrived => dispatch.retire(lost + 1),
                true => {}
                false => dispatch.lose_mark(),
            }
            enrolled.scripted.clock.advance_ms(1_000);
            let sent = enrolled.enrollments();
            for _ in 0..2 {
                let error = enrolled.runs(&ring).await.unwrap_err();
                assert!(error.contains(ACCOUNT_LOST), "{label}: {error}");
            }
            assert_eq!(enrolled.enrollments(), sent, "{label}");
            // One generation after the start that it gave up.
            enrolled.tap_signs(&ring, lost + 2, &label).await;
            assert_eq!(enrolled.enrollments(), sent + 1, "{label}");
            assert_eq!(enrolled.runs(&ring).await, Ok(0), "{label}");
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn an_account_starts_again_at_a_dispatch_that_was_set_up_anew_during_its_start() {
    on_runtime(async {
        for fault in [unsent("/v1/enroll"), unsent("/identity")] {
            let label = format!("{fault:?}");
            let (mut enrolled, ring) = Enrolled::on_ring().await;
            let lost = enrolled.lose(Lost::ForGood);
            enrolled.scripted.dispatch.fail_next(fault);
            let env = enrolled.scripted.env(&ring);
            enrolled.tap_fails(&ring, env, &label).await;

            // It has another key, and nothing of the one before.
            let key = IdentityKey::from_secret(enrolled.keypair.secret());
            let clock = enrolled.scripted.clock.clone();
            let anew = ScriptedDispatch::unenrolled(&key, [8; 32], clock);
            enrolled.scripted.transport = anew.transport();
            enrolled.scripted.dispatch = anew;
            let error = enrolled.runs(&ring).await.unwrap_err();
            assert!(error.contains(ACCOUNT_LOST), "{label}: {error}");
            let (here, signs) = enrolled.tap(&ring, enrolled.scripted.env(&ring)).await;
            assert_eq!(signs.map_err(|e| e.to_string()), Ok(Signs::This), "{label}");
            assert_eq!(enrolled.generation(), Some(lost + 2), "{label}");
            here.unwrap().close().await.unwrap();
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_start_waits_once_the_operator_may_bring_the_account_back() {
    on_runtime(async {
        // The Dispatch takes a start for five minutes.
        for minutes in [0, 10] {
            let label = format!("{minutes} minutes");
            let (enrolled, ring) = Enrolled::on_ring().await;
            let generation = enrolled.generation().unwrap();
            let dispatch = &enrolled.scripted.dispatch;
            dispatch.set_account_missing(true).unwrap();
            dispatch.lose_mark();
            enrolled.scripted.clock.advance_ms(1_000);
            dispatch.fail_next(unsent("/v1/enroll"));
            let env = enrolled.scripted.env(&ring);
            enrolled.tap_fails(&ring, env, &label).await;

            // The operator has it back in part.
            dispatch.set_account_missing(false).unwrap();
            enrolled.scripted.clock.advance_ms(minutes * 60_000);
            let (kept, sent) = (enrolled.keeps(&ring).await, enrolled.enrollments());
            for _ in 0..2 {
                let error = enrolled.runs(&ring).await.unwrap_err();
                assert!(error.contains(RETRY), "{label}: {error}");
                let env = enrolled.scripted.env(&ring);
                let error = enrolled.tap_fails(&ring, env, &label).await;
                assert!(error.contains(RETRY), "{label}: {error}");
            }
            assert!(enrolled.still_keeps(&ring, &kept), "{label}");
            assert_eq!(enrolled.enrollments(), sent, "{label}");
            assert_eq!(enrolled.generation(), Some(generation), "{label}");

            // And then gives it up.
            dispatch.retire(generation);
            let error = enrolled.runs(&ring).await.unwrap_err();
            assert!(error.contains(ACCOUNT_LOST), "{label}: {error}");
            assert!(!enrolled.still_keeps(&ring, &kept), "{label}");
            enrolled.tap_signs(&ring, generation + 2, &label).await;
            assert_eq!(enrolled.runs(&ring).await, Ok(0), "{label}");
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn no_start_locks_the_devices_out_of_the_account_that_the_operator_brought_back() {
    on_runtime(async {
        let all = [
            Sent::Enrollment,
            Sent::Version,
            Sent::Backup,
            Sent::Publication,
        ];
        // The devices whose starts were cut off, one after the other. "ring" signed before.
        let starts: [&[&str]; 6] = [
            &["ring"],
            &["new"],
            &["ring", "ring"],
            &["new", "new"],
            &["ring", "new"],
            &["new", "ring"],
        ];
        let orders = [["ring", "new", "newer"], ["newer", "new", "ring"]];
        for (sent, starts) in all.iter().flat_map(|sent| starts.map(|by| (*sent, by))) {
            // Known limit: a device that started twice, with only the versions missing, goes by its
            // first start, which the Dispatch no longer has. The way out is a fresh install.
            let is_limit = |name: &&str| matches!(sent, Sent::Version) && starts == [*name; 2];
            // Whether the account went back a version by it.
            for (went_back, order) in [false, true].iter().flat_map(|w| orders.map(|o| (*w, o))) {
                let label = format!("{sent:?} of {starts:?}, went back: {went_back}, {order:?}");
                let mut enrolled = Enrolled::new(true).await;
                let earlier = enrolled.scripted.dispatch.identity_doc().unwrap();
                assert!(enrolled
                    .restored(&enrolled.store("ring"), &label)
                    .await
                    .is_empty());
                let mut before = None;
                for (at, name) in starts.iter().enumerate() {
                    let again = starts[..at].contains(name);
                    let store = enrolled.store(name);
                    let replaced = enrolled.is_cut_off(&store, sent, again, &label).await;
                    before.get_or_insert(replaced);
                }
                enrolled.is_back(before.unwrap());
                if went_back {
                    enrolled.scripted.dispatch.set_back_to(&earlier);
                }

                let back = enrolled.stands()[0].clone();
                for name in order.iter().chain(&order) {
                    let label = format!("{label}, on {name}");
                    // A device without records signs unless a start got too far, and once one
                    // signed a version, so does every other.
                    let must = enrolled.stands()[0] != back || *name == "newer" && enrolled.fits();
                    let signs = enrolled.gets_past(&enrolled.store(name), &label).await;
                    assert!(signs || !must || is_limit(name), "{label}");
                }
                if starts.iter().any(is_limit) {
                    let label = format!("{label}, on a fresh install");
                    let fresh = enrolled.store("fresh");
                    assert!(enrolled.gets_past(&fresh, &label).await, "{label}");
                }
                enrolled.end().await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_start_stops_in_every_call_once_the_account_is_back() {
    on_runtime(async {
        // Also without the note of the call that started it.
        for (call, noted) in [
            ("take over", true),
            ("set up again", true),
            ("run", true),
            ("run", false),
            ("approve", true),
            ("approve", false),
            ("revoke", true),
            ("revoke", false),
        ] {
            let (mut enrolled, ring) = Enrolled::on_ring().await;
            let generation = enrolled.generation().unwrap();
            let named = enrolled.named().await;
            // The signer goes on with it by sending the version.
            let before = enrolled.is_cut_off(&ring, Sent::Version, false, call).await;
            enrolled.is_back(before);
            if !noted {
                put_apps(RESTORING_NS, &ring, &enrolled.identity(), None).unwrap();
            }
            let stands = enrolled.stands();
            // Also when the Dispatch can't be asked just before.
            for asked in [false, true] {
                let label = format!("{call}, noted: {noted}, asked: {asked}");
                if !asked {
                    enrolled.scripted.dispatch.fail_next(unsent("/"));
                }
                let env = enrolled.scripted.env(&ring);
                let error = match call {
                    "take over" => enrolled.tap_fails(&ring, env, &label).await,
                    "set up again" => {
                        let (here, signs) = enrolled.sets_up_again(&ring, env, Some(named)).await;
                        close_any(here).await;
                        signs.unwrap_err()
                    }
                    "run" => enrolled.runs(&ring).await.unwrap_err(),
                    "approve" => {
                        let (_, approved) = enrolled.approves(&ring, "late.example").await;
                        approved.unwrap_err().to_string()
                    }
                    _ => {
                        let revoked = enrolled.revokes(&ring, "to.bitkit").await;
                        revoked.unwrap_err().to_string()
                    }
                };
                // A revocation goes through once this device signs again.
                let code = if asked && call != "revoke" {
                    RESTORE
                } else {
                    RETRY
                };
                assert!(error.contains(code), "{label}: {error}");
                assert!(enrolled.stands() == stands, "{label}");
            }
            // It does once another device took over.
            let new = enrolled.store("new");
            enrolled.tap_signs(&new, generation, call).await;
            let error = enrolled.runs(&ring).await.unwrap_err();
            assert!(error.contains("/other-signer: "), "{call}: {error}");
            let (here, signs) = enrolled.tap(&ring, enrolled.scripted.env(&ring)).await;
            assert_eq!(signs.map_err(|e| e.to_string()), Ok(Signs::This), "{call}");
            enrolled.signs(&ring, here.unwrap(), call).await;
            assert_eq!(enrolled.runs(&ring).await, Ok(0), "{call}");
            assert_eq!(enrolled.generation(), Some(generation), "{call}");
            match call {
                "revoke" => enrolled.assert_removed(&enrolled.app_id, call),
                _ => enrolled.assert_connected(&ring, call),
            }
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_start_at_a_dispatch_that_went_back_goes_on_after_a_cut_off() {
    on_runtime(async {
        for sent in [
            Sent::Enrollment,
            Sent::Version,
            Sent::Backup,
            Sent::Publication,
        ] {
            // The Dispatch still has the earlier version, or its operator brought the newest back.
            for (signed, is_back) in [(true, false), (true, true), (false, false), (false, true)] {
                let label = format!("{sent:?}, signed: {signed}, is back: {is_back}");
                let enrolled = Enrolled::new(true).await;
                let dispatch = &enrolled.scripted.dispatch;
                let earlier = dispatch.identity_doc().unwrap();
                let ring = enrolled.store("ring");
                assert!(enrolled.restored(&ring, &label).await.is_empty());
                let newest = dispatch.identity_doc().unwrap();
                dispatch.set_back_to(&earlier);
                enrolled.scripted.clock.advance_ms(1_000);
                let store = if signed { ring } else { enrolled.store("new") };
                enrolled.fails_to_send(&store, sent, false, &label).await;
                let generation = earlier.generation() + 1;
                if is_back && enrolled.generation() != Some(generation) {
                    dispatch.set_back_to(&newest);
                }
                assert_eq!(enrolled.runs(&store).await, Ok(0), "{label}");
                enrolled.tap_signs(&store, generation, &label).await;
                enrolled.end().await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_start_at_a_dispatch_that_went_back_stops_once_another_device_signed() {
    on_runtime(async {
        // The device with the start signed before, or it never did. The Dispatch refuses the start
        // of the latter anyway, as the approval has its version already. Those two cases only cover
        // that the device says so, writes nothing and can take over.
        for (sent, signed) in [
            (Sent::Enrollment, true),
            (Sent::Version, true),
            (Sent::Enrollment, false),
            (Sent::Version, false),
        ] {
            let label = format!("{sent:?}, signed: {signed}");
            let enrolled = Enrolled::new(true).await;
            let dispatch = &enrolled.scripted.dispatch;
            let earlier = dispatch.identity_doc().unwrap();
            let (ring, new) = (enrolled.store("ring"), enrolled.store("new"));
            assert!(enrolled.restored(&ring, &label).await.is_empty());
            let newest = dispatch.identity_doc().unwrap();
            dispatch.set_back_to(&earlier);
            enrolled.scripted.clock.advance_ms(1_000);
            let (store, other) = if signed { (ring, new) } else { (new, ring) };
            enrolled.fails_to_send(&store, sent, false, &label).await;
            dispatch.set_back_to(&newest);

            // The other one takes over, and its backup doesn't arrive, or it connects an app.
            if signed {
                let is_unsent = |path: &str| (path == SIGNER_BACKUP_PATH).then_some(Failed::Unsent);
                let env = enrolled.env(&other, |_| None, is_unsent);
                close_any(enrolled.tap(&other, env).await.0).await;
            } else {
                enrolled.approves(&other, "late.example").await.1.unwrap();
            }
            let served = dispatch.identity_doc().unwrap();
            assert!(served.version() > newest.version(), "{label}");
            let stands = enrolled.stands();
            let error = enrolled.runs(&store).await.unwrap_err();
            let code = if signed { RESTORE } else { "/other-signer: " };
            assert!(error.contains(code), "{label}: {error}");
            assert!(enrolled.stands() == stands, "{label}");
            if signed {
                assert!(!enrolled.gets_past(&store, &label).await, "{label}");
                assert_eq!(enrolled.runs(&other).await, Ok(0), "{label}");
            }
            enrolled
                .tap_signs(&store, newest.generation(), &label)
                .await;
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_take_over_ends_a_start_only_while_the_backup_names_the_device_that_signed() {
    on_runtime(async {
        for (sent, gone) in [
            (Sent::Enrollment, true),
            (Sent::Enrollment, false),
            (Sent::Version, true),
            (Sent::Version, false),
        ] {
            // The backup is gone after so many reads, or it is the one from before again.
            for reads in 0.. {
                let label = format!("{sent:?}, gone: {gone}, after {reads} reads");
                let (mut enrolled, ring) = Enrolled::on_ring().await;
                let generation = enrolled.generation().unwrap();
                let earlier = (!gone).then(|| enrolled.stands()[1].clone().unwrap());
                let before = enrolled.is_cut_off(&ring, sent, false, &label).await;
                enrolled.is_back(before);
                let new = enrolled.store("new");
                let is_unsent = |path: &str| (path == IDENTITY_PATH).then_some(Failed::Unsent);
                let env = enrolled.env(&new, |_| None, is_unsent);
                close_any(enrolled.tap(&new, env).await.0).await;

                let stands = enrolled.stands();
                let left = Arc::new(AtomicUsize::new(reads));
                let counts = left.clone();
                let read = move |path: &str| -> Option<Read> {
                    let counts = (path == SIGNER_BACKUP_PATH).then_some(&counts)?;
                    let left = counts.load(Ordering::Relaxed);
                    counts.store(left.saturating_sub(1), Ordering::Relaxed);
                    (left == 0).then(|| Ok(earlier.clone()))
                };
                let env = enrolled.env(&ring, read, |_| None);
                let (here, signs) = enrolled.tap(&ring, env).await;
                close_any(here).await;
                let signs = signs.map_err(|error| error.to_string());
                if signs != Ok(Signs::This) {
                    assert!(enrolled.stands() == stands, "{label}: {signs:?}");
                }
                assert_eq!(
                    enrolled.generation(),
                    Some(generation),
                    "{label}: {signs:?}"
                );
                enrolled.tap_signs(&ring, generation, &label).await;
                enrolled.end().await;
                if left.load(Ordering::Relaxed) > 0 {
                    break;
                }
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_start_stops_until_the_backup_names_the_device_that_took_over_since() {
    on_runtime(async {
        let unsent: [&[&str]; 3] = [
            &[SIGNER_BACKUP_PATH],
            &[IDENTITY_PATH],
            &[SIGNER_BACKUP_PATH, IDENTITY_PATH],
        ];
        for unsent in unsent {
            for sent in [Sent::Enrollment, Sent::Version] {
                let label = format!("{unsent:?} of the other device, {sent:?} of this one");
                let (mut enrolled, ring) = Enrolled::on_ring().await;
                let generation = enrolled.generation().unwrap();
                let before = enrolled.is_cut_off(&ring, sent, false, &label).await;
                enrolled.is_back(before);
                let new = enrolled.store("new");
                let is_unsent = move |path: &str| unsent.contains(&path).then_some(Failed::Unsent);
                let env = enrolled.env(&new, |_| None, is_unsent);
                let back = enrolled.stands()[0].clone();
                let (here, _) = enrolled.tap(&new, env).await;
                close_any(here).await;
                assert!(enrolled.stands()[0] != back, "{label}");

                let backed_up = !unsent.contains(&SIGNER_BACKUP_PATH);
                let signs = enrolled.gets_past(&ring, &label).await;
                assert_eq!(signs, backed_up, "{label}");
                if signs {
                    enrolled.end().await;
                    continue;
                }
                assert_eq!(enrolled.runs(&new).await, Ok(0), "{label}");
                let error = enrolled.runs(&ring).await.unwrap_err();
                assert!(error.contains("/other-signer: "), "{label}: {error}");
                enrolled.tap_signs(&ring, generation, &label).await;
                enrolled.end().await;
            }
        }
    })
    .await;
}

/// The way to the Dispatch, which is cut off after `left` requests.
struct CutOff {
    real: Arc<dyn Transport>,
    left: AtomicUsize,
}

impl Transport for CutOff {
    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        let left = self.left.load(Ordering::Relaxed);
        self.left.store(left.saturating_sub(1), Ordering::Relaxed);
        match left {
            0 => Box::pin(std::future::ready(Err(offline()))),
            _ => self.real.send(request),
        }
    }

    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.real.sleep(ms)
    }
}

/// The way to a Dispatch in whose place its operator has another one after `left` requests.
struct Replaced {
    first: Arc<dyn Transport>,
    then: Arc<dyn Transport>,
    left: AtomicUsize,
}

impl Transport for Replaced {
    fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
        let left = self.left.load(Ordering::Relaxed);
        self.left.store(left.saturating_sub(1), Ordering::Relaxed);
        match left {
            0 => self.then.send(request),
            _ => self.first.send(request),
        }
    }

    fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
        self.first.sleep(ms)
    }
}

#[tokio::test]
async fn a_start_that_arrived_elsewhere_leaves_the_device_that_signs_alone() {
    on_runtime(async {
        // The start of "ring" arrives at an empty Dispatch, and its backup and publication don't
        // reach the Homeserver before the operator has the earlier Dispatch back.
        let (mut enrolled, ring) = Enrolled::on_ring().await;
        let generation = enrolled.generation().unwrap();
        let before = enrolled.only_dispatch_has_start(&ring).await;
        assert_eq!(enrolled.generation(), Some(generation + 1));
        enrolled.is_back(before);
        let new = enrolled.store("new");
        enrolled.tap_signs(&new, generation, "new").await;

        // The backup is still owed each time the app is opened on the first device.
        let stands = enrolled.stands();
        for run in 1..=3 {
            let error = enrolled.runs(&ring).await.unwrap_err();
            assert!(error.contains(RETRY), "run {run}: {error}");
            assert!(enrolled.stands() == stands, "run {run}");
            assert_eq!(enrolled.runs(&new).await, Ok(0), "run {run}");
        }
        // Known limit: that device goes by its own start, which this Dispatch doesn't have. The
        // way out is a fresh install.
        let env = enrolled.scripted.env(&ring);
        let error = enrolled.tap_fails(&ring, env, "ring").await;
        assert!(error.contains(RESTORE), "{error}");
        assert!(enrolled.stands() == stands);
        let fresh = enrolled.store("fresh");
        enrolled.tap_signs(&fresh, generation, "fresh").await;
        enrolled.end().await;
    })
    .await;
}

#[tokio::test]
async fn a_start_that_nobody_can_read_leaves_the_backup_of_the_account_that_is_back() {
    on_runtime(async {
        let (mut enrolled, ring) = Enrolled::on_ring().await;
        let generation = enrolled.generation().unwrap();
        let before = enrolled.only_dispatch_has_start(&ring).await;
        enrolled.is_back(before);

        // The first device still owes the backup of its start, and nobody took over yet.
        let stands = enrolled.stands();
        for run in 1..=2 {
            let error = enrolled.runs(&ring).await.unwrap_err();
            assert!(error.contains(RETRY), "run {run}: {error}");
            let env = enrolled.scripted.env(&ring);
            let error = enrolled.tap_fails(&ring, env, "ring").await;
            assert!(error.contains(RESTORE), "run {run}: {error}");
            assert!(enrolled.stands() == stands, "run {run}");
        }
        // So a new device goes on from the good one, with the app connected and nothing to confirm.
        let new = enrolled.store("new");
        enrolled.tap_signs(&new, generation, "new").await;
        assert_eq!(enrolled.runs(&new).await, Ok(0));
        enrolled.end().await;
    })
    .await;
}

#[tokio::test]
async fn a_start_is_not_made_again_for_an_account_that_comes_back_during_it() {
    on_runtime(async {
        for requests in 0.. {
            let label = format!("after {requests} requests");
            let (mut enrolled, ring) = Enrolled::on_ring().await;
            let new = enrolled.store("new");
            let sent = Sent::Enrollment;
            let before = enrolled.is_cut_off(&new, sent, false, &label).await;
            let (replaced, first) = enrolled.is_back(before);
            let mut env = enrolled.scripted.env(&new);
            env.transport = Arc::new(Replaced {
                first,
                then: env.transport.clone(),
                left: AtomicUsize::new(requests),
            });
            let stands = enrolled.stands();
            let (here, signs) = enrolled.tap(&new, env).await;
            close_any(here).await;
            // It arrived just before that, and its backup would have been the next to be written.
            if replaced.identity_doc().is_some() {
                assert!(enrolled.stands() == stands, "{label}");
                assert_eq!(enrolled.runs(&ring).await, Ok(0), "{label}");
                enrolled.end().await;
                break;
            }
            let error = signs.unwrap_err().to_string();
            assert!(!error.contains(ACCOUNT_LOST), "{label}: {error}");
            let error = enrolled.runs(&new).await.unwrap_err();
            assert!(error.contains(RESTORE), "{label}: {error}");
            assert!(enrolled.stands() == stands, "{label}");
            assert_eq!(enrolled.runs(&ring).await, Ok(0), "{label}");
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_restore_of_a_finished_start_goes_on_after_the_dispatch_was_away() {
    on_runtime(async {
        for call in CALLS {
            // The app may be closed once the signer has the restore, before that is noted. The
            // device may have started the account itself before.
            for (closed, started) in [(false, false), (false, true), (true, false), (true, true)] {
                // The Dispatch is away after so many requests of the restore.
                let mut cut_off = 0;
                for requests in 0.. {
                    let label = format!(
                        "{call}, closed: {closed}, started: {started}, after {requests} requests"
                    );
                    let (enrolled, ring) = Enrolled::on_ring().await;
                    let new = enrolled.store("new");
                    if started {
                        let lost = enrolled.lose(Lost::ForGood);
                        enrolled.tap_signs(&new, lost + 1, &label).await;
                        enrolled.tap_signs(&ring, lost + 1, &label).await;
                    }
                    let lost = enrolled.lose(Lost::ForGood);
                    let named = enrolled.tap_signs(&ring, lost + 1, &label).await;
                    let signs = enrolled.taps_until(&new, requests, closed).await;
                    // The backup is the first version of the start, which is sent once more.
                    let is_cut_off = enrolled.has_start(&new).await;
                    if is_cut_off {
                        cut_off += 1;
                        assert_eq!(enrolled.named().await, named, "{label}");
                        assert_eq!(enrolled.calls(call, &new, named).await, Ok(()), "{label}");
                        assert_ne!(enrolled.named().await, named, "{label}");
                        assert_eq!(enrolled.runs(&new).await, Ok(0), "{label}");
                        if call == "revoke" {
                            enrolled.assert_removed(&enrolled.app_id, &label);
                        } else {
                            enrolled.tap_signs(&new, lost + 1, &label).await;
                        }
                    }
                    enrolled.end().await;
                    if signs.is_ok() && !is_cut_off {
                        break;
                    }
                }
                assert!(cut_off > 0, "{call}, closed: {closed}, started: {started}");
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_restored_start_writes_nothing_once_the_account_is_back() {
    on_runtime(async {
        for call in CALLS {
            // Whether the start was made for the same account, at a Dispatch that went back.
            for (in_place, closed) in [(true, false), (true, true), (false, false), (false, true)] {
                // The Dispatch is away after so many requests, until the restore has the start.
                for requests in 0.. {
                    let label = format!(
                        "{call}, in place: {in_place}, closed: {closed}, after {requests} requests"
                    );
                    let mut enrolled = Enrolled::new(true).await;
                    let earlier = enrolled.scripted.dispatch.identity_doc().unwrap();
                    let ring = enrolled.store("ring");
                    assert!(enrolled.restored(&ring, &label).await.is_empty());
                    let before = match in_place {
                        true => enrolled.brings(Back::Version(Box::new(earlier))),
                        false => Back::Dispatch(enrolled.starts_empty()),
                    };
                    // It is only in the backup.
                    let sent = Sent::Publication;
                    enrolled.fails_to_send(&ring, sent, false, &label).await;
                    let new = enrolled.store("new");
                    let signs = enrolled.taps_until(&new, requests, closed).await;
                    let starts = enrolled.has_start(&new).await;
                    if starts {
                        enrolled.stops(call, before, &["newer"], &label).await;
                    }
                    enrolled.end().await;
                    if starts {
                        break;
                    }
                    assert!(signs.is_err(), "{label}");
                }
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_restored_start_waits_when_something_else_answers_for_the_dispatch() {
    on_runtime(async {
        for call in CALLS {
            let (enrolled, ring) = Enrolled::on_ring().await;
            let lost = enrolled.lose(Lost::ForGood);
            let named = enrolled.tap_signs(&ring, lost + 1, call).await;
            let mut stores = (0..).map(|at| (at, enrolled.store(&format!("new {at}"))));
            let new = loop {
                let (requests, store) = stores.next().unwrap();
                enrolled.taps_until(&store, requests, false).await.ok();
                if enrolled.has_start(&store).await {
                    break store;
                }
            };
            let stands = enrolled.stands();
            let refused = Fault::ErrorSignedWith {
                path: "/identity".into(),
                code: ErrorCode::NotFound,
                secret: [7; 32],
            };
            enrolled.scripted.dispatch.fail_next(refused);
            let error = enrolled.calls(call, &new, named).await.unwrap_err();
            assert!(error.contains(RETRY), "{call}: {error}");
            assert!(enrolled.stands() == stands, "{call}");
            assert_eq!(enrolled.calls(call, &new, named).await, Ok(()), "{call}");
            assert_ne!(enrolled.named().await, named, "{call}");
            enrolled.end().await;
        }
    })
    .await;
}

/// What a device with a start under way answers once the Dispatch serves the account, compared with
/// the newest version that its signer knows. That is the one from before a start which this device
/// made itself, and the start's own when a backup brought it.
///
/// | The Dispatch serves      | Made here                         | Brought by a backup |
/// | ------------------------ | --------------------------------- | ------------------- |
/// | an earlier version       | `restore` (1, 3)                  | `restore` (5)       |
/// | that version             | `restore` (2)                     | it goes on (6)      |
/// | another one in its place | `restore`, until the next one (3) | `other-signer` (7)  |
/// | a later one, backed up   | `other-signer` (4)                | `other-signer` (7)  |
/// | a later one, not yet     | `restore`, until it is (4)        | `other-signer` (7)  |
///
/// 1. [`no_start_locks_the_devices_out_of_the_account_that_the_operator_brought_back`]
/// 2. [`a_start_stops_in_every_call_once_the_account_is_back`]
/// 3. [`a_start_waits_for_the_next_version_when_another_one_is_in_place_of_its_own`]
/// 4. [`a_start_stops_until_the_backup_names_the_device_that_took_over_since`]
/// 5. [`a_restored_start_writes_nothing_once_the_account_is_back`]
/// 6. [`a_restore_of_a_finished_start_goes_on_after_the_dispatch_was_away`]
/// 7. This one. After each `other-signer` the user's take-over goes through.
#[tokio::test]
async fn a_restored_start_ends_once_another_device_started_the_account() {
    on_runtime(async {
        let unsent: [&[&str]; 3] = [
            &[],
            &[SIGNER_BACKUP_PATH],
            &[SIGNER_BACKUP_PATH, IDENTITY_PATH],
        ];
        for (is_later, unsent) in [false, true]
            .iter()
            .flat_map(|is_later| unsent.map(|unsent| (*is_later, unsent)))
        {
            for call in CALLS {
                let label = format!("{call}, later: {is_later}, unsent: {unsent:?}");
                let (mut enrolled, new, earlier) = Enrolled::with_restored_start(&label).await;
                let known = enrolled.scripted.dispatch.identity_doc().unwrap();
                let other = enrolled
                    .is_displaced(&earlier, is_later, unsent, &label)
                    .await;
                let served = enrolled.scripted.dispatch.identity_doc().unwrap();
                assert_eq!(served.generation(), known.generation(), "{label}");
                assert_eq!(served.version() > known.version(), is_later, "{label}");
                assert_ne!(served.hash(), known.hash(), "{label}");

                let (named, stands) = (enrolled.named().await, enrolled.stands());
                if call == "set up again" {
                    let env = enrolled.scripted.env(&new);
                    let (here, signs) = enrolled.sets_up_again(&new, env, None).await;
                    close_any(here).await;
                    assert_eq!(signs, Ok(Signs::Other), "{label}");
                } else if call != "take over" {
                    for _ in 0..2 {
                        let error = enrolled.calls(call, &new, named).await.unwrap_err();
                        assert!(error.contains("/other-signer: "), "{label}: {error}");
                    }
                }
                assert!(enrolled.stands() == stands, "{label}");

                let (here, signs) = enrolled.takes_over(&new, enrolled.scripted.env(&new)).await;
                assert_eq!(signs, Ok(Signs::This), "{label}");
                enrolled.signs(&new, here.unwrap(), &label).await;
                // It restores only a later version than its own, which one of the files shows.
                let restores = is_later && unsent.len() < 2;
                let generation = known.generation() + u64::from(!restores);
                assert_eq!(enrolled.generation(), Some(generation), "{label}");
                assert_eq!(enrolled.runs(&new).await, Ok(0), "{label}");
                let error = enrolled.runs(&other).await.unwrap_err();
                assert!(error.contains("/other-signer: "), "{label}: {error}");
                enrolled.end().await;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_start_waits_for_the_next_version_when_another_one_is_in_place_of_its_own() {
    on_runtime(async {
        // The Dispatch starts empty and then has the account back, or it only went back.
        for went_back in [false, true] {
            let label = format!("went back: {went_back}");
            let mut enrolled = Enrolled::new(true).await;
            let earlier = enrolled.scripted.dispatch.identity_doc().unwrap();
            // Nobody else sees the version that this device signed.
            let ring = enrolled.store("ring");
            let is_unsent = |path: &str| {
                let is_file = [SIGNER_BACKUP_PATH, IDENTITY_PATH].contains(&path);
                is_file.then_some(Failed::Unsent)
            };
            let (here, _) = enrolled
                .tap(&ring, enrolled.env(&ring, |_| None, is_unsent))
                .await;
            close_any(here).await;
            let known = enrolled.scripted.dispatch.identity_doc().unwrap();
            assert!(known.version() > earlier.version(), "{label}");
            enrolled.scripted.dispatch.set_back_to(&earlier);
            enrolled.scripted.clock.advance_ms(1_000);
            let before = (!went_back).then(|| enrolled.starts_empty());
            enrolled.scripted.dispatch.fail_next(unsent("/v1/enroll"));
            let env = enrolled.env(&ring, |_| None, is_unsent);
            enrolled.tap_fails(&ring, env, &label).await;
            assert!(enrolled.has_start(&ring).await, "{label}");
            if let Some(before) = before {
                enrolled.is_back(before);
                let stands = enrolled.stands();
                let error = enrolled.runs(&ring).await.unwrap_err();
                assert!(error.contains(RESTORE), "{label}: {error}");
                assert!(enrolled.stands() == stands, "{label}");
            }

            let other = enrolled.store("other");
            assert!(enrolled.restored(&other, &label).await.is_empty());
            let served = enrolled.scripted.dispatch.identity_doc().unwrap();
            assert_eq!(served.version(), known.version(), "{label}");
            assert_ne!(served.hash(), known.hash(), "{label}");
            assert!(!enrolled.gets_past(&ring, &label).await, "{label}");
            assert_eq!(enrolled.runs(&other).await, Ok(0), "{label}");

            enrolled.approves(&other, "late.example").await.1.unwrap();
            let error = enrolled.runs(&ring).await.unwrap_err();
            assert!(error.contains("/other-signer: "), "{label}: {error}");
            enrolled.tap_signs(&ring, known.generation(), &label).await;
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_restored_start_stays_one_when_the_start_in_its_place_is_cut_off() {
    on_runtime(async {
        // The take-over is cut off after so many requests, also before it is the signer's start.
        for requests in 0.. {
            let label = format!("after {requests} requests");
            let (mut enrolled, new, earlier) = Enrolled::with_restored_start(&label).await;
            enrolled
                .is_displaced(
                    &earlier,
                    false,
                    &[SIGNER_BACKUP_PATH, IDENTITY_PATH],
                    &label,
                )
                .await;
            let generation = enrolled.generation().unwrap();
            let signs = enrolled.taps_until(&new, requests, false).await;
            if let Err(error) = enrolled.runs(&new).await {
                assert!(error.contains("/other-signer: "), "{label}: {error}");
            }
            enrolled.tap_signs(&new, generation + 1, &label).await;
            enrolled.end().await;
            if signs.is_ok() {
                assert!(requests > 5, "{label}");
                break;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn a_start_ends_when_its_dispatch_changed_its_key_and_lost_the_account_again() {
    on_runtime(async {
        for is_restored in [true, false] {
            let label = format!("restored: {is_restored}");
            let (mut enrolled, store) = match is_restored {
                true => {
                    let (enrolled, new, _) = Enrolled::with_restored_start(&label).await;
                    (enrolled, new)
                }
                false => {
                    let (mut enrolled, ring) = Enrolled::on_ring().await;
                    let sent = Sent::Version;
                    enrolled.is_cut_off(&ring, sent, false, &label).await;
                    (enrolled, ring)
                }
            };
            // Something before the Dispatch fails.
            let fails = Fault::ErrorSignedWith {
                path: "/identity".into(),
                code: ErrorCode::RecoveryRequired,
                secret: [7; 32],
            };
            enrolled.scripted.dispatch.fail_next(fails);
            let error = enrolled.runs(&store).await.unwrap_err();
            assert!(error.contains(RETRY), "{label}: {error}");

            let changed = enrolled.scripted.dispatch.change_key_into([8; 32]);
            let transport = changed.transport();
            enrolled.is_back((changed, transport));
            enrolled.scripted.dispatch.lose_account();
            enrolled.scripted.dispatch.retire(2);
            enrolled.scripted.clock.advance_ms(1_000);
            for _ in 0..2 {
                let error = enrolled.runs(&store).await.unwrap_err();
                assert!(error.contains(ACCOUNT_LOST), "{label}: {error}");
            }
            enrolled.tap_signs(&store, 3, &label).await;
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_start_that_is_cut_off_anywhere_stops_once_the_account_is_back() {
    on_runtime(async {
        for call in CALLS {
            let mut cut_off = 0;
            // The start of "ring" never arrived. "new" starts the account itself, which is cut off
            // after so many requests.
            for requests in 0.. {
                let label = format!("{call}, after {requests} requests");
                let (mut enrolled, ring) = Enrolled::on_ring().await;
                let sent = Sent::Version;
                let before = enrolled.is_cut_off(&ring, sent, false, &label).await;
                let new = enrolled.store("new");
                let signs = enrolled.taps_until(&new, requests, false).await;
                if enrolled.has_start(&new).await {
                    cut_off += 1;
                    let before = Back::Dispatch(before);
                    enrolled.stops(call, before, &["ring"], &label).await;
                }
                enrolled.end().await;
                if signs.is_ok() {
                    break;
                }
            }
            assert!(cut_off > 0, "{call}");
        }
    })
    .await;
}

#[tokio::test]
async fn an_account_that_is_back_stays_with_the_device_that_signs_for_it() {
    on_runtime(async {
        // Whether the start was the one of a device that never signed. The other one signs a version
        // since the account is back, or takes over.
        for never_signed in [true, false] {
            // The user has this device take over, which is cut off after so many requests first.
            for requests in 0.. {
                let label = format!("never signed: {never_signed}, after {requests} requests");
                let (mut enrolled, ring) = Enrolled::on_ring().await;
                let generation = enrolled.generation().unwrap();
                let (store, other) = match never_signed {
                    true => (enrolled.store("new"), ring),
                    false => (ring, enrolled.store("new")),
                };
                let sent = Sent::Enrollment;
                let before = enrolled.is_cut_off(&store, sent, false, &label).await;
                enrolled.is_back(before);
                assert!(!enrolled.gets_past(&store, &label).await, "{label}");
                if never_signed {
                    enrolled.approves(&other, "late.example").await.1.unwrap();
                } else {
                    enrolled.tap_signs(&other, generation, &label).await;
                }
                let named = enrolled.named().await;
                let served = enrolled.scripted.dispatch.identity_doc().unwrap();
                for _ in 0..usize::from(requests == 0) * 2 {
                    let error = enrolled.runs(&store).await.unwrap_err();
                    assert!(error.contains("/other-signer: "), "{label}: {error}");
                    let env = enrolled.scripted.env(&store);
                    let (here, signs) = enrolled.sets_up_again(&store, env, None).await;
                    close_any(here).await;
                    assert_eq!(signs, Ok(Signs::Other), "{label}");
                    assert_eq!(enrolled.runs(&other).await, Ok(0), "{label}");
                }
                let still = enrolled.scripted.dispatch.identity_doc().unwrap();
                assert_eq!(still.hash(), served.hash(), "{label}");

                let real = enrolled.scripted.env(&store);
                let env = SignerEnv {
                    transport: Arc::new(CutOff {
                        real: real.transport.clone(),
                        left: AtomicUsize::new(requests),
                    }),
                    ..real
                };
                let (here, first) = enrolled.tap(&store, env).await;
                close_any(here).await;
                let (here, signs) = enrolled.tap(&store, enrolled.scripted.env(&store)).await;
                assert_eq!(signs.map_err(|e| e.to_string()), Ok(Signs::This), "{label}");
                let signer = here.unwrap();
                assert_ne!(signer.install_id(), named, "{label}");
                let reconnect = enrolled.signs(&store, signer, &label).await;
                assert!(reconnect.is_empty(), "{label}");
                enrolled.assert_connected(&store, &label);
                assert_eq!(enrolled.runs(&store).await, Ok(0), "{label}");
                if first.is_ok() {
                    let error = enrolled.runs(&other).await.unwrap_err();
                    assert!(error.contains("/other-signer: "), "{label}: {error}");
                    let generation = enrolled.generation().unwrap();
                    enrolled.tap_signs(&other, generation, &label).await;
                }
                enrolled.end().await;
                if first.is_ok() {
                    assert!(requests > 5, "{label}");
                    break;
                }
            }
        }
    })
    .await;
}

#[tokio::test]
async fn an_app_that_a_start_left_out_is_named_also_when_the_account_is_back() {
    on_runtime(async {
        let (mut enrolled, ring) = Enrolled::on_ring().await;
        // Without the backup nobody has the certificate of its app.
        let new = enrolled.store("new");
        let before = enrolled.starts_empty();
        enrolled.scripted.dispatch.fail_next(unsent("/v1/enroll"));
        let (here, signs) = enrolled.key_alone(&new, None).await;
        close_any(here).await;
        assert!(signs.unwrap_err().to_string().contains(RETRY));
        enrolled.is_back(before);

        assert!(!enrolled.gets_past(&new, "back").await);
        enrolled.approves(&ring, "late.example").await.1.unwrap();
        let (here, signs) = enrolled.tap(&new, enrolled.scripted.env(&new)).await;
        assert_eq!(signs.map_err(|e| e.to_string()), Ok(Signs::This));
        let reconnect = enrolled.signs(&new, here.unwrap(), "taken over").await;
        assert_eq!(reconnect, ["to.bitkit"]);
        assert_eq!(enrolled.runs(&new).await, Ok(0));
        enrolled.assert_removed(&enrolled.app_id, "taken over");
        enrolled.end().await;
    })
    .await;
}

#[tokio::test]
async fn an_account_that_went_back_behind_a_published_start_starts_again() {
    on_runtime(async {
        for (in_place, by) in [false, true]
            .into_iter()
            .flat_map(|in_place| ["ring", "ring, set up again", "new"].map(|by| (in_place, by)))
        {
            let label = format!("in place: {in_place}, by {by}");
            let (mut enrolled, ring, after, named) = Enrolled::went_back(in_place, &label).await;
            let (new, stands) = (enrolled.store("new"), enrolled.stands());

            // Each call on the device that made the start says that the account is lost.
            let kept = enrolled.keeps(&ring).await;
            for call in ["run", "approve", "run"] {
                let error = enrolled.calls(call, &ring, named).await.unwrap_err();
                assert!(error.contains(ACCOUNT_LOST), "{label}, {call}: {error}");
                assert!(!enrolled.still_keeps(&ring, &kept), "{label}, {call}");
            }
            assert!(pending(&ring, &enrolled.identity()).unwrap().is_empty());
            // So does a restore that the user didn't ask to start anything.
            for remembered in [Some(named), None] {
                let mut here = None;
                let replaces = Replaces::Remembered(remembered.map(hex::encode));
                let (env, keypair) = (enrolled.scripted.env(&new), &enrolled.keypair);
                let grants = &enrolled.grants;
                let signs = restore(&mut here, &env, &new, keypair, &replaces, grants, None).await;
                close_any(here).await;
                let signs = signs.map_err(|error| error.to_string());
                match remembered {
                    Some(_) => assert!(signs.unwrap_err().contains(ACCOUNT_LOST), "{label}"),
                    None => assert_eq!(signs, Ok(Signs::Other), "{label}"),
                }
            }
            assert!(enrolled.stands() == stands, "{label}");

            // The user's tap starts it from there on, and the app stays connected.
            let (first, other) = if by == "new" {
                (&new, &ring)
            } else {
                (&ring, &new)
            };
            if by == "ring, set up again" {
                let env = enrolled.scripted.env(first);
                let (here, signs) = enrolled.sets_up_again(first, env, Some(named)).await;
                assert_eq!(signs, Ok(Signs::This), "{label}");
                let signer = here.unwrap();
                enrolled.assert_started(first, signer, 3, &label).await;
            } else {
                enrolled.tap_signs(first, 3, &label).await;
            }
            assert_eq!(enrolled.runs(first).await, Ok(0), "{label}");
            if by == "new" {
                let error = enrolled.runs(&ring).await.unwrap_err();
                assert!(error.contains("/other-signer: "), "{label}: {error}");
            }
            enrolled.tap_signs(other, 3, &label).await;

            // The operator has the later one back after all: it starts once more.
            enrolled.brings(after);
            let error = enrolled.runs(other).await.unwrap_err();
            assert!(error.contains(ACCOUNT_LOST), "{label}: {error}");
            enrolled.tap_signs(other, 4, &label).await;
            assert_eq!(enrolled.runs(other).await, Ok(0), "{label}");
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_revocation_waits_until_an_account_that_went_back_starts_again() {
    on_runtime(async {
        for in_place in [false, true] {
            let label = format!("in place: {in_place}");
            let (enrolled, ring, _, named) = Enrolled::went_back(in_place, &label).await;
            let error = enrolled.calls("revoke", &ring, named).await.unwrap_err();
            assert!(error.contains(RETRY), "{label}: {error}");
            let (here, signs) = enrolled.tap(&ring, enrolled.scripted.env(&ring)).await;
            close_any(here).await;
            assert_eq!(signs.map_err(|e| e.to_string()), Ok(Signs::This), "{label}");
            assert_eq!(enrolled.runs(&ring).await, Ok(0), "{label}");
            assert_eq!(enrolled.generation(), Some(3), "{label}");
            enrolled.assert_removed(&enrolled.app_id, &label);
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_start_under_way_is_lost_once_the_dispatch_went_back_behind_a_published_one() {
    on_runtime(async {
        // The start came with the backup, or it is this device's own and another one was faster.
        for (call, restored) in CALLS
            .into_iter()
            .flat_map(|call| [true, false].map(|restored| (call, restored)))
        {
            let label = format!("{call}, restored: {restored}");
            let (mut enrolled, ring) = Enrolled::on_ring().await;
            let (before, store, named) = if restored {
                let before = enrolled.starts_empty();
                let named = enrolled.tap_signs(&ring, 2, &label).await;
                let mut requests = 0..20;
                let new = loop {
                    let requests = requests.next().unwrap();
                    let store = enrolled.store(&format!("new {requests}"));
                    enrolled.taps_until(&store, requests, false).await.ok();
                    if enrolled.has_start(&store).await {
                        break store;
                    }
                };
                (before, new, named)
            } else {
                let sent = Sent::Version;
                let before = enrolled.is_cut_off(&ring, sent, false, &label).await;
                let named = enrolled.tap_signs(&enrolled.store("new"), 2, &label).await;
                assert!(enrolled.has_start(&ring).await, "{label}");
                (before, ring, named)
            };
            enrolled.is_back(before);
            let stands = enrolled.stands();
            let called = enrolled.calls(call, &store, named).await;
            match call {
                "take over" | "set up again" => {
                    assert_eq!(called, Ok(()), "{label}");
                    assert_eq!(enrolled.generation(), Some(3), "{label}");
                }
                _ => {
                    let code = if call == "revoke" {
                        RETRY
                    } else {
                        ACCOUNT_LOST
                    };
                    let error = called.unwrap_err();
                    assert!(error.contains(code), "{label}: {error}");
                    assert!(enrolled.stands() == stands, "{label}");
                }
            }
            if call != "revoke" {
                enrolled.tap_signs(&store, 3, &label).await;
            }
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn an_account_that_went_back_is_not_lost_without_the_word_of_its_dispatch() {
    on_runtime(async {
        let (enrolled, ring, _, _) = Enrolled::went_back(false, "outage").await;
        let (new, stands) = (enrolled.store("new"), enrolled.stands());
        let kept = enrolled.keeps(&ring).await;
        // The run hears of another account, and the Dispatch is away when it looks why.
        let (path, after) = ("/".into(), 1);
        let dispatch = &enrolled.scripted.dispatch;
        dispatch.fail_next(Fault::Unreachable { path, after });
        let error = enrolled.runs(&ring).await.unwrap_err();
        assert!(error.contains(RETRY), "{error}");
        assert!(enrolled.still_keeps(&ring, &kept));
        for answer in [None, Some(404), Some(503)] {
            for store in [&ring, &new] {
                let env = SignerEnv {
                    transport: Arc::new(Elsewhere(answer)),
                    ..enrolled.scripted.env(store)
                };
                let error = enrolled.tap_fails(store, env, "outage").await;
                assert!(!error.contains(ACCOUNT_LOST), "{answer:?}: {error}");
            }
        }
        // The account may come back.
        enrolled.lose(Lost::ForNow);
        let error = enrolled.runs(&ring).await.unwrap_err();
        assert!(error.contains(RETRY), "{error}");
        assert!(enrolled.still_keeps(&ring, &kept));
        for store in [&ring, &new] {
            let env = enrolled.scripted.env(store);
            let error = enrolled.tap_fails(store, env, "may come back").await;
            assert!(error.contains(RETRY), "{error}");
        }
        assert!(enrolled.stands()[1..] == stands[1..]);
        enrolled.end().await;
    })
    .await;
}

#[tokio::test]
async fn a_start_that_is_published_once_the_account_is_back_starts_nothing() {
    on_runtime(async {
        // Whether another device signed for the account that is back, and its backup arrived.
        for signed in [None, Some(false), Some(true)] {
            let label = format!("signed: {signed:?}");
            let (mut enrolled, ring) = Enrolled::on_ring().await;
            let named = enrolled.named().await;
            let generation = enrolled.generation().unwrap();
            let before = enrolled.only_dispatch_has_start(&ring).await;
            let start = enrolled.scripted.dispatch.identity_doc().unwrap();
            enrolled.is_back(before);
            let new = enrolled.store("new");
            if let Some(backed_up) = signed {
                let is_unsent = move |path: &str| {
                    (path == SIGNER_BACKUP_PATH && !backed_up).then_some(Failed::Unsent)
                };
                let env = enrolled.env(&new, |_| None, is_unsent);
                let (here, signs) = enrolled.tap(&new, env).await;
                close_any(here).await;
                assert_eq!(signs.map_err(|e| e.to_string()), Ok(Signs::This), "{label}");
            }
            // The publication of "ring" was still under way.
            let late = serde_json::to_vec(start.signed()).unwrap();
            let identity = enrolled.keypair.public_key().to_bytes();
            enrolled.scripted.files.put(identity, IDENTITY_PATH, late);

            let (kept, stands) = (enrolled.keeps(&ring).await, enrolled.stands());
            for call in ["run", "approve", "set up again", "take over"] {
                let code = match call {
                    "run" | "approve" => RETRY,
                    _ => RESTORE,
                };
                let error = enrolled.calls(call, &ring, named).await.unwrap_err();
                assert!(error.contains(code), "{label}, {call}: {error}");
                assert!(enrolled.still_keeps(&ring, &kept), "{label}, {call}");
            }
            let newer = enrolled.store("newer");
            let env = enrolled.scripted.env(&newer);
            let error = enrolled.tap_fails(&newer, env, &label).await;
            assert!(error.contains(RESTORE), "{label}: {error}");
            assert!(enrolled.stands() == stands, "{label}");
            // Known limit: the device that signs for the account stops too, as the published version
            // contradicts its own.
            if signed.is_some() {
                let error = enrolled.runs(&new).await.unwrap_err();
                assert!(error.contains(RESTORE), "{label}: {error}");
            }
            assert_eq!(enrolled.generation(), Some(generation), "{label}");
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn an_earlier_dispatch_that_still_serves_the_account_says_nothing_of_its_start() {
    on_runtime(async {
        const OTHER_ORIGIN: &str = "https://other.example";

        let (mut enrolled, ring) = Enrolled::on_ring().await;
        // "ring" started the account twice, which only its own records and the Dispatch had.
        let before = enrolled.only_dispatch_has_start(&ring).await;
        enrolled.only_dispatch_has_start(&ring).await;
        assert_eq!(enrolled.generation(), Some(3));
        enrolled.is_back(before);

        // Another device starts it at another Dispatch, and the first one still has the account
        // from before.
        let key = IdentityKey::from_secret(enrolled.keypair.secret());
        let clock = enrolled.scripted.clock.clone();
        let other = ScriptedDispatch::unenrolled_at(&key, [8; 32], clock, OTHER_ORIGIN);
        let router = Arc::new(Router::new());
        router.add(DISPATCH_ORIGIN, enrolled.scripted.transport.clone());
        router.add_dispatch(OTHER_ORIGIN, &other);
        let routed = |store: &Arc<SqliteStore>| SignerEnv {
            transport: router.clone(),
            ..enrolled.scripted.env(store)
        };
        let new = enrolled.store("new");
        let keys = || keyring(&enrolled.keypair).unwrap();
        let survey =
            Signer::survey_provider_loss_with_key(routed(&new), keys(), OTHER_ORIGIN).await;
        let accepted = KeyRecoveryConfirmed::shown_and_confirmed(&survey.unwrap(), &[]);
        let started = Signer::declare_provider_loss_with_key(routed(&new), keys(), accepted).await;
        started.unwrap().close().await.unwrap();
        let generation = || other.identity_doc().unwrap().generation();
        assert_eq!((generation(), enrolled.generation()), (2, Some(1)));

        // The records of "ring" name the first one, which isn't the one of the published copy.
        let stands = enrolled.stands();
        let error = enrolled.tap_fails(&ring, routed(&ring), "own start").await;
        assert!(error.contains(RESTORE), "{error}");
        // Nor does it count for the others while the one of the published copy is away.
        router.remove(OTHER_ORIGIN);
        for store in [&new, &enrolled.store("newer")] {
            let error = enrolled.tap_fails(store, routed(store), "away").await;
            assert!(error.contains(RETRY), "{error}");
        }
        assert!(enrolled.stands() == stands);
        assert_eq!(generation(), 2);
        enrolled.end().await;
    })
    .await;
}

#[tokio::test]
async fn a_tap_never_cuts_off_an_app_that_a_faster_device_connected_again() {
    on_runtime(async {
        // Another device starts the account just before each request that comes before the start.
        for before in 0.. {
            let label = format!("before request {before}");
            let (enrolled, _ring) = Enrolled::on_ring().await;
            let lost = enrolled.lose(Lost::ForGood);
            let faster = Arc::new(OnceLock::new());
            let happens = {
                let (faster, new) = (faster.clone(), enrolled.store("new"));
                let (env, keypair) = (enrolled.scripted.env(&new), enrolled.keypair.clone());
                let transport = enrolled.scripted.transport.clone();
                let enrolls = move || {
                    let sent = transport.requests();
                    let sent = sent.iter().filter(|r| r.path_and_query.contains("/enroll"));
                    sent.count()
                };
                let sent = enrolls();
                async move {
                    if enrolls() == sent {
                        faster.set(starts_elsewhere(env, keypair).await).unwrap();
                    }
                }
            };
            // This one can't read the backup, which holds the certificate of the app.
            let store = enrolled.store("after");
            let real = enrolled.env(&store, no_backup, |_| None);
            let env = SignerEnv {
                transport: Arc::new(Meanwhile {
                    real: real.transport.clone(),
                    left: AtomicUsize::new(before),
                    happens: std::sync::Mutex::new(Some(Box::pin(happens))),
                }),
                ..real
            };
            let (here, signs) = enrolled.tap(&store, env).await;
            close_any(here).await;
            let Some(faster) = faster.get() else {
                assert_eq!(signs.map_err(|e| e.to_string()), Ok(Signs::This), "{label}");
                assert!(before > 5, "{label}");
                enrolled.end().await;
                break;
            };
            if let Ok(signs) = signs {
                shown(Ok(signs), enrolled.app_id);
            }
            assert_eq!(enrolled.generation(), Some(lost + 1), "{label}");
            assert_eq!(enrolled.named().await, *faster, "{label}");
            let served = enrolled.scripted.dispatch.identity_doc().unwrap();
            assert!(served.listed_cert(&enrolled.app_id).is_some(), "{label}");
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_tap_never_cuts_off_an_app_of_an_account_that_came_back_meanwhile() {
    on_runtime(async {
        // Just before each request that comes before the start, the operator has the lost account
        // back, and another device signs for it.
        for before in 0.. {
            let label = format!("before request {before}");
            let enrolled = Enrolled::new(true).await;
            let dispatch = enrolled.scripted.dispatch.clone();
            let earlier = dispatch.identity_doc().unwrap();
            assert!(enrolled
                .restored(&enrolled.store("ring"), &label)
                .await
                .is_empty());
            let newest = dispatch.identity_doc().unwrap();
            dispatch.set_back_to(&earlier);
            enrolled.scripted.clock.advance_ms(1_000);
            let signed = Arc::new(OnceLock::new());
            let happens = {
                let (signed, new) = (signed.clone(), enrolled.store("new"));
                let (env, keypair) = (enrolled.scripted.env(&new), enrolled.keypair.clone());
                let (dispatch, newest) = (dispatch.clone(), newest.clone());
                let transport = enrolled.scripted.transport.clone();
                let enrolls = move || {
                    let sent = transport.requests();
                    let sent = sent.iter().filter(|r| r.path_and_query.contains("/enroll"));
                    sent.count()
                };
                let sent = enrolls();
                async move {
                    if enrolls() == sent {
                        dispatch.set_back_to(&newest);
                        signed
                            .set(takes_over_elsewhere(env, keypair).await)
                            .unwrap();
                    }
                }
            };
            // This one can't read the backup, which holds the certificate of the app.
            let store = enrolled.store("after");
            let real = enrolled.env(&store, no_backup, |_| None);
            let env = SignerEnv {
                transport: Arc::new(Meanwhile {
                    real: real.transport.clone(),
                    left: AtomicUsize::new(before),
                    happens: std::sync::Mutex::new(Some(Box::pin(happens))),
                }),
                ..real
            };
            let (here, signs) = enrolled.tap(&store, env).await;
            close_any(here).await;
            let Some(by) = signed.get() else {
                assert_eq!(signs.map_err(|e| e.to_string()), Ok(Signs::This), "{label}");
                assert!(before > 5, "{label}");
                enrolled.end().await;
                break;
            };
            if let Ok(signs) = signs {
                shown(Ok(signs), enrolled.app_id);
            }
            assert_eq!(enrolled.generation(), Some(newest.generation()), "{label}");
            assert_eq!(enrolled.named().await, *by, "{label}");
            let served = dispatch.identity_doc().unwrap();
            assert!(served.listed_cert(&enrolled.app_id).is_some(), "{label}");
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn an_approval_ends_with_a_start_that_was_refused() {
    on_runtime(async {
        let (enrolled, ring) = Enrolled::overtaken().await;
        let earlier = enrolled.keeps(&ring).await;
        for (is_lost, code) in [(false, "/other-signer: "), (true, ACCOUNT_LOST)] {
            if is_lost {
                enrolled.lose(Lost::ForGood);
            }
            let (_, approved) = enrolled.approves(&ring, "late.example").await;
            let error = approved.unwrap_err().to_string();
            assert!(error.contains(code), "{error}");
            // The next run names the others that end.
            let kept = pending(&ring, &enrolled.identity()).unwrap();
            let kept: Vec<_> = kept.into_iter().map(|(hash, _)| hash).collect();
            assert_eq!(kept, [earlier], "{code}");
        }
        enrolled.end().await;
    })
    .await;
}

#[tokio::test]
async fn an_approval_ends_when_the_dispatch_refused_the_start_for_good() {
    on_runtime(async {
        let (enrolled, ring) = Enrolled::on_ring().await;
        let lost = enrolled.lose(Lost::ForGood);
        enrolled.scripted.dispatch.fail_next(Fault::Error {
            path: "/identity".into(),
            code: ErrorCode::BadRequest,
            current: serde_json::Value::Null,
        });
        let env = enrolled.scripted.env(&ring);
        enrolled.tap_fails(&ring, env, "refused").await;
        let earlier = enrolled.keeps(&ring).await;
        for _ in 0..2 {
            let (_, approved) = enrolled.approves(&ring, "late.example").await;
            let error = approved.unwrap_err().to_string();
            assert!(error.contains(ACCOUNT_LOST), "{error}");
            let kept = pending(&ring, &enrolled.identity()).unwrap();
            let kept: Vec<_> = kept.into_iter().map(|(hash, _)| hash).collect();
            assert_eq!(kept, [earlier]);
        }
        enrolled.tap_signs(&ring, lost + 2, "again").await;
        enrolled.approves(&ring, "late.example").await.1.unwrap();
        enrolled.end().await;
    })
    .await;
}

#[tokio::test]
async fn a_revocation_says_that_another_device_started_the_account() {
    on_runtime(async {
        let (enrolled, ring) = Enrolled::overtaken().await;
        // Lost once more, it goes through after the next start.
        for (is_lost, code) in [(false, "/other-signer: "), (true, RETRY)] {
            if is_lost {
                enrolled.lose(Lost::ForGood);
            }
            for _ in 0..2 {
                let revoked = enrolled.revokes(&ring, "to.bitkit").await;
                let error = revoked.unwrap_err().to_string();
                assert!(error.contains(code), "{error}");
                assert!(revoking(&ring, &enrolled.identity(), "to.bitkit").unwrap());
            }
        }
        enrolled.end().await;
    })
    .await;
}

#[tokio::test]
async fn an_app_that_nobody_has_the_certificate_of_is_named_after_the_start() {
    on_runtime(async {
        let enrolled = Enrolled::new(true).await;
        let lost = enrolled.lose(Lost::ForGood);
        let new = enrolled.store("new");
        // Nobody is asked: the app is cut off until the start, and doesn't come back without it.
        let (here, signs) = enrolled.key_alone(&new, None).await;
        assert_eq!(signs.unwrap(), Signs::This);
        assert_eq!(enrolled.generation(), Some(lost + 1));
        let here = here.unwrap();
        let reconnect = note_restored(&new, &enrolled.identity(), &here, &enrolled.grants);
        assert_eq!(reconnect.unwrap(), ["to.bitkit"]);
        here.close().await.unwrap();
        let served = enrolled.scripted.dispatch.identity_doc().unwrap();
        assert!(served.listed_cert(&enrolled.app_id).is_none());
        enrolled.end().await;
    })
    .await;
}

#[tokio::test]
async fn what_was_kept_at_the_loss_ends_or_goes_on_after_the_start() {
    on_runtime(async {
        let (enrolled, ring) = Enrolled::on_ring().await;
        let identity = enrolled.identity();
        let (relay, _) = loopback_relay().await;
        let (link, hash) = client_link("next.example", &["paykit_pay", "paykit_contacts"]);
        let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
        let mut signer = enrolled.open(&ring).await.unwrap();
        confirm(&signer, &ring, &identity, &link).unwrap();
        let lost = enrolled.lose(Lost::ForGood);

        // The user signs in from that app again, after the start.
        let open = open_approvals(&ring, &identity).unwrap();
        let (mut tried, pieces) = (Vec::new(), &mut Vec::new());
        let keypair = &enrolled.keypair;
        let due = resume_open(&mut signer, keypair, &ring, &identity, &mut tried, pieces).await;
        let due = due.unwrap_err().to_string();
        assert!(due.contains(ACCOUNT_LOST), "{due}");
        let ended = resumed_approvals(&ring, &identity, open, tried);
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].outcome, DispatchApprovalOutcome::Dropped);
        // It found out itself that the account is lost.
        let error = ended[0].error.as_ref().unwrap();
        assert!(error.contains(ACCOUNT_LOST), "{error}");
        assert!(kept_approval(&ring, &identity, &hash).unwrap().is_none());
        let refused = confirm_and_approve(&mut signer, keypair, &ring, &link).await;
        let refused = refused.unwrap_err().to_string();
        assert!(refused.contains(ACCOUNT_LOST), "{refused}");
        signer.close().await.unwrap();

        // A revocation stays, and its app's grants can go at once.
        let revoked = enrolled.revokes(&ring, "to.bitkit").await;
        let error = revoked.unwrap_err().to_string();
        assert!(error.contains(RETRY), "{error}");
        assert!(revoking(&ring, &identity, "to.bitkit").unwrap());

        let (here, signs) = enrolled.tap(&ring, enrolled.scripted.env(&ring)).await;
        assert_eq!(signs.unwrap(), Signs::This);
        assert_eq!(enrolled.generation(), Some(lost + 1));
        let mut signer = here.unwrap();
        note_restored(&ring, &identity, &signer, &enrolled.grants).unwrap();
        enrolled.resumed(&ring, &mut signer).await.unwrap();
        assert!(!revoking(&ring, &identity, "to.bitkit").unwrap());
        let served = enrolled.scripted.dispatch.identity_doc().unwrap();
        assert!(served.listed_cert(&enrolled.app_id).is_none());
        confirm_and_approve(&mut signer, keypair, &ring, &link)
            .await
            .unwrap();
        signer.close().await.unwrap();
        enrolled.end().await;
    })
    .await;
}

#[tokio::test]
async fn an_account_that_went_back_to_an_earlier_version_starts_again() {
    on_runtime(async {
        for signed in [true, false] {
            let label = format!("signed: {signed}");
            let enrolled = Enrolled::new(true).await;
            let earlier = enrolled.scripted.dispatch.identity_doc().unwrap();
            let ring = enrolled.store("ring");
            assert!(enrolled.restored(&ring, &label).await.is_empty());
            enrolled.scripted.dispatch.set_back_to(&earlier);
            enrolled.scripted.clock.advance_ms(1_000);
            for _ in 0..2 {
                let error = enrolled.runs(&ring).await.unwrap_err();
                assert!(error.contains(ACCOUNT_LOST), "{label}: {error}");
            }
            let store = if signed { ring } else { enrolled.store("new") };
            let generation = earlier.generation() + 1;
            enrolled.tap_signs(&store, generation, &label).await;
            assert_eq!(enrolled.runs(&store).await, Ok(0), "{label}");
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn an_account_that_went_back_starts_again_without_the_published_version() {
    on_runtime(async {
        // The Homeserver has an older `identity.json`, or none.
        for older in [true, false] {
            let label = format!("older: {older}");
            let enrolled = Enrolled::new(true).await;
            let dispatch = &enrolled.scripted.dispatch;
            let earlier = dispatch.identity_doc().unwrap();
            let ring = enrolled.store("ring");
            assert!(enrolled.restored(&ring, &label).await.is_empty());
            // Two versions back: the signer can't just deliver its newest one again.
            enrolled.approves(&ring, "late.example").await.1.unwrap();
            let (identity, files) = (dispatch.identity(), &enrolled.scripted.files);
            match older {
                true => files.publish(&earlier).unwrap(),
                false => files.remove(identity, IDENTITY_PATH),
            }
            dispatch.set_back_to(&earlier);
            enrolled.scripted.clock.advance_ms(1_000);
            for _ in 0..2 {
                let error = enrolled.runs(&ring).await.unwrap_err();
                assert!(error.contains(ACCOUNT_LOST), "{label}: {error}");
            }
            let generation = earlier.generation() + 1;
            enrolled.tap_signs(&ring, generation, &label).await;
            assert_eq!(enrolled.runs(&ring).await, Ok(0), "{label}");
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn an_alarm_about_a_version_that_the_dispatch_never_took_is_no_loss() {
    on_runtime(async {
        let (enrolled, ring) = Enrolled::on_ring().await;
        // The backup has the version, and the Dispatch doesn't.
        let dispatch = &enrolled.scripted.dispatch;
        dispatch.fail_next(unsent("/identity"));
        let (_, approved) = enrolled.approves(&ring, "late.example").await;
        approved.unwrap_err();
        let (generation, sent) = (enrolled.generation().unwrap(), enrolled.enrollments());

        // It refuses the version from the next install, whose signer reads that as going back.
        let new = enrolled.store("new");
        let refused = Fault::Error {
            path: "/identity".into(),
            code: ErrorCode::TooLarge,
            current: serde_json::Value::Null,
        };
        dispatch.fail_next(refused.clone());
        let env = enrolled.scripted.env(&new);
        enrolled.tap_fails(&new, env, "refused").await;
        enrolled.runs(&new).await.unwrap_err();
        let signer = enrolled.open(&new).await.unwrap();
        let went_back = |alert: &Alert| {
            matches!(
                alert,
                Alert::Rollback {
                    source: Source::Dispatch,
                    ..
                }
            )
        };
        assert!(signer.alerts().iter().any(went_back));
        signer.close().await.unwrap();
        dispatch.fail_next(refused);
        let env = enrolled.scripted.env(&new);
        enrolled.tap_fails(&new, env, "refused again").await;
        enrolled.tap_signs(&new, generation, "taken").await;
        assert_eq!(enrolled.enrollments(), sent);
        enrolled.end().await;
    })
    .await;
}

#[tokio::test]
async fn a_tap_goes_on_past_an_alarm_that_is_over() {
    on_runtime(async {
        let enrolled = Enrolled::new(true).await;
        let dispatch = &enrolled.scripted.dispatch;
        let earlier = dispatch.identity_doc().unwrap();
        let ring = enrolled.store("ring");
        assert!(enrolled.restored(&ring, "before").await.is_empty());
        let newest = dispatch.identity_doc().unwrap();
        let (generation, sent) = (newest.generation(), enrolled.enrollments());

        // The operator of the Dispatch corrects it.
        dispatch.set_back_to(&earlier);
        let error = enrolled.runs(&ring).await.unwrap_err();
        assert!(error.contains(ACCOUNT_LOST), "{error}");
        dispatch.set_back_to(&newest);
        enrolled.tap_signs(&ring, generation, "corrected").await;
        assert_eq!(enrolled.runs(&ring).await, Ok(0));

        enrolled.contradict(&ring).await;
        enrolled.tap_signs(&ring, generation, "published").await;
        assert_eq!(enrolled.runs(&ring).await, Ok(0));
        assert_eq!(enrolled.enrollments(), sent);

        // Nor does it keep a new start from the Homeserver.
        enrolled.contradict(&ring).await;
        let lost = enrolled.lose(Lost::ForGood);
        enrolled.tap_signs(&ring, lost + 1, "lost").await;
        assert_eq!(enrolled.runs(&ring).await, Ok(0));
        enrolled.end().await;
    })
    .await;
}

#[tokio::test]
async fn setting_up_again_goes_on_past_an_alarm() {
    on_runtime(async {
        // Nothing is lost, the account is, or another device took over.
        for (is_lost, taken_over) in [(false, false), (true, false), (false, true)] {
            let label = format!("lost: {is_lost}, taken over: {taken_over}");
            let (enrolled, ring) = Enrolled::on_ring().await;
            let named = enrolled.named().await;
            enrolled.contradict(&ring).await;
            let first = enrolled.generation().unwrap();
            let other = match taken_over {
                true => {
                    // The Homeserver has the right file again, and this device doesn't know yet.
                    let served = enrolled.scripted.dispatch.identity_doc().unwrap();
                    let served = serde_json::to_vec(served.signed()).unwrap();
                    let identity = enrolled.keypair.public_key().to_bytes();
                    enrolled.scripted.files.put(identity, IDENTITY_PATH, served);
                    let new = enrolled.store("new");
                    Some(enrolled.tap_signs(&new, first, &label).await)
                }
                false => None,
            };
            if is_lost {
                enrolled.lose(Lost::ForGood);
            }
            let sent = enrolled.enrollments();
            let env = enrolled.scripted.env(&ring);
            let (here, signs) = enrolled.sets_up_again(&ring, env, Some(named)).await;
            if let Some(other) = other {
                close_any(here).await;
                assert_eq!(signs, Ok(Signs::Other), "{label}");
                assert_eq!(enrolled.named().await, other, "{label}");
            } else {
                assert_eq!(signs, Ok(Signs::This), "{label}");
                let generation = first + u64::from(is_lost);
                enrolled
                    .assert_started(&ring, here.unwrap(), generation, &label)
                    .await;
                assert_eq!(enrolled.runs(&ring).await, Ok(0), "{label}");
            }
            assert_eq!(
                enrolled.enrollments(),
                sent + usize::from(is_lost),
                "{label}"
            );
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_tap_that_was_cut_off_while_it_cleared_an_alarm_goes_on() {
    on_runtime(async {
        // Which of the tap's three reads of the Dispatch's copy fails.
        for after in 0..3 {
            let (enrolled, ring) = Enrolled::on_ring().await;
            let dispatch = &enrolled.scripted.dispatch;
            let newest = dispatch.identity_doc().unwrap();
            dispatch.lose_identity();
            enrolled.runs(&ring).await.unwrap_err();
            dispatch.set_back_to(&newest);
            dispatch.fail_next(Fault::Unreachable {
                path: "/apps".into(),
                after,
            });
            let (here, first) = enrolled.tap(&ring, enrolled.scripted.env(&ring)).await;
            close_any(here).await;
            let label = format!("{after}: {first:?}");
            enrolled.tap_signs(&ring, newest.generation(), &label).await;
            enrolled.end().await;
        }
    })
    .await;
}

#[tokio::test]
async fn a_first_set_up_that_was_not_finished_is_no_loss() {
    let keypair = Keypair::random();
    let scripted = Scripted::new(&keypair);
    let dir = std::env::temp_dir().join(format!("dispatch-loss-{}", unix_now_nanos()));
    let store = |name| open_store(dir.join(name).to_str().unwrap(), &"ab".repeat(32)).unwrap();
    let mut signer = scripted.create(&store("first"), &keypair).await;
    scripted.lose_next_version();
    signer.resume().await.unwrap_err();
    signer.close().await.unwrap();
    let new = store("new");
    let env = scripted.env(&new);
    let (mut here, any) = (None, Replaces::Any);
    let signs = restore(&mut here, &env, &new, &keypair, &any, &[], None).await;
    let error = signs.unwrap_err().to_string();
    assert!(error.contains("dispatch-refused/restore: "), "{error}");
    assert!(here.is_none());
    let sent = scripted.transport.requests();
    let enrolls = sent.iter().filter(|r| r.path_and_query.contains("/enroll"));
    assert_eq!(enrolls.count(), 1);
    let _ = std::fs::remove_dir_all(dir);
}
