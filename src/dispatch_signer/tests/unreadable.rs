//! What the signer's storage can't answer is neither a refusal nor "nothing there".

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use pubky_dispatch_client::store::{AcquireOutcome, CommitOutcome, KeyValue, StoreOwner};
use pubky_dispatch_client::testing::DISPATCH_ORIGIN;

use super::*;

const ELSEWHERE: &str = "https://elsewhere.example";

/// The signer's store. Once lost, its next save says that the signer doesn't own it any more,
/// and from then on the signer can't read it.
struct Losable {
    real: Arc<SqliteStore>,
    lost: AtomicBool,
}

impl StateStore for Losable {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.real.get(ns, key)
    }

    fn scan(
        &self,
        ns: &str,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<Vec<KeyValue>, StoreError> {
        self.real.scan(ns, prefix, after, limit)
    }

    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
        self.real.commit(batch)
    }

    fn acquire(&self, ns: &str, owner: StoreOwner) -> Result<AcquireOutcome, StoreError> {
        self.real.acquire(ns, owner)
    }

    fn commit_if(
        &self,
        ns: &str,
        owner: StoreOwner,
        batch: WriteBatch,
    ) -> Result<CommitOutcome, StoreError> {
        if self.lost.load(Ordering::SeqCst) {
            return Ok(CommitOutcome::NotOwner);
        }
        self.real.commit_if(ns, owner, batch)
    }
}

/// A signer that lost its store, with the core's own records beside it, which still read.
struct Lost {
    signer: Signer,
    store: Arc<SqliteStore>,
    identity: String,
    /// The link of an app that the user confirms.
    link: String,
    dir: PathBuf,
}

impl Lost {
    fn request(&self) -> (EnrollmentRequest, Pending) {
        let request = EnrollmentRequest::parse(&self.link).unwrap();
        let kept = Pending::confirmed(&self.link);
        (request, kept)
    }

    fn saved_origin(&self) -> Option<String> {
        load_origin(&self.store, &self.identity).unwrap()
    }
}

/// Open the signer of `keypair` over a store that can be lost.
async fn losable(
    scripted: &Scripted,
    store: &Arc<SqliteStore>,
    keypair: &Keypair,
) -> (Signer, Arc<Losable>) {
    let losable = Arc::new(Losable {
        real: store.clone(),
        lost: AtomicBool::new(false),
    });
    let env = SignerEnv {
        store: StoreHandle::inline(losable.clone()),
        ..scripted.env(store)
    };
    let signer = Signer::open(env, keyring(keypair).unwrap()).await.unwrap();
    (signer, losable)
}

/// The signer of an identity with a connected app.
async fn lost_with_an_app() -> Lost {
    let shop = ConnectedShop::new().await;
    let link = shop.link("shop.example");
    let ConnectedShop {
        dir,
        store,
        keypair,
        identity,
        scripted,
        signer,
        ..
    } = shop;
    signer.close().await.unwrap();
    let (mut signer, losable) = losable(&scripted, &store, &keypair).await;
    let app_id = signer.apps().unwrap()[0].app_id;
    losable.lost.store(true, Ordering::SeqCst);
    let confirmed = UserConfirmed::shown_and_confirmed();
    signer.revoke(app_id, None, confirmed).await.unwrap_err();
    assert!(signer.holds_claim(&[0; 32]).is_err());
    Lost {
        signer,
        store,
        identity,
        link,
        dir,
    }
}

/// A signer whose first setup hasn't reached the Dispatch, which is all that names it yet.
async fn lost_in_first_setup() -> Lost {
    let dir = std::env::temp_dir().join(format!("dispatch-unreadable-{}", unix_now_nanos()));
    let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
    let keypair = Keypair::random();
    let identity = keypair.public_key().z32();
    let scripted = Scripted::new(&keypair);
    scripted.begin_enrolling(&store, &keypair).await;
    let (mut signer, losable) = losable(&scripted, &store, &keypair).await;
    save_origin(&store, &identity, &signer, None).unwrap();
    losable.lost.store(true, Ordering::SeqCst);
    signer.resume().await.unwrap_err();
    assert!(signer.holds_claim(&[0; 32]).is_err());
    Lost {
        signer,
        store,
        identity,
        link: client_link("shop.example", &SHOP).0,
        dir,
    }
}

fn assert_retry(error: PubkyCoreError) {
    let error = error.to_string();
    assert!(error.contains("dispatch-pending/retry: "), "{error}");
}

#[tokio::test]
async fn a_review_that_storage_cant_answer_is_no_refusal() {
    let mut lost = lost_with_an_app().await;
    let (request, kept) = lost.request();
    let (signer, pieces) = (&mut lost.signer, &mut Vec::new());
    match review(signer, &lost.store, &lost.identity, &request, &kept, pieces).await {
        Err(error) => assert_retry(error),
        // A signer may answer a review without reading its store.
        Ok(review) => {
            if let Err(error) = review {
                panic!("a refusal: {error}");
            }
        }
    }
    let _ = std::fs::remove_dir_all(lost.dir);
}

#[tokio::test]
async fn a_holder_that_storage_cant_answer_for_is_not_missing() {
    let lost = lost_with_an_app().await;
    let (request, _) = lost.request();
    match leaving_holder(&lost.signer, &lost.store, &lost.identity, &request) {
        Err(error) => assert_retry(error),
        // "No one holds it" only where the signer could review the request.
        Ok(holder) => {
            assert!(holder.is_none());
            assert!(lost.signer.review(&request.signed, &request.auth).is_ok());
        }
    }
    let _ = std::fs::remove_dir_all(lost.dir);
}

#[tokio::test]
async fn a_first_setup_origin_that_cant_be_read_is_not_missing() {
    let lost = lost_in_first_setup().await;
    assert_retry(at_origin(&lost.signer, ELSEWHERE).unwrap_err());
    let saved = save_origin(&lost.store, &lost.identity, &lost.signer, Some(ELSEWHERE));
    assert_retry(saved.unwrap_err());
    assert_eq!(lost.saved_origin().as_deref(), Some(DISPATCH_ORIGIN));
    let _ = std::fs::remove_dir_all(lost.dir);
}

#[tokio::test]
async fn an_enrolled_origin_that_cant_be_read_is_not_missing() {
    let lost = lost_with_an_app().await;
    // A signer may still know its `identity.json`: then it answers for the right Dispatch.
    match at_origin(&lost.signer, ELSEWHERE) {
        Err(error) => assert_retry(error),
        Ok(there) => assert!(!there, "the identity is enrolled elsewhere"),
    }
    if let Err(error) = save_origin(&lost.store, &lost.identity, &lost.signer, Some(ELSEWHERE)) {
        assert_retry(error);
    }
    assert_eq!(lost.saved_origin().as_deref(), Some(DISPATCH_ORIGIN));
    let _ = std::fs::remove_dir_all(lost.dir);
}

#[tokio::test]
async fn whether_a_first_setup_is_next_is_not_guessed() {
    let lost = lost_in_first_setup().await;
    assert_retry(enrolls_first(&lost.signer).unwrap_err());
    let _ = std::fs::remove_dir_all(lost.dir);
}
