//! Apps that leave the Dispatch by themselves, without a revocation here.

use pubky_dispatch_client::testing::Fault;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::records::IDENTITY_PATH;

use super::restore::{on_runtime, Enrolled};
use super::*;

/// The install with its records in `ring` signs, and two apps are connected there. Also returns
/// `identity.json` from before the second one connected.
async fn connected() -> (Enrolled, Arc<SqliteStore>, Vec<u8>) {
    let mut enrolled = Enrolled::new(true).await;
    let (files, dispatch) = (&enrolled.scripted.files, &enrolled.scripted.dispatch);
    let before = files.file(dispatch.identity(), IDENTITY_PATH).unwrap();
    enrolled.connect("shop.example").await;
    let ring = enrolled.store("ring");
    assert!(enrolled.restored(&ring, "ring").await.is_empty());
    assert_eq!(enrolled.lists("ring"), ["shop.example", "to.bitkit"]);
    (enrolled, ring, before)
}

impl Enrolled {
    /// What [`dispatch_resume`] does on the install with its records in `store`.
    async fn starts(&self, store: &Arc<SqliteStore>, env: SignerEnv) -> Result<u32, String> {
        let opened = Signer::open(env, keyring(&self.keypair).unwrap()).await;
        let mut signer = opened.unwrap();
        let outcome = self.resumed(store, &mut signer).await;
        let closed = close_signer(signer, store, &self.identity(), outcome).await;
        closed.map_err(|error| error.to_string())
    }

    /// The user approves a new app `client_id` there. Returns its App ID.
    pub(super) async fn approves(
        &self,
        store: &Arc<SqliteStore>,
        client_id: &str,
    ) -> ([u8; 16], Result<(), PubkyCoreError>) {
        let (keys, (relay, _)) = (AppKeys::generate().unwrap(), loopback_relay().await);
        let (link, _) = app_link(&keys, client_id, &["paykit_pay", "paykit_contacts"]);
        let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
        let mut signer = self.open(store).await.unwrap();
        let approved = self.confirms(store, &mut signer, &link).await;
        let closed = close_signer(signer, store, &self.identity(), approved).await;
        (keys.app_id_bytes(), closed)
    }

    /// What [`dispatch_approve_request`] does with the signer it opened, once the user confirmed
    /// the review of `link`.
    async fn confirms(
        &self,
        store: &Arc<SqliteStore>,
        signer: &mut Signer,
        link: &str,
    ) -> Result<(), PubkyCoreError> {
        let shown = pubky_dispatch_client::testing::DISPATCH_ORIGIN;
        let (env, grants) = (self.scripted.env(store), async || Ok(self.grants.clone()));
        let request = confirm(signer, store, &self.identity(), link)?;
        approve_after_restore(
            signer,
            &env,
            &self.keypair,
            store,
            grants,
            &request,
            shown,
            &mut Vec::new(),
        )
        .await
    }

    fn is_published(&self, app_id: &[u8; 16]) -> bool {
        let doc = self.scripted.dispatch.identity_doc().unwrap();
        doc.listed_cert(app_id).is_some()
    }
}

#[tokio::test]
async fn an_app_that_left_is_listed_no_more_and_never_comes_back() {
    let (enrolled, ring, _) = connected().await;
    enrolled.scripted.dispatch.leave(enrolled.app_id).unwrap();
    enrolled
        .starts(&ring, enrolled.scripted.env(&ring))
        .await
        .unwrap();
    assert_eq!(enrolled.lists("ring"), ["shop.example"]);
    assert!(!enrolled.says_enrolled("ring", "to.bitkit"));

    // Nor with what the signer writes next.
    let (_, approved) = enrolled.approves(&ring, "next.example").await;
    approved.unwrap();
    assert!(!enrolled.is_published(&enrolled.app_id));
    assert_eq!(enrolled.lists("ring"), ["next.example", "shop.example"]);
    // The user revokes the grant it left at the Homeserver: nothing is left here to end.
    assert!(!enrolled.revokes(&ring, "to.bitkit").await.unwrap());
    enrolled.end().await;
}

#[tokio::test]
async fn an_approval_under_way_stays_when_another_app_left() {
    let (enrolled, ring, _) = connected().await;
    enrolled.scripted.dispatch.leave(enrolled.app_id).unwrap();
    // Signed, but not published yet.
    enrolled.scripted.lose_next_version();
    let (next, approved) = enrolled.approves(&ring, "next.example").await;
    let error = approved.unwrap_err().to_string();
    assert!(error.contains("dispatch-pending/retry: "), "{error}");
    assert!(!enrolled.is_published(&next));
    let noted = enrolled_apps(&ring, &enrolled.identity(), "next.example");
    assert_eq!(noted.unwrap(), [next]);

    let started = enrolled.starts(&ring, enrolled.scripted.env(&ring)).await;
    assert_eq!(started, Ok(1));
    assert!(enrolled.is_published(&next));
    assert_eq!(enrolled.lists("ring"), ["next.example", "shop.example"]);
    enrolled.end().await;
}

#[tokio::test]
async fn a_revocation_that_waits_still_ends_every_app_of_its_client() {
    on_runtime(waiting_revocation()).await;
}

async fn waiting_revocation() {
    // The other app of the client left before the revocation, or while it waits.
    for left_before in [true, false] {
        let (enrolled, ring, _) = connected().await;
        let (identity, dispatch) = (enrolled.identity(), &enrolled.scripted.dispatch);
        let (second, approved) = enrolled.approves(&ring, "to.bitkit").await;
        approved.unwrap();
        if left_before {
            dispatch.leave(enrolled.app_id).unwrap();
            let env = enrolled.scripted.env(&ring);
            enrolled.starts(&ring, env).await.unwrap();
            // Its client is still connected with the second one.
            assert_eq!(enrolled.lists("ring"), ["shop.example", "to.bitkit"]);
            let known = enrolled_apps(&ring, &identity, "to.bitkit").unwrap();
            assert_eq!(known, [second]);
        }
        // The second app's revocation sends the first one again.
        let sent = if left_before { 1 } else { 3 };
        for _ in 0..sent {
            dispatch.fail_next(Fault::Unreachable {
                path: "/revoke".into(),
                after: 0,
            });
        }
        let waits = enrolled.revokes(&ring, "to.bitkit").await;
        let error = waits.unwrap_err().to_string();
        assert!(error.contains("dispatch-pending/retry: "), "{error}");
        assert!(revoking(&ring, &identity, "to.bitkit").unwrap());
        assert!(enrolled.is_published(&second));
        let known = enrolled_apps(&ring, &identity, "to.bitkit").unwrap();
        assert!(known.contains(&second));
        if !left_before {
            dispatch.leave(enrolled.app_id).unwrap();
        }

        let env = enrolled.scripted.env(&ring);
        enrolled.starts(&ring, env).await.unwrap();
        for app_id in [&enrolled.app_id, &second] {
            assert!(!enrolled.is_published(app_id));
        }
        assert!(!revoking(&ring, &identity, "to.bitkit").unwrap());
        assert_eq!(enrolled.lists("ring"), ["shop.example"]);
        enrolled.end().await;
    }
}

#[tokio::test]
async fn an_older_identity_json_takes_no_app_off_the_list() {
    let (enrolled, ring, before) = connected().await;
    let older = move |path: &str| (path == IDENTITY_PATH).then(|| Ok(Some(before.clone())));
    // Whether the signer goes on with that copy or not.
    let _ = enrolled
        .starts(&ring, enrolled.env(&ring, older, |_| None))
        .await;
    assert_eq!(enrolled.lists("ring"), ["shop.example", "to.bitkit"]);
    enrolled.end().await;
}

/// The user unlinked the pubky while the app was offline, or has the app on two phones: nothing in the
/// request tells which.
#[tokio::test]
async fn a_new_app_of_a_connected_client_stands_beside_the_one_before_which_can_be_revoked_alone() {
    let (enrolled, ring, _) = connected().await;
    let identity = enrolled.identity();
    let (second, approved) = enrolled.approves(&ring, "to.bitkit").await;
    approved.unwrap();
    assert!(enrolled.is_published(&enrolled.app_id) && enrolled.is_published(&second));
    assert_eq!(enrolled.lists("ring"), ["shop.example", "to.bitkit"]);

    let first = unnamed_app(&enrolled.app_id);
    assert!(enrolled.revokes(&ring, &first).await.unwrap());
    assert!(!enrolled.is_published(&enrolled.app_id) && enrolled.is_published(&second));
    let known = enrolled_apps(&ring, &identity, "to.bitkit").unwrap();
    assert_eq!(known, [second]);
    assert_eq!(enrolled.lists("ring"), ["shop.example", "to.bitkit"]);
    enrolled.end().await;
}

#[tokio::test]
async fn a_new_app_of_a_connected_client_can_be_revoked_alone_before_it_is_signed() {
    let (enrolled, ring, _) = connected().await;
    let identity = enrolled.identity();
    let (keys, (relay, _)) = (AppKeys::generate().unwrap(), loopback_relay().await);
    let (link, hash) = app_link(&keys, "to.bitkit", &["paykit_pay", "paykit_contacts"]);
    let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
    let signer = enrolled.open(&ring).await.unwrap();
    confirm(&signer, &ring, &identity, &link).unwrap();
    signer.close().await.unwrap();

    let second = unnamed_app(&keys.app_id_bytes());
    let known = enrolled.says_enrolled("ring", &second);
    let revoked = enrolled.revokes(&ring, &second).await.unwrap();
    let resumed = enrolled.starts(&ring, enrolled.scripted.env(&ring)).await;
    assert_eq!((known, revoked, resumed), (true, true, Ok(0)));
    let kept = kept_approval(&ring, &identity, &hash).unwrap();
    assert!(kept.is_none());
    assert!(!enrolled.says_enrolled("ring", &second));
    assert!(!enrolled.is_published(&keys.app_id_bytes()));
    assert!(enrolled.is_published(&enrolled.app_id));
    assert_eq!(enrolled.lists("ring"), ["shop.example", "to.bitkit"]);
    enrolled.end().await;
}

/// An identity whose Dispatch takes one app, and its signer in the store "ring" with that app.
async fn at_the_app_limit() -> (Enrolled, Arc<SqliteStore>) {
    let enrolled = Enrolled::with_app_limit(1, true).await;
    let ring = enrolled.store("ring");
    assert!(enrolled.restored(&ring, "ring").await.is_empty());
    (enrolled, ring)
}

#[tokio::test]
async fn an_app_that_left_takes_no_place_at_the_app_limit() {
    let (enrolled, ring) = at_the_app_limit().await;
    let (_, refused) = enrolled.approves(&ring, "to.bitkit").await;
    let error = refused.unwrap_err().to_string();
    assert!(error.contains("dispatch-refused/request: "), "{error}");

    enrolled.scripted.dispatch.leave(enrolled.app_id).unwrap();
    let (next, approved) = enrolled.approves(&ring, "to.bitkit").await;
    approved.unwrap();
    assert!(!enrolled.is_published(&enrolled.app_id) && enrolled.is_published(&next));
    enrolled.end().await;
}

#[tokio::test]
async fn an_approval_at_the_app_limit_waits_for_a_revocation() {
    on_runtime(revoked_at_the_app_limit()).await;
}

async fn revoked_at_the_app_limit() {
    // How many requests of the revocation fail, from the approval on.
    for unreachable in [0, 1, 4] {
        let (enrolled, ring) = at_the_app_limit().await;
        // The user disconnected the app, and the Dispatch hasn't taken that yet.
        put_revoking(&ring, &enrolled.identity(), "to.bitkit", true).unwrap();
        for _ in 0..unreachable {
            enrolled.scripted.dispatch.fail_next(Fault::Unreachable {
                path: "/revoke".into(),
                after: 0,
            });
        }
        let (next, mut approved) = enrolled.approves(&ring, "next.example").await;
        let mut starts = 0;
        while let Err(error) = approved {
            let error = error.to_string();
            assert!(error.contains("dispatch-pending/retry: "), "{error}");
            assert!(starts < 4, "{unreachable}: {error}");
            starts += 1;
            let started = enrolled.starts(&ring, enrolled.scripted.env(&ring)).await;
            approved = started.map(drop).map_err(validation);
        }
        assert_eq!(starts > 0, unreachable > 0);
        assert!(!enrolled.is_published(&enrolled.app_id) && enrolled.is_published(&next));
        assert_eq!(enrolled.lists("ring"), ["next.example"]);
        enrolled.end().await;
    }
}

#[tokio::test]
async fn an_approval_at_the_app_limit_ends_when_the_account_is_lost() {
    on_runtime(async {
        let (enrolled, ring) = at_the_app_limit().await;
        put_revoking(&ring, &enrolled.identity(), "to.bitkit", true).unwrap();
        let dispatch = &enrolled.scripted.dispatch;
        let generation = dispatch.identity_doc().unwrap().generation();
        dispatch.lose_account();
        dispatch.retire(generation);
        let (_, refused) = enrolled.approves(&ring, "next.example").await;
        let error = refused.unwrap_err().to_string();
        assert!(error.contains("dispatch-refused/account-lost: "), "{error}");
        assert!(pending(&ring, &enrolled.identity()).unwrap().is_empty());
        // The revocation waits for the start.
        assert!(revoking(&ring, &enrolled.identity(), "to.bitkit").unwrap());
        enrolled.end().await;
    })
    .await;
}
