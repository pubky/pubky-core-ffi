use pubky_dispatch_client::testing::Fault;

use super::restore::{self, Enrolled};
use super::*;
use crate::dispatch_signer::restore::{restore, Replaces, Signs};

#[tokio::test]
async fn a_take_over_keeps_the_app_connected_and_only_a_tap_on_the_other_phone_takes_it_back() {
    let mut enrolled = Enrolled::new(true).await;
    let ring = enrolled.store("ring");
    let before = enrolled.first.install_id();

    assert!(enrolled.restored(&ring, "taken over").await.is_empty());
    enrolled.assert_connected(&ring, "taken over");
    let named = enrolled.named().await;
    assert_ne!(named, before);

    // The other one learns it at its next start, and takes nothing back by itself.
    let store = enrolled.store("first");
    let identity = enrolled.keypair.public_key().z32();
    for _ in 0..2 {
        let (signer, keypair) = (&mut enrolled.first, &enrolled.keypair);
        let resumed = resume_open(signer, keypair, &store, &identity, &mut Vec::new()).await;
        let resumed = resumed.map(|_| ()).and(match signer.status() {
            SignerStatus::ManagedBy { install } => {
                Err(signer_error(SignerError::NotNamed { install }))
            }
            _ => Ok(()),
        });
        let error = resumed.unwrap_err().to_string();
        assert!(error.contains("dispatch-refused/other-signer: "), "{error}");
        assert_eq!(enrolled.named().await, named);
    }
    // Its user taps there.
    let enrolled = take_back(enrolled).await;
    assert_eq!(enrolled.named().await, enrolled.first.install_id());
    enrolled.end().await;
}

/// The user has the install from before, closed until now, take over from the one that did.
pub(super) async fn take_back(mut enrolled: Enrolled) -> Enrolled {
    let store = enrolled.store("first");
    let env = enrolled.scripted.env(&store);
    enrolled.first.close().await.unwrap();
    let (mut here, any) = (None, Replaces::Any);
    let signs = restore(&mut here, &env, &store, &enrolled.keypair, &any, None).await;
    assert_eq!(signs.unwrap(), Signs::This);
    enrolled.first = here.unwrap();
    enrolled
}

#[tokio::test]
async fn a_first_enrollment_that_met_another_ones_account_ends_only_in_a_take_over() {
    let keypair = Keypair::random();
    let scripted = Scripted::new(&keypair);
    let dir = std::env::temp_dir().join(format!("dispatch-take-over-{}", unix_now_nanos()));
    let ring = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
    // This install's own first enrollment doesn't arrive, and another one enrolls meanwhile.
    let mut signer = scripted.create(&ring, &keypair).await;
    scripted.dispatch.fail_next(Fault::Unreachable {
        path: "/v1/enroll".into(),
        after: 0,
    });
    signer.resume().await.unwrap_err();
    signer.close().await.unwrap();
    let enrolled = Enrolled::on(scripted, keypair, true).await;

    // Restoring without the tap of the user changes nothing, the first time and later.
    let env = enrolled.scripted.env(&ring);
    for _ in 0..2 {
        let (mut here, replaces) = (None, Replaces::Remembered(None));
        let signs = restore(&mut here, &env, &ring, &enrolled.keypair, &replaces, None).await;
        let error = signs.unwrap_err().to_string();
        let changed = "dispatch-refused/first-enrollment-changed: ";
        assert!(error.contains(changed), "{error}");
        here.unwrap().close().await.unwrap();
        assert_eq!(enrolled.named().await, enrolled.first.install_id());
    }

    assert!(enrolled.restored(&ring, "changed").await.is_empty());
    enrolled.assert_connected(&ring, "changed");
    enrolled.end().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn without_a_usable_backup_the_key_alone_takes_over_only_once_the_user_accepted_the_loss() {
    restore::without_a_usable_backup(true).await;
}

#[tokio::test]
async fn an_accepted_loss_that_was_interrupted_is_finished_or_asked_again() {
    restore::accepted_loss_interrupted(true).await;
}

#[tokio::test]
async fn an_interrupted_take_over_reads_what_changed_since() {
    let mut enrolled = Enrolled::new(true).await;
    // This install's own first approval met the account of the other one.
    let ring = enrolled.store("ring");
    let mut signer = enrolled.scripted.create(&ring, &enrolled.keypair).await;
    let _ = signer.resume().await;
    assert_eq!(signer.status(), SignerStatus::FirstAccountPresent);
    signer.close().await.unwrap();
    let (signer, signs) = enrolled.key_alone(&ring, None).await;
    signer.unwrap().close().await.unwrap();
    let survey = restore::shown(signs, &enrolled);
    enrolled.scripted.dispatch.fail_next(Fault::Unreachable {
        path: "/v1/enroll".into(),
        after: 0,
    });
    let (signer, signs) = enrolled.key_alone(&ring, Some(&survey)).await;
    signs.unwrap_err();
    signer.unwrap().close().await.unwrap();

    // The other one revokes its app before the next try.
    let (app_id, confirmed) = (enrolled.app_id, UserConfirmed::shown_and_confirmed());
    enrolled
        .first
        .revoke(app_id, None, confirmed)
        .await
        .unwrap();
    let (signer, signs) = enrolled.key_alone(&ring, Some(&survey)).await;
    assert_eq!(signs.unwrap(), Signs::This);
    let reconnect = enrolled.signs(&ring, signer.unwrap(), "changed").await;
    assert!(reconnect.is_empty());
    enrolled.end().await;
}

#[tokio::test]
async fn a_take_over_by_an_install_that_signed_before_is_finished_or_undone_at_the_next_start() {
    restore::dispatch_lost(true, true).await;
}

#[tokio::test]
async fn a_homeserver_that_fails_for_a_moment_costs_no_app_its_connection() {
    restore::homeserver_fails_for_a_moment(true).await;
}

#[tokio::test]
async fn a_backup_that_keeps_changing_stops_the_take_over() {
    restore::backup_keeps_changing(true).await;
}

#[tokio::test]
async fn a_take_over_that_lost_the_dispatch_is_finished_or_undone_at_the_next_start() {
    restore::dispatch_lost(true, false).await;
}

#[tokio::test]
async fn a_take_over_that_could_not_publish_is_finished_at_the_next_start() {
    restore::not_published(true).await;
}
