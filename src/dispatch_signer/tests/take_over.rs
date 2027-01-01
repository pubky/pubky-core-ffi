use pubky_dispatch_client::testing::Fault;

use pubky_dispatch_core::records::{IDENTITY_PATH, SIGNER_BACKUP_PATH};

use super::restore::{self, close_any, restore, Enrolled, Failed};
use super::*;
use crate::dispatch_signer::restore::{unfinished, Replaces, Signs};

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
        let resumed = resume_kept(signer, keypair, &store, &identity, &mut Vec::new()).await;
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
    let signs = restore(&mut here, &env, &store, &enrolled.keypair, &any, &[], None).await;
    assert_eq!(signs.unwrap(), Signs::This);
    enrolled.first = here.unwrap();
    enrolled
}

#[tokio::test]
async fn an_account_that_another_install_started_again_stays_its_own_until_a_take_over() {
    use pubky_dispatch_client::testing::DISPATCH_ORIGIN;
    use pubky_dispatch_signer::KeyRecoveryConfirmed;

    let mut enrolled = Enrolled::new(true).await;
    let dispatch = &enrolled.scripted.dispatch;
    let generation = dispatch.identity_doc().unwrap().generation();
    dispatch.lose_account();
    dispatch.retire(generation);
    enrolled.scripted.clock.advance_ms(1_000);
    let there = enrolled.store("there");
    let env = || enrolled.scripted.env(&there);
    let key = || keyring(&enrolled.keypair).unwrap();
    let survey = Signer::survey_provider_loss_with_key(env(), key(), DISPATCH_ORIGIN).await;
    let shown = KeyRecoveryConfirmed::shown_and_confirmed(&survey.unwrap(), &[]);
    let other = Signer::declare_provider_loss_with_key(env(), key(), shown).await;
    let named = other.unwrap().install_id();

    let (store, identity) = (enrolled.store("first"), enrolled.identity());
    for _ in 0..2 {
        let (signer, keypair) = (&mut enrolled.first, &enrolled.keypair);
        let resumed = resume_kept(signer, keypair, &store, &identity, &mut Vec::new()).await;
        let error = resumed.unwrap_err().to_string();
        assert!(error.contains("dispatch-refused/other-signer: "), "{error}");
        assert_eq!(enrolled.named().await, named);
    }
    let enrolled = take_back(enrolled).await;
    assert_eq!(enrolled.named().await, enrolled.first.install_id());
    enrolled.end().await;
}

#[tokio::test]
async fn a_first_enrollment_that_met_another_ones_account_ends_only_in_a_take_over() {
    let keypair = Keypair::random();
    let scripted = Scripted::new(&keypair);
    let dir = std::env::temp_dir().join(format!("dispatch-take-over-{}", unix_now_nanos()));
    let ring = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
    // This install's own first enrollment doesn't arrive, and another one enrolls meanwhile.
    scripted.begin_enrolling(&ring, &keypair).await;
    let enrolled = Enrolled::on(scripted, keypair, true).await;

    // Restoring without the tap of the user changes nothing: before the next approval, which finds
    // the other one's account, and after.
    let env = enrolled.scripted.env(&ring);
    for approved in [false, true, true] {
        let (mut here, replaces) = (None, Replaces::Remembered(None));
        let signs = restore(
            &mut here,
            &env,
            &ring,
            &enrolled.keypair,
            &replaces,
            &[],
            None,
        )
        .await;
        let mut signer = here.unwrap();
        if approved {
            assert_eq!(signs.unwrap(), Signs::Other);
        } else {
            assert_eq!(signs.unwrap(), Signs::None);
            signer.resume().await.unwrap_err();
        }
        signer.close().await.unwrap();
        assert_eq!(enrolled.named().await, enrolled.first.install_id());
    }

    // It asks before it costs an app its connection, and the user may leave it at that.
    let (signer, signs) = enrolled.key_alone(&ring, None).await;
    close_any(signer).await;
    restore::shown(signs, enrolled.app_id);
    assert!(!unfinished(&ring, &enrolled.identity()).unwrap());

    assert!(enrolled.restored(&ring, "changed").await.is_empty());
    enrolled.assert_connected(&ring, "changed");
    enrolled.end().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_first_enrollment_gives_way_to_an_account_at_another_dispatch() {
    use pubky_dispatch_client::testing::{Router, ScriptedDispatch, DISPATCH_ORIGIN};

    // The Dispatch lost its accounts meanwhile, or the other install chose another one.
    for origin in [DISPATCH_ORIGIN, "https://other.example"] {
        let keypair = Keypair::random();
        let scripted = Scripted::new(&keypair);
        let dir = std::env::temp_dir().join(format!("dispatch-take-over-{}", unix_now_nanos()));
        let open =
            |name: &str| open_store(dir.join(name).to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let (here, there) = (open("here"), open("there"));
        let router = Arc::new(Router::new());
        let env = |store| SignerEnv {
            transport: router.clone(),
            ..scripted.env(store)
        };
        let create = async |store, origin| {
            Signer::create(env(store), keyring(&keypair).unwrap(), origin)
                .await
                .unwrap()
        };
        let mut signer = create(&here, DISPATCH_ORIGIN).await;
        router.add_dispatch(DISPATCH_ORIGIN, &scripted.dispatch);
        scripted.dispatch.fail_next(Fault::Unreachable {
            path: "/v1/enroll".into(),
            after: 0,
        });
        signer.resume().await.unwrap_err();

        let key = pubky_dispatch_core::keys::IdentityKey::from_secret(keypair.secret());
        let clock = scripted.clock.clone();
        let dispatch =
            ScriptedDispatch::unenrolled_at_in_store(&key, [9; 32], clock, origin, [3; 16]);
        router.add_dispatch(origin, &dispatch);
        let mut other = create(&there, origin).await;
        other.resume().await.unwrap();
        // What this install's enrollment was signed with expires.
        scripted.clock.advance_ms(60 * 60 * 1000);
        signer.resume().await.unwrap_err();
        assert_eq!(signer.status(), SignerStatus::FirstEnrollmentHeld);
        signer.close().await.unwrap();

        let (mut taken, env, replaces) = (None, env(&here), Replaces::Any);
        let signs = restore(&mut taken, &env, &here, &keypair, &replaces, &[], None).await;
        assert_eq!(signs.unwrap(), Signs::This, "{origin}");
        let taken = taken.unwrap();
        assert_eq!(taken.status(), SignerStatus::Signing);
        let named = dispatch.identity_doc().unwrap().body().signer;
        assert_eq!(named, taken.install_id(), "{origin}");
        taken.close().await.unwrap();
        other.close().await.unwrap();
        drop((here, there));
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[tokio::test]
async fn a_first_enrollment_for_another_dispatch_gives_way_once_an_approval_met_the_account() {
    use pubky_dispatch_client::testing::{Router, ScriptedDispatch, DISPATCH_ORIGIN};

    const OTHER: &str = "https://other.example";
    // Whether the user has this install take over, or it remembers the ID it had before.
    for take_over in [false, true] {
        let enrolled = Enrolled::new(take_over).await;
        let (store, keypair) = (enrolled.store("here"), &enrolled.keypair);
        let key = pubky_dispatch_core::keys::IdentityKey::from_secret(keypair.secret());
        let clock = enrolled.scripted.clock.clone();
        let router = Arc::new(Router::new());
        router.add_dispatch(DISPATCH_ORIGIN, &enrolled.scripted.dispatch);
        router.add_dispatch(
            OTHER,
            &ScriptedDispatch::unenrolled_at(&key, [7; 32], clock, OTHER),
        );
        let env = SignerEnv {
            transport: router.clone(),
            ..enrolled.scripted.env(&store)
        };
        let signer = Signer::create(env.clone(), keyring(keypair).unwrap(), OTHER).await;
        signer.unwrap().close().await.unwrap();
        // A revocation waits here: whether its app is left there can't be told yet.
        let identity = enrolled.identity();
        remember_app(&store, &identity, "app.example", [7; 16]).unwrap();
        put_revoking(&store, &identity, "app.example", true).unwrap();
        for approved in [false, true] {
            let (mut here, replaces) = (None, enrolled.replaces());
            let grants = &enrolled.grants;
            let signs = restore(&mut here, &env, &store, keypair, &replaces, grants, None).await;
            let mut signer = here.unwrap();
            if approved {
                assert_eq!(signs.unwrap(), Signs::This, "take over: {take_over}");
                assert_eq!(enrolled.named().await, signer.install_id());
            } else {
                if take_over {
                    let error = signs.unwrap_err().to_string();
                    assert!(error.contains("dispatch-refused/restore: "), "{error}");
                } else {
                    assert_eq!(signs.unwrap(), Signs::None);
                }
                assert!(revoking(&store, &identity, "app.example").unwrap());
                // Nothing was sent to the other one, unless an approval does.
                assert!(!router.log().iter().any(|sent| sent.ends_with("/v1/enroll")));
                let error = signer.resume().await.err();
                assert!(stopped_for_user(&signer, &error.unwrap()).is_some());
            }
            signer.close().await.unwrap();
        }
        enrolled.end().await;
    }
}

#[tokio::test]
async fn a_first_enrollment_that_never_started_gives_way_to_a_take_over() {
    let keypair = Keypair::random();
    let scripted = Scripted::new(&keypair);
    let dir = std::env::temp_dir().join(format!("dispatch-take-over-{}", unix_now_nanos()));
    let ring = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
    let signer = scripted.create(&ring, &keypair).await;
    signer.close().await.unwrap();
    let enrolled = Enrolled::on(scripted, keypair, true).await;
    assert!(enrolled.restored(&ring, "never started").await.is_empty());
    enrolled.assert_connected(&ring, "never started");
    enrolled.end().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn without_a_usable_backup_the_key_alone_takes_over_only_once_the_user_accepted_the_loss() {
    restore::on_runtime(restore::without_a_usable_backup(true)).await;
}

#[tokio::test]
async fn an_accepted_loss_that_was_interrupted_is_finished_or_asked_again() {
    restore::on_runtime(restore::accepted_loss_interrupted(true, false)).await;
}

#[tokio::test]
async fn an_accepted_loss_is_named_after_a_take_over_by_an_install_that_signed_before() {
    restore::on_runtime(restore::accepted_loss_interrupted(true, true)).await;
}

#[tokio::test]
async fn an_interrupted_take_over_reads_what_changed_since() {
    // Whether this install's own first approval met the account of the other one, and whether the
    // app starts again before the user taps again.
    // Whether the user revoked an app before: only a finished take-over says what became of it.
    for (met, starts, waits) in [
        (true, false, false),
        (true, true, false),
        (true, true, true),
        (false, false, false),
        (false, true, false),
        (false, true, true),
    ] {
        let label = format!("met: {met}, starts: {starts}, waits: {waits}");
        let mut enrolled = Enrolled::new(true).await;
        let ring = enrolled.store("ring");
        if met {
            let mut signer = enrolled.scripted.create(&ring, &enrolled.keypair).await;
            let _ = signer.resume().await;
            assert_eq!(signer.status(), SignerStatus::FirstAccountPresent);
            signer.close().await.unwrap();
        }
        let (signer, signs) = enrolled.key_alone(&ring, None).await;
        close_any(signer).await;
        let survey = restore::shown(signs, enrolled.app_id);
        enrolled.scripted.dispatch.fail_next(Fault::Unreachable {
            path: "/v1/enroll".into(),
            after: 0,
        });
        let (signer, signs) = enrolled.key_alone(&ring, Some(&survey)).await;
        signs.unwrap_err();
        close_any(signer).await;

        // The other one revokes its app before the next try.
        let (app_id, confirmed) = (enrolled.app_id, UserConfirmed::shown_and_confirmed());
        enrolled
            .first
            .revoke(app_id, None, confirmed)
            .await
            .unwrap();
        if starts {
            let identity = enrolled.identity();
            assert!(unfinished(&ring, &identity).unwrap(), "{label}");
            if waits {
                remember_app(&ring, &identity, "late.example", [7; 16]).unwrap();
                put_revoking(&ring, &identity, "late.example", true).unwrap();
            }
            let mut signer = enrolled.open_key_alone(&ring).await.unwrap();
            // Only the user can go on from there, as before the take-over.
            for _ in 0..2 {
                let error = enrolled.resumed(&ring, &mut signer).await.unwrap_err();
                let code = match met {
                    true => "dispatch-refused/first-account-present: ",
                    false => "dispatch-pending/retry: ",
                };
                assert!(error.to_string().contains(code), "{label}: {error}");
            }
            signer.close().await.unwrap();
            // Or there is nothing left to go on with.
            assert_eq!(enrolled.open_key_alone(&ring).await.is_ok(), met, "{label}");
            assert_eq!(unfinished(&ring, &identity).unwrap(), waits, "{label}");
            let revoking = revoking(&ring, &identity, "late.example").unwrap();
            assert_eq!(revoking, waits, "{label}");
        }
        let (signer, signs) = enrolled.key_alone(&ring, Some(&survey)).await;
        assert_eq!(signs.unwrap(), Signs::This, "{label}");
        let reconnect = enrolled.signs(&ring, signer.unwrap(), &label).await;
        assert!(reconnect.is_empty(), "{label}");
        enrolled.end().await;
    }
}

#[tokio::test]
async fn a_kept_revocation_reaches_every_app_that_a_take_over_inherits() {
    restore::on_runtime(kept_revocation_reaches_inherited_apps()).await;
}

async fn kept_revocation_reaches_inherited_apps() {
    // The revocation goes on at the next start, or as the user revokes the app once more.
    for starts in [true, false] {
        let label = format!("starts: {starts}");
        let mut enrolled = Enrolled::new(true).await;
        let (store, identity) = (enrolled.store("after"), enrolled.identity());
        enrolled.restored(&store, &label).await;
        // The other one takes it back, and connects apps that this install doesn't know.
        enrolled = take_back(enrolled).await;
        let again = enrolled.connect("to.bitkit").await;
        let late = enrolled.connect("late.example").await;
        // The user revoked both clients here meanwhile.
        let clients = ["to.bitkit", "late.example"];
        for client in clients {
            put_revoking(&store, &identity, client, true).unwrap();
        }
        let unpublished = |path: &str| (path == IDENTITY_PATH).then_some(Failed::Unsent);
        let (signer, signs) = enrolled.restore(&store, |_| None, unpublished).await;
        signs.unwrap_err();
        close_any(signer).await;

        // The grants can't be read the first time, so the inherited apps stay unknown.
        let mut signer = enrolled.open(&store).await.unwrap();
        let failed = async || Err(validation("offline"));
        let finished = enrolled.finishes(&store, &mut signer, failed).await;
        finished.unwrap_err();
        let pieces = &mut Vec::new();
        if starts {
            let keypair = &enrolled.keypair;
            let resumed = resume_kept(&mut signer, keypair, &store, &identity, pieces).await;
            resumed.unwrap_err();
        }
        for client in clients {
            if !starts {
                let revoked = revoke_open(&mut signer, &store, &identity, client, pieces).await;
                revoked.unwrap_err();
            }
            let kept = revoking(&store, &identity, client).unwrap();
            assert!(kept, "{label}: {client}");
        }

        if starts {
            enrolled.resumed(&store, &mut signer).await.unwrap();
        } else {
            let grants = async || Ok(enrolled.grants.clone());
            let finished = enrolled.finishes(&store, &mut signer, grants).await;
            finished.unwrap();
        }
        for client in clients {
            if !starts {
                let revoked = revoke_open(&mut signer, &store, &identity, client, pieces).await;
                assert!(revoked.unwrap(), "{label}: {client}");
            }
            let kept = revoking(&store, &identity, client).unwrap();
            assert!(!kept, "{label}: {client}");
            let known = enrolled_apps(&store, &identity, client).unwrap();
            assert!(known.is_empty(), "{label}: {client}");
        }
        for app_id in [enrolled.app_id, again, late] {
            enrolled.assert_removed(&app_id, &label);
        }
        signer.close().await.unwrap();
        enrolled.end().await;
    }
}

#[tokio::test]
async fn an_app_that_an_interrupted_take_over_inherited_can_be_revoked() {
    // The take-over goes on as the user revokes the app, or only at the next start.
    for goes_on in [true, false] {
        let label = format!("goes on: {goes_on}");
        let mut enrolled = Enrolled::new(true).await;
        let (store, identity) = (enrolled.store("ring"), enrolled.identity());
        let unpublished = |path: &str| (path == IDENTITY_PATH).then_some(Failed::Unsent);
        let (signer, signs) = enrolled.restore(&store, |_| None, unpublished).await;
        signs.unwrap_err();
        close_any(signer).await;
        assert!(enrolled.says_enrolled("ring", "to.bitkit"), "{label}");

        let revoke = async |client: &str, online: bool| {
            let env = match goes_on {
                true => enrolled.scripted.env(&store),
                false => enrolled.env(&store, |_| None, unpublished),
            };
            let (keypair, pieces) = (&enrolled.keypair, &mut Vec::new());
            let grants = || {
                std::future::ready(match online {
                    true => Ok(enrolled.grants.clone()),
                    false => Err(pending_error(validation("offline"))),
                })
            };
            revoke_app(env, &store, keypair, client, grants, pieces).await
        };
        // Without the grants nothing tells which app is the client's. The error has no code, so
        // the host doesn't go on and take them away.
        let error = revoke("to.bitkit", false).await.unwrap_err();
        let PubkyCoreError::State { details } = &error else {
            panic!("{label}: {error}");
        };
        assert!(!details.starts_with("dispatch-"), "{label}: {details}");
        assert!(!revoking(&store, &identity, "to.bitkit").unwrap());
        assert!(!revoke("plain.example", true).await.unwrap(), "{label}");

        let revoked = revoke("to.bitkit", true).await;
        if goes_on {
            assert!(revoked.unwrap(), "{label}");
        } else {
            let error = revoked.unwrap_err().to_string();
            assert!(error.contains("dispatch-pending/retry: "), "{error}");
            // The host goes on with the grants, and the app starts again.
            enrolled.grants.clear();
            let mut signer = enrolled.open(&store).await.unwrap();
            enrolled.resumed(&store, &mut signer).await.unwrap();
            signer.close().await.unwrap();
        }
        enrolled.assert_removed(&enrolled.app_id, &label);
        assert!(!enrolled.says_enrolled("ring", "to.bitkit"), "{label}");
        enrolled.end().await;
    }
}

#[tokio::test]
async fn an_app_is_revoked_after_a_take_over_that_stopped_before_it_had_a_signer() {
    use std::sync::atomic::Ordering::SeqCst;

    let mut enrolled = Enrolled::new(true).await;
    let (store, identity) = (enrolled.store("ring"), enrolled.identity());
    // The first read of the backup is the survey's. After it the take-over begins.
    let reads = std::sync::atomic::AtomicUsize::new(0);
    let unread = move |path: &str| {
        let later = path == SIGNER_BACKUP_PATH && reads.fetch_add(1, SeqCst) > 0;
        later.then(|| Err(restore::offline()))
    };
    let (signer, signs) = enrolled.restore(&store, unread, |_| None).await;
    signs.unwrap_err();
    assert!(signer.is_none());

    let (env, keypair) = (enrolled.scripted.env(&store), &enrolled.keypair);
    let grants = || std::future::ready(Ok(enrolled.grants.clone()));
    let revoked = revoke_app(env, &store, keypair, "to.bitkit", grants, &mut Vec::new()).await;
    let error = revoked.unwrap_err().to_string();
    assert!(error.contains("dispatch-pending/retry: "), "{error}");
    assert!(revoking(&store, &identity, "to.bitkit").unwrap());

    // The host goes on with the grants, and the take-over is repeated.
    enrolled.grants.clear();
    enrolled.restored(&store, "again").await;
    let mut signer = enrolled.open(&store).await.unwrap();
    enrolled.resumed(&store, &mut signer).await.unwrap();
    signer.close().await.unwrap();
    enrolled.assert_removed(&enrolled.app_id, "after the take-over");
    assert!(!enrolled.says_enrolled("ring", "to.bitkit"));
    enrolled.end().await;
}

#[tokio::test]
async fn an_app_that_the_install_before_revoked_is_not_enrolled_after_a_take_over() {
    let mut enrolled = Enrolled::new(true).await;
    let (store, identity) = (enrolled.store("after"), enrolled.identity());
    let gone = enrolled.connect("gone.example").await;
    let purged = enrolled.connect("purged.example").await;
    enrolled.restored(&store, "first").await;
    for (client, app_id) in [("gone.example", gone), ("purged.example", purged)] {
        let known = enrolled_apps(&store, &identity, client).unwrap();
        assert_eq!(known, [app_id]);
    }
    // The other one takes it back and revokes all three apps. One connects again, and one isn't
    // even listed as removed any more.
    enrolled = take_back(enrolled).await;
    for app_id in [enrolled.app_id, gone, purged] {
        let confirmed = UserConfirmed::shown_and_confirmed();
        let revoked = enrolled.first.revoke(app_id, None, confirmed).await;
        revoked.unwrap();
    }
    enrolled.first.purge_removed(purged).await.unwrap();
    let again = enrolled.connect("to.bitkit").await;

    assert!(enrolled.restored(&store, "again").await.is_empty());
    let known = enrolled_apps(&store, &identity, "to.bitkit").unwrap();
    assert_eq!(known, [again]);
    for client in ["gone.example", "purged.example"] {
        let known = enrolled_apps(&store, &identity, client).unwrap();
        assert!(known.is_empty(), "{client}");
    }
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

#[tokio::test]
async fn a_queued_revocation_waits_until_a_take_over_is_finished() {
    restore::on_runtime(async {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        // An install that signed before is told that another one does now.
        for (signed_before, code) in [
            (false, "dispatch-pending/retry: "),
            (true, "dispatch-refused/other-signer: "),
        ] {
            let label = format!("signed before: {signed_before}");
            let mut enrolled = Enrolled::new(true).await;
            let (store, identity) = (enrolled.store("ring"), enrolled.identity());
            if signed_before {
                enrolled.restored(&store, &label).await;
                enrolled = take_back(enrolled).await;
            }
            let app_id = enrolled.connect("late.example").await;
            // The take-over stops at its second read of the backup, before the signer has it.
            let reads = AtomicUsize::new(0);
            let unread = move |path: &str| {
                let later = path == SIGNER_BACKUP_PATH && reads.fetch_add(1, SeqCst) > 0;
                later.then(|| Err(restore::offline()))
            };
            let (signer, signs) = enrolled.restore(&store, unread, |_| None).await;
            signs.unwrap_err();
            close_any(signer).await;

            let revoke = async |grants: Vec<GrantInfo>| {
                let env = enrolled.scripted.env(&store);
                let (keypair, pieces) = (&enrolled.keypair, &mut Vec::new());
                let grants = || std::future::ready(Ok(grants.clone()));
                let client = "late.example";
                let revoked = revoke_app(env, &store, keypair, client, grants, pieces).await;
                let error = revoked.expect_err(&label).to_string();
                assert!(error.contains(code), "{label}: {error}");
                assert!(revoking(&store, &identity, client).unwrap(), "{label}");
            };
            revoke(enrolled.grants.clone()).await;
            // The host goes on with the grants. The next take-over finds no backup, and only asks.
            let (signer, signs) = enrolled.key_alone(&store, None).await;
            assert!(matches!(signs, Ok(Signs::Losing { .. })), "{label}");
            close_any(signer).await;
            revoke(Vec::new()).await;

            // With the backup it goes on, and the next start revokes the app.
            enrolled.grants.clear();
            enrolled.restored(&store, &label).await;
            let mut signer = enrolled.open(&store).await.unwrap();
            enrolled.resumed(&store, &mut signer).await.unwrap();
            signer.close().await.unwrap();
            enrolled.assert_removed(&app_id, &label);
            assert!(
                !revoking(&store, &identity, "late.example").unwrap(),
                "{label}"
            );
            enrolled.end().await;
        }
    })
    .await;
}
