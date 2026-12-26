use pubky_dispatch_client::clock::Clock;
use pubky_dispatch_core::keys::AppKeys;

use super::restore::{on_runtime, Enrolled};
use super::*;
use DispatchApprovalOutcome::{Completed, Dropped, Pending as Waits, Unconfirmed};

/// The client ID of an approval, how it ended, and the code of its error.
type Named = (String, DispatchApprovalOutcome, String);

fn named(client_id: &str, outcome: DispatchApprovalOutcome, error: &str) -> Named {
    (client_id.to_owned(), outcome, error.to_owned())
}

/// What [`dispatch_resume`] answers on the shop's install: the approvals, and the code of `due`.
async fn resumed(shop: &mut ConnectedShop) -> (Vec<Named>, String) {
    let (store, identity) = (&shop.store, &shop.identity);
    let open = open_approvals(store, identity).unwrap();
    let (mut tried, pieces) = (Vec::new(), &mut Vec::new());
    let (signer, keypair) = (&mut shop.signer, &shop.keypair);
    let due = resume_open(signer, keypair, store, identity, &mut tried, pieces).await;
    // The client ID after `label-taken` counts too.
    let code = |error: String| match error.split_once(": ") {
        Some((code, _)) if !code.ends_with(REFUSED_LABEL_TAKEN) => code.to_owned(),
        _ => error,
    };
    let approvals = resumed_approvals(store, identity, open, tried);
    let approvals = approvals.into_iter().map(|approval| {
        let error = approval.error.map(code).unwrap_or_default();
        named(&approval.client_id, approval.outcome, &error)
    });
    let mut approvals: Vec<_> = approvals.collect();
    approvals.sort_by(|one, other| one.0.cmp(&other.0));
    let due = due.err().map(error_details).map(code);
    (approvals, due.unwrap_or_default())
}

/// The user confirmed `link` this long ago, and its grant went this far.
fn confirmed(shop: &ConnectedShop, link: &str, ago_secs: u64, grant: GrantDelivery) {
    confirmed_then(shop, link, |kept| {
        kept.saved_at -= ago_secs;
        kept.grant = grant;
    });
}

/// The user confirmed `link`, and what was kept of it changed since.
fn confirmed_then(shop: &ConnectedShop, link: &str, change: impl FnOnce(&mut Pending)) {
    let (store, identity) = (&shop.store, &shop.identity);
    let hash = confirm(&shop.signer, store, identity, link).unwrap().hash;
    let mut kept = kept_approval(store, identity, &hash).unwrap().unwrap();
    change(&mut kept);
    put_pending(store, identity, &hash, &kept).unwrap();
}

#[tokio::test]
async fn a_resume_names_each_kept_approval_and_how_it_ended() {
    on_runtime(named_by_their_outcome()).await;
}

async fn named_by_their_outcome() {
    use GrantDelivery::{Unconfirmed as MayBeSent, Unsent};

    let mut shop = ConnectedShop::new().await;
    let relay = shop.relay.clone();
    let (busy, _) = answering_relay("500 Internal Server Error", |_| {}).await;
    let (small, _) = answering_relay("413 Content Too Large", |_| {}).await;
    let link = |keys: &AppKeys, client: &str, relay: &str| {
        let (link, _) = app_link(keys, client, &["paykit_pay", "paykit_contacts"]);
        link.replace("https://httprelay.pubky.app/inbox/", relay)
    };
    let new = || AppKeys::generate().unwrap();
    let late = link(&new(), "late.example", &relay);
    confirmed(&shop, &late, PENDING_TTL_SECS, Unsent);
    confirmed(&shop, &link(&new(), "next.example", &relay), 0, Unsent);
    confirmed(&shop, &link(&new(), "waits.example", &busy), 0, Unsent);
    confirmed(&shop, &link(&new(), "large.example", &small), 0, Unsent);
    confirmed(&shop, &link(&new(), "lost.example", &relay), 0, MayBeSent);
    let taken = shop.link_of(&new(), "other.example");
    confirmed(&shop, &taken, 0, Unsent);
    // One app asked again since, and the user revoked another one.
    let again = new();
    for ago_secs in [PENDING_TTL_SECS, 0] {
        let link = link(&again, "again.example", &relay);
        confirmed(&shop, &link, ago_secs, Unsent);
    }
    confirmed(&shop, &link(&new(), "gone.example", &relay), 0, Unsent);
    put_revoking(&shop.store, &shop.identity, "gone.example", true).unwrap();

    let taken = "dispatch-refused/label-taken: shop.example";
    let lost = named("lost.example", Unconfirmed, "");
    let waits = named("waits.example", Waits, "dispatch-pending/retry");
    let first = vec![
        named("again.example", Completed, ""),
        named("large.example", Dropped, "dispatch-refused/request"),
        named("late.example", Dropped, ""),
        lost.clone(),
        named("next.example", Completed, ""),
        named("other.example", Dropped, taken),
        waits.clone(),
    ];
    assert_eq!(resumed(&mut shop).await, (first, String::new()));
    // Each end is told once.
    assert_eq!(resumed(&mut shop).await, (vec![lost, waits], String::new()));
    shop.close().await;
}

#[tokio::test]
async fn an_approval_that_needs_an_update_is_told_apart_from_a_signer_that_does() {
    let mut shop = ConnectedShop::new().await;
    shop.renewed_by_a_newer_version().await;
    let renewal = shop.link("shop.example");
    confirmed(&shop, &renewal, 0, GrantDelivery::Unsent);
    let refused = named("shop.example", Dropped, "dispatch-refused/update-required");
    assert_eq!(
        resumed(&mut shop).await,
        (vec![refused.clone()], String::new())
    );

    // The signer itself needs it: every approval ends, and `due` says so as well.
    shop.backed_up_by_a_newer_version();
    let other = shop.link_of(&AppKeys::generate().unwrap(), "other.example");
    confirmed(&shop, &other, 0, GrantDelivery::Unsent);
    confirmed(&shop, &renewal, 0, GrantDelivery::Unsent);
    let (approvals, due) = resumed(&mut shop).await;
    assert_eq!(due, refused.2);
    assert_eq!(approvals.len(), 2);
    assert!(approvals.iter().all(|(_, outcome, _)| *outcome == Dropped));
    shop.close().await;
}

#[tokio::test]
async fn a_resume_says_why_what_the_user_confirmed_holds_no_more() {
    on_runtime(async {
        let mut shop = ConnectedShop::new().await;
        let link = |client: &str| {
            let (link, _) = client_link(client, &["paykit_pay", "paykit_contacts"]);
            link.replace("https://httprelay.pubky.app/inbox/", &shop.relay)
        };
        // At another Dispatch than the review showed, for other terms, and with a claim that the
        // signer doesn't have any more.
        confirmed_then(&shop, &link("moved.example"), |kept| {
            kept.origin_shown = Some("https://other.dispatch.example".into());
        });
        let terms = link("terms.example");
        confirmed_then(&shop, &terms, |kept| {
            kept.consent = consented_approval(&terms).consent;
        });
        let claimed = link("claimed.example");
        confirmed_then(&shop, &claimed, |kept| {
            let request = EnrollmentRequest::parse(&claimed).unwrap();
            let (store, caps) = (&shop.store, &request.auth.caps);
            let sealed = kept.prepare_claim(store, &shop.identity, &request, &[7; 80], caps);
            assert!(sealed.unwrap().is_some());
        });
        // Kept by an earlier version, which allowed other relays.
        confirmed_then(&shop, &link("earlier.example"), |kept| {
            kept.url = kept.url.replace(&shop.relay, "http://relay.example/inbox/");
        });
        // And the app's certificate was renewed since.
        confirmed_then(&shop, &shop.link("shop.example"), |kept| {
            kept.renews_certificate_shown = Some(hex::encode([6; 32]));
        });

        let ended = [
            ("claimed.example", "dispatch-refused/request"),
            ("earlier.example", "dispatch-refused/link"),
            ("moved.example", "dispatch-refused/origin"),
            ("shop.example", "dispatch-refused/request"),
            ("terms.example", "dispatch-refused/request"),
        ];
        let ended = ended.map(|(client, code)| named(client, Dropped, code));
        assert_eq!(resumed(&mut shop).await, (ended.into(), String::new()));
        shop.close().await;
    })
    .await;
}

#[tokio::test]
async fn a_resume_says_when_more_is_due_than_one_run_does() {
    on_runtime(async {
        let mut enrolled = Enrolled::new(true).await;
        for client in ["two", "three", "four", "five"] {
            enrolled.connect(&format!("{client}.example")).await;
        }
        let (store, identity) = (enrolled.store("first"), enrolled.identity());
        // Every certificate is past half its lifetime of a year, and the signer renews four in a run.
        let day = 24 * 60 * 60 * 1000;
        enrolled.scripted.clock.advance_ms(200 * day);
        let mut due = Vec::new();
        for _ in 0..3 {
            let (signer, keypair) = (&mut enrolled.first, &enrolled.keypair);
            let (tried, pieces) = (&mut Vec::new(), &mut Vec::new());
            let resumed = resume_open(signer, keypair, &store, &identity, tried, pieces).await;
            due.push(resumed.err().map(error_details).unwrap_or_default());
        }
        assert!(due[0].starts_with("dispatch-pending/retry: "), "{due:?}");
        assert_eq!(due[1..], ["", ""]);
        let certificates = enrolled.first.certificates().unwrap();
        let renewed = certificates.iter().map(|cert| cert.issued_at());
        let now = enrolled.scripted.clock.now_ms();
        assert_eq!(renewed.filter(|at| now - at < day).count(), 5);
        enrolled.end().await;
    })
    .await;
}

#[test]
fn an_approval_that_ended_is_named_also_when_the_store_cant_be_read_then() {
    let unread = || Err(store_error(StoreError::Unavailable));
    let label_taken = Err(refused(REFUSED_LABEL_TAKEN, "shop.example"));
    let failed = Err(pending_error(validation("the relay doesn't answer")));
    for (tried, outcome) in [
        (Some(&label_taken), Dropped),
        (Some(&Ok(())), Completed),
        (Some(&failed), Waits),
        (None, Waits),
    ] {
        assert_eq!(outcome_of(tried, unread()), outcome);
    }
}

#[tokio::test]
async fn the_approvals_that_ended_are_named_also_when_another_install_signs() {
    let mut shop = ConnectedShop::new().await;
    let there = shop.dir.join("other");
    let there = open_store(there.to_str().unwrap(), &"ab".repeat(32)).unwrap();
    let other = shop.scripted.take_over(&there, &shop.keypair).await;
    let renewal = shop.link("shop.example");
    confirmed(&shop, &renewal, 0, GrantDelivery::Unsent);
    let code = "dispatch-refused/other-signer";
    let dropped = vec![named("shop.example", Dropped, code)];
    assert_eq!(resumed(&mut shop).await, (dropped, code.to_owned()));
    other.close().await.unwrap();
    drop(there);
    shop.close().await;
}
