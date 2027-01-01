use std::sync::atomic::Ordering::SeqCst;

use super::*;

const DEFAULT: &str = "https://httprelay.pubky.app/inbox/";

#[test]
fn a_link_is_refused_unless_its_relay_is_at_a_public_https_address() {
    let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
    let with_relay = |relay: &str| EnrollmentRequest::parse(&link.replace(DEFAULT, relay));
    for taken in [
        DEFAULT,
        "https://httprelay.pubky.app/inbox",
        "https://Relay.example:443/inbox/",
        "https://1.1.1.1/inbox/",
        "https://[2606:4700::1111]/inbox/",
    ] {
        assert_eq!(with_relay(taken).unwrap().hash, hash, "{taken}");
    }
    for refused in [
        "http://httprelay.pubky.app/inbox/",
        "https://httprelay.pubky.app:8443/inbox/",
        "https://user@httprelay.pubky.app/inbox/",
        "http://localhost:8080/inbox/",
        "http://192.168.1.1/inbox/",
        "https://192.168.1.1/inbox/",
        "https://127.0.0.1/inbox/",
        "https://[::1]/inbox/",
        "https://[fd00::1]/inbox/",
        // Other spellings of 127.0.0.1.
        "https://127.1/inbox/",
        "https://0x7f000001/inbox/",
    ] {
        let error = with_relay(refused)
            .err()
            .unwrap_or_else(|| panic!("{refused} was taken"))
            .to_string();
        assert!(
            error.contains("dispatch-refused/link: "),
            "{refused}: {error}"
        );
    }
}

/// Delivers an approval and deletes its pieces at `relay`, whose host the link's check let pass.
/// Nothing may arrive there.
async fn deliver_at(relay: &str) {
    let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
    let mut request = EnrollmentRequest::parse(&link).unwrap();
    request.relay = relay.parse().unwrap();
    let dir = delivery_test_dir();
    let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
    let mut kept = Pending::confirmed(&link);
    save_pending(&store, "me", &hash, &kept).unwrap();
    let mut pieces = Vec::new();
    let posted = kept
        .post_claim(&store, "me", &request, &[3; 3000], "caps", &mut pieces)
        .await;
    let error = posted.err().expect("the relay took it").to_string();
    // It stays kept: a name can resolve to another address at the next try.
    assert!(error.contains("dispatch-pending/retry: "), "{error}");
    let sealed = seal_claim(&[3; 3000], &request.auth.secret).unwrap();
    discard_pieces(vec![request.piece_channels(&sealed).collect()]).await;
    drop(store);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn nothing_goes_to_a_relay_whose_name_leads_to_a_private_address() {
    let (relay, requests) = loopback_relay().await;
    deliver_at(&relay.replace("127.0.0.1", "localhost")).await;
    assert_eq!(requests.load(SeqCst), 0);
}

#[tokio::test]
async fn a_relay_cannot_send_an_approval_on_to_another_address() {
    let (other, requests) = loopback_relay().await;
    let answer = format!("307 Temporary Redirect\r\nlocation: {other}");
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = asked.clone();
    let watch = move |request: &str| seen.lock().unwrap().push(request.to_owned());
    let (relay, _) = answering_relay(&answer, watch).await;
    deliver_at(&relay).await;
    // Neither a piece nor its deletion.
    for method in ["POST /inbox/", "DELETE /inbox/"] {
        let asked = asked.lock().unwrap();
        assert!(
            asked.iter().any(|sent| sent.starts_with(method)),
            "{asked:?}"
        );
    }
    assert_eq!(requests.load(SeqCst), 0);
}

#[tokio::test]
async fn a_relay_that_never_answers_is_given_up_after_the_limits_of_the_app() {
    use std::time::Duration;

    use crate::client::ClientSettings;

    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
    let mut request = EnrollmentRequest::parse(&link).unwrap();
    request.relay = format!("http://{}/inbox/", silent.local_addr().unwrap())
        .parse()
        .unwrap();
    let inbox = request.claim_channel().unwrap();
    let limit = Some(Duration::from_millis(200));
    for settings in [
        ClientSettings {
            request_timeout: limit,
            ..Default::default()
        },
        ClientSettings {
            read_timeout: limit,
            ..Default::default()
        },
    ] {
        let client = RelayClient::within(&settings).unwrap();
        let ends = |sent| tokio::time::timeout(Duration::from_secs(5), sent);
        let posted = ends(Box::pin(client.post(&inbox, b"sealed"))).await;
        let error = posted.expect("it still waits for the post").unwrap_err();
        assert!(
            matches!(
                error,
                PubkyCoreError::Transport {
                    kind: crate::TransportErrorKind::Timeout,
                    ..
                }
            ),
            "{error}"
        );
        let deleted = tokio::time::timeout(Duration::from_secs(5), client.delete(&inbox));
        deleted.await.expect("it still waits for the deletion");
    }
}

/// An earlier version kept approvals with relays that [`is_allowed`] refuses now.
const FORMER: &str = "http://httprelay.pubky.app/inbox/";

#[tokio::test]
async fn an_unsigned_approval_for_a_relay_refused_since_leaves_no_app_noted() {
    let keypair = Keypair::random();
    let (identity, dir) = (keypair.public_key().z32(), delivery_test_dir());
    let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
    let (mut signer, _) = scripted_signer(&store, &keypair).await;
    let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
    let app_id = EnrollmentRequest::parse(&link)
        .unwrap()
        .app_request
        .body()
        .app_id;
    remember_app_to_sign(&store, &identity, "to.bitkit", app_id).unwrap();
    let kept = Pending::confirmed(&link.replace(DEFAULT, FORMER));
    save_pending(&store, &identity, &hash, &kept).unwrap();

    let resumed = resume_kept(&mut signer, &keypair, &store, &identity, &mut Vec::new()).await;
    let error = resumed.unwrap_err().to_string();
    assert!(error.contains("dispatch-refused/link: "), "{error}");
    assert!(pending(&store, &identity).unwrap().is_empty());
    let known = enrolled_apps(&store, &identity, "to.bitkit").unwrap();
    assert!(known.is_empty());
    signer.close().await.unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_signed_approval_for_a_relay_refused_since_leaves_its_app_listed() {
    use pubky_dispatch_core::keys::AppKeys;

    let keypair = Keypair::random();
    let (identity, dir) = (keypair.public_key().z32(), delivery_test_dir());
    let (path, key) = (dir.to_str().unwrap().to_owned(), "ab".repeat(32));
    let store = open_store(&path, &key).unwrap();
    let (mut signer, _) = scripted_signer(&store, &keypair).await;
    let keys = AppKeys::generate().unwrap();
    let (link, hash) = app_link(&keys, "to.bitkit", &["paykit_pay", "paykit_contacts"]);
    let (relay, _) = answering_relay("500 Internal Server Error", |_| {}).await;
    let sent = link.replace(DEFAULT, &relay);
    let approved = confirm_and_approve(&mut signer, &keypair, &store, &sent).await;
    approved.unwrap_err();
    // It stopped there before it noted that the app was signed.
    let mut kept = kept_approval(&store, &identity, &hash).unwrap().unwrap();
    kept.url = link.replace(DEFAULT, FORMER);
    save_pending(&store, &identity, &hash, &kept).unwrap();
    forget_apps(&store, &identity, "to.bitkit").unwrap();
    remember_app_to_sign(&store, &identity, "to.bitkit", keys.app_id_bytes()).unwrap();
    let listed = || dispatch_enrolled_apps(identity.clone(), path.clone(), key.clone()).unwrap();
    assert!(listed().is_empty());

    let resumed = resume_kept(&mut signer, &keypair, &store, &identity, &mut Vec::new()).await;
    let error = resumed.unwrap_err().to_string();
    assert!(error.contains("dispatch-refused/link: "), "{error}");
    assert!(pending(&store, &identity).unwrap().is_empty());
    assert_eq!(listed(), ["to.bitkit"]);
    signer.close().await.unwrap();
    let _ = std::fs::remove_dir_all(dir);
}
