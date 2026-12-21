use super::*;
fn start(relay: &str) -> GrantAuthFlowStateRecord {
    start_grant_auth_flow_with_config(GrantAuthFlowConfig {
        capabilities: "/pub/mobile/:rw".into(),
        client_id: "mobile.test".into(),
        relay: Some(relay.into()),
        ..Default::default()
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn sdk_drop_pending_wait() {
    let lab = Lab::new().await;
    let relay = lab.relay();
    let signer = &lab.signer;
    let db = counter().await;
    let flow = || {
        PubkyGrantAuthFlow::builder(
            &"/pub/mobile/:rw".parse::<Capabilities>().unwrap(),
            AuthFlowKind::signin(),
            ClientId::new("mobile.test").unwrap(),
        )
        .client(get_pubky_http_client())
        .relay(relay.parse().unwrap())
        .start()
        .unwrap()
    };
    let first = flow();
    let url = first.authorization_url().to_string();
    assert!(
        time::timeout(Duration::from_millis(100), first.await_approval())
            .await
            .is_err()
    );
    let second = flow();
    signer.approve_auth(&url).await.unwrap();
    signer
        .approve_auth(second.authorization_url().as_str())
        .await
        .unwrap();
    let session = time::timeout(Duration::from_secs(10), second.await_approval())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mints(&db).await, 1);
    assert!(session.signout().await.is_ok());
    println!("SDK wait A dropped before approval, B succeeded");
}

#[tokio::test(flavor = "multi_thread")]
async fn ffi_cancel_active_wait() {
    let lab = Lab::new().await;
    let relay = lab.relay();
    let signer = &lab.signer;
    let a = start(&relay);
    let wait = spawn_blocking(await_grant_auth_flow);
    // Ensure A was taken out of the global slot before issuing cancel.
    time::timeout(Duration::from_secs(3), async {
        while save_grant_auth_flow().is_ok() {
            time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    cancel_grant_auth_flow();
    let b = start(&relay);
    signer.approve_auth(&a.authorization_url).await.unwrap();
    let accepted = time::timeout(Duration::from_secs(10), wait)
        .await
        .unwrap()
        .unwrap()
        .is_ok();
    assert!(save_grant_auth_flow().unwrap().authorization_url == b.authorization_url);
    signer.approve_auth(&b.authorization_url).await.unwrap();
    assert!(spawn_blocking(await_grant_auth_flow).await.unwrap().is_ok());
    println!("FFI blocking wait: late A returned success after cancel={accepted}, B succeeded independently");

    assert!(!accepted, "cancelled A returned a session after B started");
}

#[tokio::test(flavor = "multi_thread")]
async fn ffi_save_restore_poll() {
    let lab = Lab::new().await;
    for signup in [false, true] {
        let config = GrantAuthFlowConfig {
            capabilities: "/pub/mobile/:rw".into(),
            client_id: "mobile.test".into(),
            homeserver: signup.then(|| lab.net.homeserver_app().public_key().z32()),
            relay: Some(lab.relay()),
            x_source: Some("Mobile test".into()),
            x_success: Some("pubkyapp://auth/success?attempt=test".into()),
            x_cancel: Some("pubkyapp://auth/cancel?attempt=test".into()),
            x_error: Some("pubkyapp://auth/error?attempt=test".into()),
            ..Default::default()
        };
        // Exercise the same synchronous entry from a thread with no
        // pre-existing async runtime, as a native caller would.
        let original = std::thread::spawn(move || start_grant_auth_flow_with_config(config))
            .join()
            .unwrap()
            .unwrap();
        let pending = save_grant_auth_flow().unwrap();
        cancel_grant_auth_flow();
        assert!(save_grant_auth_flow().is_err());
        let url = std::thread::spawn(move || restore_grant_auth_flow(pending))
            .join()
            .unwrap()
            .unwrap();
        assert!(url == original.authorization_url);
        for key in [
            "x-source=",
            "x-success=",
            "x-error=",
            "x-cancel=",
            "attempt",
        ] {
            assert!(url.contains(key));
        }
        lab.signer.approve_auth(&url).await.unwrap();
        let result = time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(result) = spawn_blocking(poll_grant_auth_flow).await.unwrap().unwrap() {
                    break result;
                }
                time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        let response: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert!(response["pubky"] == lab.session.public_key().z32());
        let secret = response["grant_secret"].as_str().unwrap().to_string();
        spawn_blocking(move || {
            session_put_bytes("/pub/mobile/resumed".into(), b"ok".to_vec(), secret.clone())
                .unwrap();
            assert_eq!(sign_out(secret)[0], "false");
        })
        .await
        .unwrap();
    }
    println!("FFI pending save/cancel/restore/poll: ok");
}

#[tokio::test(flavor = "multi_thread")]
async fn ffi_cancel_pending_before_wait() {
    let lab = Lab::new().await;
    let relay = lab.relay();
    let a = start(&relay);
    cancel_grant_auth_flow();
    assert!(matches!(
        spawn_blocking(poll_grant_auth_flow).await.unwrap(),
        Err(PubkyCoreError::State { .. })
    ));
    let b = start(&relay);
    lab.signer.approve_auth(&a.authorization_url).await.unwrap();
    assert!(spawn_blocking(poll_grant_auth_flow)
        .await
        .unwrap()
        .unwrap()
        .is_none());
    assert!(save_grant_auth_flow().unwrap().authorization_url == b.authorization_url);
    lab.signer.approve_auth(&b.authorization_url).await.unwrap();
    let result = spawn_blocking(await_grant_auth_flow)
        .await
        .unwrap()
        .unwrap();
    let response: serde_json::Value = serde_json::from_str(&result).unwrap();
    assert!(response["pubky"] == lab.session.public_key().z32());
    let saved = response["grant_secret"].as_str().unwrap().to_owned();
    let narrowed = saved.clone();
    spawn_blocking(move || {
        session_put_bytes("/pub/mobile/allowed".into(), vec![1], narrowed.clone()).unwrap();
        assert!(matches!(
            session_put_bytes("/pub/other/denied".into(), vec![2], narrowed),
            Err(PubkyCoreError::Server { status: 403, .. })
        ));
        assert_eq!(sign_out(saved)[0], "false");
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_pending_and_malformed_restore() {
    let lab = Lab::new().await;
    let db = counter().await;
    let mut invalid = start(&lab.relay());
    cancel_grant_auth_flow();
    invalid.client_key_secret.pop();
    assert!(matches!(
        restore_grant_auth_flow(invalid),
        Err(PubkyCoreError::Validation { .. })
    ));
    assert!(save_grant_auth_flow().is_err());
    let bad = "pubky-grant-credential-v1:invalid:invalid:invalid".to_owned();
    spawn_blocking(move || {
        assert!(matches!(
            session_exists("/pub/test".into(), bad.clone()),
            Err(PubkyCoreError::Validation { .. })
        ));
        assert_eq!(revalidate_session(bad)[0], "true");
    })
    .await
    .unwrap();
    assert_eq!(mints(&db).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn sdk_and_ffi_offline_restore() {
    let lab = Lab::new().await;
    let saved = lab.secret.clone();
    let sdk = lab.sdk.clone();
    // Warm the address cache, then drop the local homeserver.
    lab.session.storage().put("/pub/warm", "ok").await.unwrap();
    drop(lab);
    time::sleep(Duration::from_millis(250)).await;
    fn temporary(e: PubkyCoreError) {
        assert!(
            matches!(
                e,
                PubkyCoreError::Transport { .. }
                    | PubkyCoreError::CredentialRefresh { status: None }
                    | PubkyCoreError::Pkarr { .. }
            ),
            "unexpected category {:?}",
            std::mem::discriminant(&e)
        );
    }
    temporary(sdk.restore_session(&saved).await.unwrap_err().into());
    temporary(
        spawn_blocking(move || session_exists("/pub/warm".into(), saved))
            .await
            .unwrap()
            .unwrap_err(),
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_grant_rejected_locally() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use pubky_common::auth::{grant::GrantClaims, jws::GRANT_JWS_TYP};
    let lab = Lab::new().await;
    let db = counter().await;
    let owner = Keypair::random();
    let client = Keypair::random();
    let expired = GrantClaims {
        iss: owner.public_key(),
        client_id: ClientId::new("mobile.test").unwrap(),
        caps: vec![pubky::Capability::root()],
        cnf: client.public_key(),
        jti: GrantId::generate(),
        iat: 0,
        exp: 1,
    }
    .sign(&owner, GRANT_JWS_TYP);
    let saved = format!(
        "pubky-grant-credential-v1:{}:{}:{}",
        lab.net.homeserver_app().public_key().z32(),
        URL_SAFE_NO_PAD.encode(client.secret()),
        expired
    );
    assert!(matches!(
        lab.sdk.restore_session(&saved).await,
        Err(pubky::Error::Authentication(
            pubky::errors::AuthError::Validation(_)
        ))
    ));
    let error = spawn_blocking(move || session_exists("/pub/test".into(), saved))
        .await
        .unwrap()
        .unwrap_err();
    let PubkyCoreError::Authentication { expired, .. } = error else {
        panic!("expected authentication error")
    };
    println!("measure expired grant, binding Authentication.expired={expired}");
    assert_eq!(mints(&db).await, 0);
}
