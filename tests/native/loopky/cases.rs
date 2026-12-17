// Compiled only by compare.sh against the pinned fork.
use super::*;

fn json_result(result: Vec<String>) -> serde_json::Value {
    assert_eq!(result[0], "false");
    serde_json::from_str(&result[1]).expect("JSON response")
}

fn flow(lab: &Lab) -> (String, String) {
    let v = json_result(start_grant_auth_flow_handle(
        "/pub/mobile/:rw".into(),
        "mobile.test".into(),
        Some(lab.relay()),
    ));
    (
        v["flow_id"].as_str().unwrap().into(),
        v["authorization_url"].as_str().unwrap().into(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn handles_cancel_active_wait_and_preserve_second_flow() {
    let lab = Lab::new().await;
    let (a, first) = flow(&lab);
    let (b, second) = flow(&lab);
    assert!(a != b);
    let id = a.clone();
    let wait = spawn_blocking(move || await_grant_auth_flow_handle(id, 15));
    // Observe the wait owning A before issuing cancel. Never take the flow
    // out of its slot from the test.
    time::timeout(Duration::from_secs(3), async {
        while !auth_flow_handles::waiting_for_test(&a) {
            time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    let id = b.clone();
    let pending = spawn_blocking(move || await_grant_auth_flow_handle(id, 1))
        .await
        .unwrap();
    assert_eq!(json_result(pending)["status"], "pending");
    assert_eq!(cancel_grant_auth_flow_handle(a.clone())[0], "false");
    let result = time::timeout(Duration::from_secs(3), wait)
        .await
        .unwrap()
        .unwrap();
    assert!(result[0] == "true" && result[1].contains("cancelled"));
    lab.signer.approve_auth(&first).await.unwrap();
    lab.signer.approve_auth(&second).await.unwrap();
    spawn_blocking(move || {
        assert_eq!(poll_grant_auth_flow_handle(a)[0], "true");
        assert_eq!(
            json_result(await_grant_auth_flow_handle(b.clone(), 10))["status"],
            "approved"
        );
        assert_eq!(poll_grant_auth_flow_handle(b)[0], "true");
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn public_and_session_body_limit() {
    let lab = Lab::new().await;
    assert_eq!(body_limit::configure_max_body_bytes(0), 50 * 1024 * 1024);
    assert_eq!(body_limit::configure_max_body_bytes(1024), 1024);
    for size in [1024, 1025] {
        let path = "/pub/mobile/cap";
        lab.session
            .storage()
            .put(path, vec![7; size])
            .await
            .unwrap();
        let addr = lab.address(path);
        let saved = lab.secret.clone();
        spawn_blocking(move || {
            for result in [
                public_get_bytes(addr.clone()),
                session_get_bytes(addr, saved),
            ] {
                if size == 1024 {
                    assert_eq!(result.unwrap(), vec![7; size]);
                } else {
                    assert!(matches!(result, Err(PubkyCoreError::Validation { details })
                        if details.contains("1024-byte limit")));
                }
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn binary_cache_survives_rotation() {
    let lab = Lab::new().await;
    let db = counter().await;
    for round in 0..2 {
        if round == 1 {
            lab.rotate().await;
        }
        let start = mints(&db).await;
        let barrier = Arc::new(std::sync::Barrier::new(N));
        let writes = (0..N)
            .map(|i| {
                let addr = lab.address(&format!("/pub/mobile/binary{round}-{i}"));
                let saved = lab.secret.clone();
                let barrier = barrier.clone();
                spawn_blocking(move || {
                    barrier.wait();
                    put_bytes_with_session(addr, vec![255, i as u8], saved)[0] == "false"
                })
            })
            .collect::<Vec<_>>();
        for write in writes {
            assert!(write.await.unwrap());
        }
        let count = mints(&db).await - start;
        println!("measure cached binary round={round} exchanges={count}");
        assert_eq!(count, 1);
        for i in 0..N {
            let addr = lab.address(&format!("/pub/mobile/binary{round}-{i}"));
            let data = lab
                .sdk
                .public_storage()
                .get(addr)
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap();
            assert_eq!(data.as_ref(), [255, i as u8]);
        }
    }
}

// The observer lists grants independently, without using the cache under test.
// A successful response alone must never make this assertion pass.
async fn confirmed(observer: &GrantManager, reported_success: bool) -> bool {
    reported_success
        && !observer
            .list()
            .await
            .unwrap()
            .iter()
            .any(|g| g.client_id == "mobile.test")
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_confirmed_independently() {
    let lab = Lab::new().await;
    let watcher = lab
        .signer
        .signin_blocking(ClientId::new("mobile.observer").unwrap())
        .await
        .unwrap();
    let observer = GrantManager::new(&watcher);
    // Negative control for Loopky #676. Model a success reply with no
    // corresponding state change. This does not induce a discovery outage.
    assert!(!confirmed(&observer, true).await);
    let saved = lab.secret.clone();
    let result = spawn_blocking(move || revoke_own_grant(saved))
        .await
        .unwrap();
    assert!(confirmed(&observer, result[0] == "false").await);
    let independent = lab.net.sdk().unwrap();
    rejected(
        independent
            .restore_session(&lab.secret)
            .await
            .unwrap_err()
            .into(),
    );
    assert!(watcher.signout().await.is_ok());
}

#[test]
fn refresh_404_rejection_marker() {
    use pubky::{errors::RequestError, CredentialRefreshError, StatusCode};
    let status = StatusCode::NOT_FOUND;
    let refresh = pubky::Error::CredentialRefresh(CredentialRefreshError::Request {
        status: Some(status),
    });
    let missing = pubky::Error::Request(RequestError::Server {
        status,
        message: "missing fixture".into(),
        retry_after: None,
    });
    let marked = |e| {
        session_cache::SessionOpError::Op(e)
            .into_message("Fixture")
            .starts_with("Session rejected")
    };
    assert!(marked(refresh));
    assert!(!marked(missing));
}

// Can an app combine the fork's cached public write API with its typed read?
#[tokio::test(flavor = "multi_thread")]
async fn cached_write_and_typed_read_share_session() {
    let lab = Lab::new().await;
    let db = counter().await;
    let address = lab.address("/pub/mobile/mixed");
    let saved = lab.secret.clone();
    spawn_blocking(move || {
        assert_eq!(
            put_bytes_with_session(address.clone(), vec![255], saved.clone())[0],
            "false"
        );
        assert_eq!(
            session_get_bytes(address.clone(), saved.clone()).unwrap(),
            [255]
        );
        assert_eq!(delete_with_session(address, saved)[0], "false");
    })
    .await
    .unwrap();
    let exchanges = mints(&db).await;
    println!("measure cached write, typed read, cached delete exchanges={exchanges}");
    assert!(
        exchanges <= 1,
        "typed reads should share the cached writer's session"
    );
}
