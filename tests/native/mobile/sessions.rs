use super::*;

async fn burst(session: &PubkySession, prefix: &str) {
    let results = futures_util::future::join_all((0..N).map(|i| async move {
        session
            .storage()
            .put(format!("/pub/mobile/{prefix}{i}"), vec![i as u8])
            .await
    }))
    .await;
    for result in results {
        result.unwrap();
    }
    assert_eq!(readback(session, prefix).await, N);
}

async fn readback(session: &PubkySession, prefix: &str) -> usize {
    let mut stored = 0;
    for i in 0..N {
        match session
            .storage()
            .get(format!("/pub/mobile/{prefix}{i}"))
            .await
            .map_err(PubkyCoreError::from)
        {
            Ok(resp) => {
                assert_eq!(resp.bytes().await.unwrap().as_ref(), [i as u8]);
                stored += 1;
            }
            Err(PubkyCoreError::Server { status: 404, .. }) => (),
            Err(e) => panic!("readback failed {e}"),
        }
    }
    stored
}

#[tokio::test(flavor = "multi_thread")]
async fn sdk_warm_and_rotated_bursts() {
    let lab = Lab::new().await;
    let db = counter().await;
    let start = mints(&db).await;
    burst(&lab.session, "warm").await;
    assert_eq!(mints(&db).await - start, 0);
    for round in 0..5 {
        lab.rotate().await;
        let start = mints(&db).await;
        burst(&lab.session, &format!("rotated{round}-")).await;
        assert_eq!(mints(&db).await - start, 1);
    }
    println!("measure warm=0 refreshes, 5 rotations x {N} PUTs, one refresh each");
}

#[tokio::test(flavor = "multi_thread")]
async fn ffi_serial_reuses_grant() {
    let lab = Lab::new().await;
    let db = counter().await;
    let secret = lab.secret.clone();
    spawn_blocking(move || {
        let path = "/pub/mobile/serial".to_string();
        session_put_bytes(path.clone(), vec![0, 255], secret.clone()).unwrap();
        assert_eq!(
            session_get_bytes(path.clone(), secret.clone()).unwrap(),
            [0, 255]
        );
        session_delete(path, secret).unwrap();
    })
    .await
    .unwrap();
    let count = mints(&db).await;
    println!("measure serial PUT/GET/DELETE exchanges={count}");
    assert!(count <= 1, "at most one initial restore");
}

#[tokio::test(flavor = "multi_thread")]
async fn ffi_parallel_reuses_grant() {
    let lab = Lab::new().await;
    let db = counter().await;
    let barrier = Arc::new(std::sync::Barrier::new(N));
    let tasks = (0..N)
        .map(|i| {
            let secret = lab.secret.clone();
            let barrier = barrier.clone();
            spawn_blocking(move || {
                barrier.wait();
                session_put_bytes(format!("/pub/mobile/burst{i}"), vec![i as u8], secret)
            })
        })
        .collect::<Vec<_>>();
    let mut successes = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(()) => successes += 1,
            Err(PubkyCoreError::Server { status, .. }) => println!("measure FFI PUT HTTP {status}"),
            Err(PubkyCoreError::CredentialRefresh { status }) => {
                println!("measure FFI PUT refresh {status:?}")
            }
            Err(e) => panic!("unexpected PUT error {e}"),
        }
    }
    let exchanges = mints(&db).await;
    let stored = readback(&lab.session, "burst").await;
    println!("measure FFI PUTs success={successes}/{N} stored={stored}/{N} exchanges={exchanges}");
    assert_eq!((successes, stored), (N, N));
    assert!(exchanges <= 1, "at most one initial restore");
}

// Stand-in for a downstream Rust migration module. It only receives the
// existing SDK handle. No second restore and no dependency on social schemas.
async fn downstream(s: &PubkySession, key: &str, data: &[u8]) -> pubky::Result<()> {
    s.storage().put(key, data.to_vec()).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn sdk_shared_consumer_rotation_and_account_change() {
    let lab = Lab::new().await;
    let db = counter().await;
    let consumer = lab.session.clone();
    lab.rotate().await;
    let start = mints(&db).await;
    let app = lab.session.storage();
    let (a, b) = tokio::join!(
        app.put("/pub/app", "app"),
        downstream(&consumer, "/pub/migration", b"data")
    );
    a.unwrap();
    b.unwrap();
    assert_eq!(mints(&db).await - start, 1);
    assert_eq!(
        app.get("/pub/migration")
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap()
            .as_ref(),
        b"data"
    );
    // A cancelled consumer leaves the application handle usable.
    let task = tokio::spawn({
        let held = consumer.clone();
        async move {
            held.storage()
                .put(
                    "/pub/stalled",
                    reqwest::Body::wrap_stream(futures_util::stream::pending::<
                        Result<Vec<u8>, std::io::Error>,
                    >()),
                )
                .await
        }
    });
    time::sleep(Duration::from_millis(100)).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(app.exists("/pub/app").await.unwrap());
    assert!(lab.session.clone().signout().await.is_ok());
    let other = lab.sdk.signer(Keypair::random());
    other
        .signup(&lab.net.homeserver_app().public_key(), None)
        .await
        .unwrap();
    let next = other
        .signin_blocking(ClientId::new("mobile.test").unwrap())
        .await
        .unwrap();
    assert_ne!(consumer.public_key(), next.public_key());
    rejected(
        downstream(&consumer, "/pub/late", b"old")
            .await
            .unwrap_err()
            .into(),
    );
    assert!(!next.storage().exists("/pub/late").await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn restart_signout_and_revocation() {
    let lab = Lab::new().await;
    let saved = lab.secret.clone();
    let restored = lab
        .net
        .sdk()
        .unwrap()
        .restore_session(&saved)
        .await
        .unwrap();
    assert_eq!(restored.public_key(), lab.session.public_key());
    restored.storage().put("/pub/restart", "ok").await.unwrap();
    let signout = saved.clone();
    assert_eq!(
        spawn_blocking(move || sign_out(signout)).await.unwrap()[0],
        "false"
    );
    rejected(lab.sdk.restore_session(&saved).await.unwrap_err().into());
    rejected(
        restored
            .storage()
            .put("/pub/restart", "late")
            .await
            .unwrap_err()
            .into(),
    );
    rejected(
        spawn_blocking(move || session_exists("/pub/restart".into(), saved))
            .await
            .unwrap()
            .unwrap_err(),
    );
    let retry = lab.secret.clone();
    assert_eq!(
        spawn_blocking(move || sign_out(retry)).await.unwrap()[0],
        "true"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sdk_signout_with_rotated_bearer() {
    let lab = Lab::new().await;
    lab.rotate().await;
    let db = counter().await;
    assert!(lab.session.clone().signout().await.is_ok());
    assert_eq!(mints(&db).await, 0);
    rejected(
        lab.sdk
            .restore_session(&lab.secret)
            .await
            .unwrap_err()
            .into(),
    );
}

// #56: compare an overlapping Rust consumer and a binding call with the
// all-Rust control. Reading a private path requires a valid bearer.
#[tokio::test(flavor = "multi_thread")]
async fn ffi_and_rust_consumer_share_refresh() {
    let lab = Lab::new().await;
    let db = counter().await;
    let consumer = lab.session.clone();
    let secret = lab.secret.clone();
    let write = spawn_blocking(move || {
        session_put_bytes("/priv/mobile/app".into(), b"app".to_vec(), secret)
    });
    let migration = downstream(&consumer, "/priv/mobile/migration", b"fixture");
    let (a, b) = tokio::join!(write, migration);
    a.unwrap().unwrap();
    b.unwrap();
    for (path, expected) in [
        ("/priv/mobile/app", "app"),
        ("/priv/mobile/migration", "fixture"),
    ] {
        assert_eq!(
            consumer
                .storage()
                .get(path)
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            expected
        );
    }
    let exchanges = mints(&db).await;
    println!(
        "measure FFI and Rust consumer exchanges including authenticated readback={exchanges}"
    );
    assert_eq!(
        exchanges, 0,
        "ordinary storage must share the live migration session"
    );
}

// Sustained version of the iOS rotation probe. Pace the writers and respect
// the server's four-upload cap. force_refresh is used only to drive the test.
#[tokio::test(flavor = "multi_thread")]
async fn sdk_rotation_soak() {
    let lab = Lab::new().await;
    let db = counter().await;
    let end = time::Instant::now() + Duration::from_secs(60);
    let writers = futures_util::future::join_all((0..N).map(|id| {
        let storage = lab.session.storage();
        async move {
            let mut ok = 0;
            let mut refused = 0;
            let path = format!("/pub/mobile/soak{id}");
            while time::Instant::now() < end {
                match storage
                    .put(path.clone(), format!("write-{ok}"))
                    .await
                    .map_err(PubkyCoreError::from)
                {
                    Ok(_) => ok += 1,
                    Err(PubkyCoreError::Server { status: 401, .. }) => refused += 1,
                    Err(e) => panic!("unexpected write error {e}"),
                }
                time::sleep(Duration::from_millis(50)).await;
            }
            assert!(ok > 0);
            let final_value = storage.get(path).await.unwrap().text().await.unwrap();
            assert_eq!(final_value, format!("write-{}", ok - 1));
            (ok, refused)
        }
    }));
    let rotate = async {
        let mut count = 0;
        while time::Instant::now() < end {
            time::sleep(Duration::from_millis(200)).await;
            lab.session
                .as_grant()
                .unwrap()
                .force_refresh()
                .await
                .unwrap();
            count += 1;
        }
        count
    };
    let restore = async {
        let mut count = 0;
        while time::Instant::now() < end {
            time::sleep(Duration::from_secs(2)).await;
            lab.rotate().await;
            count += 1;
        }
        count
    };
    let (results, rotations, imports) = tokio::join!(writers, rotate, restore);
    let ok = results.iter().map(|r| r.0).sum::<usize>();
    let refused = results.iter().map(|r| r.1).sum::<usize>();
    let exchanges = mints(&db).await;
    println!("measure 60 s writes={ok} refused={refused} rotations={rotations} imports={imports} total exchanges={exchanges}");
    assert_eq!(
        refused, 0,
        "overlapping rotation surfaced a 401 to the caller"
    );
}

// Both implementations expose these legacy public-path calls. Measure the same
// operations separately from session_put_bytes, whose restore path can differ.
#[tokio::test(flavor = "multi_thread")]
async fn with_session_serial_reuses_grant() {
    let lab = Lab::new().await;
    let db = counter().await;
    let path = "/pub/mobile/legacy";
    let address = lab.address(path);
    let saved = lab.secret.clone();
    spawn_blocking(move || {
        for value in ["first", "second"] {
            assert_eq!(
                put_with_session(address.clone(), value.into(), saved.clone())[0],
                "false"
            );
        }
        assert_eq!(delete_with_session(address, saved)[0], "false");
    })
    .await
    .unwrap();
    let exchanges = mints(&db).await;
    println!("measure with_session PUT/PUT/DELETE exchanges={exchanges}");
    assert!(!lab
        .sdk
        .public_storage()
        .exists(lab.address(path))
        .await
        .unwrap());
    assert!(exchanges <= 1, "at most one initial restore");
}

#[tokio::test(flavor = "multi_thread")]
async fn with_session_parallel_reuses_grant() {
    let lab = Lab::new().await;
    let db = counter().await;
    let barrier = Arc::new(std::sync::Barrier::new(N));
    let tasks = (0..N)
        .map(|i| {
            let address = lab.address(&format!("/pub/mobile/text{i}"));
            let saved = lab.secret.clone();
            let barrier = barrier.clone();
            spawn_blocking(move || {
                barrier.wait();
                put_with_session(address, i.to_string(), saved)[0] == "false"
            })
        })
        .collect::<Vec<_>>();
    let mut ok = 0;
    for task in tasks {
        ok += usize::from(task.await.unwrap());
    }
    let exchanges = mints(&db).await;
    println!("measure with_session parallel successes={ok}/{N} exchanges={exchanges}");
    for i in 0..N {
        let addr = lab.address(&format!("/pub/mobile/text{i}"));
        assert_eq!(
            lab.sdk
                .public_storage()
                .get(addr)
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
            i.to_string()
        );
    }
    assert_eq!(ok, N);
    assert!(exchanges <= 1, "at most one initial restore");
}

// The existing rejection helper tolerates several auth failures. Pin exactly
// what SDK 0.20 surfaces on the automatic refresh of a revoked grant.
#[tokio::test(flavor = "multi_thread")]
async fn revoked_grant_surfaces_refresh_status() {
    let lab = Lab::new().await;
    let client = lab.net.sdk().unwrap();
    let session = client.restore_session(&lab.secret).await.unwrap();
    let storage = session.storage();
    let path = "/priv/mobile/refresh";
    storage.put(path, "fixture").await.unwrap();
    assert!(lab.session.clone().signout().await.is_ok());
    let Err(err) = storage.get(path).await else {
        panic!("revocation must be enforced");
    };
    match PubkyCoreError::from(err) {
        PubkyCoreError::CredentialRefresh {
            status: Some(status),
        } => {
            println!("measure revoked credential refresh status={status}");
            assert!(matches!(status, 401 | 403 | 404));
        }
        PubkyCoreError::Server { status, .. } => {
            panic!("storage status {status} lost the refresh context")
        }
        _ => panic!("expected an explicit refresh rejection"),
    }
}

#[test]
fn refresh_404_is_distinct_from_missing_file() {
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
    assert!(matches!(
        PubkyCoreError::from(refresh),
        PubkyCoreError::CredentialRefresh { status: Some(404) }
    ));
    assert!(matches!(
        PubkyCoreError::from(missing),
        PubkyCoreError::Server { status: 404, .. }
    ));
}
