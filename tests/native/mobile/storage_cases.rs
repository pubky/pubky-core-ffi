use super::*;

#[tokio::test(flavor = "multi_thread")]
async fn binary_public_private_owner_stats_and_delete() {
    let lab = Lab::new().await;
    let secret = lab.secret.clone();
    let address = lab.address("/pub/mobile/blob");
    let wrong = format!(
        "pubky://{}/pub/mobile/blob",
        Keypair::random().public_key().z32()
    );
    let private = lab.address("/priv/mobile/blob");
    spawn_blocking(move || {
        let bytes = vec![0xff, 0xfe, 0, 1];
        session_put_bytes(address.clone(), bytes.clone(), secret.clone()).unwrap();
        assert_eq!(public_get_bytes(address.clone()).unwrap(), bytes);
        assert!(public_exists(address.clone()).unwrap());
        let meta = public_stats(address.clone()).unwrap().unwrap();
        assert_eq!(meta.content_length, Some(4));
        let owned = session_stats(address.clone(), secret.clone())
            .unwrap()
            .unwrap();
        assert_eq!(meta.content_type, owned.content_type);
        assert!(matches!(
            session_get_bytes(wrong, secret.clone()),
            Err(PubkyCoreError::Validation { .. })
        ));
        let text = "héllo 🚀".as_bytes().to_vec();
        session_put_bytes(private.clone(), text.clone(), secret.clone()).unwrap();
        assert_eq!(
            session_get_bytes(private.clone(), secret.clone()).unwrap(),
            text
        );
        assert!(matches!(
            public_get_bytes(private),
            Err(PubkyCoreError::Server {
                status: 401 | 403 | 404,
                ..
            } | PubkyCoreError::Validation { .. })
        ));
        session_delete(address.clone(), secret.clone()).unwrap();
        assert!(!session_exists(address.clone(), secret.clone()).unwrap());
        assert!(public_stats(address.clone()).unwrap().is_none());
        assert!(matches!(
            public_get_bytes(address.clone()),
            Err(PubkyCoreError::Server {
                status: 404 | 410,
                ..
            })
        ));
        assert!(matches!(
            session_get_bytes(address, secret),
            Err(PubkyCoreError::Server {
                status: 404 | 410,
                ..
            })
        ));
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn list_cursor_reverse_and_shallow() {
    let lab = Lab::new().await;
    let dir = lab.address("/pub/page/");
    let secret = lab.secret.clone();
    for suffix in ["b", "nested/c", "a"] {
        lab.session
            .storage()
            .put(format!("/pub/page/{suffix}"), "x")
            .await
            .unwrap();
    }
    spawn_blocking(move || {
        for auth in [false, true] {
            let list = |options| {
                if auth {
                    session_list(dir.clone(), secret.clone(), options).unwrap()
                } else {
                    public_list(dir.clone(), options).unwrap()
                }
            };
            for reverse in [false, true] {
                let mut options = StorageListOptions {
                    limit: Some(2),
                    reverse,
                    ..Default::default()
                };
                let mut entries = vec![];
                for count in [2, 1, 0] {
                    let page = list(options.clone());
                    assert_eq!(page.entries.len(), count);
                    assert_eq!(page.next_cursor.as_ref(), page.entries.last());
                    entries.extend(page.entries);
                    options.cursor = page.next_cursor;
                }
                let mut expected = ["a", "b", "nested/c"].map(|suffix| format!("{dir}{suffix}"));
                if reverse {
                    expected.reverse();
                }
                assert_eq!(entries, expected);
            }
            let shallow = list(StorageListOptions {
                shallow: true,
                ..Default::default()
            });
            assert_eq!(
                shallow.entries,
                ["a", "b", "nested/"].map(|suffix| format!("{dir}{suffix}"))
            );
        }
    })
    .await
    .unwrap();
}

struct Events(tokio::sync::mpsc::UnboundedSender<Result<PubkyStorageEvent, PubkyCoreError>>);
impl PubkyEventStreamListener for Events {
    fn on_event(&self, e: PubkyStorageEvent) {
        let _ = self.0.send(Ok(e));
    }
    fn on_error(&self, e: PubkyCoreError) {
        let _ = self.0.send(Err(e));
    }
    fn on_complete(&self) {}
}

#[tokio::test(flavor = "multi_thread")]
async fn private_event_stream_cancel() {
    let lab = Lab::new().await;
    let path = "/priv/mobile/events/one";
    lab.session.storage().put(path, "fixture").await.unwrap();
    let config = EventStreamConfig {
        users: vec![EventStreamUser {
            public_key: lab.session.public_key().z32(),
            cursor: None,
        }],
        paths: vec!["/priv/mobile/events/".into()],
        live: true,
        session_secret: Some(lab.secret.clone()),
        ..Default::default()
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let id = spawn_blocking(move || start_event_stream(config, Box::new(Events(tx))))
        .await
        .unwrap()
        .unwrap();
    let event = time::timeout(Duration::from_secs(8), rx.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(event.event_type, "PUT");
    assert_eq!(event.resource, lab.address(path));
    assert!(stop_event_stream(id.clone()));
    assert!(!stop_event_stream(id));
    assert!(time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .is_none());
    assert_eq!(stop_all_event_streams(), 0);
}
