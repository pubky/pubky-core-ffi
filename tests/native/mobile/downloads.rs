//! Test-side consumer of the SDK response stream. This is the iOS read
//! policy plus an atomic file destination. The FFI has no limit parameter.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn bounded(
    mut response: reqwest::Response,
    limit: u64,
    output: &mut impl WriteSink,
) -> Result<u64, PubkyCoreError> {
    let too_large = || PubkyCoreError::Oversized {
        limit,
        details: "fixture".into(),
    };
    if response.content_length().is_some_and(|n| n > limit) {
        return Err(too_large());
    }
    let mut total = 0;
    while let Some(bytes) = response.chunk().await? {
        if bytes.len() as u64 > limit - total {
            return Err(too_large());
        }
        output.write_all(&bytes).unwrap();
        total += bytes.len() as u64;
    }
    Ok(total)
}
use std::io::Write as WriteSink;

#[tokio::test(flavor = "multi_thread")]
async fn public_and_authenticated_success_limits() {
    let lab = Lab::new().await;
    let db = counter().await;
    let path = "/pub/mobile/limit";
    for size in [1024, 1025] {
        let data = vec![5; size];
        lab.session.storage().put(path, data.clone()).await.unwrap();
        let before = mints(&db).await;
        for response in [
            lab.sdk
                .public_storage()
                .get(lab.address(path))
                .await
                .unwrap(),
            lab.session.storage().get(path).await.unwrap(),
        ] {
            let mut out = Vec::new();
            let result = bounded(response, 1024, &mut out).await;
            if size == 1024 {
                assert_eq!(result.unwrap(), 1024);
                assert_eq!(out, data);
            } else {
                assert!(matches!(
                    result,
                    Err(PubkyCoreError::Oversized { limit: 1024, .. })
                ));
                assert!(out.len() <= 1024);
            }
        }
        assert_eq!(before, mints(&db).await);
    }
    // The FFI's max_error_body_bytes=1024 is independent of success bodies.
    let address = lab.address(path);
    let secret = lab.secret.clone();
    spawn_blocking(move || {
        assert_eq!(public_get_bytes(address.clone()).unwrap().len(), 1025);
        assert_eq!(session_get_bytes(address, secret).unwrap().len(), 1025);
    })
    .await
    .unwrap();
}

// Local HTTP fixture controls framing independently of homeserver defaults.
async fn response(raw: &'static [u8]) -> (reqwest::Response, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut req = vec![];
        while !req.ends_with(b"\r\n\r\n") {
            assert!(req.len() < 8192);
            req.push(socket.read_u8().await.unwrap());
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n")
            .await
            .unwrap();
        socket.write_all(raw).await.unwrap();
        // Keep the connection open. For an incomplete body this only returns
        // once the reader drops its request on cancellation or overflow.
        let mut byte = [0];
        assert_eq!(socket.read(&mut byte).await.unwrap(), 0);
    });
    let r = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(url)
        .send()
        .await
        .unwrap();
    (r, server)
}

async fn save(response: reqwest::Response, dest: &std::path::Path) -> Result<(), PubkyCoreError> {
    let mut tmp = tempfile::NamedTempFile::new_in(dest.parent().unwrap()).unwrap();
    bounded(response, 4, &mut tmp).await?;
    tmp.persist(dest).unwrap();
    Ok(())
}

#[tokio::test]
async fn limit_exact_over_chunked_and_cancel_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("download");
    let deadline = Duration::from_secs(3);
    for raw in [
        b"Content-Length: 4\r\n\r\n1234".as_slice(),
        b"Transfer-Encoding: chunked\r\n\r\n2\r\n12\r\n2\r\n34\r\n0\r\n\r\n",
    ] {
        let (r, server) = response(raw).await;
        save(r, &dest).await.unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"1234");
        time::timeout(deadline, server).await.unwrap().unwrap();
    }
    for raw in [
        b"Content-Length: 5\r\n\r\n".as_slice(),
        b"Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n3\r\ncde\r\n",
    ] {
        let (r, server) = response(raw).await;
        let result = time::timeout(deadline, save(r, &dest)).await.unwrap();
        assert!(matches!(
            result,
            Err(PubkyCoreError::Oversized { limit: 4, .. })
        ));
        time::timeout(deadline, server).await.unwrap().unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"1234");
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }
    let (r, server) = response(b"Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n").await;
    assert!(time::timeout(Duration::from_millis(150), save(r, &dest))
        .await
        .is_err());
    time::timeout(deadline, server).await.unwrap().unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), b"1234");
    assert_eq!(dir.path().read_dir().unwrap().count(), 1);
}
