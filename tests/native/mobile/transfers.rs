use super::*;
use futures_util::{stream, StreamExt};
use std::io::Write;
use tokio_util::io::ReaderStream;

const MIB: u64 = 1024 * 1024;
const FILE: &str = "/pub/mobile/file";

async fn file_put(s: &PubkySession, path: &std::path::Path) -> Result<(), PubkyCoreError> {
    let file = tokio::fs::File::open(path).await.unwrap();
    let body = reqwest::Body::wrap_stream(ReaderStream::with_capacity(file, 64 * 1024));
    s.storage().put(FILE, body).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn sdk_stream_after_rotation() {
    let lab = Lab::new().await;
    let db = counter().await;
    let mut failures = Vec::new();
    for size in [1, 8, 32, 100] {
        let file = tempfile::NamedTempFile::new().unwrap();
        file.as_file().set_len(size * MIB).unwrap();
        lab.rotate().await;
        let before = mints(&db).await;
        let result = file_put(&lab.session, file.path()).await;
        let exchanges = mints(&db).await - before;
        match result {
            Ok(()) => {
                assert_eq!(
                    lab.session
                        .storage()
                        .stats(FILE)
                        .await
                        .unwrap()
                        .unwrap()
                        .content_length,
                    Some(size * MIB)
                );
                assert_eq!(exchanges, 1);
                lab.session.storage().delete(FILE).await.unwrap();
            }
            Err(err) => {
                let reason = match err {
                    PubkyCoreError::Server { status: 401, .. } => "HTTP 401",
                    PubkyCoreError::Transport { .. } => "transport failure",
                    e => panic!("unexpected PUT error {e}"),
                };
                println!("measure stale stream {size} MiB {reason}, refreshes={exchanges}");
                // Never replay an ambiguous transport failure. Inspect through
                // a fresh handle independent of the attempted PUT.
                let current = lab.sdk.restore_session(&lab.secret).await.unwrap();
                assert!(!current.storage().exists(FILE).await.unwrap());
                failures.push(size);
            }
        }
    }
    assert!(
        failures.is_empty(),
        "no automatic recovery for {failures:?} MiB streams"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sdk_cancel_stream_keeps_previous_object() {
    let lab = Lab::new().await;
    let storage = lab.session.storage();
    storage.put(FILE, "before").await.unwrap();
    let (started, rx) = tokio::sync::oneshot::channel();
    let chunks = stream::once(async { Ok::<_, std::io::Error>(vec![42u8; 65536]) }).chain(
        stream::once(async move {
            let _ = started.send(());
            std::future::pending().await
        }),
    );
    let body = reqwest::Body::wrap_stream(chunks);
    let task = tokio::spawn(async move { storage.put(FILE, body).await });
    time::timeout(Duration::from_secs(5), rx)
        .await
        .unwrap()
        .unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let storage = lab.session.storage();
    assert_eq!(
        storage.get(FILE).await.unwrap().text().await.unwrap(),
        "before"
    );
    storage.put(FILE, "after").await.unwrap();
    assert_eq!(
        storage.get(FILE).await.unwrap().text().await.unwrap(),
        "after"
    );
}

// The testnet stores objects in memory. Keep the 100 MiB server allocation
// out of the client measurement by running the client in a child test process.
#[tokio::test(flavor = "multi_thread")]
async fn sdk_disk_upload_and_readback() {
    use std::process::{Command, Stdio};
    let lab = Lab::new().await;
    let bootstrap = lab
        .net
        .testnet
        .dht_bootstrap_nodes()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let secret = lab.secret.clone();
    spawn_blocking(move || {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "mobile_testnet::transfers::disk_client",
                "--ignored",
                "--nocapture",
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        serde_json::to_writer(child.stdin.take().unwrap(), &(bootstrap, secret)).unwrap();
        assert!(child.wait().unwrap().success());
    })
    .await
    .unwrap();
    let stats = lab
        .sdk
        .public_storage()
        .stats(lab.address(FILE))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stats.content_length, Some(100 * MIB));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "subprocess of sdk_disk_upload_and_readback"]
async fn disk_client() {
    let (bootstrap, secret): (Vec<String>, String) =
        serde_json::from_reader(std::io::stdin()).unwrap();
    assert!(!bootstrap.is_empty());
    assert!(bootstrap.iter().all(|addr| addr
        .parse::<std::net::SocketAddr>()
        .unwrap()
        .ip()
        .is_loopback()));
    let http = PubkyHttpClient::builder()
        .pkarr(|b| {
            b.no_default_network()
                .bootstrap(&bootstrap)
                .dht_report_policy(pubky::pkarr::dht::ReportPolicy::testnet())
        })
        .build()
        .unwrap();
    let session = Pubky::with_client(http)
        .restore_session(&secret)
        .await
        .unwrap();
    let mut file = tempfile::NamedTempFile::new().unwrap();
    let size = 100 * MIB;
    // A repeating sequence exposes truncation, ordering and content errors.
    let pattern: Vec<_> = (0..251u8).collect();
    let block = pattern.repeat(256);
    let mut left = size as usize;
    while left > 0 {
        let n = left.min(block.len());
        file.write_all(&block[..n]).unwrap();
        left -= n;
    }
    file.flush().unwrap();
    file_put(&session, file.path()).await.unwrap();
    let mut response = session.storage().get(FILE).await.unwrap();
    let mut offset = 0;
    while let Some(chunk) = response.chunk().await.unwrap() {
        let mut rest = chunk.as_ref();
        while !rest.is_empty() {
            let i = offset % block.len();
            let n = rest.len().min(block.len() - i);
            assert!(rest[..n] == block[i..i + n]);
            offset += n;
            rest = &rest[n..];
        }
    }
    assert_eq!(offset, size as usize);
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let kib: u64 = status
            .lines()
            .find(|line| line.starts_with("VmHWM:"))
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        println!("measure SDK client 100 MiB file and streamed readback peak RSS {kib} KiB");
        assert!(kib * 1024 < size, "peak RSS reached the entire file size");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn buffered_and_streamed_content_types() {
    let lab = Lab::new().await;
    for data in [
        include_bytes!("fixtures/red.jpg").as_slice(),
        include_bytes!("fixtures/red.png").as_slice(),
        include_bytes!("fixtures/red.mp4").as_slice(),
        include_bytes!("fixtures/blank.pdf").as_slice(),
    ] {
        let secret = lab.secret.clone();
        spawn_blocking(move || {
            session_put_bytes("/pub/mobile/buffered".into(), data.to_vec(), secret)
        })
        .await
        .unwrap()
        .unwrap();
        // FFI writes restore the grant. Use a fresh handle to compare
        // content types independently of the stale-stream recovery test.
        let current = lab.sdk.restore_session(&lab.secret).await.unwrap();
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(data).unwrap();
        file_put(&current, file.path()).await.unwrap();
        let read = current.storage();
        let streamed = read.get(FILE).await.unwrap();
        let buffered = read.get("/pub/mobile/buffered").await.unwrap();
        assert_eq!(
            buffered.headers()["content-type"],
            streamed.headers()["content-type"]
        );
        assert_eq!(streamed.bytes().await.unwrap().as_ref(), data);
        assert_eq!(buffered.bytes().await.unwrap().as_ref(), data);
    }
}

// A control for the SDK design discussion, not a proposed retry policy.
// Only a definite authentication rejection permits the single explicit retry.
#[tokio::test(flavor = "multi_thread")]
async fn confirmed_rejection_reopen_immutable_file() {
    let lab = Lab::new().await;
    let db = counter().await;
    let mut file = tempfile::NamedTempFile::new().unwrap();
    let data = include_bytes!("fixtures/red.png");
    file.write_all(data).unwrap();
    file.flush().unwrap();
    lab.rotate().await;
    let start = mints(&db).await;
    match file_put(&lab.session, file.path()).await {
        Err(PubkyCoreError::Server { status: 401, .. }) => {
            let current = lab.sdk.restore_session(&lab.secret).await.unwrap();
            assert!(!current.storage().exists(FILE).await.unwrap());
            file_put(&current, file.path()).await.unwrap();
            println!("measure confirmed 401 recovered with one manual restore and reopen");
        }
        Ok(()) => println!("measure SDK handled the request without caller intervention"),
        Err(e) => panic!("no replay on an ambiguous error {e}"),
    }
    assert_eq!(mints(&db).await - start, 1);
    let response = lab
        .sdk
        .public_storage()
        .get(lab.address(FILE))
        .await
        .unwrap();
    assert_eq!(response.bytes().await.unwrap().as_ref(), data);
}
