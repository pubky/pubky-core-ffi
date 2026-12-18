// Compiled into a temporary copy of the isolated test runner. Each native
// process uses a separate, unmodified cdylib built from the shipping lockfile.
use super::*;
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::process::Command;

// The production testnet API fixes the bootstrap and relay ports. Reserve both
// on loopback or fail. Only serve the two signed records from this testnet.
async fn relay(lab: &Lab) {
    let listener = TcpListener::bind("127.0.0.1:15411")
        .await
        .expect("testnet TCP port busy");
    let http = lab.net.client().unwrap();
    let mut records = Vec::new();
    for key in [
        lab.session.public_key().clone(),
        lab.net.homeserver_app().public_key().clone(),
    ] {
        let packet = http
            .pkarr()
            .resolve(&key, ResolvePolicy::CacheFirst)
            .await
            .unwrap();
        records.push((format!("GET /{}", key.z32()), packet.to_relay_payload()));
    }
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let records = records.clone();
            tokio::spawn(async move {
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") && header.len() < 8192 {
                    let Ok(b) = stream.read_u8().await else {
                        return;
                    };
                    header.push(b);
                }
                let Some((_, body)) = records.iter().find(|(prefix, _)| {
                    header.starts_with(prefix.as_bytes())
                        && matches!(header.get(prefix.len()), Some(b' ' | b'?'))
                }) else {
                    return;
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/pkarr.org/relays#payload\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                if stream.write_all(response.as_bytes()).await.is_ok() {
                    let _ = stream.write_all(body).await;
                }
            });
        }
    });
}

fn peak(pid: u32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find(|s| s.starts_with("VmHWM:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn driver(language: &str) -> Command {
    let dir = std::env::var("NATIVE_OUT").unwrap();
    let mut command = if language == "swift" {
        Command::new(format!("{dir}/swift-driver"))
    } else {
        let mut java = Command::new("java");
        let lib = std::env::var("NATIVE_LIB").unwrap();
        let jar = std::env::var("JNA_JAR").unwrap();
        let coroutines = std::env::var("COROUTINES_JAR").unwrap();
        java.args([
            "-Xmx768m",
            &format!("-Duniffi.component.pubkycore.libraryOverride={lib}"),
            "-cp",
            &format!("{dir}/driver.jar:{jar}:{coroutines}"),
            "ConsumerKt",
        ]);
        java
    };
    command
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .env_remove("TEST_PUBKY_CONNECTION_STRING");
    command
}

async fn run(language: &str, mode: &str) {
    let _udp = UdpSocket::bind("127.0.0.1:6881")
        .await
        .expect("testnet UDP port busy");
    let lab = Lab::new().await;
    relay(&lab).await;
    let db = counter().await;
    // In the auth case, replay only the serialized pending record, with the
    // old process gone. Neither the fixture nor the driver writes it to disk.
    let initial = if mode == "auth" {
        let mut start = driver(language).arg("prepare").spawn().unwrap();
        start
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{}\n\n", lab.relay()).as_bytes())
            .await
            .unwrap();
        let out = start.wait_with_output().await.unwrap();
        assert!(out.status.success(), "pending save failed");
        std::str::from_utf8(&out.stdout)
            .ok()
            .and_then(|s| s.strip_suffix("\ndone\n"))
            .expect("missing pending flow")
            .to_owned()
    } else {
        lab.secret.clone()
    };
    let mut child = driver(language).arg(mode).spawn().unwrap();
    let pid = child.id().unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    // Only anonymous pipes carry disposable signer links and session data.
    input
        .write_all(format!("{}\n{}\n", lab.relay(), initial).as_bytes())
        .await
        .unwrap();
    let mut saved = None;
    let mut ok = false;
    let mut last = 0;
    let mut reuse = true;
    while let Some(line) = lines.next_line().await.unwrap() {
        if let Some(url) = line.strip_prefix("approve ") {
            lab.signer
                .approve_auth(url)
                .await
                .expect("fixture approval failed");
        } else if let Some(value) = line.strip_prefix("saved ") {
            assert!(mode == "auth" && saved.is_none() && !value.is_empty());
            saved = Some(value.to_owned());
        } else if line == "serial" || line == "parallel" {
            let count = mints(&db).await;
            println!("measure {language} {line} exchanges={}", count - last);
            reuse &= if line == "serial" {
                count == 1
            } else {
                count == last
            };
            last = count;
        } else if matches!(line.as_str(), "baseline" | "uploaded" | "downloaded") {
            if let Some(kib) = peak(pid) {
                println!("measure {language} {mode} MiB {line} client peak KiB={kib}");
            }
        } else if line == "done" {
            ok = true;
            break;
        } else {
            panic!("unexpected driver message");
        }
        input.write_all(b"ok\n").await.unwrap();
    }
    drop(input);
    let status = child.wait().await.unwrap();
    assert!(
        ok && status.success(),
        "{language} {mode} driver failed with {status}"
    );
    if mode == "auth" {
        // The first process has exited. No native state can survive here.
        let saved = saved.expect("missing approved session");
        let mut next = driver(language).arg("restore").spawn().unwrap();
        next.stdin
            .take()
            .unwrap()
            .write_all(format!("{}\n{saved}\n", lab.relay()).as_bytes())
            .await
            .unwrap();
        let out = next.wait_with_output().await.unwrap();
        assert!(
            out.status.success() && out.stdout == b"done\n",
            "cold restore failed"
        );
        let err = lab
            .sdk
            .restore_session(&saved)
            .await
            .err()
            .expect("signed-out grant still valid");
        rejected(err.into());
    }
    assert!(reuse, "operations required more than one initial restore");
}

macro_rules! case {
    ($name:ident, $lang:literal, $mode:literal) => {
        #[tokio::test(flavor = "multi_thread")]
        async fn $name() {
            run($lang, $mode).await;
        }
    };
}
case!(swift_storage, "swift", "storage");
case!(swift_auth, "swift", "auth");
case!(swift_cancel, "swift", "cancel");
case!(swift_20, "swift", "20");
case!(swift_100, "swift", "100");
case!(kotlin_storage, "kotlin", "storage");
case!(kotlin_auth, "kotlin", "auth");
case!(kotlin_cancel, "kotlin", "cancel");
case!(kotlin_20, "kotlin", "20");
case!(kotlin_100, "kotlin", "100");
case!(swift_errors, "swift", "errors");
case!(swift_callbacks, "swift", "callbacks");
case!(kotlin_errors, "kotlin", "errors");
case!(kotlin_callbacks, "kotlin", "callbacks");
