use super::*;
use crate::dispatch_signer::{dispatch_review_request, DispatchEnrollmentReview};
use pubky::Keypair;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::records::{app_record_path, AppRequest, AppRequestBody, AuthRequest};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};

fn accept(listener: &TcpListener) -> TcpStream {
    let timeout = Duration::from_secs(5);
    let deadline = std::time::Instant::now() + timeout;
    listener.set_nonblocking(true).unwrap();
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(Some(timeout)).unwrap();
                socket.set_write_timeout(Some(timeout)).unwrap();
                return socket;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "waiting for inbox request"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(error) => panic!("inbox accept: {error}"),
        }
    }
}

const SECRET: [u8; 32] = [5; 32];

fn grant(relay: &str) -> (String, Vec<u8>) {
    let keys = AppKeys::generate().unwrap();
    let client = Keypair::random().public_key();
    let auth = AuthRequest {
        client_id: "wallet.example".into(),
        client_key: client.to_bytes(),
        caps: format!("{}:rw", app_record_path(&keys.app_id_bytes())),
        secret: SECRET,
    };
    let body = AppRequestBody::new(
        &keys,
        vec!["paykit_pay".into(), "paykit_contacts".into()],
        &auth,
    );
    let request = AppRequest::sign(&keys, body).unwrap();
    let link = format!(
        "pubkyauth://signin_grant?caps={}&relay={relay}&secret={}&cid={}&cpk={}&x-success=wallet%3A%2F%2Fdone%3Fid%3D42",
        auth.caps, URL_SAFE_NO_PAD.encode(SECRET), auth.client_id, client.z32(),
    );
    (link, serde_json::to_vec(request.signed()).unwrap())
}

#[test]
fn signer_reviews_the_existing_grant_and_exact_signed_request() {
    let (original, signed) = grant("https://relay.example/inbox/");
    let origin = "https://dispatch.example";
    let link = dispatch_auth_url(original.clone(), signed.clone(), Some(origin.into())).unwrap();
    assert!(link.starts_with(&format!("{original}&")));
    let parsed = Url::parse(&link).unwrap();
    let (_, encoded) = parsed
        .query_pairs()
        .find(|(name, _)| name == REQUEST_PARAM)
        .unwrap();
    assert_eq!(URL_SAFE_NO_PAD.decode(encoded.as_bytes()).unwrap(), signed);
    let identity = Keypair::random().public_key().z32();
    let review = dispatch_review_request(link, identity, String::new(), String::new()).unwrap();
    let review: DispatchEnrollmentReview = serde_json::from_str(&review).unwrap();
    assert_eq!(review.client_id, "wallet.example");
    assert_eq!(review.dispatch_origin, origin);
}

#[test]
fn refuses_a_changed_or_ambiguous_grant() {
    let (original, signed) = grant("https://relay.example/inbox/");
    for invalid in [
        original.replace("signin_grant", "signup_grant"),
        original.replace("/inbox/", "/link"),
        original.replace("/inbox/", "/prefix/link/"),
        original.replace("/inbox/", "/"),
        original.replace("/inbox/", "/inbox/other"),
        original.replace("secret=", "epk="),
        original.replace("wallet.example", "another.example"),
        format!("{original}&%63id=another.example"),
        format!("{original}&%78-pubky-dispatch-origin=https://dispatch.example"),
        dispatch_auth_url(original.clone(), signed.clone(), None).unwrap(),
    ] {
        assert!(dispatch_auth_url(invalid, signed.clone(), None).is_err());
    }
    assert!(dispatch_auth_url(original.clone(), vec![], None).is_err());
    assert!(dispatch_auth_url(
        original,
        signed,
        Some("https://dispatch.example/path".into())
    )
    .is_err());
}

#[test]
fn reads_retry_without_deleting_until_acknowledged() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (original, signed) = grant(&format!("http://{}/inbox/", listener.local_addr().unwrap()));
    let link = dispatch_auth_url(original, signed, None).unwrap();
    let claim = [b"approval".as_slice(), &[1; 64]].concat();
    let body = pubky_common::crypto::encrypt(&claim, &SECRET);
    let path = EnrollmentRequest::parse(&link)
        .unwrap()
        .claim_channel()
        .unwrap()
        .to_url();
    let server = std::thread::spawn(move || {
        for (method, suffix, status, data) in [
            ("GET", "", 408, &[][..]),
            ("GET", "", 503, b"retry"),
            ("GET", "", 200, b""),
            ("GET", "", 200, b"invalid"),
            ("GET", "", 200, body.as_slice()),
            ("GET", "", 200, body.as_slice()),
            ("GET", "/ack", 200, b"false"),
            ("GET", "", 200, body.as_slice()),
            ("DELETE", "", 503, b"private body"),
            ("GET", "/ack", 200, b"false"),
            ("GET", "", 200, body.as_slice()),
            ("DELETE", "", 200, b""),
            ("GET", "/ack", 404, b""),
        ] {
            let mut stream = accept(&listener);
            let mut lines = BufReader::new(&stream).lines();
            assert_eq!(
                lines.next().unwrap().unwrap(),
                format!("{method} {}{suffix} HTTP/1.1", path.path())
            );
            while !lines.next().unwrap().unwrap().is_empty() {}
            write!(
                stream,
                "HTTP/1.1 {status} Test\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                data.len()
            )
            .unwrap();
            stream.write_all(data).unwrap();
        }
    });
    let read = || dispatch_await_approval(link.clone(), 5);
    assert!(dispatch_await_approval(link.clone(), 0).is_err());
    assert!(read().unwrap().is_none());
    assert!(read().unwrap().is_none());
    assert!(read().is_err());
    assert!(read().is_err());
    assert_eq!(read().unwrap().unwrap(), claim);
    assert_eq!(read().unwrap().unwrap(), claim);
    let error = dispatch_ack_approval(link.clone()).unwrap_err();
    assert!(matches!(error, PubkyCoreError::Server { status: 503, .. }));
    assert!(!error.to_string().contains("private body"));
    dispatch_ack_approval(link.clone()).unwrap();
    dispatch_ack_approval(link).unwrap();
    server.join().unwrap();
}

#[test]
fn a_large_claim_posts_the_index_last_and_reads_without_acknowledging() {
    use std::{collections::HashMap, io::Read};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (url, signed) = grant(&format!("http://{}/inbox/", listener.local_addr().unwrap()));
    let link = dispatch_auth_url(url, signed, None).unwrap();
    let request = EnrollmentRequest::parse(&link).unwrap();
    let root = request.claim_channel().unwrap().to_url();
    let server = std::thread::spawn(move || {
        let mut posts = HashMap::<String, Vec<u8>>::new();
        // Two pieces, then the index. Read twice. Substitute a different piece on the retry.
        for step in 0..9 {
            let mut socket = accept(&listener);
            let mut input = BufReader::new(&socket);
            let mut line = String::new();
            input.read_line(&mut line).unwrap();
            let mut fields = line.split_whitespace();
            let method = fields.next().unwrap();
            let path = fields.next().unwrap();
            let mut length = 0;
            for header in input.by_ref().lines() {
                let header = header.unwrap();
                if header.is_empty() {
                    break;
                }
                if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length: ") {
                    length = value.parse().unwrap();
                }
            }
            let mut reply = Vec::new();
            if step < 3 {
                assert_eq!(method, "POST");
                assert_eq!(path == root.path(), step == 2);
                assert!(length <= 2048);
                let mut data = vec![0; length];
                input.read_exact(&mut data).unwrap();
                assert!(posts.insert(path.to_owned(), data).is_none());
            } else {
                assert_eq!(method, "GET");
                reply = posts[path].clone();
                if step == 8 {
                    reply[0] ^= 1;
                }
            }
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                reply.len()
            )
            .unwrap();
            socket.write_all(&reply).unwrap();
        }
    });
    let claim = vec![1; 3267 - 40];
    let sealed = crate::dispatch_signer::seal_claim(&claim, &SECRET).unwrap();
    let mut attempted = 0;
    TOKIO_RUNTIME
        .block_on(request.post_sealed(&get_pubky_http_client(), &sealed, &mut attempted))
        .unwrap();
    assert_eq!(attempted, 2);
    assert_eq!(
        dispatch_await_approval(link.clone(), 5).unwrap(),
        Some(claim)
    );
    let error = dispatch_await_approval(link, 5).unwrap_err();
    assert!(error
        .to_string()
        .contains("mismatched Dispatch approval parts"));
    server.join().unwrap();
}

#[test]
fn inbox_read_limits_and_retry_delays() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (url, signed) = grant(&format!("http://{}/inbox/", listener.local_addr().unwrap()));
    let link = dispatch_auth_url(url, signed, None).unwrap();
    let server = std::thread::spawn(move || {
        for (status, headers, bytes) in [
            (200, "", 0),
            (200, "", 39),
            (429, "Retry-After: 7\r\n", 0),
            (503, "Retry-After: 9\r\n", 0),
            (503, "Retry-After: 2\r\nRetry-After: 3\r\n", 0),
        ] {
            let mut stream = accept(&listener);
            for line in BufReader::new(&stream).lines() {
                if line.unwrap().is_empty() {
                    break;
                }
            }
            write!(stream, "HTTP/1.1 {status} Test\r\n{headers}Content-Length: {bytes}\r\nConnection: close\r\n\r\n").unwrap();
            stream.write_all(&vec![0; bytes]).unwrap();
        }
    });
    let read = || dispatch_await_approval(link.clone(), 5);
    for _ in 0..2 {
        assert!(matches!(read(), Err(PubkyCoreError::Validation { details })
            if details == "truncated encrypted Dispatch approval"));
    }
    for (expected, wait) in [(429, 7), (503, 9)] {
        assert!(
            matches!(read(), Err(PubkyCoreError::Server { status, retry_after_secs, .. })
            if status == expected && retry_after_secs == Some(wait))
        );
    }
    assert!(read().unwrap().is_none());
    server.join().unwrap();
}

#[test]
fn test_inbox_limits_each_response_before_the_stream_ends() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (url, signed) = grant(&format!("http://{}/inbox/", listener.local_addr().unwrap()));
    let link = dispatch_auth_url(url, signed, None).unwrap();
    let mut index = b"PKA1".to_vec();
    index.extend_from_slice(&2049u32.to_be_bytes());
    index.extend_from_slice(&2u16.to_be_bytes());
    index.extend_from_slice(&[1; 32]);
    let body = pubky_common::crypto::encrypt(&index, &SECRET);
    let server = std::thread::spawn(move || {
        let receive = || {
            let stream = accept(&listener);
            let mut lines = BufReader::new(&stream).lines();
            assert!(lines.next().unwrap().unwrap().starts_with("GET "));
            while !lines.next().unwrap().unwrap().is_empty() {}
            stream
        };
        let mut oversized = receive();
        oversized
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2049\r\n\r\n")
            .unwrap();
        let mut root = receive();
        write!(
            root,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        root.write_all(&body).unwrap();
        // Both responses stay open. Only the one-byte tail exceeds its limit.
        let mut parts = [receive(), receive()];
        for part in &mut parts {
            part.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n")
                .unwrap();
        }
        let mut byte = [0];
        for part in &mut parts {
            match std::io::Read::read(part, &mut byte) {
                Ok(0) => {}
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
                other => panic!("expected cancellation of part read, got {other:?}"),
            }
        }
    });
    for expected in [2048, 1] {
        assert!(matches!(dispatch_await_approval(link.clone(), 3),
            Err(PubkyCoreError::Oversized { limit, .. }) if limit == expected));
    }
    server.join().unwrap();
}

#[test]
fn stalled_acknowledgment_times_out_and_can_be_retried() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (url, signed) = grant(&format!("http://{}/inbox/", listener.local_addr().unwrap()));
    let link = dispatch_auth_url(url, signed, None).unwrap();
    let (release, wait) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        let (stalled, _) = listener.accept().unwrap();
        wait.recv_timeout(Duration::from_secs(10)).unwrap();
        drop(stalled);
        let (mut retry, _) = listener.accept().unwrap();
        let mut lines = BufReader::new(&retry).lines();
        assert!(lines.next().unwrap().unwrap().contains("/ack HTTP"));
        while !lines.next().unwrap().unwrap().is_empty() {}
        retry
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntrue")
            .unwrap();
    });
    assert!(matches!(
        dispatch_ack_approval(link.clone()),
        Err(PubkyCoreError::Transport {
            kind: crate::TransportErrorKind::Timeout,
            ..
        })
    ));
    release.send(()).unwrap();
    dispatch_ack_approval(link).unwrap();
    server.join().unwrap();
}
