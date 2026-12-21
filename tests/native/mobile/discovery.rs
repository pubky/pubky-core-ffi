use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn packet(key: &Keypair) -> SignedPacket {
    SignedPacket::builder()
        .txt(".".try_into().unwrap(), "fixture".try_into().unwrap(), 60)
        .sign(key)
        .unwrap()
}

// Fresh key, local bootstrap nodes, separate publisher and reader caches.
#[tokio::test(flavor = "multi_thread")]
async fn dht_only() {
    let net = pubky_testnet::Testnet::new().await.unwrap();
    let key = Keypair::random();
    let expected = packet(&key);
    let publisher = net.client().unwrap();
    publisher.pkarr().publish(&expected).await.unwrap();
    let client = net
        .client_builder()
        .pkarr(|b| b.no_relays())
        .build()
        .unwrap();
    let actual = client
        .pkarr()
        .resolve(&key.public_key(), ResolvePolicy::CacheFirst)
        .await
        .unwrap();
    assert_eq!(actual.to_relay_payload(), expected.to_relay_payload());
}

#[tokio::test(flavor = "multi_thread")]
async fn relay_only() {
    let key = Keypair::random();
    let expected = packet(&key);
    let body = expected.to_relay_payload();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let name = key.public_key().z32();
    let relay = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            assert!(request.len() < 8192);
            request.push(socket.read_u8().await.unwrap());
        }
        assert!(request.starts_with(format!("GET /{name}?policy=CacheFirst ").as_bytes()));
        let headers=format!("HTTP/1.1 200 OK\r\nContent-Type: application/pkarr.org/relays#payload\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len());
        socket.write_all(headers.as_bytes()).await.unwrap();
        socket.write_all(&body).await.unwrap();
    });
    let client = PubkyHttpClient::builder()
        .pkarr(|b| b.no_default_network().relays(&[url]).unwrap())
        .build()
        .unwrap();
    let actual = client
        .pkarr()
        .resolve(&key.public_key(), ResolvePolicy::CacheFirst)
        .await
        .unwrap();
    relay.await.unwrap();
    assert_eq!(actual.to_relay_payload(), expected.to_relay_payload());
}

#[tokio::test]
async fn invalid_discovery_configuration() {
    assert!(pubky::pkarr::Client::builder()
        .no_default_network()
        .relays(&["file:///invalid"])
        .is_err());
    assert!(PubkyHttpClient::builder()
        .pkarr(|b| b.no_default_network())
        .build()
        .is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn ffi_homeserver_and_https_records() {
    let lab = Lab::new().await;
    let home = lab.net.homeserver_app().public_key().z32();
    let owner = lab.session.public_key().z32();
    spawn_blocking(move || {
        let result = get_homeserver(owner);
        assert_eq!(result[0], "false");
        assert_eq!(result[1], home);
        let records = resolve_https(home);
        assert_eq!(records[0], "false");
        let body: serde_json::Value = serde_json::from_str(&records[1]).unwrap();
        assert!(!body["https_records"].as_array().unwrap().is_empty());
    })
    .await
    .unwrap();
}
