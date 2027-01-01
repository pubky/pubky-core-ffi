//! TLS policy for relay requests: on Android those of pkarr, and on every platform those to the
//! relay a sign-in link names (`dispatch_relay`).
//!
//! pkarr sends its relay requests (resolving and publishing signed packets over
//! HTTPS to `pkarr.pubky.app`, `pkarr.pubky.org` or configured relays) through
//! a reqwest client. By default that client verifies certificates with
//! `rustls-platform-verifier`, which on Android delegates to the system
//! `PKIXRevocationChecker`. Both default relays use Let's Encrypt certificates
//! that list a CRL but no OCSP responder, and Android then rejects them as
//! `Revoked` ("Certificate does not specify OCSP responder"), so every relay
//! request fails (#28).
//!
//! On Android only, the bindings give pkarr a dedicated relay client instead:
//!
//! - trust anchors are the Mozilla roots bundled by `webpki-roots`, not the
//!   device store;
//! - chain building, signatures, validity period, key usage and the hostname
//!   are verified by `rustls`/`webpki` as usual;
//! - certificate revocation (OCSP/CRL) is not checked;
//! - pkarr still verifies the signature of every signed packet a relay returns,
//!   so a relay cannot forge records whatever its certificate.
//!
//! This is the policy the Pubky SDK already uses for its ICANN HTTP client. The
//! tradeoff: a revoked but unexpired relay certificate would still be accepted,
//! and roots added to or removed from the device store are not honoured for
//! relays. Every other client (the homeserver and ICANN clients, the client
//! `get_signup_token` builds, and pkarr's on all other platforms) keeps its TLS setup.

use std::sync::Arc;

/// The rustls configuration for relay requests, trusting `roots`.
fn relay_tls_config(roots: rustls::RootCertStore) -> rustls::ClientConfig {
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("aws-lc-rs provides safe default protocol versions")
    // A WebPKI verifier without CRLs: everything but revocation is checked.
    .with_root_certificates(roots)
    .with_no_client_auth();
    // reqwest is built without HTTP/2 here, as it is for the SDK.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// The roots bundled with the library.
fn bundled_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

fn relay_http_client_builder(roots: rustls::RootCertStore) -> reqwest::ClientBuilder {
    reqwest::Client::builder().tls_backend_preconfigured(relay_tls_config(roots))
}

/// The client pkarr uses for relay requests on Android.
#[cfg(any(target_os = "android", test))]
pub(crate) fn relay_http_client() -> reqwest::Result<reqwest::Client> {
    inbox_client_builder().build()
}

/// For the client of the relay a sign-in link names, on every platform: the policy the SDK's own
/// client has there.
pub(crate) fn inbox_client_builder() -> reqwest::ClientBuilder {
    relay_http_client_builder(bundled_roots())
}

#[cfg(test)]
mod tests {
    //! The fixtures are test-only certificates: a CA valid until 2125, one leaf
    //! key, and leaves for `relay.test` signed by that CA (valid, expired in
    //! 2021, issued for `other.test`) or by an unrelated CA. Each leaf lists an
    //! unreachable CRL distribution point and no OCSP responder, like the
    //! production relays.

    use super::*;
    use pubky::pkarr::{relay_client::RelayClient, Keypair, ResolvePolicy, SignedPacket};
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::time::Duration;

    const TEST_CA: &str = r"-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIUeJFQO3ZqGN14QGvKWaskES7qHREwCgYIKoZIzj0EAwIw
JjEkMCIGA1UEAwwbcHVia3ljb3JlIHJlbGF5IFRMUyB0ZXN0IENBMCAXDTI1MDEw
MTAwMDAwMFoYDzIxMjUwMTAxMDAwMDAwWjAmMSQwIgYDVQQDDBtwdWJreWNvcmUg
cmVsYXkgVExTIHRlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASGno2k
An1URONEKQN3l2YDUC6fxwQ+zu8FD7wILACTneRjiEPD8ydg3PLmaUhc7aOZuJBU
i9web/IVQID4i3l0o2MwYTAfBgNVHSMEGDAWgBSoYEhYiSPSJyOpGcxujADyFA75
dDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwICBDAdBgNVHQ4EFgQUqGBI
WIkj0icjqRnMbowA8hQO+XQwCgYIKoZIzj0EAwIDSAAwRQIhAMPDFAtXf5c8RdxS
p9TACczCiw9z/WcuvQ6JQP7iPj3lAiAbW8/q7hHIbLlag/HRiabcGqEPZQW9RkVZ
JlgwrMnF1g==
-----END CERTIFICATE-----";

    const LEAF_KEY: &str = r"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgXK4P6dcrbMpZXo19
0V7wyPddMXQZpZycJYyO3cgTKl+hRANCAAS02IyYctNw72hc4tn1O75S9jn4tDzy
ARXp0DHR5G/LwVvBK16to9C8VVSCbsh87tFocENz7682jjPTYeCX8l16
-----END PRIVATE KEY-----";

    const LEAF_VALID: &str = r"-----BEGIN CERTIFICATE-----
MIIB7zCCAZagAwIBAgIJALiY1qY7dc+jMAoGCCqGSM49BAMCMCYxJDAiBgNVBAMM
G3B1Ymt5Y29yZSByZWxheSBUTFMgdGVzdCBDQTAgFw0yNTAxMDEwMDAwMDBaGA8y
MTI1MDEwMTAwMDAwMFowFTETMBEGA1UEAwwKcmVsYXkudGVzdDBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABLTYjJhy03DvaFzi2fU7vlL2Ofi0PPIBFenQMdHkb8vB
W8ErXq2j0LxVVIJuyHzu0WhwQ3PvrzaOM9Nh4JfyXXqjgbswgbgwDAYDVR0TAQH/
BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwFQYDVR0R
BA4wDIIKcmVsYXkudGVzdDAsBgNVHR8EJTAjMCGgH6AdhhtodHRwOi8vMTI3LjAu
MC4xOjkvdGVzdC5jcmwwHQYDVR0OBBYEFLytuK6YhB0TYZJQnjraCE5C1dxEMB8G
A1UdIwQYMBaAFKhgSFiJI9InI6kZzG6MAPIUDvl0MAoGCCqGSM49BAMCA0cAMEQC
IBJMzQHMkaGqSuxjgP2aNdw0iybTP92PT9yQ4At8DmzOAiAJfTivxCt4KhyNir0D
ormB5STrNkwXvJ3WYDFLPVKt8A==
-----END CERTIFICATE-----";

    const LEAF_EXPIRED: &str = r"-----BEGIN CERTIFICATE-----
MIIB7TCCAZOgAwIBAgIIBfqtN4c4a8owCgYIKoZIzj0EAwIwJjEkMCIGA1UEAwwb
cHVia3ljb3JlIHJlbGF5IFRMUyB0ZXN0IENBMB4XDTIwMDEwMTAwMDAwMFoXDTIx
MDEwMTAwMDAwMFowFTETMBEGA1UEAwwKcmVsYXkudGVzdDBZMBMGByqGSM49AgEG
CCqGSM49AwEHA0IABLTYjJhy03DvaFzi2fU7vlL2Ofi0PPIBFenQMdHkb8vBW8Er
Xq2j0LxVVIJuyHzu0WhwQ3PvrzaOM9Nh4JfyXXqjgbswgbgwDAYDVR0TAQH/BAIw
ADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwFQYDVR0RBA4w
DIIKcmVsYXkudGVzdDAsBgNVHR8EJTAjMCGgH6AdhhtodHRwOi8vMTI3LjAuMC4x
OjkvdGVzdC5jcmwwHQYDVR0OBBYEFLytuK6YhB0TYZJQnjraCE5C1dxEMB8GA1Ud
IwQYMBaAFKhgSFiJI9InI6kZzG6MAPIUDvl0MAoGCCqGSM49BAMCA0gAMEUCIBS6
EDX63ExGkT7n4ljFhV7X+QBhfJKbWx1kkugi8mc3AiEAh3M0RnUt6rBnf1xaNFgV
j8w4hbpYQ+tXq13zC39fxMo=
-----END CERTIFICATE-----";

    const LEAF_OTHER_HOST: &str = r"-----BEGIN CERTIFICATE-----
MIIB7zCCAZWgAwIBAgIINTqOetVytiMwCgYIKoZIzj0EAwIwJjEkMCIGA1UEAwwb
cHVia3ljb3JlIHJlbGF5IFRMUyB0ZXN0IENBMCAXDTI1MDEwMTAwMDAwMFoYDzIx
MjUwMTAxMDAwMDAwWjAVMRMwEQYDVQQDDApyZWxheS50ZXN0MFkwEwYHKoZIzj0C
AQYIKoZIzj0DAQcDQgAEtNiMmHLTcO9oXOLZ9Tu+UvY5+LQ88gEV6dAx0eRvy8Fb
wSteraPQvFVUgm7IfO7RaHBDc++vNo4z02Hgl/JdeqOBuzCBuDAMBgNVHRMBAf8E
AjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAVBgNVHREE
DjAMggpvdGhlci50ZXN0MCwGA1UdHwQlMCMwIaAfoB2GG2h0dHA6Ly8xMjcuMC4w
LjE6OS90ZXN0LmNybDAdBgNVHQ4EFgQUvK24rpiEHRNhklCeOtoITkLV3EQwHwYD
VR0jBBgwFoAUqGBIWIkj0icjqRnMbowA8hQO+XQwCgYIKoZIzj0EAwIDSAAwRQIg
eLx6SrSpkYUaUBILwA7rNepQJauSQvc0YshnrdTx1xcCIQC7N79/AHDBMpI7CbBy
ynbrEM+xVMH6PuLuiW6w3ek0ew==
-----END CERTIFICATE-----";

    const LEAF_UNTRUSTED_ISSUER: &str = r"-----BEGIN CERTIFICATE-----
MIIB7zCCAZWgAwIBAgIIG/inQ8DFcVUwCgYIKoZIzj0EAwIwJjEkMCIGA1UEAwwb
cHVia3ljb3JlIHVudHJ1c3RlZCB0ZXN0IENBMCAXDTI1MDEwMTAwMDAwMFoYDzIx
MjUwMTAxMDAwMDAwWjAVMRMwEQYDVQQDDApyZWxheS50ZXN0MFkwEwYHKoZIzj0C
AQYIKoZIzj0DAQcDQgAEtNiMmHLTcO9oXOLZ9Tu+UvY5+LQ88gEV6dAx0eRvy8Fb
wSteraPQvFVUgm7IfO7RaHBDc++vNo4z02Hgl/JdeqOBuzCBuDAMBgNVHRMBAf8E
AjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAVBgNVHREE
DjAMggpyZWxheS50ZXN0MCwGA1UdHwQlMCMwIaAfoB2GG2h0dHA6Ly8xMjcuMC4w
LjE6OS90ZXN0LmNybDAdBgNVHQ4EFgQUvK24rpiEHRNhklCeOtoITkLV3EQwHwYD
VR0jBBgwFoAU60mSPo71P+1VCG6udUtJBn+cY04wCgYIKoZIzj0EAwIDSAAwRQIh
AOp/jHpi8ohwSxSLLCUSvePxfCxU5QYNVCS7IKMsrLLoAiBvKBdaxUIssfYfi3tg
ps2RYQCZqHuOGJm7oFb8CwwgBw==
-----END CERTIFICATE-----";

    fn test_roots() -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(TEST_CA.as_bytes()).unwrap())
            .unwrap();
        roots
    }

    /// Serve one HTTPS request on 127.0.0.1 presenting `leaf`, answering 200
    /// with `body`.
    fn serve_once(leaf: &str, body: Vec<u8>) -> SocketAddr {
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(leaf.as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(LEAF_KEY.as_bytes()).unwrap(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            let connection = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, tcp);
            let mut request = Vec::new();
            let mut buffer = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => return,
                    Ok(read) => request.extend_from_slice(&buffer[..read]),
                }
            }
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(&body);
            stream.conn.send_close_notify();
            let _ = stream.flush();
        });
        address
    }

    fn client(roots: rustls::RootCertStore, address: SocketAddr) -> reqwest::Client {
        relay_http_client_builder(roots)
            // Reach the local fixture even when the environment sets a proxy.
            .no_proxy()
            .resolve("relay.test", address)
            .build()
            .unwrap()
    }

    fn error_chain(error: &(dyn std::error::Error + 'static)) -> String {
        let mut text = error.to_string();
        let mut source = error.source();
        while let Some(error) = source {
            text = format!("{text}: {error}");
            source = error.source();
        }
        text
    }

    /// GET `https://relay.test/` from a server presenting `leaf`.
    fn get(roots: rustls::RootCertStore, leaf: &str) -> Result<(), String> {
        let address = serve_once(leaf, b"ok".to_vec());
        let client = client(roots, address);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            client
                .get(format!("https://relay.test:{}/", address.port()))
                .send()
                .await
                .and_then(|response| response.error_for_status())
                .map(|_| ())
                .map_err(|error| error_chain(&error))
        })
    }

    fn assert_rejected(result: Result<(), String>, reason: &str) {
        let error = result.expect_err("the certificate must be rejected");
        assert!(error.contains(reason), "expected {reason:?}, got {error:?}");
    }

    #[test]
    fn relay_client_builds_with_bundled_roots() {
        assert!(!webpki_roots::TLS_SERVER_ROOTS.is_empty());
        relay_http_client().expect("reqwest accepts the relay TLS configuration");
        let config = relay_tls_config(bundled_roots());
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn accepts_a_valid_chain_without_checking_revocation() {
        // The leaf's CRL distribution point is unreachable; nothing fetches it.
        get(test_roots(), LEAF_VALID).expect("a valid chain is accepted");
    }

    #[test]
    fn rejects_an_untrusted_issuer() {
        assert_rejected(get(test_roots(), LEAF_UNTRUSTED_ISSUER), "UnknownIssuer");
    }

    #[test]
    fn rejects_a_chain_outside_the_bundled_roots() {
        assert_rejected(get(bundled_roots(), LEAF_VALID), "UnknownIssuer");
    }

    #[test]
    fn rejects_an_expired_certificate() {
        assert_rejected(get(test_roots(), LEAF_EXPIRED), "certificate expired");
    }

    #[test]
    fn rejects_a_certificate_for_another_host() {
        assert_rejected(
            get(test_roots(), LEAF_OTHER_HOST),
            "certificate not valid for name \"relay.test\"",
        );
    }

    #[test]
    fn relay_responses_are_still_signature_checked() {
        let keypair = Keypair::random();
        let packet = SignedPacket::builder()
            .txt("_test".try_into().unwrap(), "v".try_into().unwrap(), 30)
            .sign(&keypair)
            .unwrap();
        let payload = packet.to_relay_payload().to_vec();
        let mut tampered = payload.clone();
        tampered[0] ^= 0xff;

        let runtime = tokio::runtime::Runtime::new().unwrap();
        let resolve = |body: Vec<u8>| {
            let address = serve_once(LEAF_VALID, body);
            let relay = RelayClient::new(
                format!("https://relay.test:{}", address.port())
                    .parse()
                    .unwrap(),
                client(test_roots(), address),
                Duration::from_secs(10),
            )
            .unwrap();
            runtime.block_on(relay.resolve(&keypair.public_key(), ResolvePolicy::NetworkOnly, None))
        };

        let resolved = resolve(payload).expect("a valid signed packet is accepted");
        assert_eq!(resolved.public_key(), keypair.public_key());
        let error = resolve(tampered).expect_err("a forged signed packet is rejected");
        assert!(
            error.to_string().contains("invalid signed packet"),
            "got {error}"
        );
    }
}
