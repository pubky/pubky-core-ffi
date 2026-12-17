//! Run with bash tests/native/mobile-testnet.sh in a separate process.
//! The binding owns one global client. Set it to the ephemeral network before first use.
use super::*;
mod auth_cases;
mod discovery;
mod downloads;
mod sessions;
mod storage_cases;
mod transfers;
use pubky::{Keypair, PubkySigner};
use pubky_testnet::EphemeralTestnet;
use tokio::task::spawn_blocking;
use tokio::time;

// Stay within the default per-user concurrent upload limit on homeserver 0.20.
const N: usize = 4;

async fn db(name: &str) -> tokio_postgres::Client {
    let mut config: tokio_postgres::Config = std::env::var("TEST_PUBKY_CONNECTION_STRING")
        .unwrap()
        .parse()
        .unwrap();
    config.dbname(name);
    let (client, conn) = config.connect(tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
}

// Adapted from pubky-mobile-app-ios rust/pubky-app-specs-ffi/src/auth/testnet.rs.
// Count commits, not live rows. Issuing a new bearer can remove the previous one.
async fn counter() -> tokio_postgres::Client {
    let admin = db("postgres").await;
    let name: String = admin
        .query_one(
            "SELECT DISTINCT datname FROM pg_stat_activity WHERE datname ~ '^pubky_test_[a-f0-9]{32}$'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let client = db(&name).await;
    client
        .batch_execute(
            "
        CREATE TABLE test_mints(n bigint NOT NULL);
        INSERT INTO test_mints VALUES(0);
        CREATE FUNCTION test_count_mint() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN UPDATE test_mints SET n=n+1; RETURN NEW; END $$;
        CREATE TRIGGER test_count_mint AFTER INSERT ON grant_sessions FOR EACH ROW
        EXECUTE FUNCTION test_count_mint();",
        )
        .await
        .unwrap();
    client
}

async fn mints(client: &tokio_postgres::Client) -> i64 {
    client
        .query_one("SELECT n FROM test_mints", &[])
        .await
        .unwrap()
        .get(0)
}

struct Lab {
    net: EphemeralTestnet,
    signer: PubkySigner,
    sdk: Arc<Pubky>,
    session: PubkySession,
    secret: String,
}

impl Lab {
    async fn new() -> Self {
        let url = std::env::var("TEST_PUBKY_CONNECTION_STRING").unwrap();
        assert_eq!(url::Url::parse(&url).unwrap().host_str(), Some("127.0.0.1"));
        assert!(Lazy::get(&NETWORK_CLIENT).is_none());
        let net = EphemeralTestnet::builder()
            .with_http_relay()
            .build()
            .await
            .unwrap();
        // Keep the error-body cap deliberately small, to distinguish it from
        // a caller's limit on successful responses.
        let http = net
            .client_builder()
            .max_error_body_bytes(1024)
            .build()
            .unwrap();
        assert!(TEST_HTTP.set(http).is_ok());
        let sdk = get_pubky_client();
        let signer = sdk.signer(Keypair::random());
        signer
            .signup(&net.homeserver_app().public_key(), None)
            .await
            .unwrap();
        let session = signer
            .signin_blocking(ClientId::new("mobile.test").unwrap())
            .await
            .unwrap();
        let secret = export_grant_session_secret(&session).await.unwrap();
        Self {
            net,
            signer,
            sdk,
            session,
            secret,
        }
    }

    fn relay(&self) -> String {
        self.net
            .http_relay()
            .local_url()
            .join("inbox")
            .unwrap()
            .to_string()
    }

    fn address(&self, path: &str) -> String {
        format!("pubky://{}{path}", self.session.public_key().z32())
    }

    async fn rotate(&self) {
        self.sdk.restore_session(&self.secret).await.unwrap();
    }
}

fn rejected(err: PubkyCoreError) {
    assert!(matches!(
        err,
        PubkyCoreError::CredentialRefresh {
            status: Some(401 | 403)
        } | PubkyCoreError::Server {
            status: 401 | 403,
            ..
        } | PubkyCoreError::Authentication { .. }
    ));
}
