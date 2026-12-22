#![allow(unpredictable_function_pointer_comparisons)]

mod auth;
mod auth_flow;
mod binding_error;
mod dispatch_companion;
mod dispatch_signer;
mod events;
mod grant_features;
mod keypair;
mod locks;
#[cfg(target_os = "android")]
mod rustls_init;
mod storage;
mod tests;
mod types;
mod utils;

pub use auth::*;
pub use auth_flow::*;
pub use binding_error::*;
pub use events::*;
pub use grant_features::*;
pub use keypair::*;
pub use locks::*;
pub use storage::*;
pub use types::*;
pub use utils::*;

uniffi::setup_scaffolding!();

use base64::engine::general_purpose::STANDARD as base64_engine;
use base64::Engine;
use hex;
use once_cell::sync::Lazy;
use pubky::deep_links::ParentGrantDeepLink;
use pubky::pkarr::dns::rdata::{RData, SVCParam, HTTPS, SVCB};
use pubky::pkarr::dns::{Packet, ResourceRecord};
use pubky::pkarr::ResolvePolicy;
use pubky::pkarr::Timestamp;
use pubky::pkarr::{dns, SignedPacket};
use pubky::recovery_file;
use pubky::{
    AuthFlowKind, BuildError, Capabilities, ClientId, GrantId, GrantManager, Pubky,
    PubkyGrantAuthFlow, PubkyHttpClient, PubkyHttpClientBuilder, PubkySession, PublicKey,
};
use serde_json::json;
use std::str;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio;
use tokio::runtime::Runtime;

pub struct NetworkClient {
    state: Mutex<Option<NetworkState>>,
}

/// How long the Dispatch signer waits for one request to the Homeserver, unless the app set its
/// own limit.
const SIGNER_REQUEST_LIMIT: Duration = Duration::from_secs(30);

struct NetworkState {
    client: Arc<Pubky>,
    http: PubkyHttpClient,
    builder: PubkyHttpClientBuilder,
    request_timeout: Option<Duration>,
    signer: Option<Arc<Pubky>>,
}

impl NetworkState {
    fn new(
        mut builder: PubkyHttpClientBuilder,
        request_timeout: Option<Duration>,
    ) -> Result<Self, BuildError> {
        if let Some(timeout) = request_timeout {
            builder.request_timeout(timeout);
        }
        let http = builder.build()?;
        Ok(Self {
            client: Arc::new(Pubky::with_client(http.clone())),
            http,
            builder,
            request_timeout,
            signer: None,
        })
    }

    /// A client of its own with the same settings and a limit for each request, made when it is
    /// first needed. On the shared client the limit would also end event streams and relay waits.
    fn signer_client(&mut self, limit: Duration) -> Result<Arc<Pubky>, BuildError> {
        if let Some(signer) = &self.signer {
            return Ok(Arc::clone(signer));
        }
        let mut builder = self.builder.clone();
        builder.request_timeout(self.request_timeout.unwrap_or(limit));
        let signer = Arc::new(Pubky::with_client(builder.build()?));
        self.signer = Some(Arc::clone(&signer));
        Ok(signer)
    }
}

impl NetworkClient {
    fn new() -> Self {
        Self {
            state: Mutex::new(None),
        }
    }

    fn install(&self, state: NetworkState) {
        *self.state.lock().unwrap() = Some(state);
    }

    // An explicit configuration must not start the default network first.
    fn with_state<T>(&self, read: impl FnOnce(&mut NetworkState) -> T) -> T {
        let mut guard = self.state.lock().unwrap();
        let state = guard
            .get_or_insert_with(|| NetworkState::new(PubkyHttpClient::builder(), None).unwrap());
        read(state)
    }

    pub fn switch_network(&self, use_testnet: bool) {
        let mut builder = PubkyHttpClient::builder();
        if use_testnet {
            builder.testnet();
        }

        self.install(NetworkState::new(builder, None).unwrap());
    }

    pub fn configure(&self, config: PubkyClientConfig) -> Result<(), PubkyCoreError> {
        let mut builder = PubkyHttpClient::builder();

        if let Some(host) = config.testnet_host.as_deref() {
            builder.testnet_with_host(host);
        } else if config.use_testnet {
            builder.testnet();
        }

        if let Some(timeout) = config.read_timeout_ms {
            builder.read_timeout(Duration::from_millis(timeout));
        }
        if let Some(max) = config.pool_max_idle_per_host {
            let max = usize::try_from(max).map_err(|_| PubkyCoreError::Validation {
                details: "pool_max_idle_per_host exceeds the platform limit".to_string(),
            })?;
            builder.pool_max_idle_per_host(max);
        }
        if let Some(limit) = config.max_error_body_bytes {
            let limit = usize::try_from(limit).map_err(|_| PubkyCoreError::Validation {
                details: "max_error_body_bytes exceeds the platform limit".to_string(),
            })?;
            builder.max_error_body_bytes(limit);
        }
        if let Some(extra) = config.user_agent_extra {
            builder.user_agent_extra(extra);
        }

        let request_timeout = config.request_timeout_ms.map(Duration::from_millis);
        self.install(NetworkState::new(builder, request_timeout)?);
        Ok(())
    }

    pub fn get_client(&self) -> Arc<Pubky> {
        self.with_state(|state| Arc::clone(&state.client))
    }

    pub fn get_http_client(&self) -> PubkyHttpClient {
        self.with_state(|state| state.http.clone())
    }

    fn get_signer_client(&self) -> Result<Arc<Pubky>, BuildError> {
        self.with_state(|state| state.signer_client(SIGNER_REQUEST_LIMIT))
    }
}

#[cfg(test)]
mod network_client_tests {
    use super::*;

    #[test]
    fn explicit_configuration_skips_default_and_reuses_client_until_reconfigured() {
        let network = NetworkClient::new();
        assert!(network.state.lock().unwrap().is_none());
        let config = PubkyClientConfig {
            use_testnet: true,
            testnet_host: Some("127.0.0.1".into()),
            ..Default::default()
        };
        network.configure(config.clone()).unwrap();
        let first = network.get_client();
        let _http = network.get_http_client();
        let signer = network.get_signer_client().unwrap();
        assert!(Arc::ptr_eq(&first, &network.get_client()));
        assert!(Arc::ptr_eq(&signer, &network.get_signer_client().unwrap()));
        network.configure(config).unwrap();
        assert!(!Arc::ptr_eq(&first, &network.get_client()));
        assert!(!Arc::ptr_eq(&signer, &network.get_signer_client().unwrap()));
    }

    /// Whether a client gets the whole of an answer that takes three times `LIMIT`, when the
    /// server waits before it (a relay) and in the middle of it (an event stream).
    async fn gets_slow_answers(client: &PubkyHttpClient) -> [bool; 2] {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const HEAD: &str = "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 5\r\n\r\n";
        let mut got = [false; 2];
        for (got, (first, last)) in got
            .iter_mut()
            .zip([("", format!("{HEAD}event")), (HEAD, "event".into())])
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/", listener.local_addr().unwrap());
            tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let _ = socket.read(&mut [0; 4096]).await;
                let _ = socket.write_all(first.as_bytes()).await;
                tokio::time::sleep(LIMIT * 3).await;
                let _ = socket.write_all(last.as_bytes()).await;
            });
            let request = client.request(pubky::Method::GET, &url);
            let body = async { request.send().await?.text().await }.await;
            *got = body.is_ok_and(|body| body == "event");
        }
        got
    }
    const LIMIT: Duration = Duration::from_secs(1);

    #[tokio::test]
    async fn only_the_signers_requests_have_the_limit() {
        let mut network = NetworkState::new(PubkyHttpClient::builder(), None).unwrap();
        let signer = network.signer_client(LIMIT).unwrap();
        assert_eq!(gets_slow_answers(signer.client()).await, [false; 2]);
        assert_eq!(gets_slow_answers(&network.http).await, [true; 2]);
        assert_eq!(gets_slow_answers(network.client.client()).await, [true; 2]);
        // The app's own limit counts, for every request.
        let builder = PubkyHttpClient::builder();
        let mut network = NetworkState::new(builder, Some(LIMIT * 5)).unwrap();
        let signer = network.signer_client(LIMIT).unwrap();
        assert_eq!(gets_slow_answers(signer.client()).await, [true; 2]);
    }
}

static NETWORK_CLIENT: Lazy<NetworkClient> = Lazy::new(NetworkClient::new);

pub fn get_pubky_client() -> Arc<Pubky> {
    NETWORK_CLIENT.get_client()
}

pub fn get_pubky_http_client() -> PubkyHttpClient {
    NETWORK_CLIENT.get_http_client()
}

/// The client for the Dispatch signer's Homeserver requests: each of them ends after a time.
fn get_signer_client() -> Result<Arc<Pubky>, BuildError> {
    NETWORK_CLIENT.get_signer_client()
}

#[uniffi::export]
pub fn configure_client(config: PubkyClientConfig) -> Result<(), PubkyCoreError> {
    NETWORK_CLIENT.configure(config)
}

#[uniffi::export]
pub fn switch_network(use_testnet: bool) -> Vec<String> {
    NETWORK_CLIENT.switch_network(use_testnet);
    create_response_vector(
        false,
        format!(
            "Switched to {} network",
            if use_testnet { "testnet" } else { "default" }
        ),
    )
}

static TOKIO_RUNTIME: Lazy<Arc<Runtime>> =
    Lazy::new(|| Arc::new(Runtime::new().expect("Failed to create Tokio runtime")));

#[derive(Default)]
struct GrantAuthFlowSlot {
    flow: Option<PubkyGrantAuthFlow>,
    generation: u64,
}

impl GrantAuthFlowSlot {
    fn replace(&mut self, flow: Option<PubkyGrantAuthFlow>) {
        self.generation = self.generation.wrapping_add(1);
        self.flow = flow;
    }

    fn take_for_poll(&mut self) -> Option<(u64, PubkyGrantAuthFlow)> {
        self.flow.take().map(|flow| (self.generation, flow))
    }

    fn finish_poll(
        &mut self,
        generation: u64,
        flow: PubkyGrantAuthFlow,
        result: &pubky::Result<Option<PubkySession>>,
    ) {
        // Starting, restoring, or cancelling a request invalidates the previous poll.
        if self.generation == generation && matches!(result, Ok(None) | Err(_)) {
            self.flow = Some(flow);
        }
    }
}

static GRANT_AUTH_FLOW: Lazy<Mutex<GrantAuthFlowSlot>> = Lazy::new(Default::default);

fn parse_client_id(client_id: &str) -> Result<ClientId, String> {
    ClientId::new(client_id).map_err(|error| format!("Invalid client_id: {}", error))
}

async fn export_grant_session_secret(session: &PubkySession) -> Result<String, String> {
    session
        .as_grant()
        .ok_or_else(|| "Session is not grant-backed".to_string())?
        .export_local_secret()
        .await
        .ok_or_else(|| "Session secret is unavailable for this session type".to_string())
}

#[allow(deprecated)]
fn export_cookie_session_secret(session: &PubkySession) -> Result<String, String> {
    session
        .as_cookie()
        .ok_or_else(|| "Session is not cookie-backed".to_string())?
        .export_secret()
        .ok_or_else(|| "Session secret is unavailable for this session type".to_string())
}

// Define the EventListener trait
#[uniffi::export(callback_interface)]
pub trait EventListener: Send + Sync {
    fn on_event_occurred(&self, event_data: String);
}

#[derive(uniffi::Object)]
pub struct EventNotifier {
    listener: Arc<Mutex<Option<Arc<dyn EventListener>>>>,
}

impl EventNotifier {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            listener: Arc::new(Mutex::new(None)),
        }
    }

    pub fn set_listener(&self, listener: Box<dyn EventListener>) {
        let mut lock = self.listener.lock().unwrap();
        *lock = Some(Arc::from(listener));
    }

    pub fn remove_listener(&self) {
        let mut lock = self.listener.lock().unwrap();
        *lock = None;
    }

    /// Calls the listener without holding the lock, so a listener can remove
    /// or replace itself from its own callback.
    pub fn notify_event(&self, event_data: String) {
        let listener = self.listener.lock().unwrap().clone();
        if let Some(listener) = listener {
            listener.on_event_occurred(event_data);
        }
    }
}

static EVENT_NOTIFIER: Lazy<Arc<EventNotifier>> = Lazy::new(|| Arc::new(EventNotifier::new()));

#[uniffi::export]
pub fn set_event_listener(listener: Box<dyn EventListener>) {
    EVENT_NOTIFIER.as_ref().set_listener(listener);
}

#[uniffi::export]
pub fn remove_event_listener() {
    EVENT_NOTIFIER.as_ref().remove_listener();
}

#[uniffi::export]
pub fn delete_file(url: String, secret_key: String, client_id: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        let client = get_pubky_client();
        let keypair = match get_keypair_from_secret_key(&secret_key) {
            Ok(keypair) => keypair,
            Err(error) => return create_response_vector(true, error),
        };

        let signer = client.signer(keypair);
        let client_id = match parse_client_id(&client_id) {
            Ok(client_id) => client_id,
            Err(error) => return create_response_vector(true, error),
        };
        let session = match signer.signin(client_id).await {
            Ok(session) => session,
            Err(error) => {
                return create_response_vector(true, format!("Failed to sign in: {}", error))
            }
        };

        let trimmed_url = url.trim_end_matches('/');
        // Extract the path from the URL
        let path = if let Some(path_start) = trimmed_url.find("/pub/") {
            &trimmed_url[path_start..]
        } else {
            return create_response_vector(true, "Invalid URL: must contain /pub/".to_string());
        };

        match session.storage().delete(path).await {
            Ok(_) => create_response_vector(false, "Deleted successfully".to_string()),
            Err(error) => create_response_vector(true, format!("Failed to delete: {}", error)),
        }
    })
}

#[uniffi::export]
pub fn generate_secret_key() -> Vec<String> {
    let keypair = generate_keypair();
    let secret_key = get_secret_key_from_keypair(&keypair);
    let public_key = keypair.public_key();
    let uri = public_key.to_uri_string();
    let json_obj = json!({
       "secret_key": secret_key,
       // z32() keeps the bare z-base32 form; PublicKey::to_string() now
       // prepends "pubky", which downstream apps and pubky:// URLs reject.
       "public_key": public_key.z32(),
       "uri": uri,
    });

    let json_str = match serde_json::to_string(&json_obj) {
        Ok(json) => json,
        Err(e) => return create_response_vector(true, format!("Failed to serialize JSON: {}", e)),
    };
    create_response_vector(false, json_str)
}

#[uniffi::export]
pub fn get_public_key_from_secret_key(secret_key: String) -> Vec<String> {
    let keypair = match get_keypair_from_secret_key(&secret_key) {
        Ok(keypair) => keypair,
        Err(error) => return create_response_vector(true, error),
    };
    let public_key = keypair.public_key();
    let uri = public_key.to_uri_string();
    let json_obj = json!({
       "public_key": public_key.z32(),
       "uri": uri,
    });

    let json_str = match serde_json::to_string(&json_obj) {
        Ok(json) => json,
        Err(e) => return create_response_vector(true, format!("Failed to serialize JSON: {}", e)),
    };
    create_response_vector(false, json_str)
}

#[uniffi::export]
pub fn publish_https(record_name: String, target: String, secret_key: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        let client = get_pubky_client();

        let keypair = match get_keypair_from_secret_key(&secret_key) {
            Ok(keypair) => keypair,
            Err(error) => return create_response_vector(true, error),
        };

        // Create SVCB record with the target domain
        let target = match target.as_str().try_into() {
            Ok(target) => target,
            Err(e) => return create_response_vector(true, format!("Invalid target: {}", e)),
        };
        let svcb = SVCB::new(0, target);

        // Create HTTPS record
        let https_record = HTTPS(svcb);

        // Create DNS packet
        let mut packet = Packet::new_reply(0);
        let dns_name = match dns::Name::new(&record_name) {
            Ok(name) => name,
            Err(e) => return create_response_vector(true, format!("Invalid DNS name: {}", e)),
        };

        packet.answers.push(ResourceRecord::new(
            dns_name,
            dns::CLASS::IN,
            3600, // TTL in seconds
            dns::rdata::RData::HTTPS(https_record),
        ));

        let signed_packet = match SignedPacket::new(&keypair, &packet.answers, Timestamp::now()) {
            Ok(signed_packet) => signed_packet,
            Err(e) => {
                return create_response_vector(
                    true,
                    format!("Failed to create signed packet: {}", e),
                )
            }
        };
        match client.client().pkarr().publish(&signed_packet).await {
            Ok(_) => create_response_vector(false, keypair.public_key().z32()),
            Err(e) => create_response_vector(true, format!("Failed to publish: {}", e)),
        }
    })
}

#[uniffi::export]
pub fn resolve_https(public_key: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        // pubky::PublicKey accepts both bare z32 and "pubky"-prefixed input;
        // z32() renders the bare form required by the output contract.
        let public_key = match PublicKey::try_from(public_key.as_str()) {
            Ok(key) => key,
            Err(e) => return create_response_vector(true, format!("Invalid public key: {}", e)),
        };

        let client = get_pubky_client();

        match client
            .client()
            .pkarr()
            .resolve(&public_key, ResolvePolicy::CacheFirst)
            .await
        {
            Ok(signed_packet) => {
                // Extract HTTPS records from the signed packet
                let https_records: Vec<serde_json::Value> = signed_packet
                    .all_resource_records()
                    .filter_map(|record| {
                        if let dns::rdata::RData::HTTPS(https) = &record.rdata {
                            // Create a JSON object
                            let mut https_json = serde_json::json!({
                                "name": record.name.to_string(),
                                "class": format!("{:?}", record.class),
                                "ttl": record.ttl,
                                "priority": https.0.priority,
                                "target": https.0.target.to_string(),
                            });

                            // Access specific parameters via the typed SVCParam enum.
                            // Port is key code 3, ALPN is 1.
                            if let Some(SVCParam::Port(port)) = https.0.get_param(3) {
                                https_json["port"] = serde_json::json!(port);
                            }
                            if let Some(SVCParam::Alpn(alpns)) = https.0.get_param(1) {
                                let alpn_protocols: Vec<String> =
                                    alpns.iter().map(|a| a.to_string()).collect();
                                https_json["alpn"] = serde_json::json!(alpn_protocols);
                            }
                            // TODO: Add other parameters as needed.
                            Some(https_json)
                        } else {
                            None
                        }
                    })
                    .collect();

                if https_records.is_empty() {
                    return create_response_vector(true, "No HTTPS records found".to_string());
                }

                // Create JSON response
                let json_obj = json!({
                    "public_key": public_key.z32(),
                    "https_records": https_records,
                    "last_seen": signed_packet.last_seen().as_u64().to_be_bytes(),
                    "timestamp": signed_packet.timestamp().as_u64().to_be_bytes(),
                });

                let json_str = match serde_json::to_string(&json_obj) {
                    Ok(json) => json,
                    Err(e) => {
                        return create_response_vector(
                            true,
                            format!("Failed to serialize JSON: {}", e),
                        )
                    }
                };

                create_response_vector(false, json_str)
            }
            Err(e) => create_response_vector(true, format!("No signed packet found: {}", e)),
        }
    })
}

#[uniffi::export]
pub fn get_signup_token(homeserver_pubky: String, admin_password: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        // Build the reqwest client and make the HTTP request directly
        let http_client = match reqwest::Client::builder().build() {
            Ok(client) => client,
            Err(error) => {
                return create_response_vector(
                    true,
                    format!("Failed to build HTTP client: {}", error),
                )
            }
        };

        let url_str = format!("https://{homeserver_pubky}/admin/generate_signup_token");
        let response = match http_client
            .get(&url_str)
            .header("X-Admin-Password", admin_password)
            .send()
            .await
        {
            Ok(res) => res,
            Err(error) => {
                return create_response_vector(
                    true,
                    format!("Failed to get signup token: {}", error),
                )
            }
        };

        match response.text().await {
            Ok(signup_token) => create_response_vector(false, signup_token),
            Err(error) => {
                create_response_vector(true, format!("Failed to read signup token: {}", error))
            }
        }
    })
}

#[uniffi::export]
pub fn sign_up(
    secret_key: String,
    homeserver: String,
    signup_token: Option<String>,
    client_id: String,
) -> Vec<String> {
    sign_up_grant(secret_key, homeserver, signup_token, client_id)
}

#[uniffi::export]
pub fn sign_up_grant(
    secret_key: String,
    homeserver: String,
    signup_token: Option<String>,
    client_id: String,
) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        let client = get_pubky_client();
        let keypair = match get_keypair_from_secret_key(&secret_key) {
            Ok(keypair) => keypair,
            Err(error) => return create_response_vector(true, error),
        };

        let homeserver_public_key = match PublicKey::try_from(homeserver.as_str()) {
            Ok(key) => key,
            Err(error) => {
                return create_response_vector(
                    true,
                    format!("Invalid homeserver public key: {}", error),
                )
            }
        };

        let signer = client.signer(keypair);
        let client_id = match parse_client_id(&client_id) {
            Ok(client_id) => client_id,
            Err(error) => return create_response_vector(true, error),
        };
        match signer
            .signup(&homeserver_public_key, signup_token.as_deref())
            .await
        {
            Ok(()) => {
                let session = match signer.signin(client_id).await {
                    Ok(session) => session,
                    Err(error) => {
                        return create_response_vector(
                            true,
                            format!("signup succeeded but sign in failed: {}", error),
                        )
                    }
                };
                let grant_secret = match export_grant_session_secret(&session).await {
                    Ok(secret) => secret,
                    Err(error) => return create_response_vector(true, error),
                };
                let session_data =
                    match session_to_json_with_grant_secret(&session, &grant_secret).await {
                        Ok(data) => data,
                        Err(error) => return create_response_vector(true, error),
                    };
                create_response_vector(false, session_data)
            }
            Err(error) => create_response_vector(true, format!("signup failure: {}", error)),
        }
    })
}

#[uniffi::export]
pub fn republish_homeserver(secret_key: String, homeserver: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        let client = get_pubky_client();
        let keypair = match get_keypair_from_secret_key(&secret_key) {
            Ok(keypair) => keypair,
            Err(error) => return create_response_vector(true, error),
        };

        let homeserver_public_key = match PublicKey::try_from(homeserver.as_str()) {
            Ok(key) => key,
            Err(error) => {
                return create_response_vector(
                    true,
                    format!("Invalid homeserver public key: {}", error),
                )
            }
        };

        let signer = client.signer(keypair);
        match signer
            .pkdns()
            .publish_homeserver_force(Some(&homeserver_public_key))
            .await
        {
            Ok(_) => {
                create_response_vector(false, "Homeserver republished successfully".to_string())
            }
            Err(error) => {
                create_response_vector(true, format!("Failed to republish homeserver: {}", error))
            }
        }
    })
}

#[uniffi::export]
pub fn sign_in(secret_key: String, client_id: String) -> Vec<String> {
    sign_in_grant(secret_key, client_id)
}

#[uniffi::export]
pub fn sign_in_grant(secret_key: String, client_id: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        let client = get_pubky_client();
        let keypair = match get_keypair_from_secret_key(&secret_key) {
            Ok(keypair) => keypair,
            Err(error) => return create_response_vector(true, error),
        };
        let signer = client.signer(keypair);
        let client_id = match parse_client_id(&client_id) {
            Ok(client_id) => client_id,
            Err(error) => return create_response_vector(true, error),
        };
        match signer.signin(client_id).await {
            Ok(session) => {
                let grant_secret = match export_grant_session_secret(&session).await {
                    Ok(secret) => secret,
                    Err(error) => return create_response_vector(true, error),
                };
                let session_data =
                    match session_to_json_with_grant_secret(&session, &grant_secret).await {
                        Ok(data) => data,
                        Err(error) => return create_response_vector(true, error),
                    };
                create_response_vector(false, session_data)
            }
            Err(error) => create_response_vector(true, format!("Failed to sign in: {}", error)),
        }
    })
}

#[uniffi::export]
pub fn sign_out(session_secret: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        let pubky_client = get_pubky_client();

        let session = match pubky_client.restore_session(&session_secret).await {
            Ok(session) => session,
            Err(error) => {
                return create_response_vector(true, format!("Failed to import session: {}", error))
            }
        };

        // Sign out
        match session.signout().await {
            Ok(_) => create_response_vector(false, "Sign out success".to_string()),
            Err((error, _)) => {
                create_response_vector(true, format!("Failed to sign out: {}", error))
            }
        }
    })
}

#[uniffi::export]
pub fn list_grants(session_secret: String) -> Result<String, PubkyCoreError> {
    TOKIO_RUNTIME.block_on(async {
        let session = get_pubky_client().restore_session(&session_secret).await?;
        let grants = GrantManager::new(&session).list().await?;
        Ok(serde_json::to_string(&grants)?)
    })
}

#[uniffi::export]
pub fn revoke_grant(session_secret: String, grant_id: String) -> Vec<String> {
    let grant_id = match GrantId::try_from(grant_id) {
        Ok(grant_id) => grant_id,
        Err(error) => return create_response_vector(true, format!("Invalid grant id: {}", error)),
    };

    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        let pubky_client = get_pubky_client();
        let session = match pubky_client.restore_session(&session_secret).await {
            Ok(session) => session,
            Err(error) => {
                return create_response_vector(true, format!("Failed to import session: {}", error))
            }
        };

        match GrantManager::new(&session).revoke(&grant_id).await {
            Ok(()) => create_response_vector(false, "Grant revoked".to_string()),
            Err(error) => {
                create_response_vector(true, format!("Failed to revoke grant: {}", error))
            }
        }
    })
}

#[uniffi::export]
pub fn revalidate_session(session_secret: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        let pubky_client = get_pubky_client();
        let session = match pubky_client.restore_session(&session_secret).await {
            Ok(session) => session,
            Err(error) => {
                return create_response_vector(true, format!("Failed to import session: {}", error))
            }
        };

        // Revalidate returns the session info if still valid, None if expired
        match session.revalidate().await {
            Ok(Some(_session_info)) => {
                let grant_secret = match export_grant_session_secret(&session).await {
                    Ok(secret) => secret,
                    Err(_) => match export_cookie_session_secret(&session) {
                        Ok(secret) => {
                            return create_response_vector(
                                false,
                                session_to_json_with_cookie_secret(&session, &secret),
                            )
                        }
                        Err(error) => return create_response_vector(true, error),
                    },
                };
                match session_to_json_with_grant_secret(&session, &grant_secret).await {
                    Ok(data) => create_response_vector(false, data),
                    Err(error) => create_response_vector(true, error),
                }
            }
            Ok(None) => create_response_vector(
                true,
                "Session is no longer valid (expired or invalidated)".to_string(),
            ),
            Err(error) => {
                create_response_vector(true, format!("Failed to revalidate session: {}", error))
            }
        }
    })
}

// Note: put() now requires authentication via a session.
// To use put, you must first sign in to get a session, then use the session storage.
// This function is kept for backward compatibility but requires a secret_key to authenticate.
#[uniffi::export]
pub fn put(url: String, content: String, secret_key: String, client_id: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    let content_bytes = content.into_bytes();
    runtime.block_on(async {
        let client = get_pubky_client();
        let keypair = match get_keypair_from_secret_key(&secret_key) {
            Ok(keypair) => keypair,
            Err(error) => return create_response_vector(true, error),
        };

        let signer = client.signer(keypair);
        let client_id = match parse_client_id(&client_id) {
            Ok(client_id) => client_id,
            Err(error) => return create_response_vector(true, error),
        };
        let session = match signer.signin(client_id).await {
            Ok(session) => session,
            Err(error) => {
                return create_response_vector(true, format!("Failed to sign in: {}", error))
            }
        };

        let trimmed_url = url.trim_end_matches('/');
        // Extract the path from the URL (remove the protocol and host)
        let path = if let Some(path_start) = trimmed_url.find("/pub/") {
            &trimmed_url[path_start..]
        } else {
            return create_response_vector(true, "Invalid URL: must contain /pub/".to_string());
        };

        match session.storage().put(path, content_bytes).await {
            Ok(_) => create_response_vector(false, trimmed_url.to_string()),
            Err(error) => create_response_vector(true, format!("Failed to put: {}", error)),
        }
    })
}

#[uniffi::export]
pub fn get(url: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        let client = get_pubky_client();
        let trimmed_url = url.trim_end_matches('/');

        // Use public storage for unauthenticated reads
        let public_storage = client.public_storage();
        let response = match public_storage.get(trimmed_url).await {
            Ok(res) => res,
            Err(e) => return create_response_vector(true, format!("Request failed: {}", e)),
        };

        let bytes = match response.bytes().await {
            Ok(b) => b,
            Err(e) => {
                return create_response_vector(true, format!("Error reading response: {}", e))
            }
        };
        match str::from_utf8(&bytes) {
            Ok(s) => create_response_vector(false, s.to_string()),
            Err(_) => {
                let base64_str = base64_engine.encode(&bytes);
                create_response_vector(false, format!("base64:{}", base64_str))
            }
        }
    })
}

/**
* Resolve a signed packet from a public key
* @param public_key The public key to resolve
* @returns A vector with two elements: the first element is a boolean indicating success or failure,
* and the second element is the response data (either an error message or the resolved signed packet)
**/
#[uniffi::export]
pub fn resolve(public_key: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        // pubky::PublicKey accepts both bare z32 and "pubky"-prefixed input.
        let public_key = match PublicKey::try_from(public_key.as_str()) {
            Ok(key) => key,
            Err(e) => {
                return create_response_vector(true, format!("Invalid zbase32 encoded key: {}", e))
            }
        };
        let client = get_pubky_client();

        match client
            .client()
            .pkarr()
            .resolve(&public_key, ResolvePolicy::CacheFirst)
            .await
        {
            Ok(signed_packet) => {
                let all_records: Vec<_> = signed_packet.all_resource_records().collect();
                // Convert each ResourceRecord to a JSON value
                let json_records: Vec<serde_json::Value> = all_records
                    .iter()
                    .map(|record| resource_record_to_json(record))
                    .collect();

                let bytes = signed_packet.as_bytes();
                let public_key = &bytes[..32];
                let signature = &bytes[32..96];
                let timestamp = signed_packet.timestamp().as_u64().to_be_bytes();
                let dns_packet = &bytes[104..];
                let hex: String = hex::encode(&bytes);

                let json_obj = json!({
                    "signed_packet": hex,
                    "public_key": base64_engine.encode(public_key),
                    "signature": base64_engine.encode(signature),
                    "timestamp": timestamp,
                    "last_seen": signed_packet.last_seen().as_u64().to_be_bytes(),
                    "dns_packet": base64_engine.encode(dns_packet),
                    "records": json_records
                });

                let json_str = serde_json::to_string(&json_obj)
                    .expect("Failed to convert JSON object to string");

                create_response_vector(false, json_str)
            }
            Err(e) => create_response_vector(true, format!("No signed packet found: {}", e)),
        }
    })
}

#[uniffi::export]
pub fn publish(record_name: String, record_content: String, secret_key: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        let client = get_pubky_client();

        let keypair = match get_keypair_from_secret_key(&secret_key) {
            Ok(keypair) => keypair,
            Err(error) => return create_response_vector(true, error),
        };

        let mut packet = dns::Packet::new_reply(0);

        let dns_name = match dns::Name::new(&record_name) {
            Ok(name) => name,
            Err(e) => {
                return create_response_vector(true, format!("Failed to create DNS name: {}", e))
            }
        };

        let record_content_str: &str = record_content.as_str();

        let txt_record = match record_content_str.try_into() {
            Ok(value) => RData::TXT(value),
            Err(e) => {
                return create_response_vector(
                    true,
                    format!("Failed to convert string to TXT record: {}", e),
                )
            }
        };

        packet.answers.push(dns::ResourceRecord::new(
            dns_name,
            dns::CLASS::IN,
            30,
            txt_record,
        ));

        match SignedPacket::new(&keypair, &packet.answers, Timestamp::now()) {
            Ok(signed_packet) => match client.client().pkarr().publish(&signed_packet).await {
                Ok(_) => create_response_vector(false, keypair.public_key().z32()),
                Err(e) => create_response_vector(true, format!("Failed to publish: {}", e)),
            },
            Err(e) => {
                create_response_vector(true, format!("Failed to create signed packet: {}", e))
            }
        }
    })
}
#[uniffi::export]
pub fn list(url: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        let client = get_pubky_client();
        // Ensure URL ends with / for directory listings
        let mut trimmed_url = url.trim_end_matches('/').to_string();
        trimmed_url.push('/');

        // Use public storage for unauthenticated listings
        let public_storage = client.public_storage();
        let list_builder = match public_storage.list(&trimmed_url) {
            Ok(list) => list,
            Err(error) => {
                return create_response_vector(
                    true,
                    format!("Failed to create list builder: {}", error),
                )
            }
        };

        let resources = match list_builder.send().await {
            Ok(res) => res,
            Err(error) => {
                return create_response_vector(
                    true,
                    format!("Failed to send list request: {}", error),
                )
            }
        };

        // Convert resources to strings
        let resource_strings: Vec<String> = resources.iter().map(|r| r.to_pubky_url()).collect();
        let json_string = match serde_json::to_string(&resource_strings) {
            Ok(json) => json,
            Err(error) => {
                return create_response_vector(true, format!("Failed to serialize JSON: {}", error))
            }
        };
        create_response_vector(false, json_string)
    })
}

/// Format an error together with its full `source()` chain.
///
/// reqwest/pubky errors only show their top-level message via `Display` (e.g.
/// "error sending request for url (...)"), hiding the real cause (TLS/cert, connect,
/// dns) in the source chain. Walking it surfaces e.g. "...: invalid peer certificate:
/// NotValidYet", which is what we need to diagnose device-specific transport failures.
fn full_error_chain<E: std::error::Error>(error: &E) -> String {
    let mut out = error.to_string();
    let mut source = error.source();
    while let Some(e) = source {
        out.push_str(": ");
        out.push_str(&e.to_string());
        source = e.source();
    }
    out
}

#[uniffi::export]
pub fn auth(url: String, secret_key: String) -> Vec<String> {
    approve_auth(url, secret_key, None)
}

/// Approve only the requested capabilities selected by the user.
///
/// `approved_capabilities` uses Pubky's comma-separated `scope:actions`
/// format. Parent grants require a nonempty selection of at most 4096 bytes.
#[uniffi::export]
pub fn auth_with_capabilities(
    url: String,
    secret_key: String,
    approved_capabilities: String,
) -> Vec<String> {
    match Capabilities::try_from(approved_capabilities.as_str()) {
        Ok(caps) => approve_auth(url, secret_key, Some(caps)),
        Err(error) => {
            create_response_vector(true, format!("Invalid approved capabilities: {error}"))
        }
    }
}

fn approve_auth(url: String, secret_key: String, approved: Option<Capabilities>) -> Vec<String> {
    TOKIO_RUNTIME.block_on(async {
        let keypair = match get_keypair_from_secret_key(&secret_key) {
            Ok(keypair) => keypair,
            Err(error) => return create_response_vector(true, error),
        };

        // SDK 0.20 signs parent grants without checking the homeserver's capability limits.
        if let Ok(link) = url.parse::<ParentGrantDeepLink>() {
            let caps = approved.as_ref().unwrap_or(&link.params().capabilities);
            if let Err(error) = pubky_common::auth::grant::check_delegated_caps(caps.as_slice()) {
                return create_response_vector(true, format!("Authorization failure: {error}"));
            }
        }

        let signer = get_pubky_client().signer(keypair);
        let result = match approved {
            Some(caps) => signer.approve_auth_with_capabilities(&url, &caps).await,
            None => signer.approve_auth(&url).await,
        };
        match result {
            Ok(_) => create_response_vector(false, "Authorization success".to_string()),
            Err(error) => create_response_vector(
                true,
                format!("Authorization failure: {}", full_error_chain(&error)),
            ),
        }
    })
}

#[uniffi::export]
pub fn parse_auth_url(url: String) -> Vec<String> {
    let parsed_details = match parse_pubky_auth_url(&url) {
        Ok(details) => details,
        Err(error) => return create_response_vector(true, error),
    };
    match pubky_auth_details_to_json(&parsed_details) {
        Ok(json) => create_response_vector(false, json),
        Err(error) => create_response_vector(true, error),
    }
}

#[uniffi::export]
pub fn parse_deep_link(url: String) -> Vec<String> {
    let parsed_details = match parse_pubky_deep_link(&url) {
        Ok(details) => details,
        Err(error) => return create_response_vector(true, error),
    };
    match pubky_deep_link_details_to_json(&parsed_details) {
        Ok(json) => create_response_vector(false, json),
        Err(error) => create_response_vector(true, error),
    }
}

#[uniffi::export]
pub fn create_recovery_file(secret_key: String, passphrase: String) -> Vec<String> {
    if secret_key.is_empty() || passphrase.is_empty() {
        return create_response_vector(
            true,
            "Secret key and passphrase must not be empty".to_string(),
        );
    }
    let keypair = match get_keypair_from_secret_key(&secret_key) {
        Ok(keypair) => keypair,
        Err(error) => return create_response_vector(true, error),
    };
    let recovery_file_bytes = recovery_file::create_recovery_file(&keypair, &passphrase);
    let recovery_file = base64_engine.encode(&recovery_file_bytes);
    create_response_vector(false, recovery_file)
}

#[uniffi::export]
pub fn decrypt_recovery_file(recovery_file: String, passphrase: String) -> Vec<String> {
    if recovery_file.is_empty() || passphrase.is_empty() {
        return create_response_vector(
            true,
            "Recovery file and passphrase must not be empty".to_string(),
        );
    }
    let recovery_file_bytes = match base64_engine.decode(&recovery_file) {
        Ok(bytes) => bytes,
        Err(error) => {
            return create_response_vector(
                true,
                format!("Failed to decode recovery file: {}", error),
            )
        }
    };
    let keypair = match recovery_file::decrypt_recovery_file(&recovery_file_bytes, &passphrase) {
        Ok(keypair) => keypair,
        Err(_) => {
            return create_response_vector(true, "Failed to decrypt recovery file".to_string())
        }
    };
    let secret_key = get_secret_key_from_keypair(&keypair);
    create_response_vector(false, secret_key)
}

#[uniffi::export]
pub fn get_homeserver(pubky: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        let client = get_pubky_client();
        let public_key = match PublicKey::try_from(pubky.as_str()) {
            Ok(key) => key,
            Err(error) => {
                return create_response_vector(true, format!("Invalid public key: {}", error))
            }
        };

        match client.get_homeserver_of(&public_key).await {
            Ok(Some(homeserver)) => create_response_vector(false, homeserver.z32()),
            Ok(None) => {
                create_response_vector(true, "No homeserver found for this public key".to_string())
            }
            Err(error) => {
                create_response_vector(true, format!("Failed to get homeserver: {}", error))
            }
        }
    })
}

#[uniffi::export]
pub fn generate_mnemonic_phrase() -> Vec<String> {
    match generate_mnemonic() {
        Ok(mnemonic) => create_response_vector(false, mnemonic),
        Err(error) => create_response_vector(true, error),
    }
}

#[uniffi::export]
pub fn mnemonic_phrase_to_keypair(mnemonic_phrase: String) -> Vec<String> {
    match mnemonic_to_keypair(&mnemonic_phrase) {
        Ok(keypair) => match keypair_to_json_string(&keypair, None) {
            Ok(json_str) => create_response_vector(false, json_str),
            Err(error) => create_response_vector(true, error),
        },
        Err(error) => create_response_vector(true, error),
    }
}

#[uniffi::export]
pub fn generate_mnemonic_phrase_and_keypair() -> Vec<String> {
    match generate_mnemonic_and_keypair() {
        Ok((mnemonic, keypair)) => match keypair_to_json_string(&keypair, Some(&mnemonic)) {
            Ok(json_str) => create_response_vector(false, json_str),
            Err(error) => create_response_vector(true, error),
        },
        Err(error) => create_response_vector(true, error),
    }
}

#[uniffi::export]
pub fn validate_mnemonic_phrase(mnemonic_phrase: String) -> Vec<String> {
    let is_valid = validate_mnemonic(&mnemonic_phrase);
    create_response_vector(false, is_valid.to_string())
}

#[uniffi::export]
pub fn start_auth_flow(capabilities_str: String, client_id: String) -> Vec<String> {
    start_grant_auth_flow(capabilities_str, client_id)
}

#[uniffi::export]
pub fn start_grant_auth_flow(capabilities_str: String, client_id: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        let caps = match Capabilities::try_from(capabilities_str.as_str()) {
            Ok(caps) => caps,
            Err(e) => return create_response_vector(true, format!("Invalid capabilities: {}", e)),
        };

        let pubky_client = get_pubky_client();
        let http_client = pubky_client.client().clone();
        let client_id = match parse_client_id(&client_id) {
            Ok(client_id) => client_id,
            Err(error) => return create_response_vector(true, error),
        };

        let flow = match PubkyGrantAuthFlow::builder(&caps, AuthFlowKind::signin(), client_id)
            .client(http_client)
            .start()
        {
            Ok(flow) => flow,
            Err(e) => {
                return create_response_vector(true, format!("Failed to start auth flow: {}", e))
            }
        };

        let auth_url = flow.authorization_url().to_string();

        GRANT_AUTH_FLOW.lock().unwrap().replace(Some(flow));

        create_response_vector(false, auth_url)
    })
}

#[uniffi::export]
pub fn await_auth_approval() -> Vec<String> {
    await_grant_auth_approval()
}

#[uniffi::export]
pub fn await_grant_auth_approval() -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        let flow = {
            let mut guard = GRANT_AUTH_FLOW.lock().unwrap();
            guard.flow.take()
        };

        let flow = match flow {
            Some(f) => f,
            None => return create_response_vector(true, "No auth flow in progress".to_string()),
        };

        match flow.await_approval().await {
            Ok(session) => {
                let grant_secret = match export_grant_session_secret(&session).await {
                    Ok(secret) => secret,
                    Err(error) => return create_response_vector(true, error),
                };
                let session_data =
                    match session_to_json_with_grant_secret(&session, &grant_secret).await {
                        Ok(data) => data,
                        Err(error) => return create_response_vector(true, error),
                    };
                create_response_vector(false, session_data)
            }
            Err(e) => create_response_vector(true, format!("Auth approval failed: {}", e)),
        }
    })
}

#[uniffi::export]
pub fn put_with_session(url: String, content: String, session_secret: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    let content_bytes = content.into_bytes();
    runtime.block_on(async {
        let pubky_client = get_pubky_client();
        let session = match pubky_client.restore_session(&session_secret).await {
            Ok(s) => s,
            Err(e) => {
                return create_response_vector(true, format!("Failed to import session: {}", e))
            }
        };

        let trimmed_url = url.trim_end_matches('/');
        let path = if let Some(path_start) = trimmed_url.find("/pub/") {
            &trimmed_url[path_start..]
        } else {
            return create_response_vector(true, "Invalid URL: must contain /pub/".to_string());
        };

        match session.storage().put(path, content_bytes).await {
            Ok(_) => create_response_vector(false, trimmed_url.to_string()),
            Err(e) => create_response_vector(true, format!("Failed to put: {}", e)),
        }
    })
}

#[uniffi::export]
pub fn delete_with_session(url: String, session_secret: String) -> Vec<String> {
    let runtime = TOKIO_RUNTIME.clone();
    runtime.block_on(async {
        let pubky_client = get_pubky_client();
        let session = match pubky_client.restore_session(&session_secret).await {
            Ok(s) => s,
            Err(e) => {
                return create_response_vector(true, format!("Failed to import session: {}", e))
            }
        };

        let trimmed_url = url.trim_end_matches('/');
        let path = if let Some(path_start) = trimmed_url.find("/pub/") {
            &trimmed_url[path_start..]
        } else {
            return create_response_vector(true, "Invalid URL: must contain /pub/".to_string());
        };

        match session.storage().delete(path).await {
            Ok(_) => create_response_vector(false, "Deleted successfully".to_string()),
            Err(e) => create_response_vector(true, format!("Failed to delete: {}", e)),
        }
    })
}

#[cfg(test)]
mod event_notifier_tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn generate_secret_key_leaves_no_task_behind() {
        const CHILD: &str = "PUBKYCORE_TASK_COUNT_CHILD";
        // Other tests share the runtime, so count its tasks in a process
        // that runs only this test.
        if std::env::var_os(CHILD).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "event_notifier_tests::generate_secret_key_leaves_no_task_behind",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            // libtest also exits successfully when --exact matches no test,
            // so require that exactly this one test ran and passed.
            assert!(
                out.status.success() && stdout.contains("test result: ok. 1 passed;"),
                "child run failed or did not run exactly one test\n\
                 --- stdout ---\n{stdout}\n--- stderr ---\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        let before = TOKIO_RUNTIME.metrics().num_alive_tasks();
        for _ in 0..200 {
            assert_eq!(generate_secret_key()[0], "false");
        }
        // Before the fix every call left one task running forever.
        assert_eq!(TOKIO_RUNTIME.metrics().num_alive_tasks(), before);
    }

    struct RemovesItself {
        notifier: Arc<EventNotifier>,
        calls: mpsc::Sender<String>,
    }

    impl EventListener for RemovesItself {
        fn on_event_occurred(&self, event_data: String) {
            self.notifier.remove_listener();
            let _ = self.calls.send(event_data);
        }
    }

    #[test]
    fn listener_can_remove_itself_from_its_callback() {
        let notifier = Arc::new(EventNotifier::new());
        let (calls, received) = mpsc::channel();
        notifier.set_listener(Box::new(RemovesItself {
            notifier: notifier.clone(),
            calls,
        }));
        let (done, finished) = mpsc::channel();
        let notifying = notifier.clone();
        std::thread::spawn(move || {
            notifying.notify_event("first".into());
            notifying.notify_event("second".into());
            let _ = done.send(());
        });
        finished
            .recv_timeout(Duration::from_secs(5))
            .expect("notify_event deadlocked");
        assert_eq!(received.try_iter().collect::<Vec<_>>(), vec!["first"]);
    }
}
