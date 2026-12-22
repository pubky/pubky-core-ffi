//! Construction of the process-wide Pubky client.
//!
//! The initial client, `configure_client` and `switch_network` all build
//! through [`ClientSettings::build`], so a setting applied on one path is kept
//! when another path replaces the client. Certificate trust and TLS setup are
//! the Pubky SDK's defaults on every path, except that on Android pkarr relay
//! requests use the client from [`relay_tls`].

use crate::{PubkyClientConfig, PubkyCoreError};
use once_cell::sync::Lazy;
use pubky::{Pubky, PubkyHttpClient, PubkyHttpClientBuilder};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// Only this module builds clients, so the relay TLS policy lives beside it.
#[cfg(any(target_os = "android", test))]
#[path = "relay_tls.rs"]
mod relay_tls;

/// The network the client resolves keys and records on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum ClientNetwork {
    #[default]
    Mainnet,
    /// A Pubky testnet. `None` is the SDK's default host, `localhost`.
    Testnet { host: Option<String> },
}

/// Mainnet PKARR discovery. None uses the SDK relay defaults, an empty list disables relays.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DiscoveryConfig {
    pub use_dht: bool,
    pub relays: Option<Vec<String>>,
    pub relay_timeout_ms: Option<u64>,
}

impl DiscoveryConfig {
    fn apply(&self, builder: &mut PubkyHttpClientBuilder) -> Result<(), PubkyCoreError> {
        if (!self.use_dht && self.relays.as_ref().is_some_and(Vec::is_empty))
            || self.relay_timeout_ms == Some(0)
        {
            return Err(PubkyCoreError::Validation {
                details: "Discovery requires a route and a positive timeout".into(),
            });
        }
        let mut result = Ok(());
        builder.pkarr(|p| {
            if !self.use_dht {
                p.no_dht();
            }
            if let Some(relays) = &self.relays {
                if relays.is_empty() {
                    p.no_relays();
                } else if p
                    .relays(&relays.iter().map(|r| relay_base(r)).collect::<Vec<_>>())
                    .is_err()
                {
                    result = Err(PubkyCoreError::Validation {
                        details: "Invalid PKARR relay URL".into(),
                    });
                }
            }
            if let Some(ms) = self.relay_timeout_ms {
                p.relay_request_timeout(Duration::from_millis(ms));
            }
            p
        });
        result
    }
}

/// pkarr appends the key as a path segment, so a prefix ending in `/` would
/// request `/prefix//<key>`. Drop trailing separators after a non-root path.
fn relay_base(relay: &str) -> String {
    match url::Url::parse(relay) {
        Ok(mut url) if url.path().len() > 1 && url.path().ends_with('/') => {
            let path = url.path().trim_end_matches('/').to_owned();
            url.set_path(&path);
            url.into()
        }
        _ => relay.to_owned(),
    }
}

/// Replace the client and set mainnet discovery explicitly. Testnet uses its local routes.
#[uniffi::export]
pub fn configure_client_discovery(
    config: PubkyClientConfig,
    discovery: DiscoveryConfig,
) -> Result<(), PubkyCoreError> {
    let mut settings = ClientSettings::try_from(config)?;
    if settings.network != ClientNetwork::Mainnet {
        return Err(PubkyCoreError::Validation {
            details: "Custom discovery requires mainnet".into(),
        });
    }
    settings.discovery = Some(discovery);
    NETWORK_CLIENT.rebuild(|_| Ok(settings))
}

/// Everything the bindings set when building a client. The default is
/// `PubkyHttpClient::new()`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ClientSettings {
    pub(crate) network: ClientNetwork,
    discovery: Option<DiscoveryConfig>,
    pub(crate) request_timeout: Option<Duration>,
    pub(crate) read_timeout: Option<Duration>,
    pub(crate) pool_max_idle_per_host: Option<usize>,
    pub(crate) max_error_body_bytes: Option<usize>,
    pub(crate) user_agent_extra: Option<String>,
}

fn platform_usize(value: u64, name: &str) -> Result<usize, PubkyCoreError> {
    usize::try_from(value).map_err(|_| PubkyCoreError::Validation {
        details: format!("{name} exceeds the platform limit"),
    })
}

impl TryFrom<PubkyClientConfig> for ClientSettings {
    type Error = PubkyCoreError;

    fn try_from(config: PubkyClientConfig) -> Result<Self, Self::Error> {
        let network = match config.testnet_host {
            Some(host) if host.trim().is_empty() => {
                return Err(PubkyCoreError::Validation {
                    details: "testnet_host must not be empty".to_string(),
                })
            }
            Some(host) => ClientNetwork::Testnet { host: Some(host) },
            None if config.use_testnet => ClientNetwork::Testnet { host: None },
            None => ClientNetwork::Mainnet,
        };
        Ok(Self {
            network,
            discovery: None,
            request_timeout: config.request_timeout_ms.map(Duration::from_millis),
            read_timeout: config.read_timeout_ms.map(Duration::from_millis),
            pool_max_idle_per_host: config
                .pool_max_idle_per_host
                .map(|max| platform_usize(max, "pool_max_idle_per_host"))
                .transpose()?,
            max_error_body_bytes: config
                .max_error_body_bytes
                .map(|limit| platform_usize(limit, "max_error_body_bytes"))
                .transpose()?,
            user_agent_extra: config.user_agent_extra,
        })
    }
}

impl ClientSettings {
    fn builder(&self) -> PubkyHttpClientBuilder {
        let mut builder = PubkyHttpClient::builder();
        match &self.network {
            ClientNetwork::Mainnet => {}
            ClientNetwork::Testnet { host: None } => {
                builder.testnet();
            }
            ClientNetwork::Testnet { host: Some(host) } => {
                builder.testnet_with_host(host);
            }
        }
        if let Some(timeout) = self.request_timeout {
            builder.request_timeout(timeout);
        }
        if let Some(timeout) = self.read_timeout {
            builder.read_timeout(timeout);
        }
        if let Some(max) = self.pool_max_idle_per_host {
            builder.pool_max_idle_per_host(max);
        }
        if let Some(limit) = self.max_error_body_bytes {
            builder.max_error_body_bytes(limit);
        }
        if let Some(extra) = &self.user_agent_extra {
            builder.user_agent_extra(extra.clone());
        }
        builder
    }

    /// The only place the bindings build a `PubkyHttpClient`.
    ///
    /// The SDK panics on some inputs, for example a testnet host that makes an
    /// invalid relay URL. Such a panic is returned as a `Build` error, so the
    /// caller gets an error result instead of an unwinding panic, and keeps its
    /// current client.
    pub(crate) fn build(&self) -> Result<PubkyHttpClient, PubkyCoreError> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.build_client()))
            .unwrap_or_else(|_| {
                Err(PubkyCoreError::Build {
                    details: "The Pubky client could not be built from these settings".to_string(),
                })
            })
    }

    fn build_client(&self) -> Result<PubkyHttpClient, PubkyCoreError> {
        #[allow(unused_mut)]
        let mut builder = self.builder();
        if self.network == ClientNetwork::Mainnet {
            if let Some(discovery) = &self.discovery {
                discovery.apply(&mut builder)?;
            }
        }
        #[cfg(target_os = "android")]
        {
            let relay_http =
                relay_tls::relay_http_client().map_err(|error| PubkyCoreError::Build {
                    details: format!("pkarr relay HTTP client: {error}"),
                })?;
            builder.pkarr(|pkarr| pkarr.reqwest_client(relay_http));
        }
        Ok(builder.build()?)
    }
}

pub struct NetworkClient {
    /// `None` until the first client is needed. Configuring before then builds
    /// only the requested client, so a relay-only app never starts the default
    /// DHT node. Held only to read the client or to swap in a built one.
    state: Mutex<Option<NetworkState>>,
    /// Held while a client is built, so builds apply in order.
    rebuild_lock: Mutex<()>,
}

struct NetworkState {
    sessions: crate::session::Registry,
    settings: ClientSettings,
    client: Arc<Pubky>,
    http: PubkyHttpClient,
}

impl NetworkState {
    fn build(settings: ClientSettings) -> Result<Self, PubkyCoreError> {
        let http = settings.build()?;
        Ok(Self {
            settings,
            sessions: Default::default(),
            client: Arc::new(Pubky::with_client(http.clone())),
            http,
        })
    }

    fn initial() -> Self {
        #[cfg(test)]
        if let Some(http) = TEST_HTTP.get() {
            return Self {
                sessions: Default::default(),
                settings: ClientSettings::default(),
                client: Arc::new(Pubky::with_client(http.clone())),
                http: http.clone(),
            };
        }
        Self::build(ClientSettings::default()).expect("the default Pubky client must build")
    }
}

impl NetworkClient {
    fn new() -> Self {
        Self {
            state: Mutex::new(None),
            rebuild_lock: Mutex::new(()),
        }
    }

    /// Hold while building a client. Guards no data, so a panic in an earlier
    /// build leaves nothing to repair.
    fn lock_rebuild(&self) -> std::sync::MutexGuard<'_, ()> {
        self.rebuild_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn with_state<T>(&self, read: impl FnOnce(&NetworkState) -> T) -> T {
        if let Some(current) = self.state.lock().unwrap().as_ref() {
            return read(current);
        }
        // The first client is built like a rebuild, so a `configure` already
        // running is waited for and its client is used instead of the default.
        let _rebuilding = self.lock_rebuild();
        if self.state.lock().unwrap().is_none() {
            let initial = NetworkState::initial();
            self.state.lock().unwrap().get_or_insert(initial);
        }
        read(self.state.lock().unwrap().as_ref().unwrap())
    }

    /// Build a client from settings derived from the current ones, or from the
    /// defaults before the first client. Rebuilds run one at a time, so
    /// concurrent changes apply in order and none is lost. Readers keep the
    /// current client while a rebuild runs and see the new one once it is
    /// swapped in. A failed build keeps the current client.
    fn rebuild(
        &self,
        update: impl FnOnce(&ClientSettings) -> Result<ClientSettings, PubkyCoreError>,
    ) -> Result<(), PubkyCoreError> {
        let _rebuilding = self.lock_rebuild();
        let current = self
            .state
            .lock()
            .unwrap()
            .as_ref()
            .map(|state| state.settings.clone())
            .unwrap_or_default();
        let next = NetworkState::build(update(&current)?)?;
        *self.state.lock().unwrap() = Some(next);
        Ok(())
    }

    /// Switch between mainnet and the default `localhost` testnet. Settings
    /// from `configure` other than the network are kept.
    pub fn switch_network(&self, use_testnet: bool) -> Result<(), PubkyCoreError> {
        self.rebuild(|current| {
            Ok(ClientSettings {
                network: if use_testnet {
                    ClientNetwork::Testnet { host: None }
                } else {
                    ClientNetwork::Mainnet
                },
                ..current.clone()
            })
        })
    }

    /// Replace every setting, including the network.
    pub fn configure(&self, config: PubkyClientConfig) -> Result<(), PubkyCoreError> {
        let settings = ClientSettings::try_from(config)?;
        self.rebuild(|_| Ok(settings))
    }

    /// The current client with its own session registry. Sessions restored
    /// through one client are never handed out for another.
    pub(crate) fn scope(&self) -> (Arc<Pubky>, crate::session::Registry) {
        self.with_state(|state| (state.client.clone(), state.sessions.clone()))
    }

    /// The session registry of `client`, if it is still the current client.
    pub(crate) fn registry_for(
        &self,
        client: &Arc<Pubky>,
    ) -> Result<crate::session::Registry, PubkyCoreError> {
        let (current, registry) = self.scope();
        if Arc::ptr_eq(client, &current) {
            Ok(registry)
        } else {
            Err(PubkyCoreError::State {
                details: "The session belongs to a client that has since been replaced"
                    .to_string(),
            })
        }
    }

    pub fn get_client(&self) -> Arc<Pubky> {
        self.with_state(|state| state.client.clone())
    }

    pub fn get_http_client(&self) -> PubkyHttpClient {
        self.with_state(|state| state.http.clone())
    }

    #[cfg(test)]
    fn settings(&self) -> ClientSettings {
        self.with_state(|state| state.settings.clone())
    }
}

// Inject an ephemeral client before the first binding call in isolated tests.
#[cfg(test)]
pub(crate) static TEST_HTTP: std::sync::OnceLock<PubkyHttpClient> = std::sync::OnceLock::new();

pub(crate) static NETWORK_CLIENT: Lazy<NetworkClient> = Lazy::new(NetworkClient::new);

pub fn get_pubky_client() -> Arc<Pubky> {
    NETWORK_CLIENT.get_client()
}

pub fn get_pubky_http_client() -> PubkyHttpClient {
    NETWORK_CLIENT.get_http_client()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Instant;

    #[test]
    fn discovery_rejects_unusable_routes_and_keeps_the_client() {
        let client = NetworkClient::new();
        let original = client.get_client();
        for discovery in [
            DiscoveryConfig {
                use_dht: false,
                relays: Some(vec![]),
                relay_timeout_ms: None,
            },
            DiscoveryConfig {
                use_dht: false,
                relays: Some(vec!["file:///tmp/not-a-relay".to_owned()]),
                relay_timeout_ms: None,
            },
            DiscoveryConfig {
                use_dht: true,
                relays: None,
                relay_timeout_ms: Some(0),
            },
        ] {
            assert!(client
                .rebuild(|old| Ok(ClientSettings {
                    discovery: Some(discovery),
                    ..old.clone()
                }))
                .is_err());
            assert!(Arc::ptr_eq(&original, &client.get_client()));
        }
        let discovery = DiscoveryConfig {
            use_dht: false,
            relays: Some(vec!["http://127.0.0.1:9".into()]),
            relay_timeout_ms: Some(500),
        };
        client
            .rebuild(|old| {
                Ok(ClientSettings {
                    discovery: Some(discovery),
                    ..old.clone()
                })
            })
            .unwrap();
        assert!(!Arc::ptr_eq(&original, &client.get_client()));
    }

    #[test]
    fn a_new_client_gets_its_own_session_registry() {
        let client = NetworkClient::new();
        let (_, before) = client.scope();
        assert!(client.switch_network(true).is_ok());
        assert!(!Arc::ptr_eq(&before, &client.scope().1));
        let (_, testnet) = client.scope();
        assert!(client
            .rebuild(|_| Err(PubkyCoreError::Validation {
                details: "rejected".into()
            }))
            .is_err());
        assert!(Arc::ptr_eq(&testnet, &client.scope().1));
    }

    #[test]
    fn only_the_current_client_can_register_sessions() {
        let client = NetworkClient::new();
        let (first, registry) = client.scope();
        assert!(Arc::ptr_eq(&client.registry_for(&first).unwrap(), &registry));
        client.switch_network(true).unwrap();
        assert!(client.registry_for(&first).is_err());
        let (current, registry) = client.scope();
        assert!(Arc::ptr_eq(&client.registry_for(&current).unwrap(), &registry));
    }

    #[test]
    fn configuring_first_builds_only_the_requested_client() {
        let client = NetworkClient::new();
        assert!(client.state.lock().unwrap().is_none());
        let discovery = DiscoveryConfig {
            use_dht: false,
            relays: Some(vec!["http://127.0.0.1:9".into()]),
            relay_timeout_ms: Some(500),
        };
        client
            .rebuild(|old| {
                assert_eq!(old, &ClientSettings::default());
                Ok(ClientSettings {
                    discovery: Some(discovery.clone()),
                    ..old.clone()
                })
            })
            .unwrap();
        assert_eq!(client.settings().discovery, Some(discovery));
    }

    fn configured() -> PubkyClientConfig {
        PubkyClientConfig {
            use_testnet: false,
            testnet_host: Some("10.0.2.2".to_string()),
            request_timeout_ms: Some(1_500),
            read_timeout_ms: Some(1_000),
            pool_max_idle_per_host: Some(2),
            max_error_body_bytes: Some(512),
            user_agent_extra: Some("pubkycore-client-test/1".to_string()),
        }
    }

    fn expected_settings(network: ClientNetwork) -> ClientSettings {
        ClientSettings {
            network,
            discovery: None,
            request_timeout: Some(Duration::from_millis(1_500)),
            read_timeout: Some(Duration::from_millis(1_000)),
            pool_max_idle_per_host: Some(2),
            max_error_body_bytes: Some(512),
            user_agent_extra: Some("pubkycore-client-test/1".to_string()),
        }
    }

    #[test]
    fn config_selects_network_as_before() {
        let network = |use_testnet, testnet_host: Option<&str>| {
            ClientSettings::try_from(PubkyClientConfig {
                use_testnet,
                testnet_host: testnet_host.map(str::to_string),
                ..PubkyClientConfig::default()
            })
            .unwrap()
            .network
        };
        assert_eq!(network(false, None), ClientNetwork::Mainnet);
        assert_eq!(network(true, None), ClientNetwork::Testnet { host: None });
        // A host selects that testnet with or without `use_testnet`.
        for use_testnet in [false, true] {
            assert_eq!(
                network(use_testnet, Some("example.test")),
                ClientNetwork::Testnet {
                    host: Some("example.test".to_string())
                }
            );
        }
        assert_eq!(
            ClientSettings::try_from(PubkyClientConfig::default()).unwrap(),
            ClientSettings::default()
        );
    }

    #[test]
    fn switching_network_keeps_configured_settings() {
        let client = NetworkClient::new();
        assert_eq!(client.settings(), ClientSettings::default());

        client.configure(configured()).unwrap();
        assert_eq!(
            client.settings(),
            expected_settings(ClientNetwork::Testnet {
                host: Some("10.0.2.2".to_string())
            })
        );

        client.switch_network(false).unwrap();
        assert_eq!(client.settings(), expected_settings(ClientNetwork::Mainnet));

        client.switch_network(true).unwrap();
        assert_eq!(
            client.settings(),
            expected_settings(ClientNetwork::Testnet { host: None })
        );

        // Configuring again replaces every setting.
        client.configure(PubkyClientConfig::default()).unwrap();
        assert_eq!(client.settings(), ClientSettings::default());
    }

    #[test]
    fn failed_configuration_keeps_the_current_client() {
        let client = NetworkClient::new();
        client.configure(configured()).unwrap();
        let before = client.get_client();

        let error = client
            .configure(PubkyClientConfig {
                request_timeout_ms: Some(u64::MAX),
                ..PubkyClientConfig::default()
            })
            .unwrap_err();
        assert!(matches!(error, PubkyCoreError::Build { .. }), "{error:?}");
        assert!(Arc::ptr_eq(&before, &client.get_client()));
        assert_eq!(
            client.settings(),
            expected_settings(ClientNetwork::Testnet {
                host: Some("10.0.2.2".to_string())
            })
        );
    }

    #[test]
    fn an_empty_testnet_host_is_rejected() {
        let error = ClientSettings::try_from(PubkyClientConfig {
            testnet_host: Some(" ".to_string()),
            ..PubkyClientConfig::default()
        })
        .unwrap_err();
        assert!(
            matches!(error, PubkyCoreError::Validation { .. }),
            "{error:?}"
        );
    }

    /// The SDK panics while building a client for an empty testnet host. The
    /// rebuild returns a `Build` error instead of unwinding, the current client
    /// stays in use and later configuration still works.
    #[test]
    fn a_panicking_build_keeps_the_current_client_usable() {
        let client = NetworkClient::new();
        client.configure(configured()).unwrap();
        let before = client.get_client();

        let error = client
            .rebuild(|current| {
                Ok(ClientSettings {
                    network: ClientNetwork::Testnet {
                        host: Some(String::new()),
                    },
                    ..current.clone()
                })
            })
            .unwrap_err();
        assert!(matches!(error, PubkyCoreError::Build { .. }), "{error:?}");
        assert!(!client.state.is_poisoned());
        assert!(Arc::ptr_eq(&before, &client.get_client()));
        assert_eq!(
            client.settings(),
            expected_settings(ClientNetwork::Testnet {
                host: Some("10.0.2.2".to_string())
            })
        );
        client.switch_network(false).unwrap();
        assert_eq!(client.settings().network, ClientNetwork::Mainnet);
    }

    /// Reading the client does not wait for a rebuild, and a second rebuild
    /// waits for the first and starts from its settings.
    #[test]
    fn reads_do_not_wait_for_a_rebuild() {
        use std::sync::mpsc;

        let client = Arc::new(NetworkClient::new());
        let before = client.get_client();
        let (entered, rebuild_entered) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let first = std::thread::spawn({
            let client = client.clone();
            move || {
                client.rebuild(|current| {
                    entered.send(()).unwrap();
                    released.recv().unwrap();
                    Ok(ClientSettings {
                        user_agent_extra: Some("first/1".to_string()),
                        ..current.clone()
                    })
                })
            }
        });
        rebuild_entered.recv().unwrap();

        // The first rebuild is blocked. Reads return the current client.
        let (read, reads_done) = mpsc::channel();
        let reader = std::thread::spawn({
            let client = client.clone();
            move || {
                read.send((client.get_client(), client.settings())).unwrap();
            }
        });
        let (during, settings) = reads_done
            .recv_timeout(Duration::from_secs(5))
            .expect("reading the client waited for a rebuild");
        reader.join().unwrap();
        assert!(Arc::ptr_eq(&before, &during));
        assert_eq!(settings, ClientSettings::default());

        // A second rebuild waits for the first instead of starting from the
        // settings the first is replacing.
        let (second_seen, seen) = mpsc::channel();
        let second = std::thread::spawn({
            let client = client.clone();
            move || {
                client.rebuild(|current| {
                    second_seen.send(current.clone()).unwrap();
                    Ok(ClientSettings {
                        network: ClientNetwork::Testnet { host: None },
                        ..current.clone()
                    })
                })
            }
        });
        assert!(
            seen.recv_timeout(Duration::from_millis(200)).is_err(),
            "a second rebuild ran during the first"
        );

        release.send(()).unwrap();
        first.join().unwrap().unwrap();
        let started_from = seen.recv_timeout(Duration::from_secs(5)).unwrap();
        second.join().unwrap().unwrap();
        assert_eq!(started_from.user_agent_extra.as_deref(), Some("first/1"));
        assert_eq!(
            client.settings(),
            ClientSettings {
                network: ClientNetwork::Testnet { host: None },
                user_agent_extra: Some("first/1".to_string()),
                ..ClientSettings::default()
            }
        );
        assert!(!Arc::ptr_eq(&before, &client.get_client()));
    }

    /// Runs `test` again in a child process whose proxy settings exempt
    /// loopback, and returns `true` inside that child, which then runs the
    /// test body. The SDK client reads proxy settings from the environment and
    /// offers no way to turn them off, and changing this process's environment
    /// would race with other tests. The parent fails the test if the child
    /// fails, runs no test, or does not finish within its own deadline.
    fn in_loopback_child(test: &str) -> bool {
        const CHILD: &str = "PUBKYCORE_LOOPBACK_CHILD";
        if std::env::var_os(CHILD).is_some() {
            return true;
        }
        let existing = ["NO_PROXY", "no_proxy"]
            .iter()
            .find_map(|name| std::env::var(name).ok())
            .filter(|value| !value.is_empty());
        let no_proxy = match existing {
            Some(value) => format!("{value},127.0.0.1,localhost"),
            None => "127.0.0.1,localhost".to_string(),
        };
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--test-threads=1"])
            .env(CHILD, "1")
            .env("NO_PROXY", &no_proxy)
            .env("no_proxy", &no_proxy)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        let timed_out = loop {
            if child.try_wait().unwrap().is_some() {
                break false;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                break true;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let out = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        // libtest also exits successfully when --exact matches no test, so
        // require that exactly this one test ran and passed.
        assert!(
            !timed_out && out.status.success() && stdout.contains("test result: ok. 1 passed;"),
            "child run failed, timed out ({timed_out}) or did not run exactly one test\n\
             --- stdout ---\n{stdout}\n--- stderr ---\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        false
    }

    /// A rebuilt client sends the configured user agent and enforces the
    /// configured deadline after a network switch, not only after `configure`.
    #[test]
    fn switched_client_applies_configured_http_settings() {
        if !in_loopback_child("client::tests::switched_client_applies_configured_http_settings") {
            return;
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = NetworkClient::new();
        client
            .configure(PubkyClientConfig {
                request_timeout_ms: Some(300),
                user_agent_extra: Some("pubkycore-client-test/1".to_string()),
                ..PubkyClientConfig::default()
            })
            .unwrap();
        client.switch_network(true).unwrap();
        client.switch_network(false).unwrap();
        let http = client.get_http_client();
        // Bounds each request independently of the client deadline under
        // test, so a missing deadline fails the test instead of hanging it.
        let send = |address: std::net::SocketAddr| {
            runtime.block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(5),
                    http.request(reqwest::Method::GET, &format!("http://{address}/"))
                        .send(),
                )
                .await
                .expect("the request outlived the test's own deadline")
            })
        };

        // Answers once and reports the request head it received.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut head = Vec::new();
            let mut buffer = [0; 1024];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buffer).unwrap();
                assert!(read > 0, "connection closed before the request head");
                head.extend_from_slice(&buffer[..read]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .unwrap();
            String::from_utf8(head).unwrap().to_ascii_lowercase()
        });
        let response = send(address).unwrap();
        assert!(response.status().is_success());
        let head = server.join().unwrap();
        assert!(
            head.lines().any(|line| line.starts_with("user-agent:")
                && line.ends_with(" pubkycore-client-test/1")),
            "{head}"
        );

        // Accepts the connection and never answers.
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = silent.local_addr().unwrap();
        let hold = std::thread::spawn(move || silent.accept().map(|(stream, _)| stream));
        let started = Instant::now();
        let error = send(address).expect_err("a silent server must time out");
        assert!(error.is_timeout(), "{error:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
        // The listener thread ends once it accepts, so this also shows that the
        // timeout came from the silent server rather than a proxy.
        assert!(
            hold.is_finished(),
            "the request never reached the silent server"
        );
    }
}

#[cfg(test)]
mod discovery_tests {
    use super::*;
    use pubky::pkarr::{Keypair, ResolvePolicy, SignedPacket};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    fn packet() -> SignedPacket {
        SignedPacket::builder()
            .txt(
                "test".try_into().unwrap(),
                "fixture".try_into().unwrap(),
                60,
            )
            .sign(&Keypair::random())
            .unwrap()
    }

    #[tokio::test]
    async fn relay_only_uses_the_supplied_relay_without_bootstrapping_dht() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/pkarr/", relay.local_addr().unwrap());
        let signed = packet();
        let payload = signed.to_relay_payload();
        let key = signed.public_key().to_z32();
        let server = tokio::spawn(async move {
            let (mut socket, _) = relay.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 8192);
                request.push(socket.read_u8().await.unwrap());
            }
            assert!(request.starts_with(format!("GET /pkarr/{key}?").as_bytes()));
            let headers=format!("HTTP/1.1 200 OK\r\nContent-Type: application/pkarr.org/relays#payload\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",payload.len());
            socket.write_all(headers.as_bytes()).await.unwrap();
            socket.write_all(&payload).await.unwrap();
        });
        let mut builder = PubkyHttpClient::builder();
        builder.pkarr(|p| p.bootstrap(&[udp.local_addr().unwrap()]));
        DiscoveryConfig {
            use_dht: false,
            relays: Some(vec![url]),
            relay_timeout_ms: Some(3000),
        }
        .apply(&mut builder)
        .unwrap();
        let client = builder.build().unwrap();
        let resolved = client
            .pkarr()
            .resolve(&signed.public_key(), ResolvePolicy::CacheFirst)
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(resolved.as_bytes(), signed.as_bytes());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), udp.recv(&mut [0; 1024]))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn dht_only_resolves_a_fresh_key_without_contacting_relays() {
        let net = mainline::Testnet::builder(5).build().unwrap();
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", relay.local_addr().unwrap());
        let build = || {
            let mut builder = PubkyHttpClient::builder();
            builder.pkarr(|p| {
                p.no_default_network()
                    .bootstrap(&net.bootstrap)
                    .dht(|c| {
                        c.bind_address = Some(std::net::Ipv4Addr::LOCALHOST);
                        c
                    })
                    .dht_report_policy(pubky::pkarr::dht::ReportPolicy::testnet())
                    .relays(std::slice::from_ref(&url))
                    .unwrap()
            });
            DiscoveryConfig {
                use_dht: true,
                relays: Some(vec![]),
                relay_timeout_ms: None,
            }
            .apply(&mut builder)
            .unwrap();
            builder.build().unwrap()
        };
        let signed = packet();
        build().pkarr().publish(&signed).await.unwrap();
        let resolved = build()
            .pkarr()
            .resolve(&signed.public_key(), ResolvePolicy::CacheFirst)
            .await
            .unwrap();
        assert_eq!(resolved.as_bytes(), signed.as_bytes());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), relay.accept())
                .await
                .is_err()
        );
    }

    async fn request_head(socket: &mut tokio::net::TcpStream) -> String {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            assert!(request.len() < 8192);
            request.push(socket.read_u8().await.unwrap());
        }
        String::from_utf8(request).unwrap()
    }

    /// Testnet does not inherit mainnet discovery, and switching back uses the
    /// configured relay rather than the defaults.
    #[tokio::test]
    async fn switching_networks_routes_lookups_through_each_networks_discovery() {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", relay.local_addr().unwrap());
        let client = NetworkClient::new();
        client
            .rebuild(|old| {
                Ok(ClientSettings {
                    discovery: Some(DiscoveryConfig {
                        use_dht: false,
                        relays: Some(vec![url]),
                        relay_timeout_ms: Some(1_000),
                    }),
                    ..old.clone()
                })
            })
            .unwrap();
        let key = Keypair::random().public_key();

        client.switch_network(true).unwrap();
        let testnet = client.get_http_client();
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            testnet.pkarr().resolve(&key, ResolvePolicy::CacheFirst),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(100), relay.accept())
                .await
                .is_err(),
            "testnet used the mainnet relay"
        );

        client.switch_network(false).unwrap();
        let mainnet = client.get_http_client();
        let lookup_key = key.clone();
        let lookup = tokio::spawn(async move {
            mainnet
                .pkarr()
                .resolve(&lookup_key, ResolvePolicy::CacheFirst)
                .await
        });
        let (mut socket, _) = tokio::time::timeout(Duration::from_secs(5), relay.accept())
            .await
            .expect("mainnet did not use the configured relay")
            .unwrap();
        let head = request_head(&mut socket).await;
        assert!(
            head.starts_with(&format!("GET /{}?", key.to_z32())),
            "{head}"
        );
        socket
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        drop(socket);
        tokio::time::timeout(Duration::from_secs(5), lookup)
            .await
            .unwrap()
            .unwrap()
            .ok();
    }
}
