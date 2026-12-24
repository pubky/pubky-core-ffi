//! Construction of the process-wide Pubky client.
//!
//! The initial client, `configure_client` and `switch_network` all build
//! through [`ClientSettings::build`], so a setting applied on one path is kept
//! when another path replaces the client. Certificate trust and TLS setup are
//! the Pubky SDK's defaults on every path, except that on Android pkarr relay
//! requests use the client from [`crate::relay_tls`].

use crate::{PubkyClientConfig, PubkyCoreError};
use once_cell::sync::Lazy;
use pubky::{Pubky, PubkyHttpClient, PubkyHttpClientBuilder};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The network the client resolves keys and records on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum ClientNetwork {
    #[default]
    Mainnet,
    /// A Pubky testnet. `None` is the SDK's default host, `localhost`.
    Testnet { host: Option<String> },
}

/// Everything the bindings set when building a client. The default is
/// `PubkyHttpClient::new()`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ClientSettings {
    pub(crate) network: ClientNetwork,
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

    /// A client that isn't the SDK's, with the same limits for each request.
    pub(crate) fn limit(&self, mut builder: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
        if let Some(timeout) = self.request_timeout {
            builder = builder.timeout(timeout);
        }
        if let Some(timeout) = self.read_timeout {
            builder = builder.read_timeout(timeout);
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
        #[cfg(target_os = "android")]
        {
            let relay_http =
                crate::relay_tls::relay_http_client().map_err(|error| PubkyCoreError::Build {
                    details: format!("pkarr relay HTTP client: {error}"),
                })?;
            builder.pkarr(|pkarr| pkarr.reqwest_client(relay_http));
        }
        Ok(builder.build()?)
    }
}

/// How long the Dispatch signer waits for one request to the Homeserver, unless the app set its
/// own limit.
const SIGNER_REQUEST_LIMIT: Duration = Duration::from_secs(30);

pub struct NetworkClient {
    /// The client in use, or `None` until one is set or first needed: an explicit
    /// configuration must not start the default network first. Held only to read
    /// it, to build that default or the signer's client, or to swap in a built one.
    state: Mutex<Option<NetworkState>>,
    /// Held for a whole rebuild, so rebuilds apply in order.
    rebuild_lock: Mutex<()>,
}

struct NetworkState {
    settings: ClientSettings,
    client: Arc<Pubky>,
    http: PubkyHttpClient,
    signer: Option<Arc<Pubky>>,
}

impl NetworkState {
    fn build(settings: ClientSettings) -> Result<Self, PubkyCoreError> {
        let http = settings.build()?;
        Ok(Self {
            settings,
            client: Arc::new(Pubky::with_client(http.clone())),
            http,
            signer: None,
        })
    }

    /// A client of its own with the same settings and a limit for each request, made when it is
    /// first needed. On the shared client the limit would also end event streams and relay waits.
    fn signer_client(&mut self, limit: Duration) -> Result<Arc<Pubky>, PubkyCoreError> {
        if let Some(signer) = &self.signer {
            return Ok(signer.clone());
        }
        let settings = ClientSettings {
            request_timeout: Some(self.settings.request_timeout.unwrap_or(limit)),
            ..self.settings.clone()
        };
        let signer = Arc::new(Pubky::with_client(settings.build()?));
        self.signer = Some(signer.clone());
        Ok(signer)
    }

    fn initial() -> Self {
        let settings = ClientSettings::default();
        #[cfg(test)]
        if let Some(http) = TEST_HTTP.get() {
            let client = Arc::new(Pubky::with_client(http.clone()));
            return Self {
                settings,
                client: client.clone(),
                http: http.clone(),
                signer: Some(client),
            };
        }
        Self::build(settings).expect("the default Pubky client must build")
    }
}

impl NetworkClient {
    fn new() -> Self {
        Self {
            state: Mutex::new(None),
            rebuild_lock: Mutex::new(()),
        }
    }

    /// Read the client in use, building the default one if none is set.
    fn with_state<T>(&self, read: impl FnOnce(&mut NetworkState) -> T) -> T {
        let mut state = self.state.lock().unwrap();
        read(state.get_or_insert_with(NetworkState::initial))
    }

    /// Build a client from settings derived from the current ones. Rebuilds
    /// run one at a time, so concurrent changes apply in order and none is
    /// lost. Readers keep the current client while a rebuild runs and see the
    /// new one once it is swapped in. A failed build keeps the current client.
    fn rebuild(
        &self,
        update: impl FnOnce(&ClientSettings) -> Result<ClientSettings, PubkyCoreError>,
    ) -> Result<(), PubkyCoreError> {
        // Guards no data, so a panic in an earlier rebuild leaves nothing to repair.
        let _rebuilding = self
            .rebuild_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = self.settings();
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

    pub fn get_client(&self) -> Arc<Pubky> {
        self.with_state(|state| state.client.clone())
    }

    pub fn get_http_client(&self) -> PubkyHttpClient {
        self.with_state(|state| state.http.clone())
    }

    fn get_signer_client(&self) -> Result<Arc<Pubky>, PubkyCoreError> {
        self.with_state(|state| state.signer_client(SIGNER_REQUEST_LIMIT))
    }

    pub(crate) fn settings(&self) -> ClientSettings {
        let state = self.state.lock().unwrap();
        state
            .as_ref()
            .map(|state| state.settings.clone())
            .unwrap_or_default()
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

/// The client for the Dispatch signer's Homeserver requests: each of them ends after a time.
pub(crate) fn get_signer_client() -> Result<Arc<Pubky>, PubkyCoreError> {
    NETWORK_CLIENT.get_signer_client()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Instant;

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
        let mut network = NetworkState::build(ClientSettings::default()).unwrap();
        let signer = network.signer_client(LIMIT).unwrap();
        assert_eq!(gets_slow_answers(signer.client()).await, [false; 2]);
        assert_eq!(gets_slow_answers(&network.http).await, [true; 2]);
        assert_eq!(gets_slow_answers(network.client.client()).await, [true; 2]);
        // The app's own limit counts, for every request.
        let mut network = NetworkState::build(ClientSettings {
            request_timeout: Some(LIMIT * 5),
            ..ClientSettings::default()
        })
        .unwrap();
        let signer = network.signer_client(LIMIT).unwrap();
        assert_eq!(gets_slow_answers(signer.client()).await, [true; 2]);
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
