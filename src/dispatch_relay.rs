//! The relay a sign-in link names (Dispatch wire 3.10.1).
//!
//! The link chooses it, so nothing of its address is trusted: requests go over HTTPS to port 443
//! of public addresses only, and neither a redirect nor a proxy is followed.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use pubky::HttpRelayInboxChannel;
use pubky_dispatch_core::net::{check_addresses, check_url, UrlUse};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::RETRY_AFTER;
use reqwest::redirect::Policy;

use crate::client::{ClientSettings, NETWORK_CLIENT};
use crate::relay_tls::inbox_client_builder;
use crate::PubkyCoreError;

/// Refuses a host with any address that isn't public, and returns only the addresses it checked,
/// so the connection goes to one of them.
struct PublicOnly;

impl Resolve for PublicOnly {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found: Vec<SocketAddr> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            let ips: Vec<IpAddr> = found.iter().map(SocketAddr::ip).collect();
            check_addresses(&ips)?;
            Ok(Box::new(found.into_iter()) as Addrs)
        })
    }
}

/// Whether requests go to `relay`, given as the link spells it. The SDK reads the link again for
/// the grant, so only a host that every URL parser reads alike is allowed.
pub(super) fn is_allowed(relay: &str) -> bool {
    // The relays of the tests.
    #[cfg(test)]
    if relay.starts_with("http://127.0.0.1:") {
        return true;
    }
    check_url(relay, &UrlUse::Relay).is_ok()
}

/// Sends to relays that [`is_allowed`] takes.
pub(super) struct RelayClient(reqwest::Client);

impl RelayClient {
    /// Make one for each call: none then reuses a connection that was cut while the app was
    /// suspended.
    pub(super) fn new() -> Result<Self, PubkyCoreError> {
        Self::within(&NETWORK_CLIENT.settings())
    }

    /// [`RelayClient::new`], with the limits of `settings` for each request.
    pub(super) fn within(settings: &ClientSettings) -> Result<Self, PubkyCoreError> {
        let client = settings
            .limit(inbox_client_builder())
            .https_only(!cfg!(test))
            .no_proxy()
            .redirect(Policy::none())
            .dns_resolver(Arc::new(PublicOnly))
            .build()?;
        Ok(Self(client))
    }

    pub(super) async fn post(
        &self,
        inbox: &HttpRelayInboxChannel,
        body: &[u8],
    ) -> Result<(), PubkyCoreError> {
        let request = self.0.post(inbox.to_url()).body(body.to_vec());
        let response = request.send().await.map_err(relay_error)?;
        if response.status().is_success() {
            return Ok(());
        }
        let retry_after = response.headers().get(RETRY_AFTER);
        Err(PubkyCoreError::Server {
            status: response.status().as_u16(),
            details: RELAY.into(),
            retry_after_secs: retry_after.and_then(|secs| secs.to_str().ok()?.trim().parse().ok()),
        })
    }

    pub(super) async fn delete(&self, inbox: &HttpRelayInboxChannel) {
        let _ = self.0.delete(inbox.to_url()).send().await;
    }
}

pub(super) const RELAY: &str = "Dispatch approval relay";

/// Preserve retry information without passing relay URLs or response bodies to the host.
pub(super) fn relay_error(error: impl Into<PubkyCoreError>) -> PubkyCoreError {
    let mut error = error.into();
    if let PubkyCoreError::Server { details, .. } | PubkyCoreError::Transport { details, .. } =
        &mut error
    {
        *details = RELAY.into();
    }
    error
}
