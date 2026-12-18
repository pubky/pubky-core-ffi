use crate::{
    export_grant_session_secret, get_keypair_from_secret_key, get_pubky_http_client,
    parse_client_id, session_to_json_with_grant_secret, GrantApprovalMode, GrantAuthFlowConfig,
    GrantAuthFlowStateRecord, PubkyCoreError, GRANT_AUTH_FLOW, TOKIO_RUNTIME,
};
use pubky::deep_links::{GrantApprovalFormat, XCallbackParams};
use pubky::{
    AuthFlowKind, Capabilities, GrantAuthFlowState, Keypair, PubkyGrantAuthFlow, PublicKey,
};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use url::Url;

fn bytes_32(bytes: Vec<u8>, name: &str) -> Result<[u8; 32], PubkyCoreError> {
    bytes.try_into().map_err(|_| PubkyCoreError::Validation {
        details: format!("{name} must contain exactly 32 bytes"),
    })
}

fn state_record(flow: &PubkyGrantAuthFlow) -> Result<GrantAuthFlowStateRecord, PubkyCoreError> {
    let state = flow.save_local().ok_or_else(|| PubkyCoreError::State {
        details: "Grant flow does not use an exportable local signer".to_string(),
    })?;
    Ok(GrantAuthFlowStateRecord {
        authorization_url: state.authorization_url,
        client_key_secret: state.client_key_secret.to_vec(),
        approval_key_secret: state.approval_key_secret.map(|secret| secret.to_vec()),
    })
}

async fn session_json(session: &pubky::PubkySession) -> Result<String, PubkyCoreError> {
    let secret = export_grant_session_secret(session)
        .await
        .map_err(|details| PubkyCoreError::State { details })?;
    session_to_json_with_grant_secret(session, &secret)
        .await
        .map_err(|details| PubkyCoreError::State { details })
}

#[uniffi::export]
pub fn start_grant_auth_flow_with_config(
    config: GrantAuthFlowConfig,
) -> Result<GrantAuthFlowStateRecord, PubkyCoreError> {
    let flow = build_flow(config, get_pubky_http_client())?;
    let state = state_record(&flow)?;
    GRANT_AUTH_FLOW.lock().unwrap().replace(Some(flow));
    Ok(state)
}

fn build_flow(
    config: GrantAuthFlowConfig,
    client: pubky::PubkyHttpClient,
) -> Result<PubkyGrantAuthFlow, PubkyCoreError> {
    let _runtime_guard = TOKIO_RUNTIME.enter();
    let caps = Capabilities::try_from(config.capabilities.as_str()).map_err(|error| {
        PubkyCoreError::Validation {
            details: format!("invalid capabilities: {error}"),
        }
    })?;
    let client_id = parse_client_id(&config.client_id)
        .map_err(|details| PubkyCoreError::Validation { details })?;
    let auth_kind = match config.homeserver.as_deref() {
        Some(homeserver) => AuthFlowKind::signup(
            PublicKey::try_from(homeserver).map_err(|error| PubkyCoreError::Validation {
                details: format!("invalid homeserver public key: {error}"),
            })?,
            config.signup_token,
        ),
        None => AuthFlowKind::signin(),
    };
    let relay = config
        .relay
        .as_deref()
        .map(Url::parse)
        .transpose()
        .map_err(|error| PubkyCoreError::Parse {
            details: error.to_string(),
        })?;
    let client_secret = config
        .client_secret
        .map(|secret| bytes_32(secret, "client_secret"))
        .transpose()?;
    let client_keypair = config
        .client_key_secret
        .map(|secret| {
            bytes_32(secret, "client_key_secret").map(|secret| Keypair::from_secret(&secret))
        })
        .transpose()?;

    let mut builder = PubkyGrantAuthFlow::builder(&caps, auth_kind, client_id).client(client);
    if let Some(relay) = relay {
        builder = builder.relay(relay);
    }
    if let Some(secret) = client_secret {
        builder = builder.client_secret(secret);
    }
    if let Some(keypair) = client_keypair {
        builder = builder.client_keypair(keypair);
    }
    if let Some(format) = config.approval_format {
        builder = builder.approval_format(match format {
            GrantApprovalMode::BareGrant => GrantApprovalFormat::BareGrant,
            GrantApprovalMode::SignedApprovalV1 => GrantApprovalFormat::SignedApprovalV1,
        });
    }
    builder = builder.x_callback(XCallbackParams {
        x_source: config.x_source,
        x_success: config.x_success,
        x_error: config.x_error,
        x_cancel: config.x_cancel,
    });

    Ok(builder.start()?)
}

#[uniffi::export]
pub fn save_grant_auth_flow() -> Result<GrantAuthFlowStateRecord, PubkyCoreError> {
    let guard = GRANT_AUTH_FLOW.lock().unwrap();
    let flow = guard.flow.as_ref().ok_or_else(|| PubkyCoreError::State {
        details: "No Grant auth flow is in progress".to_string(),
    })?;
    state_record(flow)
}

#[uniffi::export]
pub fn restore_grant_auth_flow(state: GrantAuthFlowStateRecord) -> Result<String, PubkyCoreError> {
    let flow = restore_flow(state, get_pubky_http_client())?;
    let authorization_url = flow.authorization_url().to_string();
    GRANT_AUTH_FLOW.lock().unwrap().replace(Some(flow));
    Ok(authorization_url)
}

/// Probe a pending Grant flow once without blocking the UI thread.
#[uniffi::export]
pub fn poll_grant_auth_flow() -> Result<Option<String>, PubkyCoreError> {
    TOKIO_RUNTIME.block_on(async {
        let (generation, flow) =
            GRANT_AUTH_FLOW
                .lock()
                .unwrap()
                .take_for_poll()
                .ok_or_else(|| PubkyCoreError::State {
                    details: "No Grant auth flow is in progress".to_string(),
                })?;

        let result = flow.try_poll_once().await;
        {
            let mut slot = GRANT_AUTH_FLOW.lock().unwrap();
            if slot.generation != generation {
                return Err(PubkyCoreError::Cancelled);
            }
            slot.finish_poll(generation, flow, &result);
        }
        match result? {
            Some(session) => session_json(&session).await.map(Some),
            None => Ok(None),
        }
    })
}

#[uniffi::export]
pub fn await_grant_auth_flow() -> Result<String, PubkyCoreError> {
    TOKIO_RUNTIME.block_on(async {
        let session = wait_legacy().await?;
        session_json(&session).await
    })
}

#[uniffi::export]
pub fn cancel_grant_auth_flow() {
    GRANT_AUTH_FLOW.lock().unwrap().replace(None);
}

#[uniffi::export]
pub fn sign_in_grant_blocking(
    secret_key: String,
    client_id: String,
) -> Result<String, PubkyCoreError> {
    TOKIO_RUNTIME.block_on(async {
        let keypair = get_keypair_from_secret_key(&secret_key)
            .map_err(|details| PubkyCoreError::Validation { details })?;
        let client_id = parse_client_id(&client_id)
            .map_err(|details| PubkyCoreError::Validation { details })?;
        let session = crate::get_pubky_client()
            .signer(keypair)
            .signin_blocking(client_id)
            .await?;
        session_json(&session).await
    })
}

fn restore_flow(
    state: GrantAuthFlowStateRecord,
    client: pubky::PubkyHttpClient,
) -> Result<PubkyGrantAuthFlow, PubkyCoreError> {
    let _runtime_guard = TOKIO_RUNTIME.enter();
    let state = GrantAuthFlowState {
        authorization_url: state.authorization_url,
        client_key_secret: bytes_32(state.client_key_secret, "client_key_secret")?,
        approval_key_secret: state
            .approval_key_secret
            .map(|secret| bytes_32(secret, "approval_key_secret"))
            .transpose()?,
    };
    Ok(PubkyGrantAuthFlow::restore(state, client)?)
}

pub(crate) async fn wait_legacy() -> Result<pubky::PubkySession, PubkyCoreError> {
    let (flow, cancelled) = {
        let mut slot = GRANT_AUTH_FLOW.lock().unwrap();
        (
            slot.flow.take().ok_or_else(inactive)?,
            slot.cancelled.clone(),
        )
    };
    tokio::select! {
        biased;
        _=cancelled.cancelled()=>Err(PubkyCoreError::Cancelled),
        result=flow.await_approval()=> {
            if cancelled.is_cancelled(){return Err(PubkyCoreError::Cancelled);}
            Ok(result?)
        }
    }
}

fn inactive() -> PubkyCoreError {
    PubkyCoreError::State {
        details: "No pending grant flow".into(),
    }
}

/// One independent grant request. Save before waiting if it must survive a restart.
#[derive(uniffi::Object)]
pub struct NativeAuthFlow {
    pending: std::sync::Mutex<Option<PubkyGrantAuthFlow>>,
    cancelled: CancellationToken,
    registry: crate::session::Registry,
}
impl NativeAuthFlow {
    fn new(flow: PubkyGrantAuthFlow, registry: crate::session::Registry) -> Arc<Self> {
        Arc::new(Self {
            pending: std::sync::Mutex::new(Some(flow)),
            cancelled: CancellationToken::new(),
            registry,
        })
    }
    fn take(&self) -> Result<PubkyGrantAuthFlow, PubkyCoreError> {
        let mut pending = self.pending.lock().unwrap();
        if self.cancelled.is_cancelled() {
            return Err(PubkyCoreError::Cancelled);
        }
        pending.take().ok_or_else(inactive)
    }
    async fn finish(
        &self,
        session: pubky::PubkySession,
    ) -> Result<Arc<crate::NativeSession>, PubkyCoreError> {
        let handle = crate::NativeSession::from_sdk(session, &self.registry).await?;
        if self.cancelled.is_cancelled() {
            return Err(PubkyCoreError::Cancelled);
        }
        Ok(handle)
    }
}

#[uniffi::export]
pub fn begin_auth_flow(config: GrantAuthFlowConfig) -> Result<Arc<NativeAuthFlow>, PubkyCoreError> {
    let (client, registry) = crate::NETWORK_CLIENT.scope();
    Ok(NativeAuthFlow::new(
        build_flow(config, client.client().clone())?,
        registry,
    ))
}
#[uniffi::export]
pub fn resume_auth_flow(
    state: GrantAuthFlowStateRecord,
) -> Result<Arc<NativeAuthFlow>, PubkyCoreError> {
    let (client, registry) = crate::NETWORK_CLIENT.scope();
    Ok(NativeAuthFlow::new(
        restore_flow(state, client.client().clone())?,
        registry,
    ))
}
#[uniffi::export(async_runtime = "tokio")]
impl NativeAuthFlow {
    pub fn save(&self) -> Result<GrantAuthFlowStateRecord, PubkyCoreError> {
        state_record(self.pending.lock().unwrap().as_ref().ok_or_else(inactive)?)
    }
    pub fn cancel(&self) {
        let mut pending = self.pending.lock().unwrap();
        self.cancelled.cancel();
        pending.take();
    }
    pub async fn wait_for_approval(&self) -> Result<Arc<crate::NativeSession>, PubkyCoreError> {
        let flow = self.take()?;
        tokio::select! {
            biased;
            _=self.cancelled.cancelled()=>Err(PubkyCoreError::Cancelled),
            result=flow.await_approval()=>self.finish(result?).await,
        }
    }
    pub async fn poll_approval(&self) -> Result<Option<Arc<crate::NativeSession>>, PubkyCoreError> {
        let flow = self.take()?;
        let result = tokio::select! {
            biased;
            _=self.cancelled.cancelled()=>return Err(PubkyCoreError::Cancelled),
            result=flow.try_poll_once()=>result,
        };
        match result {
            Ok(Some(session)) => self.finish(session).await.map(Some),
            other => {
                let mut pending = self.pending.lock().unwrap();
                if self.cancelled.is_cancelled() {
                    return Err(PubkyCoreError::Cancelled);
                }
                *pending = Some(flow);
                other?;
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_and_failed_polls_only_restore_the_current_flow() {
        let _runtime = TOKIO_RUNTIME.enter();
        let new_flow = || {
            PubkyGrantAuthFlow::builder(
                &Capabilities::default(),
                AuthFlowKind::signin(),
                parse_client_id("example.app").unwrap(),
            )
            .relay(Url::parse("http://127.0.0.1:9/inbox").unwrap())
            .client(get_pubky_http_client())
            .start()
            .unwrap()
        };

        for result in [
            Ok(None),
            Err(pubky::errors::AuthError::RequestExpired.into()),
        ] {
            let mut slot = crate::GrantAuthFlowSlot::default();
            slot.replace(Some(new_flow()));
            let (generation, flow) = slot.take_for_poll().unwrap();
            slot.finish_poll(generation, flow, &result);

            let (old_generation, old_flow) =
                slot.take_for_poll().expect("flow can be polled again");
            let newer_flow = new_flow();
            let newer_url = newer_flow.authorization_url();
            slot.replace(Some(newer_flow));
            slot.finish_poll(old_generation, old_flow, &result);

            let (generation, flow) = slot.take_for_poll().unwrap();
            assert!(
                flow.authorization_url() == newer_url,
                "old poll replaced the newer request"
            );
            slot.replace(None);
            slot.finish_poll(generation, flow, &result);
            assert!(slot.flow.is_none(), "old poll restored a cancelled request");
        }
    }

    #[tokio::test]
    async fn cancelling_an_active_wait_leaves_the_other_attempt_alone() {
        let config = || GrantAuthFlowConfig {
            client_id: "example.app".into(),
            capabilities: "/pub/example/:rw".into(),
            relay: Some("http://127.0.0.1:9/inbox".into()),
            ..Default::default()
        };
        let a = begin_auth_flow(config()).unwrap();
        let b = begin_auth_flow(config()).unwrap();
        let saved = b.save().unwrap();
        assert!(a.save().unwrap().authorization_url != saved.authorization_url);
        let mut wait = Box::pin(a.wait_for_approval());
        assert!(futures_util::poll!(&mut wait).is_pending());
        assert!(a.save().is_err());
        a.cancel();
        assert!(matches!(wait.await, Err(PubkyCoreError::Cancelled)));
        assert!(b.save().unwrap().authorization_url == saved.authorization_url);
        b.cancel();
        let restored = resume_auth_flow(saved).unwrap();
        assert!(restored.save().is_ok());
        restored.cancel();
        assert!(matches!(
            restored.poll_approval().await,
            Err(PubkyCoreError::Cancelled)
        ));
    }

    #[test]
    fn validates_fixed_length_flow_secrets() {
        assert!(bytes_32(vec![7; 32], "secret").is_ok());
        assert!(matches!(
            bytes_32(vec![7; 31], "secret"),
            Err(PubkyCoreError::Validation { .. })
        ));
    }

    #[test]
    fn rejects_invalid_config_before_starting_network_work() {
        let result = start_grant_auth_flow_with_config(GrantAuthFlowConfig {
            capabilities: "/pub/example/:rw".to_string(),
            client_id: "example.app".to_string(),
            client_secret: Some(vec![0; 31]),
            ..GrantAuthFlowConfig::default()
        });
        assert!(matches!(result, Err(PubkyCoreError::Validation { .. })));
    }
}
