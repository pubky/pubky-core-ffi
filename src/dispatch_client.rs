//! Client side of Dispatch enrollment over an existing Pubky grant (wire 3.9 and 3.10).

use std::collections::HashSet;
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use pubky_dispatch_core::records::ApprovalClaim;
use url::Url;

use crate::dispatch_signer::{
    validation, EnrollmentRequest, CLAIM_PARAM, CLAIM_TYPE, ORIGIN_PARAM, REQUEST_PARAM,
};
use crate::{get_pubky_http_client, PubkyCoreError, TOKIO_RUNTIME};

#[cfg(test)]
mod tests;

/// Attach Paykit's signed request to the existing shared-secret sign-in.
/// Save the resulting URL in protected storage before opening the signer.
/// It contains the secret and identifies the same inbox across restarts.
#[uniffi::export]
pub fn dispatch_auth_url(
    grant_url: String,
    signed_request: Vec<u8>,
    dispatch_origin: Option<String>,
) -> Result<String, PubkyCoreError> {
    let mut url = Url::parse(&grant_url).map_err(|_| validation("invalid grant URL"))?;
    let mut seen = HashSet::new();
    for (name, _) in url.query_pairs() {
        if matches!(name.as_ref(), CLAIM_PARAM | REQUEST_PARAM | ORIGIN_PARAM) {
            return Err(validation("grant URL already has Dispatch parameters"));
        }
        if !seen.insert(name) {
            return Err(validation("repeated grant parameter"));
        }
    }
    url.query_pairs_mut()
        .append_pair(CLAIM_PARAM, CLAIM_TYPE)
        .append_pair(REQUEST_PARAM, &URL_SAFE_NO_PAD.encode(signed_request));
    if let Some(origin) = dispatch_origin {
        url.query_pairs_mut().append_pair(ORIGIN_PARAM, &origin);
    }
    // Check the same binding to the client, capabilities and secret the signer checks.
    EnrollmentRequest::parse(url.as_str())?;
    Ok(url.into())
}

/// Read the companion approval from the locally saved Dispatch URL off the UI thread.
/// A timeout leaves the request pending. Pass the original bytes to Paykit for
/// verification before acknowledging. This never starts or consumes a sign-in.
#[uniffi::export]
pub fn dispatch_await_approval(
    auth_url: String,
    timeout_secs: u32,
) -> Result<Option<Vec<u8>>, PubkyCoreError> {
    if timeout_secs == 0 {
        return Err(validation("expected a positive wait in seconds"));
    }
    let request = EnrollmentRequest::parse(&auth_url)?;
    let timeout = Duration::from_secs(timeout_secs.into());
    let client = get_pubky_http_client();
    TOKIO_RUNTIME.block_on(async {
        let claim = match tokio::time::timeout(timeout, request.read_claim(&client)).await {
            Err(_) | Ok(Ok(None)) => return Ok(None),
            Ok(Err(error)) => return Err(error),
            Ok(Ok(Some(claim))) => claim,
        };
        if !ApprovalClaim::from_plaintext(&claim).is_ok_and(|claim| !claim.json().is_empty()) {
            return Err(validation("incomplete Dispatch approval"));
        }
        Ok(Some(claim))
    })
}

/// Acknowledge only after the app durably accepts the approval. Safe to retry.
#[uniffi::export]
pub fn dispatch_ack_approval(auth_url: String) -> Result<(), PubkyCoreError> {
    let request = EnrollmentRequest::parse(&auth_url)?;
    TOKIO_RUNTIME.block_on(request.ack_claim(&get_pubky_http_client()))
}

// Preserve retry information without passing relay URLs or response bodies to the host.
pub(super) fn relay_error(error: pubky::Error) -> PubkyCoreError {
    let mut error = PubkyCoreError::from(error);
    if let PubkyCoreError::Server { details, .. } | PubkyCoreError::Transport { details, .. } =
        &mut error
    {
        *details = "Dispatch approval relay".into();
    }
    error
}
