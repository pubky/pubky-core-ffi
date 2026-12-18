//! Pubky Dispatch enrollment signing for an app that asks to be approved through Pubky Auth,
//! with Paykit's protocol rules (Dispatch spec 12.1, wire 3.9 and 3.10).
//!
//! The app (for example Bitkit) starts a shared-secret `signin_grant` auth request whose capabilities are its own Dispatch paths, and adds:
//!
//! - `x-pubky-dispatch-request`: its signed app request (wire 3.9), base64url without padding;
//! - `x-pubky-dispatch-claim=pubky-dispatch.v1.approval` (wire 3.10);
//! - `x-pubky-dispatch-origin`: the Dispatch to enroll the identity at when it has none yet.
//!
//! [`dispatch_review_request`] checks the request and says what the user approves; it needs only
//! the identity's public key.
//! [`dispatch_approve_request`] enrolls the identity if needed, signs the approval, posts its
//! companion claim to the relay, and only then grants exactly the approved capabilities.
//! [`dispatch_resume`] finishes an approval a crash or a network failure interrupted, and
//! runs the signer's periodic work.
//! [`dispatch_app_enrolled`] and [`dispatch_revoke_app`] find and revoke the enrollment an
//! approval gave an app, when the user revokes its access.
//!
//! A refused request's error details start with `dispatch-refused/<code>: `, and an approval
//! kept for [`dispatch_resume`] after a failure that may clear up starts with
//! `dispatch-pending/<code>: `, so the host can explain it in the user's language; the codes
//! are the `REFUSED_*` and `PENDING_*` constants.
//!
//! The signer's records live in an encrypted SQLite store in `store_dir`, under the host's
//! 32-byte `store_key` (hex): keep the key in device-bound storage that isn't backed up, apart from
//! the identity key, and exclude `store_dir` from backups.

use std::path::PathBuf;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use crypto_secretbox::aead::{Aead, AeadCore, KeyInit, OsRng};
use crypto_secretbox::XSalsa20Poly1305;
use paykit_lib::signer::PaykitProtocol;
use pubky::deep_links::{DeepLink, GrantRelayChannel};
use pubky::errors::RequestError;
use pubky::{
    Capabilities, ClientId, Error as SdkError, HttpRelayInboxChannel, Keypair, PubkySession,
};
use pubky_dispatch_client::clock::SystemClock;
use pubky_dispatch_client::store::{StateStore, StoreHandle, WriteBatch};
use pubky_dispatch_client::transport::{BoxFuture, HttpConfig, HttpTransport, TransportError};
use pubky_dispatch_core::enc::zbase32_encode;
use pubky_dispatch_core::net::{check_url, UrlUse};
use pubky_dispatch_core::records::{check_caps, is_origin, AppRequest, AuthRequest};
use pubky_dispatch_core::sig::SignedDoc;
use pubky_dispatch_signer::{
    AddOutcome, AppReview, ApprovalConsent, ApprovedRequest, Homeserver, IdentityKeyring,
    IdentitySecret, Protocols, Refusal, SecretVault, Signer, SignerEnv, SignerError, SignerStatus,
    UserConfirmed, VaultError,
};
use pubky_dispatch_store_sqlite::{SqliteStore, StoreKey};
use url::Url;
use zeroize::Zeroizing;

use crate::{
    get_pubky_client, keypair::get_keypair_from_secret_key, PubkyCoreError, TOKIO_RUNTIME,
};

const REQUEST_PARAM: &str = "x-pubky-dispatch-request";
const CLAIM_PARAM: &str = "x-pubky-dispatch-claim";
const CLAIM_TYPE: &str = "pubky-dispatch.v1.approval";
const ORIGIN_PARAM: &str = "x-pubky-dispatch-origin";
/// The store namespace holding approvals the user confirmed and the app has not received yet,
/// one per identity, keyed by request hash (signer host guide 3.2).
const PENDING_NS: &str = "pubky-core-ffi/dispatch-pending/";
/// How long a confirmed approval is kept for delivery: the app's relay channel and auth
/// request are long gone after it.
const PENDING_TTL_SECS: u64 = 60 * 60;
/// The store namespace holding the Dispatch each identity this device signs for is enrolled at,
/// so a request can be reviewed before the user unlocks the identity's secret key.
const ORIGIN_NS: &str = "pubky-core-ffi/dispatch-origin";
/// The store namespace marking each identity whose enrollment at its Dispatch went through.
const ENROLLED_NS: &str = "pubky-core-ffi/dispatch-enrolled";
/// The store namespace holding, per identity, the App IDs each client was enrolled with, so
/// revoking the client's access also revokes its enrollment.
const APPS_NS: &str = "pubky-core-ffi/dispatch-apps/";
/// The request names no Dispatch, and the identity isn't enrolled at one yet.
pub const REFUSED_NO_DISPATCH: &str = "no-dispatch";
/// The app asks another pubky to approve the request.
pub const REFUSED_OTHER_PUBKY: &str = "other-pubky";
/// The request asks for paths outside the app's own.
pub const REFUSED_OUTSIDE_PATHS: &str = "outside-paths";
/// The app request doesn't verify, or isn't bound to the auth request carrying it.
pub const REFUSED_SIGNATURE: &str = "signature";
/// The link isn't a shared-secret sign-in grant request.
pub const REFUSED_LINK: &str = "link";
/// The Dispatch origin isn't one this signer can reach (an `https` origin on port 443).
pub const REFUSED_ORIGIN: &str = "origin";
/// The signer refused the request itself, or the review changed since the user saw it.
pub const REFUSED_REQUEST: &str = "request";
/// The identity's first enrollment is held for the user at its Dispatch (Dispatch account
/// binding 3): no approval goes on until it is dealt with.
pub const REFUSED_FIRST_ENROLLMENT_HELD: &str = "first-enrollment-held";
/// The approval is kept and [`dispatch_resume`] finishes it; this attempt failed on something
/// that may clear up (network, Dispatch, Homeserver).
pub const PENDING_RETRY: &str = "retry";
/// The approval is kept, but the device clock disagrees with the Dispatch: correct the clock.
pub const PENDING_CLOCK: &str = "clock";
/// The client ID of the root session the signer writes its Homeserver files with.
const SIGNER_CLIENT_ID: &str = "pubky.ring.dispatch-signer";

/// A path a protocol adds to the app's grant, with what it is for.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchGrantPath {
    pub path: String,
    pub purpose: String,
}

/// What the user approves for an app asking to enroll through a Pubky Auth request
/// (signer host guide 2.5, 3.2).
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchEnrollmentReview {
    /// The App ID, z-base-32.
    pub app_id: String,
    /// The auth request's client ID, as the app names itself.
    pub client_id: String,
    /// The scopes asked for.
    pub scopes: Vec<String>,
    /// The Dispatch permissions the certificate will carry.
    pub permissions: Vec<String>,
    /// The scopes whose Shared Data Keys the approval hands to the app.
    pub keyed_scopes: Vec<String>,
    /// The paths the protocols add to the app's grant.
    pub grant_paths: Vec<DispatchGrantPath>,
    /// The Homeserver capabilities the grant gives: exactly the auth request's.
    pub capabilities: String,
    /// The Dispatch the identity is enrolled at, or will be enrolled at on approval.
    pub dispatch_origin: String,
    /// Whether the identity's enrollment at `dispatch_origin` went through on this device.
    /// When false, approving first enrolls it there, or finishes an enrollment started there.
    pub enrolled: bool,
}

/// Check an enrollment request carried by a Pubky Auth URL for the identity `public_key`
/// (z-base-32) and say what approving it grants, as the JSON of a
/// [`DispatchEnrollmentReview`]. Sends nothing and signs nothing. An empty `store_key` means
/// this device has no signer store yet: the identity isn't enrolled, and nothing is created.
#[uniffi::export]
pub fn dispatch_review_request(
    auth_url: String,
    public_key: String,
    store_dir: String,
    store_key: String,
) -> Result<String, PubkyCoreError> {
    run(async move {
        let request = EnrollmentRequest::parse(&auth_url)?;
        let identity = pubky::PublicKey::try_from(public_key.as_str())
            .map_err(|_| validation("not a Pubky public key"))?
            .z32();
        request.check_signer(&identity)?;
        let (origin, enrolled) = if store_key.is_empty() {
            (None, false)
        } else {
            let store = open_store(&store_dir, &store_key)?;
            (
                load_origin(&store, &identity)?,
                is_enrolled(&store, &identity)?,
            )
        };
        let dispatch_origin = origin
            .or_else(|| request.origin.clone())
            .ok_or_else(no_dispatch)?;
        let body = request.app_request.body();
        let protocols = paykit_protocols()?;
        let terms = protocols.terms(&body.scopes).map_err(review_error)?;
        let grant_paths = protocols
            .grant_paths(&body.app_id, &body.scopes)
            .map_err(review_error)?;
        let review = DispatchEnrollmentReview {
            app_id: zbase32_encode(&body.app_id),
            client_id: request.auth.client_id.clone(),
            scopes: body.scopes.clone(),
            permissions: terms.permission_names(),
            keyed_scopes: terms.keyed.clone(),
            grant_paths: grant_paths
                .into_iter()
                .map(|p| DispatchGrantPath {
                    path: p.path,
                    purpose: p.purpose,
                })
                .collect(),
            capabilities: request.auth.caps.clone(),
            dispatch_origin,
            enrolled,
        };
        serde_json::to_string(&review).map_err(|error| PubkyCoreError::DecodeJson {
            details: error.to_string(),
        })
    })
}

/// Approve the enrollment request the user confirmed: enroll the identity at its Dispatch if
/// it has none yet, sign the approval, post its companion claim to the auth request's relay,
/// then grant exactly the approved capabilities (signer host guide 3.2).
///
/// The confirmed request is kept in the store until the app has it, so [`dispatch_resume`]
/// finishes it after a failure.
#[uniffi::export]
pub fn dispatch_approve_request(
    auth_url: String,
    secret_key: String,
    store_dir: String,
    store_key: String,
) -> Result<(), PubkyCoreError> {
    run(async move {
        let request = EnrollmentRequest::parse(&auth_url)?;
        let keypair = keypair(&secret_key)?;
        let store = open_store(&store_dir, &store_key)?;
        let identity = keypair.public_key().z32();
        request.check_signer(&identity)?;

        let home = Arc::new(RootHomeserver::new(keypair.clone()));
        let mut signer = match open_signer(&store, &keypair, &home).await? {
            Some(signer) => signer,
            None => {
                let origin = request.origin.as_deref().ok_or_else(no_dispatch)?;
                Signer::create(signer_env(&store, &home)?, keyring(&keypair)?, origin)
                    .await
                    .map_err(signer_error)?
            }
        };
        let outcome = approve_open(&mut signer, &keypair, &store, &identity, &request).await;
        close(signer, home, outcome).await
    })
}

/// Finish the approvals of this identity that were confirmed but not delivered, then run the
/// signer's periodic work (signer host guide 2.14, 3.1, 3.2). Returns how many approvals it
/// delivered. Call it at each start and from time to time. An empty `store_key` means no store
/// yet: nothing to do, and nothing is created.
#[uniffi::export]
pub fn dispatch_resume(
    secret_key: String,
    store_dir: String,
    store_key: String,
) -> Result<u32, PubkyCoreError> {
    if store_key.is_empty() {
        return Ok(0);
    }
    run(async move {
        let keypair = keypair(&secret_key)?;
        let store = open_store(&store_dir, &store_key)?;
        let identity = keypair.public_key().z32();
        let home = Arc::new(RootHomeserver::new(keypair.clone()));
        let Some(mut signer) = open_signer(&store, &keypair, &home).await? else {
            return Ok(0);
        };
        let outcome = resume_open(&mut signer, &keypair, &store, &identity).await;
        close(signer, home, outcome).await
    })
}

/// Whether an approval on this device enrolled the app `client_id` for the identity
/// `public_key` (z-base-32), so revoking its access should also revoke the enrollment with
/// [`dispatch_revoke_app`]. Needs no secret key. An empty `store_key` means no store yet.
#[uniffi::export]
pub fn dispatch_app_enrolled(
    client_id: String,
    public_key: String,
    store_dir: String,
    store_key: String,
) -> Result<bool, PubkyCoreError> {
    if store_key.is_empty() {
        return Ok(false);
    }
    let identity = pubky::PublicKey::try_from(public_key.as_str())
        .map_err(|_| validation("not a Pubky public key"))?
        .z32();
    let store = open_store(&store_dir, &store_key)?;
    // An approval kept but not signed yet counts too: revoking must stop it.
    Ok(!enrolled_apps(&store, &identity, &client_id)?.is_empty()
        || !kept_for_app(&store, &identity, &client_id)?.is_empty())
}

/// Revoke at the identity's Dispatch every enrollment an approval on this device gave the app
/// `client_id` (Dispatch spec 12.2), once the user confirmed revoking its access. Returns
/// whether there was one. A revocation cut short goes on at [`dispatch_resume`].
#[uniffi::export]
pub fn dispatch_revoke_app(
    client_id: String,
    secret_key: String,
    store_dir: String,
    store_key: String,
) -> Result<bool, PubkyCoreError> {
    if store_key.is_empty() {
        return Ok(false);
    }
    run(async move {
        let keypair = keypair(&secret_key)?;
        let store = open_store(&store_dir, &store_key)?;
        let identity = keypair.public_key().z32();
        let kept = !kept_for_app(&store, &identity, &client_id)?.is_empty();
        if enrolled_apps(&store, &identity, &client_id)?.is_empty() {
            // Nothing signed for the app yet: dropping what is kept is the whole revocation.
            drop_kept_for_app(&store, &identity, &client_id)?;
            return Ok(kept);
        }
        let home = Arc::new(RootHomeserver::new(keypair.clone()));
        let Some(mut signer) = open_signer(&store, &keypair, &home).await? else {
            drop_kept_for_app(&store, &identity, &client_id)?;
            forget_apps(&store, &identity, &client_id)?;
            return Ok(kept);
        };
        // Read again under the signer's lock, so an App ID added meanwhile is revoked too.
        let apps = enrolled_apps(&store, &identity, &client_id)?;
        let outcome = revoke_open(&mut signer, &store, &identity, &client_id, &apps).await;
        close(signer, home, outcome).await
    })
}

async fn revoke_open(
    signer: &mut Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    apps: &[[u8; 16]],
) -> Result<bool, PubkyCoreError> {
    // Approvals for this app still kept must not finish after the user revoked it.
    drop_kept_for_app(store, identity, client_id)?;
    // Finish what an earlier call left, or revoke refuses with a flow in progress.
    signer.resume().await.map_err(signer_error)?;
    // Revoke each App ID even when one fails, so none is skipped; report the first failure.
    let mut failure = None;
    for app_id in apps {
        match signer
            .revoke(*app_id, None, UserConfirmed::shown_and_confirmed())
            .await
        {
            // Already gone from the newest version: nothing left to revoke.
            Ok(_) | Err(SignerError::Refused(Refusal::NotListed)) => {}
            Err(error) => {
                failure.get_or_insert(signer_error(error));
            }
        }
    }
    if let Some(error) = failure {
        return Err(error);
    }
    forget_apps(store, identity, client_id)?;
    Ok(true)
}

/// Whether a first enrollment stopped for the user: it won't finish by retrying.
fn first_enrollment_stopped(signer: &Signer, error: &SignerError) -> bool {
    matches!(
        error,
        SignerError::Refused(Refusal::FirstEnrollmentHeld | Refusal::FirstAccountPresent)
    ) || matches!(
        signer.status(),
        SignerStatus::FirstEnrollmentHeld | SignerStatus::FirstAccountPresent
    )
}

async fn approve_open(
    signer: &mut Signer,
    keypair: &Keypair,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
) -> Result<(), PubkyCoreError> {
    save_origin(store, identity, signer, request.origin.as_deref())?;
    // Keep the confirmed request before anything is sent, so a failure after it resumes.
    // A retry of a request already kept goes on from where it stopped: its consent and whether
    // the grant went out stay as they were.
    let earlier = pending(store, identity)?
        .into_iter()
        .find_map(|(hash, kept)| kept.filter(|_| hash == request.hash));
    let mut kept = Pending::confirmed(&request.url);
    if earlier.is_none() {
        save_pending(store, identity, &request.hash, &kept)?;
    }
    if let Err(error) = signer.resume().await {
        // A first enrollment stopped for the user won't finish on its own: nothing to resume.
        if first_enrollment_stopped(signer, &error) {
            drop_pending(store, identity, &request.hash)?;
            return Err(refused(
                REFUSED_FIRST_ENROLLMENT_HELD,
                &format!("signer: {error}"),
            ));
        }
        return Err(signer_error(error));
    }
    mark_enrolled(store, identity)?;
    save_origin(store, identity, signer, None)?;
    if let Some(earlier) = earlier {
        return match resume_one(signer, keypair, store, identity, request, earlier).await? {
            true => Ok(()),
            // Dropped: the request changed or was refused since it was kept.
            false => Err(refused(
                REFUSED_REQUEST,
                "the kept approval no longer holds: ask the app again",
            )),
        };
    }
    let approved = match signer.approved(&request.hash).map_err(signer_error)? {
        Some(approved) => approved,
        None => {
            // The user is here and confirmed this request: a fresh review is what they saw.
            let review = match signer.review(&request.signed, &request.auth) {
                Ok(review) => review,
                Err(error) => {
                    drop_pending(store, identity, &request.hash)?;
                    return Err(review_error(error));
                }
            };
            kept.consent = Some(review.consent());
            save_pending(store, identity, &request.hash, &kept)?;
            // Before signing: an approval that lists the app and then fails must still be
            // found when the user revokes it.
            remember_app(store, identity, &request.auth.client_id, review.app_id)?;
            approve(signer, store, identity, &request.hash, review).await?
        }
    };
    deliver(signer, keypair, store, identity, request, approved, kept).await
}

async fn resume_open(
    signer: &mut Signer,
    keypair: &Keypair,
    store: &Arc<SqliteStore>,
    identity: &str,
) -> Result<u32, PubkyCoreError> {
    if let Err(error) = signer.resume().await {
        if first_enrollment_stopped(signer, &error) {
            // Nothing kept can finish while the first enrollment waits for the user.
            for (hash, _) in pending(store, identity)? {
                drop_pending(store, identity, &hash)?;
            }
            return Err(refused(
                REFUSED_FIRST_ENROLLMENT_HELD,
                &format!("signer: {error}"),
            ));
        }
        return Err(signer_error(error));
    }
    mark_enrolled(store, identity)?;
    save_origin(store, identity, signer, None)?;
    let mut delivered = 0;
    let mut failure = None;
    let now = unix_now();
    for (hash, kept) in pending(store, identity)? {
        // A kept request that no longer reads, or that the app stopped waiting for, can't be
        // delivered: drop it.
        let request = match kept
            .as_ref()
            .map(|kept| EnrollmentRequest::parse(&kept.url))
        {
            Some(Ok(request))
                if request.hash == hash
                    && kept.as_ref().is_some_and(|kept| {
                        now.saturating_sub(kept.saved_at) < PENDING_TTL_SECS
                    }) =>
            {
                request
            }
            _ => {
                // An expired approval whose grant went out leaves only the signer's record of
                // delivery: clear it, so the signer doesn't hold the claim.
                if kept.as_ref().is_some_and(|kept| kept.granted) {
                    if let Ok(Some(approved)) = signer.approved(&hash) {
                        let _ = signer.claim_delivered(&approved.request).await;
                    }
                }
                drop_pending(store, identity, &hash)?;
                continue;
            }
        };
        let Some(kept) = kept else { continue };
        // One approval that can't be finished now doesn't hold back the others.
        match resume_one(signer, keypair, store, identity, &request, kept).await {
            Ok(true) => delivered += 1,
            Ok(false) => {}
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    signer.run_due().await.map_err(signer_error)?;
    match failure {
        Some(error) => Err(error),
        None => Ok(delivered),
    }
}

/// Finish one kept approval. `Ok(false)` when it was dropped: the review refused, or the
/// user's choice no longer matches it.
async fn resume_one(
    signer: &mut Signer,
    keypair: &Keypair,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
    kept: Pending,
) -> Result<bool, PubkyCoreError> {
    let approved = signer.approved(&request.hash).map_err(signer_error)?;
    if kept.granted {
        // The app has its grant: only the signer's record of delivery is left. Granting again
        // would issue a second grant.
        if let Some(approved) = approved {
            signer
                .claim_delivered(&approved.request)
                .await
                .map_err(signer_error)?;
        }
        drop_pending(store, identity, &request.hash)?;
        return Ok(true);
    }
    let approved = match approved {
        Some(approved) => approved,
        None => {
            let review = match signer.review(&request.signed, &request.auth) {
                Ok(review) => review,
                Err(_) => {
                    drop_pending(store, identity, &request.hash)?;
                    return Ok(false);
                }
            };
            // Sign only what the user confirmed (signer host guide 3.2): their saved choice,
            // or, saved before the review, a first approval with nothing to renew.
            let review = match &kept.consent {
                Some(consent) => consent.apply_to(review).ok(),
                None => (!review.renews).then_some(review),
            };
            let Some(review) = review else {
                drop_pending(store, identity, &request.hash)?;
                return Ok(false);
            };
            remember_app(store, identity, &request.auth.client_id, review.app_id)?;
            approve(signer, store, identity, &request.hash, review).await?
        }
    };
    deliver(signer, keypair, store, identity, request, approved, kept).await?;
    Ok(true)
}

/// Sign the reviewed approval. A refusal here may clear up (the clock, a held claim, records
/// behind), so the approval stays kept for [`dispatch_resume`], except a changed review.
async fn approve(
    signer: &mut Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    hash: &[u8; 32],
    review: AppReview,
) -> Result<ApprovedRequest, PubkyCoreError> {
    match signer.approve(review).await {
        Ok(approved) => Ok(approved),
        // Refusals that won't clear up by retrying: the app asks again (or can't, at all).
        Err(
            error @ SignerError::Refused(
                Refusal::ApprovalChanged
                | Refusal::NotJoined
                | Refusal::CutOff
                | Refusal::IdentityTooLarge { .. }
                | Refusal::AppRequest { .. },
            ),
        ) => {
            drop_pending(store, identity, hash)?;
            Err(review_error(error))
        }
        Err(error) => Err(signer_error(error)),
    }
}

/// Post the claim to the relay, then grant the approved capabilities, then tell the signer
/// (signer host guide 3.2: claim first, exactly `caps`, `claim_delivered` last). The kept
/// approval is marked granted in between, so a restart doesn't grant twice.
async fn deliver(
    signer: &mut Signer,
    keypair: &Keypair,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
    approved: ApprovedRequest,
    mut kept: Pending,
) -> Result<(), PubkyCoreError> {
    // Before anything leaves: an enrollment the app may hold is one revoking it must find.
    remember_app(store, identity, &request.auth.client_id, approved.app_id)?;
    let channel = HttpRelayInboxChannel::new(
        request.relay.clone(),
        claim_channel_id(&request.auth.secret),
    )
    .map_err(sdk_error)?;
    let sealed = seal_claim(&approved.claim, &request.auth.secret)?;
    channel
        .produce(get_pubky_client().client(), &sealed)
        .await
        .map_err(|error| pending_error(PubkyCoreError::from(error)))?;
    let caps = Capabilities::try_from(approved.caps.as_str())
        .map_err(|error| validation(format!("approved capabilities: {error}")))?;
    get_pubky_client()
        .signer(keypair.clone())
        .approve_auth_with_capabilities(&request.url, &caps)
        .await
        .map_err(|error| pending_error(PubkyCoreError::from(error)))?;
    kept.granted = true;
    save_pending(store, identity, &request.hash, &kept)?;
    signer
        .claim_delivered(&approved.request)
        .await
        .map_err(signer_error)?;
    drop_pending(store, identity, &request.hash)
}

/// An enrollment request read from a Pubky Auth URL and checked against it (wire 3.9 steps 1-3).
struct EnrollmentRequest {
    url: String,
    signed: SignedDoc,
    app_request: AppRequest,
    hash: [u8; 32],
    auth: AuthRequest,
    relay: Url,
    origin: Option<String>,
    /// The identity the app asks to approve, when it names one (`spk`).
    expected_signer: Option<String>,
}

impl EnrollmentRequest {
    fn check_signer(&self, identity: &str) -> Result<(), PubkyCoreError> {
        match &self.expected_signer {
            Some(expected) if expected != identity => Err(refused(
                REFUSED_OTHER_PUBKY,
                "the app asks another pubky to approve this request",
            )),
            _ => Ok(()),
        }
    }

    fn parse(auth_url: &str) -> Result<Self, PubkyCoreError> {
        let url = Url::parse(auth_url).map_err(|_| validation("not a URL"))?;
        // Ring's own scheme carries the same requests (`pubkyring://signin_grant?…`).
        if !matches!(url.scheme(), "pubkyauth" | "pubkyring") {
            return Err(refused(REFUSED_LINK, "not a Pubky Auth URL"));
        }
        if unique_query(&url, CLAIM_PARAM)?.as_deref() != Some(CLAIM_TYPE) {
            return Err(validation(
                "the request doesn't ask for a Dispatch approval claim",
            ));
        }
        let encoded = unique_query(&url, REQUEST_PARAM)?
            .ok_or_else(|| validation("the request carries no Dispatch app request"))?;
        let origin = unique_query(&url, ORIGIN_PARAM)?;
        if let Some(origin) = &origin {
            if !reachable_origin(origin) {
                return Err(refused(
                    REFUSED_ORIGIN,
                    "the Dispatch origin isn't an https origin on port 443",
                ));
            }
        }

        let link: DeepLink = auth_url
            .parse()
            .map_err(|_| refused(REFUSED_LINK, "not a Pubky grant request"))?;
        // A sign-up link is refused: the signer reaches the identity's Homeserver by signing
        // in, so the identity must have signed up already.
        let DeepLink::SigninGrant(link) = link else {
            return Err(refused(
                REFUSED_LINK,
                "only a sign-in grant request can enroll an app",
            ));
        };
        let p = link.params();
        let (caps, relay, channel, client_id, client_pk) = (
            p.capabilities.clone(),
            p.relay.clone(),
            p.relay_channel,
            p.client_id.clone(),
            p.client_pk.clone(),
        );
        let expected_signer = p.expected_signer.as_ref().map(pubky::PublicKey::z32);
        let GrantRelayChannel::SharedSecret(secret) = channel else {
            return Err(refused(
                REFUSED_LINK,
                "a Dispatch enrollment needs a shared-secret grant request",
            ));
        };
        if !matches!(relay.scheme(), "http" | "https") || relay.host_str().is_none() {
            return Err(validation("the relay URL isn't an absolute HTTP(S) URL"));
        }

        let bytes = URL_SAFE_NO_PAD
            .decode(encoded.as_bytes())
            .map_err(|_| validation("the app request isn't base64url"))?;
        let signed: SignedDoc = serde_json::from_slice(&bytes)
            .map_err(|_| validation("the app request isn't a signed document"))?;
        let app_request = AppRequest::verify(&signed)
            .map_err(|_| refused(REFUSED_SIGNATURE, "the app request doesn't verify"))?;
        let auth = AuthRequest {
            client_id: client_id.to_string(),
            client_key: client_pk.to_bytes(),
            caps: caps.to_string(),
            secret,
        };
        if !app_request.binds(&auth) {
            return Err(refused(
                REFUSED_SIGNATURE,
                "the app request isn't bound to this auth request",
            ));
        }
        let body = app_request.body();
        let protocols = paykit_protocols()?;
        let grant_paths = protocols
            .grant_paths(&body.app_id, &body.scopes)
            .map_err(review_error)?;
        let extra: Vec<&str> = grant_paths.iter().map(|p| p.path.as_str()).collect();
        check_caps(&body.caps, &body.app_id, &extra).map_err(|_| {
            refused(
                REFUSED_OUTSIDE_PATHS,
                "the request asks for paths outside the app's own",
            )
        })?;
        let hash = app_request.hash();
        Ok(Self {
            url: auth_url.to_owned(),
            signed,
            app_request,
            hash,
            auth,
            relay,
            origin,
            expected_signer,
        })
    }
}

/// An origin the signer's transport accepts with its default settings, checked before the
/// identity is bound to it: a valid origin with no port other than 443 (Dispatch wire 7.1).
/// An origin the signer's transport accepts: the transport's own check, with no extra ports.
fn reachable_origin(origin: &str) -> bool {
    is_origin(origin)
        && check_url(
            origin,
            &UrlUse::DispatchOrigin {
                extra_ports: Vec::new(),
            },
        )
        .is_ok()
}

fn unique_query(url: &Url, name: &str) -> Result<Option<String>, PubkyCoreError> {
    let mut found = None;
    for (key, value) in url.query_pairs() {
        if key == name {
            if found.is_some() || value.is_empty() {
                return Err(validation(format!("{name} must appear once, with a value")));
            }
            found = Some(value.into_owned());
        }
    }
    Ok(found)
}

/// The relay channel of the approval claim: base64url(BLAKE3(claim type | "|" | secret))
/// (Paykit `specs/pubky-auth-companion-claims.md`).
fn claim_channel_id(secret: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CLAIM_TYPE.as_bytes());
    hasher.update(b"|");
    hasher.update(secret);
    URL_SAFE_NO_PAD.encode(hasher.finalize().as_bytes())
}

/// The relay body of the claim: a fresh 24-byte nonce, then the XSalsa20-Poly1305 box of the
/// signed claim under the auth secret. The claim is posted as the signer made it: it is
/// already signed by the identity key (wire 3.10).
fn seal_claim(claim: &[u8], secret: &[u8; 32]) -> Result<Vec<u8>, PubkyCoreError> {
    let cipher = XSalsa20Poly1305::new(secret.into());
    let nonce = XSalsa20Poly1305::generate_nonce(&mut OsRng);
    let sealed = cipher
        .encrypt(&nonce, claim)
        .map_err(|_| validation("the claim couldn't be encrypted"))?;
    let mut body = Vec::with_capacity(nonce.len() + sealed.len());
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&sealed);
    Ok(body)
}

fn paykit_protocols() -> Result<Protocols, PubkyCoreError> {
    Protocols::new(vec![Arc::new(PaykitProtocol)]).map_err(|error| PubkyCoreError::State {
        details: format!("protocol registration: {error}"),
    })
}

fn open_store(store_dir: &str, store_key: &str) -> Result<Arc<SqliteStore>, PubkyCoreError> {
    let bytes =
        Zeroizing::new(hex::decode(store_key).map_err(|_| validation("the store key isn't hex"))?);
    let key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| validation("the store key must be 32 bytes"))?;
    let key = Zeroizing::new(key);
    let dir = PathBuf::from(store_dir);
    if store_dir.is_empty() || !dir.is_absolute() {
        return Err(validation("the store directory must be an absolute path"));
    }
    std::fs::create_dir_all(&dir).map_err(|error| PubkyCoreError::State {
        details: format!("store directory: {error}"),
    })?;
    SqliteStore::open(&dir, StoreKey::from_bytes(*key))
        .map(Arc::new)
        .map_err(|error| PubkyCoreError::State {
            details: format!("signer store: {error}"),
        })
}

/// The identity's signer on this device, or `None` when this device holds no records for it.
async fn open_signer(
    store: &Arc<SqliteStore>,
    keypair: &Keypair,
    home: &Arc<RootHomeserver>,
) -> Result<Option<Signer>, PubkyCoreError> {
    match Signer::open(signer_env(store, home)?, keyring(keypair)?).await {
        Ok(signer) => Ok(Some(signer)),
        Err(SignerError::Refused(Refusal::NotSetUp)) => Ok(None),
        Err(error) => Err(signer_error(error)),
    }
}

/// Close the signer, then end the Homeserver session it signed in with, so no session is
/// left behind. The outcome's error comes first.
async fn close<T>(
    signer: Signer,
    home: Arc<RootHomeserver>,
    outcome: Result<T, PubkyCoreError>,
) -> Result<T, PubkyCoreError> {
    let closed = signer.close().await.map_err(signer_error);
    if let Ok(home) = Arc::try_unwrap(home) {
        if let Some(session) = home.session.into_inner() {
            let _ = session.signout().await;
        }
    }
    let value = outcome?;
    closed.map(|()| value)
}

fn stored_origin(signer: &Signer) -> Option<String> {
    if let Ok(Some(doc)) = signer.identity_doc() {
        return Some(doc.inbox().url.clone());
    }
    signer
        .first_enrollment_origin()
        .ok()
        .flatten()
        .map(str::to_owned)
}

fn signer_env(
    store: &Arc<SqliteStore>,
    home: &Arc<RootHomeserver>,
) -> Result<SignerEnv, PubkyCoreError> {
    let transport =
        HttpTransport::new(HttpConfig::default()).map_err(|error| PubkyCoreError::Build {
            details: format!("Dispatch transport: {error}"),
        })?;
    Ok(SignerEnv {
        store: StoreHandle::blocking(store.clone() as Arc<dyn StateStore>),
        clock: Arc::new(SystemClock),
        transport: Arc::new(transport),
        homeserver: home.clone(),
        protocols: paykit_protocols()?,
    })
}

fn keyring(keypair: &Keypair) -> Result<IdentityKeyring, PubkyCoreError> {
    let secret = IdentitySecret::from_slice(Zeroizing::new(keypair.secret()).as_slice())
        .map_err(|_| validation("the secret key isn't 32 bytes"))?;
    IdentityKeyring::open(Arc::new(CallVault(secret))).map_err(|error| PubkyCoreError::State {
        details: format!("identity key: {error}"),
    })
}

fn keypair(secret_key: &str) -> Result<Keypair, PubkyCoreError> {
    get_keypair_from_secret_key(secret_key).map_err(validation)
}

/// The identity secret for one call only: the host keeps the key, the signer never stores it.
struct CallVault(IdentitySecret);

impl SecretVault for CallVault {
    fn load(&self) -> Result<Option<IdentitySecret>, VaultError> {
        Ok(Some(self.0.clone()))
    }

    fn add(&self, _: &IdentitySecret) -> Result<AddOutcome, VaultError> {
        Ok(AddOutcome::Occupied)
    }

    fn delete(&self, _: &IdentitySecret) -> Result<(), VaultError> {
        Ok(())
    }
}

/// The identity's Homeserver through a root session, signed in on first use.
struct RootHomeserver {
    keypair: Keypair,
    session: tokio::sync::OnceCell<PubkySession>,
}

impl RootHomeserver {
    fn new(keypair: Keypair) -> Self {
        Self {
            keypair,
            session: tokio::sync::OnceCell::new(),
        }
    }

    async fn session(&self) -> Result<&PubkySession, TransportError> {
        self.session
            .get_or_try_init(|| async {
                let client_id = ClientId::new(SIGNER_CLIENT_ID)
                    .map_err(|error| TransportError::Other(error.to_string()))?;
                get_pubky_client()
                    .signer(self.keypair.clone())
                    .signin(client_id)
                    .await
                    .map_err(transport_error)
            })
            .await
    }
}

impl Homeserver for RootHomeserver {
    fn get(&self, path: &str) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        let path = path.to_owned();
        Box::pin(async move {
            let session = self.session().await?;
            match session.storage().get(path).await {
                Ok(response) => response
                    .bytes()
                    .await
                    .map(|bytes| Some(bytes.to_vec()))
                    .map_err(|error| TransportError::Other(error.to_string())),
                Err(error) if is_missing(&error) => Ok(None),
                Err(error) => Err(transport_error(error)),
            }
        })
    }

    fn put(&self, path: &str, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>> {
        let path = path.to_owned();
        Box::pin(async move {
            let session = self.session().await?;
            session
                .storage()
                .put(path, bytes)
                .await
                .map(|_| ())
                .map_err(transport_error)
        })
    }

    fn delete(&self, path: &str) -> BoxFuture<'_, Result<(), TransportError>> {
        let path = path.to_owned();
        Box::pin(async move {
            let session = self.session().await?;
            match session.storage().delete(path).await {
                Ok(_) => Ok(()),
                Err(error) if is_missing(&error) => Ok(()),
                Err(error) => Err(transport_error(error)),
            }
        })
    }
}

/// Only a 404 or 410 from the Homeserver means "no such file" (signer host guide 1).
fn is_missing(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Request(RequestError::Server { status, .. })
            if status.as_u16() == 404 || status.as_u16() == 410
    )
}

fn transport_error(error: SdkError) -> TransportError {
    TransportError::Other(error.to_string())
}

/// The kept approvals for the app `client_id`.
fn kept_for_app(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
) -> Result<Vec<[u8; 32]>, PubkyCoreError> {
    Ok(pending(store, identity)?
        .into_iter()
        .filter(|(_, kept)| {
            kept.as_ref()
                .and_then(|kept| EnrollmentRequest::parse(&kept.url).ok())
                .is_some_and(|request| request.auth.client_id == client_id)
        })
        .map(|(hash, _)| hash)
        .collect())
}

fn drop_kept_for_app(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
) -> Result<(), PubkyCoreError> {
    for hash in kept_for_app(store, identity, client_id)? {
        drop_pending(store, identity, &hash)?;
    }
    Ok(())
}

/// A confirmed approval kept until the app has it (signer host guide 3.2).
#[derive(serde::Serialize, serde::Deserialize)]
struct Pending {
    /// When the user confirmed it, Unix seconds.
    saved_at: u64,
    /// The auth URL carrying the request.
    url: String,
    /// The review the user confirmed, once the signer made it; applied before signing on
    /// resume, so a changed review or a renewal nobody confirmed is refused.
    consent: Option<ApprovalConsent>,
    /// The grant was issued: only the signer's record of delivery is left.
    granted: bool,
}

impl Pending {
    fn confirmed(url: &str) -> Self {
        Self {
            saved_at: unix_now(),
            url: url.to_owned(),
            consent: None,
            granted: false,
        }
    }
}

fn save_pending(
    store: &Arc<SqliteStore>,
    identity: &str,
    hash: &[u8; 32],
    kept: &Pending,
) -> Result<(), PubkyCoreError> {
    let value = serde_json::to_vec(kept).map_err(|error| PubkyCoreError::DecodeJson {
        details: error.to_string(),
    })?;
    let mut batch = WriteBatch::new();
    batch
        .put(&pending_ns(identity), hash.to_vec(), value)
        .map_err(|error| validation(format!("pending approval: {error}")))?;
    store.commit(batch).map_err(store_error)
}

fn drop_pending(
    store: &Arc<SqliteStore>,
    identity: &str,
    hash: &[u8; 32],
) -> Result<(), PubkyCoreError> {
    let mut batch = WriteBatch::new();
    batch
        .delete(&pending_ns(identity), hash.to_vec())
        .map_err(|error| validation(format!("pending approval: {error}")))?;
    store.commit(batch).map_err(store_error)
}

/// A kept approval's request hash, and the approval; `None` when it doesn't read.
type KeptApproval = ([u8; 32], Option<Pending>);

/// The kept approvals; one that doesn't read is to be dropped.
fn pending(store: &Arc<SqliteStore>, identity: &str) -> Result<Vec<KeptApproval>, PubkyCoreError> {
    let entries = store
        .scan(&pending_ns(identity), &[], None, 64)
        .map_err(store_error)?;
    Ok(entries
        .into_iter()
        .filter_map(|(key, value)| {
            let hash: [u8; 32] = key.try_into().ok()?;
            Some((hash, serde_json::from_slice(&value).ok()))
        })
        .collect())
}

/// Record that the identity's enrollment at its Dispatch went through: until then a review
/// says it isn't enrolled, whatever origin it is bound to.
fn mark_enrolled(store: &Arc<SqliteStore>, identity: &str) -> Result<(), PubkyCoreError> {
    if is_enrolled(store, identity)? {
        return Ok(());
    }
    let mut batch = WriteBatch::new();
    batch
        .put(ENROLLED_NS, identity.as_bytes().to_vec(), vec![1])
        .map_err(|error| validation(format!("enrollment: {error}")))?;
    store.commit(batch).map_err(store_error)
}

fn is_enrolled(store: &Arc<SqliteStore>, identity: &str) -> Result<bool, PubkyCoreError> {
    Ok(store
        .get(ENROLLED_NS, identity.as_bytes())
        .map_err(store_error)?
        .is_some())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn save_origin(
    store: &Arc<SqliteStore>,
    identity: &str,
    signer: &Signer,
    requested: Option<&str>,
) -> Result<(), PubkyCoreError> {
    let Some(origin) = stored_origin(signer).or_else(|| requested.map(str::to_owned)) else {
        return Ok(());
    };
    if load_origin(store, identity)?.as_deref() == Some(origin.as_str()) {
        return Ok(());
    }
    let mut batch = WriteBatch::new();
    batch
        .put(ORIGIN_NS, identity.as_bytes().to_vec(), origin.into_bytes())
        .map_err(|error| validation(format!("dispatch origin: {error}")))?;
    store.commit(batch).map_err(store_error)
}

fn load_origin(store: &Arc<SqliteStore>, identity: &str) -> Result<Option<String>, PubkyCoreError> {
    Ok(store
        .get(ORIGIN_NS, identity.as_bytes())
        .map_err(store_error)?
        .and_then(|value| String::from_utf8(value).ok()))
}

/// The App IDs `client_id` was enrolled with for `identity`, 16 bytes each.
fn enrolled_apps(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
) -> Result<Vec<[u8; 16]>, PubkyCoreError> {
    Ok(store
        .get(&apps_ns(identity), client_id.as_bytes())
        .map_err(store_error)?
        .unwrap_or_default()
        .as_chunks::<16>()
        .0
        .to_vec())
}

fn remember_app(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    app_id: [u8; 16],
) -> Result<(), PubkyCoreError> {
    let mut apps = enrolled_apps(store, identity, client_id)?;
    if apps.contains(&app_id) {
        return Ok(());
    }
    apps.push(app_id);
    let mut batch = WriteBatch::new();
    batch
        .put(
            &apps_ns(identity),
            client_id.as_bytes().to_vec(),
            apps.concat(),
        )
        .map_err(|error| validation(format!("enrolled app: {error}")))?;
    store.commit(batch).map_err(store_error)
}

fn forget_apps(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
) -> Result<(), PubkyCoreError> {
    let mut batch = WriteBatch::new();
    batch
        .delete(&apps_ns(identity), client_id.as_bytes().to_vec())
        .map_err(|error| validation(format!("enrolled app: {error}")))?;
    store.commit(batch).map_err(store_error)
}

fn apps_ns(identity: &str) -> String {
    format!("{APPS_NS}{identity}")
}

fn pending_ns(identity: &str) -> String {
    format!("{PENDING_NS}{identity}")
}

fn run<T: Send + 'static>(
    work: impl std::future::Future<Output = Result<T, PubkyCoreError>> + Send + 'static,
) -> Result<T, PubkyCoreError> {
    // On the runtime's workers: the signer needs a larger stack than an app's calling thread
    // may have.
    TOKIO_RUNTIME
        .block_on(TOKIO_RUNTIME.spawn(work))
        .unwrap_or_else(|error| {
            Err(PubkyCoreError::State {
                details: format!("signer task: {error}"),
            })
        })
}

fn validation(details: impl Into<String>) -> PubkyCoreError {
    PubkyCoreError::Validation {
        details: details.into(),
    }
}

fn refused(code: &str, details: &str) -> PubkyCoreError {
    validation(format!("dispatch-refused/{code}: {details}"))
}

fn no_dispatch() -> PubkyCoreError {
    refused(
        REFUSED_NO_DISPATCH,
        "the request names no Dispatch and this identity has none yet",
    )
}

/// A signer error, coded for the host: a first enrollment held for the user refuses; a
/// wrong clock and anything else leaves the work kept for [`dispatch_resume`].
fn signer_error(error: SignerError) -> PubkyCoreError {
    let code = match &error {
        SignerError::Refused(Refusal::FirstEnrollmentHeld | Refusal::FirstAccountPresent) => {
            return refused(REFUSED_FIRST_ENROLLMENT_HELD, &format!("signer: {error}"));
        }
        SignerError::Refused(Refusal::ClockOff { .. }) => PENDING_CLOCK,
        _ => PENDING_RETRY,
    };
    PubkyCoreError::State {
        details: format!("dispatch-pending/{code}: signer: {error}"),
    }
}

/// The signer refused the request itself: the app asks again.
fn review_error(error: SignerError) -> PubkyCoreError {
    refused(REFUSED_REQUEST, &format!("signer: {error}"))
}

/// A network failure after the approval was kept: [`dispatch_resume`] finishes it.
fn pending_error(error: PubkyCoreError) -> PubkyCoreError {
    PubkyCoreError::State {
        details: format!("dispatch-pending/{PENDING_RETRY}: {error}"),
    }
}

fn store_error(error: pubky_dispatch_client::error::StoreError) -> PubkyCoreError {
    PubkyCoreError::State {
        details: format!("signer store: {error}"),
    }
}

fn sdk_error(error: SdkError) -> PubkyCoreError {
    PubkyCoreError::from(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_channel_matches_the_companion_claims_rule() {
        let secret = [7u8; 32];
        let mut expected = blake3::Hasher::new();
        expected.update(b"pubky-dispatch.v1.approval|");
        expected.update(&secret);
        assert_eq!(
            claim_channel_id(&secret),
            URL_SAFE_NO_PAD.encode(expected.finalize().as_bytes())
        );
    }

    #[test]
    fn sealed_claim_opens_with_the_auth_secret() {
        let secret = [9u8; 32];
        let body = seal_claim(b"approval||sig", &secret).unwrap();
        let (nonce, sealed) = body.split_at(24);
        let opened = XSalsa20Poly1305::new((&secret).into())
            .decrypt(nonce.into(), sealed)
            .unwrap();
        assert_eq!(opened, b"approval||sig");
    }

    /// A link built the way Bitkit builds it: Paykit's signed app request, bound to a
    /// shared-secret `signin_grant` for the app's own record path.
    fn bitkit_link(scopes: &[&str]) -> (String, [u8; 32]) {
        use pubky_dispatch_core::keys::AppKeys;
        use pubky_dispatch_core::records::{app_record_path, AppRequestBody};

        let keys = AppKeys::generate().unwrap();
        let client = Keypair::random().public_key();
        let secret = [5u8; 32];
        let auth = AuthRequest {
            client_id: "to.bitkit".into(),
            client_key: client.to_bytes(),
            caps: format!("{}:rw", app_record_path(&keys.app_id_bytes())),
            secret,
        };
        let body =
            AppRequestBody::new(&keys, scopes.iter().map(|s| s.to_string()).collect(), &auth);
        let request = AppRequest::sign(&keys, body).unwrap();
        let signed = URL_SAFE_NO_PAD.encode(serde_json::to_vec(request.signed()).unwrap());
        let link = format!(
            "pubkyauth://signin_grant?caps={}&relay=https://httprelay.pubky.app/inbox/&secret={}&cid=to.bitkit&cpk={}\
             &{CLAIM_PARAM}={CLAIM_TYPE}&{REQUEST_PARAM}={signed}&{ORIGIN_PARAM}=https://dispatch.staging.pubky.app",
            auth.caps,
            URL_SAFE_NO_PAD.encode(secret),
            client.z32(),
        );
        (link, request.hash())
    }

    #[test]
    fn a_bitkit_enrollment_request_is_accepted() {
        let scopes = [
            "paykit_pay",
            "paykit_request",
            "paykit_allowance",
            "paykit_allowance_execute",
            "paykit_contacts",
            "paykit_manage_contacts",
            "paykit_recovery",
        ];
        let (link, hash) = bitkit_link(&scopes);
        let request = EnrollmentRequest::parse(&link).unwrap();
        assert_eq!(request.hash, hash);
        assert_eq!(request.auth.client_id, "to.bitkit");
        assert_eq!(
            request.origin.as_deref(),
            Some("https://dispatch.staging.pubky.app")
        );
    }

    #[test]
    fn a_request_bound_to_another_auth_request_is_refused() {
        let (link, _) = bitkit_link(&["paykit_pay"]);
        let other = link.replace("cid=to.bitkit", "cid=evil.example");
        assert!(EnrollmentRequest::parse(&other).is_err());
    }

    #[test]
    fn a_request_for_another_pubky_is_refused() {
        let (link, _) = bitkit_link(&["paykit_pay"]);
        let other = Keypair::random().public_key().z32();
        let request = EnrollmentRequest::parse(&format!("{link}&spk={other}")).unwrap();
        assert!(request.check_signer(&other).is_ok());
        let me = Keypair::random().public_key().z32();
        assert!(request.check_signer(&me).is_err());
    }

    #[test]
    fn sign_up_links_and_repeated_parameters_are_refused() {
        let (link, _) = bitkit_link(&["paykit_pay"]);
        let signup = link.replace("signin_grant", "signup_grant");
        assert!(EnrollmentRequest::parse(&signup).is_err());
        let repeated = format!("{link}&{CLAIM_PARAM}={CLAIM_TYPE}");
        assert!(EnrollmentRequest::parse(&repeated).is_err());
        let bad_origin = link.replace("https://dispatch.staging.pubky.app", "dispatch");
        assert!(EnrollmentRequest::parse(&bad_origin).is_err());
    }

    #[test]
    fn kept_approvals_round_trip() {
        let dir = std::env::temp_dir().join(format!("dispatch-signer-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let hash = [3u8; 32];
        let mut kept = Pending::confirmed("pubkyauth://kept");
        kept.granted = true;
        save_pending(&store, "me", &hash, &kept).unwrap();
        let read = pending(&store, "me").unwrap();
        assert_eq!(read.len(), 1);
        let (read_hash, read) = &read[0];
        let read = read.as_ref().unwrap();
        assert_eq!(
            (*read_hash, read.url.as_str(), read.granted),
            (hash, "pubkyauth://kept", true)
        );
        assert!(read.consent.is_none());
        assert!(unix_now() - read.saved_at < 60);
        assert!(pending(&store, "someone-else").unwrap().is_empty());
        drop_pending(&store, "me", &hash).unwrap();
        assert!(pending(&store, "me").unwrap().is_empty());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_origin_the_transport_refuses_is_refused_before_anything_is_kept() {
        let (link, _) = bitkit_link(&["paykit_pay"]);
        for origin in [
            "https://dispatch.example:1",
            "https://first.example:8443",
            "https://127.0.0.1",
            "https://10.0.0.1",
        ] {
            let bad = link.replace("https://dispatch.staging.pubky.app", origin);
            let error = EnrollmentRequest::parse(&bad).err().unwrap().to_string();
            assert!(error.contains("dispatch-refused/origin: "), "{error}");
        }
        let explicit = link.replace(
            "https://dispatch.staging.pubky.app",
            "https://dispatch.staging.pubky.app:443",
        );
        assert!(EnrollmentRequest::parse(&explicit).is_ok());
    }

    #[test]
    fn a_bound_origin_reads_as_not_enrolled_until_enrollment_went_through() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let dir = std::env::temp_dir().join(format!("dispatch-enrolled-test-{}", unix_now_nanos()));
        let key = "ef".repeat(32);
        let review = |store_key: &str| -> serde_json::Value {
            let json = dispatch_review_request(
                link.clone(),
                identity.clone(),
                dir.to_str().unwrap().to_owned(),
                store_key.to_owned(),
            )
            .unwrap();
            serde_json::from_str(&json).unwrap()
        };
        assert_eq!(review("")["enrolled"], false);
        {
            let store = open_store(dir.to_str().unwrap(), &key).unwrap();
            let mut batch = WriteBatch::new();
            batch
                .put(
                    ORIGIN_NS,
                    identity.as_bytes().to_vec(),
                    b"https://bound.example".to_vec(),
                )
                .unwrap();
            store.commit(batch).unwrap();
        }
        let bound = review(&key);
        assert_eq!(
            (bound["enrolled"].clone(), bound["dispatchOrigin"].clone()),
            (false.into(), "https://bound.example".into())
        );
        mark_enrolled(&open_store(dir.to_str().unwrap(), &key).unwrap(), &identity).unwrap();
        assert_eq!(review(&key)["enrolled"], true);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn unix_now_nanos() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    }

    #[test]
    fn refusals_carry_their_code() {
        let (link, _) = bitkit_link(&["paykit_pay"]);
        let other = Keypair::random().public_key().z32();
        let request = EnrollmentRequest::parse(&format!("{link}&spk={other}")).unwrap();
        let me = Keypair::random().public_key().z32();
        let error = request.check_signer(&me).unwrap_err().to_string();
        assert!(error.contains("dispatch-refused/other-pubky: "), "{error}");
        let signup = link.replace("signin_grant", "signup_grant");
        let error = EnrollmentRequest::parse(&signup).err().unwrap().to_string();
        assert!(error.contains("dispatch-refused/link: "), "{error}");
    }

    #[test]
    fn review_refusals_carry_their_code() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let identity = Keypair::random().public_key().z32();
        let review = |url: String| {
            dispatch_review_request(url, identity.clone(), "/unused".into(), String::new())
                .err()
                .unwrap()
                .to_string()
        };
        let no_origin = link.replace(
            "&x-pubky-dispatch-origin=https://dispatch.staging.pubky.app",
            "",
        );
        assert!(review(no_origin).contains("dispatch-refused/no-dispatch: "));
        let (other, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let swapped = format!(
            "{}{}",
            &link[..link.find("&x-pubky-dispatch-request=").unwrap()],
            &other[other.find("&x-pubky-dispatch-request=").unwrap()..]
        );
        assert!(review(swapped).contains("dispatch-refused/signature: "));
        assert!(!dispatch_app_enrolled(
            "bitkit".into(),
            identity.clone(),
            "/unused".into(),
            String::new()
        )
        .unwrap());
        assert_eq!(
            dispatch_resume(
                hex::encode(Keypair::random().secret_key()),
                "/unused".into(),
                String::new()
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn revoking_an_app_drops_its_unsigned_approvals() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let dir = std::env::temp_dir().join(format!("dispatch-revoke-test-{}", unix_now_nanos()));
        let key = "cd".repeat(32);
        {
            let store = open_store(dir.to_str().unwrap(), &key).unwrap();
            save_pending(&store, &identity, &request.hash, &Pending::confirmed(&link)).unwrap();
        }
        let client = request.auth.client_id.clone();
        let path = dir.to_str().unwrap().to_owned();
        assert!(
            dispatch_app_enrolled(client.clone(), identity.clone(), path.clone(), key.clone())
                .unwrap()
        );
        assert!(!dispatch_app_enrolled(
            "other".into(),
            identity.clone(),
            path.clone(),
            key.clone()
        )
        .unwrap());
        let secret = hex::encode(keypair.secret_key());
        assert!(dispatch_revoke_app(client.clone(), secret, path.clone(), key.clone()).unwrap());
        assert!(!dispatch_app_enrolled(client, identity.clone(), path, key.clone()).unwrap());
        let store = open_store(dir.to_str().unwrap(), &key).unwrap();
        assert!(pending(&store, &identity).unwrap().is_empty());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ring_scheme_links_are_accepted() {
        let (link, _) = bitkit_link(&["paykit_pay"]);
        let ring = link.replacen("pubkyauth://", "pubkyring://", 1);
        assert!(EnrollmentRequest::parse(&ring).is_ok());
    }

    #[test]
    fn enrolled_apps_are_remembered_per_client() {
        let dir = std::env::temp_dir().join(format!("dispatch-apps-test-{}", unix_now_nanos()));
        let key = "cd".repeat(32);
        let store = open_store(dir.to_str().unwrap(), &key).unwrap();
        remember_app(&store, "me", "bitkit", [1; 16]).unwrap();
        remember_app(&store, "me", "bitkit", [2; 16]).unwrap();
        remember_app(&store, "me", "bitkit", [1; 16]).unwrap();
        assert_eq!(
            enrolled_apps(&store, "me", "bitkit").unwrap(),
            vec![[1; 16], [2; 16]]
        );
        assert!(enrolled_apps(&store, "me", "other").unwrap().is_empty());
        forget_apps(&store, "me", "bitkit").unwrap();
        assert!(enrolled_apps(&store, "me", "bitkit").unwrap().is_empty());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_url_without_the_dispatch_claim_is_refused() {
        let error =
            EnrollmentRequest::parse("pubkyauth://signin_grant?x-pubky-dispatch-request=e30")
                .err()
                .unwrap();
        assert!(error.to_string().contains("Dispatch approval claim"));
    }
}
