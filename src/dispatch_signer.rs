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
//! A refused request's error details start with `dispatch-refused/<code>: `, so the host can
//! explain it in the user's language; the codes are the `REFUSED_*` constants.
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
use pubky_dispatch_core::records::{check_caps, is_origin, AppRequest, AuthRequest};
use pubky_dispatch_core::sig::SignedDoc;
use pubky_dispatch_signer::{
    AddOutcome, ApprovedRequest, Homeserver, IdentityKeyring, IdentitySecret, Protocols, Refusal,
    SecretVault, Signer, SignerEnv, SignerError, UserConfirmed, VaultError,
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
    /// Whether this device's signer already holds the identity. When false, approving first
    /// enrolls the identity at `dispatch_origin`.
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
        let origin = if store_key.is_empty() {
            None
        } else {
            load_origin(&open_store(&store_dir, &store_key)?, &identity)?
        };
        let enrolled = origin.is_some();
        let dispatch_origin = origin
            .or_else(|| request.origin.clone())
            .ok_or_else(no_dispatch)?;
        let body = request.app_request.body();
        let protocols = paykit_protocols()?;
        let terms = protocols.terms(&body.scopes).map_err(signer_error)?;
        let grant_paths = protocols
            .grant_paths(&body.app_id, &body.scopes)
            .map_err(signer_error)?;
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
/// delivered. Call it at each start and from time to time.
#[uniffi::export]
pub fn dispatch_resume(
    secret_key: String,
    store_dir: String,
    store_key: String,
) -> Result<u32, PubkyCoreError> {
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
    Ok(!enrolled_apps(&store, &identity, &client_id)?.is_empty())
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
    run(async move {
        let keypair = keypair(&secret_key)?;
        let store = open_store(&store_dir, &store_key)?;
        let identity = keypair.public_key().z32();
        let apps = enrolled_apps(&store, &identity, &client_id)?;
        if apps.is_empty() {
            return Ok(false);
        }
        let home = Arc::new(RootHomeserver::new(keypair.clone()));
        let Some(mut signer) = open_signer(&store, &keypair, &home).await? else {
            forget_apps(&store, &identity, &client_id)?;
            return Ok(false);
        };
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
    for app_id in apps {
        match signer
            .revoke(*app_id, None, UserConfirmed::shown_and_confirmed())
            .await
        {
            // Already gone from the newest version: nothing left to revoke.
            Ok(_) | Err(SignerError::Refused(Refusal::NotListed)) => {}
            Err(error) => return Err(signer_error(error)),
        }
    }
    forget_apps(store, identity, client_id)?;
    Ok(true)
}

async fn approve_open(
    signer: &mut Signer,
    keypair: &Keypair,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
) -> Result<(), PubkyCoreError> {
    save_origin(store, identity, signer, request.origin.as_deref())?;
    // Keep the confirmed request before signing, so a failure after it resumes.
    save_pending(store, identity, &request.hash, &request.url)?;
    signer.resume().await.map_err(signer_error)?;
    save_origin(store, identity, signer, None)?;
    let approved = match approve_checked(signer, request).await {
        Ok(approved) => approved,
        Err(error @ SignerError::Refused(_)) => {
            drop_pending(store, identity, &request.hash)?;
            return Err(signer_error(error));
        }
        Err(error) => return Err(signer_error(error)),
    };
    deliver(signer, keypair, store, identity, request, approved).await
}

async fn resume_open(
    signer: &mut Signer,
    keypair: &Keypair,
    store: &Arc<SqliteStore>,
    identity: &str,
) -> Result<u32, PubkyCoreError> {
    signer.resume().await.map_err(signer_error)?;
    save_origin(store, identity, signer, None)?;
    let mut delivered = 0;
    let mut failure = None;
    let now = unix_now();
    for (hash, saved_at, auth_url) in pending(store, identity)? {
        let request = match EnrollmentRequest::parse(&auth_url) {
            // A kept request that no longer reads, or that the app stopped waiting for,
            // can't be delivered: drop it.
            Ok(request)
                if request.hash == hash && now.saturating_sub(saved_at) < PENDING_TTL_SECS =>
            {
                request
            }
            _ => {
                drop_pending(store, identity, &hash)?;
                continue;
            }
        };
        let approved = match approve_checked(signer, &request).await {
            Ok(approved) => approved,
            // The signer refused the request for good (it expired, or the review changed):
            // the app asks again.
            Err(SignerError::Refused(_)) => {
                drop_pending(store, identity, &hash)?;
                continue;
            }
            Err(error) => {
                failure.get_or_insert(signer_error(error));
                continue;
            }
        };
        // One approval that can't be delivered now doesn't hold back the others.
        match deliver(signer, keypair, store, identity, &request, approved).await {
            Ok(()) => delivered += 1,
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

/// The approval of `request`: the one already signed, or a new one. A request saved for
/// resumption was confirmed by the user with nothing declined, so a fresh review of it is
/// what they confirmed (signer host guide 2.5; a review that changed refuses).
async fn approve_checked(
    signer: &mut Signer,
    request: &EnrollmentRequest,
) -> Result<ApprovedRequest, SignerError> {
    if let Some(approved) = signer.approved(&request.hash)? {
        return Ok(approved);
    }
    let review = signer.review(&request.signed, &request.auth)?;
    signer.approve(review).await
}

/// Post the claim to the relay, then grant the approved capabilities, then tell the signer
/// (signer host guide 3.2: claim first, exactly `caps`, `claim_delivered` last).
async fn deliver(
    signer: &mut Signer,
    keypair: &Keypair,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
    approved: ApprovedRequest,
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
        .map_err(sdk_error)?;
    let caps = Capabilities::try_from(approved.caps.as_str())
        .map_err(|error| validation(format!("approved capabilities: {error}")))?;
    get_pubky_client()
        .signer(keypair.clone())
        .approve_auth_with_capabilities(&request.url, &caps)
        .await
        .map_err(sdk_error)?;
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
            if !is_origin(origin) {
                return Err(validation("the Dispatch origin isn't valid"));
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
            .map_err(signer_error)?;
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

fn save_pending(
    store: &Arc<SqliteStore>,
    identity: &str,
    hash: &[u8; 32],
    auth_url: &str,
) -> Result<(), PubkyCoreError> {
    // The value is the save time (seconds, big-endian) followed by the auth URL.
    let mut value = unix_now().to_be_bytes().to_vec();
    value.extend_from_slice(auth_url.as_bytes());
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

/// The kept approvals: request hash, save time and auth URL. An entry that doesn't read comes
/// back with save time 0, so it is dropped as expired.
fn pending(
    store: &Arc<SqliteStore>,
    identity: &str,
) -> Result<Vec<([u8; 32], u64, String)>, PubkyCoreError> {
    let entries = store
        .scan(&pending_ns(identity), &[], None, 64)
        .map_err(store_error)?;
    Ok(entries
        .into_iter()
        .filter_map(|(key, value)| {
            let hash: [u8; 32] = key.try_into().ok()?;
            let parsed = (value.len() > 8)
                .then(|| {
                    let (time, url) = value.split_at(8);
                    Some((
                        u64::from_be_bytes(time.try_into().ok()?),
                        String::from_utf8(url.to_vec()).ok()?,
                    ))
                })
                .flatten();
            Some(match parsed {
                Some((saved_at, url)) => (hash, saved_at, url),
                None => (hash, 0, String::new()),
            })
        })
        .collect())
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

fn signer_error(error: SignerError) -> PubkyCoreError {
    PubkyCoreError::State {
        details: format!("signer: {error}"),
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
    fn kept_approvals_round_trip_with_their_save_time() {
        let dir = std::env::temp_dir().join(format!("dispatch-signer-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let hash = [3u8; 32];
        save_pending(&store, "me", &hash, "pubkyauth://kept").unwrap();
        let kept = pending(&store, "me").unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!((kept[0].0, kept[0].2.as_str()), (hash, "pubkyauth://kept"));
        assert!(unix_now() - kept[0].1 < 60);
        assert!(pending(&store, "someone-else").unwrap().is_empty());
        drop_pending(&store, "me", &hash).unwrap();
        assert!(pending(&store, "me").unwrap().is_empty());
        drop(store);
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
