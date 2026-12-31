//! Pubky Dispatch enrollment signing for an app that asks to be approved through Pubky Auth,
//! with Paykit's protocol rules (Dispatch spec 12.1, wire 3.9 and 3.10).
//!
//! The app (for example Bitkit) starts a shared-secret `signin_grant` auth request whose capabilities are its own Dispatch paths, and adds:
//!
//! - `x-pubky-dispatch-request`: what its app request (wire 3.9) has besides the auth request: its
//!   signing key, its bundle key and the signature, each in base64url without padding, then its
//!   scopes, all joined by `.` (wire 3.10.1);
//! - `x-pubky-dispatch-claim=pubky-dispatch.v1.approval` (wire 3.10);
//! - `x-pubky-dispatch-origin`: the Dispatch to enroll the identity at when it has none yet.
//!
//! [`dispatch_review_request`] checks the request and says what the user approves; it needs only
//! the identity's public key.
//! [`dispatch_approve_request`] enrolls the identity if needed, signs the approval, posts its
//! companion claim to the relay, and only then grants exactly the approved capabilities.
//! [`dispatch_resume`] retries interrupted approvals and runs the signer's periodic work.
//! It never issues another grant if the relay may have received the first one.
//! [`dispatch_app_enrolled`] and [`dispatch_revoke_app`] find and revoke the enrollment an
//! approval gave an app, when the user revokes its access.
//! [`dispatch_restore`] sets the signer up again after its records were lost, and
//! [`dispatch_take_over_signing`] has this device sign for an identity that another app or device
//! signs for, when the user asks for it.
//!
//! A refused request's error details start with `dispatch-refused/<code>: `, and an approval
//! kept for [`dispatch_resume`] after a failure that may clear up starts with
//! `dispatch-pending/<code>: `, so the host can explain it in the user's language; the codes
//! are the `REFUSED_*` and `PENDING_*` constants.
//!
//! The signer's records live in an encrypted SQLite store in `store_dir`, under the host's
//! 32-byte `store_key` (hex): keep the key in device-bound storage that isn't backed up, apart from
//! the identity key, and exclude `store_dir` from backups.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Weak};
use std::task::Poll;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use crypto_secretbox::aead::{Aead, AeadCore, KeyInit, OsRng};
use crypto_secretbox::XSalsa20Poly1305;
use paykit_lib::signer::PaykitProtocol;
use pubky::deep_links::{DeepLink, GrantRelayChannel};
use pubky::errors::RequestError;
use pubky::{
    Capabilities, ClientId, Error as SdkError, GrantInfo, HttpRelayInboxChannel, Keypair, Pubky,
    PubkySession,
};
use pubky_dispatch_client::clock::SystemClock;
use pubky_dispatch_client::error::StoreError;
use pubky_dispatch_client::store::{StateStore, StoreHandle, WriteBatch};
use pubky_dispatch_client::transport::{BoxFuture, HttpConfig, HttpTransport, TransportError};
use pubky_dispatch_core::enc::{app_id_bytes, unb64_array, zbase32_decode, zbase32_encode};
use pubky_dispatch_core::net::{check_url, UrlUse};
use pubky_dispatch_core::records::{
    check_caps, is_origin, AppRequest, AppRequestBody, AppRequestStep, AuthRequest, PathAccess,
};
pub(super) use pubky_dispatch_core::records::{
    APPROVAL_CLAIM_TYPE as CLAIM_TYPE, CLAIM_PARAMETER as CLAIM_PARAM,
};
use pubky_dispatch_core::scopes::{MAX_SCOPES, MAX_SCOPE_PART};
use pubky_dispatch_core::sig::SignedDoc;
use pubky_dispatch_signer::{
    AddOutcome, Alert, AppReview, AppStanding, ApprovalConsent, ApprovedRequest, Homeserver,
    IdentityKeyring, IdentitySecret, Protocols, RecordsFault, Refusal, SecretVault, Signer,
    SignerEnv, SignerError, SignerStatus, Source, UserConfirmed, VaultError,
};
use pubky_dispatch_store_sqlite::{SqliteStore, SqliteStoreError, StoreKey};
use url::Url;
use zeroize::Zeroizing;

use crate::dispatch_companion::{
    check_capacity, discard_pieces, within_window, Abandoned, DeliveryWindow, SEAL_OVERHEAD,
};
use crate::dispatch_relay::{is_allowed, relay_error, RelayClient};
use crate::{
    get_pubky_client, keypair::get_keypair_from_secret_key, PubkyCoreError, TOKIO_RUNTIME,
};

mod account_loss;
use account_loss::{is_starting, lost_for_good, went_back};
mod restore;
use restore::{
    active_grants, apps_of, finish_restored, keep_lost, restore_signer, restoring, unfinished,
    Replaces,
};

const REQUEST_PARAM: &str = "x-pubky-dispatch-request";
const ORIGIN_PARAM: &str = "x-pubky-dispatch-origin";
/// The key an app adds when it asks to take over signing (Dispatch wire 3.10.1).
const HANDOVER_PARAM: &str = "x-pubky-dispatch-handover-key";
/// Before the App ID of an app that no client ID is known for ([`unnamed_app`]).
const UNNAMED_APP: &str = "dispatch-app:";
/// The longest app request in a link: two keys, a signature and the most scopes of the longest form,
/// `name:<sub>`, each after a `.` (Dispatch wire 3.10.1).
const MAX_APP_REQUEST: usize =
    43 + 1 + 43 + 1 + 86 + MAX_SCOPES * (1 + MAX_SCOPE_PART + 1 + MAX_SCOPE_PART);
/// The store namespace holding approvals the user confirmed and the app has not received yet,
/// one per identity, keyed by request hash (signer host guide 3.2).
const PENDING_NS: &str = "pubky-core-ffi/dispatch-pending/";
/// How long a confirmed approval may still be signed and sent: the app's relay channel and auth
/// request are long gone after it.
const PENDING_TTL_SECS: u64 = 60 * 60;
/// The store namespace holding the Dispatch each identity this device signs for is enrolled at,
/// so a request can be reviewed before the user unlocks the identity's secret key.
const ORIGIN_NS: &str = "pubky-core-ffi/dispatch-origin";
/// The store namespace marking each identity whose enrollment at its Dispatch went through.
const ENROLLED_NS: &str = "pubky-core-ffi/dispatch-enrolled";
/// The store namespace marking each identity whose signer here has only begun its first setup, as
/// of the last time the signer was open: until its Dispatch takes it, the user can choose another.
const FIRST_SETUP_NS: &str = "pubky-core-ffi/dispatch-first-setup";
/// The store namespace holding, per identity, the App IDs each client was enrolled with, so
/// revoking the client's access also revokes its enrollment.
const APPS_NS: &str = "pubky-core-ffi/dispatch-apps/";
/// The App IDs of [`APPS_NS`] recorded before signing, each with its client ID, until a signed
/// approval of both is about to go out. As long as one is here, the app got nothing under that
/// client ID, though the signer may have signed for it.
const UNSIGNED_NS: &str = "pubky-core-ffi/dispatch-apps-unsigned/";
/// Revocations the user confirmed and that haven't gone through yet, by app `client_id`: kept
/// before the signer is opened, so a busy or failed call leaves them for [`dispatch_resume`].
const REVOKING_NS: &str = "pubky-core-ffi/dispatch-revoking/";
/// The App IDs the user revoked, per identity: never approved again, so the app enrolls again
/// with new keys.
const REVOKED_NS: &str = "pubky-core-ffi/dispatch-revoked/";
/// The certificate the signer's newest version lists for each App ID, per identity, as of the
/// last time the signer was open here: a review is made without the signer, and names from this
/// the certificate a renewal replaces.
const LISTED_NS: &str = "pubky-core-ffi/dispatch-listed";

/// Serializes changes to the kept approvals and revocations in this process, so a check and the
/// write that depends on it see no other change in between.
static KEPT: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// The request names no Dispatch, and the identity isn't enrolled at one yet.
pub const REFUSED_NO_DISPATCH: &str = "no-dispatch";
/// The app asks another pubky to approve the request.
pub const REFUSED_OTHER_PUBKY: &str = "other-pubky";
/// The request asks for paths outside the app's own.
pub const REFUSED_OUTSIDE_PATHS: &str = "outside-paths";
/// The app request doesn't verify, or isn't bound to the auth request carrying it.
pub const REFUSED_SIGNATURE: &str = "signature";
/// The link isn't a shared-secret sign-in grant request, or carries its app request in a form this
/// version doesn't read, as one from an app on an earlier version does. Or its relay isn't at a
/// public HTTPS address on port 443.
pub const REFUSED_LINK: &str = "link";
/// The Dispatch origin isn't one this signer can reach (an `https` origin on port 443).
pub const REFUSED_ORIGIN: &str = "origin";
/// The signer refused the request itself, or the review changed since the user saw it.
pub const REFUSED_REQUEST: &str = "request";
/// Another install set the identity up: while this device's first enrollment was under way, or
/// before that, when the Dispatch the app asks for doesn't have its account. It can be this app
/// before a reinstall. Approving again is refused the same way each time, until
/// [`dispatch_restore`] brought this device's own signer back, or else until this device takes over
/// ([`dispatch_take_over_signing`]).
pub const REFUSED_FIRST_ENROLLMENT_CHANGED: &str = "first-enrollment-changed";
/// The identity already has an account at its Dispatch that this device's signer doesn't hold
/// (a reinstall, a new phone or a second device): this device can't approve for it before
/// [`dispatch_restore`] after a reinstall, or else [`dispatch_take_over_signing`].
pub const REFUSED_FIRST_ACCOUNT_PRESENT: &str = "first-account-present";
/// Another app or device is the identity's signer now, so this device signs nothing for it until
/// the user has it take over ([`dispatch_take_over_signing`]).
pub const REFUSED_OTHER_SIGNER: &str = "other-signer";
/// Another connected app holds the shop label the request asks for. The details are its client ID,
/// empty when this device doesn't know it: the user disconnects that app first.
pub const REFUSED_LABEL_TAKEN: &str = "label-taken";
/// This device can't sign for the identity, and trying again later doesn't help by itself: the
/// signer's records are damaged or hold an alarm, or the Homeserver holds a signer backup or an
/// `identity.json` that can't be read before the first enrollment. Another install may have written
/// that file: the user goes on there, or removes the file if no other install signs. An alarm, about
/// a copy of `identity.json` that contradicts the records, is cleared by the user's
/// [`dispatch_take_over_signing`], or [`dispatch_restore`] with `start_again`. Also when
/// the operator of the Dispatch has an account back that was started again, and that start is not
/// published: another install takes over or signs a new version first.
///
/// From [`dispatch_restore`] and [`dispatch_take_over_signing`] also: the records are in the middle
/// of another step, or the Dispatch needs a newer signer or doesn't serve the account as the signed
/// copies say. A Dispatch that is busy or fails for a moment can give the same answer, so let the
/// user try again later all the same.
pub const REFUSED_RESTORE: &str = "restore";
/// The identity's Dispatch lost its account for good, or went back to an earlier version of it,
/// also to one from before a start that is published in `identity.json`. Until the user has this
/// device or another one start it again ([`dispatch_take_over_signing`], or [`dispatch_restore`]
/// with `start_again`), nothing can be signed for the identity. The same call answers
/// `dispatch-pending/retry` in an outage, and while the operator of the Dispatch may still bring
/// the account back.
pub const REFUSED_ACCOUNT_LOST: &str = "account-lost";
/// The store in `store_dir` can't be read with `store_key`: it was made with another key, or it is
/// damaged. It stays so. With an empty folder and a new key, [`dispatch_restore`] sets the signer up
/// again.
pub const REFUSED_STORE: &str = "store";
/// A newer version of the signer wrote this device's signer records, the signer's backup or
/// `identity.json`. They are kept as they are: the user updates the app, and the updated one makes
/// the same call. A revocation stays kept, and can have reached the Dispatch already.
///
/// From an approval also: a newer version connected the same app before. The app keeps its access,
/// and it asks again after the update.
pub const REFUSED_UPDATE: &str = "update-required";
/// The approval is kept and [`dispatch_resume`] finishes it; this attempt failed on something
/// that may clear up (network, Dispatch, Homeserver).
pub const PENDING_RETRY: &str = "retry";
/// The approval is kept, but the device clock disagrees with the Dispatch: correct the clock.
pub const PENDING_CLOCK: &str = "clock";
/// The relay may have the grant. Check the requesting app before starting a new sign-in.
pub const PENDING_UNCONFIRMED: &str = "unconfirmed";
/// What follows [`PENDING_RETRY`] when the Dispatch has another account of the identity than the one
/// that the signer has, created at another time.
const OTHER_ACCOUNT: &str = "another account";
/// The client ID of the root session the signer writes its Homeserver files with.
const SIGNER_CLIENT_ID: &str = "pubky.ring.dispatch-signer";

/// A path a protocol adds to the app's grant, with what it is for.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchGrantPath {
    pub path: String,
    pub purpose: String,
}

/// What the user approves for an app asking to enroll through a Pubky Auth request
/// (signer host guide 2.5, 3.2).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchEnrollmentReview {
    /// Which link this is the review of (a hash of the whole link, hex), so its relay and secret
    /// too: approval takes only this one.
    pub request: String,
    /// The identity it was reviewed for (z-base-32): approval takes it only for this one.
    pub identity: String,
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
    /// When false, approving first enrolls it there, or finishes an enrollment started there. One
    /// that another Dispatch didn't take, such as at a wrong address, is given up for it.
    pub enrolled: bool,
    /// Whether approving renews this App ID, which an approval on this device enrolled before.
    /// Approval refuses a renewal the review didn't show.
    pub renews: bool,
    /// The certificate the renewal replaces, when `renews` (its document hash, hex): approval
    /// refuses once another certificate replaced it, an automatic renewal included.
    #[serde(default)]
    pub renews_certificate: Option<String>,
    /// Whether this request was approved already and its answer sent, so there is nothing to
    /// confirm: the user goes back to the app.
    #[serde(default)]
    pub approval_sent: bool,
}

/// What [`dispatch_resume`] did.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchResumed {
    /// The approvals it found unfinished, only the newest one of each app.
    pub approvals: Vec<DispatchResumedApproval>,
    /// Why the other work isn't done: a revocation, a restore or the signer's own. The details of
    /// an error, with the same codes; `None` once it is done. [`PENDING_RETRY`] also when more of
    /// the signer's own is due than one call does.
    pub due: Option<String>,
}

/// A kept approval and how far [`dispatch_resume`] got with it.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchResumedApproval {
    /// The App ID, z-base-32.
    pub app_id: String,
    /// The client ID it was approved for.
    pub client_id: String,
    pub outcome: DispatchApprovalOutcome,
    /// Why it was dropped or still waits, where that is known: the details of an error, with the
    /// same codes. `None` for one that was dropped because its hour was over, or together with the
    /// others because the signer stopped, which [`DispatchResumed::due`] says. The one that found
    /// that out can have the same code.
    pub error: Option<String>,
}

/// How far a kept approval is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DispatchApprovalOutcome {
    /// The app's grant went out.
    Completed,
    /// It stays kept: a later [`dispatch_resume`] goes on with it.
    Pending,
    /// The app may have its grant ([`PENDING_UNCONFIRMED`]). Every call within its hour says so.
    Unconfirmed,
    /// It ended without a grant, and only this call says so: the user signs in from the app again.
    Dropped,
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
        let body = request.app_request.body();
        let (origin, enrolled, renews, renews_certificate, approval_sent) = if store_key.is_empty()
        {
            (None, false, false, None, false)
        } else {
            let store = open_store(&store_dir, &store_key)?;
            stop_revoked(&store, &identity, &request)?;
            // What the signer lists, whichever client the app named then. An App ID recorded for
            // an approval that wasn't signed yet renews nothing.
            let certificate = noted_listed(&store, &identity, &body.app_id)?;
            let kept = kept_approval(&store, &identity, &request.hash)?;
            let saved = load_origin(&store, &identity)?;
            let origin = match chooses_dispatch(&store, &identity, &request)? {
                true => request.origin.clone().or(saved),
                false => saved,
            };
            (
                origin,
                is_enrolled(&store, &identity)?,
                certificate.is_some(),
                certificate.map(hex::encode),
                kept.is_some_and(|kept| {
                    kept.grant == GrantDelivery::Sent
                        && kept.stands(unix_now())
                        && kept.has_relay_of(&request)
                }),
            )
        };
        let dispatch_origin = origin
            .or_else(|| request.origin.clone())
            .ok_or_else(no_dispatch)?;
        let protocols = paykit_protocols()?;
        let terms = protocols.terms(&body.scopes).map_err(review_error)?;
        // Only the paths the request asks for, as the signer's review shows them.
        let asked: Vec<&str> = asked_paths(&body.caps).collect();
        let grant_paths = protocols
            .grant_paths(&body.app_id, &body.scopes)
            .map_err(review_error)?
            .into_iter()
            .filter(|p| asked.contains(&p.path.as_str()));
        let review = DispatchEnrollmentReview {
            request: request.review_id(),
            identity: identity.clone(),
            app_id: zbase32_encode(&body.app_id),
            client_id: request.auth.client_id.clone(),
            scopes: body.scopes.clone(),
            permissions: terms.permission_names(),
            keyed_scopes: terms.keyed.clone(),
            grant_paths: grant_paths
                .map(|p| DispatchGrantPath {
                    path: p.path,
                    purpose: p.purpose,
                })
                .collect(),
            capabilities: request.auth.caps.clone(),
            dispatch_origin,
            enrolled,
            renews,
            renews_certificate,
            approval_sent,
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
/// `review` is the JSON of the [`DispatchEnrollmentReview`] the user confirmed, as
/// [`dispatch_review_request`] gave it: approval refuses a review of another request or for
/// another identity, a renewal of a certificate other than the one it showed, or a Dispatch other than the one it showed. The confirmed
/// request is kept for [`dispatch_resume`] after a transient failure. A
/// companion that cannot fit or is rejected with HTTP 413 stops delivery with
/// [`REFUSED_REQUEST`], without undoing the published app approval.
#[uniffi::export]
pub fn dispatch_approve_request(
    auth_url: String,
    secret_key: String,
    store_dir: String,
    store_key: String,
    review: String,
) -> Result<(), PubkyCoreError> {
    run(with_cleanup(discard_pieces, async move |pieces| {
        let request = EnrollmentRequest::parse(&auth_url)?;
        let keypair = keypair(&secret_key)?;
        let identity = keypair.public_key().z32();
        request.check_signer(&identity)?;
        let review: DispatchEnrollmentReview =
            serde_json::from_str(&review).map_err(|error| PubkyCoreError::DecodeJson {
                details: format!("review: {error}"),
            })?;
        if !request.is_reviewed_by(&review) || review.identity != identity {
            return Err(refused(
                REFUSED_REQUEST,
                "review must be the one of this request, for this identity",
            ));
        }
        let store = open_store(&store_dir, &store_key)?;
        let (renews, renews_certificate, dispatch_origin) = (
            review.renews,
            review.renews_certificate,
            review.dispatch_origin,
        );
        if !reachable_origin(&dispatch_origin) {
            return Err(refused(
                REFUSED_ORIGIN,
                "dispatch_origin must be the Dispatch the review showed",
            ));
        }
        // Keep the confirmed request before the signer is opened or created, so whatever fails
        // after this (a busy signer, a crash during a first enrollment) leaves it for
        // `dispatch_resume`. A retry of a request already kept goes on from where it stopped.
        // A fresh confirmation of a request not signed yet replaces what was kept: what the
        // user saw now, from now. Checked and written with no other change in between, so a
        // revocation or a delivery that just happened is never written over.
        let mut confirmed = Pending::confirmed(&request.url);
        confirmed.renews_shown = renews;
        confirmed.renews_certificate_shown = renews_certificate.clone();
        confirmed.origin_shown = Some(dispatch_origin.clone());
        let replaced = {
            let _kept = kept_lock();
            stop_revoked(&store, &identity, &request)?;
            keep_confirmed(&store, &identity, &request.hash, confirmed.clone())?
        };
        if let Some(expired) = replaced {
            pieces.push(expired.abandoned_pieces(&identity, &request.hash));
        }
        let home = Arc::new(RootHomeserver::new(keypair.clone()));
        // A first enrollment starts at the Dispatch the review showed.
        let mut signer =
            match open_or_create(&store, &keypair, &home, &request, &confirmed, pieces).await {
                Ok(signer) => signer,
                Err(error) => {
                    // A grant that may have gone out stays noted, or the next approval would send
                    // the app a second one.
                    if is_refusal(&error) {
                        if let Some(kept) = kept_approval(&store, &identity, &request.hash)? {
                            kept.retire_claim(&store, &identity, &request, pieces)
                                .map_err(pending_error)?;
                        }
                    }
                    return Err(error);
                }
            };
        let grants = async || active_grants(&home).await;
        let env = signer_env(&store, &home)?;
        let outcome = approve_after_restore(
            &mut signer,
            &env,
            &keypair,
            &store,
            grants,
            &request,
            &dispatch_origin,
            pieces,
        )
        .await;
        close(signer, home, &store, &identity, outcome).await
    }))
}

/// Finish the approvals of this identity that were confirmed but not delivered, then run the
/// signer's periodic work (signer host guide 2.14, 3.1, 3.2). Returns the JSON of a
/// [`DispatchResumed`]: what became of each approval, and whether the other work is done. An error
/// means that the signer couldn't be opened and nothing changed. Call it at each start and from
/// time to time. An empty `store_key` means no store yet: nothing to do, and nothing is created.
///
/// An interrupted [`dispatch_restore`] or [`dispatch_take_over_signing`] is finished first. For an
/// identity with a [`dispatch_install_id`], an answer without `due` also says that this install
/// signs for it: while another one does, `due` is [`REFUSED_OTHER_SIGNER`]. Without one, it only
/// says that nothing is left to do until the next approval.
///
/// What may clear up answers `dispatch-pending/retry` or `dispatch-pending/clock`, also when no
/// approval is kept: call it again later.
#[uniffi::export]
pub fn dispatch_resume(
    secret_key: String,
    store_dir: String,
    store_key: String,
) -> Result<String, PubkyCoreError> {
    let answer = |resumed: DispatchResumed| {
        serde_json::to_string(&resumed).map_err(|error| PubkyCoreError::DecodeJson {
            details: error.to_string(),
        })
    };
    if store_key.is_empty() {
        return answer(DispatchResumed {
            approvals: Vec::new(),
            due: None,
        });
    }
    run(with_cleanup(discard_pieces, async move |pieces| {
        let keypair = keypair(&secret_key)?;
        let store = open_store(&store_dir, &store_key)?;
        let identity = keypair.public_key().z32();
        let home = Arc::new(RootHomeserver::new(keypair.clone()));
        let signer = open_signer(signer_env(&store, &home)?, &keypair).await?;
        // Once the signer is open here, no other call finishes one of them.
        let open = open_approvals(&store, &identity)?;
        let mut tried = Vec::new();
        let due = resume_all(
            signer, home, &keypair, &store, &identity, &mut tried, pieces,
        )
        .await;
        answer(DispatchResumed {
            approvals: resumed_approvals(&store, &identity, open, tried),
            due: due.err().map(error_details),
        })
    }))
}

/// The work of [`dispatch_resume`] with the `signer` open here, if there is one. How it went with
/// the approvals it got to is added to `tried`.
async fn resume_all(
    signer: Option<Signer>,
    home: Arc<RootHomeserver>,
    keypair: &Keypair,
    store: &Arc<SqliteStore>,
    identity: &str,
    tried: &mut Vec<Tried>,
    pieces: &mut Abandoned,
) -> Result<(), PubkyCoreError> {
    let signer = signer_to_resume(signer, &home, keypair, store, identity, tried, pieces).await?;
    let Some(mut signer) = signer else {
        return Ok(());
    };
    let grants = async || active_grants(&home).await;
    let env = signer_env(store, &home)?;
    let resumed = resume_signer(&mut signer, &env, keypair, store, grants, tried, pieces).await;
    close(signer, home, store, identity, resumed).await
}

/// The signer that [`resume_all`] goes on with: the one open here, or the one that a kept approval
/// begins the first setup with. `None` when nothing is to begin.
async fn signer_to_resume(
    signer: Option<Signer>,
    home: &Arc<RootHomeserver>,
    keypair: &Keypair,
    store: &Arc<SqliteStore>,
    identity: &str,
    tried: &mut Vec<Tried>,
    pieces: &mut Abandoned,
) -> Result<Option<Signer>, PubkyCoreError> {
    let begins = match &signer {
        Some(signer) => confirmed_elsewhere(store, identity, signer)?,
        None => {
            // No signer: a kept revocation with nothing signed for the app only drops what is
            // kept. One with enrolled apps waits for the signer an approval just created.
            for client_id in revoking_apps(store, identity)? {
                finish_unsigned_revocation(store, identity, &client_id, None)?;
            }
            first_to_enroll(store, identity, None, tried, pieces)?
        }
    };
    let Some((request, kept)) = begins else {
        return Ok(signer);
    };
    if let Some(signer) = signer {
        signer.close().await.map_err(signer_error)?;
    }
    match open_or_create(store, keypair, home, &request, &kept, pieces).await {
        Ok(signer) => Ok(Some(signer)),
        // Revoked meanwhile: nothing starts for it, and the others stay kept.
        Err(_) if kept_approval(store, identity, &request.hash)?.is_none() => Ok(None),
        Err(error) => {
            // Refused for good: nothing kept can finish.
            if is_refusal(&error) {
                for (hash, _) in pending(store, identity)? {
                    drop_pending(store, identity, &hash)?;
                }
            }
            Err(error)
        }
    }
}

/// Finish an interrupted restore or take-over, and then the rest ([`resume_open`]).
async fn resume_signer(
    signer: &mut Signer,
    env: &SignerEnv,
    keypair: &Keypair,
    store: &Arc<SqliteStore>,
    grants: impl AsyncFnOnce() -> Result<Vec<GrantInfo>, PubkyCoreError>,
    tried: &mut Vec<Tried>,
    pieces: &mut Abandoned,
) -> Result<(), PubkyCoreError> {
    let identity = &keypair.public_key().z32();
    // First, so that a kept revocation finds every app of its client.
    let restored = finish_restored(store, env, keypair, signer, grants).await;
    let resumed = match &restored {
        // Everything else waits for the start of the account.
        Err(error) if is_starting(signer) => match is_refusal(error) {
            // And that one for the user.
            true => drop_unsent(signer, store, identity, pieces),
            false => Ok(()),
        },
        _ => {
            let resumed = resume_open(signer, keypair, store, identity, tried, pieces).await;
            match &resumed {
                Err(error) if is_lost_behind(signer, env, keypair, error).await => {
                    drop_unsent(signer, store, identity, pieces)?;
                    Err(lost_behind())
                }
                _ => resumed,
            }
        }
    };
    resumed.and(restored)
}

/// Whether the signer failed with `error` because its Dispatch went back behind a start of the
/// account that is published. Nothing goes on until the user starts it again.
async fn is_lost_behind(
    signer: &Signer,
    env: &SignerEnv,
    keypair: &Keypair,
    error: &PubkyCoreError,
) -> bool {
    let is_other = matches!(error, PubkyCoreError::State { details }
        if details.starts_with(&format!("dispatch-pending/{PENDING_RETRY}: {OTHER_ACCOUNT}: ")));
    // On the heap, as it is rarely needed.
    is_other && Box::pin(went_back(signer, env, keypair)).await
}

fn lost_behind() -> PubkyCoreError {
    let why = "the Dispatch has the account from before it started again";
    refused(REFUSED_ACCOUNT_LOST, why)
}

/// An approval that [`resume_open`] tried to finish, by its request: delivered, or why it wasn't.
type Tried = ([u8; 32], Result<(), PubkyCoreError>);

/// The approvals that still wait for their answer, each with its request: the newest one of each
/// app, which waits for no earlier one any more. One whose grant may have gone out counts for its
/// hour.
fn open_approvals(
    store: &Arc<SqliteStore>,
    identity: &str,
) -> Result<Vec<EnrollmentRequest>, PubkyCoreError> {
    let mut kept: Vec<(EnrollmentRequest, Pending)> = pending(store, identity)?
        .into_iter()
        .filter_map(|(_, kept)| {
            let kept = kept?;
            Some((EnrollmentRequest::read(&kept.url).ok()?, kept))
        })
        .collect();
    kept.sort_by_key(|(_, kept)| kept.place());
    let app_id = |request: &EnrollmentRequest| request.app_request.body().app_id;
    let newest = kept
        .iter()
        .map(|(request, _)| (app_id(request), request.hash));
    let newest: HashMap<_, _> = newest.collect();
    let now = unix_now();
    kept.retain(|(request, kept)| {
        newest[&app_id(request)] == request.hash
            && match kept.grant {
                GrantDelivery::Unsent => true,
                GrantDelivery::Unconfirmed => kept.is_live(now),
                GrantDelivery::Sent => false,
            }
    });
    Ok(kept.into_iter().map(|(request, _)| request).collect())
}

/// What became of the approvals that were `open` before a resume `tried` to finish them. One of an
/// app that the user revoked meanwhile isn't named: they know that it has no access.
fn resumed_approvals(
    store: &Arc<SqliteStore>,
    identity: &str,
    open: Vec<EnrollmentRequest>,
    mut tried: Vec<Tried>,
) -> Vec<DispatchResumedApproval> {
    let mut approvals = Vec::new();
    for request in open {
        let app_id = request.app_request.body().app_id;
        let at = tried.iter().position(|(hash, _)| *hash == request.hash);
        let tried = at.map(|at| tried.swap_remove(at).1);
        let kept = kept_approval(store, identity, &request.hash);
        let outcome = outcome_of(tried.as_ref(), kept.map(|kept| kept.map(|kept| kept.grant)));
        let ended = outcome == DispatchApprovalOutcome::Dropped;
        if ended && revoked(store, identity, &app_id).unwrap_or(false) {
            continue;
        }
        // One that failed for now can have ended since, with what stopped the signer.
        let error = tried.and_then(Result::err);
        let error = error.filter(|error| is_refusal(error) == ended);
        approvals.push(DispatchResumedApproval {
            app_id: zbase32_encode(&app_id),
            client_id: request.auth.client_id.clone(),
            outcome,
            error: error.map(error_details),
        });
    }
    approvals
}

/// How far an approval is that a resume `tried` to finish, with its grant as it is `kept` since. No
/// later call names one that ended, so what was tried counts while the store can't be read.
fn outcome_of(
    tried: Option<&Result<(), PubkyCoreError>>,
    kept: Result<Option<GrantDelivery>, PubkyCoreError>,
) -> DispatchApprovalOutcome {
    match (tried, kept) {
        (Some(Ok(())), _) | (_, Ok(Some(GrantDelivery::Sent))) => {
            DispatchApprovalOutcome::Completed
        }
        (_, Ok(Some(GrantDelivery::Unconfirmed))) => DispatchApprovalOutcome::Unconfirmed,
        (_, Ok(None)) => DispatchApprovalOutcome::Dropped,
        (Some(Err(error)), Err(_)) if is_refusal(error) => DispatchApprovalOutcome::Dropped,
        (_, Ok(Some(GrantDelivery::Unsent)) | Err(_)) => DispatchApprovalOutcome::Pending,
    }
}

/// Have this install sign for the identity of `secret_key` again after its records got lost, for
/// example by a reinstall. Call it as part of the user's own action, which confirms it: restoring
/// the identity in this app, or signing in with it.
///
/// It restores only when the newest `identity.json` names `remembered`, the ID that
/// [`dispatch_install_id`] gave before, or this install. One that never got to the Homeserver counts
/// too, as long as the signer's backup did: it is published then. The signer's backup is used. Only
/// when that is missing, unreadable or still stale at a second try does it go on with the identity
/// key alone. That can revoke connected apps, and then it asks first.
///
/// Returns JSON:
/// - `state`: `signing`; `confirm` when going on would revoke apps and nothing was done yet;
///   `other` when another install signs for the identity, also for an account that is lost, and
///   nothing was done; or `none` when the identity has no Dispatch account, or one that only the
///   next approval sets up;
/// - `reconnect`: the client IDs of the apps that a restore with the identity key alone revoked,
///   until the user connects them again. A new approval counts for the hour after it was sent, and
///   then once the Homeserver lists its grant, which it does when the app used it;
/// - with `confirm`, `lost`: the client IDs of the apps that would be revoked, and `survey`: pass it
///   as `confirmed` once the user accepted that. It is good for exactly what was shown: if the
///   account or `lost` changed since, the answer is `confirm` again, with what would be lost now.
///
/// An app is known by its active Homeserver grant. One without a grant is revoked all the same, but
/// `lost` and `reconnect` can't name it: both can be shorter than what is lost, or empty. One that
/// stays connected without a grant is in [`dispatch_enrolled_apps`] by its App ID. An app whose
/// client ID starts with `dispatch-app:` is named by its own App ID in all three.
///
/// An account that this install or `remembered` signed for and its Dispatch lost is refused with
/// [`REFUSED_ACCOUNT_LOST`]. With `start_again`, for a user who asked to have this device set up
/// again, it starts again as with [`dispatch_take_over_signing`], and an alarm of the signer is
/// cleared ([`REFUSED_RESTORE`]). Unlike that call it never takes the place of another install: one
/// that started the account first goes on signing, and the answer is `other`. When that happens
/// during this call, it can fail first, also with [`REFUSED_RESTORE`], and the next one says it.
///
/// After an error or an interruption, call it again: it finishes what it started. So does the next
/// [`dispatch_resume`], approval or [`dispatch_revoke_app`], once the signer's records have it;
/// `reconnect` then comes with the next call of this one. Read [`dispatch_install_id`] after each
/// call, also after one that failed.
#[uniffi::export(default(confirmed = None, start_again = false))]
pub fn dispatch_restore(
    secret_key: String,
    store_dir: String,
    store_key: String,
    remembered: Option<String>,
    confirmed: Option<String>,
    start_again: bool,
) -> Result<String, PubkyCoreError> {
    let replaces = match start_again {
        true => Replaces::RememberedByUser(remembered),
        false => Replaces::Remembered(remembered),
    };
    run(restore_signer(
        secret_key, store_dir, store_key, replaces, confirmed,
    ))
}

/// Take the identity of `secret_key` over from the app or device that signs for it now. That one
/// stops signing, and the apps the user connected stay connected, unless the answer is `confirm`.
/// Call it only as the user's own action, which confirms it.
///
/// Also the way on after `other-signer`, `first-account-present`, `first-enrollment-changed` and
/// `account-lost`. It goes on, answers and is called again like [`dispatch_restore`], except that
/// `state` is never `other`.
///
/// Where the Dispatch lost the account for good, this starts the account again there, also when
/// this install signed for it before (Dispatch spec 12.6). It asks the Dispatch itself, so the
/// caller needs no [`REFUSED_ACCOUNT_LOST`] from before. In an outage, and while the operator of
/// the Dispatch may still bring the account back, nothing changes and the answer is
/// `dispatch-pending/retry`. There is no `confirm` for it: every app is cut off until then, and
/// `reconnect` names those that stay so. It is made once: after an interruption this call or
/// [`dispatch_resume`] finishes it. Only one that can't end any more is replaced by another, as
/// when the Dispatch lost the account once more. When another device started it first, its apps are
/// connected again, so the answer is `confirm` before one is cut off. Once the operator of the
/// Dispatch has the account from before back, the start can't end either. When it is published in
/// `identity.json`, this starts the account once more. Otherwise nothing is written, and the answer
/// is [`REFUSED_RESTORE`] until another install took over or signed a new version.
#[uniffi::export(default(confirmed = None))]
pub fn dispatch_take_over_signing(
    secret_key: String,
    store_dir: String,
    store_key: String,
    confirmed: Option<String>,
) -> Result<String, PubkyCoreError> {
    let replaces = Replaces::Any;
    run(restore_signer(
        secret_key, store_dir, store_key, replaces, confirmed,
    ))
}

/// The ID of this install's signer for the identity of `secret_key` (hex), or `None` until it
/// signed an `identity.json`. An approval that failed can leave it at that, for example with
/// [`REFUSED_FIRST_ACCOUNT_PRESENT`]: then an ID kept from before stays. Keep it in device-only
/// secure storage beside `store_key`: if the records in `store_dir` get lost, an `identity.json`
/// that names it says that this install was the signer. The ID is 16 bytes in lowercase hex, while
/// `signer` in `identity.json` is base64url without padding: decode both and compare the bytes.
///
/// A restore or take-over can give this install a new ID, also when it was interrupted, and any
/// other call may finish it. So read it after every approval, [`dispatch_resume`],
/// [`dispatch_restore`], [`dispatch_take_over_signing`] and [`dispatch_revoke_app`]. Replace an ID
/// kept from before only after a call that succeeded: for a restore or take-over that means the
/// answer `signing`, for a revocation `true`. After any other call, keep the new ID only if none is
/// kept yet. Sends nothing.
#[uniffi::export]
pub fn dispatch_install_id(
    secret_key: String,
    store_dir: String,
    store_key: String,
) -> Result<Option<String>, PubkyCoreError> {
    if store_key.is_empty() {
        return Ok(None);
    }
    run(async move {
        let keypair = keypair(&secret_key)?;
        let store = open_store(&store_dir, &store_key)?;
        let home = Arc::new(RootHomeserver::new(keypair.clone()));
        let Some(signer) = open_signer(signer_env(&store, &home)?, &keypair).await? else {
            return Ok(None);
        };
        let signed = has_signed(&signer).map_err(signer_error);
        let install = signed.map(|signed| signed.then(|| hex::encode(signer.install_id())));
        let identity = keypair.public_key().z32();
        close(signer, home, &store, &identity, install).await
    })
}

/// Whether an approval on this device enrolled the app `client_id` for the identity
/// `public_key` (z-base-32), so revoking its access should also revoke the enrollment with
/// [`dispatch_revoke_app`]. Needs no secret key. An empty `store_key` means no store yet.
///
/// While a restore or take-over is unfinished, or [`dispatch_enrolled_apps`] lists an app by its App
/// ID, that app can be anyone's, and the answer is `true` for every app: [`dispatch_revoke_app`]
/// finds out.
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
    let _kept = kept_lock();
    // An approval kept but not signed yet counts too: revoking must stop it.
    Ok(!enrolled_apps(&store, &identity, &client_id)?.is_empty()
        || !kept_for_app(&store, &identity, &client_id, &[])?.is_empty()
        || revoking(&store, &identity, &client_id)?
        || renamed_app(&store, &identity, &client_id)?.is_some()
        || !unnamed_apps(&store, &identity)?.is_empty()
        || unfinished(&store, &identity)?)
}

/// The client IDs of the apps that approvals on this device enrolled for the identity
/// `public_key` (z-base-32), or that a restore or take-over brought. They include an app that
/// never used its approval, which the Homeserver doesn't list: [`dispatch_revoke_app`] disconnects
/// it too. One whose revocation is under way isn't listed, nor is one whose approval isn't signed
/// yet. One that left by itself, as when the user unlinked the pubky in it, is listed until the next
/// [`dispatch_resume`]. Needs no secret key. An empty `store_key` means no store yet.
///
/// A restore or take-over learns an app's client ID from its active Homeserver grant or from the
/// signer's backup. Without either, as when the user disconnected the app while the Dispatch
/// couldn't be reached and the backup is gone, the app is listed as
/// `dispatch-app:<App ID in z-base-32>`, and [`dispatch_revoke_app`] takes that like a client ID,
/// also once the client ID is known.
#[uniffi::export]
pub fn dispatch_enrolled_apps(
    public_key: String,
    store_dir: String,
    store_key: String,
) -> Result<Vec<String>, PubkyCoreError> {
    if store_key.is_empty() {
        return Ok(Vec::new());
    }
    let identity = pubky::PublicKey::try_from(public_key.as_str())
        .map_err(|_| validation("not a Pubky public key"))?
        .z32();
    let store = open_store(&store_dir, &store_key)?;
    // A record that goes meanwhile takes along what says that it was never signed.
    let _kept = kept_lock();
    // An app that is being revoked under another of its client IDs is on its way out, too. One that
    // was revoked before isn't hidden: a restore can bring it back.
    let mut leaving = Vec::new();
    for client_id in revoking_apps(&store, &identity)? {
        leaving.extend(enrolled_apps(&store, &identity, &client_id)?);
    }
    let mut enrolled = Vec::new();
    for (client_id, app_ids) in scan_all(&store, &apps_ns(&identity))? {
        let client_id = String::from_utf8(client_id)
            .map_err(|_| validation("an enrolled app's client ID isn't text"))?;
        let mut connected = false;
        for app_id in app_ids.as_chunks::<16>().0 {
            connected |=
                was_signed(&store, &identity, &client_id, app_id)? && !leaving.contains(app_id);
        }
        if connected && !revoking(&store, &identity, &client_id)? {
            enrolled.push(client_id);
        }
    }
    Ok(enrolled)
}

/// Give the app `app_id` (32 hex characters), which [`dispatch_enrolled_apps`] lists by its App ID,
/// the client ID `client_id`, which the host learned from the app itself. The app is listed and
/// revoked by that client ID from then on, together with the client's other apps. Returns whether
/// the client ID was saved.
///
/// `false` changes nothing: this device doesn't know the app or knows a client ID for it, or the
/// user is revoking the app or that client ID. Such a revocation is of the apps the user confirmed
/// it for. Once it went through, the client ID can be given.
///
/// Needs no secret key. An empty `store_key` means no store yet.
#[uniffi::export]
pub fn dispatch_name_app(
    app_id: String,
    client_id: String,
    public_key: String,
    store_dir: String,
    store_key: String,
) -> Result<bool, PubkyCoreError> {
    if store_key.is_empty() {
        return Ok(false);
    }
    let mut id = [0; 16];
    hex::decode_to_slice(&app_id, &mut id).map_err(|_| validation("not an App ID in hex"))?;
    ClientId::new(&client_id).map_err(|_| validation("not a client ID"))?;
    let identity = pubky::PublicKey::try_from(public_key.as_str())
        .map_err(|_| validation("not a Pubky public key"))?
        .z32();
    let store = open_store(&store_dir, &store_key)?;
    let _kept = kept_lock();
    let clients = clients_of(&store, &identity, &id)?;
    if !clients.contains(&unnamed_app(&id)) || client_id.starts_with(UNNAMED_APP) {
        return Ok(false);
    }
    // The client's revocation would take this app along, which the user didn't confirm. An app that
    // is being revoked itself needs no client ID any more.
    let mut revoking = revoking_apps(&store, &identity)?.into_iter();
    if revoking.any(|revoked| revoked == client_id || clients.contains(&revoked)) {
        return Ok(false);
    }
    put_app(&store, &identity, &client_id, id)?;
    Ok(true)
}

/// Revoke at the identity's Dispatch every enrollment an approval on this device gave the app
/// `client_id` (Dispatch spec 12.2), once the user confirmed revoking its access. Returns
/// whether there was one. A revocation cut short goes on at [`dispatch_resume`]. So does one
/// refused with [`REFUSED_OTHER_SIGNER`] or [`REFUSED_RESTORE`], should this install sign for the
/// identity again: until then the app stays enrolled, and the user revokes it where the identity is
/// managed.
///
/// While the account is lost ([`REFUSED_ACCOUNT_LOST`]), the revocation is kept and answers
/// `dispatch-pending/retry`: it goes through once the account started again.
///
/// Revoke the app's Homeserver grants only after a result or a `dispatch-pending` error. After any
/// other error nothing may be kept, and an unfinished restore needs the grants to know the app. When
/// they are needed for that and can't be read, the error has no code, also when the signer refused.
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
    run(with_cleanup(discard_pieces, async move |pieces| {
        let keypair = keypair(&secret_key)?;
        let store = open_store(&store_dir, &store_key)?;
        let home = Arc::new(RootHomeserver::new(keypair.clone()));
        let env = signer_env(&store, &home)?;
        let grants = || active_grants(&home);
        let outcome = revoke_app(env, &store, &keypair, &client_id, grants, pieces).await;
        sign_out(home).await;
        outcome
    }))
}

/// [`dispatch_revoke_app`] with the signer's surroundings in `env`.
async fn revoke_app<G: std::future::Future<Output = Result<Vec<GrantInfo>, PubkyCoreError>>>(
    env: SignerEnv,
    store: &Arc<SqliteStore>,
    keypair: &Keypair,
    client_id: &str,
    grants: impl Fn() -> G,
    pieces: &mut Abandoned,
) -> Result<bool, PubkyCoreError> {
    let identity = &keypair.public_key().z32();
    let (mut brought, mut unknown) = (None, None);
    let revoked = loop {
        match keep_revocation(store, identity, client_id, brought.as_deref())? {
            Revocation::Nothing => return unknown.map_or(Ok(false), Err),
            Revocation::Kept(apps) => break apps,
            // Before the host takes the client's grants away: only they name its apps then. While
            // they can't be read, the apps known without them are revoked all the same. The error
            // has no code, so the host keeps the grants and the user tries again.
            Revocation::AppsUnknown => match grants().await {
                Ok(grants) => brought = Some(apps_of(&grants, client_id)),
                Err(error) => {
                    brought = Some(Vec::new());
                    unknown = Some(PubkyCoreError::State {
                        details: format!("the client's apps aren't known: {error}"),
                    });
                }
            },
        }
    };
    let outcome = revoke_found(env, store, keypair, client_id, &revoked, grants, pieces).await;
    // Also when the signer refused: after some refusals the host takes the grants away.
    unknown.map_or(outcome, Err)
}

/// The rest of [`revoke_app`], with the revocation kept for the App IDs `revoked`.
async fn revoke_found<G: std::future::Future<Output = Result<Vec<GrantInfo>, PubkyCoreError>>>(
    env: SignerEnv,
    store: &Arc<SqliteStore>,
    keypair: &Keypair,
    client_id: &str,
    revoked: &[[u8; 16]],
    grants: impl Fn() -> G,
    pieces: &mut Abandoned,
) -> Result<bool, PubkyCoreError> {
    let identity = &keypair.public_key().z32();
    let Some(mut signer) = open_signer(env.clone(), keypair).await? else {
        // The restore stopped before it had a signer. Once it is repeated, `dispatch_resume`
        // revokes the apps it brings.
        if unfinished(store, identity)? {
            return Err(pending_error(validation("a restore is unfinished")));
        }
        // No signer: nothing was signed, so dropping what is kept is the whole revocation.
        finish_unsigned_revocation(store, identity, client_id, Some(revoked))?;
        return Ok(true);
    };
    // First, so that the revocation finds every app of its client. After a failure here,
    // `revoke_open` keeps it.
    let grants = async || grants().await;
    let restored = finish_restored(store, &env, keypair, &mut signer, grants).await;
    let outcome = revoke_open(&mut signer, store, identity, client_id, pieces).await;
    // It can't tell that another install started the lost account before this one did.
    let outcome = outcome.map_err(|error| match restored {
        Err(other) if is_refused_as(&other, REFUSED_OTHER_SIGNER) => other,
        _ => error,
    });
    close_signer(signer, store, identity, outcome).await
}

/// What [`keep_revocation`] did.
enum Revocation {
    /// There is nothing to revoke.
    Nothing,
    /// Kept, for these App IDs.
    Kept(Vec<[u8; 16]>),
    /// Nothing yet: an app that an unfinished restore brings, or that is known by its App ID alone,
    /// may be the client's.
    AppsUnknown,
}

/// Keep the user's decision to revoke the app `client_id` before anything else: an approval in
/// flight checks it before it is kept, at each step of signing and posting, and before granting,
/// and if the call can't finish, `dispatch_resume` does. `brought` are its apps by the Homeserver's
/// grants, once they were looked up.
fn keep_revocation(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    brought: Option<&[[u8; 16]]>,
) -> Result<Revocation, PubkyCoreError> {
    let _kept = kept_lock();
    let mut apps = enrolled_apps(store, identity, client_id)?;
    // The App IDs to record for the client.
    let mut found = Vec::new();
    found.extend(renamed_app(store, identity, client_id)?);
    let (unfinished, unnamed) = (unfinished(store, identity)?, unnamed_apps(store, identity)?);
    let may_be_unnamed = !unnamed.is_empty() && !client_id.starts_with(UNNAMED_APP);
    if unfinished || may_be_unnamed {
        let Some(brought) = brought else {
            return Ok(Revocation::AppsUnknown);
        };
        let brought = brought.iter();
        found.extend(brought.filter(|app_id| unfinished || unnamed.contains(app_id)));
    }
    apps.extend_from_slice(&found);
    let confirmed = kept_for_app(store, identity, client_id, &[])?;
    if apps.is_empty() && confirmed.is_empty() && !revoking(store, identity, client_id)? {
        return Ok(Revocation::Nothing);
    }
    // An approval may be waiting to renew an app that is connected under another client ID. It is
    // the same app, so the signer has to revoke it: whatever drops that approval, the record stays.
    for (_, app_id, _) in &confirmed {
        if noted_listed(store, identity, app_id)?.is_some()
            || !clients_of(store, identity, app_id)?.is_empty()
        {
            found.push(*app_id);
        }
    }
    // The App IDs kept now are never approved again, whatever drops their records before the
    // caller gets to them (an expiry, a resume).
    apps.extend(confirmed.into_iter().map(|(_, app_id, _)| app_id));
    // In one write: without the revocation, the record of a renewal that was never signed would
    // read as an app that is connected.
    let mut batch = WriteBatch::new();
    add_apps(&mut batch, store, identity, client_id, &found)?;
    batch
        .put(
            &revoking_ns(identity),
            client_id.as_bytes().to_vec(),
            vec![1],
        )
        .map_err(|error| validation(format!("revocation: {error}")))?;
    add_revoked(&mut batch, identity, &apps)?;
    store.commit(batch).map_err(store_error)?;
    Ok(Revocation::Kept(apps))
}

// Retirement is local. Even an early return finishes the live work and
// releases the signer before any best-effort DELETE can wait on a relay.
async fn with_cleanup<T>(
    discard: impl AsyncFnOnce(Abandoned),
    work: impl AsyncFnOnce(&mut Abandoned) -> T,
) -> T {
    let mut pieces = Vec::new();
    let outcome = work(&mut pieces).await;
    discard(pieces).await;
    outcome
}

async fn revoke_open(
    signer: &mut Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    pieces: &mut Abandoned,
) -> Result<bool, PubkyCoreError> {
    // Nothing signed for the app: dropping what was kept is the whole revocation. A resume
    // that finished it meanwhile leaves nothing to do, and a fresh approval since stays.
    if !restoring(store, identity, signer)? {
        finish_unsigned_revocation(store, identity, client_id, None)?;
    }
    if !revoking(store, identity, client_id)? {
        return Ok(true);
    }
    // What is left are apps of an account that another install set up: a take-over reaches them,
    // and not this install's own first enrollment, which takes an approval.
    if enrolls_first(signer)? {
        return Err(pending_error(validation("a restore is unfinished")));
    }
    // Finish what an earlier call left, or revoke refuses with a flow in progress. The cutoff
    // at the Dispatch is tried even when that fails (a Homeserver that doesn't take the newest
    // version must not keep an app enrolled); if it fails too, the revocation stays kept for
    // `dispatch_resume`. A start of a lost account that is still under way can't go on now.
    let resumed = !is_starting(signer) && signer.resume().await.is_ok();
    if resumed {
        note_signed(signer, store, identity).map_err(pending_error)?;
    }
    let revoked = revoke_kept(signer, store, identity, client_id, resumed, pieces).await;
    revoked.map_err(|error| match is_refused_as(&error, REFUSED_ACCOUNT_LOST) {
        // The revocation stays kept, and goes through once the account started again.
        true => pending_error(validation("the account is lost")),
        false => error,
    })
}

/// Revoke every App ID `client_id` was enrolled with, under the signer's lock, then forget the
/// app and the revocation. Each App ID is tried even when one fails; the first failure is
/// returned and the revocation stays kept.
///
/// `published`: the signer's newest version was published before this. When it wasn't, an app
/// not listed may only be waiting to be published, so the revocation stays kept for
/// [`dispatch_resume`]. So it does until an interrupted restore is finished, which can bring more
/// App IDs of the client.
async fn revoke_kept(
    signer: &mut Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    published: bool,
    pieces: &mut Abandoned,
) -> Result<bool, PubkyCoreError> {
    let apps = enrolled_apps(store, identity, client_id)?;
    mark_revoked(store, identity, &apps)?;
    // Revoke each App ID even when one fails, so none is skipped; report the first failure.
    let mut failure = None;
    for &app_id in &apps {
        match signer
            .revoke(app_id, None, UserConfirmed::shown_and_confirmed())
            .await
        {
            Ok(_) => {}
            // Already gone from the newest version: nothing left to revoke.
            Err(SignerError::Refused(Refusal::NotListed)) if published => {}
            Err(SignerError::Refused(Refusal::NotListed)) => {
                failure.get_or_insert(pending_error(validation(
                    "the revocation finishes once the signer's newest version is published",
                )));
            }
            Err(error) => {
                failure.get_or_insert(signer_error(error));
            }
        }
    }
    drop_kept_for_app(store, identity, client_id, &apps, pieces)?;
    if let Some(error) = failure {
        return Err(error);
    }
    if restoring(store, identity, signer)? {
        return Err(pending_error(validation(
            "the revocation finishes once the interrupted restore did",
        )));
    }
    // A renewal under another client's ID may have recorded the same App ID there: it is
    // gone from the Dispatch for every client. One write, so a crash leaves all or none.
    forget_revoked_apps(store, identity, client_id, &apps)?;
    set_revoking(store, identity, client_id, false)?;
    Ok(true)
}

/// The refusal code when the signer stopped for the user: it won't go on by itself.
fn stopped_for_user(signer: &Signer, error: &SignerError) -> Option<&'static str> {
    match (error, signer.status()) {
        (SignerError::NotNamed { .. }, _) => Some(REFUSED_OTHER_SIGNER),
        (_, SignerStatus::FirstAccountPresent) => Some(REFUSED_FIRST_ACCOUNT_PRESENT),
        (_, SignerStatus::FirstEnrollmentHeld) => Some(REFUSED_FIRST_ENROLLMENT_CHANGED),
        // The Dispatch refused this install's start of a lost account: it takes another one.
        (_, SignerStatus::RecoveryRefused { .. }) => Some(REFUSED_ACCOUNT_LOST),
        _ => refusal_code(error),
    }
}

/// Whether the signer has yet to enroll the identity at its Dispatch. Once that took it, the
/// identity is bound there, and the rest finishes on its own.
fn enrolls_first(signer: &Signer) -> Result<bool, PubkyCoreError> {
    Ok(matches!(signer.status(), SignerStatus::Enrolling)
        && signer
            .first_enrollment_origin()
            .map_err(signer_error)?
            .is_some())
}

/// Whether approving `request` can still begin the identity's first setup at the Dispatch that its
/// link names: its signer has done nothing else yet, and no other app waits for that setup.
fn chooses_dispatch(
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
) -> Result<bool, PubkyCoreError> {
    let begun = store
        .get(FIRST_SETUP_NS, identity.as_bytes())
        .map_err(store_error)?
        .is_some();
    Ok(begun && !is_enrolled(store, identity)? && !awaited_by_another(store, identity, request)?)
}

/// Whether the user approved another app than that of `request`, and it still waits for its grant.
/// The same app on another phone is another one: it has its own App ID.
fn awaited_by_another(
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
) -> Result<bool, PubkyCoreError> {
    let now = unix_now();
    let kept = pending(store, identity)?;
    let mut live = kept.iter().filter_map(|(_, kept)| kept.as_ref());
    Ok(live.any(|kept| {
        let app_id = |request: &EnrollmentRequest| request.app_request.body().app_id;
        let other =
            EnrollmentRequest::read(&kept.url).is_ok_and(|other| app_id(&other) != app_id(request));
        other && kept.is_live(now)
    }))
}

/// Whether approving `request` leaves the first setup that `signer` began and begins again at the
/// Dispatch of `kept`: its link names that one, and no other app waits for this setup.
fn begins_elsewhere(
    store: &Arc<SqliteStore>,
    identity: &str,
    signer: &Signer,
    request: &EnrollmentRequest,
    kept: &Pending,
) -> Result<bool, PubkyCoreError> {
    Ok(enrolls_first(signer)?
        && kept.origin_shown.is_some()
        && request.origin == kept.origin_shown
        && !at_shown_origin(signer, kept)?
        && !awaited_by_another(store, identity, request)?)
}

/// The approval that the user confirmed last, when it [`begins_elsewhere`]: the app was closed
/// before [`open_or_create`] did that.
fn confirmed_elsewhere(
    store: &Arc<SqliteStore>,
    identity: &str,
    signer: &Signer,
) -> Result<Option<(EnrollmentRequest, Pending)>, PubkyCoreError> {
    let now = unix_now();
    let live = |kept: &Pending| kept.grant == GrantDelivery::Unsent && kept.is_live(now);
    let kept = pending(store, identity)?.into_iter();
    let kept = kept.filter_map(|(_, kept)| kept.filter(live));
    let Some(kept) = kept.max_by_key(Pending::place) else {
        return Ok(None);
    };
    // One that doesn't read, or whose app the user revoked, is dropped with the rest.
    let request = EnrollmentRequest::parse(&kept.url);
    let request = request.and_then(|read| stop_revoked(store, identity, &read).map(|()| read));
    let Ok(request) = request else {
        return Ok(None);
    };
    let begins = begins_elsewhere(store, identity, signer, &request, &kept)?;
    Ok(begins.then_some((request, kept)))
}

/// Whether an `identity.json` can name this install, because it signed one. During its first
/// enrollment it hasn't yet, nor has one whose first records an unfinished recovery made.
fn has_signed(signer: &Signer) -> Result<bool, SignerError> {
    let enrolls = signer.first_enrollment_origin()?.is_some();
    let recovers = signer.pending_key_recovery().is_some() && signer.identity_doc()?.is_none();
    Ok(!enrolls && !recovers)
}

/// The kept approval a first enrollment goes on for: within its hour, of an app the user didn't
/// revoke, at the Dispatch its review showed, which is the one `signer` was created for. Of several,
/// the one that the user confirmed last. Those that no longer can are dropped, and the reason is
/// added to `tried`.
fn first_to_enroll(
    store: &Arc<SqliteStore>,
    identity: &str,
    signer: Option<&Signer>,
    tried: &mut Vec<Tried>,
    pieces: &mut Abandoned,
) -> Result<Option<(EnrollmentRequest, Pending)>, PubkyCoreError> {
    let mut first = None;
    let mut last = None;
    for (hash, kept) in pending(store, identity)? {
        // Another call created the signer meanwhile, and the app may have its grant.
        if kept
            .as_ref()
            .is_some_and(|kept| kept.grant != GrantDelivery::Unsent)
        {
            continue;
        }
        let read = kept
            .as_ref()
            .map(|kept| EnrollmentRequest::parse(&kept.url));
        let request = match read {
            Some(Ok(request))
                if request.hash == hash
                    && request.check_signer(identity).is_ok()
                    && kept.as_ref().is_some_and(|kept| kept.is_live(unix_now())) =>
            {
                request
            }
            unread => {
                let retired = retire_pending(store, identity, &hash, kept.as_ref(), pieces)?;
                if let (true, Some(Err(error))) = (retired, unread) {
                    tried.push((hash, Err(error)));
                }
                continue;
            }
        };
        // An approval of an app the user is revoking or revoked starts nothing.
        match stop_revoked(store, identity, &request) {
            Ok(()) => {}
            Err(error) if is_refusal(&error) => {
                let app_id = request.app_request.body().app_id;
                mark_revoked(store, identity, &[app_id])?;
                retire_pending(store, identity, &hash, kept.as_ref(), pieces)?;
                continue;
            }
            Err(error) => return Err(error),
        }
        // Without a Dispatch its review showed it can never start.
        let goes_on = match (kept.as_ref(), signer) {
            (Some(kept), Some(signer)) => at_shown_origin(signer, kept)?,
            (Some(kept), None) => kept.origin_shown.is_some(),
            (None, _) => false,
        };
        if !goes_on {
            // One that the user confirmed since goes on by itself.
            if retire_pending(store, identity, &hash, kept.as_ref(), pieces)? {
                let error = signer.map_or_else(holds_no_more, |_| enrolled_elsewhere());
                tried.push((hash, Err(error)));
            }
        } else if let Some(kept) = kept.filter(|kept| Some(kept.place()) > last) {
            last = Some(kept.place());
            first = Some(request);
        }
    }
    let Some(request) = first else {
        return Ok(None);
    };
    // Read again just before the first enrollment starts: the latest confirmation says at which
    // Dispatch.
    Ok(kept_approval(store, identity, &request.hash)?
        .filter(|kept| kept.is_live(unix_now()))
        .map(|kept| (request, kept)))
}

/// Finish an interrupted restore or take-over, and then the approval of `request`
/// ([`approve_open`]).
#[allow(clippy::too_many_arguments)]
async fn approve_after_restore(
    signer: &mut Signer,
    env: &SignerEnv,
    keypair: &Keypair,
    store: &Arc<SqliteStore>,
    grants: impl AsyncFnOnce() -> Result<Vec<GrantInfo>, PubkyCoreError>,
    request: &EnrollmentRequest,
    shown: &str,
    pieces: &mut Abandoned,
) -> Result<(), PubkyCoreError> {
    let identity = &keypair.public_key().z32();
    // An approval doesn't need the restore finished: what fails here, the next resume does.
    let restored = finish_restored(store, env, keypair, signer, grants).await;
    // But everything waits for the start of a lost account, and one that was refused for the user.
    // An answer that the app has, or may have, stays.
    if let (true, Err(error)) = (is_starting(signer), &restored) {
        let kept = kept_approval(store, identity, &request.hash).map_err(pending_error)?;
        if let Some(kept) = kept.filter(|kept| kept.grant == GrantDelivery::Unsent) {
            if is_refusal(error) {
                kept.retire_claim(store, identity, request, pieces)
                    .map_err(pending_error)?;
                forget_unsigned(signer, store, identity, request)?;
            }
            return restored;
        }
    }
    let approved = approve_open(signer, keypair, store, identity, request, shown, pieces).await;
    match &approved {
        Err(error) if is_lost_behind(signer, env, keypair, error).await => {}
        _ => return approved,
    }
    let kept = kept_approval(store, identity, &request.hash).map_err(pending_error)?;
    let Some(kept) = kept.filter(|kept| kept.grant == GrantDelivery::Unsent) else {
        return approved;
    };
    kept.retire_claim(store, identity, request, pieces)
        .map_err(pending_error)?;
    forget_unsigned(signer, store, identity, request)?;
    Err(lost_behind())
}

async fn approve_open(
    signer: &mut Signer,
    keypair: &Keypair,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
    shown: &str,
    pieces: &mut Abandoned,
) -> Result<(), PubkyCoreError> {
    // Read again under the signer's lock: a resume or a revocation may have moved it on.
    stop_if_revoking(store, identity, request, pieces).map_err(pending_error)?;
    let Some(earlier) = kept_approval(store, identity, &request.hash).map_err(pending_error)?
    else {
        return Err(refused(
            REFUSED_REQUEST,
            "the kept approval finished or was dropped meanwhile: ask the app again if it has no access",
        ));
    };
    if earlier.grant == GrantDelivery::Unconfirmed {
        return Err(unconfirmed_grant());
    }
    save_origin(store, identity, signer, request.origin.as_deref()).map_err(pending_error)?;
    // A retry goes on from a kept approval only once it was signed or granted; before that the
    // user, here again, confirms it afresh.
    let mut kept = Pending::confirmed(&request.url);
    kept.saved_at = earlier.saved_at;
    kept.order = earlier.order;
    kept.renews_shown = earlier.renews_shown;
    kept.renews_certificate_shown = earlier.renews_certificate_shown.clone();
    kept.origin_shown = earlier.origin_shown.clone();
    let sent = earlier.grant == GrantDelivery::Sent;
    // Keep the saved body and grant on the relay they were approved for.
    if (sent || earlier.sealed_claim.is_some()) && !earlier.has_relay_of(request) {
        return Err(refused(
            REFUSED_REQUEST,
            "this request was answered through another relay: ask the app again",
        ));
    }
    // Before the signer finishes another app's approval: this app has its grant.
    if sent {
        return finish_delivery(signer, store, identity, &request.hash).await;
    }
    // Without the kept approval nothing says that the app got the claim of the one it replaced.
    if earlier.replaces_sent {
        let delivered = signer.claim_delivered(&request.hash).await;
        delivered.map_err(signer_error)?;
    }
    // Before the signer finishes, or an approval it already signed is delivered, at a Dispatch
    // other than the one the user just saw.
    if !at_origin(signer, shown)? {
        earlier
            .retire_claim(store, identity, request, pieces)
            .map_err(pending_error)?;
        forget_unsigned(signer, store, identity, request)?;
        return Err(enrolled_elsewhere());
    }
    let resumed = match enrolls_first(signer)? {
        true => while_approved(store, identity, request, &kept, signer.resume(), pieces).await?,
        false => signer.resume().await,
    };
    let resumed = match (resumed, signer.status()) {
        // Another install took over earlier: the signer has nothing to resume then.
        (Ok(()), SignerStatus::ManagedBy { install }) => Err(SignerError::NotNamed { install }),
        // Nor when the Dispatch refused its start of a lost account.
        (Ok(()), SignerStatus::RecoveryRefused { .. }) => Err(Refusal::Recovering.into()),
        (resumed, _) => resumed,
    };
    if let Err(error) = resumed {
        // What stopped for the user won't finish on its own: nothing to resume.
        if let Some(code) = stopped_for_user(signer, &error) {
            earlier
                .retire_claim(store, identity, request, pieces)
                .map_err(pending_error)?;
            forget_unsigned(signer, store, identity, request)?;
            return Err(refused(code, &format!("signer: {error}")));
        }
        return Err(signer_error(error));
    }
    mark_enrolled(store, identity).map_err(pending_error)?;
    save_origin(store, identity, signer, None).map_err(pending_error)?;
    note_signed(signer, store, identity)?;
    keep_lost(store, identity, signer)?;
    // An app the user disconnected keeps its label and its place at the app limit until the
    // Dispatch took the revocation: try that again first, before the review, which it changes.
    while let Some(client_id) = leaving_holder(signer, store, identity, request)? {
        let freed = async {
            revoke_kept(signer, store, identity, &client_id, true, pieces).await?;
            signer.resume().await.map_err(signer_error)
        }
        .await;
        if let Err(error) = freed {
            if is_refusal(&error) {
                earlier
                    .retire_claim(store, identity, request, pieces)
                    .map_err(pending_error)?;
                forget_unsigned(signer, store, identity, request)?;
            }
            return Err(error);
        }
    }
    // A consent that nothing was signed with gives way to what the user confirmed now.
    if earlier.sealed_claim.is_some()
        || (earlier.consent.is_some() && signer.holds_claim(&request.hash).map_err(signer_error)?)
    {
        return resume_one(signer, keypair, store, identity, request, earlier, pieces).await;
    }
    let approved = match held_claim(signer, store, identity, request, &earlier, pieces).await? {
        Some(approved) => approved,
        None => {
            // The user is here and confirmed this request: a fresh review is what they saw.
            let review = match review(signer, store, identity, request, &earlier, pieces).await? {
                Ok(review) => review,
                Err(error) => {
                    let refusal = drop_refused(signer, store, identity, request, &earlier, error)?;
                    return Err(refusal);
                }
            };
            if review.renews && !renewal_shown(signer, &kept, review.app_id)? {
                drop_unsigned(signer, store, identity, request, &earlier)?;
                return Err(refused(
                    REFUSED_REQUEST,
                    "approving would renew a certificate the review didn't show",
                ));
            }
            if !at_shown_origin(signer, &kept)? {
                drop_unsigned(signer, store, identity, request, &earlier)?;
                return Err(enrolled_elsewhere());
            }
            // A revocation that came in while the signer resumed stops it before anything is
            // recorded for the app.
            stop_if_revoking(store, identity, request, pieces).map_err(pending_error)?;
            kept.consent = Some(review.consent());
            {
                let _kept = kept_lock();
                stop_revoked(store, identity, request).map_err(pending_error)?;
                put_pending_as_read(store, identity, &request.hash, &earlier, &kept)
                    .map_err(pending_error)?;
            }
            approve(signer, store, identity, request, &kept, review, pieces).await?
        }
    };
    deliver(
        signer,
        keypair,
        store,
        identity,
        request,
        (approved, kept),
        pieces,
    )
    .await
}

async fn resume_open(
    signer: &mut Signer,
    keypair: &Keypair,
    store: &Arc<SqliteStore>,
    identity: &str,
    tried: &mut Vec<Tried>,
    pieces: &mut Abandoned,
) -> Result<(), PubkyCoreError> {
    // A signer just created here is bound to its origin before anything can fail.
    save_origin(store, identity, signer, None).map_err(pending_error)?;
    // A revocation with nothing signed for the app is done without the Dispatch.
    if !restoring(store, identity, signer)? {
        for client_id in revoking_apps(store, identity)? {
            finish_unsigned_revocation(store, identity, &client_id, None)?;
        }
    }
    let resumed = if enrolls_first(signer)? {
        // The user confirmed it with an approval: once none is left, the next one goes on with it.
        let Some((request, kept)) = first_to_enroll(store, identity, Some(signer), tried, pieces)?
        else {
            // Unless an ended restore left it without records, which the next start finds out.
            signer.first_enrollment_origin().map_err(signer_error)?;
            return Ok(());
        };
        match while_approved(store, identity, &request, &kept, signer.resume(), pieces).await {
            Ok(resumed) => resumed,
            // Revoked meanwhile: nothing starts for it, and the others stay kept.
            Err(_) if kept_approval(store, identity, &request.hash)?.is_none() => return Ok(()),
            Err(error) => return Err(error),
        }
    } else {
        signer.resume().await
    };
    if resumed.is_ok() {
        mark_enrolled(store, identity).map_err(pending_error)?;
        save_origin(store, identity, signer, None).map_err(pending_error)?;
    }
    // Try every cutoff even when publication failed. An unavailable relay
    // must not hold up the next client or a live approval.
    let revocations = revoking_apps(store, identity)?;
    let mut failure = None;
    for client in &revocations {
        if let Err(error) =
            revoke_kept(signer, store, identity, client, resumed.is_ok(), pieces).await
        {
            failure.get_or_insert(error);
        }
    }
    if let Err(error) = resumed {
        return end_resume(signer, store, identity, error, None, pieces);
    }
    // A revocation, done or failed, may leave the signer's newest version unpublished: finish
    // it before anything else is signed, or stop here.
    if !revocations.is_empty() {
        if let Err(error) = signer.resume().await {
            return end_resume(signer, store, identity, error, failure, pieces);
        }
    }
    note_signed(signer, store, identity)?;
    keep_lost(store, identity, signer)?;
    // A revocation that failed holds back only a request for what its app holds, as
    // [`drop_refused`] says.
    for (hash, _) in pending(store, identity)? {
        // The rows before may have taken a while: the user can have confirmed this one again.
        let kept = kept_approval(store, identity, &hash)?;
        match kept.as_ref().map(|kept| kept.grant) {
            // The app may have its grant: kept past its hour, so that the same request never
            // gets a second one.
            Some(GrantDelivery::Unconfirmed) => continue,
            // The app has its grant: nothing is delivered again.
            Some(GrantDelivery::Sent) => {
                if let Err(error) = finish_delivery(signer, store, identity, &hash).await {
                    failure.get_or_insert(error);
                }
                continue;
            }
            Some(GrantDelivery::Unsent) | None => {}
        }
        // Earlier rows may have waited for signing or delivery.
        let now = unix_now();
        // A kept request that no longer reads, or that the app stopped waiting for, can't be
        // delivered: drop it.
        let request = match kept
            .as_ref()
            .map(|kept| EnrollmentRequest::parse(&kept.url))
        {
            Some(Ok(request))
                if request.hash == hash
                    && request.check_signer(identity).is_ok()
                    && kept.as_ref().is_some_and(|kept| kept.is_live(now)) =>
            {
                request
            }
            unread => {
                // Without it nothing says that the app got the claim of the approval it replaced.
                if kept.as_ref().is_some_and(|kept| kept.replaces_sent) {
                    signer.claim_delivered(&hash).await.map_err(signer_error)?;
                }
                if !retire_pending(store, identity, &hash, kept.as_ref(), pieces)? {
                    continue;
                }
                forget_dropped(signer, store, identity, kept.as_ref())?;
                if let Some(Err(error)) = unread {
                    tried.push((hash, Err(error)));
                }
                continue;
            }
        };
        let Some(kept) = kept else { continue };
        if kept.grant == GrantDelivery::Unsent && kept.retry_at.is_some_and(|at| now < at) {
            continue;
        }
        // One approval that can't be finished now doesn't hold back the others.
        match resume_one(signer, keypair, store, identity, &request, kept, pieces).await {
            Ok(()) => tried.push((hash, Ok(()))),
            Err(error) => {
                tried.push((hash, Err(error)));
                // As above: the next approval is read against a published version, or waits.
                if let Err(error) = signer.resume().await {
                    return end_resume(signer, store, identity, error, failure, pieces);
                }
            }
        }
    }
    // This also finds out when another install took over earlier, and removes the apps that left.
    let ran = match signer.run_due().await {
        Ok(ran) => ran,
        Err(error) => return end_resume(signer, store, identity, error, failure, pieces),
    };
    forget_gone(signer, store, identity)?;
    if ran.more_due() {
        let left = "more of the signer's own work is due than one run does";
        failure.get_or_insert_with(|| pending_error(validation(left)));
    }
    failure.map_or(Ok(()), Err)
}

/// End a resume that the signer stopped with `error`, after an earlier `failure`.
fn end_resume(
    signer: &Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    error: SignerError,
    failure: Option<PubkyCoreError>,
    pieces: &mut Abandoned,
) -> Result<(), PubkyCoreError> {
    let Some(code) = stopped_for_user(signer, &error) else {
        return Err(failure.unwrap_or_else(|| signer_error(error)));
    };
    drop_unsent(signer, store, identity, pieces)?;
    Err(refused(code, &format!("signer: {error}")))
}

/// Drop every kept approval that nothing was sent for, because none can finish while the signer
/// waits for the user. The records of grants that went out, or may have, still keep their requests
/// from a second one.
fn drop_unsent(
    signer: &Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    pieces: &mut Abandoned,
) -> Result<(), PubkyCoreError> {
    for (hash, kept) in pending(store, identity)? {
        if kept
            .as_ref()
            .is_none_or(|kept| kept.grant == GrantDelivery::Unsent)
            && retire_pending(store, identity, &hash, kept.as_ref(), pieces)?
        {
            forget_dropped(signer, store, identity, kept.as_ref())?;
        }
    }
    Ok(())
}

/// The claim the signer holds for `kept`, when it signed it before. The app already got the claim
/// of a sent approval that `kept` replaced: the signer drops that one, so that what the user
/// confirmed now is signed.
///
/// Another install may have taken over since, or the app may be gone from the Dispatch. Signing
/// reads that by itself, so a claim signed before goes out only after the signer read it again: it
/// drops the claim of an app that is gone, and once another install signs, the approval ends.
async fn held_claim(
    signer: &mut Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
    kept: &Pending,
    pieces: &mut Abandoned,
) -> Result<Option<ApprovedRequest>, PubkyCoreError> {
    let hash = &request.hash;
    if kept.replaces_sent {
        signer.claim_delivered(hash).await.map_err(signer_error)?;
    }
    if !signer.holds_claim(hash).map_err(signer_error)? {
        return Ok(None);
    }
    finish_removals(signer, store, identity, request, kept, pieces).await?;
    signer.approved(hash).map_err(signer_error)
}

/// Remove the apps that left or were revoked, which reads the Dispatch again. `kept` ends when the
/// signer stops for the user.
async fn finish_removals(
    signer: &mut Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
    kept: &Pending,
    pieces: &mut Abandoned,
) -> Result<(), PubkyCoreError> {
    let Err(error) = signer.complete_removals().await else {
        return Ok(());
    };
    let Some(code) = stopped_for_user(signer, &error) else {
        return Err(signer_error(error));
    };
    kept.retire_claim(store, identity, request, pieces)?;
    forget_unsigned(signer, store, identity, request)?;
    Err(refused(code, &format!("signer: {error}")))
}

/// The signer's review of `request`. An app that left by itself, as when the user unlinked the pubky
/// in it, holds its label and its place at the app limit until the signer removed it: that is done
/// first when either is taken, unless the app that holds the label is being disconnected here.
async fn review(
    signer: &mut Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
    kept: &Pending,
    pieces: &mut Abandoned,
) -> Result<Result<AppReview, SignerError>, PubkyCoreError> {
    let review = read_review(signer.review(&request.signed, &request.auth))?;
    let may_have_left = match &review {
        Err(SignerError::Refused(Refusal::ScopeTaken { app_id, .. })) => !matches!(
            known_as(signer, store, identity, app_id)?,
            Holder::Leaving(_)
        ),
        Err(SignerError::Refused(Refusal::AppRequest {
            step: AppRequestStep::AppLimit,
            ..
        })) => true,
        _ => false,
    };
    if !may_have_left {
        return Ok(review);
    }
    finish_removals(signer, store, identity, request, kept, pieces).await?;
    read_review(signer.review(&request.signed, &request.auth))
}

/// The signer's answer to a review. One that its storage couldn't be read for is no refusal: the
/// approval stays kept, and is tried again.
fn read_review(
    review: Result<AppReview, SignerError>,
) -> Result<Result<AppReview, SignerError>, PubkyCoreError> {
    match review {
        Err(error @ SignerError::Store(_)) => Err(signer_error(error)),
        review => Ok(review),
    }
}

/// The refusal of an approval that isn't for what the user confirmed any more.
fn holds_no_more() -> PubkyCoreError {
    let why = "the kept approval no longer holds: ask the app again";
    refused(REFUSED_REQUEST, why)
}

/// The refusal of an approval that the user confirmed for another Dispatch.
fn enrolled_elsewhere() -> PubkyCoreError {
    let why = "the identity is enrolled at another Dispatch than the review showed";
    refused(REFUSED_ORIGIN, why)
}

/// Sign and deliver one kept approval whose grant hasn't gone out. It is dropped with a refusal once
/// what the user confirmed no longer applies.
async fn resume_one(
    signer: &mut Signer,
    keypair: &Keypair,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
    kept: Pending,
    pieces: &mut Abandoned,
) -> Result<(), PubkyCoreError> {
    let approved = match held_claim(signer, store, identity, request, &kept, pieces).await? {
        Some(approved) => approved,
        // This claim was released before. A withheld claim must never fall
        // through to a new approval using the earlier consent.
        None if kept.sealed_claim.is_some() => {
            kept.retire_claim(store, identity, request, pieces)?;
            return Err(holds_no_more());
        }
        // The signer withholds it (recovering, handing over), or its newest version isn't published
        // yet: wait for it, until the approval expires, instead of dropping it.
        None if signer.holds_claim(&request.hash).map_err(signer_error)? => {
            return Err(pending_error(validation(
                "the signer holds this approval's claim for now",
            )));
        }
        None => {
            let review = match review(signer, store, identity, request, &kept, pieces).await? {
                Ok(review) => review,
                Err(error) => {
                    // A newer renewal went through since: whatever refuses this one is no news.
                    let app_id = request.app_request.body().app_id;
                    if kept.renews_shown && !renewal_shown(signer, &kept, app_id)? {
                        drop_unsigned(signer, store, identity, request, &kept)?;
                        return Err(holds_no_more());
                    }
                    let refusal = drop_refused(signer, store, identity, request, &kept, error)?;
                    return Err(refusal);
                }
            };
            // Sign only what the user confirmed (signer host guide 3.2): their saved choice,
            // or, saved before the review, a first approval with nothing to renew. A choice to
            // renew a certificate that was replaced since doesn't apply any more, unless they
            // confirmed the request again and saw the new one. Other terms never do.
            let saved = kept.consent.as_ref();
            let review = match saved.and_then(|consent| consent.apply_to(review.clone()).ok()) {
                Some(review) => Some(review),
                None if saved.is_some_and(|saved| !same_terms(saved, &review.consent())) => None,
                None if review.renews => {
                    renewal_shown(signer, &kept, review.app_id)?.then_some(review)
                }
                None => saved.is_none().then_some(review),
            };
            let is_there = at_shown_origin(signer, &kept)?;
            let Some(review) = review.filter(|_| is_there) else {
                drop_pending_as_read(store, identity, &request.hash, Some(&kept))
                    .map_err(pending_error)?;
                forget_unsigned(signer, store, identity, request)?;
                return Err(match is_there {
                    true => holds_no_more(),
                    false => enrolled_elsewhere(),
                });
            };
            stop_if_revoking(store, identity, request, pieces).map_err(pending_error)?;
            // Saved before signing, so a claim the signer then withholds reads as this
            // approval's own, not a renewal nobody confirmed.
            let mut kept = kept;
            if kept.consent.as_ref() != Some(&review.consent()) {
                let read = kept.clone();
                kept.consent = Some(review.consent());
                kept.replaces_sent = false;
                let _kept = kept_lock();
                stop_revoked(store, identity, request).map_err(pending_error)?;
                put_pending_as_read(store, identity, &request.hash, &read, &kept)
                    .map_err(pending_error)?;
            }
            let approved = approve(signer, store, identity, request, &kept, review, pieces).await?;
            return deliver(
                signer,
                keypair,
                store,
                identity,
                request,
                (approved, kept),
                pieces,
            )
            .await;
        }
    };
    deliver(
        signer,
        keypair,
        store,
        identity,
        request,
        (approved, kept),
        pieces,
    )
    .await
}

/// Sign the reviewed approval. What fails here may clear up (the clock, a held claim, records
/// behind), so the approval stays kept for [`dispatch_resume`], unless [`ends_approval`].
async fn approve(
    signer: &mut Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
    kept: &Pending,
    review: AppReview,
    pieces: &mut Abandoned,
) -> Result<ApprovedRequest, PubkyCoreError> {
    let (client_id, app_id) = (&request.auth.client_id, review.app_id);
    // Before signing: an approval that lists the app and then fails must still be found when
    // the user revokes it.
    if let Err(error) = remember_app_to_sign(store, identity, client_id, app_id) {
        if is_refusal(&error) {
            mark_revoked(store, identity, &[app_id]).map_err(pending_error)?;
            drop_pending(store, identity, &request.hash).map_err(pending_error)?;
        }
        return Err(pending_error(error));
    }
    let renews = review.renews;
    // The signer reads from the network before it signs.
    match while_approved(
        store,
        identity,
        request,
        kept,
        signer.approve(review),
        pieces,
    )
    .await?
    {
        Ok(approved) => Ok(approved),
        Err(error) if ends_approval(&error, renews) => {
            Err(drop_refused(signer, store, identity, request, kept, error)?)
        }
        Err(error) => Err(signer_error(error)),
    }
}

/// Another app that holds what an app asks for: its label, by which payers tell shops apart, so the
/// signer gives it to one app only, or a place at the app limit.
enum Holder {
    /// The client ID it is connected with.
    Connected(String),
    /// The client ID the user disconnected it by, though the Dispatch hasn't taken that yet.
    Leaving(String),
    /// The same for an app that was disconnected on the install before a restore or take-over: only
    /// the signer knows of it.
    Revoked,
}

/// Who `app_id` is, an app that the signer lists.
fn known_as(
    signer: &Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    app_id: &[u8; 16],
) -> Result<Holder, PubkyCoreError> {
    let revoking = revoking_apps(store, identity)?;
    let mut clients = clients_of(store, identity, app_id)?;
    if let Some(at) = clients.iter().position(|id| revoking.contains(id)) {
        return Ok(Holder::Leaving(clients.swap_remove(at)));
    }
    let apps = signer.apps().map_err(signer_error)?;
    let holder = apps.iter().find(|app| app.app_id == *app_id);
    if holder.is_some_and(|app| matches!(app.standing, AppStanding::Revoking { .. })) {
        return Ok(Holder::Revoked);
    }
    // The one the user knows it by, not one of a renewal that isn't signed.
    for client_id in &clients {
        if was_signed(store, identity, client_id, app_id)? {
            return Ok(Holder::Connected(client_id.clone()));
        }
    }
    let known = clients.into_iter().next().unwrap_or_default();
    Ok(Holder::Connected(known))
}

/// The app that holds what another one asks for, which the signer refused with `error`. At the app
/// limit it is one the user disconnected already: the connected ones keep their places.
fn holder(
    signer: &Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    error: &SignerError,
) -> Result<Option<Holder>, PubkyCoreError> {
    match error {
        SignerError::Refused(Refusal::ScopeTaken { app_id, .. }) => {
            known_as(signer, store, identity, app_id).map(Some)
        }
        SignerError::Refused(Refusal::AppRequest {
            step: AppRequestStep::AppLimit,
            ..
        }) => {
            let mut revoked = None;
            let apps = signer.apps().map_err(signer_error)?;
            for app in apps.iter().filter(|app| app.listed_cert.is_some()) {
                match known_as(signer, store, identity, &app.app_id)? {
                    Holder::Connected(_) => {}
                    leaving @ Holder::Leaving(_) => return Ok(Some(leaving)),
                    Holder::Revoked => revoked = Some(Holder::Revoked),
                }
            }
            Ok(revoked)
        }
        _ => Ok(None),
    }
}

/// The client ID of an app that the user disconnected and that still holds what `request` asks for.
fn leaving_holder(
    signer: &Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
) -> Result<Option<String>, PubkyCoreError> {
    let Err(error) = read_review(signer.review(&request.signed, &request.auth))? else {
        return Ok(None);
    };
    Ok(match holder(signer, store, identity, &error)? {
        Some(Holder::Leaving(client_id)) => Some(client_id),
        Some(Holder::Connected(_) | Holder::Revoked) | None => None,
    })
}

/// Drop the approval of `request`, as the caller read it as `kept`, because the signer refused it
/// with `error`. Returns the refusal. An error is returned, and the approval stays kept, while the
/// label or the place it asks for only waits until the Dispatch took a revocation.
fn drop_refused(
    signer: &Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
    kept: &Pending,
    error: SignerError,
) -> Result<PubkyCoreError, PubkyCoreError> {
    let refusal = match holder(signer, store, identity, &error)? {
        Some(Holder::Connected(client_id)) => refused(REFUSED_LABEL_TAKEN, &client_id),
        Some(Holder::Leaving(_) | Holder::Revoked) => {
            return Err(pending_error(validation(
                "the Dispatch still serves a disconnected app that holds what this one needs",
            )));
        }
        None => review_error(error),
    };
    drop_unsigned(signer, store, identity, request, kept)?;
    Ok(refusal)
}

/// Go on with `work` only while the approval holds: within its hour, and with its app not
/// revoked. Each step of `work` shares the lock a revocation is saved under, so nothing is
/// signed or sent after one, nor once the hour is over, however long the step before waited.
async fn while_approved<T>(
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
    kept: &Pending,
    work: impl std::future::Future<Output = T>,
    pieces: &mut Abandoned,
) -> Result<T, PubkyCoreError> {
    let mut work = std::pin::pin!(work);
    let outcome = std::future::poll_fn(|cx| {
        let _kept = kept_lock();
        match stop_revoked(store, identity, request).and_then(|()| kept.consent_left(unix_time())) {
            Ok(_) => work.as_mut().poll(cx).map(Ok),
            Err(error) => Poll::Ready(Err(error)),
        }
    })
    .await;
    if outcome.is_err() {
        stop_if_revoking(store, identity, request, pieces).map_err(pending_error)?;
    }
    outcome.map_err(pending_error)
}

/// Whether a refusal from signing won't clear up by retrying: the app asks again (or can't, at
/// all). A renewal whose certificate a newer version replaced is one: the user's choice named
/// that certificate, so it never applies again.
fn ends_approval(error: &SignerError, renews: bool) -> bool {
    match error {
        SignerError::Refused(
            Refusal::ApprovalChanged
            | Refusal::NotJoined
            | Refusal::CutOff
            | Refusal::IdentityTooLarge { .. }
            | Refusal::ScopeTaken { .. }
            | Refusal::AppRequest { .. },
        ) => true,
        SignerError::Refused(Refusal::Superseded { .. }) => renews,
        // Nothing is kept for what waits for the user.
        _ => refusal_code(error).is_some(),
    }
}

/// Post the claim to the relay, then grant the approved capabilities, then tell the signer
/// (signer host guide 3.2: claim first, exactly `caps`, `claim_delivered` last).
async fn deliver(
    signer: &mut Signer,
    keypair: &Keypair,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
    (approved, mut kept): (ApprovedRequest, Pending),
    pieces: &mut Abandoned,
) -> Result<(), PubkyCoreError> {
    // Before anything leaves: an enrollment the app may hold is one revoking it must find,
    // and nothing goes out for an app the user is revoking.
    remember_app(store, identity, &request.auth.client_id, approved.app_id)
        .map_err(pending_error)?;
    stop_if_revoking(store, identity, request, pieces).map_err(pending_error)?;
    let window = kept
        .post_claim(
            store,
            identity,
            request,
            &approved.claim,
            &approved.caps,
            pieces,
        )
        .await?;
    // The signer is held exclusively during upload. Recheck its ownership
    // and release, then check local revocation under the grant lock below.
    if signer
        .approved(&request.hash)
        .map_err(signer_error)?
        .as_ref()
        != Some(&approved)
    {
        kept.retire_claim(store, identity, request, pieces)?;
        return Err(refused(
            REFUSED_REQUEST,
            "the signer no longer releases this approval",
        ));
    }
    let caps = Capabilities::try_from(approved.caps.as_str())
        .map_err(|error| validation(format!("approved capabilities: {error}")))?;
    let auth = get_pubky_client().signer(keypair.clone());
    send_grant(
        store,
        identity,
        request,
        kept,
        window,
        auth.approve_auth_with_capabilities(&request.url, &caps),
    )
    .await?;
    finish_delivery(signer, store, identity, &approved.request).await
}

/// The app has its grant: the signer drops its claim. The approval stays kept for its hour, so
/// that the same request gets no second one, then it goes. Sends nothing.
async fn finish_delivery(
    signer: &mut Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    hash: &[u8; 32],
) -> Result<(), PubkyCoreError> {
    signer.claim_delivered(hash).await.map_err(signer_error)?;
    match kept_approval(store, identity, hash).map_err(pending_error)? {
        // Only as read: what the user confirmed since its hour ended stays.
        Some(sent) if sent.grant == GrantDelivery::Sent && !sent.stands(unix_now()) => {
            drop_pending_as_read(store, identity, hash, Some(&sent))
                .map(drop)
                .map_err(pending_error)
        }
        _ => Ok(()),
    }
}

/// Each SDK call creates a fresh grant. Record the attempt before polling it so a crash
/// or a lost response cannot turn a retry into a second grant.
async fn send_grant(
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
    mut kept: Pending,
    window: DeliveryWindow,
    send: impl std::future::Future<Output = Result<(), SdkError>>,
) -> Result<(), PubkyCoreError> {
    kept.url.clone_from(&request.url);
    kept.grant = GrantDelivery::Unconfirmed;
    let remaining = || window.remaining(kept.consent_left(unix_time())?);
    let grant_budget = || DeliveryWindow::grant_budget(remaining()?);
    let mut send = std::pin::pin!(send);
    // The SDK makes the grant when it is first polled, and posts it in a later poll, once it is
    // connected. Checking the app, recording the attempt and each poll share the lock, so a
    // revocation saved before the post stops it.
    let started = std::future::poll_fn(|cx| {
        let _kept = kept_lock();
        let mut start = || {
            stop_revoked(store, identity, request)
                .and_then(|()| grant_budget())
                .and_then(|()| put_pending(store, identity, &request.hash, &kept))
                .map_err(pending_error)?;
            // The write can use up the time left to start the grant.
            if let Err(error) = grant_budget() {
                let mut unsent = kept.clone();
                unsent.grant = GrantDelivery::Unsent;
                put_pending(store, identity, &request.hash, &unsent)
                    .map_err(|_| unconfirmed_grant())?;
                return Err(pending_error(error));
            }
            Ok(send.as_mut().poll(cx))
        };
        Poll::Ready(start())
    })
    .await?;
    let sent = match started {
        Poll::Ready(sent) => sent,
        // Once the SDK is polled, whether the post went out can't be told.
        Poll::Pending => {
            let posted = std::future::poll_fn(|cx| {
                let _kept = kept_lock();
                // The time again, too: another call may have held the lock for long.
                match stop_revoked(store, identity, request).and_then(|()| remaining()) {
                    Ok(_) => send.as_mut().poll(cx).map(Ok),
                    Err(error) => Poll::Ready(Err(error)),
                }
            });
            within_window(remaining, posted)
                .await
                .and_then(|sent| sent)
                .map_err(|_| unconfirmed_grant())?
        }
    };
    match sent {
        Ok(()) => kept.grant = GrantDelivery::Sent,
        // For signin_grant the SDK checks the response of the single
        // inbox POST. A quota rejection did not store the grant.
        Err(
            error @ SdkError::Request(RequestError::Server {
                status: reqwest::StatusCode::TOO_MANY_REQUESTS,
                retry_after,
                ..
            }),
        ) => {
            kept.grant = GrantDelivery::Unsent;
            kept.defer(retry_after.map(|delay| delay.as_secs()));
            save_pending(store, identity, &request.hash, &kept).map_err(|_| unconfirmed_grant())?;
            return Err(pending_error(relay_error(error)));
        }
        Err(error) if never_posted(&error) => {
            kept.grant = GrantDelivery::Unsent;
            save_pending(store, identity, &request.hash, &kept).map_err(|_| unconfirmed_grant())?;
            return Err(pending_error(relay_error(error)));
        }
        Err(_) => return Err(unconfirmed_grant()),
    }
    save_pending(store, identity, &request.hash, &kept).map_err(|_| unconfirmed_grant())
}

/// Whether the SDK failed before the relay could have the grant: it checks the link and the
/// capabilities first, and nothing leaves on a connection that was never made.
fn never_posted(error: &SdkError) -> bool {
    match error {
        SdkError::Authentication(pubky::errors::AuthError::Validation(_))
        | SdkError::Parse(_)
        | SdkError::Request(RequestError::Validation { .. }) => true,
        SdkError::Request(RequestError::Transport(error)) => error.is_connect(),
        _ => false,
    }
}

fn unconfirmed_grant() -> PubkyCoreError {
    PubkyCoreError::State {
        details: format!(
            "dispatch-pending/{PENDING_UNCONFIRMED}: check the requesting app before signing in again"
        ),
    }
}

/// An enrollment request read from a Pubky Auth URL and checked against it (wire 3.9 steps 1-3).
pub(super) struct EnrollmentRequest {
    url: String,
    signed: SignedDoc,
    app_request: AppRequest,
    hash: [u8; 32],
    pub(super) auth: AuthRequest,
    pub(super) relay: Url,
    origin: Option<String>,
    /// The identity the app asks to approve, when it names one (`spk`).
    expected_signer: Option<String>,
}

impl EnrollmentRequest {
    pub(super) fn claim_channel(&self) -> Result<HttpRelayInboxChannel, PubkyCoreError> {
        HttpRelayInboxChannel::new(self.relay.clone(), claim_channel_id(&self.auth.secret))
            .map_err(sdk_error)
    }

    /// Names the whole link: the signed request, and the relay and secret it reaches the app by.
    fn review_id(&self) -> String {
        blake3::hash(self.url.as_bytes()).to_hex().to_string()
    }

    /// Whether `review` is the review of this link.
    fn is_reviewed_by(&self, review: &DispatchEnrollmentReview) -> bool {
        review.request == self.review_id()
    }

    fn check_signer(&self, identity: &str) -> Result<(), PubkyCoreError> {
        match &self.expected_signer {
            Some(expected) if expected != identity => Err(refused(
                REFUSED_OTHER_PUBKY,
                "the app asks another pubky to approve this request",
            )),
            _ => Ok(()),
        }
    }

    pub(super) fn parse(auth_url: &str) -> Result<Self, PubkyCoreError> {
        let request = Self::read(auth_url)?;
        let url = Url::parse(auth_url).map_err(|_| validation("not a URL"))?;
        if !unique_query(&url, "relay")?.is_some_and(|relay| is_allowed(&relay)) {
            return Err(refused(
                REFUSED_LINK,
                "Dispatch approval needs an inbox relay at a public HTTPS address",
            ));
        }
        Ok(request)
    }

    /// [`EnrollmentRequest::parse`] for what is noted here about a kept approval. An earlier version
    /// allowed other relays, so nothing may be sent to this one.
    fn read(auth_url: &str) -> Result<Self, PubkyCoreError> {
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
        // The review shows no hand-over, so none is approved.
        if unique_query(&url, HANDOVER_PARAM)?.is_some() {
            return Err(refused(
                REFUSED_LINK,
                "this signer hands signing over to no app",
            ));
        }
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
        // An app without a known client ID is listed and revoked by such a name.
        if client_id.as_str().starts_with(UNNAMED_APP) {
            return Err(refused(REFUSED_LINK, "the client ID stands for an App ID"));
        }
        let expected_signer = p.expected_signer.as_ref().map(pubky::PublicKey::z32);
        let GrantRelayChannel::SharedSecret(secret) = channel else {
            return Err(refused(
                REFUSED_LINK,
                "a Dispatch enrollment needs a shared-secret grant request",
            ));
        };
        if unique_query(&url, "relay")?.is_none()
            || unique_query(&url, "secret")?.is_none()
            || !relay
                .path()
                .strip_suffix('/')
                .unwrap_or(relay.path())
                .ends_with("/inbox")
        {
            return Err(refused(
                REFUSED_LINK,
                "Dispatch approval needs an inbox relay",
            ));
        }

        let auth = AuthRequest {
            client_id: client_id.to_string(),
            client_key: client_pk.to_bytes(),
            caps: caps.to_string(),
            secret,
        };
        let signed = read_app_request(&encoded, &auth).ok_or_else(|| {
            refused(
                REFUSED_LINK,
                "the app request isn't in the form this version reads",
            )
        })?;
        // The body names this auth request, so a request made for another one fails here too.
        let app_request = AppRequest::verify(&signed)
            .map_err(|_| refused(REFUSED_SIGNATURE, "the app request doesn't verify"))?;
        let body = app_request.body();
        // The scope and grant path rules the signer's review applies, checked before anything
        // is kept or a first enrollment starts.
        let protocols = paykit_protocols()?;
        protocols.terms(&body.scopes).map_err(review_error)?;
        let grant_paths = protocols
            .grant_paths(&body.app_id, &body.scopes)
            .map_err(review_error)?;
        // The Dispatch lets an app ask for more paths. The review doesn't show those yet, so only
        // the ones its protocols add are approved.
        let known = |(path, access): &(&str, PathAccess)| {
            *access == PathAccess::ReadWrite && grant_paths.iter().any(|p| p.path == *path)
        };
        if !check_caps(&body.caps, &body.app_id).is_ok_and(|further| further.iter().all(known)) {
            return Err(refused(
                REFUSED_OUTSIDE_PATHS,
                "the request asks for paths outside the app's own",
            ));
        }
        let asked: Vec<&str> = asked_paths(&body.caps).collect();
        protocols
            .check_grant_paths(&body.app_id, &body.scopes, &asked)
            .map_err(review_error)?;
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

/// The signed app request of a link, which carries only what the auth request lacks: the app's two
/// keys, the signature and the scopes, joined by `.`. The body is built again from both (Dispatch
/// wire 3.10.1). `None` for any other form, such as the longer one of earlier versions.
fn read_app_request(text: &str, auth: &AuthRequest) -> Option<SignedDoc> {
    // Before anything is built from it. A dot precedes the bundle key, the signature and each scope.
    if text.len() > MAX_APP_REQUEST || text.matches('.').count() > 2 + MAX_SCOPES {
        return None;
    }
    let mut parts = text.split('.');
    let signing_key = unb64_array(parts.next()?).ok()?;
    let bundle_key = unb64_array(parts.next()?).ok()?;
    let signature = unb64_array(parts.next()?).ok()?;
    let body = AppRequestBody {
        app_id: app_id_bytes(&signing_key),
        signing_key,
        bundle_key,
        scopes: parts.map(str::to_owned).collect(),
        client_id: auth.client_id.clone(),
        client_key: auth.client_key,
        caps: auth.caps.clone(),
        secret_hash: auth.secret_hash(),
        // A link that carries one is refused before this.
        handover_key: None,
    };
    Some(SignedDoc::from_parts(&body.to_json().ok()?, &signature))
}

/// An origin the signer's transport accepts with its default settings, checked before the
/// identity is bound to it: a valid origin with no port other than 443 (Dispatch wire 7.1).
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

/// The paths a capability text names, each `path:rw` joined by `,` (Dispatch wire 3.9 step 3).
fn asked_paths(caps: &str) -> impl Iterator<Item = &str> {
    caps.split(',')
        .map(|cap| cap.strip_suffix(":rw").unwrap_or(cap))
}

/// Whether the identity is enrolled at the Dispatch the user's review showed. An approval kept
/// without one never goes on.
fn at_shown_origin(signer: &Signer, kept: &Pending) -> Result<bool, PubkyCoreError> {
    match kept.origin_shown.as_deref() {
        Some(shown) => at_origin(signer, shown),
        None => Ok(false),
    }
}

/// Whether the identity is enrolled at `shown`, or nowhere yet.
fn at_origin(signer: &Signer, shown: &str) -> Result<bool, PubkyCoreError> {
    let origin = match stored_origin(signer) {
        Ok(origin) => origin,
        // A refusal is the signer's to answer, where what is kept for it is dropped.
        Err(error) if is_refusal(&error) => {
            let enrolling = signer.first_enrollment_origin().ok().flatten();
            enrolling.map(str::to_owned)
        }
        Err(error) => return Err(error),
    };
    Ok(origin.is_none_or(|origin| same_origin(shown, &origin)))
}

fn same_origin(a: &str, b: &str) -> bool {
    match (Url::parse(a), Url::parse(b)) {
        (Ok(a), Ok(b)) => a.origin() == b.origin(),
        _ => a == b,
    }
}

fn unique_query(url: &Url, name: &str) -> Result<Option<String>, PubkyCoreError> {
    let mut found = None;
    for (key, value) in url.query_pairs() {
        if key == name {
            if found.is_some() || value.is_empty() {
                return Err(refused(
                    REFUSED_LINK,
                    &format!("{name} must appear once, with a value"),
                ));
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
pub(super) fn seal_claim(claim: &[u8], secret: &[u8; 32]) -> Result<Vec<u8>, PubkyCoreError> {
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
    // The store creates its folder itself, readable by this user only.
    SqliteStore::open(&dir, StoreKey::from_bytes(*key))
        .map(Arc::new)
        .map_err(|error| match &error {
            SqliteStoreError::WrongKeyOrCorrupt => refused(REFUSED_STORE, &error.to_string()),
            // A header of another type is damaged as well. The store has only this text for it.
            SqliteStoreError::Sqlite(text) if text.starts_with("Invalid column type") => {
                refused(REFUSED_STORE, text)
            }
            _ => PubkyCoreError::State {
                details: format!("signer store: {error}"),
            },
        })
}

/// The identity's signer on this device, or `None` when this device holds no records for it.
async fn open_signer(env: SignerEnv, keypair: &Keypair) -> Result<Option<Signer>, PubkyCoreError> {
    match Signer::open(env, keyring(keypair)?).await {
        Ok(signer) => Ok(Some(signer)),
        Err(SignerError::Refused(Refusal::NotSetUp)) => Ok(None),
        Err(error) => Err(signer_error(error)),
    }
}

/// The identity's signer, created for the approval `kept` when it has none yet (a first
/// enrollment), at the Dispatch its review showed. One that has only begun its first setup is
/// created again at the Dispatch that the link of `kept` names, unless another app waits for it.
/// A revocation without a signer finishes on its own: none is created after it, which would enroll
/// the identity for nothing.
async fn open_or_create(
    store: &Arc<SqliteStore>,
    keypair: &Keypair,
    home: &Arc<RootHomeserver>,
    request: &EnrollmentRequest,
    kept: &Pending,
    pieces: &mut Abandoned,
) -> Result<Signer, PubkyCoreError> {
    let identity = keypair.public_key().z32();
    if let Some(signer) = open_signer(signer_env(store, home)?, keypair).await? {
        if !begins_elsewhere(store, &identity, &signer, request, kept)? {
            return Ok(signer);
        }
        signer.close().await.map_err(signer_error)?;
    }
    let origin = kept.origin_shown.as_deref().ok_or_else(no_dispatch)?;
    let create = Signer::create(signer_env(store, home)?, keyring(keypair)?, origin);
    while_approved(store, &identity, request, kept, create, pieces)
        .await?
        .map_err(signer_error)
}

/// Note what the signer lists and whether it has only begun, close it, then end the Homeserver
/// session it signed in with, so no session is left behind. The outcome's error comes first.
async fn close<T>(
    signer: Signer,
    home: Arc<RootHomeserver>,
    store: &Arc<SqliteStore>,
    identity: &str,
    outcome: Result<T, PubkyCoreError>,
) -> Result<T, PubkyCoreError> {
    let outcome = close_signer(signer, store, identity, outcome).await;
    sign_out(home).await;
    outcome
}

async fn close_signer<T>(
    signer: Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    outcome: Result<T, PubkyCoreError>,
) -> Result<T, PubkyCoreError> {
    // Best effort: a review that names a stale certificate is refused at approval, and the
    // approval that refuses it notes the current one.
    let _ = note_listed(store, identity, &signer);
    // The same for the Dispatch that a review names.
    if let Ok(enrolls) = enrolls_first(&signer) {
        let _ = note_first_setup(store, identity, enrolls);
    }
    let closed = signer.close().await.map_err(signer_error);
    let value = outcome?;
    closed.map(|()| value)
}

async fn sign_out(home: Arc<RootHomeserver>) {
    if let Ok(home) = Arc::try_unwrap(home) {
        if let Some(session) = home.session.into_inner() {
            let _ = session.signout().await;
        }
    }
}

/// The origin of the Dispatch that the identity is enrolled at, or `None` when it is enrolled
/// nowhere. An error when that can't be read.
fn stored_origin(signer: &Signer) -> Result<Option<String>, PubkyCoreError> {
    if let Some(doc) = signer.identity_doc().map_err(signer_error)? {
        return Ok(Some(doc.inbox().url.clone()));
    }
    let enrolling = signer.first_enrollment_origin().map_err(signer_error)?;
    Ok(enrolling.map(str::to_owned))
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

/// The identity's Homeserver through a root session, signed in on first use. Its client ends each
/// request after a time. An ended write may have arrived: the signer writes the same bytes again.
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
                let client = crate::client::get_signer_client()
                    .map_err(|error| TransportError::Other(error.to_string()))?;
                sign_in(&client, &self.keypair).await
            })
            .await
    }

    /// Write or delete the file at `path`, to the end also when nobody waits for it any more, and
    /// only once the earlier writes to it have ended: an approval can end while its write is on the
    /// way ([`while_approved`]), and if that landed after a later one, it would undo it.
    async fn write<W>(
        &self,
        path: String,
        write: impl FnOnce(PubkySession) -> W,
    ) -> Result<(), TransportError>
    where
        W: std::future::Future<Output = Result<(), TransportError>> + Send + 'static,
    {
        let write = write(self.session().await?.clone());
        let turn = turn(self.keypair.public_key().z32(), path);
        let turn = turn.lock_owned().await;
        let written = tokio::spawn(async move {
            let _turn = turn;
            write.await
        });
        let written = written.await;
        written.map_err(|error| TransportError::Other(error.to_string()))?
    }
}

/// The turn to do `work` for `identity`, one for all calls of this process.
fn turn(identity: String, work: String) -> Arc<tokio::sync::Mutex<()>> {
    type Turns = HashMap<(String, String), Weak<tokio::sync::Mutex<()>>>;
    static TURNS: LazyLock<std::sync::Mutex<Turns>> = LazyLock::new(Default::default);
    let mut turns = TURNS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    turns.retain(|_, turn| turn.strong_count() > 0);
    let kept = turns.entry((identity, work)).or_default();
    kept.upgrade().unwrap_or_else(|| {
        let turn = Arc::default();
        *kept = Arc::downgrade(&turn);
        turn
    })
}

async fn sign_in(client: &Pubky, keypair: &Keypair) -> Result<PubkySession, TransportError> {
    let client_id = ClientId::new(SIGNER_CLIENT_ID)
        .map_err(|error| TransportError::Other(error.to_string()))?;
    client
        .signer(keypair.clone())
        .signin(client_id)
        .await
        .map_err(transport_error)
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
        Box::pin(self.write(path.clone(), async move |session| {
            let put = session.storage().put(path, bytes).await;
            put.map(|_| ()).map_err(transport_error)
        }))
    }

    fn delete(&self, path: &str) -> BoxFuture<'_, Result<(), TransportError>> {
        let path = path.to_owned();
        Box::pin(self.write(path.clone(), async move |session| {
            match session.storage().delete(path).await {
                Ok(_) => Ok(()),
                Err(error) if is_missing(&error) => Ok(()),
                Err(error) => Err(transport_error(error)),
            }
        }))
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

/// Keep the original row for conditional removal after revocation.
type KeptApp = ([u8; 32], [u8; 16], Pending);

/// The kept approvals for the app `client_id`, also by its [`unnamed_app`], and under any client ID
/// those for `app_ids`.
fn kept_for_app(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    app_ids: &[[u8; 16]],
) -> Result<Vec<KeptApp>, PubkyCoreError> {
    Ok(pending(store, identity)?
        .into_iter()
        .filter_map(|(hash, kept)| {
            let kept = kept?;
            let request = EnrollmentRequest::read(&kept.url).ok()?;
            let app_id = request.app_request.body().app_id;
            let is_its = request.auth.client_id == client_id || unnamed_app(&app_id) == client_id;
            (is_its || app_ids.contains(&app_id)).then_some((hash, app_id, kept))
        })
        .collect())
}

/// Finish a revocation with nothing signed for it, in one write under the lock: drop every
/// approval kept for the app and never approve its App ID, forget the App IDs in `forget`, and
/// clear the revocation once no App ID of the app is left. `None` acts only when none is
/// recorded: the signer revokes the others.
///
/// Approvals are kept only after reading under this lock that the app isn't being revoked, so
/// every one kept now came before the revocation. One that finished meanwhile (a resume
/// cleared the revocation, and a fresh approval kept itself and recorded its App ID) leaves
/// nothing to do here.
fn finish_unsigned_revocation(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    forget: Option<&[[u8; 16]]>,
) -> Result<(), PubkyCoreError> {
    let _kept = kept_lock();
    if !revoking(store, identity, client_id)? {
        return Ok(());
    }
    let recorded = enrolled_apps(store, identity, client_id)?;
    let left: Vec<[u8; 16]> = match forget {
        Some(forget) => recorded
            .iter()
            .filter(|app_id| !forget.contains(app_id))
            .copied()
            .collect(),
        None if recorded.is_empty() => Vec::new(),
        None => return Ok(()),
    };
    let mut batch = WriteBatch::new();
    // Also those of the same app under another client ID: its App ID is never approved again.
    let own = kept_for_app(store, identity, client_id, &[])?;
    let mut app_ids: Vec<[u8; 16]> = own.iter().map(|(_, app_id, _)| *app_id).collect();
    app_ids.extend_from_slice(forget.unwrap_or_default());
    for (hash, app_id, _) in kept_for_app(store, identity, client_id, &app_ids)? {
        batch
            .delete(&pending_ns(identity), hash.to_vec())
            .and_then(|batch| batch.put(&revoked_ns(identity), app_id.to_vec(), vec![1]))
            .map_err(|error| validation(format!("pending approval: {error}")))?;
    }
    let key = client_id.as_bytes().to_vec();
    if left.is_empty() {
        batch
            .delete(&apps_ns(identity), key.clone())
            .and_then(|batch| batch.delete(&revoking_ns(identity), key))
            .map_err(|error| validation(format!("revocation: {error}")))?;
    } else if left.len() != recorded.len() {
        batch
            .put(&apps_ns(identity), key, left.concat())
            .map_err(|error| validation(format!("enrolled app: {error}")))?;
    }
    store.commit(batch).map_err(store_error)
}

/// Drop the kept approvals of the app `client_id` the user revoked, and never approve their
/// App IDs again. A renewal under another client's ID may have kept one for an App ID in
/// `revoked`: that one goes too, whether or not its grant arrived.
fn drop_kept_for_app(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    revoked: &[[u8; 16]],
    pieces: &mut Abandoned,
) -> Result<(), PubkyCoreError> {
    let kept = kept_for_app(store, identity, client_id, revoked)?;
    let apps: Vec<[u8; 16]> = kept.iter().map(|(_, app_id, _)| *app_id).collect();
    mark_revoked(store, identity, &apps)?;
    for (hash, _, read) in kept {
        retire_pending(store, identity, &hash, Some(&read), pieces)?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum GrantDelivery {
    Unsent,
    /// The SDK may have posted the grant, but we have no confirmation.
    Unconfirmed,
    Sent,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct SavedClaim {
    body: String,
    caps: String,
}

/// A confirmed approval kept until the app has it (signer host guide 3.2).
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Pending {
    /// When the user confirmed it, Unix seconds.
    saved_at: u64,
    /// Higher than that of each approval confirmed before it, also when the clock was set back in
    /// between. 0 for one kept by an earlier version.
    #[serde(default)]
    order: u64,
    /// The auth URL carrying the request.
    url: String,
    /// The review the user confirmed, once the signer made it; applied before signing on
    /// resume, so a changed review or a renewal nobody confirmed is refused.
    consent: Option<ApprovalConsent>,
    grant: GrantDelivery,
    /// Exact encrypted bytes for retrying an interrupted companion upload.
    sealed_claim: Option<SavedClaim>,
    /// Earliest retry of a busy relay, in Unix seconds.
    retry_at: Option<u64>,
    /// The review the user confirmed showed a renewal of this App ID.
    #[serde(default)]
    renews_shown: bool,
    /// The Dispatch the review the user confirmed showed.
    #[serde(default)]
    origin_shown: Option<String>,
    /// The certificate the renewal the user confirmed replaces, hex.
    #[serde(default)]
    renews_certificate_shown: Option<String>,
    /// It replaced an approval whose grant was sent, and isn't signed yet ([`held_claim`]).
    #[serde(default)]
    replaces_sent: bool,
}

impl Pending {
    fn confirmed(url: &str) -> Self {
        Self {
            saved_at: unix_now(),
            order: 0,
            url: url.to_owned(),
            consent: None,
            grant: GrantDelivery::Unsent,
            sealed_claim: None,
            retry_at: None,
            renews_shown: false,
            origin_shown: None,
            renews_certificate_shown: None,
            replaces_sent: false,
        }
    }

    /// Whether its link reaches the app where `request`, the same request, does: by the same
    /// inbox, whose channels are the same with and without its last `/`. The rest that counts is
    /// signed in the request. A return address may differ.
    fn has_relay_of(&self, request: &EnrollmentRequest) -> bool {
        let inbox = |relay: &Url| {
            let mut inbox = relay.clone();
            inbox.set_path(relay.path().trim_end_matches('/'));
            inbox
        };
        EnrollmentRequest::parse(&self.url)
            .is_ok_and(|kept| inbox(&kept.relay) == inbox(&request.relay))
    }

    /// Its place among those that the user confirmed.
    fn place(&self) -> (u64, u64) {
        (self.order, self.saved_at)
    }

    fn has_approval(&self) -> bool {
        self.consent.is_some() || self.sealed_claim.is_some()
    }

    /// Whether it stays when the user confirms the same request again at `now`.
    fn stands(&self, now: u64) -> bool {
        match self.grant {
            GrantDelivery::Unconfirmed => true,
            // One dated ahead stays too: the clock was set back since, and without it the request
            // would get a second grant.
            GrantDelivery::Sent => now.saturating_sub(self.saved_at) < PENDING_TTL_SECS,
            GrantDelivery::Unsent => self.has_approval() && self.is_live(now),
        }
    }

    fn retire_claim(
        &self,
        store: &Arc<SqliteStore>,
        identity: &str,
        request: &EnrollmentRequest,
        pieces: &mut Abandoned,
    ) -> Result<(), PubkyCoreError> {
        if self.grant == GrantDelivery::Unsent {
            retire_pending(store, identity, &request.hash, Some(self), pieces)?;
        }
        Ok(())
    }

    // Only after this row has been removed or replaced. Use its original
    // destination, even if the user just confirmed a different link.
    fn abandoned_upload(
        &self,
        identity: &str,
        hash: &[u8; 32],
    ) -> Option<(EnrollmentRequest, Vec<u8>)> {
        if self.grant != GrantDelivery::Unsent {
            return None;
        }
        let saved = self.sealed_claim.as_ref()?;
        let request = EnrollmentRequest::parse(&self.url).ok()?;
        if request.hash != *hash || request.check_signer(identity).is_err() {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(&saved.body).ok()?;
        Some((request, bytes))
    }

    fn abandoned_pieces(&self, identity: &str, hash: &[u8; 32]) -> Vec<HttpRelayInboxChannel> {
        let Some((request, bytes)) = self.abandoned_upload(identity, hash) else {
            return Vec::new();
        };
        request.piece_channels(&bytes).collect()
    }

    fn defer(&mut self, retry_after_secs: Option<u64>) {
        // Round up from whole seconds and avoid immediate retries even
        // when the relay supplied no delay.
        self.retry_at = Some(
            unix_now()
                .saturating_add(retry_after_secs.unwrap_or(1))
                .saturating_add(1),
        );
    }

    async fn post_claim(
        &mut self,
        store: &Arc<SqliteStore>,
        identity: &str,
        request: &EnrollmentRequest,
        claim: &[u8],
        caps: &str,
        pieces: &mut Abandoned,
    ) -> Result<DeliveryWindow, PubkyCoreError> {
        // Signing may have finished after the confirmation expired.
        self.consent_left(unix_time()).map_err(pending_error)?;
        if self.retry_at.is_some_and(|at| unix_now() < at) {
            return Err(pending_error(validation(
                "waiting to retry the Dispatch relay",
            )));
        }
        // A delivery that cannot fit will not improve on resume. Keep the
        // published App ID so the user can still revoke it.
        if let Err(error) = check_capacity(claim.len().saturating_add(SEAL_OVERHEAD)) {
            self.retire_claim(store, identity, request, pieces)
                .map_err(pending_error)?;
            return Err(too_large(error));
        }
        let Some(sealed) = self
            .prepare_claim(store, identity, request, claim, caps)
            .map_err(pending_error)?
        else {
            self.retire_claim(store, identity, request, pieces)?;
            return Err(refused(REFUSED_REQUEST, "the released approval changed"));
        };
        let client = RelayClient::new().map_err(pending_error)?;
        let post = request.post_sealed(&client, &sealed, || self.consent_left(unix_time()));
        match while_approved(store, identity, request, self, post, pieces).await? {
            Ok(window) => Ok(window),
            Err(error @ PubkyCoreError::Server { status: 413, .. }) => {
                // An earlier attempt may have reached every piece.
                self.retire_claim(store, identity, request, pieces)
                    .map_err(pending_error)?;
                Err(too_large(error))
            }
            Err(
                error @ PubkyCoreError::Server {
                    status: 429 | 503,
                    retry_after_secs,
                    ..
                },
            ) => {
                let mut deferred = self.clone();
                deferred.defer(retry_after_secs);
                update_pending_as_read(store, identity, &request.hash, Some(self), Some(&deferred))
                    .map_err(pending_error)?;
                Err(pending_error(error))
            }
            Err(error) => Err(pending_error(error)),
        }
    }

    // The piece channels depend on the nonce. Reuse the saved ciphertext only
    // when it opens to this exact approval under this request's secret.
    fn prepare_claim(
        &mut self,
        store: &Arc<SqliteStore>,
        identity: &str,
        request: &EnrollmentRequest,
        claim: &[u8],
        caps: &str,
    ) -> Result<Option<Vec<u8>>, PubkyCoreError> {
        let secret = &request.auth.secret;
        if let Some(saved) = &self.sealed_claim {
            let bytes = URL_SAFE_NO_PAD
                .decode(&saved.body)
                .map_err(|_| validation("invalid stored Dispatch approval"))?;
            return Ok((saved.caps == caps && request.open_body(&bytes)? == claim).then_some(bytes));
        }
        let bytes = seal_claim(claim, secret)?;
        let read = self.clone();
        // Consent can predate this link. Save the first upload's destination
        // with its body without extending the original confirmation.
        self.url.clone_from(&request.url);
        self.sealed_claim = Some(SavedClaim {
            body: URL_SAFE_NO_PAD.encode(&bytes),
            caps: caps.to_owned(),
        });
        let _kept = kept_lock();
        stop_revoked(store, identity, request)?;
        put_pending_as_read(store, identity, &request.hash, &read, self)?;
        Ok(Some(bytes))
    }

    // saved_at is in whole seconds. Do not round down the current time
    // when deciding whether a full five seconds remain.
    fn consent_left(&self, now: Duration) -> Result<Duration, PubkyCoreError> {
        if !self.is_live(now.as_secs()) {
            return Err(validation("the confirmed Dispatch approval expired"));
        }
        Ok(Duration::from_secs(self.saved_at.saturating_add(PENDING_TTL_SECS)).saturating_sub(now))
    }

    /// Whether the app is still waiting for it at `now`.
    /// Its age is read off the device clock: one confirmed on a slow clock expires once the clock
    /// is corrected, and the user confirms again. Crediting the gap could revive an approval
    /// saved on a right clock, which the signer can't tell apart. One dated more than a minute
    /// ahead was saved on a fast clock since corrected: expired too.
    fn is_live(&self, now: u64) -> bool {
        self.saved_at <= now + 60 && now.saturating_sub(self.saved_at) < PENDING_TTL_SECS
    }
}

fn kept_lock() -> std::sync::MutexGuard<'static, ()> {
    KEPT.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn save_pending(
    store: &Arc<SqliteStore>,
    identity: &str,
    hash: &[u8; 32],
    kept: &Pending,
) -> Result<(), PubkyCoreError> {
    let _kept = kept_lock();
    put_pending(store, identity, hash, kept)
}

/// Keep what the user just confirmed, for a caller holding [`kept_lock`]. One kept with saved
/// consent goes on from where it stopped, within its hour: confirming it again doesn't extend
/// that, so neither an old relay nor a consent that no longer applies is retried longer. What the
/// user saw now is noted with it, in case nothing was signed with that consent. One
/// whose grant was sent answers the same request for its hour. Past its hour, what the user
/// confirms now replaces it. Always keep a grant that may have gone out.
fn keep_confirmed(
    store: &Arc<SqliteStore>,
    identity: &str,
    hash: &[u8; 32],
    mut confirmed: Pending,
) -> Result<Option<Pending>, PubkyCoreError> {
    match kept_approval(store, identity, hash)? {
        Some(earlier) if earlier.stands(confirmed.saved_at) => {
            let shown = Pending {
                renews_shown: confirmed.renews_shown,
                renews_certificate_shown: confirmed.renews_certificate_shown,
                origin_shown: confirmed.origin_shown,
                ..earlier.clone()
            };
            if earlier.grant == GrantDelivery::Unsent
                && earlier.sealed_claim.is_none()
                && !same_approval(Some(&earlier), Some(&shown))
            {
                put_pending(store, identity, hash, &shown)?;
            }
            Ok(None)
        }
        replaced => {
            let kept = pending(store, identity)?.into_iter();
            let orders = kept.filter_map(|(_, kept)| Some(kept?.order));
            confirmed.order = orders.max().unwrap_or_default() + 1;
            confirmed.replaces_sent = replaced.as_ref().is_some_and(|earlier| {
                earlier.replaces_sent || earlier.grant == GrantDelivery::Sent
            });
            put_pending(store, identity, hash, &confirmed)?;
            Ok(replaced)
        }
    }
}

/// [`save_pending`] for a caller holding [`kept_lock`].
fn put_pending(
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

/// [`put_pending`] for an attempt that read the approval as `read`: a fresh confirmation of the
/// same request since then stays, and the next attempt goes on from it. One that is gone was
/// revoked, which the caller checks.
fn put_pending_as_read(
    store: &Arc<SqliteStore>,
    identity: &str,
    hash: &[u8; 32],
    read: &Pending,
    kept: &Pending,
) -> Result<(), PubkyCoreError> {
    let now = kept_approval(store, identity, hash)?;
    if now.is_some() && !same_approval(now.as_ref(), Some(read)) {
        return Err(validation(
            "the user confirmed this request again meanwhile",
        ));
    }
    put_pending(store, identity, hash, kept)
}

fn same_approval(one: Option<&Pending>, other: Option<&Pending>) -> bool {
    let bytes = |kept: Option<&Pending>| kept.and_then(|kept| serde_json::to_vec(kept).ok());
    bytes(one) == bytes(other)
}

fn drop_pending(
    store: &Arc<SqliteStore>,
    identity: &str,
    hash: &[u8; 32],
) -> Result<(), PubkyCoreError> {
    let _kept = kept_lock();
    let mut batch = WriteBatch::new();
    batch
        .delete(&pending_ns(identity), hash.to_vec())
        .map_err(|error| validation(format!("pending approval: {error}")))?;
    store.commit(batch).map_err(store_error)
}

// Stop all retries durably before the first DELETE. Never hold the
// pending-store lock over network calls or delete on a stale read.
fn retire_pending(
    store: &Arc<SqliteStore>,
    identity: &str,
    hash: &[u8; 32],
    read: Option<&Pending>,
    pieces: &mut Abandoned,
) -> Result<bool, PubkyCoreError> {
    if !drop_pending_as_read(store, identity, hash, read)? {
        return Ok(false);
    }
    if let Some(kept) = read {
        pieces.push(kept.abandoned_pieces(identity, hash));
    }
    Ok(true)
}

/// Drop a kept approval only if it is still the one read as `read`: a fresh confirmation of the
/// same request since then stays.
fn drop_pending_as_read(
    store: &Arc<SqliteStore>,
    identity: &str,
    hash: &[u8; 32],
    read: Option<&Pending>,
) -> Result<bool, PubkyCoreError> {
    update_pending_as_read(store, identity, hash, read, None)
}

fn update_pending_as_read(
    store: &Arc<SqliteStore>,
    identity: &str,
    hash: &[u8; 32],
    read: Option<&Pending>,
    replacement: Option<&Pending>,
) -> Result<bool, PubkyCoreError> {
    let _kept = kept_lock();
    let now = kept_approval(store, identity, hash)?;
    if !same_approval(now.as_ref(), read) {
        return Ok(false);
    }
    if let Some(kept) = replacement {
        put_pending(store, identity, hash, kept)?;
        return Ok(true);
    }
    let mut batch = WriteBatch::new();
    batch
        .delete(&pending_ns(identity), hash.to_vec())
        .map_err(|error| validation(format!("pending approval: {error}")))?;
    store.commit(batch).map_err(store_error)?;
    Ok(true)
}

/// A kept approval's request hash, and the approval; `None` when it doesn't read.
type KeptApproval = ([u8; 32], Option<Pending>);

/// The kept approvals; one that doesn't read is to be dropped.
fn pending(store: &Arc<SqliteStore>, identity: &str) -> Result<Vec<KeptApproval>, PubkyCoreError> {
    let mut kept = Vec::new();
    for (key, value) in scan_all(store, &pending_ns(identity))? {
        if let Ok(hash) = <[u8; 32]>::try_from(key) {
            kept.push((hash, serde_json::from_slice(&value).ok()));
        }
    }
    Ok(kept)
}

/// The kept approval for one request, if any.
fn kept_approval(
    store: &Arc<SqliteStore>,
    identity: &str,
    hash: &[u8; 32],
) -> Result<Option<Pending>, PubkyCoreError> {
    Ok(store
        .get(&pending_ns(identity), hash)
        .map_err(store_error)?
        .and_then(|value| serde_json::from_slice(&value).ok()))
}

/// A store entry: its key and value.
type Entry = (Vec<u8>, Vec<u8>);

/// Every entry in a namespace, read a page at a time.
fn scan_all(store: &Arc<SqliteStore>, ns: &str) -> Result<Vec<Entry>, PubkyCoreError> {
    const PAGE: u32 = 64;
    let mut out: Vec<Entry> = Vec::new();
    loop {
        let after = out.last().map(|(key, _)| key.clone());
        let page = store
            .scan(ns, &[], after.as_deref(), PAGE)
            .map_err(store_error)?;
        let full = page.len() >= PAGE as usize;
        out.extend(page);
        if !full {
            return Ok(out);
        }
    }
}

fn revoking(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
) -> Result<bool, PubkyCoreError> {
    Ok(store
        .get(&revoking_ns(identity), client_id.as_bytes())
        .map_err(store_error)?
        .is_some())
}

fn revoking_apps(store: &Arc<SqliteStore>, identity: &str) -> Result<Vec<String>, PubkyCoreError> {
    Ok(scan_all(store, &revoking_ns(identity))?
        .into_iter()
        .filter_map(|(key, _)| String::from_utf8(key).ok())
        .collect())
}

fn set_revoking(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    on: bool,
) -> Result<(), PubkyCoreError> {
    let _kept = kept_lock();
    put_revoking(store, identity, client_id, on)
}

/// [`set_revoking`] for a caller holding [`kept_lock`].
fn put_revoking(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    on: bool,
) -> Result<(), PubkyCoreError> {
    let mut batch = WriteBatch::new();
    let key = client_id.as_bytes().to_vec();
    if on {
        batch.put(&revoking_ns(identity), key, vec![1])
    } else {
        batch.delete(&revoking_ns(identity), key)
    }
    .map_err(|error| validation(format!("revocation: {error}")))?;
    store.commit(batch).map_err(store_error)
}

/// Stop an approval of an app the user is revoking or revoked: drop it, and tell the app to ask
/// again.
fn stop_if_revoking(
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
    pieces: &mut Abandoned,
) -> Result<(), PubkyCoreError> {
    match stop_revoked(store, identity, request) {
        Ok(()) => return Ok(()),
        Err(error) if !is_refusal(&error) => return Err(error),
        Err(_) => {}
    }
    // Recorded with the revocation, which may finish later and find nothing kept for it.
    mark_revoked(store, identity, &[request.app_request.body().app_id])?;
    let read = kept_approval(store, identity, &request.hash)?;
    retire_pending(store, identity, &request.hash, read.as_ref(), pieces)?;
    Err(refused(
        REFUSED_REQUEST,
        "the user revoked this app while it was being approved",
    ))
}

/// Refuse a request of an app the user is revoking, or for an App ID they revoked.
fn stop_revoked(
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
) -> Result<(), PubkyCoreError> {
    if revoking(store, identity, &request.auth.client_id)? {
        return Err(refused(
            REFUSED_REQUEST,
            "the user is revoking this app: ask the app again once that went through",
        ));
    }
    if revoked(store, identity, &request.app_request.body().app_id)? {
        return Err(refused(
            REFUSED_REQUEST,
            "the user revoked this App ID: the app enrolls again with new keys",
        ));
    }
    Ok(())
}

fn revoked(
    store: &Arc<SqliteStore>,
    identity: &str,
    app_id: &[u8; 16],
) -> Result<bool, PubkyCoreError> {
    Ok(store
        .get(&revoked_ns(identity), app_id)
        .map_err(store_error)?
        .is_some())
}

fn mark_revoked(
    store: &Arc<SqliteStore>,
    identity: &str,
    app_ids: &[[u8; 16]],
) -> Result<(), PubkyCoreError> {
    if app_ids.is_empty() {
        return Ok(());
    }
    let mut batch = WriteBatch::new();
    add_revoked(&mut batch, identity, app_ids)?;
    store.commit(batch).map_err(store_error)
}

fn add_revoked(
    batch: &mut WriteBatch,
    identity: &str,
    app_ids: &[[u8; 16]],
) -> Result<(), PubkyCoreError> {
    for app_id in app_ids {
        batch
            .put(&revoked_ns(identity), app_id.to_vec(), vec![1])
            .map_err(|error| validation(format!("revoked app: {error}")))?;
    }
    Ok(())
}

fn revoked_ns(identity: &str) -> String {
    format!("{REVOKED_NS}{identity}")
}

fn revoking_ns(identity: &str) -> String {
    format!("{REVOKING_NS}{identity}")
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

fn note_first_setup(
    store: &Arc<SqliteStore>,
    identity: &str,
    begun: bool,
) -> Result<(), PubkyCoreError> {
    let (mut batch, key) = (WriteBatch::new(), identity.as_bytes().to_vec());
    match begun {
        true => batch.put(FIRST_SETUP_NS, key, vec![1]),
        false => batch.delete(FIRST_SETUP_NS, key),
    }
    .map_err(|error| validation(format!("first setup: {error}")))?;
    store.commit(batch).map_err(store_error)
}

fn unix_time() -> Duration {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    #[cfg(test)]
    let since = since.map(|since| since + tests::ahead());
    since.unwrap_or_default()
}

fn unix_now() -> u64 {
    unix_time().as_secs()
}

fn save_origin(
    store: &Arc<SqliteStore>,
    identity: &str,
    signer: &Signer,
    requested: Option<&str>,
) -> Result<(), PubkyCoreError> {
    let origin = match stored_origin(signer) {
        Ok(origin) => origin.or_else(|| requested.map(str::to_owned)),
        // Nothing is written over an origin that can't be read. Only a requested one waits for it,
        // and a refusal is left to the signer, where what is kept for it is dropped.
        Err(error) if requested.is_some() && !is_refusal(&error) => return Err(error),
        Err(_) => None,
    };
    let Some(origin) = origin else {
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

/// Keep the certificate the signer's newest version lists for each App ID ([`LISTED_NS`]).
fn note_listed(
    store: &Arc<SqliteStore>,
    identity: &str,
    signer: &Signer,
) -> Result<(), PubkyCoreError> {
    let listed: Vec<([u8; 16], [u8; 32])> = signer
        .apps()
        .map_err(signer_error)?
        .into_iter()
        .filter_map(|app| app.listed_cert.map(|cert| (app.app_id, cert)))
        .collect();
    put_listed(store, identity, &listed)
}

fn put_listed(
    store: &Arc<SqliteStore>,
    identity: &str,
    listed: &[([u8; 16], [u8; 32])],
) -> Result<(), PubkyCoreError> {
    let value: Vec<u8> = listed
        .iter()
        .flat_map(|(app_id, cert)| app_id.iter().chain(cert).copied())
        .collect();
    let mut batch = WriteBatch::new();
    batch
        .put(LISTED_NS, identity.as_bytes().to_vec(), value)
        .map_err(|error| validation(format!("listed certificates: {error}")))?;
    store.commit(batch).map_err(store_error)
}

/// The certificate last noted as listed for `app_id`.
fn noted_listed(
    store: &Arc<SqliteStore>,
    identity: &str,
    app_id: &[u8; 16],
) -> Result<Option<[u8; 32]>, PubkyCoreError> {
    Ok(store
        .get(LISTED_NS, identity.as_bytes())
        .map_err(store_error)?
        .unwrap_or_default()
        .as_chunks::<48>()
        .0
        .iter()
        .find(|entry| entry[..16] == app_id[..])
        .and_then(|entry| entry[16..].try_into().ok()))
}

/// Whether the user confirmed renewing the certificate the signer lists for `app_id` now: one
/// that replaced it since the review, an automatic renewal included, needs a fresh review
/// (signer host guide 3.2).
fn renewal_shown(
    signer: &Signer,
    kept: &Pending,
    app_id: [u8; 16],
) -> Result<bool, PubkyCoreError> {
    let listed = signer
        .apps()
        .map_err(signer_error)?
        .into_iter()
        .find(|app| app.app_id == app_id)
        .and_then(|app| app.listed_cert);
    Ok(shown_renewal_of(kept, listed))
}

/// Whether both consents are to the same terms, whatever certificate each of them renews.
fn same_terms(one: &ApprovalConsent, other: &ApprovalConsent) -> bool {
    let terms = |consent: &ApprovalConsent| {
        let mut terms = serde_json::to_value(consent).ok()?;
        for renewal in ["renews", "listed_cert"] {
            terms.as_object_mut()?.remove(renewal)?;
        }
        Some(terms)
    };
    terms(one).is_some() && terms(one) == terms(other)
}

/// Whether the user confirmed renewing `listed`, the certificate listed now.
fn shown_renewal_of(kept: &Pending, listed: Option<[u8; 32]>) -> bool {
    kept.renews_shown
        && listed.is_some()
        && listed.map(hex::encode) == kept.renews_certificate_shown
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

/// The client IDs recorded for one App ID.
fn clients_of(
    store: &Arc<SqliteStore>,
    identity: &str,
    app_id: &[u8; 16],
) -> Result<Vec<String>, PubkyCoreError> {
    Ok(scan_all(store, &apps_ns(identity))?
        .into_iter()
        .filter(|(_, app_ids)| app_ids.as_chunks::<16>().0.contains(app_id))
        .filter_map(|(client_id, _)| String::from_utf8(client_id).ok())
        .collect())
}

/// Record the App ID of a signed approval before it goes out, or of an app that a restore found.
fn remember_app(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    app_id: [u8; 16],
) -> Result<(), PubkyCoreError> {
    // Under the lock, so a revocation that found no signer never writes over it.
    let _kept = kept_lock();
    put_app(store, identity, client_id, app_id)
}

/// [`remember_app`] for a caller holding [`kept_lock`].
fn put_app(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    app_id: [u8; 16],
) -> Result<(), PubkyCoreError> {
    let mut batch = WriteBatch::new();
    add_apps(&mut batch, store, identity, client_id, &[app_id])?;
    // Its client is known now. Only a queued revocation still finds the app by its App ID.
    let unnamed = unnamed_app(&app_id);
    if client_id != unnamed && !revoking(store, identity, &unnamed)? {
        take_app(&mut batch, store, identity, &unnamed, &app_id)?;
    }
    store.commit(batch).map_err(store_error)
}

/// Add to `batch` that `app_ids` are enrolled for `client_id`, by an approval that was signed.
fn add_apps(
    batch: &mut WriteBatch,
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    app_ids: &[[u8; 16]],
) -> Result<(), PubkyCoreError> {
    let failed = |error| validation(format!("enrolled app: {error}"));
    let mut apps = enrolled_apps(store, identity, client_id)?;
    for app_id in app_ids {
        if !apps.contains(app_id) {
            apps.push(*app_id);
        }
        let key = unsigned_key(client_id, app_id);
        batch.delete(&unsigned_ns(identity), key).map_err(failed)?;
    }
    if !app_ids.is_empty() {
        let client = client_id.as_bytes().to_vec();
        batch
            .put(&apps_ns(identity), client, apps.concat())
            .map_err(failed)?;
    }
    Ok(())
}

/// Record the App ID an approval is about to sign, unless the user is revoking the app or
/// revoked that App ID: checked and written under the lock, so a revocation that finishes
/// without a signer never misses it.
fn remember_app_to_sign(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    app_id: [u8; 16],
) -> Result<(), PubkyCoreError> {
    let _kept = kept_lock();
    if revoking(store, identity, client_id)? || revoked(store, identity, &app_id)? {
        return Err(refused(
            REFUSED_REQUEST,
            "the user revoked this app while it was being approved",
        ));
    }
    let mut apps = enrolled_apps(store, identity, client_id)?;
    if apps.contains(&app_id) {
        return Ok(());
    }
    apps.push(app_id);
    let (key, client) = (unsigned_key(client_id, &app_id), client_id.as_bytes());
    let mut batch = WriteBatch::new();
    batch
        .put(&unsigned_ns(identity), key, vec![1])
        .and_then(|batch| batch.put(&apps_ns(identity), client.to_vec(), apps.concat()))
        .map_err(|error| validation(format!("enrolled app: {error}")))?;
    store.commit(batch).map_err(store_error)
}

/// Whether the App ID `app_id` recorded for `client_id` is one that an approval was signed for,
/// not only noted before signing.
fn was_signed(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    app_id: &[u8; 16],
) -> Result<bool, PubkyCoreError> {
    let noted = store.get(&unsigned_ns(identity), &unsigned_key(client_id, app_id));
    Ok(noted.map_err(store_error)?.is_none())
}

/// Record the App IDs of the kept approvals the signer signed: a call that stopped before the
/// version was published left them noted only.
fn note_signed(
    signer: &Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
) -> Result<(), PubkyCoreError> {
    for (hash, kept) in pending(store, identity)? {
        let request = kept.map(|kept| EnrollmentRequest::read(&kept.url));
        let (Some(Ok(request)), Some(approved)) =
            (request, signer.approved(&hash).map_err(signer_error)?)
        else {
            continue;
        };
        remember_app(store, identity, &request.auth.client_id, approved.app_id)?;
    }
    Ok(())
}

/// Drop a kept approval that won't be signed, as the caller read it as `kept`.
fn drop_unsigned(
    signer: &Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
    kept: &Pending,
) -> Result<(), PubkyCoreError> {
    drop_pending_as_read(store, identity, &request.hash, Some(kept)).map_err(pending_error)?;
    forget_unsigned(signer, store, identity, request)
}

/// [`forget_unsigned`] for a dropped approval as it was kept.
fn forget_dropped(
    signer: &Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    dropped: Option<&Pending>,
) -> Result<(), PubkyCoreError> {
    match dropped.map(|kept| EnrollmentRequest::read(&kept.url)) {
        Some(Ok(request)) => forget_unsigned(signer, store, identity, &request),
        _ => Ok(()),
    }
}

/// After an approval of `request` was dropped unsigned: forget the App ID recorded for its client
/// ID, so neither a review nor a revocation reads it as enrolled. It stays once an approval of
/// that client ID was signed, and as the only record of an app the signer lists or holds the claim
/// of: that one was. A revocation of the client ID finds its app by it, and forgets it then.
fn forget_unsigned(
    signer: &Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
    request: &EnrollmentRequest,
) -> Result<(), PubkyCoreError> {
    let client_id = &request.auth.client_id;
    let app_id = request.app_request.body().app_id;
    let signed = signer.holds_claim(&request.hash).map_err(signer_error)?
        || signer
            .apps()
            .map_err(signer_error)?
            .iter()
            .any(|app| app.app_id == app_id && app.listed_cert.is_some());
    // From the reads to the write, so that no revocation is saved in between.
    let _kept = kept_lock();
    if revoking(store, identity, client_id)? {
        return Ok(());
    }
    if signed {
        if was_signed(store, identity, client_id, &app_id)? {
            return Ok(());
        }
        if clients_of(store, identity, &app_id)? == [client_id.as_str()] {
            return put_app(store, identity, client_id, app_id);
        }
    }
    drop_app(store, identity, client_id, app_id)
}

/// Forget the apps that the signer's newest version lists no more, once it is published: they left by
/// themselves, or another install revoked them.
fn forget_gone(
    signer: &Signer,
    store: &Arc<SqliteStore>,
    identity: &str,
) -> Result<(), PubkyCoreError> {
    let apps = signer.apps().map_err(signer_error)?;
    let _kept = kept_lock();
    let revoking = revoking_apps(store, identity)?;
    for (client_id, app_ids) in scan_all(store, &apps_ns(identity))? {
        let client_id = String::from_utf8_lossy(&client_id);
        // A revocation that waits needs its App IDs, and forgets them itself.
        if revoking.iter().any(|revoked| *revoked == client_id) {
            continue;
        }
        for app_id in app_ids.as_chunks::<16>().0 {
            let mut listed = apps.iter().filter(|app| app.listed_cert.is_some());
            // An approval notes its app before it is signed.
            if !listed.any(|app| app.app_id == *app_id)
                && was_signed(store, identity, &client_id, app_id)?
            {
                drop_app(store, identity, &client_id, *app_id)?;
            }
        }
    }
    Ok(())
}

/// Forget the app `client_id`, and the App IDs revoked with it under every other client of the
/// identity, in one write.
fn forget_revoked_apps(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    app_ids: &[[u8; 16]],
) -> Result<(), PubkyCoreError> {
    let _kept = kept_lock();
    let ns = apps_ns(identity);
    let mut batch = WriteBatch::new();
    for (key, _) in scan_all(store, &unsigned_ns(identity))? {
        let (app_id, client) = key.split_at(16.min(key.len()));
        if client == client_id.as_bytes() || app_ids.iter().any(|revoked| revoked == app_id) {
            batch
                .delete(&unsigned_ns(identity), key)
                .map_err(|error| validation(format!("enrolled app: {error}")))?;
        }
    }
    for (client, value) in scan_all(store, &ns)? {
        let kept: Vec<[u8; 16]> = value
            .as_chunks::<16>()
            .0
            .iter()
            .filter(|app_id| !app_ids.contains(app_id))
            .copied()
            .collect();
        let write = if client == client_id.as_bytes() || kept.is_empty() {
            batch.delete(&ns, client)
        } else if kept.len() * 16 != value.len() {
            batch.put(&ns, client, kept.concat())
        } else {
            continue;
        };
        write.map_err(|error| validation(format!("enrolled app: {error}")))?;
    }
    store.commit(batch).map_err(store_error)
}

/// Forget one App ID of `client_id`. The caller holds [`kept_lock`].
fn drop_app(
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    app_id: [u8; 16],
) -> Result<(), PubkyCoreError> {
    let mut batch = WriteBatch::new();
    take_app(&mut batch, store, identity, client_id, &app_id)?;
    store.commit(batch).map_err(store_error)
}

/// Add to `batch` that `client_id` no longer has `app_id`.
fn take_app(
    batch: &mut WriteBatch,
    store: &Arc<SqliteStore>,
    identity: &str,
    client_id: &str,
    app_id: &[u8; 16],
) -> Result<(), PubkyCoreError> {
    let mut apps = enrolled_apps(store, identity, client_id)?;
    apps.retain(|kept| kept != app_id);
    let key = client_id.as_bytes().to_vec();
    if apps.is_empty() {
        batch.delete(&apps_ns(identity), key)
    } else {
        batch.put(&apps_ns(identity), key, apps.concat())
    }
    .and_then(|batch| batch.delete(&unsigned_ns(identity), unsigned_key(client_id, app_id)))
    .map_err(|error| validation(format!("enrolled app: {error}")))?;
    Ok(())
}

#[cfg(test)]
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

fn unsigned_ns(identity: &str) -> String {
    format!("{UNSIGNED_NS}{identity}")
}

fn unsigned_key(client_id: &str, app_id: &[u8; 16]) -> Vec<u8> {
    [app_id, client_id.as_bytes()].concat()
}

/// What an app that no client ID is known for is recorded by in place of one.
fn unnamed_app(app_id: &[u8; 16]) -> String {
    format!("{UNNAMED_APP}{}", zbase32_encode(app_id))
}

/// The App IDs of the apps recorded by [`unnamed_app`].
fn unnamed_apps(store: &Arc<SqliteStore>, identity: &str) -> Result<Vec<[u8; 16]>, PubkyCoreError> {
    let mut unnamed = Vec::new();
    for (client_id, app_ids) in scan_all(store, &apps_ns(identity))? {
        let app_ids = app_ids.as_chunks::<16>().0.iter();
        unnamed.extend(app_ids.filter(|app_id| unnamed_app(app_id).as_bytes() == client_id));
    }
    Ok(unnamed)
}

/// The app that the host still calls by [`unnamed_app`], when it is recorded under its client ID.
fn renamed_app(
    store: &Arc<SqliteStore>,
    identity: &str,
    name: &str,
) -> Result<Option<[u8; 16]>, PubkyCoreError> {
    let app_id = name.strip_prefix(UNNAMED_APP).map(zbase32_decode);
    let Some(Ok(app_id)) = app_id else {
        return Ok(None);
    };
    let recorded = !clients_of(store, identity, &app_id)?.is_empty();
    Ok(recorded.then_some(app_id))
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
    // may have. Never aborted: dropping a signer call that is running would leave open which of its
    // writes arrived, and the next call could pass them. Limits belong to its single requests.
    TOKIO_RUNTIME
        .block_on(TOKIO_RUNTIME.spawn(work))
        .unwrap_or_else(|error| {
            Err(PubkyCoreError::State {
                details: format!("signer task: {error}"),
            })
        })
}

pub(super) fn validation(details: impl Into<String>) -> PubkyCoreError {
    PubkyCoreError::Validation {
        details: details.into(),
    }
}

/// The start of every refusal's code: the request is dropped for good.
const REFUSED_PREFIX: &str = "dispatch-refused/";

fn is_refusal(error: &PubkyCoreError) -> bool {
    matches!(error, PubkyCoreError::Validation { details } if details.starts_with(REFUSED_PREFIX))
}

fn is_refused_as(error: &PubkyCoreError, code: &str) -> bool {
    matches!(error, PubkyCoreError::Validation { details }
        if details.starts_with(&format!("{REFUSED_PREFIX}{code}: ")))
}

fn refused(code: &str, details: &str) -> PubkyCoreError {
    validation(format!("{REFUSED_PREFIX}{code}: {details}"))
}

fn no_dispatch() -> PubkyCoreError {
    refused(
        REFUSED_NO_DISPATCH,
        "the request names no Dispatch and this identity has none yet",
    )
}

/// The refusal code of what doesn't pass by waiting.
fn refusal_code(error: &SignerError) -> Option<&'static str> {
    Some(match error {
        SignerError::NotNamed { .. } => REFUSED_OTHER_SIGNER,
        SignerError::Refused(Refusal::FirstAccountPresent) => REFUSED_FIRST_ACCOUNT_PRESENT,
        SignerError::Refused(Refusal::FirstEnrollmentHeld) => REFUSED_FIRST_ENROLLMENT_CHANGED,
        SignerError::Store(StoreError::Corrupt) => REFUSED_STORE,
        SignerError::Records(RecordsFault::InvalidHeader)
        | SignerError::Refused(Refusal::WrittenByLaterVersion) => REFUSED_UPDATE,
        SignerError::Dispatch(error) if lost_for_good(error) => REFUSED_ACCOUNT_LOST,
        SignerError::Alarm(Alert::Rollback {
            source: Source::Dispatch,
            ..
        }) => REFUSED_ACCOUNT_LOST,
        SignerError::Records(_)
        | SignerError::StoredData(_)
        | SignerError::Alarm(_)
        | SignerError::Refused(
            Refusal::Erased | Refusal::UnreadableBackup | Refusal::HomeserverCopyUnreadable,
        ) => REFUSED_RESTORE,
        _ => return None,
    })
}

/// A signer error, coded for the host: what waits for the user refuses; a wrong clock and
/// anything else leaves the work kept for [`dispatch_resume`].
fn signer_error(error: SignerError) -> PubkyCoreError {
    if let Some(code) = refusal_code(&error) {
        return refused(code, &format!("signer: {error}"));
    }
    let code = match &error {
        SignerError::Refused(Refusal::ClockOff { .. }) => PENDING_CLOCK,
        _ => PENDING_RETRY,
    };
    let details = match &error {
        SignerError::Dispatch(refused) if refused.is_creation_conflict() => {
            format!("dispatch-pending/{code}: {OTHER_ACCOUNT}: signer: {error}")
        }
        _ => format!("dispatch-pending/{code}: signer: {error}"),
    };
    PubkyCoreError::State { details }
}

/// The relay of the request can't take its approval: the app asks again.
fn too_large(error: PubkyCoreError) -> PubkyCoreError {
    refused(
        REFUSED_REQUEST,
        &format!("the approval is too large: {error}"),
    )
}

/// The signer refused the request itself: the app asks again, unless the code says otherwise.
fn review_error(error: SignerError) -> PubkyCoreError {
    refused(review_code(&error), &format!("signer: {error}"))
}

fn review_code(error: &SignerError) -> &'static str {
    match error {
        SignerError::Refused(Refusal::ScopeTaken { .. }) => REFUSED_LABEL_TAKEN,
        _ => refusal_code(error).unwrap_or(REFUSED_REQUEST),
    }
}

/// A network failure after the approval was kept: [`dispatch_resume`] finishes it.
fn pending_error(error: PubkyCoreError) -> PubkyCoreError {
    // A refusal stays one: nothing is kept for it.
    if is_refusal(&error) {
        return error;
    }
    PubkyCoreError::State {
        details: format!("dispatch-pending/{PENDING_RETRY}: {error}"),
    }
}

/// The details of `error`, which start with its code if it has one.
fn error_details(error: PubkyCoreError) -> String {
    match error {
        PubkyCoreError::Validation { details } | PubkyCoreError::State { details } => details,
        error => error.to_string(),
    }
}

fn store_error(error: StoreError) -> PubkyCoreError {
    match error {
        StoreError::Corrupt => refused(REFUSED_STORE, &error.to_string()),
        _ => PubkyCoreError::State {
            details: format!("signer store: {error}"),
        },
    }
}

fn sdk_error(error: SdkError) -> PubkyCoreError {
    PubkyCoreError::from(error)
}

#[cfg(test)]
mod tests {
    use pubky_dispatch_client::transport::{FirstSend, Request, Response, Transport};

    use super::*;

    mod account_loss;
    mod leave;
    mod relay;
    mod restore;
    mod resume;
    mod take_over;
    mod unreadable;

    thread_local! {
        /// How many seconds the time this library reads is ahead in the test on this thread.
        static AHEAD: Arc<std::sync::atomic::AtomicU64> = Arc::default();
    }

    pub(super) fn ahead() -> Duration {
        Duration::from_secs(AHEAD.with(|ahead| ahead.load(std::sync::atomic::Ordering::SeqCst)))
    }

    /// Ends the hour of every approval kept until then in the test on this thread.
    fn an_hour_passes() -> impl FnOnce() + Send + 'static {
        let ahead = AHEAD.with(Arc::clone);
        move || {
            ahead.fetch_add(PENDING_TTL_SECS, std::sync::atomic::Ordering::SeqCst);
        }
    }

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

    /// The limit of a request to [`stalling_homeserver`]. It covers the TLS handshake, which takes a
    /// while when many tests run at once.
    const LIMIT: Duration = Duration::from_secs(5);

    /// The settings to reach a Homeserver that never answers the first request for a resource, and
    /// the requests a client gave up on it.
    async fn stalling_homeserver(
        identity: &Keypair,
    ) -> (
        pubky::PubkyHttpClientBuilder,
        tokio::sync::mpsc::UnboundedReceiver<String>,
    ) {
        use pubky::pkarr::{dns::rdata::SVCB, Cache, InMemoryCache, SignedPacket};
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        let homeserver = pubky::pkarr::Keypair::random();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut endpoint = SVCB::new(1, ".".try_into().unwrap());
        endpoint.set_port(listener.local_addr().unwrap().port());
        let address = std::net::Ipv4Addr::LOCALHOST.into();
        let server = SignedPacket::builder()
            .https(".".try_into().unwrap(), endpoint, 3600)
            .address(".".try_into().unwrap(), address, 3600)
            .sign(&homeserver)
            .unwrap();
        let name = homeserver.public_key().to_string();
        let alias = SVCB::new(0, name.as_str().try_into().unwrap());
        let identity_key = pubky::pkarr::Keypair::from_secret_key(&identity.secret());
        let user = SignedPacket::builder()
            .https("_pubky".try_into().unwrap(), alias, 3600)
            .sign(&identity_key)
            .unwrap();
        let cache = InMemoryCache::new(std::num::NonZeroUsize::new(2).unwrap());
        cache.put(&homeserver.public_key().into(), &server);
        cache.put(&identity_key.public_key().into(), &user);
        let cache: Arc<dyn Cache> = Arc::new(cache);
        let mut builder = pubky::PubkyHttpClient::builder();
        builder.pkarr(|pkarr| {
            let pkarr = pkarr.no_default_network().bootstrap(&["127.0.0.1:1"]);
            pkarr.cache(cache)
        });

        let session = serde_json::json!({
            "token": "bearer",
            "session": {
                "homeserver": name,
                "pubky": identity.public_key().z32(),
                "client_id": SIGNER_CLIENT_ID,
                "capabilities": ["/:rw"],
                "grant_id": pubky::GrantId::generate(),
                "token_expires_at": unix_now() + 3600,
                "grant_expires_at": unix_now() + 3600,
                "created_at": unix_now(),
            },
        })
        .to_string();
        let tls = homeserver.to_rpk_rustls_server_config();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let (gave_up, given_up) = tokio::sync::mpsc::unbounded_channel();
        let known = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
        tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                let (tls, gave_up) = (tls.clone(), gave_up.clone());
                let (known, session) = (known.clone(), session.clone());
                tokio::spawn(async move {
                    let mut stream = BufReader::new(tls.accept(socket).await.unwrap());
                    let (mut request, mut length) = (String::new(), 0);
                    stream.read_line(&mut request).await.unwrap();
                    let request = request.rsplit_once(' ').unwrap().0;
                    loop {
                        let mut header = String::new();
                        stream.read_line(&mut header).await.unwrap();
                        if let Some(value) =
                            header.to_ascii_lowercase().strip_prefix("content-length: ")
                        {
                            length = value.trim().parse().unwrap();
                        }
                        if header.trim().is_empty() {
                            break;
                        }
                    }
                    stream.read_exact(&mut vec![0; length]).await.unwrap();
                    if known.lock().unwrap().insert(request.to_owned()) {
                        // Nothing more comes, until the client closes the connection.
                        let mut rest = Vec::new();
                        let _ = stream.read_to_end(&mut rest).await;
                        assert!(rest.is_empty());
                        let _ = gave_up.send(request.to_owned());
                        return;
                    }
                    let body = match request {
                        "POST /auth/grant/session" => &session,
                        _ => "stored",
                    };
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    stream.write_all(answer.as_bytes()).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
            }
        });
        (builder, given_up)
    }

    #[tokio::test]
    async fn a_homeserver_that_never_answers_ends_only_that_request() {
        const PATH: &str = "/pub/test/record.json";

        async fn within<T>(call: impl std::future::Future<Output = T>) -> T {
            let ended = tokio::time::timeout(LIMIT * 20, call).await;
            ended.expect("a request without a limit")
        }
        fn open<T>(ended: Result<T, TransportError>) -> bool {
            matches!(ended, Err(TransportError::Other(_)))
        }

        let keypair = Keypair::random();
        let (mut builder, mut given_up) = stalling_homeserver(&keypair).await;
        builder.request_timeout(LIMIT);
        let client = Pubky::with_client(builder.build().unwrap());

        // Every first request ends at the limit, with nothing of it left, and the next one works.
        assert!(open(within(sign_in(&client, &keypair)).await));
        let ended = within(given_up.recv()).await;
        assert_eq!(ended.unwrap(), "POST /auth/grant/session");
        let session = within(sign_in(&client, &keypair)).await.unwrap();
        let home = RootHomeserver {
            keypair,
            session: tokio::sync::OnceCell::new_with(Some(session)),
        };

        // Before its first request the SDK asks which features the server has, and goes on without
        // an answer.
        assert!(open(within(home.get(PATH)).await));
        for request in ["GET /info", &format!("GET {PATH}")] {
            let ended = within(given_up.recv()).await;
            assert_eq!(ended.unwrap(), request);
        }
        let stored = within(home.get(PATH)).await.unwrap();
        assert_eq!(stored.unwrap(), b"stored");

        assert!(open(within(home.put(PATH, vec![1; 100])).await));
        let ended = within(given_up.recv()).await;
        assert_eq!(ended.unwrap(), format!("PUT {PATH}"));
        within(home.put(PATH, vec![2; 100])).await.unwrap();

        assert!(open(within(home.delete(PATH)).await));
        let ended = within(given_up.recv()).await;
        assert_eq!(ended.unwrap(), format!("DELETE {PATH}"));
        within(home.delete(PATH)).await.unwrap();

        // The sign-out when the signer is closed.
        let session = home.session.into_inner().unwrap();
        let (_, session) = within(session.signout()).await.unwrap_err();
        let ended = within(given_up.recv()).await.unwrap();
        assert!(ended.starts_with("DELETE /auth/"), "{ended}");
        assert!(within(session.signout()).await.is_ok());
    }

    #[tokio::test]
    async fn a_write_starts_only_once_the_one_before_it_has_ended() {
        const PATH: &str = "/pub/test/record.json";

        let keypair = Keypair::random();
        let (mut builder, _given_up) = stalling_homeserver(&keypair).await;
        builder.request_timeout(LIMIT);
        let client = Pubky::with_client(builder.build().unwrap());
        // The first requests aren't answered.
        assert!(sign_in(&client, &keypair).await.is_err());
        let session = sign_in(&client, &keypair).await.unwrap();
        let home = RootHomeserver {
            keypair,
            session: tokio::sync::OnceCell::new_with(Some(session)),
        };
        assert!(home.get(PATH).await.is_err());

        for first in [home.put(PATH, vec![1; 100]), home.delete(PATH)] {
            let started = std::time::Instant::now();
            // Nobody waits for it any more, as when the user revokes the app meanwhile.
            assert!(tokio::time::timeout(LIMIT / 2, first).await.is_err());
            home.put(PATH, vec![2; 100]).await.unwrap();
            assert!(started.elapsed() >= LIMIT);
        }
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
        client_link("to.bitkit", scopes)
    }

    fn client_link(client_id: &str, scopes: &[&str]) -> (String, [u8; 32]) {
        let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
        app_link(&keys, client_id, scopes)
    }

    /// The link of an app that has its keys already, as one that connects again has.
    fn app_link(
        keys: &pubky_dispatch_core::keys::AppKeys,
        client_id: &str,
        scopes: &[&str],
    ) -> (String, [u8; 32]) {
        app_link_asking(keys, client_id, scopes, "")
    }

    /// [`app_link`], with `further` after the capability for the app's own record.
    fn app_link_asking(
        keys: &pubky_dispatch_core::keys::AppKeys,
        client_id: &str,
        scopes: &[&str],
        further: &str,
    ) -> (String, [u8; 32]) {
        use pubky_dispatch_client::approval::ApprovalLink;
        use pubky_dispatch_core::records::app_record_path;

        let client = Keypair::random().public_key();
        let secret = [5u8; 32];
        let auth = AuthRequest {
            client_id: client_id.into(),
            client_key: client.to_bytes(),
            caps: format!("{}:rw{further}", app_record_path(&keys.app_id_bytes())),
            secret,
        };
        let body = AppRequestBody::new(keys, scopes.iter().map(|s| s.to_string()).collect(), &auth);
        let request = AppRequest::sign(keys, body).unwrap();
        let link = format!(
            "pubkyauth://signin_grant?caps={}&relay=https://httprelay.pubky.app/inbox/&secret={}&cid={client_id}&cpk={}",
            auth.caps,
            URL_SAFE_NO_PAD.encode(secret),
            client.z32(),
        );
        let signed = serde_json::to_vec(request.signed()).unwrap();
        let link = ApprovalLink::attach(&link, &signed, None).unwrap();
        let origin = "https://dispatch.staging.pubky.app";
        (format!("{link}&{ORIGIN_PARAM}={origin}"), request.hash())
    }

    #[test]
    fn a_bitkit_enrollment_request_is_accepted() {
        let scopes = [
            "paykit_pay",
            "paykit_request",
            "paykit_settlements",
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
    fn an_app_request_over_the_size_limits_of_the_dispatch_is_refused_as_one_that_cant_be_read() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let url = Url::parse(&link).unwrap();
        let short = unique_query(&url, REQUEST_PARAM).unwrap().unwrap();
        let fixed: Vec<&str> = short.split('.').take(3).collect();
        let answer = |scopes: &str| {
            let request = format!("{}{scopes}", fixed.join("."));
            let error = EnrollmentRequest::parse(&link.replace(&short, &request));
            error.err().unwrap().to_string()
        };
        let longest = format!(".{0}:{0}", "s".repeat(32));
        for (scopes, code) in [
            (longest.repeat(32), "dispatch-refused/signature: "),
            (longest.repeat(32) + "s", "dispatch-refused/link: "),
            (".s".repeat(33), "dispatch-refused/link: "),
        ] {
            let error = answer(&scopes);
            assert!(error.contains(code), "{}: {error}", scopes.len());
        }
    }

    #[test]
    fn a_link_in_the_form_of_earlier_versions_is_refused_as_one_that_cant_be_read() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let signed = EnrollmentRequest::parse(&link).unwrap().signed;
        // The whole signed document, as they wrote it.
        let whole = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&signed).unwrap());
        let url = Url::parse(&link).unwrap();
        let short = unique_query(&url, REQUEST_PARAM).unwrap().unwrap();
        for unread in [whole.as_str(), "e30", "a.b.c", &short[1..]] {
            let error = EnrollmentRequest::parse(&link.replace(&short, unread))
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("dispatch-refused/link: "), "{error}");
        }
    }

    #[test]
    fn a_link_that_asks_to_take_over_signing_is_refused() {
        use pubky_dispatch_client::approval::ApprovalLink;

        let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
        let (link, _) = app_link(&keys, "to.bitkit", &["paykit_pay", "paykit_contacts"]);
        let mut body = EnrollmentRequest::parse(&link)
            .unwrap()
            .app_request
            .body()
            .clone();
        let other = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
        body.handover_key = Some(other.bundle_public());
        let request = AppRequest::sign(&keys, body).unwrap();
        let grant = &link[..link.find("&x-pubky-dispatch-").unwrap()];
        let signed = serde_json::to_vec(request.signed()).unwrap();
        let asks = ApprovalLink::attach(grant, &signed, Some("https://dispatch.example")).unwrap();
        assert!(asks.contains(HANDOVER_PARAM), "{asks}");
        let error = EnrollmentRequest::parse(&asks).err().unwrap().to_string();
        assert!(error.contains("dispatch-refused/link: "), "{error}");
    }

    #[test]
    fn a_request_for_further_paths_is_refused() {
        let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
        let scopes = ["paykit_pay", "paykit_contacts"];
        for further in ["/pub/x/:r", "/pub/x/:rw", "/pub/x/profile.json:rw"] {
            let (link, _) = app_link_asking(&keys, "to.bitkit", &scopes, &format!(",{further}"));
            let error = EnrollmentRequest::parse(&link).err().unwrap().to_string();
            assert!(
                error.contains("dispatch-refused/outside-paths: "),
                "{error}"
            );
        }
    }

    #[test]
    fn a_request_bound_to_another_auth_request_is_refused() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let other = link.replace("cid=to.bitkit", "cid=evil.example");
        assert!(EnrollmentRequest::parse(&other).is_err());
    }

    #[test]
    fn a_request_for_another_pubky_is_refused() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let other = Keypair::random().public_key().z32();
        let request = EnrollmentRequest::parse(&format!("{link}&spk={other}")).unwrap();
        assert!(request.check_signer(&other).is_ok());
        let me = Keypair::random().public_key().z32();
        assert!(request.check_signer(&me).is_err());
    }

    #[test]
    fn sign_up_links_and_repeated_parameters_are_refused() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let signup = link.replace("signin_grant", "signup_grant");
        assert!(EnrollmentRequest::parse(&signup).is_err());
        let repeated = format!("{link}&{CLAIM_PARAM}={CLAIM_TYPE}");
        let error = EnrollmentRequest::parse(&repeated)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("dispatch-refused/link: "), "{error}");
        let bad_origin = link.replace("https://dispatch.staging.pubky.app", "dispatch");
        assert!(EnrollmentRequest::parse(&bad_origin).is_err());
    }

    #[test]
    fn kept_approvals_round_trip() {
        let dir = std::env::temp_dir().join(format!("dispatch-signer-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let hash = [3u8; 32];
        let mut kept = Pending::confirmed("pubkyauth://kept");
        kept.grant = GrantDelivery::Sent;
        kept.renews_shown = true;
        kept.origin_shown = Some("https://dispatch.staging.pubky.app".into());
        kept.renews_certificate_shown = Some(hex::encode([5u8; 32]));
        save_pending(&store, "me", &hash, &kept).unwrap();
        let read = pending(&store, "me").unwrap();
        assert_eq!(read.len(), 1);
        let (read_hash, read) = &read[0];
        let read = read.as_ref().unwrap();
        assert_eq!(
            (*read_hash, read.url.as_str(), read.grant),
            (hash, "pubkyauth://kept", GrantDelivery::Sent)
        );
        assert!(read.consent.is_none());
        assert!(read.renews_shown);
        assert!(shown_renewal_of(read, Some([5u8; 32])));
        assert_eq!(
            read.origin_shown.as_deref(),
            Some("https://dispatch.staging.pubky.app")
        );
        assert!(unix_now() - read.saved_at < 60);
        // The store made its own folder, readable by this user only.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        assert!(pending(&store, "someone-else").unwrap().is_empty());
        drop_pending(&store, "me", &hash).unwrap();
        assert!(pending(&store, "me").unwrap().is_empty());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_origin_the_transport_refuses_is_refused_before_anything_is_kept() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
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
        assert_eq!(review(&key)["renews"], false);
        let request = EnrollmentRequest::parse(&link).unwrap();
        // It names the certificate it replaces, as last noted from the signer.
        let cert = [7u8; 32];
        put_listed(
            &open_store(dir.to_str().unwrap(), &key).unwrap(),
            &identity,
            &[
                ([1u8; 16], [9u8; 32]),
                (request.app_request.body().app_id, cert),
            ],
        )
        .unwrap();
        // Listed by the signer, it renews even without this client's record of it.
        assert_eq!(
            (
                review(&key)["renews"].clone(),
                review(&key)["renewsCertificate"].clone()
            ),
            (true.into(), hex::encode(cert).into())
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn expiry_drops_only_the_approval_it_read() {
        let dir = std::env::temp_dir().join(format!("dispatch-expiry-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let hash = [6u8; 32];
        let mut expired = Pending::confirmed("pubkyauth://kept");
        expired.saved_at = 0;
        save_pending(&store, "me", &hash, &expired).unwrap();
        // Confirmed afresh after it was read as expired.
        let fresh = Pending::confirmed("pubkyauth://kept");
        save_pending(&store, "me", &hash, &fresh).unwrap();
        assert!(!drop_pending_as_read(&store, "me", &hash, Some(&expired)).unwrap());
        let mut deferred = expired.clone();
        deferred.retry_at = Some(u64::MAX);
        assert!(
            !update_pending_as_read(&store, "me", &hash, Some(&expired), Some(&deferred)).unwrap()
        );
        assert!(kept_approval(&store, "me", &hash)
            .unwrap()
            .unwrap()
            .retry_at
            .is_none());
        assert!(drop_pending_as_read(&store, "me", &hash, Some(&fresh)).unwrap());
        assert!(kept_approval(&store, "me", &hash).unwrap().is_none());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_dropped_approval_forgets_an_app_id_the_signer_doesnt_list() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let keypair = Keypair::random();
        let dir = std::env::temp_dir().join(format!("dispatch-unlisted-test-{}", unix_now_nanos()));
        let path = dir.to_str().unwrap().to_owned();
        let key = "cd".repeat(32);
        let forgotten = run(async move {
            let identity = keypair.public_key().z32();
            let store = open_store(&path, &key)?;
            let home = Arc::new(RootHomeserver::new(keypair.clone()));
            let signer = unenrolled_signer(
                &store,
                &keypair,
                &home,
                "https://dispatch.staging.pubky.app",
            )
            .await?;
            let client = request.auth.client_id.clone();
            remember_app(
                &store,
                &identity,
                &client,
                request.app_request.body().app_id,
            )?;
            let forgotten = forget_unsigned(&signer, &store, &identity, &request)
                .and_then(|()| enrolled_apps(&store, &identity, &client))
                .map(|apps| apps.is_empty());
            close(signer, home, &store, &identity, forgotten).await
        })
        .unwrap();
        assert!(forgotten);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn forgetting_one_app_id_keeps_the_others() {
        let dir = std::env::temp_dir().join(format!("dispatch-forget-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        remember_app(&store, "me", "to.bitkit", [1u8; 16]).unwrap();
        remember_app(&store, "me", "to.bitkit", [2u8; 16]).unwrap();
        drop_app(&store, "me", "to.bitkit", [1u8; 16]).unwrap();
        assert_eq!(
            enrolled_apps(&store, "me", "to.bitkit").unwrap(),
            vec![[2u8; 16]]
        );
        drop_app(&store, "me", "to.bitkit", [2u8; 16]).unwrap();
        assert!(enrolled_apps(&store, "me", "to.bitkit").unwrap().is_empty());
        // An App ID revoked under one client goes from every client that recorded it.
        remember_app(&store, "me", "to.bitkit", [3u8; 16]).unwrap();
        remember_app(&store, "me", "to.bitkit.renewed", [3u8; 16]).unwrap();
        remember_app(&store, "me", "to.bitkit.renewed", [4u8; 16]).unwrap();
        remember_app(&store, "me", "to.bitkit", [5u8; 16]).unwrap();
        remember_app(&store, "me", "only.revoked", [3u8; 16]).unwrap();
        remember_app(&store, "me", "unrelated", [6u8; 16]).unwrap();
        for client in ["to.bitkit", "not.signed"] {
            remember_app_to_sign(&store, "me", client, [7u8; 16]).unwrap();
        }
        forget_revoked_apps(&store, "me", "to.bitkit", &[[3u8; 16], [7u8; 16]]).unwrap();
        assert!(scan_all(&store, &unsigned_ns("me")).unwrap().is_empty());
        assert!(store
            .get(&apps_ns("me"), b"only.revoked")
            .unwrap()
            .is_none());
        assert_eq!(
            enrolled_apps(&store, "me", "unrelated").unwrap(),
            vec![[6u8; 16]]
        );
        assert!(enrolled_apps(&store, "me", "to.bitkit").unwrap().is_empty());
        assert_eq!(
            enrolled_apps(&store, "me", "to.bitkit.renewed").unwrap(),
            vec![[4u8; 16]]
        );
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A call that is cut off must not leave an app under both its App ID and a client ID: the next
    /// one could give it a second client ID.
    #[test]
    fn an_app_gets_its_client_id_in_one_write() {
        let dir = std::env::temp_dir().join(format!("dispatch-named-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let app_id = [7; 16];
        std::thread::scope(|threads| {
            let naming = threads.spawn(|| {
                for _ in 0..100 {
                    put_app(&store, "me", &unnamed_app(&app_id), app_id).unwrap();
                    put_app(&store, "me", "shop.example", app_id).unwrap();
                    assert!(unnamed_apps(&store, "me").unwrap().is_empty());
                    forget_apps(&store, "me", "shop.example").unwrap();
                }
            });
            while !naming.is_finished() {
                assert!(scan_all(&store, &apps_ns("me")).unwrap().len() < 2);
            }
        });
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_superseded_renewal_ends_and_a_superseded_first_approval_is_kept() {
        let superseded = SignerError::Refused(Refusal::Superseded { version: 3 });
        assert!(ends_approval(&superseded, true));
        assert!(!ends_approval(&superseded, false));
        assert!(ends_approval(
            &SignerError::Refused(Refusal::ApprovalChanged),
            false
        ));
        assert!(!ends_approval(
            &SignerError::Refused(Refusal::FlowInProgress),
            true
        ));
        // Nor does what waits for the user clear up.
        let erased = SignerError::Refused(Refusal::Erased);
        assert!(ends_approval(&erased, false));
        assert_eq!(review_code(&erased), REFUSED_RESTORE);
    }

    #[test]
    fn a_renewal_is_approved_only_of_the_certificate_the_review_showed() {
        let shown = [5u8; 32];
        let mut kept = Pending::confirmed("pubkyauth://kept");
        kept.renews_shown = true;
        kept.renews_certificate_shown = Some(hex::encode(shown));
        assert!(shown_renewal_of(&kept, Some(shown)));
        // Replaced since the review, an automatic renewal included.
        assert!(!shown_renewal_of(&kept, Some([6u8; 32])));
        // Listed no more.
        assert!(!shown_renewal_of(&kept, None));
        // A review that named no certificate, or showed no renewal.
        kept.renews_certificate_shown = None;
        assert!(!shown_renewal_of(&kept, Some(shown)));
        kept.renews_certificate_shown = Some(hex::encode(shown));
        kept.renews_shown = false;
        assert!(!shown_renewal_of(&kept, Some(shown)));
    }

    /// For the name of a test's folder: never the same twice, also for tests that start together.
    fn unix_now_nanos() -> u128 {
        static LAST: std::sync::Mutex<u128> = std::sync::Mutex::new(0);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let mut last = LAST.lock().unwrap();
        *last = now.max(*last + 1);
        *last
    }

    #[test]
    fn refusals_carry_their_code() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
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
    fn a_request_for_another_pubky_is_refused_before_a_store_is_made() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let [reviewed, unlocked] = [(); 2].map(|()| Keypair::random());
        let reviewed = reviewed.public_key().z32();
        let link = format!("{link}&spk={reviewed}");
        let dir = std::env::temp_dir().join(format!("dispatch-pubky-test-{}", unix_now_nanos()));
        let approved = dispatch_approve_request(
            link.clone(),
            hex::encode(unlocked.secret_key()),
            dir.to_str().unwrap().into(),
            "cd".repeat(32),
            review_json(&link, &reviewed, false, "https://dispatch.example"),
        );
        let error = approved.unwrap_err().to_string();
        assert!(error.contains("dispatch-refused/other-pubky: "), "{error}");
        assert!(!dir.exists());
    }

    #[test]
    fn a_store_that_is_never_read_again_has_its_own_code() {
        let secret = hex::encode(Keypair::random().secret_key());
        let identity = Keypair::random().public_key().z32();
        let dir = std::env::temp_dir().join(format!("dispatch-store-test-{}", unix_now_nanos()));
        let calls = |path: &std::path::Path, key: &str| {
            let (path, key) = (path.to_str().unwrap().to_owned(), key.repeat(32));
            let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
            let me = || (secret.clone(), path.clone(), key.clone());
            let (review, enrolled) = (identity.clone(), identity.clone());
            let app = "to.bitkit".to_owned();
            [
                dispatch_review_request(link, review, path.clone(), key.clone()).map(drop),
                dispatch_enrolled_apps(enrolled, path.clone(), key.clone()).map(drop),
                dispatch_revoke_app(app, me().0, me().1, me().2).map(drop),
                dispatch_resume(me().0, me().1, me().2).map(drop),
                dispatch_restore(me().0, me().1, me().2, None, None, false).map(drop),
                dispatch_install_id(me().0, me().1, me().2).map(drop),
            ]
            .map(|answer| answer.unwrap_err().to_string())
        };
        // Behind the header, or in the type of its value.
        for behind in [true, false] {
            let store = dir.join(format!("behind-{behind}"));
            drop(open_store(store.to_str().unwrap(), &"ab".repeat(32)).unwrap());
            let file = store.join("store.sqlite");
            let mut bytes = std::fs::read(&file).unwrap();
            if behind {
                // The first page has the schema, the next two the header and its index.
                let page = usize::from(u16::from_be_bytes([bytes[16], bytes[17]]));
                bytes[3 * page..].fill(7);
            } else {
                // A record starts with its own size and the types of its values: here a text of six
                // bytes and a blob, whose type is one less than that of a text as long.
                let typed = |at: &usize| bytes[at - 4..at - 2] == [4, 25];
                let mut named =
                    (4..bytes.len() - 6).filter(|&at| bytes[at..].starts_with(b"header"));
                let at = named.find(typed).unwrap();
                bytes[at - 1] += 1;
            }
            std::fs::write(&file, bytes).unwrap();
            for error in calls(&store, "ab") {
                assert!(
                    error.contains("dispatch-refused/store: "),
                    "{behind}: {error}"
                );
            }
        }
        // What may clear up has no such code.
        for error in [
            StoreError::Unavailable,
            StoreError::Full,
            StoreError::Unknown,
        ] {
            let answers = [store_error(error.clone()), signer_error(error.into())];
            assert!(!answers.iter().any(is_refusal), "{answers:?}");
        }
        let store = dir.join("store");
        drop(open_store(store.to_str().unwrap(), &"ab".repeat(32)).unwrap());
        for error in calls(&store, "cd") {
            assert!(error.contains("dispatch-refused/store: "), "{error}");
        }
        let _ = std::fs::remove_file(store.join("store.sqlite-wal"));
        std::fs::write(store.join("store.sqlite"), [7; 8192]).unwrap();
        for error in calls(&store, "ab") {
            assert!(error.contains("dispatch-refused/store: "), "{error}");
        }
        // One that can't be reached may open later.
        std::fs::write(dir.join("file"), "").unwrap();
        for error in calls(&dir.join("file/store"), "ab") {
            assert!(error.contains("signer store: "), "{error}");
            assert!(!error.contains("dispatch-refused/"), "{error}");
        }
        let _ = std::fs::remove_dir_all(dir);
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
        let secret = hex::encode(Keypair::random().secret_key());
        assert_eq!(resumed(secret, "/unused", ""), nothing_kept());
    }

    /// The answer of [`dispatch_resume`].
    fn resumed(secret: String, path: &str, key: &str) -> serde_json::Value {
        let resumed = dispatch_resume(secret, path.into(), key.into()).unwrap();
        serde_json::from_str(&resumed).unwrap()
    }

    fn nothing_kept() -> serde_json::Value {
        serde_json::json!({ "approvals": [], "due": null })
    }

    /// The answer when the approval of `request`, the only one kept, ended without a refusal.
    fn only_dropped(request: &EnrollmentRequest) -> serde_json::Value {
        let app_id = zbase32_encode(&request.app_request.body().app_id);
        let client_id = &request.auth.client_id;
        serde_json::json!({
            "approvals": [
                { "appId": app_id, "clientId": client_id, "outcome": "dropped", "error": null },
            ],
            "due": null,
        })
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
    fn an_existing_account_and_a_held_enrollment_have_their_own_codes() {
        let present = signer_error(SignerError::Refused(Refusal::FirstAccountPresent)).to_string();
        assert!(
            present.contains("dispatch-refused/first-account-present: "),
            "{present}"
        );
        let held = signer_error(SignerError::Refused(Refusal::FirstEnrollmentHeld)).to_string();
        assert!(
            held.contains("dispatch-refused/first-enrollment-changed: "),
            "{held}"
        );
    }

    #[test]
    fn an_approval_of_an_app_being_revoked_is_dropped() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let dir = std::env::temp_dir().join(format!("dispatch-stop-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        save_pending(&store, "me", &request.hash, &Pending::confirmed(&link)).unwrap();
        assert!(stop_if_revoking(&store, "me", &request, &mut Vec::new()).is_ok());
        set_revoking(&store, "me", &request.auth.client_id, true).unwrap();
        let error = stop_if_revoking(&store, "me", &request, &mut Vec::new())
            .unwrap_err()
            .to_string();
        assert!(error.contains("dispatch-refused/request: "), "{error}");
        assert!(kept_approval(&store, "me", &request.hash)
            .unwrap()
            .is_none());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn resume_without_a_signer_keeps_the_record_of_a_grant_that_may_have_gone_out() {
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let dir = std::env::temp_dir().join(format!("dispatch-grant-test-{}", unix_now_nanos()));
        let (path, key) = (dir.to_str().unwrap().to_owned(), "cd".repeat(32));
        let mut hashes = Vec::new();
        for grant in [GrantDelivery::Unconfirmed, GrantDelivery::Sent] {
            let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
            let mut kept = Pending::confirmed(&link);
            kept.grant = grant;
            kept.saved_at -= PENDING_TTL_SECS;
            save_pending(&open_store(&path, &key).unwrap(), &identity, &hash, &kept).unwrap();
            hashes.push(hash);
        }
        let resumed = resumed(hex::encode(keypair.secret_key()), &path, &key);
        assert_eq!(resumed, nothing_kept());
        let store = open_store(&path, &key).unwrap();
        for hash in &hashes {
            assert!(kept_approval(&store, &identity, hash).unwrap().is_some());
        }
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn resume_without_a_signer_finishes_revocations_and_drops_expired_approvals() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let dir = std::env::temp_dir().join(format!("dispatch-resume-test-{}", unix_now_nanos()));
        let path = dir.to_str().unwrap().to_owned();
        let key = "cd".repeat(32);
        {
            let store = open_store(&path, &key).unwrap();
            set_revoking(&store, &identity, "gone.app", true).unwrap();
            let mut expired = Pending::confirmed(&link);
            expired.saved_at = 0;
            save_pending(&store, &identity, &request.hash, &expired).unwrap();
        }
        let resumed = resumed(hex::encode(keypair.secret_key()), &path, &key);
        assert_eq!(resumed, only_dropped(&request));
        let store = open_store(&path, &key).unwrap();
        assert!(!revoking(&store, &identity, "gone.app").unwrap());
        assert!(pending(&store, &identity).unwrap().is_empty());
        // A review of an app being revoked is refused before the user sees it.
        set_revoking(&store, &identity, &request.auth.client_id, true).unwrap();
        drop(store);
        let error = dispatch_review_request(link, identity, path, key)
            .unwrap_err()
            .to_string();
        assert!(error.contains("dispatch-refused/request: "), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn every_kept_approval_is_read_past_a_page() {
        let dir = std::env::temp_dir().join(format!("dispatch-pages-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        for n in 0..70u8 {
            save_pending(
                &store,
                "me",
                &[n; 32],
                &Pending::confirmed("pubkyauth://kept"),
            )
            .unwrap();
        }
        assert_eq!(pending(&store, "me").unwrap().len(), 70);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_app_being_revoked_is_not_approved_and_reads_as_enrolled() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let dir = std::env::temp_dir().join(format!("dispatch-revoking-test-{}", unix_now_nanos()));
        let path = dir.to_str().unwrap().to_owned();
        let key = "ef".repeat(32);
        let client = request.auth.client_id.clone();
        set_revoking(&open_store(&path, &key).unwrap(), &identity, &client, true).unwrap();
        assert!(
            dispatch_app_enrolled(client.clone(), identity.clone(), path.clone(), key.clone())
                .unwrap()
        );
        let secret = hex::encode(keypair.secret_key());
        let error = dispatch_approve_request(
            link.clone(),
            secret.clone(),
            path.clone(),
            key.clone(),
            review_json(
                &link,
                &keypair.public_key().z32(),
                false,
                "https://dispatch.staging.pubky.app",
            ),
        )
        .err()
        .unwrap()
        .to_string();
        assert!(error.contains("dispatch-refused/request: "), "{error}");
        // No signer was ever set up: revoking finishes at once and forgets the app.
        assert!(dispatch_revoke_app(client.clone(), secret, path.clone(), key.clone()).unwrap());
        assert!(!dispatch_app_enrolled(client, identity, path, key).unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_revoked_app_id_is_never_approved_again() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let dir = std::env::temp_dir().join(format!("dispatch-revoked-test-{}", unix_now_nanos()));
        let path = dir.to_str().unwrap().to_owned();
        let key = "cd".repeat(32);
        save_pending(
            &open_store(&path, &key).unwrap(),
            &identity,
            &request.hash,
            &Pending::confirmed(&link),
        )
        .unwrap();
        let client = request.auth.client_id.clone();
        let secret = hex::encode(keypair.secret_key());
        assert!(dispatch_revoke_app(client, secret.clone(), path.clone(), key.clone()).unwrap());
        // The same request, confirmed again after the revocation, is refused before it is kept.
        let error = dispatch_approve_request(
            link.clone(),
            secret,
            path.clone(),
            key.clone(),
            review_json(
                &link,
                &keypair.public_key().z32(),
                false,
                "https://dispatch.staging.pubky.app",
            ),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("dispatch-refused/request: "), "{error}");
        let error = dispatch_review_request(link, identity.clone(), path.clone(), key.clone())
            .unwrap_err()
            .to_string();
        assert!(error.contains("dispatch-refused/request: "), "{error}");
        let store = open_store(&path, &key).unwrap();
        assert!(pending(&store, &identity).unwrap().is_empty());
        // The app enrolls again with new keys: a new App ID isn't refused.
        let (fresh, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let fresh = EnrollmentRequest::parse(&fresh).unwrap();
        assert!(stop_revoked(&store, &identity, &fresh).is_ok());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The JSON of a review of `link` showing `renews` and the Dispatch `origin`.
    fn review_json(link: &str, identity: &str, renews: bool, origin: &str) -> String {
        let request = EnrollmentRequest::parse(link).unwrap();
        let body = request.app_request.body();
        serde_json::to_string(&DispatchEnrollmentReview {
            request: request.review_id(),
            identity: identity.into(),
            app_id: zbase32_encode(&body.app_id),
            client_id: request.auth.client_id.clone(),
            scopes: body.scopes.clone(),
            permissions: vec![],
            keyed_scopes: vec![],
            grant_paths: vec![],
            capabilities: request.auth.caps.clone(),
            dispatch_origin: origin.into(),
            enrolled: false,
            renews,
            renews_certificate: None,
            approval_sent: false,
        })
        .unwrap()
    }

    #[test]
    fn approval_needs_the_review_of_the_same_request() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let (other, _) = bitkit_link(&["paykit_contacts"]);
        let keypair = Keypair::random();
        let dir = std::env::temp_dir().join(format!("dispatch-same-test-{}", unix_now_nanos()));
        let path = dir.to_str().unwrap().to_owned();
        let key = "cd".repeat(32);
        // Another app's contacts-only review doesn't approve this payment request.
        let error = dispatch_approve_request(
            link,
            hex::encode(keypair.secret_key()),
            path.clone(),
            key.clone(),
            review_json(
                &other,
                &keypair.public_key().z32(),
                false,
                "https://dispatch.staging.pubky.app",
            ),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("the one of this request"), "{error}");
        assert!(error.contains("dispatch-refused/request: "), "{error}");
        // Nor does this request's review made for another identity.
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let error = dispatch_approve_request(
            link.clone(),
            hex::encode(keypair.secret_key()),
            path.clone(),
            key.clone(),
            review_json(
                &link,
                &Keypair::random().public_key().z32(),
                false,
                "https://dispatch.staging.pubky.app",
            ),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("for this identity"), "{error}");
        assert!(error.contains("dispatch-refused/request: "), "{error}");
        let store = open_store(&path, &key).unwrap();
        assert!(pending(&store, &keypair.public_key().z32())
            .unwrap()
            .is_empty());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_revocation_refuses_the_apps_enrolled_and_kept_when_confirmed() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let dir = std::env::temp_dir().join(format!("dispatch-decided-test-{}", unix_now_nanos()));
        let path = dir.to_str().unwrap().to_owned();
        let key = "cd".repeat(32);
        let client = request.auth.client_id.clone();
        let enrolled_id = [7u8; 16];
        {
            let store = open_store(&path, &key).unwrap();
            remember_app(&store, &identity, &client, enrolled_id).unwrap();
            save_pending(&store, &identity, &request.hash, &Pending::confirmed(&link)).unwrap();
        }
        assert!(dispatch_revoke_app(
            client,
            hex::encode(keypair.secret_key()),
            path.clone(),
            key.clone()
        )
        .unwrap());
        let store = open_store(&path, &key).unwrap();
        assert!(revoked(&store, &identity, &enrolled_id).unwrap());
        assert!(revoked(&store, &identity, &request.app_request.body().app_id).unwrap());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_review_names_its_request_and_identity() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let identity = Keypair::random().public_key().z32();
        let json =
            dispatch_review_request(link.clone(), identity.clone(), String::new(), String::new())
                .unwrap();
        let review: DispatchEnrollmentReview = serde_json::from_str(&json).unwrap();
        assert!(request.is_reviewed_by(&review));
        assert_eq!(review.identity, identity);
        let (other, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        assert!(!EnrollmentRequest::parse(&other)
            .unwrap()
            .is_reviewed_by(&review));
        // Nor the same signed request sent by another relay.
        let moved = link.replace("httprelay.pubky.app", "relay.example.com");
        let moved = EnrollmentRequest::parse(&moved).unwrap();
        assert_eq!(moved.hash, request.hash);
        assert!(!moved.is_reviewed_by(&review));
    }

    #[test]
    fn an_approval_kept_without_a_shown_dispatch_is_never_at_it() {
        let keypair = Keypair::random();
        let dir = std::env::temp_dir().join(format!("dispatch-noshown-test-{}", unix_now_nanos()));
        let path = dir.to_str().unwrap().to_owned();
        let key = "cd".repeat(32);
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        run(async move {
            let store = open_store(&path, &key)?;
            let home = Arc::new(RootHomeserver::new(keypair.clone()));
            let signer = unenrolled_signer(
                &store,
                &keypair,
                &home,
                "https://dispatch.staging.pubky.app",
            )
            .await?;
            let mut kept = Pending::confirmed(&link);
            assert!(!at_shown_origin(&signer, &kept).unwrap());
            kept.origin_shown = Some("https://dispatch.staging.pubky.app".into());
            assert!(at_shown_origin(&signer, &kept).unwrap());
            close(signer, home, &store, &keypair.public_key().z32(), Ok(())).await
        })
        .unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn approval_needs_the_dispatch_the_review_showed() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let keypair = Keypair::random();
        let dir = std::env::temp_dir().join(format!("dispatch-shown-test-{}", unix_now_nanos()));
        let path = dir.to_str().unwrap().to_owned();
        let key = "cd".repeat(32);
        for shown in ["", "http://dispatch.staging.pubky.app"] {
            let error = dispatch_approve_request(
                link.clone(),
                hex::encode(keypair.secret_key()),
                path.clone(),
                key.clone(),
                review_json(&link, &keypair.public_key().z32(), false, shown),
            )
            .unwrap_err()
            .to_string();
            assert!(error.contains("the Dispatch the review showed"), "{error}");
            assert!(error.contains("dispatch-refused/origin: "), "{error}");
        }
        let store = open_store(&path, &key).unwrap();
        assert!(pending(&store, &keypair.public_key().z32())
            .unwrap()
            .is_empty());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_approval_at_another_dispatch_than_shown_is_refused_before_resuming() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let dir = std::env::temp_dir().join(format!("dispatch-origin-test-{}", unix_now_nanos()));
        let path = dir.to_str().unwrap().to_owned();
        let key = "cd".repeat(32);
        // A first enrollment started at one Dispatch (creating it sends nothing)…
        run({
            let (path, key, keypair) = (path.clone(), key.clone(), keypair.clone());
            async move {
                let store = open_store(&path, &key)?;
                let home = Arc::new(RootHomeserver::new(keypair.clone()));
                let signer = unenrolled_signer(
                    &store,
                    &keypair,
                    &home,
                    "https://dispatch.staging.pubky.app",
                )
                .await?;
                close(signer, home, &store, &keypair.public_key().z32(), Ok(())).await
            }
        })
        .unwrap();
        // …and a review that showed another one.
        let error = dispatch_approve_request(
            link.clone(),
            hex::encode(keypair.secret_key()),
            path.clone(),
            key.clone(),
            review_json(
                &link,
                &keypair.public_key().z32(),
                false,
                "https://dispatch.pubky.app",
            ),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("dispatch-refused/origin: "), "{error}");
        let store = open_store(&path, &key).unwrap();
        assert!(pending(&store, &identity).unwrap().is_empty());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn delivery_test_dir() -> PathBuf {
        for i in 0..1000 {
            let dir = std::env::temp_dir().join(format!("dispatch-delivery-{i}"));
            match std::fs::create_dir(&dir) {
                Ok(()) => return dir,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create approval test directory: {error}"),
            }
        }
        panic!("no free approval test directory")
    }

    #[tokio::test]
    async fn saved_approval_requires_a_current_matching_release() {
        let dir = delivery_test_dir();
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let open = || open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let mut kept = Pending::confirmed(&link);
        let claim = [7; 80];
        let caps = &request.auth.caps;
        let sealed = kept
            .prepare_claim(&open(), &identity, &request, &claim, caps)
            .unwrap()
            .unwrap();
        let store = open();
        let mut kept = kept_approval(&store, &identity, &hash).unwrap().unwrap();
        assert_eq!(
            kept.prepare_claim(&store, &identity, &request, &claim, caps)
                .unwrap(),
            Some(sealed)
        );
        for (body, paths) in [(&claim, ""), (&[8; 80], caps.as_str())] {
            assert!(kept
                .prepare_claim(&store, &identity, &request, body, paths)
                .unwrap()
                .is_none());
        }
        // This signer holds no release. The saved body cannot start a new review.
        let home = Arc::new(RootHomeserver::new(keypair.clone()));
        let origin = request.origin.as_deref().unwrap();
        let mut signer = unenrolled_signer(&store, &keypair, &home, origin)
            .await
            .unwrap();
        assert!(signer.approved(&hash).unwrap().is_none());
        let error = resume_one(
            &mut signer,
            &keypair,
            &store,
            &identity,
            &request,
            kept,
            &mut Vec::new(),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("dispatch-refused/request: "), "{error}");
        assert!(kept_approval(&store, &identity, &hash).unwrap().is_none());
        signer.close().await.unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn consented_approval(link: &str) -> Pending {
        let mut kept = Pending::confirmed(link);
        kept.saved_at = unix_now() - 60;
        kept.consent = Some(
            serde_json::from_value(serde_json::json!({
                "identity": vec![0u8; 32], "request": vec![0u8; 32], "app_id": vec![0u8; 16],
                "scopes": [], "permissions": [], "keyed": [], "asked_caps": "",
                "grant_paths": [], "renews": false, "listed_cert": null, "declined": [],
            }))
            .unwrap(),
        );
        kept
    }

    #[tokio::test]
    async fn inbox_upload_failures_stop_or_defer_only_the_same_approval() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = format!("http://{}/inbox/", listener.local_addr().unwrap());
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
        let request = EnrollmentRequest::parse(&link).unwrap();
        assert_eq!(request.relay.as_str(), relay);
        let original = request.claim_channel().unwrap().to_url();
        let dir = delivery_test_dir();
        let open = || open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let saved = || kept_approval(&open(), "me", &hash).unwrap();
        let claim = vec![3; 2049 - SEAL_OVERHEAD];
        let server = async {
            let mut pieces = std::collections::HashSet::new();
            // A busy relay, then two accepted pieces and a rejected index.
            for status in [429, 503, 200, 200, 413, 404, 200] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut input = BufReader::new(stream);
                let mut line = String::new();
                input.read_line(&mut line).await.unwrap();
                let mut fields = line.split_whitespace();
                let method = fields.next().unwrap();
                let path = fields.next().unwrap();
                let mut len = 0;
                loop {
                    let mut header = String::new();
                    input.read_line(&mut header).await.unwrap();
                    if header.trim().is_empty() {
                        break;
                    }
                    if let Some(n) = header.to_ascii_lowercase().strip_prefix("content-length: ") {
                        len = n.trim().parse::<usize>().unwrap();
                    }
                }
                let mut body = vec![0; len];
                input.read_exact(&mut body).await.unwrap();
                if status == 429 {
                    // The first POST must already have its exact link and body on disk.
                    let saved = saved().unwrap();
                    assert!(saved.url == link);
                    assert!(saved.sealed_claim.unwrap().body == URL_SAFE_NO_PAD.encode(body));
                }
                if method == "DELETE" {
                    assert!(pieces.remove(path));
                } else {
                    assert_eq!(method, "POST");
                    if status == 200 {
                        assert_ne!(path, original.path());
                        assert!(pieces.insert(path.to_owned()));
                    } else {
                        assert_eq!(path, original.path());
                    }
                }
                let reply = format!("HTTP/1.1 {status} Test\r\nRetry-After: 30\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                input.get_mut().write_all(reply.as_bytes()).await.unwrap();
            }
            assert!(pieces.is_empty());
        };
        let sender = async {
            let mut pieces = Vec::new();
            // Consent predates the first upload. The user confirms the same
            // signed request again through a different inbox.
            let old_link = link.replace("/inbox/", "/old/inbox/");
            assert!(old_link != link);
            assert_eq!(EnrollmentRequest::parse(&old_link).unwrap().hash, hash);
            let prior = consented_approval(&old_link);
            save_pending(&open(), "me", &hash, &prior).unwrap();
            keep_confirmed(&open(), "me", &hash, Pending::confirmed(&link)).unwrap();
            let earlier = saved().unwrap();
            assert!(earlier.url == old_link && earlier.sealed_claim.is_none());
            for mut kept in [earlier, Pending::confirmed(&link)] {
                let saved_at = kept.saved_at;
                let before = unix_now();
                let busy = kept
                    .post_claim(&open(), "me", &request, &[3; 80], "caps", &mut pieces)
                    .await;
                assert!(matches!(busy, Err(PubkyCoreError::State { details })
                    if details.starts_with("dispatch-pending/retry:")));
                let mut reopened = saved().unwrap();
                assert!(reopened.url == link);
                assert_eq!(reopened.saved_at, saved_at);
                assert_eq!(reopened.consent.is_some(), kept.consent.is_some());
                assert_eq!(reopened.grant, GrantDelivery::Unsent);
                assert!(reopened.retry_at.unwrap() >= before + 30);
                assert!(reopened
                    .post_claim(&open(), "me", &request, &[3; 80], "caps", &mut pieces)
                    .await
                    .is_err());
                drop_pending(&open(), "me", &hash).unwrap();
            }
            let mut kept = Pending::confirmed(&link);
            let rejected = kept
                .post_claim(&open(), "me", &request, &claim, "caps", &mut pieces)
                .await;
            discard_pieces(std::mem::take(&mut pieces)).await;
            let refused = |error: &PubkyCoreError| is_refused_as(error, REFUSED_REQUEST);
            assert!(rejected.is_err_and(|error| refused(&error)));
            assert!(saved().is_none());
            for size in [98 * 2048 + 1, 1024 * 1024 + 1] {
                let mut kept = Pending::confirmed(&link);
                save_pending(&open(), "me", &hash, &kept).unwrap();
                let too_large = kept
                    .post_claim(
                        &open(),
                        "me",
                        &request,
                        &vec![3; size - 40],
                        "caps",
                        &mut pieces,
                    )
                    .await;
                assert!(too_large.is_err_and(|error| refused(&error)));
                assert!(saved().is_none());
            }
        };
        // It waits for the other tests' writes, which take their time on a busy machine.
        tokio::time::timeout(std::time::Duration::from_secs(60), async {
            tokio::join!(server, sender);
        })
        .await
        .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn test_delivery_reuses_only_the_same_approval_and_stops_after_suspension() {
        let dir = delivery_test_dir();
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let open = || open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let claim = vec![3; 3267 - 40];
        let sealed = Pending::confirmed(&link)
            .prepare_claim(&open(), "me", &request, &claim, "caps")
            .unwrap()
            .unwrap();
        let store = open();
        keep_confirmed(&store, "me", &hash, Pending::confirmed(&link)).unwrap();
        let saved = || kept_approval(&store, "me", &hash).unwrap().unwrap();
        let mut kept = saved();
        assert_eq!(
            kept.prepare_claim(&store, "me", &request, &claim, "caps")
                .unwrap(),
            Some(sealed)
        );
        let mut expired = kept.clone();
        expired.saved_at -= PENDING_TTL_SECS;
        for (approval, window) in [
            (kept, DeliveryWindow::suspended()),
            (expired, DeliveryWindow::start()),
        ] {
            let error = send_grant(&store, "me", &request, approval, window, async {
                panic!("expired delivery must not poll the grant")
            })
            .await
            .unwrap_err();
            assert!(error.to_string().contains("dispatch-pending/retry: "));
            assert_eq!(saved().grant, GrantDelivery::Unsent);
        }
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_interrupted_grant_is_neither_reissued_nor_counted_on_restart() {
        use futures_util::FutureExt;

        let dir = delivery_test_dir();
        let path = dir.to_str().unwrap().to_owned();
        run(async move {
            let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
            let request = EnrollmentRequest::parse(&link)?;
            let keypair = Keypair::random();
            let identity = keypair.public_key().z32();
            let key = "cd".repeat(32);
            let store = open_store(&path, &key)?;
            let kept = Pending::confirmed(&link);
            // Stop after sending but before the SDK returns.
            let sent = async {
                let saved = kept_approval(&store, &identity, &hash).unwrap().unwrap();
                assert_eq!(saved.grant, GrantDelivery::Unconfirmed);
                std::future::pending().await
            };
            assert!(send_grant(
                &store,
                &identity,
                &request,
                kept,
                DeliveryWindow::start(),
                sent
            )
            .now_or_never()
            .is_none());
            drop(store);

            let store = open_store(&path, &key)?;
            let (mut signer, _) = scripted_signer(&store, &keypair).await;
            assert_eq!(
                resume_kept(&mut signer, &keypair, &store, &identity, &mut Vec::new()).await?,
                0
            );
            let shown = pubky_dispatch_client::testing::DISPATCH_ORIGIN;
            for url in [
                link.clone(),
                link.replace("httprelay.pubky.app", "relay.example.com"),
            ] {
                let retry = EnrollmentRequest::parse(&url)?;
                keep_confirmed(&store, &identity, &hash, Pending::confirmed(&url))?;
                let error = approve_open(
                    &mut signer,
                    &keypair,
                    &store,
                    &identity,
                    &retry,
                    shown,
                    &mut Vec::new(),
                )
                .await
                .unwrap_err();
                assert!(error.to_string().contains("dispatch-pending/unconfirmed: "));
            }
            let kept = kept_approval(&store, &identity, &hash)?.unwrap();
            assert!(kept.grant == GrantDelivery::Unconfirmed && kept.url == link);
            signer.close().await.map_err(signer_error)
        })
        .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn live_consent_precedes_cleanup_even_on_error() {
        let dir = delivery_test_dir();
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let mut expired = Pending::confirmed(&link);
        expired.saved_at -= PENDING_TTL_SECS;
        expired
            .prepare_claim(
                &store,
                "me",
                &request,
                &vec![3; 26 * 2048 - SEAL_OVERHEAD],
                "caps",
            )
            .unwrap()
            .unwrap();
        let now = std::cell::Cell::new(unix_now());
        let mut live = Pending::confirmed(&link);
        live.saved_at = now.get() + 12 - PENDING_TTL_SECS;
        let result = with_cleanup(
            async |uploads| {
                assert_eq!(uploads.len(), 1);
                assert_eq!(uploads[0].len(), 26);
                now.set(now.get() + 15);
            },
            async |pieces| {
                assert!(retire_pending(&store, "me", &hash, Some(&expired), pieces).unwrap());
                assert!(kept_approval(&store, "me", &hash).unwrap().is_none());
                live.consent_left(Duration::from_secs(now.get())).unwrap();
                // A later confirmation and upload cannot be retired by the old read.
                let current = live
                    .prepare_claim(&store, "me", &request, &[4; 3000], "caps")
                    .unwrap()
                    .unwrap();
                assert!(!retire_pending(&store, "me", &hash, Some(&expired), pieces).unwrap());
                assert!(request
                    .piece_channels(&current)
                    .all(|piece| !pieces[0].contains(&piece)));
                Err::<(), _>("later failure")
            },
        )
        .await;
        assert_eq!(result, Err("later failure"));
        assert!(!live.is_live(now.get()));
        assert!(kept_approval(&store, "me", &hash).unwrap().is_some());
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn resume_reaches_live_approval_before_expired_piece_cleanup() {
        let dir = delivery_test_dir();
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (mut signer, _) = scripted_signer(&store, &keypair).await;

        // The store scans by request hash. Put the expired upload first.
        let mut rows = ["one.example", "two.example"]
            .map(|client| client_link(client, &["paykit_pay", "paykit_contacts"]));
        rows.sort_by_key(|(_, hash)| *hash);
        let [(old, old_hash), (live, live_hash)] = rows;
        let request = EnrollmentRequest::parse(&old).unwrap();
        let mut expired = Pending::confirmed(&old);
        expired.saved_at -= PENDING_TTL_SECS;
        // A live row with this backoff would be skipped, not retired.
        expired.defer(Some(30));
        let sealed = expired
            .prepare_claim(
                &store,
                &identity,
                &request,
                &vec![3; 26 * 2048 - SEAL_OVERHEAD],
                "caps",
            )
            .unwrap()
            .unwrap();
        let expected: Vec<_> = request.piece_channels(&sealed).collect();

        // A sent grant has nothing to deliver and stays for its hour.
        let mut sent = Pending::confirmed(&live);
        sent.grant = GrantDelivery::Sent;
        save_pending(&store, &identity, &live_hash, &sent).unwrap();
        assert_eq!(pending(&store, &identity).unwrap()[0].0, old_hash);

        let mut started = false;
        {
            let resume = with_cleanup(
                async |uploads| {
                    assert_eq!(expected.len(), 26);
                    assert!(uploads == [expected]);
                    crate::dispatch_companion::discard_with(uploads, |_| {
                        let left = pending(&store, &identity).unwrap();
                        assert_eq!(left.len(), 1);
                        assert_eq!(left[0].0, live_hash);
                        started = true;
                        std::future::pending()
                    })
                    .await;
                },
                async |pieces| {
                    let completed = resume_kept(&mut signer, &keypair, &store, &identity, pieces)
                        .await
                        .unwrap();
                    assert_eq!(completed, 0);
                },
            );
            let mut resume = std::pin::pin!(resume);
            assert!(futures_util::poll!(&mut resume).is_pending());
        }
        assert!(started);
        signer.close().await.unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn revocations_precede_even_pending_cleanup() {
        let dir = delivery_test_dir();
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (mut signer, dispatch) = scripted_signer(&store, &keypair).await;

        let mut apps = Vec::new();
        let mut expected = std::collections::HashSet::new();
        for client in ["one.example", "two.example"] {
            for grant in [
                GrantDelivery::Unsent,
                GrantDelivery::Sent,
                GrantDelivery::Unconfirmed,
            ] {
                let (link, _) = client_link(client, &["paykit_pay", "paykit_contacts"]);
                let request = EnrollmentRequest::parse(&link).unwrap();
                let mut kept = Pending::confirmed(&link);
                let sealed = kept
                    .prepare_claim(&store, &identity, &request, &[3; 3000], "caps")
                    .unwrap()
                    .unwrap();
                if grant == GrantDelivery::Unsent {
                    // Give each client a listed App ID so resume must revoke it at the Dispatch.
                    let review = signer.review(&request.signed, &request.auth).unwrap();
                    let app = review.app_id;
                    signer.approve(review).await.unwrap();
                    remember_app(&store, &identity, client, app).unwrap();
                    apps.push((client, app));
                    expected.extend(request.piece_channels(&sealed).map(|p| p.to_url()));
                }
                kept.grant = grant;
                save_pending(&store, &identity, &request.hash, &kept).unwrap();
            }
            set_revoking(&store, &identity, client, true).unwrap();
        }
        let listed = dispatch.identity_doc().unwrap();
        for (_, app) in &apps {
            assert!(listed.listed_cert(app).is_some());
            assert!(dispatch.app(app).revoked_at.is_none());
        }
        assert_eq!(expected.len(), 4);
        assert_eq!(pending(&store, &identity).unwrap().len(), 6);
        {
            let resume = with_cleanup(
                async |uploads| {
                    crate::dispatch_companion::discard_with(uploads, |piece| {
                        // Even the first delete must see both cutoffs and all local retirements.
                        for (client, app) in &apps {
                            assert!(dispatch.app(app).revoked_at.is_some());
                            assert!(enrolled_apps(&store, &identity, client).unwrap().is_empty());
                        }
                        assert!(revoking_apps(&store, &identity).unwrap().is_empty());
                        assert!(pending(&store, &identity).unwrap().is_empty());
                        assert!(expected.remove(&piece.to_url()));
                        std::future::pending()
                    })
                    .await;
                },
                async |pieces| {
                    assert_eq!(
                        resume_kept(&mut signer, &keypair, &store, &identity, pieces)
                            .await
                            .unwrap(),
                        0
                    );
                },
            );
            let mut resume = std::pin::pin!(resume);
            assert!(futures_util::poll!(&mut resume).is_pending());
        }
        // All four known-unsent pieces started. Sent and uncertain rows contribute none.
        assert!(expected.is_empty());
        signer.close().await.unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn abandoned_upload_uses_every_saved_piece_and_never_the_root() {
        let dir = delivery_test_dir();
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let open = || open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let mut kept = Pending::confirmed(&link);
        kept.saved_at -= PENDING_TTL_SECS;
        let body = vec![3; 87 * 2048 - SEAL_OVERHEAD];
        kept.prepare_claim(&open(), "me", &request, &body, "caps")
            .unwrap()
            .unwrap();
        // A later terminal failure can come in the first batch of a retry.
        let store = open();
        let expired = keep_confirmed(&store, "me", &hash, Pending::confirmed(&link))
            .unwrap()
            .unwrap();
        let (original, sealed) = expired.abandoned_upload("me", &hash).unwrap();
        let channels = original
            .piece_channels(&sealed)
            .map(|part| part.to_url())
            .collect::<std::collections::HashSet<_>>();
        assert_eq!(channels.len(), 87);
        assert!(!channels.contains(&original.claim_channel().unwrap().to_url()));
        assert_eq!(original.piece_channels(&sealed[..2048]).count(), 0);
        assert!(expired.abandoned_upload("me", &[0; 32]).is_none());
        assert!(!drop_pending_as_read(&store, "me", &hash, Some(&expired)).unwrap());
        for state in [GrantDelivery::Sent, GrantDelivery::Unconfirmed] {
            kept.grant = state;
            assert!(kept.abandoned_pieces("me", &hash).is_empty());
        }
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn expired_while_waiting_in_the_queue_stops_before_upload() {
        let dir = delivery_test_dir();
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let mut kept = Pending::confirmed(&link);
        // Two seconds left when the queue opened, then five spent on an earlier row.
        let queued = unix_now() - 5;
        kept.saved_at = queued + 2 - PENDING_TTL_SECS;
        assert!(kept.is_live(queued));
        assert!(kept.consent_left(Duration::from_secs(queued + 5)).is_err());
        let error = kept
            .post_claim(&store, "me", &request, &[3; 80], "caps", &mut Vec::new())
            .await
            .err()
            .expect("expired approval");
        assert!(error.to_string().contains("approval expired"));
        assert!(kept.sealed_claim.is_none());
        assert!(kept_approval(&store, "me", &hash).unwrap().is_none());
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_fresh_upload_window_does_not_extend_consent() {
        let dir = delivery_test_dir();
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let mut kept = Pending::confirmed(&link);
        kept.saved_at -= PENDING_TTL_SECS - 1;
        let window = DeliveryWindow::start();
        let cutoff = Duration::from_secs(kept.saved_at + PENDING_TTL_SECS - 5);
        let budget = |now| DeliveryWindow::grant_budget(window.remaining(kept.consent_left(now)?)?);
        assert!(budget(cutoff).is_ok());
        assert!(budget(cutoff + Duration::from_millis(1)).is_err());
        send_grant(&store, "me", &request, kept, window, async {
            panic!("started a grant with only one second of consent");
        })
        .await
        .unwrap_err();
        // Even an Unconfirmed write followed by a rollback would leave a row.
        assert!(kept_approval(&store, "me", &hash).unwrap().is_none());
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_short_window_defers_before_polling_and_quota_rejection_saves_the_delay() {
        let dir = delivery_test_dir();
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let open = || open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let saved = || kept_approval(&open(), "me", &hash).unwrap().unwrap();
        let mut kept = Pending::confirmed(&link);
        let sealed = kept
            .prepare_claim(&open(), "me", &request, &[3; 80], "caps")
            .unwrap()
            .unwrap();
        send_grant(
            &open(),
            "me",
            &request,
            kept,
            DeliveryWindow::almost_elapsed(),
            async {
                panic!("started with no time for a grant");
            },
        )
        .await
        .unwrap_err();
        assert_eq!(saved().grant, GrantDelivery::Unsent);
        let before = unix_now();
        let rejection = async {
            assert_eq!(saved().grant, GrantDelivery::Unconfirmed);
            Err(RequestError::Server {
                status: reqwest::StatusCode::TOO_MANY_REQUESTS,
                message: "private message".into(),
                retry_after: Some(std::time::Duration::from_secs(5)),
            }
            .into())
        };
        let error = send_grant(
            &open(),
            "me",
            &request,
            saved(),
            DeliveryWindow::start(),
            rejection,
        )
        .await
        .unwrap_err();
        assert!(!error.to_string().contains("private message"));
        let deferred = saved();
        assert_eq!(deferred.grant, GrantDelivery::Unsent);
        assert!(deferred.retry_at.unwrap() >= before + 6);
        assert_eq!(
            deferred.sealed_claim.unwrap().body,
            URL_SAFE_NO_PAD.encode(sealed)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn validation_can_retry_but_an_uncertain_grant_cannot() {
        use pubky::errors::AuthError;

        let dir = delivery_test_dir();
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let saved = || kept_approval(&store, "me", &hash).unwrap().unwrap();
        let invalid = async { Err(AuthError::Validation("bad link".into()).into()) };
        send_grant(
            &store,
            "me",
            &request,
            Pending::confirmed(&link),
            DeliveryWindow::start(),
            invalid,
        )
        .await
        .unwrap_err();
        assert_eq!(saved().grant, GrantDelivery::Unsent);
        // Nobody listens there any more, so the post never left.
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .unwrap();
        let unconnected = async {
            let post = reqwest::Client::new().post(format!("http://{closed}/"));
            Err(post.send().await.unwrap_err().into())
        };
        let error = send_grant(
            &store,
            "me",
            &request,
            saved(),
            DeliveryWindow::start(),
            unconnected,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("dispatch-pending/retry: "));
        assert_eq!(saved().grant, GrantDelivery::Unsent);
        let started = async {
            // A revocation is saved either before the grant starts, which stops it, or after.
            assert!(KEPT.try_lock().is_err());
            Ok(())
        };
        send_grant(
            &store,
            "me",
            &request,
            saved(),
            DeliveryWindow::start(),
            started,
        )
        .await
        .unwrap();
        assert_eq!(saved().grant, GrantDelivery::Sent);

        // Once the app is revoked, the SDK doesn't get to post on a connection that opens.
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let (saved_in, client_id) = (store.clone(), request.auth.client_id.clone());
        let connecting = async move {
            tokio::task::yield_now().await;
            let revoke = move || set_revoking(&saved_in, "me", &client_id, true).unwrap();
            tokio::task::spawn_blocking(revoke).await.unwrap();
            panic!("the grant is posted after its app was revoked")
        };
        let error = send_grant(
            &store,
            "me",
            &request,
            Pending::confirmed(&link),
            DeliveryWindow::start(),
            connecting,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("dispatch-pending/unconfirmed: "));
        let kept = kept_approval(&store, "me", &hash).unwrap().unwrap();
        assert_eq!(kept.grant, GrantDelivery::Unconfirmed);
        set_revoking(&store, "me", &request.auth.client_id, false).unwrap();

        for status in [
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            reqwest::StatusCode::GATEWAY_TIMEOUT,
        ] {
            let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
            let request = EnrollmentRequest::parse(&link).unwrap();
            let uncertain = async {
                Err(RequestError::Server {
                    status,
                    message: "no reply".into(),
                    retry_after: None,
                }
                .into())
            };
            let error = send_grant(
                &store,
                "me",
                &request,
                Pending::confirmed(&link),
                DeliveryWindow::start(),
                uncertain,
            )
            .await
            .unwrap_err();
            assert!(error.to_string().contains("dispatch-pending/unconfirmed: "));
            let kept = kept_approval(&store, "me", &hash).unwrap().unwrap();
            assert_eq!(kept.grant, GrantDelivery::Unconfirmed);
        }
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_grant_is_not_posted_once_its_hour_ended_while_it_waited() {
        let dir = delivery_test_dir();
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let expire = an_hour_passes();
        let connecting = async move {
            let (connected, connects) = tokio::sync::oneshot::channel();
            std::thread::spawn(move || {
                // The poll that goes on with the grant waits for this one's turn to end.
                let _kept = kept_lock();
                connected.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(500));
                expire();
            });
            connects.await.unwrap();
            panic!("the grant is posted after its approval's hour")
        };
        let kept = Pending::confirmed(&link);
        let window = DeliveryWindow::start();
        let sent = send_grant(&store, "me", &request, kept, window, connecting).await;
        let error = sent.unwrap_err().to_string();
        assert!(error.contains("dispatch-pending/unconfirmed: "), "{error}");
        let kept = kept_approval(&store, "me", &hash).unwrap().unwrap();
        assert_eq!(kept.grant, GrantDelivery::Unconfirmed);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The signer an approval creates at `origin`, before its first enrollment.
    async fn unenrolled_signer(
        store: &Arc<SqliteStore>,
        keypair: &Keypair,
        home: &Arc<RootHomeserver>,
        origin: &str,
    ) -> Result<Signer, PubkyCoreError> {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let mut kept = Pending::confirmed(&link);
        kept.origin_shown = Some(origin.into());
        let request = EnrollmentRequest::parse(&link)?;
        open_or_create(store, keypair, home, &request, &kept, &mut Vec::new()).await
    }

    /// The Dispatch and the Homeserver every install of one identity uses.
    struct Scripted {
        dispatch: Arc<pubky_dispatch_client::testing::ScriptedDispatch>,
        files: Arc<pubky_dispatch_client::testing::TestHomeserver>,
        clock: Arc<pubky_dispatch_client::clock::TestClock>,
        transport: Arc<pubky_dispatch_client::transport::MockTransport>,
    }

    impl Scripted {
        fn new(keypair: &Keypair) -> Self {
            Self::at(keypair, pubky_dispatch_client::testing::DISPATCH_ORIGIN)
        }

        fn at(keypair: &Keypair, origin: &str) -> Self {
            use pubky_dispatch_client::testing::{ScriptedDispatch, TestHomeserver, START_MS};

            let key = pubky_dispatch_core::keys::IdentityKey::from_secret(keypair.secret());
            let clock = Arc::new(pubky_dispatch_client::clock::TestClock::new(START_MS));
            let dispatch = ScriptedDispatch::unenrolled_at(&key, [9; 32], clock.clone(), origin);
            Self {
                transport: dispatch.transport(),
                dispatch,
                files: Arc::new(TestHomeserver::new()),
                clock,
            }
        }

        fn env(&self, store: &Arc<SqliteStore>) -> SignerEnv {
            // The signer reads and writes files for just its own identity.
            struct Home {
                files: Arc<pubky_dispatch_client::testing::TestHomeserver>,
                identity: [u8; 32],
            }
            impl Homeserver for Home {
                fn get(
                    &self,
                    path: &str,
                ) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
                    Box::pin(std::future::ready(Ok(self.files.file(self.identity, path))))
                }
                fn put(
                    &self,
                    path: &str,
                    bytes: Vec<u8>,
                ) -> BoxFuture<'_, Result<(), TransportError>> {
                    self.files.put(self.identity, path, bytes);
                    Box::pin(std::future::ready(Ok(())))
                }
                fn delete(&self, path: &str) -> BoxFuture<'_, Result<(), TransportError>> {
                    self.files.remove(self.identity, path);
                    Box::pin(std::future::ready(Ok(())))
                }
            }

            SignerEnv {
                store: StoreHandle::inline(store.clone()),
                clock: self.clock.clone(),
                transport: self.transport.clone(),
                homeserver: Arc::new(Home {
                    files: self.files.clone(),
                    identity: self.dispatch.identity(),
                }),
                protocols: paykit_protocols().unwrap(),
            }
        }

        /// A new signer on `store`, before its first enrollment.
        async fn create(&self, store: &Arc<SqliteStore>, keypair: &Keypair) -> Signer {
            self.create_over(store, keypair, self.transport.clone())
                .await
        }

        /// Leave an install on `store` whose first enrollment didn't get to the Dispatch.
        async fn begin_enrolling(&self, store: &Arc<SqliteStore>, keypair: &Keypair) {
            let mut signer = self.create(store, keypair).await;
            self.dispatch
                .fail_next(pubky_dispatch_client::testing::Fault::Unreachable {
                    path: "/v1/enroll".into(),
                    after: 0,
                });
            signer.resume().await.unwrap_err();
            assert_eq!(signer.status(), SignerStatus::Enrolling);
            signer.close().await.unwrap();
        }

        async fn create_over(
            &self,
            store: &Arc<SqliteStore>,
            keypair: &Keypair,
            transport: Arc<dyn Transport>,
        ) -> Signer {
            let env = SignerEnv {
                transport,
                ..self.env(store)
            };
            let origin = pubky_dispatch_client::testing::DISPATCH_ORIGIN;
            Signer::create(env, keyring(keypair).unwrap(), origin)
                .await
                .unwrap()
        }

        /// The user has another install, with its records in `store`, take over as the signer.
        async fn take_over(&self, store: &Arc<SqliteStore>, keypair: &Keypair) -> Signer {
            let confirmed = UserConfirmed::shown_and_confirmed();
            let mut other =
                Signer::restore_new(self.env(store), keyring(keypair).unwrap(), confirmed)
                    .await
                    .unwrap();
            other.resume().await.unwrap();
            assert_eq!(other.status(), SignerStatus::Signing);
            other
        }

        /// The Dispatch can't be reached for the next version of `identity.json`.
        fn lose_next_version(&self) {
            self.dispatch
                .fail_next(pubky_dispatch_client::testing::Fault::Unreachable {
                    path: "/identity".into(),
                    after: 0,
                });
        }
    }

    /// A Dispatch whose next answer waits for what [`Waiting::before_next_answer`] set.
    struct Waiting {
        dispatch: Arc<dyn Transport>,
        until: std::sync::Mutex<Option<BoxFuture<'static, ()>>>,
    }

    impl Waiting {
        fn before_next_answer(
            &self,
            until: impl std::future::Future<Output = ()> + Send + 'static,
        ) {
            *self.until.lock().unwrap() = Some(Box::pin(until));
        }
    }

    impl Transport for Waiting {
        fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
            Box::pin(async move {
                let until = self.until.lock().unwrap().take();
                if let Some(until) = until {
                    until.await;
                }
                self.dispatch.send(request).await
            })
        }

        fn send_before<'a>(
            &'a self,
            request: Request,
            first: &'a FirstSend,
        ) -> BoxFuture<'a, Result<Response, TransportError>> {
            self.dispatch.send_before(request, first)
        }

        fn sleep(&self, ms: u64) -> BoxFuture<'static, ()> {
            self.dispatch.sleep(ms)
        }
    }

    async fn scripted_signer(
        store: &Arc<SqliteStore>,
        keypair: &Keypair,
    ) -> (
        Signer,
        Arc<pubky_dispatch_client::testing::ScriptedDispatch>,
    ) {
        let scripted = Scripted::new(keypair);
        let mut signer = scripted.create(store, keypair).await;
        signer.resume().await.unwrap();
        (signer, scripted.dispatch)
    }

    #[tokio::test]
    async fn an_identity_enrolled_by_another_app_with_the_same_phrase_stays_with_that_app() {
        use crate::keypair::{generate_mnemonic, mnemonic_to_keypair};

        let dir = std::env::temp_dir().join(format!("dispatch-phrase-test-{}", unix_now_nanos()));
        let open = |name: &str| {
            let dir = dir.join(name);
            open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap()
        };
        let phrase = generate_mnemonic().unwrap();
        // Bitkit derived the identity from its wallet phrase and signs for it.
        let keypair = mnemonic_to_keypair(&phrase).unwrap();
        let scripted = Scripted::new(&keypair);
        let mut bitkit = scripted.create(&open("bitkit"), &keypair).await;
        bitkit.resume().await.unwrap();
        let files = || {
            let doc = scripted.files.identity_doc(&scripted.dispatch.identity());
            (doc.unwrap(), scripted.dispatch.applied().len())
        };
        let before = files();

        // The user types the phrase into this app, and an app asks to enroll here.
        let keypair = mnemonic_to_keypair(&phrase).unwrap();
        let identity = keypair.public_key().z32();
        let store = open("here");
        let mut signer = scripted.create(&store, &keypair).await;
        // Asking again changes nothing.
        for _ in 0..2 {
            let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
            let request = EnrollmentRequest::parse(&link).unwrap();
            keep_confirmed(&store, &identity, &request.hash, Pending::confirmed(&link)).unwrap();
            let error = approve_open(
                &mut signer,
                &keypair,
                &store,
                &identity,
                &request,
                pubky_dispatch_client::testing::DISPATCH_ORIGIN,
                &mut Vec::new(),
            )
            .await
            .unwrap_err()
            .to_string();
            assert!(
                error.contains("dispatch-refused/first-account-present: "),
                "{error}"
            );
            assert!(pending(&store, &identity).unwrap().is_empty());
            assert_eq!(files(), before);
        }
        signer.close().await.unwrap();
        // Still the signer: nothing took the role from it.
        bitkit.resume().await.unwrap();
        assert!(matches!(bitkit.status(), SignerStatus::Signing));
        bitkit.close().await.unwrap();
        drop(store);
        // The ID this install would sign with isn't one to restore by.
        assert_eq!(install_id(&keypair, dir.join("here")).await, None);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// What [`dispatch_install_id`] answers for the install whose records are in `dir`.
    async fn install_id(keypair: &Keypair, dir: PathBuf) -> Option<String> {
        let (secret, dir) = (hex::encode(keypair.secret()), dir.to_str().unwrap().into());
        let id = move || dispatch_install_id(secret, dir, "ab".repeat(32));
        tokio::task::spawn_blocking(id).await.unwrap().unwrap()
    }

    /// An inbox relay on loopback that takes every request: its URL, and how many it took.
    async fn loopback_relay() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        watched_relay(|_| {}).await
    }

    /// [`loopback_relay`], with `watch` told the method and path of each request before it is
    /// answered.
    async fn watched_relay(
        watch: impl FnMut(&str) + Send + 'static,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        answering_relay("200 OK", watch).await
    }

    /// [`watched_relay`] with this answer, a status line and any headers.
    async fn answering_relay(
        answer: &str,
        mut watch: impl FnMut(&str) + Send + 'static,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/inbox/", listener.local_addr().unwrap());
        let answer = format!("HTTP/1.1 {answer}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
        let posts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let taken = posts.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut read = Vec::new();
                loop {
                    let text = String::from_utf8_lossy(&read).to_ascii_lowercase();
                    let length = text
                        .split_once("content-length: ")
                        .and_then(|(_, rest)| rest.lines().next()?.trim().parse::<usize>().ok());
                    let body = read.windows(4).position(|end| end == b"\r\n\r\n");
                    if body.is_some_and(|at| read.len() >= at + 4 + length.unwrap_or(0)) {
                        break;
                    }
                    if socket.read_buf(&mut read).await.unwrap_or(0) == 0 {
                        break;
                    }
                }
                taken.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let read = String::from_utf8_lossy(&read);
                watch(read.split(" HTTP/").next().unwrap_or_default());
                let _ = socket.write_all(answer.as_bytes()).await;
            }
        });
        (url, posts)
    }

    #[tokio::test]
    async fn resume_counts_what_it_sends_and_never_forgets_an_unconfirmed_grant() {
        use pubky_dispatch_client::testing::DISPATCH_ORIGIN;
        use std::sync::atomic::Ordering::SeqCst;

        let dir = std::env::temp_dir().join(format!("dispatch-count-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (mut signer, _) = scripted_signer(&store, &keypair).await;
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = requests.clone();
        let watch = move |request: &str| seen.lock().unwrap().push(request.to_owned());
        let (relay, posts) = watched_relay(watch).await;
        let keep = |grant, age| {
            let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
            let mut kept =
                Pending::confirmed(&link.replace("https://httprelay.pubky.app/inbox/", &relay));
            kept.origin_shown = Some(DISPATCH_ORIGIN.into());
            kept.grant = grant;
            kept.saved_at -= age;
            save_pending(&store, &identity, &hash, &kept).unwrap();
            (kept.url, hash)
        };
        let (link, sent_now) = keep(GrantDelivery::Unsent, 0);
        let resumed = resume_kept(&mut signer, &keypair, &store, &identity, &mut Vec::new()).await;
        assert_eq!(resumed.unwrap(), 1);
        // Its claim, then exactly one grant and nothing more.
        let secret = EnrollmentRequest::parse(&link).unwrap().auth.secret;
        let claim = format!("POST /inbox/{}", claim_channel_id(&secret));
        let grant = URL_SAFE_NO_PAD.encode(blake3::hash(&secret).as_bytes());
        let grant = format!("POST /inbox/{grant}");
        {
            let requests = requests.lock().unwrap();
            assert_eq!(
                requests[requests.len() - 2..],
                [claim.clone(), grant.clone()]
            );
            assert_eq!(requests.iter().filter(|sent| **sent == grant).count(), 1);
            assert_eq!(requests.iter().filter(|sent| **sent == claim).count(), 1);
        }
        let sent = posts.load(SeqCst);
        // Granted by an earlier call: kept for its hour, for the same request.
        let (_, sent_before) = keep(GrantDelivery::Sent, 0);
        keep(GrantDelivery::Sent, PENDING_TTL_SECS);
        let (link, hash) = keep(GrantDelivery::Unconfirmed, PENDING_TTL_SECS);

        for _ in 0..2 {
            let resumed =
                resume_kept(&mut signer, &keypair, &store, &identity, &mut Vec::new()).await;
            assert_eq!(resumed.unwrap(), 0);
            let left = pending(&store, &identity).unwrap();
            let left: std::collections::BTreeSet<_> = left.iter().map(|(hash, _)| *hash).collect();
            assert_eq!(left, [sent_now, sent_before, hash].into());
        }
        // Confirmed again after its hour, the same request still gets no second grant.
        let request = EnrollmentRequest::parse(&link).unwrap();
        keep_confirmed(&store, &identity, &hash, Pending::confirmed(&link)).unwrap();
        let error = approve_open(
            &mut signer,
            &keypair,
            &store,
            &identity,
            &request,
            DISPATCH_ORIGIN,
            &mut Vec::new(),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("dispatch-pending/unconfirmed: "), "{error}");
        assert_eq!(posts.load(SeqCst), sent);
        signer.close().await.unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The user confirms the review of `link`, made at the scripted Dispatch.
    fn confirm(
        signer: &Signer,
        store: &Arc<SqliteStore>,
        identity: &str,
        link: &str,
    ) -> Result<EnrollmentRequest, PubkyCoreError> {
        let request = EnrollmentRequest::parse(link)?;
        note_listed(store, identity, signer)?;
        let renewed = noted_listed(store, identity, &request.app_request.body().app_id)?;
        let mut confirmed = Pending::confirmed(link);
        confirmed.renews_shown = renewed.is_some();
        confirmed.renews_certificate_shown = renewed.map(hex::encode);
        confirmed.origin_shown = Some(pubky_dispatch_client::testing::DISPATCH_ORIGIN.into());
        keep_confirmed(store, identity, &request.hash, confirmed)?;
        Ok(request)
    }

    /// [`resume_open`], with how many approvals it delivered, or the first thing that failed.
    async fn resume_kept(
        signer: &mut Signer,
        keypair: &Keypair,
        store: &Arc<SqliteStore>,
        identity: &str,
        pieces: &mut Abandoned,
    ) -> Result<u32, PubkyCoreError> {
        let mut tried = Vec::new();
        resume_open(signer, keypair, store, identity, &mut tried, pieces).await?;
        delivered(tried)
    }

    /// How many of the approvals `tried` were delivered, or the first thing that failed.
    fn delivered(tried: Vec<Tried>) -> Result<u32, PubkyCoreError> {
        let delivered: Result<Vec<()>, _> = tried.into_iter().map(|(_, tried)| tried).collect();
        Ok(u32::try_from(delivered?.len()).unwrap())
    }

    /// The user confirms the review of `link` and approves it at the scripted Dispatch.
    async fn confirm_and_approve(
        signer: &mut Signer,
        keypair: &Keypair,
        store: &Arc<SqliteStore>,
        link: &str,
    ) -> Result<(), PubkyCoreError> {
        let shown = pubky_dispatch_client::testing::DISPATCH_ORIGIN;
        let identity = keypair.public_key().z32();
        let request = confirm(signer, store, &identity, link)?;
        let pieces = &mut Vec::new();
        approve_open(signer, keypair, store, &identity, &request, shown, pieces).await
    }

    #[tokio::test]
    async fn the_same_request_is_answered_once_until_the_app_is_revoked() {
        use std::sync::atomic::Ordering::SeqCst;

        let dir = std::env::temp_dir().join(format!("dispatch-same-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (mut signer, _) = scripted_signer(&store, &keypair).await;
        let (relay, posts) = loopback_relay().await;
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
        let request = EnrollmentRequest::parse(&link).unwrap();
        // The user scans it again, with a resume in between: answered once, one app.
        let mut sent = 0;
        for round in 0..3 {
            confirm_and_approve(&mut signer, &keypair, &store, &link)
                .await
                .unwrap();
            if round == 0 {
                sent = posts.load(SeqCst);
            }
            assert_eq!(posts.load(SeqCst), sent);
            assert_eq!(signer.apps().unwrap().len(), 1);
            if round == 1 {
                // Granted on a clock two minutes fast, corrected since.
                let mut kept = kept_approval(&store, &identity, &hash).unwrap().unwrap();
                kept.saved_at += 2 * 60;
                save_pending(&store, &identity, &hash, &kept).unwrap();
            }
            let resumed =
                resume_kept(&mut signer, &keypair, &store, &identity, &mut Vec::new()).await;
            assert_eq!(resumed.unwrap(), 0);
        }
        // Revoked, the same request brings nothing back.
        put_revoking(&store, &identity, "to.bitkit", true).unwrap();
        revoke_open(&mut signer, &store, &identity, "to.bitkit", &mut Vec::new())
            .await
            .unwrap();
        assert!(is_refusal(
            &stop_revoked(&store, &identity, &request).unwrap_err()
        ));
        let again = confirm_and_approve(&mut signer, &keypair, &store, &link).await;
        assert!(is_refusal(&again.unwrap_err()));
        assert_eq!(posts.load(SeqCst), sent);
        let apps = signer.apps().unwrap();
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].standing, AppStanding::Removed);
        assert!(kept_approval(&store, &identity, &hash).unwrap().is_none());
        signer.close().await.unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_large_approval_posts_its_pieces_first_and_the_index_last() {
        use std::io::{BufRead, BufReader, Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let relay = format!("http://{}/inbox/", listener.local_addr().unwrap());
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let sealed = seal_claim(&[1; 3000], &request.auth.secret).unwrap();
        let server = std::thread::spawn(move || {
            [(); 3].map(|()| {
                let (mut socket, _) = listener.accept().unwrap();
                let mut input = BufReader::new(&socket);
                let (mut path, mut length) = (String::new(), 0);
                for line in input.by_ref().lines().map(Result::unwrap) {
                    if let Some(posted) = line.strip_prefix("POST ") {
                        path = posted.split(' ').next().unwrap().to_owned();
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length: ")
                    {
                        length = value.parse().unwrap();
                    }
                    if line.is_empty() {
                        break;
                    }
                }
                let mut body = vec![0; length];
                input.read_exact(&mut body).unwrap();
                let reply = b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 0\r\n\r\n";
                socket.write_all(reply).unwrap();
                (path, body)
            })
        });
        let client = RelayClient::new().unwrap();
        let consent_left = || Ok(std::time::Duration::MAX);
        request
            .post_sealed(&client, &sealed, consent_left)
            .await
            .unwrap();

        let [first, second, (path, index)] = server.join().unwrap();
        assert_eq!(path, request.claim_channel().unwrap().to_url().path());
        let index = request.open_body(&index).unwrap();
        let mut expected = b"PKA1".to_vec();
        expected.extend((sealed.len() as u32).to_be_bytes());
        expected.extend(2u16.to_be_bytes());
        expected.extend(blake3::hash(&sealed).as_bytes());
        assert_eq!(index, expected);
        // The pieces go out together, on channels of their own.
        let channels: Vec<_> = request.piece_channels(&sealed).collect();
        let pieces = channels.iter().map(|channel| {
            let path = channel.to_url().path().to_owned();
            let sent = [&first, &second].into_iter().find(|sent| sent.0 == path);
            sent.unwrap().1.clone()
        });
        assert_eq!(pieces.collect::<Vec<_>>().concat(), sealed);
    }

    /// What a shop asks for: its own requests, its settlements and the contacts.
    const SHOP: [&str; 3] = [
        "paykit_request:k3f9mq7x2bta8hnc",
        "paykit_settlements",
        "paykit_contacts",
    ];

    #[test]
    fn a_shop_link_that_also_asks_for_a_bitcoin_account_is_reviewed() {
        let (link, hash) = client_link("shop.example", &SHOP);
        // The account is Bitkit's to answer: it changes nothing about the approval here.
        let link = format!("{link}&x-bitkit-claim=watch-only-account-v1");
        assert_eq!(EnrollmentRequest::parse(&link).unwrap().hash, hash);
        let identity = Keypair::random().public_key().z32();
        let review =
            dispatch_review_request(link.clone(), identity, String::new(), String::new()).unwrap();
        let review: DispatchEnrollmentReview = serde_json::from_str(&review).unwrap();
        assert_eq!(review.scopes, SHOP);
        assert_eq!(
            review.capabilities,
            format!("/pub/pubky-dispatch/v1/apps/{}.json:rw", review.app_id)
        );
    }

    /// The app registers at the Dispatch with its certificate, as it does once it has its claim.
    fn join(
        dispatch: &pubky_dispatch_client::testing::ScriptedDispatch,
        keys: &pubky_dispatch_core::keys::AppKeys,
        signer: &Signer,
    ) {
        use pubky_dispatch_core::ops::OpKind;
        use pubky_dispatch_core::records::{AppRecord, AppRecordBody};

        let apps = signer.apps().unwrap();
        let app = apps.iter().find(|app| app.app_id == keys.app_id_bytes());
        let cert = app.unwrap().cert.as_ref().unwrap();
        let body = AppRecordBody::new(cert, Vec::new(), cert.issued_at());
        let record = AppRecord::sign(keys, body).unwrap().signed().clone();
        dispatch.app_op(keys, OpKind::AppPut { record }).unwrap();
    }

    #[tokio::test]
    async fn an_app_that_connects_again_gets_its_renewed_certificate_and_stays_one_app() {
        use std::sync::atomic::Ordering::SeqCst;

        let dir = std::env::temp_dir().join(format!("dispatch-again-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (mut signer, dispatch) = scripted_signer(&store, &keypair).await;
        let (relay, posts) = loopback_relay().await;
        let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
        let mut listed = Vec::new();
        for _ in 0..2 {
            let sent = posts.load(SeqCst);
            let (link, hash) = app_link(&keys, "shop.example", &SHOP);
            let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
            confirm_and_approve(&mut signer, &keypair, &store, &link)
                .await
                .unwrap();
            assert!(posts.load(SeqCst) > sent);
            let apps = signer.apps().unwrap();
            assert_eq!(apps.len(), 1);
            assert_eq!(apps[0].app_id, keys.app_id_bytes());
            assert_eq!(
                enrolled_apps(&store, &identity, "shop.example").unwrap(),
                [keys.app_id_bytes()]
            );
            // The claim it got holds the certificate listed now.
            let kept = kept_approval(&store, &identity, &hash).unwrap().unwrap();
            let sealed = URL_SAFE_NO_PAD
                .decode(kept.sealed_claim.unwrap().body)
                .unwrap();
            let request = EnrollmentRequest::parse(&link).unwrap();
            let claim = request.open_body(&sealed).unwrap();
            let approval: serde_json::Value =
                serde_json::from_slice(&claim[..claim.len() - 64]).unwrap();
            let cert: SignedDoc = serde_json::from_value(approval["cert"].clone()).unwrap();
            assert_eq!(Some(cert.doc_hash().unwrap()), apps[0].listed_cert);
            listed.push(apps[0].listed_cert);
            join(&dispatch, &keys, &signer);
        }
        assert_ne!(listed[0], listed[1]);
        signer.close().await.unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_shop_label_is_free_once_the_app_that_holds_it_is_disconnected() {
        use pubky_dispatch_core::keys::AppKeys;
        use std::sync::atomic::Ordering::SeqCst;

        const TAKEN: &str = "dispatch-refused/label-taken: shop.example";
        let (relay, posts) = loopback_relay().await;
        let link = |keys: &AppKeys, client: &str, scopes: &[&str]| {
            let (link, _) = app_link(keys, client, scopes);
            link.replace("https://httprelay.pubky.app/inbox/", &relay)
        };
        // The shop's app used its approval, or never did.
        for joined in [true, false] {
            let dir = std::env::temp_dir().join(format!("dispatch-label-{}", unix_now_nanos()));
            let (path, key) = (dir.to_str().unwrap().to_owned(), "ab".repeat(32));
            let store = open_store(&path, &key).unwrap();
            let keypair = Keypair::random();
            let identity = keypair.public_key().z32();
            let enrolled =
                || dispatch_enrolled_apps(identity.clone(), path.clone(), key.clone()).unwrap();
            let (mut signer, dispatch) = scripted_signer(&store, &keypair).await;
            let [shop, back, other] = [(); 3].map(|()| AppKeys::generate().unwrap());
            let first = link(&shop, "shop.example", &SHOP);
            confirm_and_approve(&mut signer, &keypair, &store, &first)
                .await
                .unwrap();
            if joined {
                join(&dispatch, &shop, &signer);
                let renewal = link(&shop, "shop.example", &SHOP);
                confirm_and_approve(&mut signer, &keypair, &store, &renewal)
                    .await
                    .unwrap();
            }
            // Another shop's label is free.
            let free = ["paykit_request:n4d8qk2r7xwbz3tc", SHOP[1], SHOP[2]];
            let free = link(&other, "other.example", &free);
            confirm_and_approve(&mut signer, &keypair, &store, &free)
                .await
                .unwrap();
            assert_eq!(enrolled(), ["other.example", "shop.example"]);

            // The shop with new keys, or another app under its label.
            let sent = posts.load(SeqCst);
            let back = link(&back, "shop.example", &SHOP);
            let fake = AppKeys::generate().unwrap();
            for link in [&back, &link(&fake, "fake.example", &SHOP)] {
                let refused = confirm_and_approve(&mut signer, &keypair, &store, link).await;
                let error = refused.unwrap_err().to_string();
                assert!(error.contains(TAKEN), "{error}");
            }
            assert_eq!(posts.load(SeqCst), sent);
            assert_eq!(enrolled(), ["other.example", "shop.example"]);
            assert_eq!(signer.apps().unwrap().len(), 2);

            // Disconnected, its label is free: the same link connects.
            put_revoking(&store, &identity, "shop.example", true).unwrap();
            assert_eq!(enrolled(), ["other.example"]);
            revoke_open(
                &mut signer,
                &store,
                &identity,
                "shop.example",
                &mut Vec::new(),
            )
            .await
            .unwrap();
            assert_eq!(enrolled(), ["other.example"]);
            confirm_and_approve(&mut signer, &keypair, &store, &back)
                .await
                .unwrap();
            assert_eq!(enrolled(), ["other.example", "shop.example"]);
            signer.close().await.unwrap();
            drop(store);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[tokio::test]
    async fn an_app_being_revoked_is_listed_under_none_of_its_client_ids() {
        use pubky_dispatch_core::keys::AppKeys;

        let dir = std::env::temp_dir().join(format!("dispatch-leaving-{}", unix_now_nanos()));
        let (path, key) = (dir.to_str().unwrap().to_owned(), "ab".repeat(32));
        let store = open_store(&path, &key).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (mut signer, dispatch) = scripted_signer(&store, &keypair).await;
        let (relay, _) = loopback_relay().await;
        let [shop, other] = [(); 2].map(|()| AppKeys::generate().unwrap());
        // One app renewed under two more client IDs, and one of these has another app, too.
        let clients = ["shop.example", "shop.renamed", "shop.both"];
        let approvals = clients.map(|client| (&shop, client));
        for (keys, client) in approvals.into_iter().chain([(&other, "shop.both")]) {
            let (link, _) = app_link(keys, client, &["paykit_pay", "paykit_contacts"]);
            let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
            confirm_and_approve(&mut signer, &keypair, &store, &link)
                .await
                .unwrap();
            join(&dispatch, keys, &signer);
        }
        signer.close().await.unwrap();
        let enrolled = || {
            let mut apps =
                dispatch_enrolled_apps(identity.clone(), path.clone(), key.clone()).unwrap();
            apps.sort();
            apps
        };
        assert_eq!(enrolled(), ["shop.both", "shop.example", "shop.renamed"]);
        // The user disconnects it, and the Dispatch can't be reached.
        let kept = keep_revocation(&store, &identity, "shop.example", None).unwrap();
        assert!(matches!(kept, Revocation::Kept(_)));
        assert_eq!(enrolled(), ["shop.both"]);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_label_stays_with_its_app_until_the_dispatch_took_the_revocation() {
        use pubky_dispatch_core::keys::AppKeys;

        let dir = std::env::temp_dir().join(format!("dispatch-held-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (mut signer, dispatch) = scripted_signer(&store, &keypair).await;
        let (relay, _) = loopback_relay().await;
        let [shop, other] = [(); 2].map(|()| AppKeys::generate().unwrap());
        let link = |keys: &AppKeys, client: &str| {
            let (link, _) = app_link(keys, client, &SHOP);
            link.replace("https://httprelay.pubky.app/inbox/", &relay)
        };
        confirm_and_approve(&mut signer, &keypair, &store, &link(&shop, "shop.example"))
            .await
            .unwrap();
        join(&dispatch, &shop, &signer);
        let lose_revocation = || {
            dispatch.fail_next(pubky_dispatch_client::testing::Fault::Unreachable {
                path: "/revoke".into(),
                after: 0,
            });
        };
        let served = |signer: &Signer| -> Vec<[u8; 16]> {
            let apps = signer.apps().unwrap();
            let served = apps.iter().filter(|app| app.listed_cert.is_some());
            served.map(|app| app.app_id).collect()
        };

        // The user disconnects the shop, but the Dispatch can't be reached.
        put_revoking(&store, &identity, "shop.example", true).unwrap();
        lose_revocation();
        let pieces = &mut Vec::new();
        revoke_open(&mut signer, &store, &identity, "shop.example", pieces)
            .await
            .unwrap_err();
        // Another app asks for its label: the revocation is tried again, in vain.
        lose_revocation();
        let link = link(&other, "other.example");
        let waits = confirm_and_approve(&mut signer, &keypair, &store, &link).await;
        assert_eq!(served(&signer), [shop.app_id_bytes()]);
        let error = waits.unwrap_err().to_string();
        assert!(error.contains("dispatch-pending/retry: "), "{error}");
        // The user tries once more: the shop is cut off first.
        confirm_and_approve(&mut signer, &keypair, &store, &link)
            .await
            .unwrap();
        assert_eq!(served(&signer), [other.app_id_bytes()]);
        assert!(!revoking(&store, &identity, "shop.example").unwrap());
        signer.close().await.unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_failed_revocation_holds_back_only_a_request_for_its_label() {
        use pubky_dispatch_core::keys::AppKeys;

        let dir = std::env::temp_dir().join(format!("dispatch-hold-test-{}", unix_now_nanos()));
        let (path, key) = (dir.to_str().unwrap().to_owned(), "ab".repeat(32));
        let store = open_store(&path, &key).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (mut signer, dispatch) = scripted_signer(&store, &keypair).await;
        let (relay, _) = loopback_relay().await;
        let [shop, sent, late, free, waits] = [(); 5].map(|()| AppKeys::generate().unwrap());
        let link = |keys: &AppKeys, client: &str, scopes: &[&str]| {
            let (link, hash) = app_link(keys, client, scopes);
            let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
            (link, hash)
        };
        let plain = ["paykit_pay", "paykit_contacts"];
        let unreachable = |path: &str| {
            dispatch.fail_next(pubky_dispatch_client::testing::Fault::Unreachable {
                path: path.into(),
                after: 0,
            });
        };
        let kept = |hash: &[u8; 32]| kept_approval(&store, &identity, hash).unwrap();
        let expire = |hash: &[u8; 32]| {
            let mut old = kept(hash).unwrap();
            old.saved_at -= PENDING_TTL_SECS + 1;
            save_pending(&store, &identity, hash, &old).unwrap();
        };
        let (first, _) = link(&shop, "shop.example", &SHOP);
        confirm_and_approve(&mut signer, &keypair, &store, &first)
            .await
            .unwrap();
        join(&dispatch, &shop, &signer);
        // One got its grant and one was never signed, both more than an hour ago. Two wait, one
        // of them for the shop's label.
        let (sent_link, sent) = link(&sent, "sent.example", &plain);
        confirm_and_approve(&mut signer, &keypair, &store, &sent_link)
            .await
            .unwrap();
        let (late_link, late) = link(&late, "late.example", &plain);
        unreachable("/apps");
        confirm_and_approve(&mut signer, &keypair, &store, &late_link)
            .await
            .unwrap_err();
        expire(&sent);
        expire(&late);
        let (free_link, _) = link(&free, "free.example", &plain);
        confirm(&signer, &store, &identity, &free_link).unwrap();
        let (waits_link, waiting) = link(&waits, "waits.example", &SHOP);
        confirm(&signer, &store, &identity, &waits_link).unwrap();

        // The user disconnects the shop, but the Dispatch can't be reached for it.
        put_revoking(&store, &identity, "shop.example", true).unwrap();
        unreachable("/revoke");
        let pieces = &mut Vec::new();
        let failed = resume_kept(&mut signer, &keypair, &store, &identity, pieces).await;
        let error = failed.unwrap_err().to_string();
        assert!(error.contains("dispatch-pending/retry: "), "{error}");
        let enrolled =
            || dispatch_enrolled_apps(identity.clone(), path.clone(), key.clone()).unwrap();
        assert_eq!(enrolled(), ["free.example", "sent.example"]);
        assert!(kept(&sent).is_none() && kept(&late).is_none());
        let signed = |signer: &Signer, keys: &AppKeys| {
            let apps = signer.apps().unwrap();
            apps.iter().any(|app| app.app_id == keys.app_id_bytes())
        };
        assert!(signed(&signer, &free) && !signed(&signer, &waits));
        assert!(kept(&waiting).is_some());
        // The next resume finds the label free.
        let resumed = resume_kept(&mut signer, &keypair, &store, &identity, pieces).await;
        assert_eq!(resumed.unwrap(), 1);
        assert!(signed(&signer, &waits));
        signer.close().await.unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_renewal_that_comes_to_nothing_leaves_no_other_client_enrolled() {
        use pubky_dispatch_core::keys::AppKeys;

        let dir = std::env::temp_dir().join(format!("dispatch-client-test-{}", unix_now_nanos()));
        let (path, key) = (dir.to_str().unwrap().to_owned(), "ab".repeat(32));
        let store = open_store(&path, &key).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let enrolled =
            || dispatch_enrolled_apps(identity.clone(), path.clone(), key.clone()).unwrap();
        let (mut signer, dispatch) = scripted_signer(&store, &keypair).await;
        let (relay, _) = loopback_relay().await;
        let link = |keys: &AppKeys, client: &str, scopes: &[&str]| {
            let (link, _) = app_link(keys, client, scopes);
            link.replace("https://httprelay.pubky.app/inbox/", &relay)
        };
        let [shop, other] = [(); 2].map(|()| AppKeys::generate().unwrap());
        let label = ["paykit_request:n4d8qk2r7xwbz3tc", SHOP[1], SHOP[2]];
        let first = link(&shop, "shop.example", &SHOP);
        confirm_and_approve(&mut signer, &keypair, &store, &first)
            .await
            .unwrap();
        join(&dispatch, &shop, &signer);
        let listed = signer.apps().unwrap()[0].listed_cert;

        // The shop's app renews under two other client IDs, and the Dispatch can't be read.
        let renewals = ["late.example", "new.example"].map(|client| link(&shop, client, &label));
        for renewal in &renewals {
            dispatch.fail_next(pubky_dispatch_client::testing::Fault::Unreachable {
                path: "/apps".into(),
                after: 0,
            });
            let failed = confirm_and_approve(&mut signer, &keypair, &store, renewal).await;
            let error = failed.unwrap_err().to_string();
            assert!(error.contains("dispatch-pending/retry: "), "{error}");
        }
        assert_eq!(signer.apps().unwrap()[0].listed_cert, listed);
        // Neither was signed: only a revocation still finds them.
        let revocable = || {
            ["late.example", "new.example"].map(|client| {
                let (path, key) = (path.clone(), key.clone());
                dispatch_app_enrolled(client.into(), identity.clone(), path, key).unwrap()
            })
        };
        assert_eq!(enrolled(), ["shop.example"]);
        assert_eq!(revocable(), [true, true]);
        // The hour of one is over, and another app gets the label the other one asks for.
        let late = EnrollmentRequest::parse(&renewals[0]).unwrap();
        let mut kept = kept_approval(&store, &identity, &late.hash)
            .unwrap()
            .unwrap();
        kept.saved_at -= PENDING_TTL_SECS + 1;
        save_pending(&store, &identity, &late.hash, &kept).unwrap();
        confirm_and_approve(
            &mut signer,
            &keypair,
            &store,
            &link(&other, "other.example", &label),
        )
        .await
        .unwrap();
        let refused = confirm_and_approve(&mut signer, &keypair, &store, &renewals[1]).await;
        let error = refused.unwrap_err().to_string();
        assert!(
            error.contains("dispatch-refused/label-taken: other.example"),
            "{error}"
        );
        let after_refusal = revocable();
        let resumed = resume_kept(&mut signer, &keypair, &store, &identity, &mut Vec::new()).await;
        assert_eq!(resumed.unwrap(), 0);
        assert_eq!([after_refusal, revocable()], [[true, false], [false; 2]]);
        assert_eq!(enrolled(), ["other.example", "shop.example"]);
        signer.close().await.unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_client_id_stays_enrolled_only_once_an_approval_of_it_was_signed() {
        use pubky_dispatch_core::keys::AppKeys;

        let (relay, _) = loopback_relay().await;
        let link = |keys: &AppKeys, client: &str, scopes: &[&str]| {
            let (link, hash) = app_link(keys, client, scopes);
            let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
            (link, hash)
        };
        let label = ["paykit_request:n4d8qk2r7xwbz3tc", SHOP[1], SHOP[2]];
        // Which client ID the shop's app renews with meanwhile: its first one, or the new one.
        let mut left = Vec::new();
        for renews_with in ["shop.example", "new.example"] {
            let dir = std::env::temp_dir().join(format!("dispatch-id-test-{}", unix_now_nanos()));
            let (path, key) = (dir.to_str().unwrap().to_owned(), "ab".repeat(32));
            let store = open_store(&path, &key).unwrap();
            let keypair = Keypair::random();
            let identity = keypair.public_key().z32();
            let enrolled =
                || dispatch_enrolled_apps(identity.clone(), path.clone(), key.clone()).unwrap();
            let (mut signer, dispatch) = scripted_signer(&store, &keypair).await;
            let [shop, other] = [(); 2].map(|()| AppKeys::generate().unwrap());
            let (first, _) = link(&shop, "shop.example", &SHOP);
            confirm_and_approve(&mut signer, &keypair, &store, &first)
                .await
                .unwrap();
            join(&dispatch, &shop, &signer);

            // Two renewals under the new client ID fail before they are signed.
            let failed = [(); 2].map(|()| link(&shop, "new.example", &label));
            for (link, _) in &failed {
                dispatch.fail_next(pubky_dispatch_client::testing::Fault::Unreachable {
                    path: "/apps".into(),
                    after: 0,
                });
                let error = confirm_and_approve(&mut signer, &keypair, &store, link).await;
                let error = error.unwrap_err().to_string();
                assert!(error.contains("dispatch-pending/retry: "), "{error}");
            }
            let (renewal, _) = link(&shop, renews_with, &SHOP);
            confirm_and_approve(&mut signer, &keypair, &store, &renewal)
                .await
                .unwrap();
            join(&dispatch, &shop, &signer);
            let (taken, _) = link(&other, "other.example", &label);
            confirm_and_approve(&mut signer, &keypair, &store, &taken)
                .await
                .unwrap();

            // The hour of one is over, and the newer renewal replaced the other: a resume drops both.
            let expire = |hash: &[u8; 32]| {
                let mut kept = kept_approval(&store, &identity, hash).unwrap().unwrap();
                kept.saved_at -= PENDING_TTL_SECS + 1;
                save_pending(&store, &identity, hash, &kept).unwrap();
            };
            let [(again, replaced), (_, expired)] = &failed;
            expire(expired);
            let pieces = &mut Vec::new();
            let resumed = resume_kept(&mut signer, &keypair, &store, &identity, pieces).await;
            let error = resumed.unwrap_err().to_string();
            assert!(error.contains("dispatch-refused/request: "), "{error}");
            for hash in [replaced, expired] {
                assert!(kept_approval(&store, &identity, hash).unwrap().is_none());
            }
            let after_resume = enrolled();
            // The user confirms one of them again, and it is refused now.
            let refused = confirm_and_approve(&mut signer, &keypair, &store, again).await;
            let error = refused.unwrap_err().to_string();
            assert!(
                error.contains("dispatch-refused/label-taken: other.example"),
                "{error}"
            );
            left.push([after_resume, enrolled()]);
            let (client, signed) = ("new.example", renews_with == "new.example");
            let revocable = dispatch_app_enrolled(client.into(), identity, path, key);
            assert_eq!(revocable.unwrap(), signed);
            signer.close().await.unwrap();
            drop(store);
            let _ = std::fs::remove_dir_all(dir);
        }
        let without = vec!["other.example", "shop.example"];
        let with = vec!["new.example", "other.example", "shop.example"];
        assert_eq!(left, [[without.clone(), without], [with.clone(), with]]);
    }

    /// A shop's app connected as `shop.example`, on an install that another one can take over
    /// from, and its links under other client IDs.
    struct ConnectedShop {
        dir: std::path::PathBuf,
        store: Arc<SqliteStore>,
        keypair: Keypair,
        identity: String,
        scripted: Scripted,
        signer: Signer,
        keys: pubky_dispatch_core::keys::AppKeys,
        relay: String,
    }

    impl ConnectedShop {
        async fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("dispatch-shop-{}", unix_now_nanos()));
            let path = dir.join("here");
            let store = open_store(path.to_str().unwrap(), &"ab".repeat(32)).unwrap();
            let keypair = Keypair::random();
            let scripted = Scripted::new(&keypair);
            let signer = scripted.create(&store, &keypair).await;
            let mut shop = Self {
                dir,
                store,
                identity: keypair.public_key().z32(),
                keypair,
                scripted,
                signer,
                keys: pubky_dispatch_core::keys::AppKeys::generate().unwrap(),
                relay: loopback_relay().await.0,
            };
            let link = shop.link("shop.example");
            shop.approve(&link).await.unwrap();
            join(&shop.scripted.dispatch, &shop.keys, &shop.signer);
            shop
        }

        fn link(&self, client: &str) -> String {
            self.link_of(&self.keys, client)
        }

        fn link_of(&self, keys: &pubky_dispatch_core::keys::AppKeys, client: &str) -> String {
            let (link, _) = app_link(keys, client, &SHOP);
            link.replace("https://httprelay.pubky.app/inbox/", &self.relay)
        }

        async fn approve(&mut self, link: &str) -> Result<(), String> {
            let approved = confirm_and_approve(&mut self.signer, &self.keypair, &self.store, link);
            approved.await.map_err(|error| error.to_string())
        }

        async fn resume(&mut self) -> Result<u32, String> {
            let (store, identity) = (&self.store, &self.identity);
            let pieces = &mut Vec::new();
            let resumed = resume_kept(&mut self.signer, &self.keypair, store, identity, pieces);
            resumed.await.map_err(|error| error.to_string())
        }

        /// The approval of `link` fails, before the signer signs it or once it did.
        async fn fail_to_approve(&mut self, link: &str, signed: bool) {
            match signed {
                true => self.scripted.lose_next_version(),
                false => self.scripted.dispatch.fail_next(
                    pubky_dispatch_client::testing::Fault::Unreachable {
                        path: "/apps".into(),
                        after: 0,
                    },
                ),
            }
            let error = self.approve(link).await.unwrap_err();
            assert!(error.contains("dispatch-pending/retry: "), "{error}");
        }

        fn enrolled(&self) -> Vec<String> {
            let path = self.dir.join("here").to_str().unwrap().to_owned();
            dispatch_enrolled_apps(self.identity.clone(), path, "ab".repeat(32)).unwrap()
        }

        fn revocable(&self, client: &str) -> bool {
            let path = self.dir.join("here").to_str().unwrap().to_owned();
            let (identity, key) = (self.identity.clone(), "ab".repeat(32));
            dispatch_app_enrolled(client.into(), identity, path, key).unwrap()
        }

        /// A newer version of the signer renewed the shop's app, on another install that this one
        /// took over from since. Its certificate names a permission this version doesn't know.
        async fn renewed_by_a_newer_version(&mut self) {
            use pubky_dispatch_core::ops::OpKind;
            use pubky_dispatch_core::records::{
                AppCert, IdentityDoc, Limits, RenewedCert, SignerBackup, SignerRecords,
                IDENTITY_PATH, SIGNER_BACKUP_PATH,
            };

            let key = pubky_dispatch_core::keys::IdentityKey::from_secret(self.keypair.secret());
            let dispatch = &self.scripted.dispatch;
            let before = dispatch.identity_doc().unwrap();
            let old = self.signer.certificates().unwrap().remove(0);
            let app_id = old.app_id();
            let mut body = old.body().clone();
            body.issued_at += 1;
            body.permissions.push("claims.admin".into());
            let label = pubky_dispatch_core::labels::sig::APP_CERT;
            let signed = key.sign_doc(label, &[], body.to_json().unwrap());
            let cert = AppCert::verify(&signed, &key.public()).unwrap();
            let put = OpKind::CertPut {
                target_app_id: app_id,
                cert: signed,
            };
            dispatch.signer_op(put).unwrap();
            let mut body = before.body().clone();
            body.version += 1;
            let mut listed = body.apps.iter_mut();
            listed.find(|app| app.app_id == app_id).unwrap().cert = cert.hash();
            body.renewed.push(RenewedCert {
                app_id,
                cert: old.hash(),
                until: None,
            });
            let doc = IdentityDoc::sign(&key, body).unwrap();
            dispatch.deliver_identity(&doc).unwrap();
            let records = SignerRecords::new(
                pubky_dispatch_core::keys::IdentityKey::from_secret(self.keypair.secret()),
                doc.clone(),
                dispatch.created(),
                &[],
                &[old, cert],
                Limits::default(),
                &[],
                Some(before.hash()),
            );
            let backup = SignerBackup::seal(&key, &records.unwrap()).unwrap();
            let identity = dispatch.identity();
            for (path, bytes) in [
                (IDENTITY_PATH, serde_json::to_vec(doc.signed()).unwrap()),
                (SIGNER_BACKUP_PATH, serde_json::to_vec(&backup).unwrap()),
            ] {
                self.scripted.files.put(identity, path, bytes);
            }

            let here = self.dir.join("there");
            self.store = open_store(here.to_str().unwrap(), &"ab".repeat(32)).unwrap();
            self.signer = self.scripted.take_over(&self.store, &self.keypair).await;
        }

        /// A newer version of the signer writes the backup in a later form, as while it takes over.
        fn backed_up_by_a_newer_version(&self) {
            use pubky_dispatch_core::records::{SignerBackup, SIGNER_BACKUP_PATH};

            let key = pubky_dispatch_core::keys::IdentityKey::from_secret(self.keypair.secret());
            let (identity, files) = (key.public(), &self.scripted.files);
            let backup = files.file(identity, SIGNER_BACKUP_PATH).unwrap();
            let backup: SignerBackup = serde_json::from_slice(&backup).unwrap();
            let mut envelopes = backup.envelopes().to_vec();
            // The version of the envelope.
            envelopes[0][4] += 1;
            let count = u32::try_from(envelopes.len()).unwrap().to_be_bytes();
            let mut fields: Vec<&[u8]> = vec![&identity, &count];
            fields.extend(envelopes.iter().map(Vec::as_slice));
            let sig = key.sign(pubky_dispatch_core::labels::sig::SIGNER_BACKUP, &fields);
            let backup = SignerBackup::from_parts(envelopes, sig);
            files.put(
                identity,
                SIGNER_BACKUP_PATH,
                serde_json::to_vec(&backup).unwrap(),
            );
        }

        async fn close(self) {
            self.signer.close().await.unwrap();
            drop(self.store);
            let _ = std::fs::remove_dir_all(self.dir);
        }
    }

    #[tokio::test]
    async fn an_app_that_a_newer_version_renewed_connects_again_only_after_an_update() {
        let mut shop = ConnectedShop::new().await;
        shop.renewed_by_a_newer_version().await;
        let renewal = shop.link("shop.example");
        let hash = EnrollmentRequest::parse(&renewal).unwrap().hash;
        let refused = shop.approve(&renewal).await;
        confirm(&shop.signer, &shop.store, &shop.identity, &renewal).unwrap();
        for error in [refused.unwrap_err(), shop.resume().await.unwrap_err()] {
            assert!(
                error.contains("dispatch-refused/update-required: "),
                "{error}"
            );
        }
        assert!(kept_approval(&shop.store, &shop.identity, &hash)
            .unwrap()
            .is_none());
        // Every other app connects as before.
        let other = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
        let (link, _) = app_link(&other, "other.example", &["paykit_pay", "paykit_contacts"]);
        let link = link.replace("https://httprelay.pubky.app/inbox/", &shop.relay);
        shop.approve(&link).await.unwrap();
        assert_eq!(shop.signer.apps().unwrap().len(), 2);
        shop.close().await;
    }

    #[tokio::test]
    async fn an_app_signed_before_an_update_was_needed_is_known_after_it() {
        use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        let mut shop = ConnectedShop::new().await;
        let identity = shop.scripted.dispatch.identity();
        let files = shop.scripted.files.clone();
        let backup = files.file(identity, SIGNER_BACKUP_PATH).unwrap();
        shop.backed_up_by_a_newer_version();
        let newer = files.file(identity, SIGNER_BACKUP_PATH).unwrap();
        files.put(identity, SIGNER_BACKUP_PATH, backup);
        // The signer reads the backup before it signs, and again before it writes its own.
        let (mut env, reads) = (shop.scripted.env(&shop.store), AtomicUsize::new(0));
        env.homeserver = Arc::new(restore::Faulty {
            real: env.homeserver.clone(),
            read: move |path: &str| {
                let again = path == SIGNER_BACKUP_PATH && reads.fetch_add(1, SeqCst) == 1;
                again.then(|| Ok(Some(newer.clone())))
            },
            write: |_: &str| None,
        });
        shop.signer.close().await.unwrap();
        let opened = Signer::open(env, keyring(&shop.keypair).unwrap()).await;
        shop.signer = opened.unwrap();
        let other = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
        let (link, hash) = app_link(&other, "other.example", &["paykit_pay", "paykit_contacts"]);
        let link = link.replace("https://httprelay.pubky.app/inbox/", &shop.relay);
        let error = shop.approve(&link).await.unwrap_err();
        assert!(
            error.contains("dispatch-refused/update-required: "),
            "{error}"
        );
        assert!(shop.signer.holds_claim(&hash).unwrap());

        // After the update the signer finishes what it signed.
        assert_eq!(shop.resume().await, Ok(0));
        let doc = shop.scripted.dispatch.identity_doc().unwrap();
        assert!(doc.listed_cert(&other.app_id_bytes()).is_some());
        assert_eq!(shop.enrolled(), ["other.example", "shop.example"]);
        shop.close().await;
    }

    #[tokio::test]
    async fn an_app_that_left_holds_no_label_against_the_next_one() {
        // The user approves the next one, or a resume goes on with it.
        for resumes in [false, true] {
            let mut shop = ConnectedShop::new().await;
            let [fake, back] = [(); 2].map(|()| pubky_dispatch_core::keys::AppKeys::generate());
            let fake = shop.link_of(&fake.unwrap(), "fake.example");
            let error = shop.approve(&fake).await.unwrap_err();
            assert!(
                error.contains("dispatch-refused/label-taken: shop.example"),
                "{error}"
            );
            // The user unlinks the pubky in the shop and links it again, which makes new keys.
            let (back, dispatch) = (back.unwrap(), &shop.scripted.dispatch);
            let left = shop.keys.app_id_bytes();
            dispatch.leave(left).unwrap();
            let link = shop.link_of(&back, "shop.example");
            if resumes {
                confirm(&shop.signer, &shop.store, &shop.identity, &link).unwrap();
            } else {
                // The Dispatch can't be asked whether the app is still there.
                dispatch.fail_next(pubky_dispatch_client::testing::Fault::Unreachable {
                    path: "/apps".into(),
                    after: 0,
                });
                let error = shop.approve(&link).await.unwrap_err();
                assert!(error.contains("dispatch-pending/retry: "), "{error}");
                shop.approve(&link).await.unwrap();
            }
            assert_eq!(shop.resume().await, Ok(u32::from(resumes)));
            let doc = shop.scripted.dispatch.identity_doc().unwrap();
            assert!(doc.listed_cert(&left).is_none());
            assert!(doc.listed_cert(&back.app_id_bytes()).is_some());
            assert_eq!(shop.enrolled(), ["shop.example"]);
            shop.close().await;
        }
    }

    #[tokio::test]
    async fn no_approval_is_kept_once_the_signer_needs_an_update_to_sign_it() {
        for resumes in [true, false] {
            let mut shop = ConnectedShop::new().await;
            shop.backed_up_by_a_newer_version();
            let other = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
            let (link, hash) =
                app_link(&other, "other.example", &["paykit_pay", "paykit_contacts"]);
            let link = link.replace("https://httprelay.pubky.app/inbox/", &shop.relay);
            let refused = if resumes {
                confirm(&shop.signer, &shop.store, &shop.identity, &link).unwrap();
                shop.resume().await.map(drop)
            } else {
                shop.approve(&link).await
            };
            let error = refused.unwrap_err();
            assert!(
                error.contains("dispatch-refused/update-required: "),
                "{error}"
            );
            let kept = kept_approval(&shop.store, &shop.identity, &hash).unwrap();
            assert!(kept.is_none(), "resumes: {resumes}");
            assert_eq!(shop.enrolled(), ["shop.example"]);
            shop.close().await;
        }
    }

    #[tokio::test]
    async fn no_approval_is_kept_when_the_revocation_it_waits_for_is_refused() {
        for taken_over in [false, true] {
            let mut shop = ConnectedShop::new().await;
            // The user disconnected the shop, and the Dispatch hasn't taken that yet.
            put_revoking(&shop.store, &shop.identity, "shop.example", true).unwrap();
            let (code, other) = if taken_over {
                let there = shop.dir.join("there");
                let there = open_store(there.to_str().unwrap(), &"ab".repeat(32)).unwrap();
                let other = shop.scripted.take_over(&there, &shop.keypair).await;
                ("other-signer", Some(other))
            } else {
                shop.backed_up_by_a_newer_version();
                ("update-required", None)
            };
            let next = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
            let link = shop.link_of(&next, "next.example");
            let hash = EnrollmentRequest::parse(&link).unwrap().hash;
            let error = shop.approve(&link).await.unwrap_err();
            assert!(
                error.contains(&format!("dispatch-refused/{code}: ")),
                "{error}"
            );
            let kept = kept_approval(&shop.store, &shop.identity, &hash).unwrap();
            assert!(kept.is_none(), "{code}");
            if let Some(other) = other {
                other.close().await.unwrap();
            }
            shop.close().await;
        }
    }

    #[tokio::test]
    async fn a_taken_label_names_the_client_id_its_app_is_connected_with() {
        let mut shop = ConnectedShop::new().await;
        let renewal = shop.link("a.example");
        shop.fail_to_approve(&renewal, false).await;
        let other = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
        let taken = shop.link_of(&other, "other.example");
        let error = shop.approve(&taken).await.unwrap_err();
        assert!(
            error.contains("dispatch-refused/label-taken: shop.example"),
            "{error}"
        );
        assert_eq!(shop.enrolled(), ["shop.example"]);
        shop.close().await;
    }

    #[tokio::test]
    async fn a_takeover_leaves_no_client_id_of_an_approval_it_ended() {
        for signed in [false, true] {
            // Whether the user tries again once this install knows of the take-over.
            for retries in [false, true] {
                let mut shop = ConnectedShop::new().await;
                let renewal = shop.link("new.example");
                shop.fail_to_approve(&renewal, signed).await;
                assert!(shop.revocable("new.example"));
                let there = shop.dir.join("there");
                let there = open_store(there.to_str().unwrap(), &"ab".repeat(32)).unwrap();
                let other = shop.scripted.take_over(&there, &shop.keypair).await;
                let error = match retries {
                    true => {
                        let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
                        let next = shop.link_of(&keys, "next.example");
                        shop.approve(&next).await.unwrap_err();
                        shop.approve(&renewal).await.unwrap_err()
                    }
                    false => shop.resume().await.unwrap_err(),
                };
                assert!(error.contains("dispatch-refused/other-signer: "), "{error}");
                let label = format!("signed: {signed}, retries: {retries}");
                assert!(!shop.revocable("new.example"), "{label}");
                assert_eq!(shop.enrolled(), ["shop.example"], "{label}");
                other.close().await.unwrap();
                drop(there);
                shop.close().await;
            }
        }
    }

    #[tokio::test]
    async fn a_revocation_saved_while_an_unsigned_renewal_is_dropped_is_carried_out() {
        // Saved before the renewal's client ID is forgotten, or while that waits for its turn.
        for waits in [false, true] {
            let mut shop = ConnectedShop::new().await;
            let renewal = shop.link("new.example");
            shop.fail_to_approve(&renewal, false).await;
            let request = &EnrollmentRequest::parse(&renewal).unwrap();
            let (signer, store, identity) = (&shop.signer, &shop.store, &shop.identity);
            drop_pending(store, identity, &request.hash).unwrap();
            if waits {
                std::thread::scope(|scope| {
                    let kept = kept_lock();
                    let forgets = scope.spawn(|| forget_unsigned(signer, store, identity, request));
                    std::thread::sleep(Duration::from_millis(500));
                    put_revoking(store, identity, "new.example", true).unwrap();
                    mark_revoked(store, identity, &[shop.keys.app_id_bytes()]).unwrap();
                    drop(kept);
                    forgets.join().unwrap().unwrap();
                });
            } else {
                let kept = keep_revocation(store, identity, "new.example", None).unwrap();
                assert!(matches!(kept, Revocation::Kept(_)));
                forget_unsigned(signer, store, identity, request).unwrap();
            }

            assert_eq!(shop.resume().await, Ok(0), "waits: {waits}");
            let apps = shop.signer.apps().unwrap();
            let connected = apps.iter().any(|app| app.standing == AppStanding::Listed);
            assert!(!connected, "waits: {waits}");
            assert!(!shop.revocable("new.example") && !shop.revocable("shop.example"));
            shop.close().await;
        }
    }

    #[test]
    fn a_revocation_and_the_client_id_it_needs_are_saved_together() {
        let dir = std::env::temp_dir().join(format!("dispatch-atomic-{}", unix_now_nanos()));
        let open = || open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let store = open();
        // What another connection reads is what a call that stops there leaves.
        let seen = open();
        for n in 0..10 {
            let client = &format!("{n}.example");
            let (link, hash) = client_link(client, &SHOP);
            let request = EnrollmentRequest::parse(&link).unwrap();
            let app_id = request.app_request.body().app_id;
            save_pending(&store, "me", &hash, &Pending::confirmed(&link)).unwrap();
            remember_app_to_sign(&store, "me", client, app_id).unwrap();
            std::thread::scope(|scope| {
                scope.spawn(|| keep_revocation(&store, "me", client, None).unwrap());
                while !was_signed(&seen, "me", client, &app_id).unwrap() {}
                assert!(revoking(&seen, "me", client).unwrap(), "{client}");
                assert!(revoked(&seen, "me", &app_id).unwrap(), "{client}");
            });
        }
        drop((store, seen));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_client_id_being_forgotten_is_never_listed() {
        const NOTED: usize = 40;

        let dir = std::env::temp_dir().join(format!("dispatch-listing-{}", unix_now_nanos()));
        let (path, key) = (dir.to_str().unwrap(), "ab".repeat(32));
        let store = open_store(path, &key).unwrap();
        let identity = Keypair::random().public_key().z32();
        let note = |n: usize| (format!("{n}.example"), [n as u8; 16]);
        for (client, app_id) in (0..NOTED).map(note) {
            remember_app_to_sign(&store, &identity, &client, app_id).unwrap();
        }
        std::thread::scope(|scope| {
            let forgets = scope.spawn(|| {
                for (client, app_id) in (0..NOTED).map(note) {
                    let _kept = kept_lock();
                    drop_app(&store, &identity, &client, app_id).unwrap();
                }
            });
            while !forgets.is_finished() {
                let listed = dispatch_enrolled_apps(identity.clone(), path.into(), key.clone());
                assert_eq!(listed.unwrap(), Vec::<String>::new());
            }
        });
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_revocation_without_a_signer_drops_its_app_under_every_client_id() {
        // Whether the install has a signer that signed nothing for the app, or none.
        for signer in [false, true] {
            let dir = std::env::temp_dir().join(format!("dispatch-every-{}", unix_now_nanos()));
            let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
            let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
            for client in ["one.example", "two.example"] {
                let (link, hash) = app_link(&keys, client, &SHOP);
                save_pending(&store, "me", &hash, &Pending::confirmed(&link)).unwrap();
            }
            let Revocation::Kept(apps) =
                keep_revocation(&store, "me", "one.example", None).unwrap()
            else {
                panic!("nothing to revoke")
            };
            let forget = (!signer).then_some(&apps[..]);
            finish_unsigned_revocation(&store, "me", "one.example", forget).unwrap();
            assert!(
                pending(&store, "me").unwrap().is_empty(),
                "signer: {signer}"
            );
            assert!(revoking_apps(&store, "me").unwrap().is_empty());
            drop(store);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[tokio::test]
    async fn a_renewal_that_a_revocation_publishes_is_listed() {
        let mut shop = ConnectedShop::new().await;
        let (other, _) = client_link("other.example", &["paykit_pay", "paykit_contacts"]);
        let other = other.replace("https://httprelay.pubky.app/inbox/", &shop.relay);
        shop.approve(&other).await.unwrap();
        let renewal = shop.link("new.example");
        shop.fail_to_approve(&renewal, true).await;

        let (signer, store, identity) = (&mut shop.signer, &shop.store, &shop.identity);
        keep_revocation(store, identity, "other.example", None).unwrap();
        let pieces = &mut Vec::new();
        let revoked = revoke_open(signer, store, identity, "other.example", pieces).await;
        assert!(revoked.unwrap());
        assert_eq!(shop.enrolled(), ["new.example", "shop.example"]);
        shop.close().await;
    }

    #[tokio::test]
    async fn a_takeover_ends_an_approval_with_the_pieces_it_uploaded() {
        let mut shop = ConnectedShop::new().await;
        let renewal = shop.link("new.example");
        shop.fail_to_approve(&renewal, true).await;
        let (link, hash) = client_link("other.example", &["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let sealed = Pending::confirmed(&link)
            .prepare_claim(&shop.store, &shop.identity, &request, &[3; 3000], "caps")
            .unwrap()
            .unwrap();
        let there = open_store(shop.dir.join("there").to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let other = shop.scripted.take_over(&there, &shop.keypair).await;

        let (signer, store, identity) = (&mut shop.signer, &shop.store, &shop.identity);
        let pieces = &mut Vec::new();
        let resumed = resume_kept(signer, &shop.keypair, store, identity, pieces).await;
        let error = resumed.unwrap_err().to_string();
        assert!(error.contains("dispatch-refused/other-signer: "), "{error}");
        assert!(kept_approval(store, identity, &hash).unwrap().is_none());
        let urls = |pieces: Vec<HttpRelayInboxChannel>| {
            let urls = pieces.iter().map(|piece| piece.to_url());
            urls.collect::<Vec<_>>()
        };
        let uploaded = urls(request.piece_channels(&sealed).collect());
        assert!(!uploaded.is_empty());
        assert_eq!(urls(pieces.drain(..).flatten().collect()), uploaded);
        other.close().await.unwrap();
        drop(there);
        shop.close().await;
    }

    #[tokio::test]
    async fn a_resume_tells_a_refused_approval_from_its_own_failure() {
        let mut shop = ConnectedShop::new().await;
        let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
        let taken = shop.link_of(&keys, "other.example");
        confirm(&shop.signer, &shop.store, &shop.identity, &taken).unwrap();
        let unreachable = |after| pubky_dispatch_client::testing::Fault::Unreachable {
            path: "/apps".into(),
            after,
        };
        // The Dispatch can't be asked whether the app that holds the label left.
        shop.scripted.dispatch.fail_next(unreachable(0));
        let error = shop.resume().await.unwrap_err();
        assert!(error.contains("dispatch-pending/retry: "), "{error}");
        // The signer's own work after that can't reach it.
        shop.scripted.dispatch.fail_next(unreachable(1));
        let (store, identity) = (&shop.store, &shop.identity);
        let (mut tried, pieces) = (Vec::new(), &mut Vec::new());
        let (signer, keypair) = (&mut shop.signer, &shop.keypair);
        let due = resume_open(signer, keypair, store, identity, &mut tried, pieces).await;
        let error = due.unwrap_err().to_string();
        assert!(error.contains("dispatch-pending/retry: "), "{error}");
        let [(_, Err(error))] = &tried[..] else {
            panic!("{} approvals were tried", tried.len());
        };
        let error = error.to_string();
        assert!(
            error.contains("dispatch-refused/label-taken: shop.example"),
            "{error}"
        );
        assert_eq!(shop.scripted.dispatch.unreached_bodies().len(), 2);
        shop.close().await;
    }

    #[tokio::test]
    async fn an_answered_claim_is_never_sent_again_after_another_dispatch_was_shown() {
        let mut shop = ConnectedShop::new().await;
        let link = shop.link("shop.example");
        shop.approve(&link).await.unwrap();
        // The call that sent the grant stopped before the signer dropped its claim.
        join(&shop.scripted.dispatch, &shop.keys, &shop.signer);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let review = shop.signer.review(&request.signed, &request.auth).unwrap();
        shop.signer.approve(review).await.unwrap();
        join(&shop.scripted.dispatch, &shop.keys, &shop.signer);
        let listed = shop.signer.apps().unwrap()[0].listed_cert;

        an_hour_passes()();
        confirm(&shop.signer, &shop.store, &shop.identity, &link).unwrap();
        let (signer, store, identity) = (&mut shop.signer, &shop.store, &shop.identity);
        let shown = "https://elsewhere.example";
        let pieces = &mut Vec::new();
        let approved = approve_open(
            signer,
            &shop.keypair,
            store,
            identity,
            &request,
            shown,
            pieces,
        );
        let error = approved.await.unwrap_err().to_string();
        assert!(error.contains("dispatch-refused/origin: "), "{error}");

        // What the user confirms at the right one is signed, as the app has the claim before.
        shop.approve(&link).await.unwrap();
        assert_ne!(shop.signer.apps().unwrap()[0].listed_cert, listed);
        shop.close().await;
    }

    #[tokio::test]
    async fn a_renewal_published_after_its_hour_keeps_its_client_id() {
        let mut shop = ConnectedShop::new().await;
        let listed = shop.signer.apps().unwrap()[0].listed_cert;
        let renewal = shop.link("new.example");
        shop.fail_to_approve(&renewal, true).await;
        let hash = EnrollmentRequest::parse(&renewal).unwrap().hash;
        let kept = kept_approval(&shop.store, &shop.identity, &hash);
        let mut kept = kept.unwrap().unwrap();
        kept.saved_at -= PENDING_TTL_SECS + 1;
        save_pending(&shop.store, &shop.identity, &hash, &kept).unwrap();

        assert_eq!(shop.resume().await.unwrap(), 0);
        assert_ne!(shop.signer.apps().unwrap()[0].listed_cert, listed);
        assert!(shop.revocable("new.example"));
        assert_eq!(shop.enrolled(), ["new.example", "shop.example"]);
        shop.close().await;
    }

    #[tokio::test]
    async fn a_renewal_that_a_newer_one_replaced_ends_or_is_signed_as_confirmed_anew() {
        // The user confirms the same link again, or the app starts again. Or both: the call stopped
        // once it had kept what the user confirmed.
        for (confirms, stops) in [(true, false), (true, true), (false, false)] {
            let label = format!("confirms: {confirms}, stops: {stops}");
            let mut shop = ConnectedShop::new().await;
            let replaced = shop.link("shop.example");
            shop.fail_to_approve(&replaced, false).await;
            let newer = shop.link("shop.example");
            shop.approve(&newer).await.unwrap();
            let listed = shop.signer.apps().unwrap()[0].listed_cert;
            if stops {
                confirm(&shop.signer, &shop.store, &shop.identity, &replaced).unwrap();
            } else if confirms {
                shop.approve(&replaced).await.unwrap();
            }
            let resumed = shop.resume().await;
            if confirms {
                assert_eq!(resumed, Ok(u32::from(stops)), "{label}");
            } else {
                let error = resumed.unwrap_err();
                assert!(error.contains("dispatch-refused/request: "), "{error}");
            }
            let now = shop.signer.apps().unwrap()[0].listed_cert;
            assert_eq!(now != listed, confirms, "{label}");
            let hash = EnrollmentRequest::parse(&replaced).unwrap().hash;
            let kept = kept_approval(&shop.store, &shop.identity, &hash).unwrap();
            assert_eq!(kept.is_some(), confirms);
            assert_eq!(shop.enrolled(), ["shop.example"]);
            shop.close().await;
        }
    }

    #[tokio::test]
    async fn a_renewal_is_signed_on_resume_only_with_the_terms_the_user_confirmed() {
        // Also when they confirmed it again, for the certificate that is listed now.
        for confirms in [false, true] {
            let mut shop = ConnectedShop::new().await;
            let renewal = shop.link("shop.example");
            shop.fail_to_approve(&renewal, false).await;
            if confirms {
                let newer = shop.link("shop.example");
                shop.approve(&newer).await.unwrap();
                confirm(&shop.signer, &shop.store, &shop.identity, &renewal).unwrap();
            }
            // The app was updated since, and its protocol gives the same scopes one permission more.
            let (store, identity) = (&shop.store, &shop.identity);
            let hash = EnrollmentRequest::parse(&renewal).unwrap().hash;
            let mut kept = kept_approval(store, identity, &hash).unwrap().unwrap();
            let mut consent = serde_json::to_value(&kept.consent).unwrap();
            consent["permissions"]
                .as_array_mut()
                .unwrap()
                .pop()
                .unwrap();
            kept.consent = serde_json::from_value(consent).unwrap();
            save_pending(store, identity, &hash, &kept).unwrap();

            let listed = shop.signer.apps().unwrap()[0].listed_cert;
            let error = shop.resume().await.unwrap_err();
            assert!(error.contains("dispatch-refused/request: "), "{error}");
            let now = shop.signer.apps().unwrap()[0].listed_cert;
            assert_eq!(now, listed, "confirms: {confirms}");
            let kept = kept_approval(&shop.store, &shop.identity, &hash).unwrap();
            assert!(kept.is_none(), "confirms: {confirms}");
            assert_eq!(shop.enrolled(), ["shop.example"]);
            shop.close().await;
        }
    }

    #[tokio::test]
    async fn a_renewal_is_refused_only_for_a_label_the_app_does_not_hold_yet() {
        use pubky_dispatch_core::keys::AppKeys;

        const TAKEN: &str = "dispatch-refused/label-taken: other.example";
        let (relay, _) = loopback_relay().await;
        let link = |keys: &AppKeys, client: &str, scopes: &[&str]| {
            let (link, _) = app_link(keys, client, scopes);
            link.replace("https://httprelay.pubky.app/inbox/", &relay)
        };
        let dir = std::env::temp_dir().join(format!("dispatch-renew-test-{}", unix_now_nanos()));
        let (path, key) = (dir.to_str().unwrap().to_owned(), "ab".repeat(32));
        let store = open_store(&path, &key).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let enrolled =
            || dispatch_enrolled_apps(identity.clone(), path.clone(), key.clone()).unwrap();
        let (mut signer, dispatch) = scripted_signer(&store, &keypair).await;
        let [shop, other] = [(); 2].map(|()| AppKeys::generate().unwrap());
        let label = ["paykit_request:n4d8qk2r7xwbz3tc", SHOP[1], SHOP[2]];
        for (keys, client, scopes) in [
            (&shop, "shop.example", &SHOP),
            (&other, "other.example", &label),
        ] {
            confirm_and_approve(&mut signer, &keypair, &store, &link(keys, client, scopes))
                .await
                .unwrap();
            join(&dispatch, keys, &signer);
        }
        // The shop renews with its own.
        let renewal = link(&shop, "shop.example", &SHOP);
        confirm_and_approve(&mut signer, &keypair, &store, &renewal)
            .await
            .unwrap();
        join(&dispatch, &shop, &signer);
        // Another shop's label is refused, and so is a renewal for an app that never used its
        // first approval. The client that asked for it isn't enrolled.
        let (unused, plain) = (
            AppKeys::generate().unwrap(),
            ["paykit_request", SHOP[1], SHOP[2]],
        );
        let first = link(&unused, "unused.example", &plain);
        confirm_and_approve(&mut signer, &keypair, &store, &first)
            .await
            .unwrap();
        for (keys, scopes, code) in [
            (&shop, &label, TAKEN),
            (&unused, &plain, "dispatch-refused/request: "),
        ] {
            let renewal = link(keys, "new.example", scopes);
            let refused = confirm_and_approve(&mut signer, &keypair, &store, &renewal).await;
            let error = refused.unwrap_err().to_string();
            assert!(error.contains(code), "{error}");
            let clients = ["other.example", "shop.example", "unused.example"];
            assert_eq!(enrolled(), clients);
        }
        signer.close().await.unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_request_confirmed_again_after_its_hour_is_answered_again() {
        use std::sync::atomic::Ordering::SeqCst;

        let dir = std::env::temp_dir().join(format!("dispatch-hour-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (mut signer, dispatch) = scripted_signer(&store, &keypair).await;
        let (relay, posts) = loopback_relay().await;
        let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
        let (link, hash) = app_link(&keys, "shop.example", &SHOP);
        let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
        confirm_and_approve(&mut signer, &keypair, &store, &link)
            .await
            .unwrap();
        // Whether the call that sent the grant stopped before the signer dropped its claim,
        // whether a resume finishes the new approval, and whether one before it expired unused.
        for (claim_held, resumes, unused) in [
            (false, false, false),
            (true, false, false),
            (true, true, false),
            (true, false, true),
        ] {
            join(&dispatch, &keys, &signer);
            if claim_held {
                let request = EnrollmentRequest::parse(&link).unwrap();
                let review = signer.review(&request.signed, &request.auth).unwrap();
                signer.approve(review).await.unwrap();
                join(&dispatch, &keys, &signer);
            }
            let mut kept = kept_approval(&store, &identity, &hash).unwrap().unwrap();
            assert_eq!(kept.grant, GrantDelivery::Sent);
            kept.saved_at -= PENDING_TTL_SECS + 1;
            save_pending(&store, &identity, &hash, &kept).unwrap();
            let listed = signer.apps().unwrap()[0].listed_cert;
            let sent = posts.load(SeqCst);
            if unused {
                confirm(&signer, &store, &identity, &link).unwrap();
                let mut kept = kept_approval(&store, &identity, &hash).unwrap().unwrap();
                kept.saved_at -= PENDING_TTL_SECS;
                save_pending(&store, &identity, &hash, &kept).unwrap();
                let pieces = &mut Vec::new();
                let resumed = resume_kept(&mut signer, &keypair, &store, &identity, pieces).await;
                assert_eq!(resumed.unwrap(), 0);
            }
            if resumes {
                confirm(&signer, &store, &identity, &link).unwrap();
                // A resume that read the approval it replaced leaves it.
                finish_delivery(&mut signer, &store, &identity, &hash)
                    .await
                    .unwrap();
                let resumed =
                    resume_kept(&mut signer, &keypair, &store, &identity, &mut Vec::new()).await;
                assert_eq!(resumed.unwrap(), 1);
            } else {
                confirm_and_approve(&mut signer, &keypair, &store, &link)
                    .await
                    .unwrap();
            }
            // The app gets a new grant, with the renewed certificate the user confirmed.
            assert!(posts.load(SeqCst) > sent);
            let apps = signer.apps().unwrap();
            assert_eq!(apps.len(), 1);
            assert_ne!(apps[0].listed_cert, listed);
            // Once: its hour starts again.
            let sent = posts.load(SeqCst);
            confirm_and_approve(&mut signer, &keypair, &store, &link)
                .await
                .unwrap();
            assert_eq!(posts.load(SeqCst), sent);
        }
        signer.close().await.unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_client_id_that_names_another_app_id_keeps_its_own_app() {
        let dir = std::env::temp_dir().join(format!("dispatch-names-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let (app, other) = ([1; 16], [2; 16]);
        // Clients choose their ID, and App IDs are public on the Homeserver.
        let client_id = unnamed_app(&app);
        remember_app(&store, "identity", &client_id, other).unwrap();
        remember_app(&store, "identity", "to.bitkit", app).unwrap();
        let known = enrolled_apps(&store, "identity", &client_id).unwrap();
        assert_eq!(known, [other]);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_client_id_that_stands_for_an_app_id_is_refused() {
        // Revoking it would take along the app with that App ID.
        let (link, _) = client_link(&unnamed_app(&[1; 16]), &SHOP);
        let error = EnrollmentRequest::parse(&link).err().unwrap().to_string();
        assert!(error.contains("dispatch-refused/link: "), "{error}");
    }

    #[tokio::test]
    async fn revoking_an_app_clears_its_app_id_under_every_client_id() {
        use std::sync::atomic::Ordering::SeqCst;

        let dir = std::env::temp_dir().join(format!("dispatch-ids-test-{}", unix_now_nanos()));
        let (path, key) = (dir.to_str().unwrap().to_owned(), "ab".repeat(32));
        let store = open_store(&path, &key).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (mut signer, dispatch) = scripted_signer(&store, &keypair).await;
        let (relay, posts) = loopback_relay().await;
        // One app, renewed under other client IDs.
        let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
        let clients = ["shop.example", "shop.renamed", "shop.new"];
        let mut links = Vec::new();
        for client in clients {
            let (link, _) = app_link(&keys, client, &SHOP);
            let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
            confirm_and_approve(&mut signer, &keypair, &store, &link)
                .await
                .unwrap();
            join(&dispatch, &keys, &signer);
            links.push(link);
        }
        // The relay's reply to one grant got lost.
        let request = EnrollmentRequest::parse(&links[1]).unwrap();
        let mut unconfirmed = kept_approval(&store, &identity, &request.hash)
            .unwrap()
            .unwrap();
        unconfirmed.grant = GrantDelivery::Unconfirmed;
        save_pending(&store, &identity, &request.hash, &unconfirmed).unwrap();
        let enrolled = |client: &str| {
            dispatch_app_enrolled(client.into(), identity.clone(), path.clone(), key.clone())
        };
        assert!(clients.iter().all(|client| enrolled(client).unwrap()));

        put_revoking(&store, &identity, "shop.new", true).unwrap();
        revoke_open(&mut signer, &store, &identity, "shop.new", &mut Vec::new())
            .await
            .unwrap();
        for client in clients {
            assert!(!enrolled(client).unwrap(), "{client}");
        }
        // No link of the revoked App ID gets another grant.
        let sent = posts.load(SeqCst);
        for link in &links {
            let again = confirm_and_approve(&mut signer, &keypair, &store, link).await;
            assert!(is_refusal(&again.unwrap_err()));
        }
        assert_eq!(posts.load(SeqCst), sent);
        signer.close().await.unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn revoking_an_app_ends_the_one_that_its_waiting_approval_would_renew() {
        let (relay, _) = loopback_relay().await;
        // Whether the new client ID also has an app of its own, and whether an approval in flight
        // drops what it kept before the signer revokes.
        for (own, in_flight) in [(false, false), (false, true), (true, false), (true, true)] {
            let label = format!("own: {own}, in flight: {in_flight}");
            let dir = std::env::temp_dir().join(format!("dispatch-alias-{}", unix_now_nanos()));
            let (path, key) = (dir.to_str().unwrap().to_owned(), "ab".repeat(32));
            let store = open_store(&path, &key).unwrap();
            let keypair = Keypair::random();
            let identity = keypair.public_key().z32();
            let (mut signer, dispatch) = scripted_signer(&store, &keypair).await;
            let generate = pubky_dispatch_core::keys::AppKeys::generate;
            let (keys, own_keys) = (generate().unwrap(), generate().unwrap());
            let link = |keys, client, scopes: &[&str]| {
                let (link, _) = app_link(keys, client, scopes);
                link.replace("https://httprelay.pubky.app/inbox/", &relay)
            };
            let mut connected = vec![(&keys, link(&keys, "shop.example", &SHOP))];
            let own_link = link(
                &own_keys,
                "shop.renamed",
                &["paykit_pay", "paykit_contacts"],
            );
            connected.extend(own.then_some((&own_keys, own_link)));
            for (keys, link) in connected {
                confirm_and_approve(&mut signer, &keypair, &store, &link)
                    .await
                    .unwrap();
                join(&dispatch, keys, &signer);
            }
            // The app connects again under its new client ID, and that stops once it is confirmed.
            let again = link(&keys, "shop.renamed", &SHOP);
            let request = confirm(&signer, &store, &identity, &again).unwrap();

            let revoked = keep_revocation(&store, &identity, "shop.renamed", None).unwrap();
            let Revocation::Kept(revoked) = revoked else {
                panic!("{label}: nothing to revoke");
            };
            assert!(revoked.contains(&keys.app_id_bytes()), "{label}");
            let pieces = &mut Vec::new();
            if in_flight {
                stop_if_revoking(&store, &identity, &request, pieces).unwrap_err();
            }
            let revoked = revoke_open(&mut signer, &store, &identity, "shop.renamed", pieces);
            assert!(revoked.await.unwrap(), "{label}");
            let mut apps = signer.apps().unwrap();
            apps.retain(|app| app.listed_cert.is_some());
            assert!(apps.is_empty(), "{label}: {apps:?}");
            for client in ["shop.example", "shop.renamed"] {
                let (path, key) = (path.clone(), key.clone());
                let left = dispatch_app_enrolled(client.into(), identity.clone(), path, key);
                assert!(!left.unwrap(), "{label}: {client}");
            }
            signer.close().await.unwrap();
            drop(store);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[tokio::test]
    async fn a_takeover_ends_an_approval_that_waits_for_the_relay() {
        let (relay, _) = loopback_relay().await;
        // Whether this install knows of the take-over before the resume.
        for known in [true, false] {
            let dir = std::env::temp_dir().join(format!("dispatch-busy-{}", unix_now_nanos()));
            let open = |name: &str| {
                open_store(dir.join(name).to_str().unwrap(), &"ab".repeat(32)).unwrap()
            };
            let (here, there) = (open("here"), open("there"));
            let keypair = Keypair::random();
            let identity = keypair.public_key().z32();
            let scripted = Scripted::new(&keypair);
            let mut signer = scripted.create(&here, &keypair).await;
            let approve = async |signer: &mut Signer, client: &str| {
                let (link, _) = client_link(client, &["paykit_pay", "paykit_contacts"]);
                let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
                confirm_and_approve(signer, &keypair, &here, &link).await
            };
            approve(&mut signer, "shop.example").await.unwrap();
            let (busy, hash) = client_link("busy.example", &["paykit_pay", "paykit_contacts"]);
            confirm(&signer, &here, &identity, &busy).unwrap();
            let mut kept = kept_approval(&here, &identity, &hash).unwrap().unwrap();
            kept.defer(Some(3600));
            save_pending(&here, &identity, &hash, &kept).unwrap();
            let other = scripted.take_over(&there, &keypair).await;
            if known {
                approve(&mut signer, "next.example").await.unwrap_err();
            }

            let pieces = &mut Vec::new();
            let resumed = resume_kept(&mut signer, &keypair, &here, &identity, pieces).await;
            let error = resumed.unwrap_err().to_string();
            assert!(
                error.contains("dispatch-refused/other-signer: "),
                "known: {known}: {error}"
            );
            let kept = kept_approval(&here, &identity, &hash).unwrap();
            assert!(kept.is_none(), "known: {known}");
            signer.close().await.unwrap();
            other.close().await.unwrap();
            drop((here, there));
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[tokio::test]
    async fn an_approval_goes_on_with_a_first_enrollment_the_dispatch_did_not_take() {
        use pubky_dispatch_client::testing::Fault;
        use pubky_dispatch_core::http::ErrorCode;

        const LATER: Option<&str> = Some("dispatch-pending/retry: ");
        let refused = |code, current| Fault::Error {
            path: "/v1/enroll".into(),
            code,
            current,
        };
        let too_large = || refused(ErrorCode::TooLarge, serde_json::Value::Null);
        let unsigned = || Fault::BeforeTheBody {
            path: "/v1/enroll".into(),
            code: ErrorCode::TooLarge,
        };
        // Of a later Dispatch: it says nothing for good, whatever its status.
        let unknown = |status| Fault::UnknownCode {
            path: "/v1/enroll".into(),
            status,
            code: "later_rule".into(),
            retry_after: None,
        };
        let binding = |binding: &str| {
            let current = serde_json::json!({ "binding": binding });
            refused(ErrorCode::Conflict, current)
        };
        let (relay, _) = loopback_relay().await;
        const HOUR_MS: u64 = 60 * 60 * 1000;
        for (faults, outcomes, passing, enrolls) in [
            (vec![too_large()], [LATER, None], None, 2),
            (vec![unsigned()], [LATER, None], None, 2),
            (vec![unknown(422)], [LATER, None], None, 2),
            (vec![unknown(503)], [LATER, None], None, 2),
            // Once per approval, not until it works.
            (vec![too_large(), unsigned()], [LATER, LATER], None, 2),
            // The Dispatch says that it can't take it any more: a new one is sent at once.
            (vec![binding("expired")], [None, None], None, 2),
            (vec![binding("changed")], [None, None], None, 2),
            // It did expire meanwhile: the second approval sends it, then a new one.
            (vec![too_large()], [LATER, None], Some(HOUR_MS), 3),
        ] {
            let dir = std::env::temp_dir().join(format!("dispatch-held-test-{}", unix_now_nanos()));
            let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
            let keypair = Keypair::random();
            let identity = keypair.public_key().z32();
            let scripted = Scripted::new(&keypair);
            let mut signer = scripted.create(&store, &keypair).await;
            for fault in faults {
                scripted.dispatch.fail_next(fault);
            }
            for outcome in outcomes {
                let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
                let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
                let approved = confirm_and_approve(&mut signer, &keypair, &store, &link).await;
                let Some(code) = outcome else {
                    approved.unwrap();
                    continue;
                };
                let error = approved.unwrap_err().to_string();
                assert!(error.contains(code), "{error}");
                // Only a refusal keeps nothing.
                let kept = !pending(&store, &identity).unwrap().is_empty();
                assert_eq!(kept, outcome == LATER);
                if let Some(passing) = passing {
                    scripted.clock.advance_ms(passing);
                }
            }
            let sent = scripted.transport.requests();
            let sent = sent
                .iter()
                .filter(|sent| sent.path_and_query == "/v1/enroll");
            assert_eq!(sent.count(), enrolls);
            signer.close().await.unwrap();
            drop(store);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[tokio::test]
    async fn an_expired_first_enrollment_is_signed_again_for_the_dispatch_as_it_is_now() {
        use pubky_dispatch_client::testing::{Fault, Router, ScriptedDispatch, DISPATCH_ORIGIN};

        let (relay, _) = loopback_relay().await;
        // Its operator set it up again meanwhile, with the same key or a new one.
        for service in [[9; 32], [8; 32]] {
            let dir = std::env::temp_dir().join(format!("dispatch-new-test-{}", unix_now_nanos()));
            let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
            let keypair = Keypair::random();
            let scripted = Scripted::new(&keypair);
            let router = Arc::new(Router::new());
            router.add_dispatch(DISPATCH_ORIGIN, &scripted.dispatch);
            let mut signer = scripted.create_over(&store, &keypair, router.clone()).await;
            scripted.dispatch.fail_next(Fault::Unreachable {
                path: "/v1/enroll".into(),
                after: 0,
            });
            let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
            let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
            let approved = confirm_and_approve(&mut signer, &keypair, &store, &link).await;
            let error = approved.unwrap_err().to_string();
            assert!(error.contains("dispatch-pending/retry: "), "{error}");
            scripted.clock.advance_ms(60 * 60 * 1000);
            let key = pubky_dispatch_core::keys::IdentityKey::from_secret(keypair.secret());
            let clock = scripted.clock.clone();
            let dispatch = ScriptedDispatch::unenrolled_at_in_store(
                &key,
                service,
                clock,
                DISPATCH_ORIGIN,
                [3; 16],
            );
            router.add_dispatch(DISPATCH_ORIGIN, &dispatch);
            let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
            let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
            confirm_and_approve(&mut signer, &keypair, &store, &link)
                .await
                .unwrap();
            let named = dispatch.identity_doc().unwrap().body().signer;
            assert_eq!(named, signer.install_id());
            signer.close().await.unwrap();
            drop(store);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[tokio::test]
    async fn a_file_that_cannot_be_read_stops_a_first_enrollment_until_it_is_gone() {
        use pubky_dispatch_client::testing::Fault;
        use pubky_dispatch_core::http::ErrorCode;
        use pubky_dispatch_core::records::{IDENTITY_PATH, SIGNER_BACKUP_PATH};

        let (relay, _) = loopback_relay().await;
        for (path, resumes) in [
            (SIGNER_BACKUP_PATH, false),
            (SIGNER_BACKUP_PATH, true),
            (IDENTITY_PATH, false),
            (IDENTITY_PATH, true),
        ] {
            let dir = std::env::temp_dir().join(format!("dispatch-file-test-{}", unix_now_nanos()));
            let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
            let keypair = Keypair::random();
            let identity = keypair.public_key().z32();
            let scripted = Scripted::new(&keypair);
            let mut signer = scripted.create(&store, &keypair).await;
            let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
            let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
            let approve = async |signer: &mut Signer| {
                confirm_and_approve(signer, &keypair, &store, &link).await
            };
            scripted.dispatch.fail_next(Fault::Error {
                path: "/v1/enroll".into(),
                code: ErrorCode::TooLarge,
                current: serde_json::Value::Null,
            });
            approve(&mut signer).await.unwrap_err();
            // What the first enrollment was signed with expires, so it is signed again.
            scripted.clock.advance_ms(60 * 60 * 1000);
            let files = &scripted.files;
            files.put(scripted.dispatch.identity(), path, b"damaged".to_vec());
            let stopped = if resumes {
                let pieces = &mut Vec::new();
                let resumed = resume_kept(&mut signer, &keypair, &store, &identity, pieces).await;
                resumed.map(|_| ())
            } else {
                approve(&mut signer).await
            };
            let error = stopped.unwrap_err().to_string();
            assert!(
                error.contains("dispatch-refused/restore: "),
                "{path}: {error}"
            );
            assert!(pending(&store, &identity).unwrap().is_empty(), "{path}");
            files.remove(scripted.dispatch.identity(), path);
            approve(&mut signer).await.unwrap();
            signer.close().await.unwrap();
            drop(store);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn an_approval_says_that_another_install_signs_for_the_pubky() {
        let dir = std::env::temp_dir().join(format!("dispatch-other-test-{}", unix_now_nanos()));
        let key = "ab".repeat(32);
        let path = |name: &str| dir.join(name).to_str().unwrap().to_owned();
        let keypair = Keypair::random();
        let install = |name: &str| {
            let secret = hex::encode(keypair.secret());
            dispatch_install_id(secret, path(name), key.clone()).unwrap()
        };
        assert_eq!(install("here"), None);
        let ids = run({
            let (here, there) = (path("here"), path("there"));
            let (key, keypair) = (key.clone(), keypair.clone());
            async move {
                let (here, there) = (open_store(&here, &key)?, open_store(&there, &key)?);
                let identity = keypair.public_key().z32();
                let scripted = Scripted::new(&keypair);
                let mut signer = scripted.create(&here, &keypair).await;
                signer.resume().await.unwrap();
                // The user has the other phone take over.
                let other = scripted.take_over(&there, &keypair).await;

                let (relay, posts) = loopback_relay().await;
                for _ in 0..2 {
                    let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
                    let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
                    let error = confirm_and_approve(&mut signer, &keypair, &here, &link)
                        .await
                        .unwrap_err()
                        .to_string();
                    assert!(error.contains("dispatch-refused/other-signer: "), "{error}");
                    // Nothing is kept or sent, and there is nothing to revoke.
                    assert!(pending(&here, &identity)?.is_empty());
                    assert!(enrolled_apps(&here, &identity, "to.bitkit")?.is_empty());
                }
                assert_eq!(posts.load(std::sync::atomic::Ordering::SeqCst), 0);
                let ids = [signer.install_id(), other.install_id()];
                signer.close().await.unwrap();
                other.close().await.unwrap();
                Ok(ids)
            }
        })
        .unwrap();
        assert_ne!(ids[0], ids[1]);
        assert_eq!(install("here"), Some(hex::encode(ids[0])));
        assert_eq!(install("there"), Some(hex::encode(ids[1])));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_granted_request_is_answered_without_finishing_another_app() {
        use std::sync::atomic::Ordering::SeqCst;

        let dir = std::env::temp_dir().join(format!("dispatch-alone-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let keypair = Keypair::random();
        let scripted = Scripted::new(&keypair);
        let mut signer = scripted.create(&store, &keypair).await;
        let (relay, posts) = loopback_relay().await;
        let link = |client: &str| {
            let (link, _) = client_link(client, &["paykit_pay", "paykit_contacts"]);
            link.replace("https://httprelay.pubky.app/inbox/", &relay)
        };
        let (granted, waiting) = (link("to.bitkit"), link("shop.example"));
        confirm_and_approve(&mut signer, &keypair, &store, &granted)
            .await
            .unwrap();
        let sent = posts.load(SeqCst);
        scripted.lose_next_version();
        let error = confirm_and_approve(&mut signer, &keypair, &store, &waiting)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("dispatch-pending/retry: "), "{error}");
        // The other app's version would fail again.
        scripted.lose_next_version();
        confirm_and_approve(&mut signer, &keypair, &store, &granted)
            .await
            .unwrap();
        assert_eq!(posts.load(SeqCst), sent);
        signer.close().await.unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_known_takeover_is_named_for_an_interrupted_approval_and_a_revocation() {
        const OTHER: &str = "dispatch-refused/other-signer: ";
        let dir = std::env::temp_dir().join(format!("dispatch-known-test-{}", unix_now_nanos()));
        let open =
            |name: &str| open_store(dir.join(name).to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let (here, there) = (open("here"), open("there"));
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let scripted = Scripted::new(&keypair);
        let mut signer = scripted.create(&here, &keypair).await;
        let (relay, _) = loopback_relay().await;
        let (failing, _) = answering_relay("500 Internal Server Error", |_| {}).await;
        let link = |client: &str, relay: &str| {
            let (link, hash) = client_link(client, &["paykit_pay", "paykit_contacts"]);
            let link = link.replace("https://httprelay.pubky.app/inbox/", relay);
            (link, hash)
        };
        let (connected, _) = link("shop.example", &relay);
        confirm_and_approve(&mut signer, &keypair, &here, &connected)
            .await
            .unwrap();
        // Signed, and stopped on the way to the relay.
        let (interrupted, hash) = link("to.bitkit", &failing);
        confirm_and_approve(&mut signer, &keypair, &here, &interrupted)
            .await
            .unwrap_err();
        let kept = kept_approval(&here, &identity, &hash).unwrap().unwrap();
        assert!(kept.sealed_claim.is_some());

        // Another approval finds out that another install took over.
        let other = scripted.take_over(&there, &keypair).await;
        let (next, _) = link("next.example", &relay);
        for link in [&next, &interrupted] {
            let error = confirm_and_approve(&mut signer, &keypair, &here, link)
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains(OTHER), "{error}");
        }
        assert!(kept_approval(&here, &identity, &hash).unwrap().is_none());

        // The app stays enrolled: its revocation stays kept, for when this install signs again.
        put_revoking(&here, &identity, "shop.example", true).unwrap();
        let revoked = revoke_open(
            &mut signer,
            &here,
            &identity,
            "shop.example",
            &mut Vec::new(),
        )
        .await;
        let resumed = resume_kept(&mut signer, &keypair, &here, &identity, &mut Vec::new()).await;
        for error in [revoked.unwrap_err(), resumed.unwrap_err()] {
            assert!(error.to_string().contains(OTHER), "{error}");
        }
        assert!(revoking(&here, &identity, "shop.example").unwrap());
        signer.close().await.unwrap();
        other.close().await.unwrap();
        drop((here, there));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_takeover_found_on_resume_leaves_the_records_of_grants() {
        let dir = std::env::temp_dir().join(format!("dispatch-taken-test-{}", unix_now_nanos()));
        let open =
            |name: &str| open_store(dir.join(name).to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let (here, there) = (open("here"), open("there"));
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let scripted = Scripted::new(&keypair);
        let mut signer = scripted.create(&here, &keypair).await;
        let (relay, _) = loopback_relay().await;
        let link = || {
            let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
            let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
            (link, hash)
        };
        let ((sent, sent_hash), (lost, lost_hash), (unsent, _)) = (link(), link(), link());
        for link in [&sent, &lost] {
            confirm_and_approve(&mut signer, &keypair, &here, link)
                .await
                .unwrap();
        }
        // The relay's reply to one grant got lost, over an hour ago.
        let mut kept = kept_approval(&here, &identity, &lost_hash)
            .unwrap()
            .unwrap();
        kept.grant = GrantDelivery::Unconfirmed;
        kept.saved_at -= PENDING_TTL_SECS;
        save_pending(&here, &identity, &lost_hash, &kept).unwrap();
        // Another approval is signed, and another install takes over before it is published.
        scripted.lose_next_version();
        confirm_and_approve(&mut signer, &keypair, &here, &unsent)
            .await
            .unwrap_err();
        let other = scripted.take_over(&there, &keypair).await;

        let error = resume_kept(&mut signer, &keypair, &here, &identity, &mut Vec::new())
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("dispatch-refused/other-signer: "), "{error}");
        let left = pending(&here, &identity).unwrap();
        let left: std::collections::BTreeSet<_> = left.iter().map(|(hash, _)| *hash).collect();
        assert_eq!(left, [sent_hash, lost_hash].into());
        signer.close().await.unwrap();
        other.close().await.unwrap();
        drop((here, there));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_attempt_leaves_a_fresh_confirmation_of_its_request_alone() {
        use pubky_dispatch_client::testing::DISPATCH_ORIGIN;

        let dir = std::env::temp_dir().join(format!("dispatch-fresh-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (mut signer, _) = scripted_signer(&store, &keypair).await;
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let mut read = Pending::confirmed(&link);
        read.origin_shown = Some(DISPATCH_ORIGIN.into());
        // The user confirms it again as its hour ends.
        let (mut fresh, mut elsewhere) = (read.clone(), read.clone());
        read.saved_at -= PENDING_TTL_SECS - 30;
        fresh.saved_at += 31;
        save_pending(&store, &identity, &hash, &fresh).unwrap();
        let unchanged = || {
            let kept = kept_approval(&store, &identity, &hash).unwrap().unwrap();
            serde_json::to_vec(&kept).unwrap() == serde_json::to_vec(&fresh).unwrap()
        };

        // The attempt read the one before: at its first upload, and before it signs.
        let upload = read
            .clone()
            .prepare_claim(&store, &identity, &request, &[3; 80], "caps");
        assert!(unchanged());
        assert!(upload.is_err());
        let error = resume_one(
            &mut signer,
            &keypair,
            &store,
            &identity,
            &request,
            read,
            &mut Vec::new(),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(unchanged());
        assert!(error.contains("dispatch-pending/retry: "), "{error}");
        // The one before could never go on: its review showed another Dispatch.
        elsewhere.origin_shown = Some("https://other.dispatch.example".into());
        let resumed = resume_one(
            &mut signer,
            &keypair,
            &store,
            &identity,
            &request,
            elsewhere,
            &mut Vec::new(),
        )
        .await;
        let error = resumed.unwrap_err().to_string();
        assert!(error.contains("dispatch-refused/origin: "), "{error}");
        assert!(unchanged());
        assert!(signer.certificates().unwrap().is_empty());
        signer.close().await.unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_resume_goes_on_with_what_the_user_confirmed_while_it_sent_another_approval() {
        use pubky_dispatch_client::testing::DISPATCH_ORIGIN;

        let dir = std::env::temp_dir().join(format!("dispatch-again-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (mut signer, _) = scripted_signer(&store, &keypair).await;
        // The store scans by request hash.
        let mut rows = ["one.example", "two.example"]
            .map(|client| client_link(client, &["paykit_pay", "paykit_contacts"]));
        rows.sort_by_key(|(_, hash)| *hash);
        let [(first, first_hash), (second, second_hash)] = rows;

        let confirmed_again = Arc::new(std::sync::Mutex::new(None));
        let (saved, me, taken) = (store.clone(), identity.clone(), confirmed_again.clone());
        let (relay, _) = watched_relay(move |_| {
            if let Some(kept) = taken.lock().unwrap().take() {
                save_pending(&saved, &me, &second_hash, &kept).unwrap();
            }
        })
        .await;
        let confirmed = |link: &str, origin: &str| {
            let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
            let mut kept = Pending::confirmed(&link);
            kept.origin_shown = Some(origin.into());
            kept
        };
        *confirmed_again.lock().unwrap() = Some(confirmed(&second, DISPATCH_ORIGIN));
        let before = [
            (first_hash, confirmed(&first, DISPATCH_ORIGIN)),
            (
                second_hash,
                confirmed(&second, "https://other.dispatch.example"),
            ),
        ];
        for (hash, kept) in &before {
            save_pending(&store, &identity, hash, kept).unwrap();
        }
        let resumed = resume_kept(&mut signer, &keypair, &store, &identity, &mut Vec::new()).await;
        assert!(confirmed_again.lock().unwrap().is_none());
        assert_eq!(resumed.unwrap(), 2);
        assert_eq!(signer.certificates().unwrap().len(), 2);
        signer.close().await.unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_revocation_during_an_upload_stops_the_rest_of_it() {
        let dir = std::env::temp_dir().join(format!("dispatch-upload-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let (asked, revoke) = (EnrollmentRequest::parse(&link).unwrap(), store.clone());
        let (relay, posts) = watched_relay(move |_| {
            set_revoking(&revoke, "me", &asked.auth.client_id, true).unwrap();
        })
        .await;
        let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let mut kept = Pending::confirmed(&link);
        save_pending(&store, "me", &hash, &kept).unwrap();
        let mut pieces = Vec::new();
        let upload = kept.post_claim(&store, "me", &request, &[3; 20 * 2048], "caps", &mut pieces);
        let error = upload.await.map(drop).unwrap_err().to_string();
        assert!(error.contains("dispatch-refused/request: "), "{error}");
        // The first six were on their way together.
        assert!(posts.load(std::sync::atomic::Ordering::SeqCst) <= 6);
        assert!(kept_approval(&store, "me", &hash).unwrap().is_none());
        assert_eq!(pieces.iter().map(Vec::len).sum::<usize>(), 21);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_approval_past_its_hour_is_neither_signed_nor_granted() {
        use pubky_dispatch_client::testing::DISPATCH_ORIGIN;

        let dir = std::env::temp_dir().join(format!("dispatch-late-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (mut signer, _) = scripted_signer(&store, &keypair).await;
        let (relay, posts) = loopback_relay().await;
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
        let request = EnrollmentRequest::parse(&link).unwrap();
        // Read while it was live, then held up by the approvals before it.
        let mut kept = Pending::confirmed(&link);
        kept.origin_shown = Some(DISPATCH_ORIGIN.into());
        kept.saved_at -= PENDING_TTL_SECS;
        save_pending(&store, &identity, &hash, &kept).unwrap();
        let late = kept.clone();
        let error = resume_one(
            &mut signer,
            &keypair,
            &store,
            &identity,
            &request,
            late,
            &mut Vec::new(),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("dispatch-pending/retry: "), "{error}");
        assert!(signer.apps().unwrap().is_empty());
        assert_eq!(posts.load(std::sync::atomic::Ordering::SeqCst), 0);
        // Signed in time, but its hour ended before the grant.
        let grant = async { panic!("a late grant is never started") };
        send_grant(
            &store,
            &identity,
            &request,
            kept,
            DeliveryWindow::start(),
            grant,
        )
        .await
        .unwrap_err();
        let kept = kept_approval(&store, &identity, &hash).unwrap().unwrap();
        assert_eq!(kept.grant, GrantDelivery::Unsent);
        signer.close().await.unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_approval_stopped_during_the_preflight_read_is_not_signed() {
        let dir = std::env::temp_dir().join(format!("dispatch-wait-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let scripted = Scripted::new(&keypair);
        let waiting = Arc::new(Waiting {
            dispatch: scripted.dispatch.transport(),
            until: std::sync::Mutex::new(None),
        });
        let mut signer = scripted
            .create_over(&store, &keypair, waiting.clone())
            .await;
        signer.resume().await.unwrap();
        let sent = scripted.dispatch.applied().len();

        for (revoked, refusal) in [
            (false, "dispatch-pending/retry: "),
            (true, "dispatch-refused/request: "),
        ] {
            let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
            let request = EnrollmentRequest::parse(&link).unwrap();
            let kept = Pending::confirmed(&link);
            save_pending(&store, &identity, &hash, &kept).unwrap();
            let review = signer.review(&request.signed, &request.auth).unwrap();
            let (saved, me, expire) = (store.clone(), identity.clone(), an_hour_passes());
            let client_id = request.auth.client_id.clone();
            waiting.before_next_answer(async move {
                if revoked {
                    let save = move || set_revoking(&saved, &me, &client_id, true).unwrap();
                    tokio::task::spawn_blocking(save).await.unwrap();
                } else {
                    expire();
                    tokio::task::yield_now().await;
                }
            });
            let pieces = &mut Vec::new();
            let approved = approve(
                &mut signer,
                &store,
                &identity,
                &request,
                &kept,
                review,
                pieces,
            );
            let error = approved.await.unwrap_err().to_string();
            assert!(waiting.until.lock().unwrap().is_none());
            assert!(error.contains(refusal), "{error}");
            assert!(signer.certificates().unwrap().is_empty());
            assert_eq!(scripted.dispatch.applied().len(), sent);
            // One that expired waits to be dropped as such. A revoked one is gone.
            let left = kept_approval(&store, &identity, &hash).unwrap();
            assert_eq!(left.is_none(), revoked);
        }
        signer.close().await.unwrap();
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_first_enrollment_leaves_what_the_user_confirmed_meanwhile() {
        use pubky_dispatch_client::testing::DISPATCH_ORIGIN;

        let dir = std::env::temp_dir().join(format!("dispatch-newer-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let identity = Keypair::random().public_key().z32();
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        // Nothing starts for one whose review showed no Dispatch.
        let mut kept = Pending::confirmed(&link);
        save_pending(&store, &identity, &hash, &kept).unwrap();
        kept.origin_shown = Some(DISPATCH_ORIGIN.into());
        std::thread::scope(|scope| {
            let lock = kept_lock();
            let first = scope.spawn(|| {
                first_to_enroll(&store, &identity, None, &mut Vec::new(), &mut Vec::new())
                    .map(|first| first.is_some())
            });
            // It read the first confirmation, and waits to drop it.
            std::thread::sleep(Duration::from_millis(500));
            put_pending(&store, &identity, &hash, &kept).unwrap();
            drop(lock);
            first.join().unwrap().unwrap();
        });
        let left = kept_approval(&store, &identity, &hash).unwrap();
        assert!(same_approval(left.as_ref(), Some(&kept)));
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_approval_leaves_what_the_user_confirmed_meanwhile() {
        use pubky_dispatch_client::testing::DISPATCH_ORIGIN;

        // Whether the approval would be signed, or refused for the Dispatch its review showed.
        for refused in [false, true] {
            let dir = std::env::temp_dir().join(format!("dispatch-again-{}", unix_now_nanos()));
            let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
            let keypair = Keypair::random();
            let identity = keypair.public_key().z32();
            let scripted = Scripted::new(&keypair);
            let waiting = Arc::new(Waiting {
                dispatch: scripted.dispatch.transport(),
                until: std::sync::Mutex::new(None),
            });
            let mut signer = scripted
                .create_over(&store, &keypair, waiting.clone())
                .await;
            let (relay, _) = loopback_relay().await;
            let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
            let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
            let request = EnrollmentRequest::parse(&link).unwrap();
            let mut kept = Pending::confirmed(&link);
            kept.origin_shown = Some(match refused {
                true => "https://elsewhere.example".into(),
                false => DISPATCH_ORIGIN.into(),
            });
            save_pending(&store, &identity, &hash, &kept).unwrap();
            // The user confirms it again while the signer enrolls the identity.
            kept.saved_at += 1;
            kept.origin_shown = Some(DISPATCH_ORIGIN.into());
            let (saved, me, newer) = (store.clone(), identity.clone(), kept.clone());
            waiting.before_next_answer(async move {
                let save = move || save_pending(&saved, &me, &hash, &newer).unwrap();
                tokio::task::spawn_blocking(save).await.unwrap();
            });
            let (shown, pieces) = (DISPATCH_ORIGIN, &mut Vec::new());
            let approved = approve_open(
                &mut signer,
                &keypair,
                &store,
                &identity,
                &request,
                shown,
                pieces,
            );
            let _ = approved.await;
            let left = kept_approval(&store, &identity, &hash).unwrap();
            assert!(
                same_approval(left.as_ref(), Some(&kept)),
                "refused: {refused}"
            );
            // The newer one is signed and delivered as confirmed.
            let resumed =
                resume_kept(&mut signer, &keypair, &store, &identity, &mut Vec::new()).await;
            assert_eq!(resumed.unwrap(), 1);
            signer.close().await.unwrap();
            drop(store);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[tokio::test]
    async fn a_first_enrollment_goes_on_only_while_its_approval_holds() {
        use pubky_dispatch_client::testing::DISPATCH_ORIGIN;

        for revoked in [false, true] {
            let dir = std::env::temp_dir().join(format!("dispatch-hold-test-{}", unix_now_nanos()));
            let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
            let keypair = Keypair::random();
            let identity = keypair.public_key().z32();
            let scripted = Scripted::new(&keypair);
            let waiting = Arc::new(Waiting {
                dispatch: scripted.dispatch.transport(),
                until: std::sync::Mutex::new(None),
            });
            let mut signer = scripted
                .create_over(&store, &keypair, waiting.clone())
                .await;
            let (relay, _) = loopback_relay().await;
            let keep = |age| {
                let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
                let mut kept =
                    Pending::confirmed(&link.replace("https://httprelay.pubky.app/inbox/", &relay));
                kept.origin_shown = Some(DISPATCH_ORIGIN.into());
                kept.saved_at -= age;
                save_pending(&store, &identity, &hash, &kept).unwrap();
                EnrollmentRequest::parse(&kept.url).unwrap()
            };

            // The approval ends while the signer looks for the identity's account.
            let request = keep(0);
            let (saved, me, expire) = (store.clone(), identity.clone(), an_hour_passes());
            let client_id = request.auth.client_id.clone();
            waiting.before_next_answer(async move {
                if revoked {
                    let save = move || set_revoking(&saved, &me, &client_id, true).unwrap();
                    tokio::task::spawn_blocking(save).await.unwrap();
                } else {
                    expire();
                    tokio::task::yield_now().await;
                }
            });
            let shown = DISPATCH_ORIGIN;
            let error = approve_open(
                &mut signer,
                &keypair,
                &store,
                &identity,
                &request,
                shown,
                &mut Vec::new(),
            )
            .await
            .unwrap_err()
            .to_string();
            assert!(waiting.until.lock().unwrap().is_none());
            let refusal = match revoked {
                true => "dispatch-refused/request: ",
                false => "dispatch-pending/retry: ",
            };
            assert!(error.contains(refusal), "{error}");
            assert!(scripted.dispatch.identity_doc().is_none());

            // Nor does a later launch enroll the identity for it, or for one that ended since.
            keep(PENDING_TTL_SECS);
            let resumed =
                resume_kept(&mut signer, &keypair, &store, &identity, &mut Vec::new()).await;
            assert_eq!(resumed.unwrap(), 0);
            assert!(scripted.dispatch.identity_doc().is_none());
            assert!(pending(&store, &identity).unwrap().is_empty());
            // So [`dispatch_install_id`] answers none, and the host keeps an ID from before.
            assert!(!has_signed(&signer).unwrap());

            // One the user confirms now finishes it.
            keep(0);
            set_revoking(&store, &identity, &request.auth.client_id, false).unwrap();
            let resumed =
                resume_kept(&mut signer, &keypair, &store, &identity, &mut Vec::new()).await;
            assert_eq!(resumed.unwrap(), 1);
            assert!(scripted.dispatch.identity_doc().is_some());
            assert!(has_signed(&signer).unwrap());
            signer.close().await.unwrap();
            drop(store);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn a_first_approval_stopped_by_the_clock_is_not_a_renewal() {
        use pubky_dispatch_client::testing::{DISPATCH_ORIGIN, START_MS};

        let dir = std::env::temp_dir().join(format!("dispatch-clock-test-{}", unix_now_nanos()));
        let path = dir.to_str().unwrap().to_owned();
        let key = "cd".repeat(32);
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let client_id = request.auth.client_id.clone();
        let error = run({
            let (path, key, identity, link) =
                (path.clone(), key.clone(), identity.clone(), link.clone());
            async move {
                let store = open_store(&path, &key)?;
                // A clock of this device, apart from the Dispatch's.
                let scripted = Scripted {
                    clock: Arc::new(pubky_dispatch_client::clock::TestClock::new(START_MS)),
                    ..Scripted::new(&keypair)
                };
                let mut signer = scripted.create(&store, &keypair).await;
                signer.resume().await.unwrap();
                scripted.clock.advance_ms(3_600_000);
                let mut kept = Pending::confirmed(&link);
                kept.origin_shown = Some(DISPATCH_ORIGIN.into());
                save_pending(&store, &identity, &request.hash, &kept)?;
                let shown = DISPATCH_ORIGIN;
                let approved = approve_open(
                    &mut signer,
                    &keypair,
                    &store,
                    &identity,
                    &request,
                    shown,
                    &mut Vec::new(),
                )
                .await;
                note_listed(&store, &identity, &signer)?;
                signer.close().await.map_err(signer_error)?;
                approved
            }
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("dispatch-pending/clock: "), "{error}");

        let review = dispatch_review_request(link, identity.clone(), path.clone(), key.clone());
        let review: serde_json::Value = serde_json::from_str(&review.unwrap()).unwrap();
        assert_eq!(review["renews"], false);
        assert_eq!(review["renewsCertificate"], serde_json::Value::Null);
        // Revoking it still finds what may have been signed, and it isn't shown as connected.
        let (public_key, dir_of_store) = (identity.clone(), path.clone());
        let enrolled = dispatch_enrolled_apps(public_key, dir_of_store, key.clone());
        assert!(enrolled.unwrap().is_empty());
        assert!(dispatch_app_enrolled(client_id, identity, path, key).unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn no_signer_is_created_for_an_approval_revoked_before() {
        let dir = std::env::temp_dir().join(format!("dispatch-first-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let mut kept = Pending::confirmed(&link);
        kept.origin_shown = Some("https://dispatch.example".into());
        save_pending(&store, &identity, &hash, &kept).unwrap();
        // The whole revocation, between the confirmation and the first signer.
        let client_id = &request.auth.client_id;
        set_revoking(&store, &identity, client_id, true).unwrap();
        finish_unsigned_revocation(&store, &identity, client_id, None).unwrap();
        assert!(!revoking(&store, &identity, client_id).unwrap());

        let home = Arc::new(RootHomeserver::new(keypair.clone()));
        let pieces = &mut Vec::new();
        let created = open_or_create(&store, &keypair, &home, &request, &kept, pieces).await;
        let error = created.unwrap_err().to_string();
        assert!(error.contains("dispatch-refused/request: "), "{error}");
        let env = signer_env(&store, &home).unwrap();
        let left = open_signer(env, &keypair).await.unwrap();
        assert!(left.is_none());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A first setup begun at a Dispatch that is gone since, and the way on from it.
    struct FirstSetup {
        dir: std::path::PathBuf,
        store: Arc<SqliteStore>,
        keypair: Keypair,
        identity: String,
        home: Arc<RootHomeserver>,
    }

    const GONE: &str = "https://gone.example";

    impl FirstSetup {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("dispatch-{name}-{}", unix_now_nanos()));
            let keypair = Keypair::random();
            Self {
                store: open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap(),
                identity: keypair.public_key().z32(),
                home: Arc::new(RootHomeserver::new(keypair.clone())),
                dir,
                keypair,
            }
        }

        /// The answer to the account that it creates is lost. Returns the install ID of the signer it
        /// leaves.
        async fn begin(&self) -> [u8; 16] {
            use pubky_dispatch_client::testing::Fault;

            let created = unenrolled_signer(&self.store, &self.keypair, &self.home, GONE).await;
            self.close(created.unwrap()).await;
            let gone = Scripted::at(&self.keypair, GONE);
            gone.dispatch.fail_next(Fault::LoseAnswer {
                path: "/v1/enroll".into(),
            });
            let env = gone.env(&self.store);
            let mut signer = Signer::open(env, keyring(&self.keypair).unwrap())
                .await
                .unwrap();
            signer.resume().await.unwrap_err();
            assert_eq!(signer.first_enrollment_origin().unwrap(), Some(GONE));
            save_origin(&self.store, &self.identity, &signer, None).unwrap();
            let install = signer.install_id();
            self.close(signer).await;
            install
        }

        async fn close(&self, signer: Signer) {
            close_signer(signer, &self.store, &self.identity, Ok(()))
                .await
                .unwrap();
        }

        async fn review(&self, link: &str) -> DispatchEnrollmentReview {
            let (link, identity) = (link.to_owned(), self.identity.clone());
            let (dir, key) = (self.dir.to_str().unwrap().to_owned(), "ab".repeat(32));
            let review = move || dispatch_review_request(link, identity, dir, key).unwrap();
            let review = tokio::task::spawn_blocking(review).await.unwrap();
            serde_json::from_str(&review).unwrap()
        }

        /// Keep that the user confirmed `link` at `saved_at` with a review that shows `origin`.
        fn keep(&self, link: &str, origin: &str, saved_at: u64) -> (EnrollmentRequest, Pending) {
            let request = EnrollmentRequest::parse(link).unwrap();
            let kept = Pending {
                saved_at,
                origin_shown: Some(origin.into()),
                ..Pending::confirmed(link)
            };
            keep_confirmed(&self.store, &self.identity, &request.hash, kept.clone()).unwrap();
            (request, kept)
        }

        /// The user confirms `link` with a review that shows `origin`.
        async fn confirm(&self, link: &str, origin: &str) -> (EnrollmentRequest, Signer) {
            let (request, kept) = self.keep(link, origin, unix_now());
            let (store, pieces) = (&self.store, &mut Vec::new());
            let signer = open_or_create(store, &self.keypair, &self.home, &request, &kept, pieces)
                .await
                .unwrap();
            (request, signer)
        }

        /// Resume while no Dispatch answers. Returns the signer that this leaves, and the approval that
        /// it goes on for.
        async fn resume(&self) -> (Signer, Option<EnrollmentRequest>) {
            let (store, identity, keypair) = (&self.store, &self.identity, &self.keypair);
            let (tried, pieces) = (&mut Vec::new(), &mut Vec::new());
            let env = || signer_env(store, &self.home).unwrap();
            let (signer, home) = (open_signer(env(), keypair).await, self.home.clone());
            let signer = signer.unwrap();
            let resumed = resume_all(signer, home, keypair, store, identity, tried, pieces).await;

            let signer = open_signer(env(), keypair).await.unwrap().unwrap();
            let first = first_to_enroll(store, identity, Some(&signer), tried, pieces).unwrap();
            match &first {
                Some(_) => {
                    let error = resumed.unwrap_err().to_string();
                    assert!(error.contains("dispatch-pending/retry: "), "{error}");
                }
                None => resumed.unwrap(),
            }
            (signer, first.map(|(request, _)| request))
        }

        async fn approve(
            &self,
            signer: &mut Signer,
            request: &EnrollmentRequest,
            shown: &str,
        ) -> Result<(), PubkyCoreError> {
            let (store, identity, pieces) = (&self.store, &self.identity, &mut Vec::new());
            approve_open(
                signer,
                &self.keypair,
                store,
                identity,
                request,
                shown,
                pieces,
            )
            .await
        }

        fn end(self) {
            drop(self.store);
            let _ = std::fs::remove_dir_all(self.dir);
        }
    }

    /// The link of the app `client_id`, which names the Dispatch at `origin`.
    fn link_to(origin: &str, client_id: &str) -> String {
        let (link, _) = client_link(client_id, &["paykit_pay", "paykit_contacts"]);
        link.replace("https://dispatch.staging.pubky.app", origin)
    }

    #[tokio::test]
    async fn a_first_setup_begins_again_at_the_dispatch_that_a_later_link_names() {
        use pubky_dispatch_client::testing::DISPATCH_ORIGIN;

        let setup = FirstSetup::new("elsewhere-test");
        let scripted = Scripted::new(&setup.keypair);
        let install = setup.begin().await;
        assert_eq!(
            setup
                .review(&link_to(GONE, "to.bitkit"))
                .await
                .dispatch_origin,
            GONE
        );
        let (relay, _) = loopback_relay().await;
        let link = link_to(DISPATCH_ORIGIN, "to.bitkit")
            .replace("https://httprelay.pubky.app/inbox/", &relay);
        let review = setup.review(&link).await;
        assert_eq!(review.dispatch_origin, DISPATCH_ORIGIN);
        assert!(!review.enrolled);

        let (request, signer) = setup.confirm(&link, &review.dispatch_origin).await;
        assert_eq!(
            signer.first_enrollment_origin().unwrap(),
            Some(DISPATCH_ORIGIN)
        );
        assert_ne!(signer.install_id(), install);
        setup.close(signer).await;
        let env = scripted.env(&setup.store);
        let mut signer = Signer::open(env, keyring(&setup.keypair).unwrap())
            .await
            .unwrap();
        let approved = setup.approve(&mut signer, &request, DISPATCH_ORIGIN).await;
        approved.unwrap();
        assert!(scripted.dispatch.identity_doc().is_some());
        setup.close(signer).await;

        let review = setup.review(&link_to(GONE, "to.bitkit")).await;
        assert_eq!(review.dispatch_origin, DISPATCH_ORIGIN);
        assert!(review.enrolled);
        setup.end();
    }

    #[tokio::test]
    async fn a_signer_with_an_account_stays_at_its_dispatch() {
        use pubky_dispatch_client::testing::DISPATCH_ORIGIN;

        let setup = FirstSetup::new("account-test");
        let (signer, dispatch) = scripted_signer(&setup.store, &setup.keypair).await;
        let (install, version) = (signer.install_id(), dispatch.applied().len());
        save_origin(&setup.store, &setup.identity, &signer, None).unwrap();
        // The app stopped before it noted that the Dispatch took the setup.
        signer.close().await.unwrap();
        note_first_setup(&setup.store, &setup.identity, true).unwrap();

        let link = link_to(GONE, "to.bitkit");
        let (request, mut signer) = setup.confirm(&link, GONE).await;
        assert_eq!(signer.install_id(), install);
        let approved = setup.approve(&mut signer, &request, GONE).await;
        let error = approved.unwrap_err().to_string();
        assert!(error.contains("dispatch-refused/origin: "), "{error}");
        assert_eq!(dispatch.applied().len(), version);
        setup.close(signer).await;
        assert_eq!(setup.review(&link).await.dispatch_origin, DISPATCH_ORIGIN);
        setup.end();
    }

    #[tokio::test]
    async fn a_first_setup_that_another_app_waits_for_stays_at_its_dispatch() {
        use pubky_dispatch_client::testing::DISPATCH_ORIGIN;

        // Another app, or the same one on another phone.
        for client_id in ["other.example", "to.bitkit"] {
            let setup = FirstSetup::new("awaited-test");
            let install = setup.begin().await;
            let other = link_to(GONE, client_id);
            let (waiting, signer) = setup.confirm(&other, GONE).await;
            setup.close(signer).await;

            let link = link_to(DISPATCH_ORIGIN, "to.bitkit");
            assert_eq!(setup.review(&link).await.dispatch_origin, GONE);
            let (request, mut signer) = setup.confirm(&link, DISPATCH_ORIGIN).await;
            assert_eq!(signer.install_id(), install, "{client_id}");
            let approved = setup.approve(&mut signer, &request, DISPATCH_ORIGIN).await;
            let error = approved.unwrap_err().to_string();
            assert!(error.contains("dispatch-refused/origin: "), "{error}");
            setup.close(signer).await;
            let kept = kept_approval(&setup.store, &setup.identity, &waiting.hash).unwrap();
            assert_eq!(kept.unwrap().origin_shown.as_deref(), Some(GONE));

            // Its hour is over.
            let kept = Pending {
                saved_at: unix_now() - PENDING_TTL_SECS,
                ..Pending::confirmed(&other)
            };
            save_pending(&setup.store, &setup.identity, &waiting.hash, &kept).unwrap();
            assert_eq!(setup.review(&link).await.dispatch_origin, DISPATCH_ORIGIN);
            let (_, signer) = setup.confirm(&link, DISPATCH_ORIGIN).await;
            assert_ne!(signer.install_id(), install, "{client_id}");
            setup.close(signer).await;
            setup.end();
        }
    }

    #[tokio::test]
    async fn a_resume_begins_a_first_setup_again_when_the_app_was_closed_before_it_did() {
        use pubky_dispatch_client::testing::DISPATCH_ORIGIN;

        let scopes = ["paykit_pay", "paykit_contacts"];
        let keys = pubky_dispatch_core::keys::AppKeys::generate().unwrap();
        // The app asked at the first Dispatch, and later with a link that names another.
        let (earlier, _) = app_link(&keys, "to.bitkit", &scopes);
        let earlier = earlier.replace("https://dispatch.staging.pubky.app", GONE);
        let (later, _) = app_link(&keys, "to.bitkit", &scopes);
        let later = later.replace("https://dispatch.staging.pubky.app", DISPATCH_ORIGIN);
        let now = unix_now();

        // The clock can stand still or be set back in between.
        for before in [now - 60, now, now + 30] {
            let setup = FirstSetup::new("closed-test");
            let install = setup.begin().await;
            setup.keep(&earlier, GONE, before);
            let (request, _) = setup.keep(&later, DISPATCH_ORIGIN, now);
            let (signer, goes_on) = setup.resume().await;
            let origin = signer.first_enrollment_origin().unwrap();
            assert_eq!(origin, Some(DISPATCH_ORIGIN), "{before}, {now}");
            assert_ne!(signer.install_id(), install);
            assert_eq!(goes_on.unwrap().hash, request.hash);
            setup.close(signer).await;
            setup.end();
        }

        // The user confirmed the first one again since, another app waits for it, or the user
        // revoked the app.
        for case in ["again", "awaited", "revoked"] {
            let setup = FirstSetup::new("closed-test");
            let install = setup.begin().await;
            let other = link_to(GONE, "other.example");
            let awaited = (case == "awaited").then(|| setup.keep(&other, GONE, now - 60));
            setup.keep(&later, DISPATCH_ORIGIN, now - 30);
            let goes_on_for = match case {
                "again" => Some(setup.keep(&earlier, GONE, now)),
                "awaited" => awaited,
                _ => {
                    mark_revoked(&setup.store, &setup.identity, &[keys.app_id_bytes()]).unwrap();
                    None
                }
            };
            let (signer, goes_on) = setup.resume().await;
            assert_eq!(signer.install_id(), install, "{case}");
            let hash = |request: EnrollmentRequest| request.hash;
            let goes_on_for = goes_on_for.map(|(request, _)| hash(request));
            assert_eq!(goes_on.map(hash), goes_on_for, "{case}");
            setup.close(signer).await;
            setup.end();
        }
    }

    #[tokio::test]
    async fn a_resume_begins_the_first_setup_with_what_the_user_confirmed_last() {
        use pubky_dispatch_client::testing::DISPATCH_ORIGIN;

        // The app was closed before a signer was there. Its records go by the hash of a request, so
        // the last one is once before the other and once after it.
        for is_first in [true, false] {
            let setup = FirstSetup::new("two-kept-test");
            let mut asked = [(GONE, "one.example"), (DISPATCH_ORIGIN, "two.example")]
                .map(|(origin, client_id)| (origin, link_to(origin, client_id)));
            asked.sort_by_key(|(_, link)| EnrollmentRequest::parse(link).unwrap().hash);
            if is_first {
                asked.reverse();
            }
            let now = unix_now();
            let [_, (last, _)] = asked.map(|(origin, link)| setup.keep(&link, origin, now));
            let (signer, goes_on) = setup.resume().await;
            let origin = signer.first_enrollment_origin().unwrap();
            assert_eq!(origin, last.origin.as_deref(), "{is_first}");
            assert_eq!(goes_on.unwrap().hash, last.hash, "{is_first}");
            setup.close(signer).await;
            setup.end();
        }
    }

    #[test]
    fn a_signed_approval_is_not_delivered_at_another_dispatch_than_just_shown() {
        use pubky_dispatch_client::testing::DISPATCH_ORIGIN;

        let dir = std::env::temp_dir().join(format!("dispatch-retry-test-{}", unix_now_nanos()));
        let path = dir.to_str().unwrap().to_owned();
        let key = "cd".repeat(32);
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        // A relay nobody runs.
        let link = link.replace("https://httprelay.pubky.app/", "http://127.0.0.1:9/");
        // Signed and published, then the relay didn't answer.
        run({
            let (path, key, keypair) = (path.clone(), key.clone(), keypair.clone());
            let (link, identity) = (link.clone(), identity.clone());
            async move {
                let store = open_store(&path, &key)?;
                let (mut signer, _) = scripted_signer(&store, &keypair).await;
                let request = EnrollmentRequest::parse(&link)?;
                let review = signer.review(&request.signed, &request.auth).unwrap();
                let mut kept = Pending::confirmed(&link);
                kept.origin_shown = Some(DISPATCH_ORIGIN.into());
                kept.consent = Some(review.consent());
                save_pending(&store, &identity, &hash, &kept)?;
                signer.approve(review).await.unwrap();
                signer.close().await.map_err(signer_error)
            }
        })
        .unwrap();
        let error = dispatch_approve_request(
            link.clone(),
            hex::encode(keypair.secret_key()),
            path.clone(),
            key.clone(),
            review_json(&link, &identity, false, "https://dispatch.pubky.app"),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("dispatch-refused/origin: "), "{error}");
        let store = open_store(&path, &key).unwrap();
        assert!(pending(&store, &identity).unwrap().is_empty());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Where the signer keeps its records.
    fn records_ns(identity: &str) -> String {
        format!("signer/{identity}")
    }

    /// Change the signer's state record.
    fn edit_state(
        store: &Arc<SqliteStore>,
        identity: &str,
        change: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
    ) {
        let (records, key) = (records_ns(identity), b"state".to_vec());
        let state = store.get(&records, &key).unwrap().unwrap();
        let mut state = serde_json::from_slice(&state).unwrap();
        change(&mut state);
        let mut batch = WriteBatch::new();
        let state = serde_json::to_vec(&state).unwrap();
        batch.put(&records, key, state).unwrap();
        store.commit(batch).unwrap();
    }

    /// Leave the signer's records as a later version could, which may have anything but their
    /// version in another form.
    fn write_by_later_version(store: &Arc<SqliteStore>, identity: &str) {
        edit_state(store, identity, |state| {
            let version = state["v"].as_u64().unwrap();
            state.insert("v".into(), (version + 1).into());
            state.insert("identity".into(), "another form".into());
        });
    }

    /// The signer refuses records of any other version than its own alike, and `update-required` is the
    /// answer for a later one only. With a second version there can be earlier ones: before the pin
    /// moves there, test that the new signer opens them, or give them another answer.
    #[test]
    fn no_earlier_version_of_the_signers_records_exists_yet() {
        assert_eq!(pubky_dispatch_signer::state::SCHEMA_VERSION, 1);
    }

    #[test]
    fn a_grant_that_may_have_been_sent_stays_noted_when_the_signer_needs_an_update() {
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let dir = std::env::temp_dir().join(format!("dispatch-later-test-{}", unix_now_nanos()));
        let (path, key) = (dir.to_str().unwrap().to_owned(), "cd".repeat(32));
        run({
            let (path, key, keypair) = (path.clone(), key.clone(), keypair.clone());
            async move {
                let store = open_store(&path, &key)?;
                let (signer, _) = scripted_signer(&store, &keypair).await;
                signer.close().await.map_err(signer_error)
            }
        })
        .unwrap();
        let store = open_store(&path, &key).unwrap();
        write_by_later_version(&store, &identity);
        let origin = "https://dispatch.staging.pubky.app";
        for (grant, stays) in [
            (GrantDelivery::Unsent, false),
            (GrantDelivery::Unconfirmed, true),
            (GrantDelivery::Sent, true),
        ] {
            let mut kept = Pending::confirmed(&link);
            kept.grant = grant;
            save_pending(&store, &identity, &hash, &kept).unwrap();
            let error = dispatch_approve_request(
                link.clone(),
                hex::encode(keypair.secret_key()),
                path.clone(),
                key.clone(),
                review_json(&link, &identity, false, origin),
            )
            .unwrap_err()
            .to_string();
            assert!(
                error.contains("dispatch-refused/update-required: "),
                "{error}"
            );
            let kept = kept_approval(&store, &identity, &hash).unwrap();
            assert_eq!(kept.map(|kept| kept.grant), stays.then_some(grant));
        }
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_granted_request_is_answered_through_any_link_with_the_same_relay() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        // The app opens the signer again, with another address to return to.
        let again = format!("{link}&x-success=bitkit%3A%2F%2Fapproved%3Ftry%3D2");
        // Both spellings of an inbox have the same channels.
        let unslashed = again.replace("/inbox/&", "/inbox&");
        assert_ne!(unslashed, again);
        let other = link.replace("httprelay.pubky.app", "relay.example.com");
        assert_ne!(other, link);
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let dir = std::env::temp_dir().join(format!("dispatch-relay-test-{}", unix_now_nanos()));
        let path = dir.to_str().unwrap().to_owned();
        let key = "cd".repeat(32);
        let origin = "https://dispatch.staging.pubky.app";
        run({
            let (path, key, keypair) = (path.clone(), key.clone(), keypair.clone());
            async move {
                let store = open_store(&path, &key)?;
                let home = Arc::new(RootHomeserver::new(keypair.clone()));
                let signer = unenrolled_signer(&store, &keypair, &home, origin).await?;
                close(signer, home, &store, &keypair.public_key().z32(), Ok(())).await
            }
        })
        .unwrap();
        // Granted through the first link, its claim not cleared yet.
        let request = EnrollmentRequest::parse(&link).unwrap();
        let mut granted = Pending::confirmed(&link);
        granted.grant = GrantDelivery::Sent;
        granted.origin_shown = Some(origin.into());
        let save = |kept: &Pending| {
            let store = open_store(&path, &key).unwrap();
            save_pending(&store, &identity, &request.hash, kept).unwrap();
        };
        save(&granted);
        let approval_sent = |link: &str| {
            let review =
                dispatch_review_request(link.into(), identity.clone(), path.clone(), key.clone());
            let review: serde_json::Value = serde_json::from_str(&review.unwrap()).unwrap();
            review["approvalSent"].clone()
        };
        let approve = |link: &str| {
            dispatch_approve_request(
                link.into(),
                hex::encode(keypair.secret_key()),
                path.clone(),
                key.clone(),
                review_json(link, &identity, false, origin),
            )
        };
        for link in [&link, &again, &unslashed] {
            assert_eq!(approval_sent(link), true);
            approve(link).unwrap();
        }
        assert_eq!(approval_sent(&other), false);
        let error = approve(&other).unwrap_err().to_string();
        assert!(error.contains("dispatch-refused/request: "), "{error}");
        // Nothing else reads as sent: past its hour the user approves afresh.
        for (grant, age) in [
            (GrantDelivery::Sent, PENDING_TTL_SECS),
            (GrantDelivery::Unconfirmed, 0),
            (GrantDelivery::Unsent, 0),
        ] {
            let mut kept = granted.clone();
            kept.grant = grant;
            kept.saved_at -= age;
            save(&kept);
            assert_eq!(approval_sent(&link), false);
        }
        save(&granted);
        // The first link's approval stays, for the resume that clears its claim.
        let store = open_store(&path, &key).unwrap();
        let kept = kept_approval(&store, &identity, &request.hash)
            .unwrap()
            .unwrap();
        assert!(kept.grant == GrantDelivery::Sent && kept.url == link);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_interrupted_upload_goes_on_through_a_link_with_another_return_address() {
        use std::sync::atomic::Ordering::SeqCst;

        let dir = delivery_test_dir();
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let (mut signer, _) = scripted_signer(&store, &keypair).await;
        signer.resume().await.unwrap();
        let (relay, posts) = loopback_relay().await;
        let (link, hash) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let link = link.replace("https://httprelay.pubky.app/inbox/", &relay);
        // Signed, its claim saved for the upload, then the app was closed.
        let request = confirm(&signer, &store, &identity, &link).unwrap();
        let mut kept = kept_approval(&store, &identity, &hash).unwrap().unwrap();
        let review = signer.review(&request.signed, &request.auth).unwrap();
        kept.consent = Some(review.consent());
        save_pending(&store, &identity, &hash, &kept).unwrap();
        let approved = signer.approve(review).await.unwrap();
        let upload = kept
            .prepare_claim(&store, &identity, &request, &approved.claim, &approved.caps)
            .unwrap()
            .unwrap();
        assert_eq!(posts.load(SeqCst), 0);

        let again = format!("{link}&x-success=bitkit%3A%2F%2Fapproved%3Ftry%3D2");
        let again = again.replace("/inbox/&", "/inbox&");
        confirm_and_approve(&mut signer, &keypair, &store, &again)
            .await
            .unwrap();
        // The saved claim, in its pieces and their index, then one grant.
        let pieces = request.piece_channels(&upload).count();
        assert_eq!(posts.load(SeqCst), pieces + 2);
        let sent = kept_approval(&store, &identity, &hash).unwrap().unwrap();
        assert_eq!(sent.grant, GrantDelivery::Sent);
        let body = URL_SAFE_NO_PAD.encode(upload);
        assert_eq!(sent.sealed_claim.unwrap().body, body);
        assert_eq!(signer.apps().unwrap().len(), 1);
        signer.close().await.unwrap();
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn resume_without_a_signer_starts_nothing_for_a_revoked_app() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let dir = std::env::temp_dir().join(format!("dispatch-tomb-test-{}", unix_now_nanos()));
        let path = dir.to_str().unwrap().to_owned();
        let key = "cd".repeat(32);
        let app_id = request.app_request.body().app_id;
        {
            let store = open_store(&path, &key).unwrap();
            let mut kept = Pending::confirmed(&link);
            kept.origin_shown = Some("https://dispatch.staging.pubky.app".into());
            save_pending(&store, &identity, &request.hash, &kept).unwrap();
            mark_revoked(&store, &identity, &[app_id]).unwrap();
        }
        let resumed = resumed(hex::encode(keypair.secret_key()), &path, &key);
        assert_eq!(resumed, nothing_kept());
        let store = open_store(&path, &key).unwrap();
        assert!(pending(&store, &identity).unwrap().is_empty());
        assert!(revoked(&store, &identity, &app_id).unwrap());
        // No signer was created: no origin was bound.
        assert!(load_origin(&store, &identity).unwrap().is_none());
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn resume_says_why_an_approval_can_not_set_the_identity_up() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let keypair = Keypair::random();
        let identity = keypair.public_key().z32();
        let key = "cd".repeat(32);
        // Its review showed no Dispatch, or its relay isn't allowed any more.
        let relay = link.replace("https://httprelay", "http://httprelay");
        for (link, code) in [(&link, "request"), (&relay, "link")] {
            let request = EnrollmentRequest::read(link).unwrap();
            let dir = std::env::temp_dir().join(format!("dispatch-why-{}", unix_now_nanos()));
            let path = dir.to_str().unwrap().to_owned();
            let store = open_store(&path, &key).unwrap();
            save_pending(&store, &identity, &request.hash, &Pending::confirmed(link)).unwrap();
            drop(store);
            let mut resumed = resumed(hex::encode(keypair.secret_key()), &path, &key);
            let error = resumed["approvals"][0]["error"].take();
            let error = error.as_str().unwrap_or_default();
            assert!(
                error.starts_with(&format!("dispatch-refused/{code}: ")),
                "{error}"
            );
            assert_eq!(resumed, only_dropped(&request));
            let store = open_store(&path, &key).unwrap();
            assert!(pending(&store, &identity).unwrap().is_empty());
            assert!(load_origin(&store, &identity).unwrap().is_none());
            drop(store);
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn paykit_scope_rules_are_checked_when_the_request_is_read() {
        let (link, _) = bitkit_link(&["paykit_pay"]);
        let error = EnrollmentRequest::parse(&link).err().unwrap().to_string();
        assert!(
            error.contains("dispatch-refused/request: ") && error.contains("paykit_contacts"),
            "{error}"
        );
    }

    #[test]
    fn unknown_scopes_are_refused_when_the_request_is_read() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts", "not_a_paykit_scope"]);
        let error = EnrollmentRequest::parse(&link).err().unwrap().to_string();
        assert!(error.contains("dispatch-refused/request: "), "{error}");
    }

    #[test]
    fn origins_compare_as_origins() {
        assert!(same_origin(
            "https://dispatch.staging.pubky.app",
            "https://dispatch.staging.pubky.app/"
        ));
        assert!(!same_origin(
            "https://dispatch.staging.pubky.app",
            "https://dispatch.pubky.app"
        ));
    }

    #[test]
    fn ring_scheme_links_are_accepted() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let ring = link.replacen("pubkyauth://", "pubkyring://", 1);
        assert!(EnrollmentRequest::parse(&ring).is_ok());
    }

    #[test]
    fn a_revocation_without_a_signer_leaves_a_fresh_approvals_app() {
        let (link, _) = bitkit_link(&["paykit_pay", "paykit_contacts"]);
        let request = EnrollmentRequest::parse(&link).unwrap();
        let client = request.auth.client_id.clone();
        let kept_id = request.app_request.body().app_id;
        let dir = std::env::temp_dir().join(format!("dispatch-unsigned-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"cd".repeat(32)).unwrap();
        // The revoked App ID, an approval kept before the revocation, and an App ID a fresh
        // approval recorded after a resume cleared it and a new revocation began.
        remember_app(&store, "me", &client, [1; 16]).unwrap();
        save_pending(&store, "me", &request.hash, &Pending::confirmed(&link)).unwrap();
        remember_app(&store, "me", &client, [2; 16]).unwrap();
        put_revoking(&store, "me", &client, true).unwrap();
        // A resume leaves an app with App IDs recorded to the signer.
        finish_unsigned_revocation(&store, "me", &client, None).unwrap();
        assert_eq!(enrolled_apps(&store, "me", &client).unwrap().len(), 2);
        assert!(kept_approval(&store, "me", &request.hash)
            .unwrap()
            .is_some());
        finish_unsigned_revocation(&store, "me", &client, Some(&[[1; 16]])).unwrap();
        assert_eq!(enrolled_apps(&store, "me", &client).unwrap(), vec![[2; 16]]);
        assert!(kept_approval(&store, "me", &request.hash)
            .unwrap()
            .is_none());
        assert!(revoked(&store, "me", &kept_id).unwrap());
        assert!(revoking(&store, "me", &client).unwrap());
        // With nothing else left, the revocation is done.
        finish_unsigned_revocation(&store, "me", &client, Some(&[[2; 16]])).unwrap();
        assert!(enrolled_apps(&store, "me", &client).unwrap().is_empty());
        assert!(!revoking(&store, "me", &client).unwrap());
        // One no longer revoking is left as it is.
        remember_app(&store, "me", &client, [3; 16]).unwrap();
        finish_unsigned_revocation(&store, "me", &client, Some(&[[3; 16]])).unwrap();
        assert_eq!(enrolled_apps(&store, "me", &client).unwrap(), vec![[3; 16]]);
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_app_id_is_not_recorded_to_sign_while_its_app_is_revoked() {
        let dir = std::env::temp_dir().join(format!("dispatch-to-sign-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"cd".repeat(32)).unwrap();
        remember_app_to_sign(&store, "me", "bitkit", [1; 16]).unwrap();
        mark_revoked(&store, "me", &[[2; 16]]).unwrap();
        let error = remember_app_to_sign(&store, "me", "bitkit", [2; 16])
            .unwrap_err()
            .to_string();
        assert!(error.contains("dispatch-refused/request: "), "{error}");
        put_revoking(&store, "me", "bitkit", true).unwrap();
        assert!(remember_app_to_sign(&store, "me", "bitkit", [3; 16]).is_err());
        assert_eq!(
            enrolled_apps(&store, "me", "bitkit").unwrap(),
            vec![[1; 16]]
        );
        drop(store);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_refusal_stays_one_when_the_approval_would_be_kept() {
        let refusal = refused(REFUSED_LINK, "bad link");
        assert_eq!(
            pending_error(refusal).to_string(),
            refused(REFUSED_LINK, "bad link").to_string()
        );
        let store = pending_error(validation("disk full")).to_string();
        assert!(store.contains("dispatch-pending/retry: "), "{store}");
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
    #[test]
    fn a_kept_approval_lives_an_hour_on_the_device_clock() {
        let mut kept = Pending::confirmed("pubkyauth://x");
        kept.saved_at = 10_000;
        assert!(kept.is_live(10_000 + PENDING_TTL_SECS - 1));
        assert!(!kept.is_live(10_000 + PENDING_TTL_SECS));
        // Saved on a clock two hours fast, it has expired once the clock is corrected.
        assert!(kept.is_live(10_000 - 60) && !kept.is_live(10_000 - 2 * 60 * 60));
        // Saved on a clock two hours slow, it has expired once the clock is corrected.
        assert!(!kept.is_live(10_000 + 2 * 60 * 60));
        // A row written with the former clock note still reads, and the note is ignored.
        let mut row = serde_json::to_value(&kept).unwrap();
        row["clock_behind_secs"] = serde_json::json!(7_200);
        let read: Pending = serde_json::from_value(row).unwrap();
        assert!(!read.is_live(10_000 + 2 * 60 * 60));
        let dir =
            std::env::temp_dir().join(format!("dispatch-reconfirm-test-{}", unix_now_nanos()));
        let store = open_store(dir.to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let consented = || consented_approval(&bitkit_link(&["paykit_pay"]).0);
        // Confirmed again, through the same link or another, or shown another renewal: kept, its hour
        // not extended, with what the user saw now.
        let first = consented();
        let mut changed = Pending::confirmed(&first.url);
        changed.renews_shown = true;
        changed.renews_certificate_shown = Some(hex::encode([6u8; 32]));
        for (n, again) in [
            Pending::confirmed(&first.url),
            Pending::confirmed("pubkyauth://again"),
            changed,
        ]
        .into_iter()
        .enumerate()
        {
            let hash = [n as u8 + 10; 32];
            save_pending(&store, "me", &hash, &first).unwrap();
            let shown = (again.renews_shown, again.renews_certificate_shown.clone());
            keep_confirmed(&store, "me", &hash, again).unwrap();
            let kept = kept_approval(&store, "me", &hash).unwrap().unwrap();
            assert_eq!(
                (kept.saved_at, kept.url.as_str()),
                (first.saved_at, first.url.as_str())
            );
            assert!(kept.consent.is_some());
            assert_eq!((kept.renews_shown, kept.renews_certificate_shown), shown);
        }
        // Past its hour, or without consent: what the user confirms now replaces it.
        let mut expired = consented();
        expired.saved_at = 10_000;
        let unconsented = Pending::confirmed(&first.url);
        for (n, earlier) in [expired, unconsented].into_iter().enumerate() {
            let hash = [n as u8 + 20; 32];
            save_pending(&store, "me", &hash, &earlier).unwrap();
            keep_confirmed(&store, "me", &hash, Pending::confirmed("pubkyauth://now")).unwrap();
            let kept = kept_approval(&store, "me", &hash).unwrap().unwrap();
            assert!(kept.url == "pubkyauth://now" && kept.consent.is_none());
        }
        // A granted one is left as it is for its hour, and one that may be granted for good.
        let live = unix_now() - PENDING_TTL_SECS / 2;
        for (n, (grant, saved_at, stays)) in [
            (GrantDelivery::Sent, live, true),
            (GrantDelivery::Sent, 10_000, false),
            (GrantDelivery::Unconfirmed, live, true),
            (GrantDelivery::Unconfirmed, 10_000, true),
        ]
        .into_iter()
        .enumerate()
        {
            let hash = [n as u8 + 30; 32];
            let mut granted = consented();
            granted.grant = grant;
            granted.saved_at = saved_at;
            save_pending(&store, "me", &hash, &granted).unwrap();
            keep_confirmed(&store, "me", &hash, Pending::confirmed(&granted.url)).unwrap();
            let kept = kept_approval(&store, "me", &hash).unwrap().unwrap();
            assert_eq!(kept.saved_at == saved_at, stays);
            assert_eq!(kept.grant == grant, stays);
            assert_eq!(kept.replaces_sent, !stays);
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
