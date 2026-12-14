use crate::{
    get_pubky_client, PubkyCoreError, StorageListOptions, StorageListPage, StorageResourceStats,
    TOKIO_RUNTIME,
};
use futures_util::future::{BoxFuture, FutureExt, Shared};
use once_cell::sync::Lazy;
use pubky::{Pubky, PubkyResource, PubkySession, ResourcePath, ResourceStats};
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

/// Prefix shared by every exported Grant session secret. The SDK routes secrets
/// with this prefix to Grant restore and all others to cookie restore
/// (`GrantCredential::is_secret_token`, which is crate-private).
pub(crate) const GRANT_SECRET_PREFIX: &str = "pubky-grant-credential-";

/// How long before a bearer expires the SDK refreshes it before a request
/// (`REFRESH_SLACK_SECS` in pubky 0.20, which is crate-private).
const SDK_REFRESH_SLACK_SECS: u64 = 300;

/// The client a session was restored with, by address, and the secret.
type SharedSessionKey = (usize, String);

struct SharedSessionEntry {
    /// Keeps the client alive, so its address in the key cannot be reused.
    client: Arc<Pubky>,
    session: Arc<SharedRestore<PubkySession>>,
}

/// Grant sessions restored for calls that are running at the same time.
///
/// Restoring a Grant mints a new bearer, and the homeserver replaces the
/// previous one. Calls that restore the same Grant independently can therefore
/// invalidate each other's bearer. Overlapping calls share one restored session
/// instead, whose credential serializes its refreshes. An entry exists only
/// while a call holds it, and a client change through `configure_client` or
/// `switch_network` starts a separate entry. Sign-out replaces the entry with a
/// fresh restore, which calls starting after it share.
static SHARED_SESSIONS: Lazy<Mutex<HashMap<SharedSessionKey, SharedSessionEntry>>> =
    Lazy::new(Default::default);

/// A failed restore, given to every call that waited for it. Displays and
/// converts exactly as the SDK error it came from.
#[derive(Clone, Debug)]
pub(crate) struct RestoreError {
    message: String,
    error: PubkyCoreError,
}

impl From<pubky::Error> for RestoreError {
    fn from(error: pubky::Error) -> Self {
        Self {
            message: error.to_string(),
            error: error.into(),
        }
    }
}

impl fmt::Display for RestoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<RestoreError> for PubkyCoreError {
    fn from(error: RestoreError) -> Self {
        error.error
    }
}

/// A restored value and, for a Grant, when the SDK would first refresh its
/// bearer. `None` means it never needs one before it ends.
#[derive(Clone)]
struct Restored<T> {
    value: T,
    refresh_at: Option<u64>,
}

type RestoreFuture<T> = Shared<BoxFuture<'static, Result<Restored<T>, RestoreError>>>;

/// One restore at a time, shared by every call that overlaps it.
///
/// Calls that arrive while a restore runs wait for that restore and get its
/// result, so a stalled exchange delays each of them by at most one exchange.
/// A call that arrives after a failure, or once the bearer is due for a
/// refresh, starts a new restore instead of queueing behind the SDK's refresh
/// of the earlier one. Holders of the earlier value keep using it.
pub(crate) struct SharedRestore<T> {
    current: Mutex<Option<RestoreFuture<T>>>,
}

impl<T> Default for SharedRestore<T> {
    fn default() -> Self {
        Self {
            current: Mutex::new(None),
        }
    }
}

impl<T: Clone + Send + Sync + 'static> SharedRestore<T> {
    async fn get_or_restore<F>(&self, now: u64, restore: F) -> Result<T, RestoreError>
    where
        F: FnOnce() -> BoxFuture<'static, Result<Restored<T>, RestoreError>>,
    {
        let attempt = {
            let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
            let reusable = match current.as_ref().map(|attempt| attempt.peek()) {
                Some(None) => true,
                Some(Some(Ok(restored))) => restored.refresh_at.is_none_or(|at| now < at),
                Some(Some(Err(_))) | None => false,
            };
            if !reusable {
                *current = Some(restore().shared());
            }
            current.clone().expect("a restore was just set")
        };
        attempt.await.map(|restored| restored.value)
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// When the SDK would first refresh this session's bearer before a request.
async fn refresh_at(session: &PubkySession) -> Option<u64> {
    let info = session.as_grant()?.session_info().await;
    Some(refresh_due(info.token_expires_at, info.grant_expires_at))
}

/// The SDK's rule: within the slack of expiry, unless the bearer already lasts
/// until the Grant expires, in which case only once it has expired.
fn refresh_due(token_expires_at: u64, grant_expires_at: u64) -> u64 {
    if token_expires_at < grant_expires_at {
        token_expires_at.saturating_sub(SDK_REFRESH_SLACK_SECS)
    } else {
        token_expires_at
    }
}

/// One holder's use of a restored session: a call until its requests are done,
/// a storage lock until it is released, or an event stream until it stops.
/// Everything that overlaps with it shares the same session.
pub(crate) struct SessionLease {
    key: SharedSessionKey,
    client: Arc<Pubky>,
    /// `None` for cookie secrets, which are restored per call as before.
    shared: Option<Arc<SharedRestore<PubkySession>>>,
}

impl SessionLease {
    pub(crate) fn acquire(secret: &str) -> Self {
        Self::acquire_with(get_pubky_client(), secret)
    }

    pub(crate) fn acquire_with(client: Arc<Pubky>, secret: &str) -> Self {
        Self::acquire_entry(client, secret, false)
    }

    /// A lease on a newly restored session that calls starting after it join.
    /// Holders of the earlier session, such as an open lock or stream, keep
    /// theirs. For sign-out, which must send a fresh bearer: one kept alive by
    /// a long-lived holder may have expired.
    pub(crate) fn acquire_fresh(secret: &str) -> Self {
        Self::acquire_fresh_with(get_pubky_client(), secret)
    }

    pub(crate) fn acquire_fresh_with(client: Arc<Pubky>, secret: &str) -> Self {
        Self::acquire_entry(client, secret, true)
    }

    fn acquire_entry(client: Arc<Pubky>, secret: &str, fresh: bool) -> Self {
        let key = (Arc::as_ptr(&client) as usize, secret.to_owned());
        if !secret.starts_with(GRANT_SECRET_PREFIX) {
            return Self {
                key,
                client,
                shared: None,
            };
        }
        let mut sessions = SHARED_SESSIONS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = sessions
            .entry(key.clone())
            .or_insert_with(|| SharedSessionEntry {
                client,
                session: Default::default(),
            });
        if fresh {
            entry.session = Default::default();
        }
        Self {
            key,
            // The entry's client: the one this key's address refers to.
            client: entry.client.clone(),
            shared: Some(entry.session.clone()),
        }
    }

    /// The restored session: the one overlapping calls share, or a new one if
    /// there is none, the last restore failed, or its bearer is due for a
    /// refresh.
    pub(crate) async fn session(&self) -> Result<PubkySession, RestoreError> {
        let Some(shared) = &self.shared else {
            return Ok(self.client.restore_session(&self.key.1).await?);
        };
        let (client, secret) = (self.client.clone(), self.key.1.clone());
        shared
            .get_or_restore(now_unix(), move || {
                async move {
                    let session = client.restore_session(&secret).await?;
                    let refresh_at = refresh_at(&session).await;
                    Ok(Restored {
                        value: session,
                        refresh_at,
                    })
                }
                .boxed()
            })
            .await
    }
}

#[cfg(test)]
impl SessionLease {
    fn shares_with(&self, other: &SessionLease) -> bool {
        match (&self.shared, &other.shared) {
            (Some(mine), Some(theirs)) => Arc::ptr_eq(mine, theirs),
            _ => false,
        }
    }
}

#[cfg(test)]
pub(crate) fn is_shared(client: &Arc<Pubky>, secret: &str) -> bool {
    let key = (Arc::as_ptr(client) as usize, secret.to_owned());
    SHARED_SESSIONS.lock().unwrap().contains_key(&key)
}

impl Drop for SessionLease {
    fn drop(&mut self) {
        if self.shared.is_none() {
            return;
        }
        let mut sessions = SHARED_SESSIONS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Release this hold under the lock, so the last holder always sees
        // only the map's own reference and removes the entry. A holder of a
        // session that sign-out has since replaced leaves the newer entry.
        let Some(mine) = self.shared.take() else {
            return;
        };
        let is_current = sessions
            .get(&self.key)
            .is_some_and(|entry| Arc::ptr_eq(&entry.session, &mine));
        drop(mine);
        if is_current
            && sessions
                .get(&self.key)
                .is_some_and(|entry| Arc::strong_count(&entry.session) == 1)
        {
            sessions.remove(&self.key);
        }
    }
}

pub(crate) fn session_path(session: &PubkySession, input: &str) -> Result<String, PubkyCoreError> {
    if input.starts_with('/') {
        return Ok(ResourcePath::parse(input)?.as_str().to_string());
    }

    let resource = input.parse::<PubkyResource>()?;
    if resource.owner != session.public_key() {
        return Err(PubkyCoreError::Validation {
            details: "addressed resource belongs to a different Pubky".to_string(),
        });
    }
    Ok(resource.path.as_str().to_string())
}

fn resource_stats(stats: ResourceStats) -> StorageResourceStats {
    let last_modified_ms = stats.last_modified.and_then(|time| {
        time.duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|duration| u64::try_from(duration.as_millis()).ok())
    });

    StorageResourceStats {
        content_length: stats.content_length,
        content_type: stats.content_type,
        last_modified_ms,
        etag: stats.etag,
    }
}

fn apply_list_options<'a>(
    mut builder: pubky::ListBuilder<'a>,
    options: StorageListOptions,
) -> pubky::ListBuilder<'a> {
    builder = builder.reverse(options.reverse).shallow(options.shallow);
    if let Some(limit) = options.limit {
        builder = builder.limit(limit);
    }
    if let Some(cursor) = options.cursor.as_deref() {
        builder = builder.cursor(cursor);
    }
    builder
}

fn list_page(resources: Vec<PubkyResource>) -> StorageListPage {
    let entries = resources
        .into_iter()
        .map(|resource| resource.to_pubky_url())
        .collect::<Vec<_>>();
    let next_cursor = entries.last().cloned();
    StorageListPage {
        entries,
        next_cursor,
    }
}

/// Read a public resource as raw bytes.
#[uniffi::export]
pub fn public_get_bytes(address: String) -> Result<Vec<u8>, PubkyCoreError> {
    TOKIO_RUNTIME.block_on(async {
        let response = get_pubky_client().public_storage().get(address).await?;
        Ok(response.bytes().await?.to_vec())
    })
}

#[uniffi::export]
pub fn public_exists(address: String) -> Result<bool, PubkyCoreError> {
    TOKIO_RUNTIME.block_on(async { Ok(get_pubky_client().public_storage().exists(address).await?) })
}

#[uniffi::export]
pub fn public_stats(address: String) -> Result<Option<StorageResourceStats>, PubkyCoreError> {
    TOKIO_RUNTIME.block_on(async {
        Ok(get_pubky_client()
            .public_storage()
            .stats(address)
            .await?
            .map(resource_stats))
    })
}

#[uniffi::export]
pub fn public_list(
    address: String,
    options: StorageListOptions,
) -> Result<StorageListPage, PubkyCoreError> {
    TOKIO_RUNTIME.block_on(async {
        let storage = get_pubky_client().public_storage();
        let builder = storage.list(address)?;
        Ok(list_page(
            apply_list_options(builder, options).send().await?,
        ))
    })
}

/// Read an owned public or private resource using a Grant or legacy cookie session.
#[uniffi::export]
pub fn session_get_bytes(
    path_or_address: String,
    session_secret: String,
) -> Result<Vec<u8>, PubkyCoreError> {
    TOKIO_RUNTIME.block_on(async {
        let lease = SessionLease::acquire(&session_secret);
        let session = lease.session().await?;
        let path = session_path(&session, &path_or_address)?;
        let response = session.storage().get(path).await?;
        Ok(response.bytes().await?.to_vec())
    })
}

#[uniffi::export]
pub fn session_exists(
    path_or_address: String,
    session_secret: String,
) -> Result<bool, PubkyCoreError> {
    TOKIO_RUNTIME.block_on(async {
        let lease = SessionLease::acquire(&session_secret);
        let session = lease.session().await?;
        let path = session_path(&session, &path_or_address)?;
        Ok(session.storage().exists(path).await?)
    })
}

#[uniffi::export]
pub fn session_stats(
    path_or_address: String,
    session_secret: String,
) -> Result<Option<StorageResourceStats>, PubkyCoreError> {
    TOKIO_RUNTIME.block_on(async {
        let lease = SessionLease::acquire(&session_secret);
        let session = lease.session().await?;
        let path = session_path(&session, &path_or_address)?;
        Ok(session.storage().stats(path).await?.map(resource_stats))
    })
}

#[uniffi::export]
pub fn session_list(
    path_or_address: String,
    session_secret: String,
    options: StorageListOptions,
) -> Result<StorageListPage, PubkyCoreError> {
    TOKIO_RUNTIME.block_on(async {
        let lease = SessionLease::acquire(&session_secret);
        let session = lease.session().await?;
        let path = session_path(&session, &path_or_address)?;
        let storage = session.storage();
        let builder = storage.list(path)?;
        Ok(list_page(
            apply_list_options(builder, options).send().await?,
        ))
    })
}

#[uniffi::export]
pub fn session_put_bytes(
    path_or_address: String,
    content: Vec<u8>,
    session_secret: String,
) -> Result<(), PubkyCoreError> {
    TOKIO_RUNTIME.block_on(async {
        let lease = SessionLease::acquire(&session_secret);
        let session = lease.session().await?;
        let path = session_path(&session, &path_or_address)?;
        session.storage().put(path, content).await?;
        Ok(())
    })
}

#[uniffi::export]
pub fn session_delete(
    path_or_address: String,
    session_secret: String,
) -> Result<(), PubkyCoreError> {
    TOKIO_RUNTIME.block_on(async {
        let lease = SessionLease::acquire(&session_secret);
        let session = lease.session().await?;
        let path = session_path(&session, &path_or_address)?;
        session.storage().delete(path).await?;
        Ok(())
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use pubky::PublicKey;

    pub(crate) fn client() -> Arc<Pubky> {
        Arc::new(Pubky::with_client(pubky::PubkyHttpClient::new().unwrap()))
    }

    #[test]
    fn overlapping_calls_share_one_session_until_the_last_returns() {
        let client = client();
        let secret = "pubky-grant-credential-v1:lease-test";
        let first = SessionLease::acquire_with(client.clone(), secret);
        let second = SessionLease::acquire_with(client.clone(), secret);
        assert!(Arc::ptr_eq(
            first.shared.as_ref().unwrap(),
            second.shared.as_ref().unwrap()
        ));
        let other_secret = "pubky-grant-credential-v1:other-test";
        let other = SessionLease::acquire_with(client.clone(), other_secret);
        assert!(!Arc::ptr_eq(
            first.shared.as_ref().unwrap(),
            other.shared.as_ref().unwrap()
        ));

        drop(first);
        assert!(is_shared(&client, secret));
        drop(second);
        assert!(!is_shared(&client, secret));
        drop(other);
        assert!(!is_shared(&client, other_secret));
    }

    #[test]
    fn calls_after_a_client_change_do_not_join_earlier_sessions() {
        let secret = "pubky-grant-credential-v1:client-change-test";
        let (old_client, new_client) = (client(), client());
        let old = SessionLease::acquire_with(old_client.clone(), secret);
        let new = SessionLease::acquire_with(new_client.clone(), secret);
        assert!(!Arc::ptr_eq(
            old.shared.as_ref().unwrap(),
            new.shared.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(&new.client, &new_client));
        drop((old, new));
        assert!(!is_shared(&old_client, secret) && !is_shared(&new_client, secret));
    }

    #[test]
    fn sign_out_uses_a_new_session_that_later_calls_join() {
        let (client, secret) = (client(), "pubky-grant-credential-v1:sign-out-join-test");
        let lock = SessionLease::acquire_with(client.clone(), secret);
        let sign_out = SessionLease::acquire_fresh_with(client.clone(), secret);
        assert!(!sign_out.shares_with(&lock));
        let overlapping = SessionLease::acquire_with(client.clone(), secret);
        assert!(overlapping.shares_with(&sign_out));

        // The earlier holder ending leaves the sign-out's session in place.
        drop(lock);
        assert!(is_shared(&client, secret));
        drop(sign_out);
        assert!(is_shared(&client, secret));
        drop(overlapping);
        assert!(!is_shared(&client, secret));
    }

    #[test]
    fn a_holder_outliving_sign_out_is_not_rejoined() {
        let (client, secret) = (client(), "pubky-grant-credential-v1:sign-out-outlive-test");
        let stream = SessionLease::acquire_with(client.clone(), secret);
        drop(SessionLease::acquire_fresh_with(client.clone(), secret));
        assert!(!is_shared(&client, secret));

        // Calls after sign-out restore again instead of reusing the stream's.
        let later = SessionLease::acquire_with(client.clone(), secret);
        assert!(!later.shares_with(&stream));
        drop(stream);
        assert!(is_shared(&client, secret));
        drop(later);
        assert!(!is_shared(&client, secret));
    }

    fn failed() -> RestoreError {
        pubky::Error::Parse(url::ParseError::EmptyHost).into()
    }

    /// A restore that counts its starts and stalls until `gate` opens.
    fn stalled_restore(
        starts: &Arc<std::sync::atomic::AtomicUsize>,
        gate: &tokio::sync::watch::Receiver<bool>,
        result: Result<Restored<&'static str>, RestoreError>,
    ) -> impl FnOnce() -> BoxFuture<'static, Result<Restored<&'static str>, RestoreError>> {
        let (starts, mut gate) = (starts.clone(), gate.clone());
        move || {
            async move {
                starts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = gate.wait_for(|open| *open).await;
                result
            }
            .boxed()
        }
    }

    fn ready(
        value: &'static str,
        refresh_at: Option<u64>,
    ) -> Result<Restored<&'static str>, RestoreError> {
        Ok(Restored { value, refresh_at })
    }

    #[test]
    fn overlapping_calls_wait_for_one_stalled_restore_and_share_its_failure() {
        let shared = SharedRestore::default();
        let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (open, gate) = tokio::sync::watch::channel(false);
        let calls = (0..4)
            .map(|_| shared.get_or_restore(0, stalled_restore(&starts, &gate, Err(failed()))));
        let results = TOKIO_RUNTIME.block_on(async {
            let release = async {
                // Every call has joined by now: `join_all` polls them in order first.
                tokio::task::yield_now().await;
                open.send(true).unwrap();
            };
            futures_util::join!(futures_util::future::join_all(calls), release).0
        });

        // One exchange ran; each call failed with it instead of starting its own.
        assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(results.len(), 4);
        let expected = pubky::Error::Parse(url::ParseError::EmptyHost).to_string();
        for result in results {
            let error = result.expect_err("the stalled restore failed");
            assert_eq!(error.to_string(), expected);
            assert!(matches!(
                PubkyCoreError::from(error),
                PubkyCoreError::Parse { .. }
            ));
        }

        // A call after the failure restores again.
        let after = TOKIO_RUNTIME.block_on(
            shared.get_or_restore(0, stalled_restore(&starts, &gate, ready("retried", None))),
        );
        assert_eq!(after.unwrap(), "retried");
        assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[test]
    fn a_bearer_due_for_refresh_is_not_shared_with_new_calls() {
        let shared = SharedRestore::default();
        let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (_open, gate) = tokio::sync::watch::channel(true);
        // Each simulated restore's bearer is due for refresh 90s after it.
        let get = |now, value| {
            TOKIO_RUNTIME
                .block_on(shared.get_or_restore(
                    now,
                    stalled_restore(&starts, &gate, ready(value, Some(now + 90))),
                ))
                .unwrap()
        };

        // A holder such as a lock keeps "first"; calls before its refresh share it.
        let holder = get(10, "first");
        assert_eq!(get(99, "unused"), "first");
        assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), 1);

        // From the refresh point, new calls restore instead of waiting behind
        // the holder's refresh, and later calls share that new session.
        assert_eq!(get(100, "second"), "second");
        assert_eq!(get(189, "unused"), "second");
        assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(holder, "first");
    }

    #[test]
    fn a_bearer_that_never_needs_a_refresh_stays_shared() {
        let shared = SharedRestore::default();
        let starts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (_open, gate) = tokio::sync::watch::channel(true);
        for now in [0, u64::MAX] {
            let value = TOKIO_RUNTIME.block_on(
                shared.get_or_restore(now, stalled_restore(&starts, &gate, ready("cookie", None))),
            );
            assert_eq!(value.unwrap(), "cookie");
        }
        assert_eq!(starts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn refresh_due_mirrors_the_sdk_rule() {
        // A bearer ending before its Grant is refreshed within the slack.
        assert_eq!(refresh_due(10_000, 20_000), 10_000 - SDK_REFRESH_SLACK_SECS);
        assert_eq!(refresh_due(100, 20_000), 0);
        // One that lasts until the Grant ends is only replaced once expired.
        assert_eq!(refresh_due(20_000, 20_000), 20_000);
    }

    #[test]
    fn cookie_secrets_are_not_shared() {
        let client = client();
        let secret = "o1gg96ewuojmopcjbz8895478wdtxtzzuxnfjjz8o8e77csa1ngo:c29va2ll";
        let lease = SessionLease::acquire_with(client.clone(), secret);
        let fresh = SessionLease::acquire_fresh_with(client.clone(), secret);
        assert!(fresh.shared.is_none());
        assert!(lease.shared.is_none());
        assert!(!is_shared(&client, secret));
    }

    #[test]
    fn list_page_uses_last_entry_as_cursor() {
        let owner =
            PublicKey::try_from("ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy").unwrap();
        let first = PubkyResource::new(owner.clone(), "/pub/example/a").unwrap();
        let second = PubkyResource::new(owner, "/pub/example/b").unwrap();
        let expected = second.to_pubky_url();

        let page = list_page(vec![first, second]);
        assert_eq!(page.entries.len(), 2);
        assert_eq!(page.next_cursor.as_deref(), Some(expected.as_str()));
    }
}
