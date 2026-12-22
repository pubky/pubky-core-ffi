//! Grant imports share the SDK's own refresh coordinator. Never replay a
//! storage operation here: only the SDK knows whether it can be repeated.
use crate::{storage::session_path, PubkyCoreError, NETWORK_CLIENT, TOKIO_RUNTIME};
use futures_util::future::{BoxFuture, FutureExt, Shared};
use pubky::PubkySession;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock, Weak};

type Key = [u8; 32];
const LEGACY_CAPACITY: usize = 8;

type Attempt<T> = Shared<BoxFuture<'static, Result<T, PubkyCoreError>>>;

/// One grant's session, restored at most once at a time.
///
/// Callers that overlap a restore wait for it and share its result, failures
/// included, so a stalled homeserver costs one timeout and not one per waiting
/// call. The restore runs as its own task: a cancelled caller neither aborts it
/// nor starts another. The next call after a failure starts a fresh restore.
pub(crate) struct Slot<T> {
    value: OnceLock<T>,
    attempt: Mutex<Option<Attempt<T>>>,
}

impl<T: Clone + Send + Sync + 'static> Slot<T> {
    fn new() -> Self {
        Self {
            value: OnceLock::new(),
            attempt: Mutex::new(None),
        }
    }

    pub(crate) fn ready(value: T) -> Self {
        let slot = Self::new();
        let _ = slot.value.set(value);
        slot
    }

    pub(crate) fn get(&self) -> Option<&T> {
        self.value.get()
    }

    /// Keep `value` unless the slot already holds one.
    fn fill(&self, value: T) -> &T {
        self.value.get_or_init(|| value)
    }

    async fn get_or_restore<F, Fut>(self: &Arc<Self>, restore: F) -> Result<&T, PubkyCoreError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, PubkyCoreError>> + Send + 'static,
    {
        if let Some(value) = self.value.get() {
            return Ok(value);
        }
        let attempt = {
            let mut current = self.attempt.lock().unwrap();
            if let Some(value) = self.value.get() {
                return Ok(value);
            }
            // An attempt that failed after all its callers left is not reused.
            if current
                .as_ref()
                .and_then(Shared::peek)
                .is_some_and(Result::is_err)
            {
                *current = None;
            }
            current
                .get_or_insert_with(|| {
                    let restore = restore();
                    // The task keeps the slot, and so its registry entry,
                    // alive until the restore finishes, even after every
                    // caller has left. A caller who retries meanwhile joins
                    // this restore instead of starting another.
                    let slot = Arc::clone(self);
                    let task = TOKIO_RUNTIME.spawn(async move {
                        let result = restore.await;
                        if let Ok(value) = &result {
                            slot.fill(value.clone());
                        }
                        result
                    });
                    async move {
                        task.await.unwrap_or_else(|error| {
                            Err(PubkyCoreError::State {
                                details: format!("Session restore stopped: {error}"),
                            })
                        })
                    }
                    .boxed()
                    .shared()
                })
                .clone()
        };
        let result = attempt.clone().await;
        let mut current = self.attempt.lock().unwrap();
        if current.as_ref().is_some_and(|a| a.ptr_eq(&attempt)) {
            *current = None;
        }
        Ok(self.fill(result?))
    }
}

// A handle pins its entry even if legacy traffic evicts it from the LRU.
// Weak entries also coalesce pending imports without retaining failed ones.
pub(crate) struct Sessions<T> {
    live: HashMap<Key, Weak<Slot<T>>>,
    recent: VecDeque<(Key, Arc<Slot<T>>)>,
}
impl<T> Default for Sessions<T> {
    fn default() -> Self {
        Self {
            live: HashMap::new(),
            recent: VecDeque::new(),
        }
    }
}
impl<T: Clone + Send + Sync + 'static> Sessions<T> {
    fn slot(&mut self, key: Key) -> Arc<Slot<T>> {
        self.live.retain(|_, s| s.strong_count() > 0);
        if let Some(slot) = self.live.get(&key).and_then(Weak::upgrade) {
            return slot;
        }
        let slot = Arc::new(Slot::new());
        self.live.insert(key, Arc::downgrade(&slot));
        slot
    }
    fn retain(&mut self, key: Key, slot: &Arc<Slot<T>>) {
        if !self
            .live
            .get(&key)
            .is_some_and(|s| s.ptr_eq(&Arc::downgrade(slot)))
        {
            return;
        }
        self.recent.retain(|(k, _)| *k != key);
        self.recent.push_front((key, slot.clone()));
        self.recent.truncate(LEGACY_CAPACITY);
    }
    /// Register `value` as the session for `key`, replacing any session
    /// already registered, also in the legacy cache. Handles issued for the
    /// replaced session keep it.
    fn supply(&mut self, key: Key, value: T) -> Arc<Slot<T>> {
        let slot = Arc::new(Slot::ready(value));
        self.live.insert(key, Arc::downgrade(&slot));
        for (k, cached) in self.recent.iter_mut() {
            if *k == key {
                *cached = slot.clone();
            }
        }
        slot
    }
}
impl<T> Sessions<T> {
    pub(crate) fn forget(&mut self, key: Key) {
        self.live.remove(&key);
        self.recent.retain(|(k, _)| *k != key);
    }
    /// [`Sessions::forget`], but only while `slot` is still the registered
    /// session for `key`, so a newer session for the grant is kept.
    fn forget_slot(&mut self, key: Key, slot: &Arc<Slot<T>>) {
        if self
            .live
            .get(&key)
            .is_some_and(|s| std::ptr::eq(s.as_ptr(), Arc::as_ptr(slot)))
        {
            self.live.remove(&key);
        }
        self.recent
            .retain(|(k, cached)| *k != key || !Arc::ptr_eq(cached, slot));
    }
}
pub(crate) type Registry = Arc<Mutex<Sessions<PubkySession>>>;

/// Where a handle's grant session is registered.
struct Entry<T> {
    key: Key,
    registry: Weak<Mutex<Sessions<T>>>,
}
impl<T> Entry<T> {
    /// Stop handing out `slot` once the homeserver has refused its grant, as
    /// the secret-based calls do. A newer session for the grant is kept.
    fn evict_if_refused<R>(&self, slot: &Arc<Slot<T>>, result: &Result<R, PubkyCoreError>) {
        if let Err(PubkyCoreError::CredentialRefresh { status }) = result {
            if rejects_grant(*status) {
                if let Some(registry) = self.registry.upgrade() {
                    registry.lock().unwrap().forget_slot(self.key, slot);
                }
            }
        }
    }
}

pub(crate) fn key(secret: &str) -> Key {
    Sha256::digest(secret.as_bytes()).into()
}

/// Stop reusing this grant for future imports on the current client.
/// Already issued handles stay usable until dropped or remotely revoked.
#[uniffi::export]
pub fn forget_session(session_secret: String) {
    NETWORK_CLIENT
        .scope()
        .1
        .lock()
        .unwrap()
        .forget(key(&session_secret));
}

pub(crate) async fn import(
    (client, registry): (Arc<pubky::Pubky>, Registry),
    secret: &str,
    legacy: bool,
) -> Result<Arc<Slot<PubkySession>>, PubkyCoreError> {
    if !secret.starts_with(crate::grant_features::GRANT_SECRET_PREFIX) {
        return Ok(Arc::new(Slot::ready(client.restore_session(secret).await?)));
    }
    let id = key(secret);
    let owned = secret.to_owned();
    let slot = restore_shared(&registry, id, move || async move {
        Ok(client.restore_session(&owned).await?)
    })
    .await?;
    if legacy {
        registry.lock().unwrap().retain(id, &slot);
    }
    Ok(slot)
}

/// The registry's slot for `id`, restored if it holds no session yet.
async fn restore_shared<T, F, Fut>(
    registry: &Arc<Mutex<Sessions<T>>>,
    id: Key,
    restore: F,
) -> Result<Arc<Slot<T>>, PubkyCoreError>
where
    T: Clone + Send + Sync + 'static,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, PubkyCoreError>> + Send + 'static,
{
    let slot = registry.lock().unwrap().slot(id);
    slot.get_or_restore(restore).await?;
    Ok(slot)
}

pub(crate) async fn shared(secret: &str) -> Result<PubkySession, PubkyCoreError> {
    Ok(import(NETWORK_CLIENT.scope(), secret, true)
        .await?
        .get()
        .unwrap()
        .clone())
}

fn rejects_grant(status: Option<u16>) -> bool {
    matches!(status, Some(401 | 403 | 404))
}

/// Stop reusing a shared session once the homeserver has refused its grant.
///
/// The SDK reports a revoked or deleted grant as a failed credential refresh.
/// Without this, the cached session would keep failing the same way, and the
/// legacy functions would never again report `Failed to import session`.
pub(crate) fn forget_if_rejected<T>(secret: &str, result: &Result<T, PubkyCoreError>) {
    if let Err(PubkyCoreError::CredentialRefresh { status }) = result {
        if rejects_grant(*status) {
            forget_session(secret.to_owned());
        }
    }
}

/// [`forget_if_rejected`] for calls that report the SDK's error directly.
pub(crate) fn forget_if_sdk_rejected(secret: &str, error: &pubky::Error) {
    if let pubky::Error::CredentialRefresh(pubky::CredentialRefreshError::Request { status }) =
        error
    {
        if rejects_grant(status.map(|s| s.as_u16())) {
            forget_session(secret.to_owned());
        }
    }
}

/// A live SDK session. Release the object to drop the caller's reference.
/// All operations stay on the original network.
#[derive(uniffi::Object)]
pub struct NativeSession {
    slot: Arc<Slot<PubkySession>>,
    // `None` for cookie sessions, which are never shared.
    entry: Option<Entry<PubkySession>>,
}
impl NativeSession {
    /// Pass `result` through, evicting this handle's grant if it was refused.
    pub(crate) fn checked<R>(
        &self,
        result: Result<R, PubkyCoreError>,
    ) -> Result<R, PubkyCoreError> {
        if let Some(entry) = &self.entry {
            entry.evict_if_refused(&self.slot, &result);
        }
        result
    }
    /// Borrow the live SDK session from Rust code linked into the same library.
    pub fn sdk_session(&self) -> &PubkySession {
        self.slot.get().unwrap()
    }
    /// Share a live SDK session that Rust code already holds with the
    /// bindings. `client` must be the client the session was created with,
    /// obtained from [`crate::get_pubky_client`]. While the returned handle is
    /// alive, secret-based calls for the same grant reuse this session instead
    /// of restoring their own. If the bindings' client has been replaced
    /// since, the session would use the previous network and routes, so it is
    /// rejected. Only grant sessions can be shared.
    pub async fn adopt(
        session: PubkySession,
        client: &Arc<pubky::Pubky>,
    ) -> Result<Arc<Self>, PubkyCoreError> {
        let registry = NETWORK_CLIENT.registry_for(client)?;
        Self::from_sdk(session, &registry).await
    }

    pub(crate) async fn from_sdk(
        session: PubkySession,
        registry: &Registry,
    ) -> Result<Arc<Self>, PubkyCoreError> {
        let secret = crate::export_grant_session_secret(&session)
            .await
            .map_err(|details| PubkyCoreError::State { details })?;
        let key = key(&secret);
        let slot = registry.lock().unwrap().supply(key, session);
        Ok(Arc::new(Self {
            slot,
            entry: Some(Entry {
                key,
                registry: Arc::downgrade(registry),
            }),
        }))
    }
}

#[uniffi::export(async_runtime = "tokio")]
pub async fn open_session(session_secret: String) -> Result<Arc<NativeSession>, PubkyCoreError> {
    let scope = NETWORK_CLIENT.scope();
    let entry = session_secret
        .starts_with(crate::grant_features::GRANT_SECRET_PREFIX)
        .then(|| Entry {
            key: key(&session_secret),
            registry: Arc::downgrade(&scope.1),
        });
    Ok(Arc::new(NativeSession {
        slot: import(scope, &session_secret, false).await?,
        entry,
    }))
}

#[uniffi::export(async_runtime = "tokio")]
impl NativeSession {
    pub fn public_key(&self) -> String {
        self.sdk_session().public_key().z32()
    }
    /// Store the returned credential only in secure storage.
    pub async fn export_secret(&self) -> Result<String, PubkyCoreError> {
        let s = self.sdk_session();
        if s.as_grant().is_some() {
            crate::export_grant_session_secret(s).await
        } else {
            crate::export_cookie_session_secret(s)
        }
        .map_err(|details| PubkyCoreError::State { details })
    }
    pub async fn put_bytes(&self, path: String, content: Vec<u8>) -> Result<(), PubkyCoreError> {
        let s = self.sdk_session();
        self.checked(
            async {
                s.storage().put(session_path(s, &path)?, content).await?;
                Ok(())
            }
            .await,
        )
    }
    pub async fn delete(&self, path: String) -> Result<(), PubkyCoreError> {
        let s = self.sdk_session();
        self.checked(
            async {
                s.storage().delete(session_path(s, &path)?).await?;
                Ok(())
            }
            .await,
        )
    }
    pub async fn exists(&self, path: String) -> Result<bool, PubkyCoreError> {
        let s = self.sdk_session();
        self.checked(async { Ok(s.storage().exists(session_path(s, &path)?).await?) }.await)
    }
    pub async fn stats(
        &self,
        path: String,
    ) -> Result<Option<crate::StorageResourceStats>, PubkyCoreError> {
        let s = self.sdk_session();
        self.checked(
            async {
                Ok(s.storage()
                    .stats(session_path(s, &path)?)
                    .await?
                    .map(crate::storage::resource_stats))
            }
            .await,
        )
    }
    pub async fn list(
        &self,
        path: String,
        options: crate::StorageListOptions,
    ) -> Result<crate::StorageListPage, PubkyCoreError> {
        let s = self.sdk_session();
        self.checked(
            async {
                let storage = s.storage();
                let builder = storage.list(session_path(s, &path)?)?;
                Ok(crate::storage::list_page(
                    crate::storage::apply_list_options(builder, options)
                        .send()
                        .await?,
                ))
            }
            .await,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    fn validation(details: &str) -> PubkyCoreError {
        PubkyCoreError::Validation {
            details: details.into(),
        }
    }

    #[tokio::test]
    async fn overlapping_callers_share_one_restore_including_its_failure() {
        let slot = Arc::new(Slot::<usize>::new());
        let attempts = Arc::new(AtomicUsize::new(0));
        let calls = (0..16).map(|_| {
            let (slot, attempts) = (slot.clone(), attempts.clone());
            async move {
                slot.get_or_restore(move || async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Err::<usize, _>(validation("stalled"))
                })
                .await
                .map(|v| *v)
            }
        });
        let results = futures_util::future::join_all(calls).await;
        assert!(results.iter().all(Result::is_err));
        assert_eq!(attempts.load(Ordering::SeqCst), 1);

        // The next call after the shared failure restores again.
        let restored = slot.get_or_restore(|| async { Ok(7) }).await.unwrap();
        assert_eq!(*restored, 7);
    }

    /// Every caller leaves while the restore is pending, so only the
    /// registry could still reach it. A retry joins it instead of restoring
    /// again.
    #[tokio::test]
    async fn a_retry_after_every_caller_left_joins_the_pending_restore() {
        let registry = Arc::new(Mutex::new(Sessions::<usize>::default()));
        let id = key("cold");
        let attempts = Arc::new(AtomicUsize::new(0));
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let counted = attempts.clone();
        let mut first = Box::pin(restore_shared(&registry, id, move || async move {
            counted.fetch_add(1, Ordering::SeqCst);
            let _ = released.await;
            Ok(3)
        }));
        assert!(futures_util::poll!(&mut first).is_pending());
        drop(first);
        let counted = attempts.clone();
        let second = restore_shared(&registry, id, move || async move {
            counted.fetch_add(1, Ordering::SeqCst);
            Ok(9)
        });
        release.send(()).unwrap();
        assert_eq!(*second.await.unwrap().get().unwrap(), 3);
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn eviction_preserves_live_handles_but_forget_rejects_late_imports() {
        let mut cache = Sessions::<usize>::default();
        let id = key("held");
        let held = cache.slot(id);
        cache.retain(id, &held);
        for n in 0..LEGACY_CAPACITY + 1 {
            let id = key(&n.to_string());
            let item = cache.slot(id);
            cache.retain(id, &item);
        }
        assert_eq!(cache.recent.len(), LEGACY_CAPACITY);
        assert!(!cache.recent.iter().any(|(k, _)| *k == id));
        assert!(Arc::ptr_eq(&cache.slot(id), &held));
        cache.forget(id);
        let fresh = cache.slot(id);
        cache.retain(id, &held);
        assert!(!Arc::ptr_eq(&fresh, &held));
        assert!(!cache.recent.iter().any(|(k, _)| *k == id));
    }

    /// A supplied session replaces one a legacy call already cached, for
    /// later secret-based calls too. Handles issued earlier keep theirs.
    #[tokio::test]
    async fn a_supplied_session_replaces_the_cached_one() {
        let registry = Arc::new(Mutex::new(Sessions::<usize>::default()));
        let id = key("supplied");
        let cached = restore_shared(&registry, id, || async { Ok(1) })
            .await
            .unwrap();
        registry.lock().unwrap().retain(id, &cached);

        let supplied = registry.lock().unwrap().supply(id, 2);
        assert_eq!(supplied.get(), Some(&2));
        assert_eq!(cached.get(), Some(&1));
        let next = restore_shared(&registry, id, || async { Err(validation("restored")) })
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&next, &supplied));

        // The legacy cache now holds the supplied session, even without a handle.
        drop((supplied, next));
        let legacy = restore_shared(&registry, id, || async { Err(validation("restored")) })
            .await
            .unwrap();
        assert_eq!(legacy.get(), Some(&2));
        assert_eq!(registry.lock().unwrap().recent.len(), 1);
    }

    /// A refusal seen through a handle evicts that handle's session, so the
    /// next import restores again, but never a newer session for the grant.
    #[tokio::test]
    async fn a_refused_handle_evicts_only_its_own_session() {
        let registry: Registry = Default::default();
        let id = key("refused");
        let old = registry.lock().unwrap().slot(id);
        registry.lock().unwrap().retain(id, &old);
        let handle = NativeSession {
            slot: old.clone(),
            entry: Some(Entry {
                key: id,
                registry: Arc::downgrade(&registry),
            }),
        };
        let refused = |status| {
            Err::<(), _>(PubkyCoreError::CredentialRefresh {
                status: Some(status),
            })
        };

        // Other failures keep the session.
        assert!(handle.checked(refused(500)).is_err());
        assert!(handle.checked(Err::<(), _>(validation("path"))).is_err());
        assert!(Arc::ptr_eq(&registry.lock().unwrap().slot(id), &old));

        assert!(handle.checked(refused(401)).is_err());
        assert!(registry.lock().unwrap().recent.is_empty());
        let newer = registry.lock().unwrap().slot(id);
        assert!(!Arc::ptr_eq(&newer, &old));

        // A late refusal through the old handle keeps the newer session.
        registry.lock().unwrap().retain(id, &newer);
        assert!(handle.checked(refused(403)).is_err());
        assert!(Arc::ptr_eq(&registry.lock().unwrap().slot(id), &newer));
        assert_eq!(registry.lock().unwrap().recent.len(), 1);
    }

    #[test]
    fn only_a_refused_grant_is_forgotten() {
        let refused = |status| Err::<(), _>(PubkyCoreError::CredentialRefresh { status });
        for (status, forgotten) in [
            (Some(401), true),
            (Some(403), true),
            (Some(404), true),
            (Some(500), false),
            (Some(429), false),
            (None, false),
        ] {
            let (_, registry) = NETWORK_CLIENT.scope();
            let secret = format!("{}{status:?}", crate::grant_features::GRANT_SECRET_PREFIX);
            let slot = registry.lock().unwrap().slot(key(&secret));
            registry.lock().unwrap().retain(key(&secret), &slot);
            forget_if_rejected(&secret, &refused(status));
            let cached = registry
                .lock()
                .unwrap()
                .recent
                .iter()
                .any(|(k, _)| *k == key(&secret));
            assert_eq!(cached, !forgotten, "{status:?}");
        }
    }
}
