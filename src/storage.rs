use crate::{
    get_pubky_client, PubkyCoreError, StorageListOptions, StorageListPage, StorageResourceStats,
    TOKIO_RUNTIME,
};
use once_cell::sync::Lazy;
use pubky::{Pubky, PubkyResource, PubkySession, ResourcePath, ResourceStats};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::UNIX_EPOCH;
use tokio::sync::OnceCell;

/// Prefix shared by every exported Grant session secret. The SDK routes secrets
/// with this prefix to Grant restore and all others to cookie restore
/// (`GrantCredential::is_secret_token`, which is crate-private).
pub(crate) const GRANT_SECRET_PREFIX: &str = "pubky-grant-credential-";

/// The client a session was restored with, by address, and the secret.
type SharedSessionKey = (usize, String);

struct SharedSessionEntry {
    /// Keeps the client alive, so its address in the key cannot be reused.
    client: Arc<Pubky>,
    session: Arc<OnceCell<PubkySession>>,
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

/// One holder's use of a restored session: a call until its requests are done,
/// a storage lock until it is released, or an event stream until it stops.
/// Everything that overlaps with it shares the same session.
pub(crate) struct SessionLease {
    key: SharedSessionKey,
    client: Arc<Pubky>,
    /// `None` for cookie secrets, which are restored per call as before.
    shared: Option<Arc<OnceCell<PubkySession>>>,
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

    /// The restored session. Overlapping calls wait for one restore; if it
    /// fails, the next waiting call restores again.
    pub(crate) async fn session(&self) -> Result<PubkySession, pubky::Error> {
        match &self.shared {
            Some(cell) => cell
                .get_or_try_init(|| self.client.restore_session(&self.key.1))
                .await
                .cloned(),
            None => self.client.restore_session(&self.key.1).await,
        }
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
