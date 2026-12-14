use crate::storage::SessionLease;
use crate::{
    get_pubky_http_client, EventStreamConfig, PubkyCoreError, PubkyStorageEvent, TOKIO_RUNTIME,
};
use futures_util::{Stream, StreamExt};
use once_cell::sync::Lazy;
use pubky::{Event, EventCursor, EventStreamBuilder, PublicKey};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::task::JoinHandle;

static EVENT_STREAM_SEQUENCE: AtomicU64 = AtomicU64::new(1);
static EVENT_STREAM_TASKS: Lazy<Mutex<HashMap<String, JoinHandle<()>>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

#[uniffi::export(callback_interface)]
pub trait PubkyEventStreamListener: Send + Sync {
    fn on_event(&self, event: PubkyStorageEvent);
    fn on_error(&self, error: PubkyCoreError);
    fn on_complete(&self);
}

fn parse_public_key(value: &str, label: &str) -> Result<PublicKey, PubkyCoreError> {
    PublicKey::try_from(value).map_err(|error| PubkyCoreError::Validation {
        details: format!("invalid {label} public key: {error}"),
    })
}

/// Start a historical or live homeserver event subscription.
///
/// The returned ID owns the native stream task and must be passed to
/// `stop_event_stream` when the caller no longer wants events.
#[uniffi::export]
pub fn start_event_stream(
    config: EventStreamConfig,
    listener: Box<dyn PubkyEventStreamListener>,
) -> Result<String, PubkyCoreError> {
    TOKIO_RUNTIME.block_on(async {
        if config.users.is_empty() {
            return Err(PubkyCoreError::Validation {
                details: "at least one event-stream user is required".to_string(),
            });
        }

        let users = config
            .users
            .iter()
            .map(|user| {
                Ok((
                    parse_public_key(&user.public_key, "user")?,
                    user.cursor.map(EventCursor::new),
                ))
            })
            .collect::<Result<Vec<_>, PubkyCoreError>>()?;

        let mut builder = if let Some(homeserver) = config.homeserver.as_deref() {
            let homeserver = parse_public_key(homeserver, "homeserver")?;
            EventStreamBuilder::for_homeserver(get_pubky_http_client(), &homeserver)
                .add_users(users.iter().map(|(user, cursor)| (user, *cursor)))?
        } else {
            let (first_user, first_cursor) = &users[0];
            let builder =
                EventStreamBuilder::for_user(get_pubky_http_client(), first_user, *first_cursor);
            builder.add_users(users.iter().skip(1).map(|(user, cursor)| (user, *cursor)))?
        };

        for path in config.paths {
            builder = builder.path(path);
        }
        if let Some(limit) = config.limit {
            builder = builder.limit(limit);
        }
        if let Some(limit) = config.max_event_bytes {
            let limit = usize::try_from(limit).map_err(|_| PubkyCoreError::Validation {
                details: "max_event_bytes exceeds the platform limit".to_string(),
            })?;
            builder = builder.max_event_bytes(limit);
        }
        if config.live {
            builder = builder.live();
        }
        if config.reverse {
            builder = builder.reverse();
        }
        // A private stream keeps its Grant's session shared with overlapping
        // calls until it stops, so their restores don't replace its bearer.
        let lease = config.session_secret.as_deref().map(SessionLease::acquire);
        if let Some(lease) = &lease {
            builder = builder.session(&lease.session().await?);
        }

        let stream = builder.subscribe().await?;
        Ok(spawn_stream_task(stream, listener.into(), lease))
    })
}

/// Deliver `stream` to `listener` on a registered task and return its ID.
/// The task owns `lease` and releases it when the stream ends, fails or is
/// stopped.
fn spawn_stream_task<S>(
    mut stream: S,
    listener: Arc<dyn PubkyEventStreamListener>,
    lease: Option<SessionLease>,
) -> String
where
    S: Stream<Item = pubky::Result<Event>> + Send + Unpin + 'static,
{
    let id = format!(
        "event-stream-{}",
        EVENT_STREAM_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    );
    let task_id = id.clone();
    let (start_tx, start_rx) = tokio::sync::oneshot::channel();
    let task = TOKIO_RUNTIME.spawn(async move {
        let _lease = lease;
        if start_rx.await.is_err() {
            return;
        }
        while let Some(result) = stream.next().await {
            match result {
                Ok(event) => listener.on_event(PubkyStorageEvent {
                    event_type: event.event_type.as_str().to_string(),
                    resource: event.resource.to_pubky_url(),
                    cursor: event.cursor.id(),
                    content_hash: event
                        .event_type
                        .content_hash()
                        .map(|hash| hash.to_hex().to_string()),
                }),
                Err(error) => {
                    listener.on_error(error.into());
                    EVENT_STREAM_TASKS.lock().unwrap().remove(&task_id);
                    return;
                }
            }
        }
        listener.on_complete();
        EVENT_STREAM_TASKS.lock().unwrap().remove(&task_id);
    });

    EVENT_STREAM_TASKS.lock().unwrap().insert(id.clone(), task);
    let _ = start_tx.send(());
    id
}

#[uniffi::export]
pub fn stop_event_stream(subscription_id: String) -> bool {
    match EVENT_STREAM_TASKS.lock().unwrap().remove(&subscription_id) {
        Some(task) => {
            task.abort();
            true
        }
        None => false,
    }
}

#[uniffi::export]
pub fn stop_all_event_streams() -> u64 {
    let mut tasks = EVENT_STREAM_TASKS.lock().unwrap();
    let count = tasks.len() as u64;
    for (_, task) in tasks.drain() {
        task.abort();
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{is_shared, tests::client};
    use pubky::Pubky;
    use std::time::{Duration, Instant};

    struct Quiet;
    impl PubkyEventStreamListener for Quiet {
        fn on_event(&self, _: PubkyStorageEvent) {}
        fn on_error(&self, _: PubkyCoreError) {}
        fn on_complete(&self) {}
    }

    fn released_soon(client: &Arc<Pubky>, secret: &str) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while is_shared(client, secret) {
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        true
    }

    #[test]
    fn a_stream_shares_its_session_until_stopped() {
        let (client, secret) = (client(), "pubky-grant-credential-v1:stream-stop-test");
        let lease = SessionLease::acquire_with(client.clone(), secret);
        let stream = futures_util::stream::pending::<pubky::Result<Event>>();
        let id = spawn_stream_task(stream, Arc::new(Quiet), Some(lease));
        assert!(is_shared(&client, secret));
        assert!(stop_event_stream(id));
        assert!(released_soon(&client, secret));
    }

    #[test]
    fn a_stream_releases_its_session_when_it_ends() {
        let (client, secret) = (client(), "pubky-grant-credential-v1:stream-end-test");
        let lease = SessionLease::acquire_with(client.clone(), secret);
        let stream = futures_util::stream::empty::<pubky::Result<Event>>();
        let id = spawn_stream_task(stream, Arc::new(Quiet), Some(lease));
        assert!(released_soon(&client, secret));
        assert!(!stop_event_stream(id));
    }
}
