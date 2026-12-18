//! Compile as a downstream crate using the same linked SDK instance.
use pubkycore::NativeSession;

fn migration_session(handle: &NativeSession) -> &pubky::PubkySession {
    handle.sdk_session()
}

#[test]
fn shared_session_can_be_used_by_a_rust_consumer() {
    fn send_sync<T: Send + Sync>() {}
    send_sync::<NativeSession>();
    let _: fn(&NativeSession) -> &pubky::PubkySession = migration_session;
    // A consumer that already holds a session can share it with the bindings.
    let _ = |session: pubky::PubkySession, client: std::sync::Arc<pubky::Pubky>| async move {
        NativeSession::adopt(session, &client).await
    };
}
