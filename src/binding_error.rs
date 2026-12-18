use pubky::errors::{AuthError, BuildError, PkarrError, RequestError, RequestErrorKind};
use pubky::CredentialRefreshError;

/// Structured errors for the additive typed binding APIs.
///
/// Legacy functions keep returning `[error, data]` string vectors for backwards
/// compatibility. New APIs return `Result<T, PubkyCoreError>` so native callers
/// can branch on an error category and, for server errors, the HTTP status.
#[derive(Clone, Debug, thiserror::Error, uniffi::Error)]
pub enum PubkyCoreError {
    /// The request failed before an HTTP status arrived. `kind` says how, as far
    /// as the transport can tell. A timeout or connection failure does not prove
    /// that a write was not stored.
    #[error("HTTP transport error: {details}")]
    Transport {
        details: String,
        kind: TransportErrorKind,
    },

    /// The server answered with a non-success HTTP status. `retry_after_secs`
    /// is the wait the server asked for in a `Retry-After` header, usually on a
    /// 429 or 503. The SDK never retries on its own.
    #[error("Server responded with {status}: {details}")]
    Server {
        status: u16,
        details: String,
        retry_after_secs: Option<u64>,
    },

    #[error("Invalid request: {details}")]
    Validation { details: String },

    #[error("Failed to decode response JSON: {details}")]
    DecodeJson { details: String },

    #[error("PKARR operation failed: {details}")]
    Pkarr { details: String, retryable: bool },

    #[error("Failed to parse URL: {details}")]
    Parse { details: String },

    #[error("Authentication failed: {details}")]
    Authentication { details: String, expired: bool },

    #[error("Client construction failed: {details}")]
    Build { details: String },

    #[error("Binding state error: {details}")]
    State { details: String },

    /// `status` is `None` when no response arrived, such as a transport failure.
    #[error("Grant credential refresh failed (status: {status:?})")]
    CredentialRefresh { status: Option<u16> },

    #[error("{details} exceeds the {limit}-byte limit")]
    Oversized { limit: u64, details: String },
    #[error("Local file error: {details}")]
    FileIo { details: String },
    #[error("Operation cancelled")]
    Cancelled,
}

/// How a request failed before an HTTP status arrived.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum TransportErrorKind {
    /// A deadline expired, including while reading the response body.
    Timeout,
    /// The connection could not be established, including a TLS handshake that
    /// failed for a reason other than [`Self::TlsVerification`].
    Connection,
    /// The server certificate was rejected. For a pkarr host, its key is not in
    /// the HTTPS records the client holds, which a stale cache after a key
    /// rotation can also cause. Retrying without resolving again rarely helps.
    TlsVerification,
    /// Sending the request body failed.
    Body,
    /// The response could not be decoded, including incomplete HTTP framing.
    Decode,
    /// The request could not be built from its arguments.
    InvalidRequest,
    /// The transport gave no more specific cause.
    Other,
}

impl From<pubky::Error> for PubkyCoreError {
    fn from(error: pubky::Error) -> Self {
        match error {
            pubky::Error::Request(error) => error.into(),
            pubky::Error::CredentialRefresh(CredentialRefreshError::Request { status }) => {
                Self::CredentialRefresh {
                    status: status.map(|status| status.as_u16()),
                }
            }
            pubky::Error::CredentialRefresh(CredentialRefreshError::Oversized { limit }) => {
                Self::Oversized {
                    limit: limit as u64,
                    details: "Grant credential refresh response".to_string(),
                }
            }
            // The upstream enum is non-exhaustive. Report no status for unknown variants.
            pubky::Error::CredentialRefresh(_) => Self::CredentialRefresh { status: None },
            pubky::Error::Pkarr(error) => error.into(),
            pubky::Error::Parse(error) => Self::Parse {
                details: error.to_string(),
            },
            pubky::Error::Authentication(error) => error.into(),
            pubky::Error::Build(error) => error.into(),
        }
    }
}

impl From<RequestError> for PubkyCoreError {
    fn from(error: RequestError) -> Self {
        match error {
            RequestError::Transport(error) => transport_error(&error),
            RequestError::Server {
                status,
                message,
                retry_after,
            } => Self::Server {
                status: status.as_u16(),
                details: message,
                retry_after_secs: retry_after.map(|wait| wait.as_secs()),
            },
            RequestError::Validation { message } => Self::Validation { details: message },
            RequestError::DecodeJson { message } => Self::DecodeJson { details: message },
            RequestError::Oversized { limit, label } => Self::Oversized {
                limit: limit as u64,
                details: label,
            },
        }
    }
}

impl From<PkarrError> for PubkyCoreError {
    fn from(error: PkarrError) -> Self {
        let retryable = error.is_retryable();
        Self::Pkarr {
            details: error.to_string(),
            retryable,
        }
    }
}

impl From<AuthError> for PubkyCoreError {
    fn from(error: AuthError) -> Self {
        let expired = matches!(error, AuthError::RequestExpired);
        Self::Authentication {
            details: error.to_string(),
            expired,
        }
    }
}

impl From<BuildError> for PubkyCoreError {
    fn from(error: BuildError) -> Self {
        Self::Build {
            details: error.to_string(),
        }
    }
}

impl From<reqwest::Error> for PubkyCoreError {
    fn from(error: reqwest::Error) -> Self {
        transport_error(&error)
    }
}

/// Classify a transport error with the SDK's rules. An error that carries an
/// HTTP status is reported as [`PubkyCoreError::Server`], as the SDK does.
fn transport_error(error: &reqwest::Error) -> PubkyCoreError {
    let details = error.to_string();
    let kind = match RequestErrorKind::from_transport(error) {
        RequestErrorKind::Http { status } => {
            return PubkyCoreError::Server {
                status,
                details,
                retry_after_secs: None,
            }
        }
        RequestErrorKind::Timeout => TransportErrorKind::Timeout,
        RequestErrorKind::Connection => TransportErrorKind::Connection,
        RequestErrorKind::TlsVerification => TransportErrorKind::TlsVerification,
        RequestErrorKind::Body => TransportErrorKind::Body,
        RequestErrorKind::Decode => TransportErrorKind::Decode,
        RequestErrorKind::InvalidRequest => TransportErrorKind::InvalidRequest,
        // Oversized never comes from a transport error, and the upstream enum
        // is non-exhaustive.
        _ => TransportErrorKind::Other,
    };
    PubkyCoreError::Transport { details, kind }
}

impl From<serde_json::Error> for PubkyCoreError {
    fn from(error: serde_json::Error) -> Self {
        Self::DecodeJson {
            details: error.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pubky::StatusCode;

    #[test]
    fn preserves_server_status_and_message() {
        let error = PubkyCoreError::from(RequestError::Server {
            status: StatusCode::FORBIDDEN,
            message: "missing capability".to_string(),
            retry_after: None,
        });

        match error {
            PubkyCoreError::Server {
                status,
                details,
                retry_after_secs,
            } => {
                assert_eq!(status, 403);
                assert_eq!(details, "missing capability");
                assert_eq!(retry_after_secs, None);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn preserves_retry_after() {
        let error = PubkyCoreError::from(pubky::Error::Request(RequestError::Server {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: "slow down".to_string(),
            retry_after: Some(std::time::Duration::from_secs(30)),
        }));
        assert!(
            matches!(
                error,
                PubkyCoreError::Server {
                    status: 429,
                    retry_after_secs: Some(30),
                    ..
                }
            ),
            "{error:?}"
        );
    }

    #[test]
    fn classifies_connection_failures() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // Reserve an ephemeral loopback port and close it, so the connection is
        // refused without leaving the host. Proxies are off so none can answer.
        let address = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .unwrap();
        let error = runtime
            .block_on(async {
                reqwest::Client::builder()
                    .no_proxy()
                    .timeout(std::time::Duration::from_secs(5))
                    .build()
                    .unwrap()
                    .get(format!("http://{address}/"))
                    .send()
                    .await
            })
            .expect_err("closed port must fail");
        let error = PubkyCoreError::from(pubky::Error::Request(RequestError::Transport(error)));
        assert!(
            matches!(
                error,
                PubkyCoreError::Transport {
                    kind: TransportErrorKind::Connection,
                    ..
                }
            ),
            "{error:?}"
        );
    }

    #[test]
    fn classifies_invalid_requests() {
        let error = reqwest::Client::new()
            .get("http://127.0.0.1:9/")
            .header("bad\nheader", "value")
            .build()
            .expect_err("invalid header name must fail");
        assert!(matches!(
            PubkyCoreError::from(error),
            PubkyCoreError::Transport {
                kind: TransportErrorKind::InvalidRequest,
                ..
            }
        ));
    }

    #[test]
    fn preserves_credential_refresh_status() {
        for (status, expected) in [(Some(StatusCode::UNAUTHORIZED), Some(401)), (None, None)] {
            let error = PubkyCoreError::from(pubky::Error::CredentialRefresh(
                CredentialRefreshError::Request { status },
            ));
            assert!(
                matches!(error, PubkyCoreError::CredentialRefresh { status } if status == expected),
                "{error:?}"
            );
        }
    }

    #[test]
    fn preserves_response_size_limits() {
        let errors = [
            PubkyCoreError::from(RequestError::Oversized {
                limit: 1024,
                label: "grant list".into(),
            }),
            PubkyCoreError::from(pubky::Error::CredentialRefresh(
                CredentialRefreshError::Oversized { limit: 1024 },
            )),
        ];
        for (error, expected) in errors
            .into_iter()
            .zip(["grant list", "Grant credential refresh response"])
        {
            assert!(
                matches!(error, PubkyCoreError::Oversized { limit: 1024, ref details } if details == expected)
            );
            assert_eq!(
                error.to_string(),
                format!("{expected} exceeds the 1024-byte limit")
            );
        }
    }

    #[test]
    fn marks_expired_auth_requests() {
        let error = PubkyCoreError::from(AuthError::RequestExpired);
        assert!(matches!(
            error,
            PubkyCoreError::Authentication { expired: true, .. }
        ));
    }
}
