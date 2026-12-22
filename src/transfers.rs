use crate::{get_pubky_client, storage::session_path, NativeSession, PubkyCoreError};
use reqwest::Response;
use std::path::Path;
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;

fn file_error(error: std::io::Error) -> PubkyCoreError {
    PubkyCoreError::FileIo {
        details: error.to_string(),
    }
}

async fn read(
    mut response: Response,
    limit: u64,
    destination: Option<&Path>,
) -> Result<Vec<u8>, PubkyCoreError> {
    let oversized = || PubkyCoreError::Oversized {
        limit,
        details: "Successful response body".into(),
    };
    if response.content_length().is_some_and(|len| len > limit) {
        return Err(oversized());
    }
    // The guard owns the temporary name until the final rename, including
    // when the foreign caller drops its future during a write.
    let mut file = if let Some(path) = destination {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let (file, name) = tempfile::NamedTempFile::new_in(parent)
            .map_err(file_error)?
            .into_parts();
        Some((tokio::fs::File::from_std(file), name, path))
    } else {
        None
    };
    let mut bytes = Vec::new();
    let mut remaining = limit;
    while let Some(chunk) = response.chunk().await? {
        remaining = remaining
            .checked_sub(chunk.len() as u64)
            .ok_or_else(oversized)?;
        if let Some((writer, _, _)) = &mut file {
            writer.write_all(&chunk).await.map_err(file_error)?;
        } else {
            bytes
                .try_reserve(chunk.len())
                .map_err(|_| PubkyCoreError::State {
                    details: "Cannot allocate response buffer".into(),
                })?;
            bytes.extend_from_slice(&chunk);
        }
    }
    if let Some((mut writer, name, path)) = file {
        writer.flush().await.map_err(file_error)?;
        drop(writer);
        name.persist(path).map_err(|e| file_error(e.error))?;
    }
    Ok(bytes)
}

#[uniffi::export(async_runtime = "tokio")]
pub async fn public_get_bytes_limited(
    address: String,
    max_bytes: u64,
) -> Result<Vec<u8>, PubkyCoreError> {
    read(
        get_pubky_client().public_storage().get(address).await?,
        max_bytes,
        None,
    )
    .await
}

#[uniffi::export(async_runtime = "tokio")]
pub async fn public_download_file(
    address: String,
    destination: String,
    max_bytes: u64,
) -> Result<(), PubkyCoreError> {
    read(
        get_pubky_client().public_storage().get(address).await?,
        max_bytes,
        Some(Path::new(&destination)),
    )
    .await?;
    Ok(())
}

#[uniffi::export(async_runtime = "tokio")]
impl NativeSession {
    pub async fn get_bytes(&self, path: String, max_bytes: u64) -> Result<Vec<u8>, PubkyCoreError> {
        let s = self.sdk_session();
        self.checked(
            async {
                read(
                    s.storage().get(session_path(s, &path)?).await?,
                    max_bytes,
                    None,
                )
                .await
            }
            .await,
        )
    }
    pub async fn download_file(
        &self,
        path: String,
        destination: String,
        max_bytes: u64,
    ) -> Result<(), PubkyCoreError> {
        let s = self.sdk_session();
        self.checked(
            async {
                read(
                    s.storage().get(session_path(s, &path)?).await?,
                    max_bytes,
                    Some(Path::new(&destination)),
                )
                .await?;
                Ok(())
            }
            .await,
        )
    }
    /// Stream once. A transport failure may leave the remote outcome unknown.
    pub async fn upload_file(&self, path: String, source: String) -> Result<(), PubkyCoreError> {
        let s = self.sdk_session();
        self.checked(
            async {
                let path = session_path(s, &path)?;
                let file = tokio::fs::File::open(source).await.map_err(file_error)?;
                if !file.metadata().await.map_err(file_error)?.is_file() {
                    return Err(PubkyCoreError::Validation {
                        details: "Expected a regular file".into(),
                    });
                }
                let body = reqwest::Body::wrap_stream(ReaderStream::with_capacity(file, 64 * 1024));
                s.storage().put(path, body).await?;
                Ok(())
            }
            .await,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    fn response(data: &'static [u8]) -> Response {
        let body = reqwest::Body::wrap_stream(futures_util::stream::iter(
            data.chunks(2).map(Ok::<_, std::io::Error>),
        ));
        Response::from(http::Response::new(body))
    }

    #[tokio::test]
    async fn inclusive_limit_counts_chunks_without_content_length() {
        assert_eq!(read(response(b"abcd"), 4, None).await.unwrap(), b"abcd");
        assert!(read(response(b""), 0, None).await.unwrap().is_empty());
        assert!(matches!(
            read(response(b"abcde"), 4, None).await,
            Err(PubkyCoreError::Oversized { limit: 4, .. })
        ));
    }
    #[tokio::test]
    async fn known_length_is_checked_before_creating_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing/never-created");
        let body = Response::from(http::Response::new(vec![1u8; 5]));
        assert_eq!(body.content_length(), Some(5));
        assert!(matches!(
            read(body, 4, Some(&path)).await,
            Err(PubkyCoreError::Oversized { limit: 4, .. })
        ));
        let body = Response::from(http::Response::new(vec![1u8; 4]));
        assert_eq!(read(body, 4, None).await.unwrap().len(), 4);
    }

    #[tokio::test]
    async fn destination_changes_only_after_success() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("result");
        fs::write(&path, b"old").unwrap();
        assert!(read(response(b"partial"), 3, Some(&path)).await.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"old");
        let body = reqwest::Body::wrap_stream(futures_util::stream::pending::<
            Result<Vec<u8>, std::io::Error>,
        >());
        let mut waiting = Box::pin(read(
            Response::from(http::Response::new(body)),
            10,
            Some(&path),
        ));
        assert!(futures_util::poll!(&mut waiting).is_pending());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
        drop(waiting);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        assert_eq!(fs::read(&path).unwrap(), b"old");
        read(response(b"new"), 3, Some(&path)).await.unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
    }
}
