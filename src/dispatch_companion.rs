//! Dispatch wire 3.10 over a size-limited inbox. See Paykit's Pubky Auth Companion Claims,
//! "Dispatch approvals over a 2,048-byte inbox". The claim and its signature never change.

use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::{stream, StreamExt, TryStreamExt};
use pubky::{HttpRelayInboxChannel, PubkyHttpClient};

use crate::dispatch_client::relay_error;
use crate::dispatch_signer::{seal_claim, validation, EnrollmentRequest};
use crate::{PubkyCoreError, TransportErrorKind};

const PART: usize = 2048;
const MAX_BYTES: usize = 1024 * 1024; // Same as Pubky's limit for one auth response.
const PARALLEL: usize = 6;
// Leave time to collect the first piece before its five-minute relay lifetime ends.
// Acknowledgment runs while the wallet opens and can retry on the next open.
const POST_TIMEOUT: Duration = Duration::from_secs(60);
const ACK_TIMEOUT: Duration = Duration::from_secs(5);

fn timed_out(_: tokio::time::error::Elapsed) -> PubkyCoreError {
    PubkyCoreError::Transport {
        details: "Dispatch approval relay".into(),
        kind: TransportErrorKind::Timeout,
    }
}

struct Index {
    size: usize,
    digest: [u8; 32],
}

impl Index {
    fn new(body: &[u8]) -> Result<Self, PubkyCoreError> {
        if body.len() > MAX_BYTES {
            return Err(validation("Dispatch approval exceeds the auth inbox limit"));
        }
        Ok(Self {
            size: body.len(),
            digest: *blake3::hash(body).as_bytes(),
        })
    }

    fn count(&self) -> usize {
        self.size.div_ceil(PART)
    }

    fn encode(&self) -> Vec<u8> {
        // The inbox bound limits the size to 1 MiB and the count to 512.
        let mut bytes = b"PKA1".to_vec();
        bytes.extend_from_slice(&(self.size as u32).to_be_bytes());
        bytes.extend_from_slice(&(self.count() as u16).to_be_bytes());
        bytes.extend_from_slice(&self.digest);
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self, PubkyCoreError> {
        let invalid = || validation("invalid Dispatch approval index");
        let [b'P', b'K', b'A', b'1', a, b, c, d, hi, lo, rest @ ..] = bytes else {
            return Err(invalid());
        };
        let size = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
        let count = u16::from_be_bytes([*hi, *lo]) as usize;
        if !(PART + 1..=MAX_BYTES).contains(&size) || count != size.div_ceil(PART) {
            return Err(invalid());
        }
        Ok(Self {
            size,
            digest: rest.try_into().map_err(|_| invalid())?,
        })
    }

    fn channel(
        &self,
        request: &EnrollmentRequest,
        i: usize,
    ) -> Result<HttpRelayInboxChannel, PubkyCoreError> {
        let mut hash = blake3::Hasher::new();
        hash.update(b"pubky-dispatch.v1.approval.part|");
        hash.update(&request.auth.secret);
        hash.update(&self.digest);
        hash.update(&(i as u16).to_be_bytes());
        HttpRelayInboxChannel::new(
            request.relay.clone(),
            URL_SAFE_NO_PAD.encode(hash.finalize().as_bytes()),
        )
        .map_err(relay_error)
    }
}

impl EnrollmentRequest {
    pub(super) async fn post_claim(
        &self,
        client: &PubkyHttpClient,
        claim: &[u8],
    ) -> Result<(), PubkyCoreError> {
        tokio::time::timeout(POST_TIMEOUT, self.upload(client, claim))
            .await
            .map_err(timed_out)?
    }

    async fn upload(&self, client: &PubkyHttpClient, claim: &[u8]) -> Result<(), PubkyCoreError> {
        let sealed = seal_claim(claim, &self.auth.secret)?;
        let body = if sealed.len() > PART {
            let index = Index::new(&sealed)?;
            for (batch, group) in sealed.chunks(PARALLEL * PART).enumerate() {
                let index = &index;
                futures_util::future::try_join_all(group.chunks(PART).enumerate().map(
                    |(i, bytes)| async move {
                        index
                            .channel(self, batch * PARALLEL + i)?
                            .produce(client, bytes)
                            .await
                            .map_err(relay_error)
                    },
                ))
                .await?;
            }
            seal_claim(&index.encode(), &self.auth.secret)?
        } else {
            sealed
        };
        self.claim_channel()?
            .produce(client, &body)
            .await
            .map_err(relay_error)
    }

    fn open_body(&self, body: &[u8]) -> Result<Vec<u8>, PubkyCoreError> {
        pubky_common::crypto::decrypt(body, &self.auth.secret)
            .map_err(|_| validation("invalid encrypted Dispatch approval"))
    }

    fn open_inbox(&self, body: &[u8]) -> Result<Vec<u8>, PubkyCoreError> {
        if body.len() > PART {
            return Err(validation("oversized Dispatch inbox message"));
        }
        self.open_body(body)
    }

    pub(super) async fn read_claim(
        &self,
        client: &PubkyHttpClient,
    ) -> Result<Option<Vec<u8>>, PubkyCoreError> {
        let Some(body) = self
            .claim_channel()?
            .poll(client, None)
            .await
            .map_err(relay_error)?
        else {
            return Ok(None);
        };
        let message = self.open_inbox(&body)?;
        // A signed claim always includes a 64-byte signature. The encrypted index
        // opens to exactly 42 bytes, so a single claim needs no framing change.
        if message.len() >= 64 {
            return Ok(Some(message));
        }
        let index = Index::decode(&message)?;
        let mut sealed = Vec::with_capacity(index.size);
        let index = &index;
        let mut reads = stream::iter(0..index.count())
            .map(|i| async move {
                let channel = index.channel(self, i)?;
                channel.poll(client, None).await.map_err(relay_error)
            })
            .buffered(PARALLEL);
        while let Some(piece) = reads.try_next().await? {
            let Some(piece) = piece else { return Ok(None) };
            if piece.len() != PART.min(index.size - sealed.len()) {
                return Err(validation("wrong Dispatch approval part length"));
            }
            sealed.extend(piece);
        }
        if blake3::hash(&sealed).as_bytes() != &index.digest {
            return Err(validation("mismatched Dispatch approval parts"));
        }
        self.open_body(&sealed).map(Some)
    }

    pub(super) async fn ack_claim(&self, client: &PubkyHttpClient) -> Result<(), PubkyCoreError> {
        tokio::time::timeout(ACK_TIMEOUT, self.ack_messages(client))
            .await
            .map_err(timed_out)?
    }

    async fn ack_messages(&self, client: &PubkyHttpClient) -> Result<(), PubkyCoreError> {
        let channel = self.claim_channel()?;
        // The app may have restarted since it saved the verified approval. Recover
        // the channel list from the index and keep it available until all DELETEs succeed.
        if channel.check_ack(client).await.map_err(relay_error)? != Some(false) {
            return Ok(());
        }
        let body = channel
            .poll(client, None)
            .await
            .map_err(relay_error)?
            .ok_or_else(|| validation("Dispatch acknowledgment timed out"))?;
        let message = self.open_inbox(&body)?;
        if message.len() < 64 {
            let index = Index::decode(&message)?;
            let index = &index;
            stream::iter(0..index.count())
                .map(|i| async move {
                    index
                        .channel(self, i)?
                        .ack(client)
                        .await
                        .map(|_| ())
                        .map_err(relay_error)
                })
                .buffer_unordered(PARALLEL)
                .try_collect::<()>()
                .await?;
        }
        channel.ack(client).await.map(|_| ()).map_err(relay_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_the_index_before_fetching_parts() {
        for size in [PART + 1, PART * 2, PART * 2 + 1, MAX_BYTES] {
            let index = Index::new(&vec![3; size]).unwrap();
            let bytes = index.encode();
            assert_eq!(bytes.len(), 42);
            let parsed = Index::decode(&bytes).unwrap();
            assert_eq!(parsed.size, size);
            assert_eq!(parsed.digest, index.digest);
            assert_eq!(parsed.count(), size.div_ceil(PART));
        }
        let mut bytes = Index::new(&vec![1; PART + 1]).unwrap().encode();
        assert!(Index::decode(&bytes[..41]).is_err());
        for offset in [0, 7, 9] {
            bytes[offset] ^= 1;
            assert!(Index::decode(&bytes).is_err());
            bytes[offset] ^= 1;
        }
        bytes[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(Index::decode(&bytes).is_err());
        assert!(Index::new(&vec![0; MAX_BYTES + 1]).is_err());
    }
}
