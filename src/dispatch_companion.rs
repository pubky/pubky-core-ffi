//! Dispatch wire 3.10 over a size-limited inbox. See Paykit's Pubky Auth Companion Claims,
//! "Dispatch approvals over a 2,048-byte inbox". The claim and its signature never change.

use std::future::{poll_fn, Future};
use std::time::{Duration, Instant, SystemTime};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::{stream, StreamExt, TryStreamExt};
use pubky::{HttpRelayInboxChannel, PubkyHttpClient};
use reqwest::{Method, StatusCode};

use crate::dispatch_client::relay_error;
use crate::dispatch_signer::{seal_claim, validation, EnrollmentRequest};
use crate::{PubkyCoreError, TransportErrorKind};

const PART: usize = 2048;
pub(super) const SEAL_OVERHEAD: usize = 24 + 16; // Nonce and authentication tag.
const MAX_BYTES: usize = 1024 * 1024; // Same as Pubky's limit for one auth response.
const PARALLEL: usize = 6;
// The default relay charges the sender's network for each outstanding message.
const INBOX_SLOTS: usize = 100;
// Leave time to collect the first piece before its five-minute relay lifetime ends.
// Acknowledgment runs while the wallet opens and can retry on the next open.
const POST_TIMEOUT: Duration = Duration::from_secs(60);
const ACK_TIMEOUT: Duration = Duration::from_secs(5);

// One bounded pass even when a restart has lost all deletion progress.
fn piece_ack_timeout(count: usize) -> Duration {
    ACK_TIMEOUT + Duration::from_secs(2 * count.div_ceil(PARALLEL) as u64)
}

// All abandoned uploads from one call share a pass capped at one relay's quota.
// Even if the queue is longer, keep trying pieces while time remains.
fn discard_budget(count: usize) -> Duration {
    piece_ack_timeout(count.min(INBOX_SLOTS))
}

// Keep uploads separate so a long first upload cannot take all six slots.
pub(super) type Abandoned = Vec<Vec<HttpRelayInboxChannel>>;

pub(super) async fn discard_pieces(uploads: Abandoned) {
    if uploads.iter().all(Vec::is_empty) {
        return;
    }
    let client = crate::get_pubky_http_client();
    let client = &client;
    discard_with(uploads, |channel| async move {
        let _ = channel.ack(client).await;
    })
    .await;
}

pub(super) async fn discard_with<F: Future<Output = ()>>(
    uploads: Abandoned,
    delete: impl FnMut(HttpRelayInboxChannel) -> F,
) {
    let budget = discard_budget(uploads.iter().map(Vec::len).sum());
    let mut uploads: std::collections::VecDeque<_> =
        uploads.into_iter().map(Vec::into_iter).collect();
    // Keep each upload in posting order. Only the first batch may have been sent.
    let channels = std::iter::from_fn(move || loop {
        let mut upload = uploads.pop_front()?;
        if let Some(piece) = upload.next() {
            if !upload.as_slice().is_empty() {
                uploads.push_back(upload);
            }
            return Some(piece);
        }
    });
    let deletes = stream::iter(channels).for_each_concurrent(PARALLEL, delete);
    let _ = tokio::time::timeout(budget, deletes).await;
}

fn timed_out() -> PubkyCoreError {
    PubkyCoreError::Transport {
        details: "Dispatch approval relay".into(),
        kind: TransportErrorKind::Timeout,
    }
}

// A monotonic timer can pause while a device sleeps. Check wall time too,
// including after persisting the attempt and before polling the SDK.
pub(super) struct DeliveryWindow {
    start: Instant,
    wall: SystemTime,
}

impl DeliveryWindow {
    pub(super) fn start() -> Self {
        Self {
            start: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    #[cfg(test)]
    pub(super) fn almost_elapsed() -> Self {
        Self {
            wall: SystemTime::now() - POST_TIMEOUT + Duration::from_secs(1),
            ..Self::start()
        }
    }

    #[cfg(test)]
    pub(super) fn suspended() -> Self {
        Self {
            wall: SystemTime::now() - POST_TIMEOUT,
            ..Self::start()
        }
    }

    // Do not start a one-shot grant at the end of either window.
    pub(super) fn grant_budget(remaining: Duration) -> Result<(), PubkyCoreError> {
        if remaining < Duration::from_secs(5) {
            return Err(timed_out());
        }
        Ok(())
    }

    pub(super) fn remaining(&self, consent_left: Duration) -> Result<Duration, PubkyCoreError> {
        let wall = self.wall.elapsed().map_err(|_| timed_out())?;
        POST_TIMEOUT
            .checked_sub(self.start.elapsed().max(wall))
            .map(|remaining| remaining.min(consent_left))
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(timed_out)
    }
}

// A runtime timer wakes a stalled call. Checking both clocks before
// each poll also stops a suspended SDK future on its first wake after sleep.
pub(super) async fn within_window<T>(
    remaining: impl Fn() -> Result<Duration, PubkyCoreError>,
    work: impl Future<Output = T>,
) -> Result<T, PubkyCoreError> {
    let mut work = std::pin::pin!(work);
    let guarded = poll_fn(|cx| {
        remaining()?;
        work.as_mut().poll(cx).map(Ok)
    });
    tokio::time::timeout(remaining()?, guarded)
        .await
        .map_err(|_| timed_out())?
}

pub(super) fn check_capacity(size: usize) -> Result<(), PubkyCoreError> {
    if size > MAX_BYTES {
        return Err(validation("Dispatch approval exceeds the auth inbox limit"));
    }
    let slots = if size <= PART {
        2
    } else {
        size.div_ceil(PART) + 2
    };
    if slots > INBOX_SLOTS {
        return Err(PubkyCoreError::State {
            details: format!("Dispatch approval needs {slots} relay slots including the index and grant, limit {INBOX_SLOTS}"),
        });
    }
    Ok(())
}

// The SDK's generic poll buffers up to 1 MiB per message. Bound each GET
// instead, even with no Content-Length, and keep channel URLs out of errors.
async fn read_message(
    client: &PubkyHttpClient,
    channel: &HttpRelayInboxChannel,
    piece_size: Option<usize>,
) -> Result<Option<Vec<u8>>, PubkyCoreError> {
    let request = client
        .request_async(Method::GET, channel.to_url())
        .await
        .map_err(relay_error)?;
    let response = match request.send().await {
        Ok(response) => response,
        Err(error) if error.is_timeout() => return Ok(None),
        Err(error) => return Err(relay_error(error.into())),
    };
    read_response(response, piece_size).await
}

async fn read_response(
    mut response: reqwest::Response,
    piece_size: Option<usize>,
) -> Result<Option<Vec<u8>>, PubkyCoreError> {
    match response.status() {
        StatusCode::REQUEST_TIMEOUT => return Ok(None),
        StatusCode::OK => {}
        status => {
            // A busy waiter returns 503 without a delay. Preserve an explicit
            // delay for the host, just as the SDK does for uploads and ACKs.
            let mut values = response.headers().get_all("retry-after").iter();
            let retry_after_secs = values
                .next()
                .filter(|_| values.next().is_none())
                .and_then(|value| pubky::parse_retry_after(value.to_str().ok()?))
                .map(|delay| delay.as_secs());
            if status == StatusCode::SERVICE_UNAVAILABLE && retry_after_secs.is_none() {
                return Ok(None);
            }
            return Err(PubkyCoreError::Server {
                status: status.as_u16(),
                details: "Dispatch approval relay".into(),
                retry_after_secs,
            });
        }
    }
    let limit = piece_size.unwrap_or(PART);
    let oversized = || PubkyCoreError::Oversized {
        limit: limit as u64,
        details: "Dispatch inbox message".into(),
    };
    if response
        .content_length()
        .is_some_and(|size| size > limit as u64)
    {
        return Err(oversized());
    }
    let mut body = Vec::with_capacity(limit);
    loop {
        let chunk = match response.chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(error) if error.is_timeout() => return Ok(None),
            Err(error) => return Err(relay_error(error.into())),
        };
        if chunk.len() > limit - body.len() {
            return Err(oversized());
        }
        body.extend_from_slice(&chunk);
    }
    if piece_size.is_some_and(|expected| body.len() != expected) {
        return Err(validation("wrong Dispatch approval part length"));
    }
    Ok(Some(body))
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
    pub(super) async fn post_sealed(
        &self,
        client: &PubkyHttpClient,
        sealed: &[u8],
        consent_left: impl Fn() -> Result<Duration, PubkyCoreError>,
    ) -> Result<DeliveryWindow, PubkyCoreError> {
        check_capacity(sealed.len())?;
        let window = DeliveryWindow::start();
        let remaining = || window.remaining(consent_left()?);
        within_window(&remaining, self.upload(client, sealed)).await??;
        remaining()?;
        Ok(window)
    }

    async fn upload(&self, client: &PubkyHttpClient, sealed: &[u8]) -> Result<(), PubkyCoreError> {
        let encrypted_index;
        let body = if sealed.len() > PART {
            let index = Index::new(sealed)?;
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
            encrypted_index = seal_claim(&index.encode(), &self.auth.secret)?;
            &encrypted_index
        } else {
            sealed
        };
        self.claim_channel()?
            .produce(client, body)
            .await
            .map_err(relay_error)
    }

    // Only the piece names bind this particular ciphertext. The original
    // channel uses the app's secret alone and DELETE has no condition.
    pub(super) fn piece_channels(
        &self,
        sealed: &[u8],
    ) -> impl Iterator<Item = HttpRelayInboxChannel> + '_ {
        let index = Index::new(sealed).ok().filter(|index| index.count() > 1);
        index.into_iter().flat_map(move |index| {
            (0..index.count()).filter_map(move |i| index.channel(self, i).ok())
        })
    }

    pub(super) fn open_body(&self, body: &[u8]) -> Result<Vec<u8>, PubkyCoreError> {
        if body.len() < SEAL_OVERHEAD {
            return Err(validation("truncated encrypted Dispatch approval"));
        }
        pubky_common::crypto::decrypt(body, &self.auth.secret)
            .map_err(|_| validation("invalid encrypted Dispatch approval"))
    }

    pub(super) async fn read_claim(
        &self,
        client: &PubkyHttpClient,
    ) -> Result<Option<Vec<u8>>, PubkyCoreError> {
        let Some(body) = read_message(client, &self.claim_channel()?, None).await? else {
            return Ok(None);
        };
        let message = self.open_body(&body)?;
        // A signed claim always includes a 64-byte signature. The encrypted index
        // opens to exactly 42 bytes, so a single claim needs no framing change.
        if message.len() >= 64 {
            return Ok(Some(message));
        }
        let index = Index::decode(&message)?;
        let mut sealed = vec![0; index.size];
        let index = &index;
        let mut reads = stream::iter(0..index.count())
            .map(|i| async move {
                let offset = i * PART;
                let expected = PART.min(index.size - offset);
                let channel = index.channel(self, i)?;
                let piece = read_message(client, &channel, Some(expected)).await?;
                Ok::<_, PubkyCoreError>((offset, piece))
            })
            .buffer_unordered(PARALLEL);
        while let Some((offset, piece)) = reads.try_next().await? {
            let Some(piece) = piece else { return Ok(None) };
            sealed[offset..offset + piece.len()].copy_from_slice(&piece);
        }
        if blake3::hash(&sealed).as_bytes() != &index.digest {
            return Err(validation("mismatched Dispatch approval parts"));
        }
        self.open_body(&sealed).map(Some)
    }

    pub(super) async fn ack_claim(&self, client: &PubkyHttpClient) -> Result<(), PubkyCoreError> {
        let channel = self.claim_channel()?;
        // Keep the initial check short even when the relay is unavailable.
        let root = tokio::time::timeout(ACK_TIMEOUT, async {
            if channel.check_ack(client).await.map_err(relay_error)? != Some(false) {
                return Ok(None);
            }
            let body = read_message(client, &channel, None)
                .await?
                .ok_or_else(timed_out)?;
            self.open_body(&body).map(Some)
        })
        .await
        .map_err(|_| timed_out())??;
        let Some(message) = root else { return Ok(()) };
        if message.len() < 64 {
            let index = Index::decode(&message)?;
            // Repeated deletes are safe. Budget for every batch even when the
            // app restarted and has no record of which deletes succeeded.
            let index = &index;
            let deletes = stream::iter(0..index.count())
                .map(|i| async move {
                    index
                        .channel(self, i)?
                        .ack(client)
                        .await
                        .map(|_| ())
                        .map_err(relay_error)
                })
                .buffer_unordered(PARALLEL)
                .try_collect::<()>();
            tokio::time::timeout(piece_ack_timeout(index.count()), deletes)
                .await
                .map_err(|_| timed_out())??;
        }
        tokio::time::timeout(ACK_TIMEOUT, channel.ack(client))
            .await
            .map_err(|_| timed_out())?
            .map(|_| ())
            .map_err(relay_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_read_timeouts_become_pending() {
        use std::io::{Error, ErrorKind};
        let partial = |kind: ErrorKind| {
            let chunks = stream::iter([Ok("ab"), Err(Error::from(kind))]);
            http::Response::new(reqwest::Body::wrap_stream(chunks)).into()
        };
        for size in [None, Some(3)] {
            let stalled = partial(ErrorKind::TimedOut);
            assert_eq!(read_response(stalled, size).await.unwrap(), None);
            let broken = partial(ErrorKind::ConnectionReset);
            assert!(read_response(broken, size).await.is_err());
        }
        let response = || http::Response::new("ab").into();
        assert!(matches!(
            read_response(response(), Some(1)).await,
            Err(PubkyCoreError::Oversized { .. })
        ));
        assert!(matches!(
            read_response(response(), Some(3)).await,
            Err(PubkyCoreError::Validation { .. })
        ));
        assert_eq!(
            read_response(response(), Some(2)).await.unwrap().unwrap(),
            b"ab"
        );
    }

    #[tokio::test]
    async fn stalled_upload_leaves_room_for_the_next_one() {
        let upload = |host: &str, count: usize| {
            let url = url::Url::parse(&format!("https://{host}/inbox/")).unwrap();
            (0..count)
                .map(|n| HttpRelayInboxChannel::new(url.clone(), n.to_string()).unwrap())
                .collect()
        };
        let started = std::cell::RefCell::new(Vec::new());
        let deletes = discard_with(
            vec![upload("slow.test", 26), upload("other.test", 2)],
            |piece| {
                let url = piece.to_url();
                let slow = url.host_str() == Some("slow.test");
                let index = url
                    .path()
                    .strip_prefix("/inbox/")
                    .unwrap()
                    .parse::<usize>()
                    .unwrap();
                started.borrow_mut().push((slow, index));
                async move {
                    if slow {
                        std::future::pending::<()>().await;
                    }
                }
            },
        );
        let mut deletes = std::pin::pin!(deletes);
        assert!(futures_util::poll!(&mut deletes).is_pending());
        // The responsive upload finishes both deletes while the first six
        // pieces of the stalled upload fill the slots. Piece 6 must wait.
        assert_eq!(
            *started.borrow(),
            [
                (true, 0),
                (false, 0),
                (true, 1),
                (false, 1),
                (true, 2),
                (true, 3),
                (true, 4),
                (true, 5),
            ]
        );
    }

    #[test]
    fn abandoned_pieces_share_one_bounded_budget() {
        assert_eq!(discard_budget(26), Duration::from_secs(15));
        assert_eq!(discard_budget(87), Duration::from_secs(35));
        assert_eq!(discard_budget(98), Duration::from_secs(39));
        assert_eq!(discard_budget(usize::MAX), discard_budget(INBOX_SLOTS));
    }

    #[test]
    fn piece_ack_budget_covers_slow_batches_and_stays_bounded() {
        for count in [2, 44, 98, MAX_BYTES / PART] {
            let batches = count.div_ceil(PARALLEL) as u32;
            assert!(piece_ack_timeout(count) > Duration::from_millis(1800) * batches);
        }
        assert_eq!(piece_ack_timeout(44), Duration::from_secs(21));
        assert!(piece_ack_timeout(MAX_BYTES / PART) < Duration::from_secs(180));
    }

    #[tokio::test]
    async fn suspension_stops_the_next_poll_before_the_runtime_timer_fires() {
        let slept = std::cell::Cell::new(false);
        let work = async {
            slept.set(true);
            tokio::task::yield_now().await;
            panic!("polled after the wall deadline");
        };
        let remaining = || {
            if slept.get() {
                DeliveryWindow::suspended().remaining(POST_TIMEOUT)
            } else {
                Ok(POST_TIMEOUT)
            }
        };
        assert!(within_window(remaining, work).await.is_err());
        assert!(slept.get());
    }

    #[test]
    fn test_inbox_capacity_includes_index_and_grant() {
        check_capacity(PART).unwrap();
        check_capacity(98 * PART).unwrap();
        for size in [98 * PART + 1, 100 * PART, MAX_BYTES] {
            assert!(matches!(
                check_capacity(size),
                Err(PubkyCoreError::State { .. })
            ));
        }
        assert!(matches!(
            check_capacity(MAX_BYTES + 1),
            Err(PubkyCoreError::Validation { .. })
        ));
    }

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
