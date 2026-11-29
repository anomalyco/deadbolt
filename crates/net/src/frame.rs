//! Length-prefixed frames: `u32 big-endian length || tag (1 byte) || body`.
//! The length covers the tag and the body.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::{Blob, DEFAULT_MAX_FRAME_LEN};

pub(crate) mod tag {
    pub const HEADS: u8 = 0x01;
    pub const ENTRY: u8 = 0x02;
    pub const DONE: u8 = 0x03;
    pub const RESULT: u8 = 0x04;

    pub const PAKE: u8 = 0x10;
    pub const CONFIRM: u8 = 0x11;
    pub const OFFER: u8 = 0x12;
    pub const JOIN: u8 = 0x13;
}

pub(crate) async fn write<W: AsyncWrite + Unpin>(w: &mut W, tag: u8, body: &[u8]) -> Result<()> {
    let len = u32::try_from(body.len() + 1).map_err(|_| Error::FrameTooLarge {
        len: body.len() + 1,
        max: u32::MAX as usize,
    })?;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(&[tag]).await?;
    w.write_all(body).await?;
    Ok(())
}

/// Reads one frame. The body may be an entry holding secret values, so it is read
/// into an exactly sized buffer that is wiped on drop.
pub(crate) async fn read<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<(u8, Blob)> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 {
        return Err(Error::Protocol("empty frame".into()));
    }
    if len - 1 > max {
        return Err(Error::FrameTooLarge { len: len - 1, max });
    }
    let mut tag = [0u8; 1];
    r.read_exact(&mut tag).await?;
    let mut body = Zeroizing::new(vec![0u8; len - 1]);
    r.read_exact(&mut body).await?;
    Ok((tag[0], body))
}

pub(crate) async fn expect<R: AsyncRead + Unpin>(r: &mut R, want: u8, max: usize) -> Result<Blob> {
    let (tag, body) = read(r, max).await?;
    if tag != want {
        return Err(Error::Protocol(format!(
            "expected frame {want:#04x}, got {tag:#04x}"
        )));
    }
    Ok(body)
}

/// Reads the frame `want`, or the peer's `RESULT` in its place: either side may
/// refuse a step of the exchange, and the reason then arrives on the stream
/// rather than in a close that can race the reader (see [`refuse`]).
pub(crate) async fn expect_or_refuse<R: AsyncRead + Unpin>(
    r: &mut R,
    want: u8,
    max: usize,
) -> Result<Blob> {
    let (got, body) = read(r, max).await?;
    match got {
        tag if tag == want => Ok(body),
        tag::RESULT => Err(refusal(&body)),
        tag => Err(Error::Protocol(format!(
            "expected frame {want:#04x}, got {tag:#04x}"
        ))),
    }
}

/// Tells the peer, in `RESULT`, why this side won't go on, then finishes the
/// frame: a closed connection retransmits nothing, so a caller must let the
/// peer read this before closing, or the reason can be lost with the stream.
pub(crate) async fn refuse<W: AsyncWrite + Unpin>(w: &mut W, error: crate::HandlerError) -> Error {
    if let Err(write) = write_result(w, &Err(error.to_string())).await {
        tracing::debug!(%write, "refusal not sent");
    }
    if let Err(write) = w.shutdown().await {
        tracing::debug!(%write, "refusal not finished");
    }
    Error::Handler(error)
}

/// The reason a peer refused with: its `RESULT` body, which is never empty.
fn refusal(body: &[u8]) -> Error {
    if body.is_empty() {
        return Error::Protocol("a refusal with no reason".into());
    }
    Error::Remote(String::from_utf8_lossy(body).into_owned())
}

pub(crate) async fn write_entries<W: AsyncWrite + Unpin>(
    w: &mut W,
    entries: impl Iterator<Item = Result<Blob, crate::HandlerError>>,
) -> Result<usize> {
    let mut count = 0;
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            // A refusal in place of the entries that were coming, which the
            // peer reads on the stream (see `refuse`): a close could abandon it.
            Err(err) => return Err(refuse(w, err).await),
        };
        write(w, tag::ENTRY, &entry).await?;
        count += 1;
    }
    write(w, tag::DONE, &[]).await?;
    Ok(count)
}

/// Most entry bytes [`read_batch`] buffers: two maximum-size frames. A batch stops
/// growing once it reaches this, so it holds at most this plus one frame.
pub(crate) const BATCH_BYTES: usize = 2 * DEFAULT_MAX_FRAME_LEN;
/// Most entries [`read_batch`] buffers, bounding per-entry overhead when entries are
/// tiny. Sync grows its prefix limit up to this hard cap.
pub(crate) const BATCH_ENTRIES: usize = 64 * 1024;

/// Reads `ENTRY` frames until `DONE` or until the batch holds [`BATCH_ENTRIES`]
/// entries or [`BATCH_BYTES`] bytes. Returns the batch and whether `DONE` was read.
#[cfg(test)]
pub(crate) async fn read_batch<R: AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
) -> Result<(Vec<Blob>, bool)> {
    read_prefix(r, max, BATCH_ENTRIES).await
}

/// Sync starts with small durable prefixes, then amortizes commits over larger batches.
pub(crate) async fn read_prefix<R: AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
    entry_limit: usize,
) -> Result<(Vec<Blob>, bool)> {
    let mut entries = Vec::new();
    let mut bytes = 0;
    while entries.len() < entry_limit.min(BATCH_ENTRIES) && bytes < BATCH_BYTES {
        match read_entry(r, max).await? {
            Some(body) => {
                bytes += body.len();
                entries.push(body);
            }
            None => return Ok((entries, true)),
        }
    }
    Ok((entries, false))
}

pub(crate) async fn read_entry<R: AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
) -> Result<Option<Blob>> {
    match read(r, max).await? {
        (tag::ENTRY, body) => Ok(Some(body)),
        (tag::DONE, _) => Ok(None),
        // A refusal in place of the entries that were coming (see `refuse`).
        (tag::RESULT, body) => Err(refusal(&body)),
        (tag, _) => Err(Error::Protocol(format!(
            "expected entry or done, got {tag:#04x}"
        ))),
    }
}

/// `RESULT` body: empty on success, otherwise a UTF-8 error message.
pub(crate) async fn write_result<W: AsyncWrite + Unpin>(
    w: &mut W,
    result: &std::result::Result<(), String>,
) -> Result<()> {
    match result {
        Ok(()) => write(w, tag::RESULT, &[]).await,
        Err(msg) => {
            let msg = if msg.is_empty() {
                "error"
            } else {
                msg.as_str()
            };
            write(w, tag::RESULT, msg.as_bytes()).await
        }
    }
}

pub(crate) async fn read_result<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<()> {
    let body = expect(r, tag::RESULT, max).await?;
    if body.is_empty() {
        Ok(())
    } else {
        Err(Error::Remote(String::from_utf8_lossy(&body).into_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blobs(items: &[&[u8]]) -> Vec<Blob> {
        items.iter().map(|b| Zeroizing::new(b.to_vec())).collect()
    }

    #[tokio::test]
    async fn roundtrip_and_limits() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        write(&mut a, tag::HEADS, b"hello").await.unwrap();
        write_entries(&mut a, blobs(&[b"x", b"", b"yz"]).into_iter().map(Ok))
            .await
            .unwrap();
        write(&mut a, tag::HEADS, &[0u8; 100]).await.unwrap();
        assert_eq!(*expect(&mut b, tag::HEADS, 64).await.unwrap(), b"hello");
        assert_eq!(
            read_batch(&mut b, 64).await.unwrap(),
            (blobs(&[b"x", b"", b"yz"]), true)
        );
        assert!(matches!(
            read(&mut b, 64).await,
            Err(Error::FrameTooLarge { len: 100, max: 64 })
        ));
    }

    /// A refusal may stand in for the frame a peer is waiting for, at any step:
    /// its reason arrives on the stream, so a connection closed right after can
    /// only cut off a frame that may be retransmitted while it lasts.
    #[tokio::test]
    async fn a_refusal_stands_in_for_the_frame_expected() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        let refused = refuse(&mut a, "that device was removed and can't rejoin".into()).await;
        assert!(matches!(refused, Error::Handler(_)), "{refused:?}");
        // The frame the peer was waiting for: a refusal instead.
        let error = expect_or_refuse(&mut b, tag::OFFER, 1024)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, Error::Remote(m) if m.contains("can't rejoin")),
            "{error:?}"
        );

        // Entries that were coming: the same.
        let (mut a, mut b) = tokio::io::duplex(1024);
        let _ = refuse(&mut a, "no welcome for you".into()).await;
        let error = read_entry(&mut b, 1024).await.unwrap_err();
        assert!(
            matches!(&error, Error::Remote(m) if m == "no welcome for you"),
            "{error:?}"
        );

        // A frame that isn't the one expected is still a protocol violation.
        let (mut a, mut b) = tokio::io::duplex(1024);
        write(&mut a, tag::JOIN, b"join").await.unwrap();
        assert!(matches!(
            expect_or_refuse(&mut b, tag::OFFER, 1024).await,
            Err(Error::Protocol(_))
        ));

        // And an empty RESULT says nothing, so it never passes for a refusal.
        let (mut a, mut b) = tokio::io::duplex(1024);
        write(&mut a, tag::RESULT, b"").await.unwrap();
        assert!(matches!(
            expect_or_refuse(&mut b, tag::OFFER, 1024).await,
            Err(Error::Protocol(_))
        ));
    }

    /// A handler that fails while its entries are written refuses in their
    /// place: what went already stands, and the peer reads why the rest never
    /// came rather than waiting on a stream that closed silently.
    #[tokio::test]
    async fn a_refusal_stands_in_for_entries_not_yet_written() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        let entries: Vec<Result<Blob, crate::HandlerError>> = vec![
            Ok(b"one".to_vec().into()),
            Err("gone missing".into()),
            Ok(b"three".to_vec().into()),
        ];
        let written = write_entries(&mut a, entries.into_iter());
        let read = async {
            let first = read_entry(&mut b, 1024).await.unwrap();
            (first, read_entry(&mut b, 1024).await)
        };
        let (written, (first, next)) = tokio::join!(written, read);
        assert!(matches!(written, Err(Error::Handler(_))), "{written:?}");
        assert_eq!(first.as_deref().map(Vec::as_slice), Some(&b"one"[..]));
        assert!(
            matches!(&next, Err(Error::Remote(m)) if m == "gone missing"),
            "{next:?}"
        );
    }

    /// Many tiny entries come in batches of at most `BATCH_ENTRIES`, in order.
    #[tokio::test]
    async fn batches_bound_entry_count() {
        let count = 2 * BATCH_ENTRIES + 3;
        let entries: Vec<Blob> = (0..count)
            .map(|i| Zeroizing::new((i as u32).to_be_bytes().to_vec()))
            .collect();
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let write = write_entries(&mut a, entries.iter().cloned().map(Ok));
        let read = async {
            let mut sizes = Vec::new();
            let mut all = Vec::new();
            loop {
                let (mut batch, done) = read_batch(&mut b, 64).await.unwrap();
                sizes.push(batch.len());
                all.append(&mut batch);
                if done {
                    return (sizes, all);
                }
            }
        };
        let (written, (sizes, all)) = tokio::join!(write, read);
        written.unwrap();
        assert_eq!(sizes, vec![BATCH_ENTRIES, BATCH_ENTRIES, 3]);
        assert_eq!(all, entries);
    }

    /// Large entries come in batches of about `BATCH_BYTES`, and one entry larger than
    /// that still gets through on its own.
    #[tokio::test]
    async fn batches_bound_bytes() {
        let max = BATCH_BYTES + 2;
        let entries: Vec<Blob> = [BATCH_BYTES / 2, BATCH_BYTES / 2, BATCH_BYTES + 1, 7]
            .into_iter()
            .map(|len| Zeroizing::new(vec![1; len]))
            .collect();
        let (mut a, mut b) = tokio::io::duplex(1024 * 1024);
        let write = write_entries(&mut a, entries.iter().cloned().map(Ok));
        let read = async {
            let mut sizes = Vec::new();
            loop {
                let (batch, done) = read_batch(&mut b, max).await.unwrap();
                sizes.push(batch.iter().map(|e| e.len()).collect::<Vec<_>>());
                if done {
                    return sizes;
                }
            }
        };
        let (written, sizes) = tokio::join!(write, read);
        written.unwrap();
        assert_eq!(
            sizes,
            vec![
                vec![BATCH_BYTES / 2, BATCH_BYTES / 2],
                vec![BATCH_BYTES + 1],
                vec![7],
            ]
        );
    }
}

#[cfg(all(test, feature = "application"))]
mod boundary_tests {
    use super::*;

    #[tokio::test]
    async fn maximum_core_frame_round_trips_with_its_transport_tag() {
        let body = vec![0x5a; deadbolt_core::MAX_FRAME_LEN];
        let mut wire = Vec::new();
        write(&mut wire, tag::ENTRY, &body).await.unwrap();
        let (kind, received) = read(&mut wire.as_slice(), DEFAULT_MAX_FRAME_LEN)
            .await
            .unwrap();
        assert_eq!(kind, tag::ENTRY);
        assert_eq!(*received, body);
        assert!(matches!(
            read(&mut wire.as_slice(), DEFAULT_MAX_FRAME_LEN - 1).await,
            Err(Error::FrameTooLarge { .. })
        ));
    }
}
