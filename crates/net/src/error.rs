use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError, VarInt};

/// Error returned by caller-supplied handlers ([`crate::SyncHandler`], [`crate::Joiner`],
/// [`crate::Inviter`]).
pub type HandlerError = Box<dyn std::error::Error + Send + Sync + 'static>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("failed to bind endpoint: {0}")]
    Bind(String),
    #[error("peer {} is not a member", crate::fmt_id(.0))]
    NotAMember(crate::PeerId),
    /// The peer is there and turned this connection away; see [`Refusal`] for why.
    #[error("connection rejected by peer: {0}")]
    Rejected(Refusal),
    /// The remote membership gate refused this device.
    #[error("membership rejected by peer: {0}")]
    MembershipRejected(String),
    #[error("failed to connect: {0}")]
    Connect(String),
    #[error("connection closed: {0}")]
    Closed(String),
    /// The peer's connection was reset: a `QUIC` stateless reset, which arrives
    /// when the peer has no state left for it. It carries no reason at all, so a
    /// dial that ends this way was never told why (the daemon's sync asks again).
    #[error("connection reset by peer")]
    Reset,
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol violation: {0}")]
    Protocol(String),
    #[error("frame of {len} bytes exceeds limit of {max} bytes")]
    FrameTooLarge { len: usize, max: usize },
    #[error("handler error: {0}")]
    Handler(HandlerError),
    #[error("peer reported an error: {0}")]
    Remote(String),
    #[error("invalid pairing code: {0}")]
    InvalidCode(String),
    #[error("invalid relay url: {0}")]
    InvalidRelayUrl(String),
    #[error("cannot render qr code: {0}")]
    Qr(String),
    #[error("rendezvous: {0}")]
    Rendezvous(String),
    #[error("the pairing code expired")]
    PairingExpired,
    /// The PAKE's confirmation failed: the other side doesn't hold this code.
    #[error("a wrong pairing code was tried")]
    PairingCodeMismatch,
    /// The code was already used, or a wrong code was tried with it.
    #[error("the pairing code was already used")]
    PairingCodeUsed,
    /// No device is waiting for the code: never was, expired or stopped.
    #[error("no device is waiting for that pairing code")]
    PairingNotFound,
    /// The code was made on this device.
    #[error("that pairing code is from this device")]
    OwnCode,
    #[error("pairing was cancelled")]
    PairingCancelled,
    #[error("timed out")]
    Timeout,
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// QUIC application close codes used by deadbolt.
pub(crate) mod close {
    use super::VarInt;

    pub const DONE: VarInt = VarInt::from_u32(0);
    pub const NOT_MEMBER: VarInt = VarInt::from_u32(1);
    pub const PAIRING_UNAVAILABLE: VarInt = VarInt::from_u32(3);
    pub const PAIRING_PROOF_FAILED: VarInt = VarInt::from_u32(4);
    pub const ABORTED: VarInt = VarInt::from_u32(6);
    pub const PROTOCOL: VarInt = VarInt::from_u32(7);
    pub const PAIRING_USED: VarInt = VarInt::from_u32(8);
    /// The peer already has as many inbound connections open as it may.
    pub const BUSY: VarInt = VarInt::from_u32(9);
}

/// Why a peer turned a connection away before running anything on it: it is there and
/// may take a later dial. Sent as a QUIC application close, and read back from one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The peer has as many inbound sync connections open as it may, or its QUIC stack
    /// refused the handshake.
    Busy,
    /// The peer has no pairing open: none was started, or it expired or stopped.
    NotPairing,
    /// The peer is pairing, with every proof slot taken.
    PairingBusy,
    /// The peer's pairing code expired while this dialer was proving it.
    PairingExpired,
}

impl Refusal {
    /// The close that says this refusal: its code, and the reason bytes sent with it.
    pub(crate) const fn close(self) -> (VarInt, &'static [u8]) {
        (self.code(), self.reason().as_bytes())
    }

    const fn code(self) -> VarInt {
        match self {
            Self::Busy => close::BUSY,
            Self::NotPairing | Self::PairingBusy | Self::PairingExpired => {
                close::PAIRING_UNAVAILABLE
            }
        }
    }

    /// The reason sent with the close. The three pairing refusals share one code, so
    /// these words are what tells them apart on the wire: changing one is a protocol
    /// change.
    const fn reason(self) -> &'static str {
        match self {
            Self::Busy => "too many connections",
            Self::NotPairing => "not pairing",
            Self::PairingBusy => "busy",
            Self::PairingExpired => "expired",
        }
    }

    /// The refusal a peer's close says, if it is one. A pairing refusal with a reason this
    /// build doesn't know reads as the code's own meaning, [`Refusal::NotPairing`].
    fn from_close(code: VarInt, reason: &[u8]) -> Option<Self> {
        if code == close::BUSY {
            return Some(Self::Busy);
        }
        (code == close::PAIRING_UNAVAILABLE).then(|| {
            [Self::PairingBusy, Self::PairingExpired]
                .into_iter()
                .find(|refusal| refusal.reason().as_bytes() == reason)
                .unwrap_or(Self::NotPairing)
        })
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())
    }
}

/// Closes `conn` with `refusal`, which the peer reads as [`Error::Rejected`].
pub(crate) fn refuse(conn: &Connection, refusal: Refusal) {
    let (code, reason) = refusal.close();
    conn.close(code, reason);
}

/// How long a refusal's sender waits for the peer to read it and close: long
/// enough for a slow reader, short enough that a gone peer costs seconds.
const LINGER: Duration = Duration::from_secs(5);

/// Waits for the peer to close after it read a `RESULT`: a closed connection
/// retransmits nothing, so closing first can abandon the frame that says why,
/// and a peer that already dropped this connection answers a later packet with a
/// stateless reset, which loses it entirely. Ends on the peer's own close or at
/// [`LINGER`].
pub(crate) async fn linger(conn: &Connection) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort settling ends on either peer close or its deadline"
    )]
    let _ = n0_future::time::timeout(LINGER, conn.closed()).await;
}

/// Closes the connection for a failure found on this side, with the code and reason that
/// say it, and maps an I/O failure to the connection's own close reason. Sync and pairing
/// both end a failed session here.
pub(crate) async fn close_with(conn: &Connection, err: Error) -> Error {
    match &err {
        Error::Handler(e) => {
            // This side's refusal went out as RESULT (see `frame::refuse`): let the peer
            // read it and close first, so this close can't abandon the reason.
            linger(conn).await;
            conn.close(close::ABORTED, truncate(&e.to_string()));
        }
        // The peer's own refusal, which the other side read here: passing it
        // on says the same reason rather than closing silently.
        Error::Remote(m) => conn.close(close::ABORTED, truncate(m)),
        Error::Protocol(m) => conn.close(close::PROTOCOL, truncate(m)),
        Error::FrameTooLarge { .. } => conn.close(close::PROTOCOL, b"frame too large"),
        Error::PairingCodeMismatch => conn.close(close::PAIRING_PROOF_FAILED, b"wrong code"),
        Error::PairingCodeUsed => conn.close(close::PAIRING_USED, PAIRING_USED_REASON),
        Error::Io(_) | Error::Closed(_) => return settle(conn, err).await,
        _ => {}
    }
    err
}

/// The reason sent with [`close::PAIRING_USED`].
pub(crate) const PAIRING_USED_REASON: &[u8] = b"code already used";

fn truncate(s: &str) -> &[u8] {
    let b = s.as_bytes();
    &b[..b.len().min(256)]
}
/// Like [`from_conn`], but for I/O failures on a still-open connection waits briefly for
/// the close reason: a peer that aborts may finish its stream just before its
/// `CONNECTION_CLOSE` arrives.
pub(crate) async fn settle(conn: &Connection, err: Error) -> Error {
    if matches!(err, Error::Io(_) | Error::Closed(_)) && conn.close_reason().is_none() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort settling ends on either peer close or its deadline"
        )]
        let _ = n0_future::time::timeout(Duration::from_millis(500), conn.closed()).await;
    }
    from_conn(conn, err)
}

/// The error a close says, when it says anything: a peer's application code
/// (`NOT_MEMBER`, `ABORTED`, a protocol refusal), the local side's own
/// close, or a stateless reset that carries no reason at all. `None` for a
/// transport close, whose fallback the caller knows better.
///
/// Used where a dial ends with the peer's close rather than a failed
/// handshake (`Node::connect`): a member that turned this device away said
/// why, and that's the reason to report, not a bare dial failure.
pub(crate) fn from_close(err: &ConnectionError) -> Option<Error> {
    match err {
        ConnectionError::ApplicationClosed(ac) => {
            if let Some(refusal) = Refusal::from_close(ac.error_code, &ac.reason) {
                return Some(Error::Rejected(refusal));
            }
            let reason = String::from_utf8_lossy(&ac.reason).into_owned();
            Some(match ac.error_code {
                c if c == close::NOT_MEMBER => Error::MembershipRejected(reason),
                c if c == close::PAIRING_PROOF_FAILED => Error::PairingCodeMismatch,
                c if c == close::PAIRING_USED => Error::PairingCodeUsed,
                c if c == close::ABORTED => Error::Remote(reason),
                c if c == close::PROTOCOL => Error::Protocol(format!("peer: {reason}")),
                _ => Error::Closed(format!("closed by peer: {reason}")),
            })
        }
        ConnectionError::LocallyClosed => Some(Error::Closed("closed locally".into())),
        // No application code came with it, and none ever will: the peer had
        // already dropped the connection (see `Error::Reset`).
        ConnectionError::Reset => Some(Error::Reset),
        _ => None,
    }
}

/// Turns an I/O-level failure into a more specific error if the connection was closed
/// with a known reason.
pub(crate) fn from_conn(conn: &Connection, fallback: Error) -> Error {
    match conn.close_reason() {
        Some(err) => from_close(&err).unwrap_or_else(|| Error::Closed(err.to_string())),
        None => fallback,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Refusal; 4] = [
        Refusal::Busy,
        Refusal::NotPairing,
        Refusal::PairingBusy,
        Refusal::PairingExpired,
    ];

    /// The codes and reasons are the wire: peers on other builds match on them.
    #[test]
    fn a_refusal_closes_with_the_same_bytes_as_ever() {
        let wire: Vec<(u64, &[u8])> = ALL
            .iter()
            .map(|refusal| {
                let (code, reason) = refusal.close();
                (code.into_inner(), reason)
            })
            .collect();
        assert_eq!(
            wire,
            [
                (9, &b"too many connections"[..]),
                (3, b"not pairing"),
                (3, b"busy"),
                (3, b"expired"),
            ]
        );
    }

    #[test]
    fn a_refusal_reads_back_from_its_own_close() {
        for refusal in ALL {
            let (code, reason) = refusal.close();
            assert_eq!(Refusal::from_close(code, reason), Some(refusal));
            assert_eq!(
                Error::Rejected(refusal).to_string(),
                format!(
                    "connection rejected by peer: {}",
                    String::from_utf8_lossy(reason)
                )
            );
        }
        // The code decides; the reason only tells the pairing refusals apart.
        assert_eq!(Refusal::from_close(close::BUSY, b""), Some(Refusal::Busy));
        assert_eq!(
            Refusal::from_close(close::PAIRING_UNAVAILABLE, b"bye"),
            Some(Refusal::NotPairing)
        );
        for code in [close::DONE, close::NOT_MEMBER, close::PAIRING_USED] {
            assert_eq!(Refusal::from_close(code, b"busy"), None);
        }
    }
}
