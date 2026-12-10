//! Networking for deadbolt: device-to-device sync and pairing over iroh.
//!
//! Peers are identified by their 32-byte Ed25519 public key ([`PeerId`], the iroh
//! endpoint id). Payloads are opaque bytes; the caller supplies membership
//! ([`Membership`]), the sync logic ([`SyncHandler`]) and the pairing logic ([`Joiner`],
//! [`Inviter`]).
//!
//! # Membership gate
//!
//! Every connection on [`SYNC_ALPN`] is checked against [`Membership::is_member`] before
//! it is dialed (endpoint `before_connect` hook) and again once the TLS handshake has
//! authenticated the remote key, on both the accepting and the dialing side (endpoint
//! `after_handshake` hook). A rejected connection is closed before the application reads
//! or writes a single byte. [`Node::enforce_membership`] immediately closes open sync
//! connections to any peer that [`Membership::is_member`] no longer accepts.
//!
//! The one exception is an introduction ([`Membership::admits_introductions`]): an
//! inbound sync connection from an unknown key may run one session, within its own
//! small budget of connections, time and bytes, in which the handler accepts only the
//! membership frames that admit that key.
//!
//! The caller is responsible for the rest of the membership rules, notably syncing
//! membership with reachable peers on startup before serving data, and ordering
//! membership entries before the data that depends on them.
//!
//! # Refusals
//!
//! A handler that refuses a session or a pairing step (an unknown code, a device
//! that was removed, a bad offer) says why in a `RESULT` frame, in place of the frame
//! the peer is waiting for, and the sender waits for the peer to close before closing
//! itself. A close sent first can abandon the frame (a closed connection retransmits
//! nothing), and a peer that already dropped the connection answers a later packet
//! with a stateless reset, which loses the reason entirely. The reader gets
//! [`Error::Remote`] with the handler's message; a connection the gate itself turned
//! away is [`Error::MembershipRejected`], and one a peer had no room or no pairing for
//! is [`Error::Rejected`] with the [`Refusal`] its close said.

#[cfg(feature = "application")]
pub mod application;

pub mod approve;
mod code;
mod error;
mod frame;
mod node;
mod pair;
mod qr;
mod rendezvous;
pub mod schedule;
mod sync;

pub use code::{CODE_WORDS, PairingCode};
pub use error::{Error, HandlerError, Refusal, Result};
#[cfg(feature = "sim")]
pub use node::Gate as MembershipGate;
pub use node::{
    DEFAULT_MAX_FRAME_LEN, DEFAULT_MAX_INBOUND, DEFAULT_MAX_INBOUND_PER_PEER, Node, NodeConfig,
    PeerAddr, Relays,
};
pub use pair::{
    DEFAULT_FIND_TIMEOUT, DEFAULT_PAIRING_TTL, Inviter, Joiner, PairingContext, PairingListener,
    PairingOptions, PairingOutcome, WelcomeSink,
};
#[cfg(feature = "sim")]
pub use pair::{PairingStream, ProofError, ProvenPairing};
pub use qr::{QrStyle, render_qr};
pub use rendezvous::Rendezvous;
#[cfg(feature = "sim")]
pub use sync::run_sync_session;
pub use sync::{INBOUND_SYNC_TIMEOUT, SyncConnection, SyncHandler, SyncOutcome};

/// ALPN of cross-device approval messages. Gated on active vault membership.
pub const APPROVE_ALPN: &[u8] = b"deadbolt/approve/1";

/// ALPN of the sync protocol. Membership-gated.
pub const SYNC_ALPN: &[u8] = b"deadbolt/sync/1";

/// The one pairing version literal, which every pairing label takes.
macro_rules! pair_version {
    () => {
        "4"
    };
}

/// The pairing protocol version, the one literal every pairing label takes:
/// the ALPN and transcript ([`PAIR_LABEL`]), the keying-material exporter
/// ([`PAIR_EXPORTER_LABEL`]) and the rendezvous salt ([`PAIR_SALT`]).
pub const PAIR_VERSION: &str = pair_version!();

/// `deadbolt/pair/<PAIR_VERSION>`: the pairing ALPN and the transcript's
/// domain separation.
pub const PAIR_LABEL: &str = concat!("deadbolt/pair/", pair_version!());
/// ALPN of the pairing protocol. Only accepted while a pairing code is outstanding.
pub const PAIR_ALPN: &[u8] = PAIR_LABEL.as_bytes();
/// The label of the QUIC keying material the pairing transcript exports.
pub(crate) const PAIR_EXPORTER_LABEL: &[u8] =
    concat!("EXPORTER-deadbolt-pair-v", pair_version!()).as_bytes();
/// The Argon2 salt prefix of a code's rendezvous key, before its bucket.
pub(crate) const PAIR_SALT: &[u8] =
    concat!("deadbolt/pair/", pair_version!(), " rendezvous").as_bytes();

/// A device's Ed25519 public key, which is also its iroh endpoint id.
pub type PeerId = [u8; 32];

/// An entry as sent or received: opaque bytes that may hold secret values, wiped when
/// dropped.
pub type Blob = zeroize::Zeroizing<Vec<u8>>;

/// Pull one encoded frame at a time; the producer never borrows state across I/O.
pub type Outgoing<'a> = Box<dyn Iterator<Item = Result<Blob, HandlerError>> + Send + 'a>;

/// The current member set, as seen by this device.
pub trait Membership: Send + Sync {
    /// Admitted for sync streams (active members plus removed devices allowed to
    /// push concurrent membership repair frames).
    fn is_member(&self, id: &[u8; 32]) -> bool;

    /// Admitted for live cross-device approval streams (`APPROVE_ALPN`): strictly
    /// active members only, never removed sync-repair peers.
    fn can_approve(&self, id: &[u8; 32]) -> bool {
        self.is_member(id)
    }

    /// Whether a sync connection from a key [`Membership::is_member`]
    /// doesn't admit may still present the membership frames that admit it
    /// (a member whose `Add` hasn't reached this device). Such a connection
    /// gets one short session under tight limits and is sent nothing but the
    /// request to introduce itself. Off by default.
    fn admits_introductions(&self) -> bool {
        false
    }
}

impl<F: Fn(&[u8; 32]) -> bool + Send + Sync> Membership for F {
    fn is_member(&self, id: &[u8; 32]) -> bool {
        self(id)
    }
}

/// Lowercase hex of a peer id.
pub fn fmt_id(id: &PeerId) -> String {
    data_encoding::HEXLOWER.encode(id)
}
