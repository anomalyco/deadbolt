//! The browser extension as a Deadbolt device (`deadbolt-ext-core`).
//!
//! The extension holds its own copy of the vault, unlocks with its own
//! passphrase, and replicates with the user's other devices over iroh, as the
//! phone and the desktop do: no `deadbolt` program is needed. This crate is
//! that device, built to WebAssembly and run in the extension's vault worker
//! (`extension/src/vault-worker.ts`):
//!
//! - [`files`]: the store's files in memory, written through to IndexedDB in
//!   whole batches, and acknowledged only once durable.
//! - [`store`]: the sealed store, `deadbolt-mobile`'s layout over those files:
//!   an Argon2id passphrase slot unwraps the device root.
//! - [`session`]: the unlocked device, `deadbolt-engine` over the store.
//! - [`net`] and [`pair`]: sync and four-word pairing (`deadbolt/pair/4`),
//!   through relays only, wire-compatible with the daemon and the phone.
//! - [`browser`]: the extension's requests for pages (`deadbolt_proto::browser`).
//! - [`device`]: first run, unlock and lock, and the extension's own pages'
//!   requests (items, devices, Add device).
//!
//! It builds natively too, where its tests run two devices in one process.

pub mod browser;
pub mod device;
pub mod files;
mod kdf;
pub mod net;
pub mod pair;
pub mod session;
pub mod store;

#[cfg(all(target_family = "wasm", target_os = "unknown"))]
mod wasm;

#[cfg(test)]
mod tests;

use std::sync::Arc;

pub use device::Device;
pub use kdf::KdfParams;
use serde::Serialize;

/// What the device tells the extension on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Event {
    Locked,
    Unlocked,
    /// Items or vaults changed: refetch what's shown.
    Items,
    /// A vault's devices changed.
    Devices,
}

/// Where the device's events go.
pub type Events = Arc<dyn Fn(Event) + Send + Sync>;

/// The iroh node a transport key runs: n0's relays and address lookup in a
/// browser, a local-only node in tests.
pub type NetConfig = Arc<dyn Fn([u8; 32]) -> deadbolt_net::NodeConfig + Send + Sync>;
