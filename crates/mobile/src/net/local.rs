//! In-process pairing over the application frames: the same `Offer` /
//! `JoinBlob` / `Welcome` exchange `deadbolt/pair/3` carries, driven directly
//! on two unlocked sessions. Rust-only; deterministic model-based tests use
//! it so a whole multi-device scenario costs no sockets or rendezvous.

use deadbolt_core::VaultId;
use deadbolt_net::application;
use deadbolt_net::{HandlerError, WelcomeSink};

use super::state::EngineState;
use crate::session::MobileSession;
use crate::types::{MobileError, Result};

fn application_error(error: impl std::fmt::Display) -> MobileError {
    MobileError::InvalidInput {
        message: format!("{error:#}"),
    }
}

impl MobileSession {
    /// Rust-only: admit this (fresh) device into `inviter`'s `vault` over the
    /// real pairing frames, committing the inviter's `Add` and `DeviceCard`
    /// and installing the verified vault here, in process and without I/O.
    pub fn pair_local(&self, inviter: &MobileSession, vault: VaultId) -> Result<VaultId> {
        let (keys, device_name) = {
            let s = self.lock_inner()?;
            (s.engine.keys(), s.engine.meta.device_name.clone())
        };
        let device = keys.device_id();
        let net = *keys.net_public().as_bytes();

        let offer = {
            let mut guard = inviter.state.guard();
            let s = guard.as_mut().ok_or(MobileError::Locked)?;
            let bytes = application::offer(&EngineState(&mut s.engine), vault, &net, None)
                .map_err(application_error)?;
            application::read_offer(&bytes)
                .map_err(application_error)?
                .0
        };
        let inviter_device = offer.inviter().map_err(application_error)?;
        let offered = VaultId::from_hex(&offer.vault).ok_or_else(|| MobileError::InvalidInput {
            message: "the offer names an invalid vault".into(),
        })?;
        let join = application::join_blob(&keys, &device_name, inviter_device, &offered, None)
            .map_err(application_error)?;

        let mut replay = application::WelcomeReplay::default();
        {
            let mut guard = inviter.state.guard();
            let s = guard.as_mut().ok_or(MobileError::Locked)?;
            let mut history = application::welcome(
                &mut EngineState(&mut s.engine),
                offered,
                device,
                &join,
                None,
            )
            .map_err(application_error)?;
            loop {
                let next: Option<deadbolt_net::Blob> = history
                    .next(&EngineState(&mut s.engine), true)
                    .map_err(application_error)?;
                let Some(blob) = next else { break };
                replay
                    .push(blob)
                    .map_err(|error: HandlerError| MobileError::InvalidInput {
                        message: error.to_string(),
                    })?;
            }
        }
        inviter.state.push_changes();

        let welcomed = application::verify_welcome(&keys, inviter_device, offer, replay)
            .map_err(application_error)?;
        let id = welcomed.vault.id();
        let mut guard = self.state.guard();
        let s = guard.as_mut().ok_or(MobileError::Locked)?;
        s.engine
            .add_vault(welcomed.vault)
            .map_err(MobileError::from_anyhow)?;
        s.engine.learn(
            &inviter_device,
            Some(&welcomed.inviter_name),
            welcomed.inviter_addr,
            welcomed.peers,
        );
        s.engine.save_peers().map_err(MobileError::from_anyhow)?;
        drop(guard);
        self.state.refresh_network_membership();
        self.state.push_changes();
        Ok(id)
    }
}
