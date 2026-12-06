//! `mobile-export`: a vault for the iOS app. This device checkpoints the
//! vault, so its newest pack holds everything, then derives that pack's
//! viewer keys (`K_pack`, `K_ix`: never `K_e` or `D_sign`) and seals them
//! to the phone's key with the pack alongside (`deadbolt_viewer::transfer`).
//! Saves the phone queues are sealed to this device's `D_kem`.

use anyhow::{Context, Result, bail};
use data_encoding::BASE64;
use deadbolt_core::v2::EpochId;
use deadbolt_pack::PackHeader;
use deadbolt_viewer::{ViewerKeyBundle, parse_phone_key, phone_key_fingerprint, seal_export};

use super::Daemon;
use crate::protocol::{Command, Reply};

/// How long a phone's keys open its pack: past this it asks for a new
/// export.
pub const EXPORT_DAYS: u64 = 30;

/// The largest pack an export carries, so its base64 fits in one reply
/// line ([`crate::protocol::MAX_LINE`]).
const MAX_PACK: usize = 40 * 1024 * 1024;

impl Daemon {
    pub(super) fn mobile_command(&self, command: Command) -> Result<Reply> {
        let Command::MobileExport { vault, phone_key } = command else {
            bail!("not a mobile command");
        };
        let phone = parse_phone_key(&phone_key).context("reading the phone key")?;
        self.with(|s| {
            let id = s.resolve(vault.as_deref())?;
            s.checkpoint(id).context("checkpointing the vault")?;
            let pack = s
                .store
                .load_pack(id)?
                .context("the vault has no pack after its checkpoint")?;
            if pack.len() > MAX_PACK {
                bail!("the vault's pack is too large for a mobile export");
            }
            let header = PackHeader::decode(&pack).context("reading the pack")?;
            let key = s
                .vault(&id)
                .epoch_key(&EpochId::from_bytes(header.epoch))
                .context("no key for the pack's epoch")?
                .clone();
            let kem = s.author().keys().kem_public();
            let expires_unix = super::session::now().saturating_add(EXPORT_DAYS * 24 * 60 * 60);
            let bundle = ViewerKeyBundle::derive_for_pack(&key, &header, &kem, expires_unix);
            let export = seal_export(&bundle, &phone, &pack)?;
            Ok(Reply::MobileExport {
                vault: s.vault_info(&id),
                export: BASE64.encode(&export),
                generation: header.generation,
                expires_unix,
                fingerprint: phone_key_fingerprint(&phone),
            })
        })
    }
}
