//! The reply a command expects. A daemon of another build may answer
//! something else, or something this build doesn't know: that is a bug or a
//! version skew, never a value to act on, so it fails as "unexpected reply".

use anyhow::{Result, bail};

use crate::protocol::{
    ActivityEntry, Code, CreatedVault, DeviceInfo, FillStatus, HealthReport, ImportReport,
    ItemInfo, PeerSync, RemoteInfo, RemoteReport, Reply, ResolvedSecret, Secret, SendInfo,
    SenderInfo, TagCount, VaultInfo, VaultState,
};

/// What a reply's fields come to: nothing, one, or a tuple.
macro_rules! value {
    () => {
        ()
    };
    ($one:ident) => {
        $one
    };
    ($($field:ident),+) => {
        ($($field),+)
    };
}

/// One method per reply a command expects, all failing the same way.
///
/// Each entry is the method, the reply it takes (`Variant { its fields }`),
/// what it returns, and the fields that make it up (fewer than the variant's
/// when some, such as an SSH key's comment, go unused).
macro_rules! replies {
    ($(
        $(#[doc = $doc:literal])*
        $method:ident: $variant:ident { $($field:ident),+ , .. } => $ret:ty [$($value:ident),*];
    )+) => {
        /// Unwraps the reply a command should get.
        pub(crate) trait ReplyExt {
            $( $(#[doc = $doc])* fn $method(self) -> Result<$ret>; )+
        }

        impl ReplyExt for Reply {
            $(
                fn $method(self) -> Result<$ret> {
                    let Reply::$variant { $($field),+ , .. } = self else {
                        bail!("unexpected reply");
                    };
                    Ok(value!($($value),*))
                }
            )+
        }
    };
}

/// `lock`, `touchid`: the reply is `Done`.
pub(crate) fn done(reply: Reply) -> Result<()> {
    let Reply::Done = reply else {
        bail!("unexpected reply");
    };
    Ok(())
}

replies! {
    /// A vault: `vault-rename`, `vault-default`, `approve`…
    vault: Vault { vault, .. } => VaultInfo [vault];
    /// The new vault and its recovery kit.
    vault_created: VaultCreated { vault, recovery_kit, .. } => (VaultInfo, Secret) [vault, recovery_kit];
    /// Every vault this device holds.
    vaults: Vaults { vaults, .. } => Vec<VaultInfo> [vaults];
    /// Each vault's state.
    vault_states: VaultStates { vaults, .. } => Vec<VaultState> [vaults];
    /// The vault and its new recovery kit.
    recovery_rotated: RecoveryRotated { vault, recovery_kit, .. } => (VaultInfo, Secret) [vault, recovery_kit];
    /// A vault's remote, if it has one.
    remote: Remote { remote, .. } => Option<RemoteInfo> [remote];
    /// What a remote sync did.
    remote_synced: RemoteSynced { report, .. } => RemoteReport [report];
    /// A device added to or removed from a vault.
    device: Device { vault, device, .. } => (VaultInfo, DeviceInfo) [vault, device];
    /// One or more vaults paired with an iPhone via `qr-pair`.
    qr_paired: QrPaired { device, vaults, .. } => (DeviceInfo, Vec<VaultInfo>) [device, vaults];
    /// The devices in a vault.
    devices: Devices { devices, .. } => Vec<DeviceInfo> [devices];
    /// What syncing with each peer did.
    sync: Sync { peers, .. } => Vec<PeerSync> [peers];
    /// One item.
    item: Item { item, .. } => ItemInfo [item];
    /// The items a listing matched.
    items: Items { items, .. } => Vec<ItemInfo> [items];
    /// The tags in use, with their counts.
    tags: Tags { tags, .. } => Vec<TagCount> [tags];
    /// What an import did (or would do), and the vaults it created.
    import: Import { report, created, .. } => (ImportReport, Vec<CreatedVault>) [report, created];
    /// An item's current one-time code.
    code: Code { code, .. } => Code [code];
    /// A generated password.
    password: Password { password, .. } => Secret [password];
    /// A password health report.
    health: Health { report, .. } => HealthReport [report];
    /// One Send.
    send: Send { send, .. } => SendInfo [send];
    /// A new Send and where receivers reach it.
    send_created: SendCreated { send, sender, .. } => (SendInfo, SenderInfo) [send, sender];
    /// The Sends this device has.
    sends: Sends { sends, .. } => Vec<SendInfo> [sends];
    /// The values of the references `resolve` asked for.
    secrets: Secrets { secrets, .. } => Vec<ResolvedSecret> [secrets];
    /// What callers asked for, newest first.
    activity: Activity { entries, .. } => Vec<ActivityEntry> [entries];
    /// A generated SSH key: its private key, public key and fingerprint.
    ssh_generated: SshGenerated { private_key, public_key, fingerprint, .. } => (Secret, String, String) [private_key, public_key, fingerprint];
    /// The id that ends a run's registration.
    run_tainted: RunTainted { run, .. } => Secret [run];
    /// Secrets approved by `deadbolt ask` for the local broker.
    asked: Asked { secrets, auto_approved, .. } => (Vec<ResolvedSecret>, bool) [secrets, auto_approved];
    /// Where an agent's browser sign-in stands.
    browser_fill: BrowserFill { status, .. } => FillStatus [status];
}
