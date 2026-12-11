//! The QR half of `device-add`: a `dbjoin1:` invite a phone scans to join
//! (`crates/mobile`) as a normal v2 member (`Add(device)`), never invoking
//! destructive `recover`. Scanning it is the phone's whole consent and this
//! device's admission, as typing the text code is.

mod lan;
#[cfg(test)]
#[cfg(unix)]
mod tests;

use self::lan::{LanPairServer, detect_lan_ip, spawn_lan_server_with_invite};

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use deadbolt_core::VaultId;
use deadbolt_engine::fail;
use deadbolt_mobile::pair::{
    INVITE_TTL_SECS, INVITE_VERSION, MAX_PAIR_VAULTS, PairJoin, PairOffer, PairTransport,
    PairWelcome, QrInvite, VaultOffer, VaultWelcome, cleanup_invite, fetch_join, publish_offer,
    publish_welcome,
};
use deadbolt_mobile::remote::is_allowed_lan_ip;
use deadbolt_mobile::{MobileError, MobileRemoteConfig};
use deadbolt_proto::daemon::{
    DeviceInfo, ErrorCode, Event, QrPairMode, QrReadyEvent, RemoteInput, Secret, VaultInfo,
};
use deadbolt_remote::ObjStore;
use tokio::sync::watch;
use tracing::info;

use crate::config::now;
use crate::daemon::remote::{self, Remote};
use crate::daemon::{Conversation, Daemon, short_id};

const MAX_QR_REMOTE_URI_LEN: usize = 1600;
const REMOTE_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

fn parse_local_addr(addr_str: &str) -> Result<SocketAddr> {
    let addr: SocketAddr = addr_str.parse().with_context(|| {
        format!("invalid --local address {addr_str:?} (expected IP:PORT, e.g. 127.0.0.1:0)")
    })?;
    if !addr.ip().is_unspecified() && !is_allowed_lan_ip(addr.ip()) {
        bail!("--local address must be loopback or RFC 1918 / ULA private LAN IP");
    }
    Ok(addr)
}

enum ActiveTransport {
    Lan(LanPairServer),
    Remote(Box<Remote>),
}

impl ActiveTransport {
    async fn spawn_auto_lan(
        primary_vault: VaultId,
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<(Self, QrInvite)> {
        let lan_ip = detect_lan_ip()?;
        let (srv, inv) = spawn_lan_server_with_invite(
            SocketAddr::new(lan_ip, 0),
            Some(lan_ip),
            primary_vault,
            now_unix,
            ttl_secs,
        )
        .await?;
        Ok((Self::Lan(srv), inv))
    }

    async fn publish_offer(
        &self,
        invite: &QrInvite,
        offer: &PairOffer,
    ) -> std::result::Result<(), MobileError> {
        match self {
            Self::Lan(srv) => publish_offer(&srv.state.store, invite, offer).await,
            Self::Remote(rem) => publish_offer(&**rem, invite, offer).await,
        }
    }

    async fn publish_welcome(
        &self,
        invite: &QrInvite,
        welcome: &PairWelcome,
    ) -> std::result::Result<(), MobileError> {
        match self {
            Self::Lan(srv) => publish_welcome(&srv.state.store, invite, welcome).await,
            Self::Remote(rem) => publish_welcome(&**rem, invite, welcome).await,
        }
    }
}

struct OfferedVaultEntry {
    id: VaultId,
    name: String,
    offer: VaultOffer,
    saved_remote: Option<remote::Saved>,
    mobile_remote: Option<MobileRemoteConfig>,
}

fn shared_remote_for(
    selected: &[OfferedVaultEntry],
) -> Option<(&remote::Saved, &MobileRemoteConfig)> {
    if !selected.is_empty()
        && selected.iter().all(|v| v.mobile_remote.is_some())
        && selected
            .windows(2)
            .all(|w| w[0].mobile_remote == w[1].mobile_remote)
    {
        selected[0]
            .saved_remote
            .as_ref()
            .zip(selected[0].mobile_remote.as_ref())
    } else {
        None
    }
}

fn listen_hint_for(transport: &PairTransport) -> String {
    match transport {
        PairTransport::LanHttp { url } => {
            if let Ok(parsed) = url::Url::parse(url)
                && let Some(host) = parsed.host_str()
                && let Some(port) = parsed.port()
            {
                let loopback = parsed.host().is_some_and(|h| match h {
                    url::Host::Ipv4(v4) => v4.is_loopback(),
                    url::Host::Ipv6(v6) => v6.is_loopback(),
                    url::Host::Domain(_) => false,
                });
                if loopback {
                    return format!("Localhost · {host}:{port}");
                }
                return format!("Same Wi-Fi · {host}:{port}");
            }
            "Same Wi-Fi".into()
        }
        PairTransport::Remote { config } => match config {
            MobileRemoteConfig::S3 {
                endpoint, bucket, ..
            } => match url::Url::parse(endpoint)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
            {
                Some(host) => format!("Remote · {bucket} ({host})"),
                None => format!("Remote · {bucket}"),
            },
            MobileRemoteConfig::Webdav { url, .. } => match url::Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
            {
                Some(host) => format!("Remote · {host}"),
                None => "Remote".into(),
            },
        },
    }
}

fn locked_err() -> anyhow::Error {
    fail(ErrorCode::Locked, "locked: run `deadbolt unlock`")
}

fn to_mobile_remote(input: &RemoteInput) -> MobileRemoteConfig {
    match input {
        RemoteInput::S3 {
            endpoint,
            bucket,
            region,
            prefix,
            path_style,
            access_key_id,
            secret_access_key,
            session_token,
        } => MobileRemoteConfig::S3 {
            endpoint: endpoint.clone(),
            bucket: bucket.clone(),
            region: region.clone(),
            prefix: prefix.clone(),
            path_style: *path_style,
            access_key_id: access_key_id.expose().to_owned(),
            secret_access_key: secret_access_key.expose().to_owned(),
            session_token: session_token.as_ref().map(|t| t.expose().to_owned()),
        },
        RemoteInput::Webdav {
            url,
            username,
            password,
        } => MobileRemoteConfig::Webdav {
            url: url.clone(),
            username: username.clone(),
            password: password.as_ref().map(|p| p.expose().to_owned()),
        },
    }
}

/// Shows a QR invite (`qr-ready`) to `vault_args` (or `all` of them) and
/// admits the phone that scans it into the vaults it picks. The caller holds
/// the pairing lock and waited for readiness.
pub async fn qr_admit(
    daemon: &Arc<Daemon>,
    conv: &Conversation,
    vault_args: Vec<String>,
    all: bool,
    mode: QrPairMode,
) -> Result<(DeviceInfo, Vec<VaultInfo>)> {
    let local_addr = match &mode {
        QrPairMode::Local { addr } => Some(parse_local_addr(addr)?),
        QrPairMode::Auto | QrPairMode::Lan => None,
    };

    let mut interrupts = daemon.interrupts.subscribe();
    let started = Instant::now();
    let now_unix = now();
    let ttl_secs = crate::config::test_env("DEADBOLT_TEST_QR_TTL_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(INVITE_TTL_SECS)
        .max(1);
    let deadline = started + Duration::from_secs(ttl_secs);

    let (selected, inviter_id, inviter_name, total_member_vaults) = daemon.with_data(|s| {
        let infos = s.vault_infos();
        let total_member_vaults = infos
            .iter()
            .filter(|v| v.member && v.error.is_none())
            .count();

        let ids: Vec<VaultId> = if all {
            if !vault_args.is_empty() {
                bail!("--all and explicit vaults cannot be combined");
            }
            let mut active: Vec<VaultInfo> = infos
                .into_iter()
                .filter(|v| v.member && v.error.is_none())
                .collect();
            active.sort_by(|a, b| (!a.default, &a.name, &a.id).cmp(&(!b.default, &b.name, &b.id)));
            let mut eligible = Vec::new();
            for info in active {
                let vid = s.resolve(Some(&info.id))?;
                if s.vault(&vid).parked().is_empty() {
                    eligible.push(vid);
                }
            }
            if eligible.is_empty() {
                bail!("this device holds no active unparked vaults to pair");
            }
            eligible
        } else if vault_args.is_empty() {
            vec![s.resolve(None)?]
        } else {
            let mut seen = HashSet::with_capacity(vault_args.len());
            let mut resolved = Vec::with_capacity(vault_args.len());
            for raw in &vault_args {
                let vid = s.resolve(Some(raw))?;
                if !seen.insert(vid) {
                    bail!(
                        "duplicate vault {} in pairing selection",
                        s.vault(&vid).name()
                    );
                }
                resolved.push(vid);
            }
            resolved
        };

        if ids.is_empty() || ids.len() > MAX_PAIR_VAULTS {
            bail!(
                "QR pairing supports 1..={MAX_PAIR_VAULTS} vaults at once (selected {})",
                ids.len()
            );
        }

        let mut entries = Vec::with_capacity(ids.len());
        for vid in ids {
            let held = s.vault(&vid);
            if !held.is_member(&s.id) {
                bail!("this device is no longer a member of {}", held.name());
            }
            if !held.parked().is_empty() {
                bail!(
                    "vault {} is parked; resolve the membership conflict before adding a device",
                    held.name()
                );
            }
            let saved_remote = remote::load(s, &vid)?;
            let mobile_remote = saved_remote.as_ref().map(|sv| to_mobile_remote(&sv.remote));
            let offer = VaultOffer::from_vault(held, mobile_remote.is_some());
            entries.push(OfferedVaultEntry {
                id: vid,
                name: held.name().to_owned(),
                offer,
                saved_remote,
                mobile_remote,
            });
        }

        Ok((
            entries,
            s.id,
            s.meta.device_name.clone(),
            total_member_vaults,
        ))
    })?;

    let primary_vault = selected[0].id;
    let shared_remote = shared_remote_for(&selected);

    let (transport, invite) = match (&mode, local_addr, shared_remote) {
        (QrPairMode::Auto, None, Some((sv, m_cfg))) => {
            let candidate = QrInvite::generate(
                primary_vault,
                PairTransport::Remote {
                    config: m_cfg.clone(),
                },
                now_unix,
                ttl_secs,
            )
            .map_err(|e| anyhow!(e.to_string()))?;
            let encoded = candidate.encode().map_err(|e| anyhow!(e.to_string()))?;
            if encoded.len() <= MAX_QR_REMOTE_URI_LEN {
                (
                    ActiveTransport::Remote(Box::new(Remote::open(&sv.remote)?)),
                    candidate,
                )
            } else {
                ActiveTransport::spawn_auto_lan(primary_vault, now_unix, ttl_secs).await?
            }
        }
        (QrPairMode::Local { .. }, Some(addr), _) => {
            let (srv, inv) =
                spawn_lan_server_with_invite(addr, None, primary_vault, now_unix, ttl_secs).await?;
            (ActiveTransport::Lan(srv), inv)
        }
        (QrPairMode::Lan | QrPairMode::Auto | QrPairMode::Local { .. }, _, _) => {
            ActiveTransport::spawn_auto_lan(primary_vault, now_unix, ttl_secs).await?
        }
    };

    let offer = PairOffer {
        v: INVITE_VERSION,
        inviter: inviter_id.to_string(),
        inviter_name,
        issued_unix: now_unix,
        expires_unix: invite.expires_unix,
        vaults: selected.iter().map(|e| e.offer.clone()).collect(),
    };

    let mut offer_already_existed = false;
    let exchange_res: Result<(DeviceInfo, Vec<VaultInfo>)> = async {
        let offer_rem = deadline.saturating_duration_since(Instant::now());
        if offer_rem.is_zero() {
            bail!("the pairing QR code expired before offer could be published");
        }
        let pub_res: std::result::Result<(), MobileError> = tokio::select! {
            res = tokio::time::timeout(offer_rem, transport.publish_offer(&invite, &offer)) => {
                res.map_err(|_| anyhow!("timed out publishing pairing offer"))?
            }
            _ = conv.closed() => bail!("cancelled"),
            _ = interrupts.changed() => return Err(locked_err()),
        };
        match pub_res {
            Ok(()) => {}
            Err(err @ MobileError::Conflict { .. }) => {
                offer_already_existed = true;
                bail!("{err}");
            }
            Err(err) => bail!("{err}"),
        }

        run_inviter_exchange(
            daemon,
            conv,
            &mut interrupts,
            &transport,
            &invite,
            &selected,
            inviter_id,
            total_member_vaults,
            started,
            now_unix,
            deadline,
        )
        .await
    }
    .await;

    match transport {
        ActiveTransport::Lan(mut srv) => srv.shutdown().await,
        ActiveTransport::Remote(rem) => match &exchange_res {
            Ok(_) => {
                let invite_bg = invite.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    drop(
                        tokio::time::timeout(
                            REMOTE_CLEANUP_TIMEOUT,
                            cleanup_invite(&*rem, &invite_bg),
                        )
                        .await,
                    );
                });
            }
            Err(_) if !offer_already_existed => {
                drop(
                    tokio::time::timeout(REMOTE_CLEANUP_TIMEOUT, cleanup_invite(&*rem, &invite))
                        .await,
                );
            }
            Err(_) => {}
        },
    }

    exchange_res
}

#[expect(
    clippy::too_many_arguments,
    reason = "inviter exchange state carried under daemon_qr_pair's pre-PUT cleanup wrapper"
)]
async fn run_inviter_exchange(
    daemon: &Arc<Daemon>,
    conv: &Conversation,
    interrupts: &mut watch::Receiver<u64>,
    transport: &ActiveTransport,
    invite: &QrInvite,
    offered: &[OfferedVaultEntry],
    inviter_id: deadbolt_core::DeviceId,
    total_member_vaults: usize,
    started: Instant,
    base_now_unix: u64,
    deadline: Instant,
) -> Result<(DeviceInfo, Vec<VaultInfo>)> {
    let live_now = || {
        base_now_unix
            .saturating_add(started.elapsed().as_secs())
            .max(now())
    };

    let qr_uri = invite.encode().map_err(|e| anyhow!(e.to_string()))?;
    let ev_rem = deadline.saturating_duration_since(Instant::now());
    if ev_rem.is_zero() || live_now() >= invite.expires_unix {
        bail!("the pairing QR code expired before it could be displayed");
    }
    tokio::select! {
        res = tokio::time::timeout(
            ev_rem,
            conv.event(Event::QrReady(Box::new(QrReadyEvent {
                uri: Secret::from(qr_uri),
                fingerprint: invite.fingerprint(),
                transport_label: invite.transport.label().to_owned(),
                listen_hint: listen_hint_for(&invite.transport),
                vaults: offered.iter().map(|v| v.name.clone()).collect(),
                total_member_vaults,
                expires_unix: invite.expires_unix,
            }))),
        ) => {
            res.map_err(|_| anyhow!("the pairing QR code expired while sending code to client"))??;
        }
        _ = conv.closed() => bail!("cancelled"),
        _ = interrupts.changed() => return Err(locked_err()),
    }

    let join = wait_for_join(transport, invite, conv, interrupts, &live_now, deadline).await?;

    if let ActiveTransport::Remote(rem) = transport {
        for p in [invite.offer_path(), invite.join_path()] {
            drop(tokio::time::timeout(REMOTE_CLEANUP_TIMEOUT, rem.delete(&p)).await);
        }
    }

    let parsed = join
        .parse()
        .map_err(|err| anyhow!("invalid join response (invite burned): {err}"))?;

    let offered_by_id: HashMap<VaultId, &OfferedVaultEntry> =
        offered.iter().map(|e| (e.id, e)).collect();
    let mut chosen_vault_names = Vec::with_capacity(parsed.vault_consents.len());
    for (vid, consent) in &parsed.vault_consents {
        let Some(entry) = offered_by_id.get(vid) else {
            bail!("join requested an unoffered vault (invite burned)");
        };
        if !consent.verify(vid, &inviter_id, &parsed.device_id, &parsed.kem_pub) {
            bail!("join consent signature failed verification (invite burned)");
        }
        chosen_vault_names.push(entry.name.clone());
    }

    if Instant::now() >= deadline || live_now() >= invite.expires_unix {
        bail!("the pairing QR code expired before admission could commit");
    }

    let joiner_id = parsed.device_id;
    let joiner_label = parsed.device_name;
    let joiner_kem = parsed.kem_pub;
    let joiner_net = parsed.net_pub;
    let consents = parsed.vault_consents;

    let (welcome, added_device, paired_vault_infos, sync_vaults) = daemon.with_data(|s| {
        if Instant::now() >= deadline || live_now() >= invite.expires_unix {
            bail!("the pairing QR code expired before admission could commit");
        }
        // Pre-validate every confirmed vault BEFORE mutating any vault!
        for (vid, _) in &consents {
            let held = s.held_vault(vid)?;
            if !held.is_member(&s.id) {
                bail!("this device is no longer a member of {}", held.name());
            }
            if !held.parked().is_empty() {
                bail!("vault {} is parked; cannot add device", held.name());
            }
            if held.was_removed(&joiner_id) {
                bail!(
                    "that device was removed from {} and cannot rejoin it",
                    held.name()
                );
            }
        }

        for &(vid, consent) in &consents {
            let held = s.held_vault(&vid)?;
            let need_add = !held.is_member(&joiner_id);
            let need_card = held.device_label(&joiner_id).is_none();
            if need_add || need_card {
                s.update(vid, |v, author| {
                    if need_add {
                        v.add(author, joiner_id, joiner_kem, consent)?;
                    }
                    if need_card {
                        v.card(author, joiner_id, joiner_net, &joiner_label)?;
                    }
                    Ok(())
                })?;
            }
        }

        s.learn(&joiner_id, Some(&joiner_label), None, Default::default());
        if let Err(error) = s.save_peers() {
            tracing::warn!(%error, "saving learned peer failed");
        }
        daemon.refresh(s);

        let mut vault_welcomes = Vec::with_capacity(consents.len());
        let mut vault_infos = Vec::with_capacity(consents.len());
        let mut sync_vaults = Vec::new();
        for (vid, _) in &consents {
            let held = s.held_vault(vid)?;
            let base_pack = match (held.base(), held.base_checkpoint()) {
                (Some(base), Some(ckpt_id)) => s
                    .store
                    .load_pack(*vid)?
                    .filter(|sealed| held.verify_base(&ckpt_id, base, sealed))
                    .map(|sealed| (ckpt_id.to_string(), sealed)),
                _ => None,
            };
            let fresh_remote = remote::load(s, vid)?;
            if fresh_remote.is_some() {
                sync_vaults.push(*vid);
            }
            let mobile_remote = fresh_remote.as_ref().map(|sv| to_mobile_remote(&sv.remote));
            vault_welcomes.push(VaultWelcome::from_vault(held, base_pack, mobile_remote));
            vault_infos.push(s.vault_info(vid));
        }
        let dev_info: DeviceInfo = s.device_info(&joiner_id, &Default::default());
        Ok((
            PairWelcome {
                v: INVITE_VERSION,
                inviter: s.id.to_string(),
                inviter_name: s.meta.device_name.clone(),
                vaults: vault_welcomes,
            },
            dev_info,
            vault_infos,
            sync_vaults,
        ))
    })?;

    for vid in sync_vaults {
        let rem_sync = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(10));
        if rem_sync.is_zero() {
            break;
        }
        tokio::select! {
            res = tokio::time::timeout(rem_sync, daemon.remote_sync(vid)) => {
                if let Ok(Err(error)) = res {
                    tracing::warn!(vault = %vid, "syncing new mobile member to remote failed: {error:#}");
                }
            }
            _ = conv.closed() => bail!("cancelled"),
            _ = interrupts.changed() => return Err(locked_err()),
        }
    }

    let rem_put = deadline.saturating_duration_since(Instant::now());
    if rem_put.is_zero() || live_now() >= invite.expires_unix {
        bail!("the pairing QR code expired before welcome could be published");
    }
    tokio::select! {
        res = tokio::time::timeout(rem_put, transport.publish_welcome(invite, &welcome)) => {
            res.map_err(|_| anyhow!("timed out publishing pairing welcome"))?
                .map_err(|e| anyhow!(e.to_string()))?;
        }
        _ = conv.closed() => bail!("cancelled"),
        _ = interrupts.changed() => return Err(locked_err()),
    }

    if let ActiveTransport::Lan(srv) = transport {
        let wait_welcome = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(15));
        if !wait_welcome.is_zero() {
            tokio::select! {
                _ = async {
                    srv.state.welcome_fetched.notified().await;
                    drop(
                        tokio::time::timeout(
                            Duration::from_millis(300),
                            srv.state.welcome_deleted.notified(),
                        )
                        .await,
                    );
                } => {}
                () = tokio::time::sleep(wait_welcome) => {}
                _ = conv.closed() => {}
                _ = interrupts.changed() => return Err(locked_err()),
            }
        }
    }

    info!(
        vaults = paired_vault_infos.len(),
        device = %short_id(&added_device.id),
        "paired mobile device via QR"
    );
    daemon.push_changes();
    Ok((added_device, paired_vault_infos))
}

async fn wait_for_join(
    transport: &ActiveTransport,
    invite: &QrInvite,
    conv: &Conversation,
    interrupts: &mut watch::Receiver<u64>,
    live_now: &(dyn Fn() -> u64 + Sync),
    deadline: Instant,
) -> Result<PairJoin> {
    let expired_msg = "the pairing QR code expired (codes work for 5 minutes)";
    loop {
        let rem_get = deadline.saturating_duration_since(Instant::now());
        if rem_get.is_zero() || live_now() >= invite.expires_unix {
            bail!("{expired_msg}");
        }
        let fetched = match transport {
            ActiveTransport::Lan(srv) => fetch_join(&srv.state.store, invite).await,
            ActiveTransport::Remote(rem) => {
                tokio::select! {
                    res = tokio::time::timeout(rem_get, fetch_join(&**rem, invite)) => {
                        res.map_err(|_| anyhow!("{expired_msg}"))?
                    }
                    _ = conv.closed() => bail!("cancelled"),
                    _ = interrupts.changed() => return Err(locked_err()),
                }
            }
        };
        match fetched {
            Ok(Some(join)) => {
                if Instant::now() >= deadline || live_now() >= invite.expires_unix {
                    bail!("{expired_msg}");
                }
                return Ok(join);
            }
            Ok(None) => {
                if let ActiveTransport::Lan(srv) = transport
                    && srv.state.join_put_failed.load(Ordering::SeqCst)
                {
                    bail!("pairing failed (invite burned)");
                }
            }
            Err(err) => bail!("pairing failed (invite burned): {err}"),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || live_now() >= invite.expires_unix {
            bail!("{expired_msg}");
        }
        match transport {
            ActiveTransport::Lan(srv) => {
                tokio::select! {
                    () = srv.state.join_arrived.notified() => {}
                    () = tokio::time::sleep(remaining.min(Duration::from_millis(200))) => {}
                    _ = conv.closed() => bail!("cancelled"),
                    _ = interrupts.changed() => return Err(locked_err()),
                }
            }
            ActiveTransport::Remote(_) => {
                tokio::select! {
                    () = tokio::time::sleep(remaining.min(Duration::from_millis(250))) => {}
                    _ = conv.closed() => bail!("cancelled"),
                    _ = interrupts.changed() => return Err(locked_err()),
                }
            }
        }
    }
}
