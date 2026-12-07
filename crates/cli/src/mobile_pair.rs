//! Desktop CLI & daemon multi-vault QR device pairing (`deadbolt pair --qr`)
//! for onboarding Deadbolt on iOS (`crates/mobile`) as a normal v2 member (`Add(device)`),
//! never invoking destructive `recover`.

mod lan;
#[cfg(test)]
mod tests;

use self::lan::{LanPairServer, detect_lan_ip, spawn_lan_server_with_invite};

use std::collections::{HashMap, HashSet};
use std::io::IsTerminal;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use deadbolt_client::paths::Paths;
use deadbolt_core::VaultId;
use deadbolt_core::approve::sanitize_untrusted_text;
use deadbolt_engine::fail;
use deadbolt_mobile::pair::{
    INVITE_TTL_SECS, INVITE_VERSION, MAX_PAIR_VAULTS, PairJoin, PairOffer, PairTransport,
    PairWelcome, QrInvite, VaultOffer, VaultWelcome, cleanup_invite, fetch_join, publish_offer,
    publish_welcome,
};
use deadbolt_mobile::remote::is_allowed_lan_ip;
use deadbolt_mobile::{MobileError, MobileRemoteConfig};
use deadbolt_net::{QrStyle, render_qr};
use deadbolt_proto::daemon::{
    Answer, Command, DeviceInfo, ErrorCode, Event, QrConfirmEvent, QrPairMode, QrReadyEvent,
    RemoteInput, Reply, Secret, VaultInfo,
};
use deadbolt_remote::ObjStore;
use tokio::sync::watch;
use tracing::info;
use zeroize::Zeroizing;

use crate::config::now;
use crate::daemon::remote::{self, Remote};
use crate::daemon::{Conversation, Daemon, short_id};
use crate::prompt;
use crate::reply::ReplyExt;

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

fn format_safety_code(fp: &str) -> String {
    let upper = fp.trim().to_ascii_uppercase();
    if upper.is_ascii() && upper.len() == 8 {
        format!("{}-{}", &upper[..4], &upper[4..])
    } else {
        upper
    }
}

fn locked_err() -> anyhow::Error {
    fail(ErrorCode::Locked, "locked: run `deadbolt unlock`")
}

fn ensure_interactive_qr_terminal(
    stdout_tty: bool,
    stdin_tty: bool,
    stderr_tty: bool,
) -> Result<()> {
    if !stdout_tty {
        bail!(
            "refusing to print pairing QR secret to non-terminal stdout; run `deadbolt pair --qr` in an interactive terminal"
        );
    }
    if !(stdin_tty && stderr_tty) {
        bail!(
            "`deadbolt pair --qr` requires an interactive terminal to confirm the joining device"
        );
    }
    Ok(())
}

/// CLI entrypoint for `deadbolt pair --qr` / `deadbolt approve --qr`.
pub async fn run(
    paths: &Paths,
    vaults: Vec<String>,
    all: bool,
    lan: bool,
    local: Option<String>,
    from_stdin: bool,
) -> Result<()> {
    let stdin_ok = std::io::stdin().is_terminal() || (from_stdin && prompt::tty().is_ok());
    ensure_interactive_qr_terminal(
        std::io::stdout().is_terminal(),
        stdin_ok,
        std::io::stderr().is_terminal(),
    )?;

    let mode = match (lan, local) {
        (false, Some(addr_str)) => {
            parse_local_addr(&addr_str)?;
            QrPairMode::Local { addr: addr_str }
        }
        (true, None) => QrPairMode::Lan,
        (false, None) => QrPairMode::Auto,
        (true, Some(_)) => bail!("--lan and --local cannot be combined"),
    };

    let defaulted = !all && vaults.is_empty();
    crate::client::ensure_running(paths).await?;
    let command = Command::QrPair { vaults, all, mode };

    let (device, paired_vaults) = crate::request_with(paths, command, from_stdin, &mut |event| {
        match event {
            Event::QrReady(ready) => {
                let QrReadyEvent {
                    uri,
                    fingerprint,
                    transport_label,
                    listen_hint,
                    vaults,
                    total_member_vaults,
                    ..
                } = *ready;
                if !std::io::stdout().is_terminal() {
                    bail!(
                        "refusing to print pairing QR secret to non-terminal stdout; run `deadbolt pair --qr` in an interactive terminal"
                    );
                }
                let rendered = Zeroizing::new(render_qr(uri.expose(), QrStyle::DarkOnLight)?);
                println!("{}", *rendered);
                println!(
                    "Safety code: {} (fingerprint: {fingerprint})",
                    format_safety_code(&fingerprint)
                );
                println!("Transport:   {transport_label} ({listen_hint})");
                println!("Vaults:      {}", vaults.join(", "));
                if defaulted && total_member_vaults > 1 {
                    eprintln!(
                        "Tip: pass --all or --vault a --vault b to pair multiple vaults at once."
                    );
                }
                eprintln!("Scan with Deadbolt on iPhone (expires in 5 minutes)…");
                Ok(None)
            }
            Event::QrConfirm(confirm) => {
                let QrConfirmEvent {
                    device_id,
                    device_name,
                    fingerprint,
                    vaults,
                } = *confirm;
                let clean_dev = sanitize_untrusted_text(&device_name, 64);
                let clean_vaults: Vec<String> = vaults
                    .iter()
                    .map(|v| format!("\"{}\"", sanitize_untrusted_text(v, 64)))
                    .collect();
                let short_dev: String = device_id.chars().take(8).collect();
                let vault_noun = if clean_vaults.len() == 1 {
                    "vault"
                } else {
                    "vaults"
                };
                let question = format!(
                    "Add device \"{clean_dev}\" ({short_dev}, safety code {}) to {vault_noun} {}?",
                    format_safety_code(&fingerprint),
                    clean_vaults.join(", ")
                );
                let approved = if from_stdin {
                    let mut tty = prompt::tty()?;
                    prompt::confirm_from(&question, &mut tty)?
                } else {
                    if !prompt::interactive() {
                        bail!("cannot confirm device pairing without an interactive terminal");
                    }
                    prompt::confirm(&question)?
                };
                Ok(Some(if approved {
                    Answer::yes()
                } else {
                    Answer::no()
                }))
            }
            Event::QrDone { .. } => Ok(None),
            other => bail!("unexpected event {other:?}"),
        }
    })
    .await?
    .qr_paired()?;

    let dev_label = device.name.as_deref().unwrap_or("-");
    let names: Vec<&str> = paired_vaults.iter().map(|v| v.name.as_str()).collect();
    println!("✓ added \"{dev_label}\" to {}", names.join(", "));
    Ok(())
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

/// Daemon handler for `Command::QrPair`.
pub async fn daemon_qr_pair(
    daemon: &Arc<Daemon>,
    conv: &Conversation,
    vault_args: Vec<String>,
    all: bool,
    mode: QrPairMode,
) -> Result<Reply> {
    let local_addr = match &mode {
        QrPairMode::Local { addr } => Some(parse_local_addr(addr)?),
        QrPairMode::Auto | QrPairMode::Lan => None,
    };

    let _pairing = daemon
        .pairing
        .try_lock()
        .map_err(|_| anyhow!("another pairing is already running on this device"))?;

    let mut interrupts = daemon.interrupts.subscribe();
    let started = Instant::now();
    let now_unix = now();
    let ttl_secs = crate::config::test_env("DEADBOLT_TEST_QR_TTL_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(INVITE_TTL_SECS)
        .max(1);
    let deadline = started + Duration::from_secs(ttl_secs);

    let ready_rem = deadline.saturating_duration_since(Instant::now());
    if ready_rem.is_zero() {
        bail!("the pairing QR code expired before initialization completed");
    }
    tokio::select! {
        res = daemon.wait_ready() => res?,
        () = tokio::time::sleep(ready_rem) => {
            bail!("the pairing QR code expired while waiting for daemon readiness");
        }
        _ = conv.closed() => bail!("cancelled"),
        _ = interrupts.changed() => return Err(locked_err()),
    }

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
    let exchange_res: Result<Reply> = async {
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
) -> Result<Reply> {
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

    let rem_time = deadline.saturating_duration_since(Instant::now());
    if rem_time.is_zero() || live_now() >= invite.expires_unix {
        bail!("the pairing QR code expired before confirmation completed");
    }
    let confirm_event = Event::QrConfirm(Box::new(QrConfirmEvent {
        device_id: parsed.device_id.to_string(),
        device_name: parsed.device_name.clone(),
        fingerprint: invite.fingerprint(),
        vaults: chosen_vault_names.clone(),
    }));
    let answer = tokio::select! {
        ans = conv.ask(confirm_event) => ans,
        () = tokio::time::sleep(rem_time) => {
            bail!("the pairing QR code expired while waiting for confirmation");
        }
        _ = conv.closed() => bail!("cancelled"),
        _ = interrupts.changed() => return Err(locked_err()),
    };
    match answer {
        Some(Answer { answer: true, .. }) => {}
        Some(Answer { answer: false, .. }) => bail!("device pairing denied (invite burned)"),
        None => bail!("cancelled"),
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

    #[expect(
        clippy::let_underscore_must_use,
        reason = "the welcome is delivered; Reply::QrPaired reports completion even if the trailing event drops"
    )]
    let _ = conv
        .event(Event::QrDone {
            device_name: joiner_label,
            vaults: chosen_vault_names,
        })
        .await;

    info!(
        vaults = paired_vault_infos.len(),
        device = %short_id(&added_device.id),
        "paired mobile device via QR"
    );
    daemon.sync_now.notify_one();
    Ok(Reply::QrPaired {
        device: added_device,
        vaults: paired_vault_infos,
    })
}

async fn wait_for_join(
    transport: &ActiveTransport,
    invite: &QrInvite,
    conv: &Conversation,
    interrupts: &mut watch::Receiver<u64>,
    live_now: &(dyn Fn() -> u64 + Sync),
    deadline: Instant,
) -> Result<PairJoin> {
    let expired_msg =
        "the pairing QR code expired (codes work for 5 minutes); run `deadbolt pair --qr` again";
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
