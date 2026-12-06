//! Desktop CLI & daemon QR device pairing (`deadbolt pair --qr` / `deadbolt approve --qr`)
//! for onboarding Deadbolt on iOS (`crates/mobile`) as a normal v2 member (`Add(device)`),
//! never invoking destructive `recover`.

mod lan;
#[cfg(test)]
mod tests;

use self::lan::{LanPairServer, detect_lan_ip, spawn_lan_server_with_invite};

use std::io::IsTerminal;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use deadbolt_client::paths::Paths;
use deadbolt_core::VaultId;
use deadbolt_core::approve::sanitize_untrusted_text;
use deadbolt_core::v2::FrameKind;
use deadbolt_mobile::pair::{
    INVITE_TTL_SECS, INVITE_VERSION, PairOffer, PairTransport, PairWelcome, QrInvite,
    cleanup_invite, fetch_join, publish_offer, publish_welcome,
};
use deadbolt_mobile::remote::is_allowed_lan_ip;
use deadbolt_mobile::{MobileError, MobileRemoteConfig};
use deadbolt_net::{QrStyle, render_qr};
use deadbolt_proto::daemon::{Answer, Command, DeviceInfo, Event, RemoteInput, Reply};
use deadbolt_remote::ObjStore;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use tokio::sync::watch;
use tracing::info;
use zeroize::Zeroizing;

use crate::config::now;
use crate::daemon::remote::{self, Remote};
use crate::daemon::{Conversation, Daemon, short_id};
use crate::prompt;
use crate::reply::ReplyExt;

pub const WIRE_PREFIX: &str = "dbqr:";
const CONFIRM_PREFIX: &str = "dbqr-confirm:";
const MAX_QR_REMOTE_URI_LEN: usize = 1600;
const REMOTE_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
enum PairMode {
    Auto,
    Lan,
    Local(SocketAddr),
}

impl PairMode {
    fn encode(&self) -> String {
        match self {
            Self::Auto => format!("{WIRE_PREFIX}auto"),
            Self::Lan => format!("{WIRE_PREFIX}lan"),
            Self::Local(addr) => format!("{WIRE_PREFIX}local:{addr}"),
        }
    }

    fn decode(code: &str) -> Result<Self> {
        let rest = code
            .strip_prefix(WIRE_PREFIX)
            .ok_or_else(|| anyhow!("not a QR pairing request"))?;
        if rest == "auto" {
            return Ok(Self::Auto);
        }
        if rest == "lan" {
            return Ok(Self::Lan);
        }
        if let Some(addr_str) = rest.strip_prefix("local:") {
            let addr: SocketAddr = addr_str.parse().with_context(|| {
                format!("invalid --local address {addr_str:?} (use IP:PORT, e.g. 127.0.0.1:0)")
            })?;
            if !addr.ip().is_unspecified() && !is_allowed_lan_ip(addr.ip()) {
                bail!("--local address must be loopback or RFC 1918 / ULA private LAN IP");
            }
            return Ok(Self::Local(addr));
        }
        bail!("unsupported QR pairing mode")
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct JoinConfirmPrompt {
    vault_name: String,
    device_id: String,
    device_name: String,
    fingerprint: String,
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
    vault: Option<String>,
    lan: bool,
    local: Option<String>,
    from_stdin: bool,
) -> Result<()> {
    // Finding #3 & #4: Require an interactive terminal before generating or
    // streaming any secret-bearing `dbjoin1:` QR payload.
    let stdin_ok = std::io::stdin().is_terminal() || (from_stdin && prompt::tty().is_ok());
    ensure_interactive_qr_terminal(
        std::io::stdout().is_terminal(),
        stdin_ok,
        std::io::stderr().is_terminal(),
    )?;

    let mode = match (lan, local) {
        (false, Some(addr_str)) => {
            let addr: SocketAddr = addr_str.parse().with_context(|| {
                format!("invalid --local address {addr_str:?} (expected IP:PORT, e.g. 127.0.0.1:0)")
            })?;
            if !addr.ip().is_unspecified() && !is_allowed_lan_ip(addr.ip()) {
                bail!("--local address must be loopback or RFC 1918 / ULA private LAN IP");
            }
            PairMode::Local(addr)
        }
        (true, None) => PairMode::Lan,
        (false, None) => PairMode::Auto,
        (true, Some(_)) => bail!("--lan and --local cannot be combined"),
    };

    crate::client::ensure_running(paths).await?;
    let vault = match vault {
        Some(v) => Some(v),
        None => crate::choose_vault(paths, from_stdin).await?,
    };
    let command = Command::Pair {
        code: mode.encode(),
        vault,
    };

    let (vault_info, device) = crate::request_with(paths, command, from_stdin, &mut |event| {
        if let Event::Code { code } = event {
            let code = Zeroizing::new(code);
            if let Some(json) = code.strip_prefix(CONFIRM_PREFIX) {
                let req: JoinConfirmPrompt =
                    serde_json::from_str(json).context("decoding pairing confirmation prompt")?;
                let clean_dev = sanitize_untrusted_text(&req.device_name, 64);
                let clean_vault = sanitize_untrusted_text(&req.vault_name, 64);
                let short_dev = &req.device_id[..req.device_id.len().min(8)];
                let question = format!(
                    "Add device \"{clean_dev}\" ({short_dev}, fingerprint {}) to vault \"{clean_vault}\"?",
                    req.fingerprint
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
                return Ok(Some(if approved {
                    Answer::yes()
                } else {
                    Answer::no()
                }));
            }

            // Never print the raw `dbjoin1:` URI on redirected stdout!
            if !std::io::stdout().is_terminal() {
                bail!(
                    "refusing to print pairing QR secret to non-terminal stdout; run `deadbolt pair --qr` in an interactive terminal"
                );
            }
            let invite = QrInvite::decode(&code).map_err(|e| anyhow!(e.to_string()))?;
            let fp = invite.fingerprint();
            let rendered = Zeroizing::new(render_qr(&code, QrStyle::DarkOnLight)?);
            println!("{}", *rendered);
            println!("Fingerprint: {fp}");
            eprintln!("Scan with Deadbolt on iPhone (expires in 5 minutes)…");
        }
        Ok(None)
    })
    .await?
    .device()?;

    let dev_label = device.name.as_deref().unwrap_or("-");
    println!("✓ added \"{dev_label}\" to {}", vault_info.name);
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

/// Daemon handler invoked when `Command::Pair` carries a `dbqr:*` mode string.
pub async fn daemon_pair(
    daemon: &Arc<Daemon>,
    conv: &Conversation,
    code: &str,
    vault_arg: Option<String>,
) -> Result<Reply> {
    let mode = PairMode::decode(code)?;
    let _pairing = daemon
        .pairing
        .try_lock()
        .map_err(|_| anyhow!("another pairing is already running on this device"))?;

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
    }

    let (vault_id, vault_name, inviter_id, inviter_name, member_frames, saved_remote) = daemon
        .with_data(|s| {
            let id = s.resolve(vault_arg.as_deref())?;
            let held = s.vault(&id);
            if !held.is_member(&s.id) {
                bail!("this device is no longer a member of {}", held.name());
            }
            if !held.parked().is_empty() {
                bail!(
                    "vault {} is parked; resolve the membership conflict before adding a device",
                    held.name()
                );
            }
            let members: Vec<Vec<u8>> = held
                .frames()
                .filter(|f| f.header().kind == FrameKind::Member)
                .map(|f| f.encode())
                .collect();
            let saved = remote::load(s, &id)?;
            Ok((
                id,
                held.name().to_owned(),
                s.id,
                s.meta.device_name.clone(),
                members,
                saved,
            ))
        })?;

    let vault_mobile_remote = saved_remote.as_ref().map(|sv| to_mobile_remote(&sv.remote));

    let mut lan_server: Option<LanPairServer> = None;
    let mut remote_store: Option<Remote> = None;

    let invite = match (&mode, &saved_remote, &vault_mobile_remote) {
        (PairMode::Auto, Some(sv), Some(m_cfg)) => {
            let candidate = QrInvite::generate(
                vault_id,
                PairTransport::Remote {
                    config: m_cfg.clone(),
                },
                now_unix,
                ttl_secs,
            )
            .map_err(|e| anyhow!(e.to_string()))?;
            let encoded = candidate.encode().map_err(|e| anyhow!(e.to_string()))?;
            if encoded.len() <= MAX_QR_REMOTE_URI_LEN {
                remote_store = Some(Remote::open(&sv.remote)?);
                candidate
            } else {
                let (srv, inv) = spawn_lan_server_with_invite(
                    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                    Some(detect_lan_ip()?),
                    vault_id,
                    now_unix,
                    ttl_secs,
                )
                .await?;
                lan_server = Some(srv);
                inv
            }
        }
        (PairMode::Local(addr), _, _) => {
            let (srv, inv) =
                spawn_lan_server_with_invite(*addr, None, vault_id, now_unix, ttl_secs).await?;
            lan_server = Some(srv);
            inv
        }
        (PairMode::Lan | PairMode::Auto, _, _) => {
            let (srv, inv) = spawn_lan_server_with_invite(
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                Some(detect_lan_ip()?),
                vault_id,
                now_unix,
                ttl_secs,
            )
            .await?;
            lan_server = Some(srv);
            inv
        }
    };

    let offer = PairOffer {
        v: INVITE_VERSION,
        vault: vault_id.to_string(),
        vault_name: vault_name.clone(),
        inviter: inviter_id.to_string(),
        inviter_name: inviter_name.clone(),
        issued_unix: now_unix,
        expires_unix: invite.expires_unix,
        member_frames,
    };

    // R2 Finding #8: Enter cleanup guard BEFORE attempting the initial `.o` PUT so
    // ambiguous failures (timeouts / dropped responses after server stored `.o`)
    // still clean up remote objects & shut down LAN tasks, while skipping remote
    // deletion on explicit `AlreadyExists` (`MobileError::Conflict`).
    let mut offer_already_existed = false;
    let exchange_res: Result<Reply> = async {
        let offer_rem = deadline.saturating_duration_since(Instant::now());
        if offer_rem.is_zero() {
            bail!("the pairing QR code expired before offer could be published");
        }
        if let Some(srv) = &lan_server {
            match tokio::time::timeout(offer_rem, publish_offer(&srv.state.store, &invite, &offer))
                .await
                .map_err(|_| anyhow!("timed out publishing pairing offer"))?
            {
                Ok(()) => {}
                Err(err @ MobileError::Conflict { .. }) => {
                    offer_already_existed = true;
                    bail!("{err}");
                }
                Err(err) => bail!("{err}"),
            }
        } else if let Some(rem) = &remote_store {
            match tokio::time::timeout(offer_rem, publish_offer(rem, &invite, &offer))
                .await
                .map_err(|_| anyhow!("timed out publishing pairing offer"))?
            {
                Ok(()) => {}
                Err(err @ MobileError::Conflict { .. }) => {
                    offer_already_existed = true;
                    bail!("{err}");
                }
                Err(err) => bail!("{err}"),
            }
        }

        run_inviter_exchange(
            daemon,
            conv,
            lan_server.as_ref(),
            remote_store.as_ref(),
            &invite,
            vault_id,
            &vault_name,
            inviter_id,
            vault_mobile_remote,
            saved_remote.is_some(),
            started,
            now_unix,
            deadline,
        )
        .await
    }
    .await;

    if let Some(mut srv) = lan_server {
        srv.shutdown().await;
    }
    if let Some(rem) = remote_store {
        match &exchange_res {
            Ok(_) => {
                let invite_bg = invite.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    drop(
                        tokio::time::timeout(
                            REMOTE_CLEANUP_TIMEOUT,
                            cleanup_invite(&rem, &invite_bg),
                        )
                        .await,
                    );
                });
            }
            Err(_) if !offer_already_existed => {
                drop(
                    tokio::time::timeout(REMOTE_CLEANUP_TIMEOUT, cleanup_invite(&rem, &invite))
                        .await,
                );
            }
            Err(_) => {}
        }
    }

    exchange_res
}

#[expect(
    clippy::too_many_arguments,
    reason = "inviter exchange state carried under daemon_pair's pre-PUT cleanup wrapper"
)]
async fn run_inviter_exchange(
    daemon: &Arc<Daemon>,
    conv: &Conversation,
    lan_server: Option<&LanPairServer>,
    remote_store: Option<&Remote>,
    invite: &QrInvite,
    vault_id: VaultId,
    vault_name: &str,
    inviter_id: deadbolt_core::DeviceId,
    vault_mobile_remote: Option<MobileRemoteConfig>,
    has_saved_remote: bool,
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
    // R2 Finding #7: Bound initial `conv.event` under the single absolute `deadline`.
    let ev_rem = deadline.saturating_duration_since(Instant::now());
    if ev_rem.is_zero() || live_now() >= invite.expires_unix {
        bail!("the pairing QR code expired before it could be displayed");
    }
    tokio::time::timeout(
        ev_rem,
        conv.event(Event::Code {
            code: qr_uri.as_str().to_owned(),
        }),
    )
    .await
    .map_err(|_| anyhow!("the pairing QR code expired while sending code to CLI"))??;

    let join = wait_for_join(lan_server, remote_store, invite, conv, &live_now, deadline).await?;

    if let Some(rem) = remote_store {
        for p in [invite.offer_path(), invite.join_path()] {
            drop(tokio::time::timeout(REMOTE_CLEANUP_TIMEOUT, rem.delete(&p)).await);
        }
    }

    let (joiner_id, joiner_label, joiner_kem, joiner_net, consent) = join
        .parse()
        .map_err(|err| anyhow!("invalid join response (invite burned): {err}"))?;

    if !consent.verify(&vault_id, &inviter_id, &joiner_id, &joiner_kem) {
        bail!("join consent signature failed verification (invite burned)");
    }

    let confirm_wire = format!(
        "{CONFIRM_PREFIX}{}",
        serde_json::to_string(&JoinConfirmPrompt {
            vault_name: vault_name.to_owned(),
            device_id: joiner_id.to_string(),
            device_name: joiner_label.clone(),
            fingerprint: invite.fingerprint(),
        })?
    );
    let rem_time = deadline.saturating_duration_since(Instant::now());
    if rem_time.is_zero() || live_now() >= invite.expires_unix {
        bail!("the pairing QR code expired before confirmation completed");
    }
    let answer = tokio::select! {
        ans = conv.ask(Event::Code { code: confirm_wire }) => ans,
        () = tokio::time::sleep(rem_time) => {
            bail!("the pairing QR code expired while waiting for confirmation");
        }
        _ = conv.closed() => bail!("cancelled"),
    };
    match answer {
        Some(Answer { answer: true, .. }) => {}
        Some(Answer { answer: false, .. }) => bail!("device pairing denied (invite burned)"),
        None => bail!("cancelled"),
    }

    if Instant::now() >= deadline || live_now() >= invite.expires_unix {
        bail!("the pairing QR code expired before admission could commit");
    }

    let (welcome, added_device) = daemon.with_data(|s| {
        // R2 Finding #7: Recheck absolute deadline & invite expiry INSIDE the
        // locked `with_data` closure immediately before committing `Add(device)`!
        if Instant::now() >= deadline || live_now() >= invite.expires_unix {
            bail!("the pairing QR code expired before admission could commit");
        }
        let held = s.held_vault(&vault_id)?;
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
        let need_add = !held.is_member(&joiner_id);
        let need_card = held.device_label(&joiner_id).is_none();
        if need_add || need_card {
            s.update(vault_id, |v, author| {
                if need_add {
                    v.add(author, joiner_id, joiner_kem, consent)?;
                }
                if need_card {
                    v.card(author, joiner_id, joiner_net, &joiner_label)?;
                }
                Ok(())
            })?;
        }
        s.learn(&joiner_id, Some(&joiner_label), None, Default::default());
        if let Err(error) = s.save_peers() {
            tracing::warn!(vault = %vault_id, %error, "saving learned peer failed");
        }
        daemon.refresh(s);

        let held = s.held_vault(&vault_id)?;
        let frames: Vec<Vec<u8>> = held.frames().map(|f| f.encode()).collect();
        let proofs: Vec<Vec<u8>> = held.proofs().iter().map(|p| p.encode().to_vec()).collect();
        let base_pack = match (held.base(), held.base_checkpoint()) {
            (Some(base), Some(ckpt_id)) if !held.holds_frontier(&base.meta.frontier) => s
                .store
                .load_pack(vault_id)?
                .map(|sealed| (ckpt_id.to_string(), sealed)),
            _ => None,
        };
        let dev_info: DeviceInfo = s.device_info(&joiner_id, &Default::default());
        Ok((
            PairWelcome {
                v: INVITE_VERSION,
                vault: vault_id.to_string(),
                vault_name: held.name().to_owned(),
                inviter: s.id.to_string(),
                inviter_name: s.meta.device_name.clone(),
                frames,
                proofs,
                base_pack,
                remote: vault_mobile_remote,
            },
            dev_info,
        ))
    })?;

    if has_saved_remote {
        let rem_sync = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(10));
        if !rem_sync.is_zero()
            && let Ok(Err(error)) =
                tokio::time::timeout(rem_sync, daemon.remote_sync(vault_id)).await
        {
            tracing::warn!(vault = %vault_id, "syncing new mobile member to remote failed: {error:#}");
        }
    }

    if let Some(srv) = lan_server {
        let rem_put = deadline.saturating_duration_since(Instant::now());
        if rem_put.is_zero() || live_now() >= invite.expires_unix {
            bail!("the pairing QR code expired before welcome could be published");
        }
        tokio::time::timeout(rem_put, publish_welcome(&srv.state.store, invite, &welcome))
            .await
            .map_err(|_| anyhow!("timed out publishing pairing welcome"))?
            .map_err(|e| anyhow!(e.to_string()))?;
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
            }
        }
    } else if let Some(rem) = remote_store {
        // R2 Finding #7: Never extend past an expired `deadline` (no `.max(2s)`).
        let rem_put = deadline.saturating_duration_since(Instant::now());
        if rem_put.is_zero() || live_now() >= invite.expires_unix {
            bail!("the pairing QR code expired before welcome could be published");
        }
        tokio::time::timeout(rem_put, publish_welcome(rem, invite, &welcome))
            .await
            .map_err(|_| anyhow!("timed out publishing pairing welcome"))?
            .map_err(|e| anyhow!(e.to_string()))?;
    }

    let vault_info = daemon.with(|s| Ok(s.vault_info(&vault_id)))?;
    info!(
        vault = %short_id(&vault_info.id),
        device = %short_id(&added_device.id),
        "paired mobile device via QR"
    );
    daemon.sync_now.notify_one();
    Ok(Reply::Device {
        vault: vault_info,
        device: added_device,
    })
}
async fn wait_for_join(
    lan_server: Option<&LanPairServer>,
    remote_store: Option<&Remote>,
    invite: &QrInvite,
    conv: &Conversation,
    live_now: &(dyn Fn() -> u64 + Sync),
    deadline: Instant,
) -> Result<deadbolt_mobile::pair::PairJoin> {
    let expired_msg =
        "the pairing QR code expired (codes work for 5 minutes); run `deadbolt pair --qr` again";
    loop {
        if Instant::now() >= deadline || live_now() >= invite.expires_unix {
            bail!("{expired_msg}");
        }
        if let Some(srv) = lan_server {
            match fetch_join(&srv.state.store, invite).await {
                Ok(Some(join)) => {
                    if Instant::now() >= deadline || live_now() >= invite.expires_unix {
                        bail!("{expired_msg}");
                    }
                    return Ok(join);
                }
                Ok(None) => {
                    if srv.state.join_burned.load(Ordering::SeqCst) {
                        bail!("pairing failed (invite burned)");
                    }
                }
                Err(err) => bail!("pairing failed (invite burned): {err}"),
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || live_now() >= invite.expires_unix {
                bail!("{expired_msg}");
            }
            tokio::select! {
                () = srv.state.join_arrived.notified() => {}
                () = tokio::time::sleep(remaining.min(Duration::from_millis(200))) => {}
                _ = conv.closed() => bail!("cancelled"),
            }
        } else if let Some(rem) = remote_store {
            let rem_get = deadline.saturating_duration_since(Instant::now());
            if rem_get.is_zero() {
                bail!("{expired_msg}");
            }
            let fetched = tokio::time::timeout(rem_get, fetch_join(rem, invite))
                .await
                .map_err(|_| anyhow!("{expired_msg}"))?;
            match fetched {
                Ok(Some(join)) => {
                    if Instant::now() >= deadline || live_now() >= invite.expires_unix {
                        bail!("{expired_msg}");
                    }
                    return Ok(join);
                }
                Ok(None) => {}
                Err(err) => bail!("pairing failed (invite burned): {err}"),
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() || live_now() >= invite.expires_unix {
                bail!("{expired_msg}");
            }
            tokio::select! {
                () = tokio::time::sleep(remaining.min(Duration::from_millis(250))) => {}
                _ = conv.closed() => bail!("cancelled"),
            }
        } else {
            bail!("no pairing transport initialized");
        }
    }
}
