//! Desktop CLI & daemon QR device pairing (`deadbolt pair --qr` / `deadbolt approve --qr`)
//! for onboarding Deadbolt on iOS (`crates/mobile`) as a normal v2 member (`Add(device)`),
//! never invoking destructive `recover`.

use std::convert::Infallible;
use std::io::IsTerminal;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use deadbolt_client::paths::Paths;
use deadbolt_core::VaultId;
use deadbolt_core::v2::FrameKind;
use deadbolt_mobile::MobileRemoteConfig;
use deadbolt_mobile::pair::{
    INVITE_TTL_SECS, INVITE_VERSION, PairOffer, PairTransport, PairWelcome, QrInvite,
    cleanup_invite, fetch_join, publish_offer, publish_welcome,
};
use deadbolt_net::{QrStyle, render_qr};
use deadbolt_proto::daemon::{Command, DeviceInfo, Event, RemoteInput, Reply};
use deadbolt_remote::{MemObjStore, ObjStore, PutOutcome};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tracing::info;

use crate::config::now;
use crate::daemon::remote::{self, Remote};
use crate::daemon::{Conversation, Daemon, short_id};
use crate::reply::ReplyExt;

pub const WIRE_PREFIX: &str = "dbqr:";
const MAX_QR_REMOTE_URI_LEN: usize = 1600;
const MAX_HTTP_PUT_BODY: usize = 64 * 1024;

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
            return Ok(Self::Local(addr));
        }
        bail!("unsupported QR pairing mode")
    }
}

/// CLI entrypoint for `deadbolt pair --qr` / `deadbolt approve --qr`.
pub async fn run(
    paths: &Paths,
    vault: Option<String>,
    lan: bool,
    local: Option<String>,
    from_stdin: bool,
) -> Result<()> {
    let mode = match (lan, local) {
        (false, Some(addr_str)) => {
            let addr: SocketAddr = addr_str.parse().with_context(|| {
                format!("invalid --local address {addr_str:?} (expected IP:PORT, e.g. 127.0.0.1:0)")
            })?;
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
        if let Event::Code { code: qr_uri } = event {
            let invite = QrInvite::decode(&qr_uri).map_err(|e| anyhow!(e.to_string()))?;
            let fp = invite.fingerprint();
            if std::io::stdout().is_terminal() {
                let rendered = render_qr(&qr_uri, QrStyle::DarkOnLight)?;
                println!("{rendered}");
                println!("Fingerprint: {fp}");
                eprintln!("Scan with Deadbolt on iPhone (expires in 5 minutes)…");
            } else {
                println!("QR: {qr_uri}");
                println!("Fingerprint: {fp}");
            }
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

fn detect_lan_ip() -> IpAddr {
    for target in ["192.0.2.1:80", "10.255.255.255:80", "192.168.1.1:80"] {
        if let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            && sock.connect(target).is_ok()
            && let Ok(local) = sock.local_addr()
            && !local.ip().is_unspecified()
        {
            return local.ip();
        }
    }
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

struct LanPairServer {
    url: String,
    store: MemObjStore,
    join_arrived: Arc<Notify>,
    welcome_fetched: Arc<Notify>,
    welcome_deleted: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for LanPairServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_lan_server(
    bind_addr: SocketAddr,
    advertise_ip: Option<IpAddr>,
    vault: VaultId,
) -> Result<LanPairServer> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("binding local pairing HTTP server on {bind_addr}"))?;
    let bound = listener.local_addr()?;
    let host_ip = advertise_ip.unwrap_or_else(|| {
        if bound.ip().is_unspecified() {
            detect_lan_ip()
        } else {
            bound.ip()
        }
    });
    let host_str = match host_ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    let url = format!("http://{host_str}:{}/", bound.port());
    let store = MemObjStore::new();
    let join_arrived = Arc::new(Notify::new());
    let welcome_fetched = Arc::new(Notify::new());
    let welcome_deleted = Arc::new(Notify::new());

    let allowed_prefix = format!("{vault}/a/");
    let srv_store = store.clone();
    let srv_join = join_arrived.clone();
    let srv_fetched = welcome_fetched.clone();
    let srv_deleted = welcome_deleted.clone();

    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = srv_store.clone();
            let j_notify = srv_join.clone();
            let w_fetch = srv_fetched.clone();
            let w_del = srv_deleted.clone();
            let prefix = allowed_prefix.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| {
                    handle_lan_http(
                        st.clone(),
                        prefix.clone(),
                        j_notify.clone(),
                        w_fetch.clone(),
                        w_del.clone(),
                        req,
                    )
                });
                drop(
                    http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await,
                );
            });
        }
    });

    Ok(LanPairServer {
        url,
        store,
        join_arrived,
        welcome_fetched,
        welcome_deleted,
        task,
    })
}

async fn handle_lan_http(
    store: MemObjStore,
    allowed_prefix: String,
    join_arrived: Arc<Notify>,
    welcome_fetched: Arc<Notify>,
    welcome_deleted: Arc<Notify>,
    req: Request<Incoming>,
) -> std::result::Result<Response<Full<Bytes>>, Infallible> {
    let reply = |status: StatusCode, body: Vec<u8>| {
        let mut resp = Response::new(Full::new(Bytes::from(body)));
        *resp.status_mut() = status;
        Ok(resp)
    };
    let (parts, body) = req.into_parts();
    if parts.uri.query().is_some() {
        return reply(StatusCode::BAD_REQUEST, Vec::new());
    }
    let rel = parts.uri.path().trim_start_matches('/');
    if parts.method.as_str() == "MKCOL" {
        return reply(StatusCode::CREATED, Vec::new());
    }
    let valid_object = rel.starts_with(&allowed_prefix)
        && (rel.ends_with(".o") || rel.ends_with(".j") || rel.ends_with(".w"))
        && !rel.contains("..");
    if !valid_object {
        return reply(StatusCode::NOT_FOUND, Vec::new());
    }

    match parts.method {
        Method::GET => match store.get(rel, None).await {
            Ok(Some(bytes)) => {
                if rel.ends_with(".w") {
                    welcome_fetched.notify_waiters();
                }
                reply(StatusCode::OK, bytes)
            }
            Ok(None) => reply(StatusCode::NOT_FOUND, Vec::new()),
            Err(_) => reply(StatusCode::BAD_REQUEST, Vec::new()),
        },
        Method::PUT => {
            if !rel.ends_with(".j") {
                return reply(StatusCode::FORBIDDEN, Vec::new());
            }
            let create_only = parts
                .headers
                .get("if-none-match")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim() == "*");
            let Ok(collected) = Limited::new(body, MAX_HTTP_PUT_BODY).collect().await else {
                return reply(StatusCode::PAYLOAD_TOO_LARGE, Vec::new());
            };
            let data = collected.to_bytes();
            match store.put(rel, &data, create_only).await {
                Ok(PutOutcome::Created) => {
                    join_arrived.notify_waiters();
                    reply(StatusCode::CREATED, Vec::new())
                }
                Ok(PutOutcome::AlreadyExists) => reply(StatusCode::PRECONDITION_FAILED, Vec::new()),
                Err(_) => reply(StatusCode::BAD_REQUEST, Vec::new()),
            }
        }
        Method::DELETE => {
            drop(store.delete(rel).await);
            if rel.ends_with(".w") {
                welcome_deleted.notify_waiters();
            }
            reply(StatusCode::NO_CONTENT, Vec::new())
        }
        _ => reply(StatusCode::METHOD_NOT_ALLOWED, Vec::new()),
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
    tokio::select! {
        res = daemon.wait_ready() => res?,
        _ = conv.closed() => bail!("cancelled"),
    }

    let now_unix = now();
    let ttl_secs = crate::config::test_env("DEADBOLT_TEST_QR_TTL_SECS")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(INVITE_TTL_SECS);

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

    // Choose remote mailbox or 1-shot LAN/local HTTP listener.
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
                let srv = spawn_lan_server(
                    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                    Some(detect_lan_ip()),
                    vault_id,
                )
                .await?;
                let inv = QrInvite::generate(
                    vault_id,
                    PairTransport::LanHttp {
                        url: srv.url.clone(),
                    },
                    now_unix,
                    ttl_secs,
                )
                .map_err(|e| anyhow!(e.to_string()))?;
                lan_server = Some(srv);
                inv
            }
        }
        (PairMode::Local(addr), _, _) => {
            let srv = spawn_lan_server(*addr, None, vault_id).await?;
            let inv = QrInvite::generate(
                vault_id,
                PairTransport::LanHttp {
                    url: srv.url.clone(),
                },
                now_unix,
                ttl_secs,
            )
            .map_err(|e| anyhow!(e.to_string()))?;
            lan_server = Some(srv);
            inv
        }
        (PairMode::Lan | PairMode::Auto, _, _) => {
            let srv = spawn_lan_server(
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                Some(detect_lan_ip()),
                vault_id,
            )
            .await?;
            let inv = QrInvite::generate(
                vault_id,
                PairTransport::LanHttp {
                    url: srv.url.clone(),
                },
                now_unix,
                ttl_secs,
            )
            .map_err(|e| anyhow!(e.to_string()))?;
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

    if let Some(srv) = &lan_server {
        publish_offer(&srv.store, &invite, &offer)
            .await
            .map_err(|e| anyhow!(e.to_string()))?;
    } else if let Some(rem) = &remote_store {
        publish_offer(rem, &invite, &offer)
            .await
            .map_err(|e| anyhow!(e.to_string()))?;
    }

    let qr_uri = invite.encode().map_err(|e| anyhow!(e.to_string()))?;
    conv.event(Event::Code { code: qr_uri }).await?;

    let deadline =
        Instant::now() + Duration::from_secs(invite.expires_unix.saturating_sub(now_unix).max(1));
    let join_res = wait_for_join(
        lan_server.as_ref(),
        remote_store.as_ref(),
        &invite,
        conv,
        deadline,
    )
    .await;

    let join = match join_res {
        Ok(j) => j,
        Err(err) => {
            if let Some(rem) = &remote_store {
                cleanup_invite(rem, &invite).await;
            }
            return Err(err);
        }
    };

    let (joiner_id, joiner_label, joiner_kem, joiner_net, consent) = match join.parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            if let Some(rem) = &remote_store {
                cleanup_invite(rem, &invite).await;
            }
            bail!("invalid join response (invite burned): {err}");
        }
    };

    let (welcome, added_device) = daemon.with_data(|s| {
        let held = s.held_vault(&vault_id)?;
        if !held.is_member(&s.id) {
            bail!("this device is no longer a member of {}", held.name());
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
                remote: vault_mobile_remote.clone(),
            },
            dev_info,
        ))
    })?;

    // If the vault syncs via a blind remote, push the new Add + Card frames now
    // so the remote immediately reflects the new member before welcome lands.
    if saved_remote.is_some()
        && let Err(error) = daemon.remote_sync(vault_id).await
    {
        tracing::warn!(vault = %vault_id, "syncing new mobile member to remote failed: {error:#}");
    }

    if let Some(srv) = &lan_server {
        publish_welcome(&srv.store, &invite, &welcome)
            .await
            .map_err(|e| anyhow!(e.to_string()))?;
        tokio::select! {
            _ = async {
                srv.welcome_fetched.notified().await;
                drop(tokio::time::timeout(Duration::from_millis(300), srv.welcome_deleted.notified()).await);
            } => {}
            _ = tokio::time::sleep(Duration::from_secs(15)) => {}
            _ = conv.closed() => {}
        }
    } else if let Some(rem) = remote_store {
        publish_welcome(&rem, &invite, &welcome)
            .await
            .map_err(|e| anyhow!(e.to_string()))?;
        let invite_bg = invite.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(45)).await;
            cleanup_invite(&rem, &invite_bg).await;
        });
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
    deadline: Instant,
) -> Result<deadbolt_mobile::pair::PairJoin> {
    loop {
        if let Some(srv) = lan_server {
            match fetch_join(&srv.store, invite).await {
                Ok(Some(join)) => return Ok(join),
                Ok(None) => {}
                // Single-use burn: any malformed/unauthenticated `.j` immediately aborts!
                Err(err) => bail!("pairing failed (invite burned): {err}"),
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!(
                    "the pairing QR code expired (codes work for 5 minutes); run `deadbolt pair --qr` again"
                );
            }
            tokio::select! {
                () = srv.join_arrived.notified() => {}
                () = tokio::time::sleep(remaining.min(Duration::from_millis(250))) => {}
                _ = conv.closed() => bail!("cancelled"),
            }
        } else if let Some(rem) = remote_store {
            match fetch_join(rem, invite).await {
                Ok(Some(join)) => return Ok(join),
                Ok(None) => {}
                Err(err) => bail!("pairing failed (invite burned): {err}"),
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!(
                    "the pairing QR code expired (codes work for 5 minutes); run `deadbolt pair --qr` again"
                );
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::KdfParams as CliKdf;
    use deadbolt_core::DeviceId;
    use deadbolt_mobile::{KdfParams as MobileKdf, MobileSession};
    use deadbolt_net::{Node, NodeConfig, PeerId};
    use deadbolt_proto::daemon::{FieldInput, Message};
    use tokio::io::AsyncBufReadExt;
    use tokio::sync::{mpsc, watch};

    const FAST_CLI_KDF: CliKdf = CliKdf {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };

    async fn test_mac_daemon(dir: &std::path::Path) -> Arc<Daemon> {
        let loaded = crate::daemon::session::Loaded::setup(
            dir,
            b"mac-passphrase",
            "Work Mac",
            FAST_CLI_KDF,
        )
        .unwrap();
        let daemon = Daemon::new(crate::daemon::tests::test_paths(dir), true, FAST_CLI_KDF);
        daemon.ready.send_replace(true);
        let node = Node::spawn(
            NodeConfig::local_only(loaded.node_key()),
            Arc::new(|_: &PeerId| false),
            crate::daemon::sync::Handler(daemon.clone()),
        )
        .await
        .unwrap();
        *daemon.session.lock().unwrap() = Some(crate::daemon::session::Session::new(
            loaded,
            node,
            daemon.next_epoch(),
        ));
        daemon
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mac_daemon_pairs_mobile_session_over_loopback_http_without_recover() {
        let mac_dir = tempfile::tempdir().unwrap();
        let phone_dir = tempfile::tempdir().unwrap();
        let daemon = test_mac_daemon(mac_dir.path()).await;

        let vault_id = daemon
            .with(|s| {
                let vid = s.create_vault("personal")?;
                deadbolt_engine::items::create(
                    s,
                    Some("personal"),
                    "login",
                    Some("GitHub".into()),
                    vec![
                        FieldInput {
                            name: "username".into(),
                            value: "sam".into(),
                            kind: None,
                        },
                        FieldInput {
                            name: "password".into(),
                            value: "gh-secret-999".into(),
                            kind: None,
                        },
                        FieldInput {
                            name: "url".into(),
                            value: "https://github.com".into(),
                            kind: None,
                        },
                    ],
                )?;
                Ok(vid)
            })
            .unwrap();
        let mac_dev = daemon.with(|s| Ok(s.id)).unwrap();

        let (srv_sock, client_sock) = tokio::net::UnixStream::pair().unwrap();
        let (_, write_half) = srv_sock.into_split();
        let (_closed_tx, closed_rx) = watch::channel(false);
        let (_ans_tx, ans_rx) = mpsc::channel(1);
        let conv = Conversation {
            write: tokio::sync::Mutex::new(write_half),
            answers: tokio::sync::Mutex::new(ans_rx),
            closed: closed_rx,
        };

        let daemon_bg = daemon.clone();
        let pair_task = tokio::spawn(async move {
            daemon_pair(
                &daemon_bg,
                &conv,
                "dbqr:local:127.0.0.1:0",
                Some("personal".into()),
            )
            .await
        });

        let mut lines = tokio::io::BufReader::new(client_sock).lines();
        let first_line = lines.next_line().await.unwrap().unwrap();
        let Message::Event {
            event: Event::Code { code: qr_uri },
        } = serde_json::from_str(&first_line).unwrap()
        else {
            panic!("expected Event::Code, got {first_line}");
        };
        assert!(qr_uri.starts_with("dbjoin1:"));
        let rendered = render_qr(&qr_uri, QrStyle::DarkOnLight).unwrap();
        assert!(!rendered.is_empty());

        let phone = MobileSession::setup_with_params(
            phone_dir.path(),
            "iphone-strong-passphrase-42",
            "Sam's iPhone",
            MobileKdf::FAST_TEST,
        )
        .unwrap();

        let preview = phone.inspect_qr_invite(qr_uri.clone(), 0).unwrap();
        assert_eq!(preview.vault_name, "personal");
        assert_eq!(preview.inviter_name, "Work Mac");
        assert!(preview.is_lan_transport);

        let joined_vault = phone.accept_qr_invite(qr_uri, 0).unwrap();
        assert_eq!(joined_vault.id, vault_id.to_string());
        assert_eq!(joined_vault.members, 2);

        let Reply::Device { vault, device } = pair_task.await.unwrap().unwrap() else {
            panic!("expected Reply::Device");
        };
        assert_eq!(vault.name, "personal");
        assert_eq!(vault.members, 2);
        assert_eq!(device.name.as_deref(), Some("Sam's iPhone"));

        let phone_dev = DeviceId::from_hex(&phone.device_id().unwrap()).unwrap();
        daemon
            .with(|s| {
                let held = s.vault(&vault_id);
                assert!(held.is_member(&mac_dev));
                assert!(held.is_member(&phone_dev));
                Ok(())
            })
            .unwrap();

        let phone_items = phone
            .list_items(None, Vec::new(), None, Vec::new(), false, false)
            .unwrap();
        assert_eq!(phone_items.len(), 1);
        assert_eq!(phone_items[0].label, "GitHub");

        daemon.lock().await;
    }

    #[tokio::test]
    async fn tampered_join_immediately_burns_single_use_qr_invite() {
        let mac_dir = tempfile::tempdir().unwrap();
        let daemon = test_mac_daemon(mac_dir.path()).await;
        let vault_id = daemon.with(|s| s.create_vault("personal")).unwrap();

        let (srv_sock, client_sock) = tokio::net::UnixStream::pair().unwrap();
        let (_, write_half) = srv_sock.into_split();
        let (_closed_tx, closed_rx) = watch::channel(false);
        let (_ans_tx, ans_rx) = mpsc::channel(1);
        let conv = Conversation {
            write: tokio::sync::Mutex::new(write_half),
            answers: tokio::sync::Mutex::new(ans_rx),
            closed: closed_rx,
        };

        let daemon_bg = daemon.clone();
        let pair_task = tokio::spawn(async move {
            daemon_pair(
                &daemon_bg,
                &conv,
                "dbqr:local:127.0.0.1:0",
                Some("personal".into()),
            )
            .await
        });

        let mut lines = tokio::io::BufReader::new(client_sock).lines();
        let first_line = lines.next_line().await.unwrap().unwrap();
        let Message::Event {
            event: Event::Code { code: qr_uri },
        } = serde_json::from_str(&first_line).unwrap()
        else {
            panic!("expected Event::Code");
        };
        let invite = QrInvite::decode(&qr_uri).unwrap();
        let store = invite.transport.open_store().unwrap();

        assert_eq!(
            store
                .put(
                    &invite.join_path(),
                    b"unauthenticated-garbage-payload",
                    true
                )
                .await
                .unwrap(),
            PutOutcome::Created
        );
        assert_eq!(
            store
                .put(&invite.join_path(), b"second-attempt", true)
                .await
                .unwrap(),
            PutOutcome::AlreadyExists
        );

        let err = pair_task.await.unwrap().unwrap_err();
        assert!(
            err.to_string().contains("invite burned"),
            "expected invite burned error, got: {err:#}"
        );
        assert_eq!(
            daemon
                .with(|s| Ok(s.vault(&vault_id).members().count()))
                .unwrap(),
            1
        );
        daemon.lock().await;
    }
}
