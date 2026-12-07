use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use deadbolt_core::VaultId;
use deadbolt_mobile::pair::{PairTransport, QrInvite};
use deadbolt_mobile::remote::is_allowed_lan_ip;
use deadbolt_remote::{MemObjStore, ObjStore, PutOutcome};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore, watch};
use tokio::task::JoinSet;

const MAX_HTTP_PUT_BODY: usize = 256 * 1024;
const MAX_LAN_CONCURRENT_CONNS: usize = 8;
const LAN_CONN_TIMEOUT: Duration = Duration::from_secs(15);
const LAN_HEADER_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn detect_lan_ip() -> Result<IpAddr> {
    // Probe default route first (`1.1.1.1:80` sends zero packets over UDP and
    // selects the primary outgoing interface rather than a local VM bridge),
    // then fall back to common RFC 1918 gateway subnets for offline LANs.
    let probe_targets = [
        "1.1.1.1:80",
        "192.168.4.1:80",
        "192.168.1.1:80",
        "192.168.0.1:80",
        "10.0.0.1:80",
        "172.16.0.1:80",
    ];
    for target in probe_targets {
        if let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            && sock.connect(target).is_ok()
            && let Ok(local) = sock.local_addr()
            && let IpAddr::V4(v4) = local.ip()
            && v4.is_private()
            && is_allowed_lan_ip(IpAddr::V4(v4))
        {
            return Ok(IpAddr::V4(v4));
        }
    }
    for target in probe_targets {
        if let Ok(sock) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            && sock.connect(target).is_ok()
            && let Ok(local) = sock.local_addr()
            && !local.ip().is_loopback()
            && is_allowed_lan_ip(local.ip())
        {
            return Ok(local.ip());
        }
    }
    bail!(
        "could not detect a private RFC 1918 LAN IPv4 address; pass `--local <lan-ip>:0` (or `127.0.0.1:0` for iOS Simulator)"
    )
}

pub(super) struct LanState {
    pub(super) store: MemObjStore,
    vault_str: String,
    offer_path: String,
    join_path: String,
    welcome_path: String,
    /// Irreversible server-side single-use burn flag for `.j` PUTs.
    pub(super) join_burned: AtomicBool,
    pub(super) join_arrived: Notify,
    pub(super) welcome_fetched: Notify,
    pub(super) welcome_deleted: Notify,
}

pub(super) struct LanPairServer {
    pub(super) state: Arc<LanState>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl LanPairServer {
    pub(super) async fn shutdown(&mut self) {
        self.shutdown_tx.send_replace(true);
        if let Some(task) = self.task.take() {
            drop(tokio::time::timeout(Duration::from_secs(2), task).await);
        }
    }
}

impl Drop for LanPairServer {
    fn drop(&mut self) {
        self.shutdown_tx.send_replace(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

pub(super) async fn spawn_lan_server_with_invite(
    bind_addr: SocketAddr,
    advertise_ip: Option<IpAddr>,
    primary_vault: VaultId,
    now_unix: u64,
    ttl_secs: u64,
) -> Result<(LanPairServer, QrInvite)> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("binding local pairing HTTP server on {bind_addr}"))?;
    let bound = listener.local_addr()?;
    let host_ip = match advertise_ip {
        Some(ip) => ip,
        None if bound.ip().is_unspecified() => detect_lan_ip()?,
        None => bound.ip(),
    };
    if !is_allowed_lan_ip(host_ip) {
        bail!("refusing non-LAN pairing IP {host_ip}");
    }
    let host_str = match host_ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    let url = format!("http://{host_str}:{}/", bound.port());
    let invite = QrInvite::generate(
        primary_vault,
        PairTransport::LanHttp { url },
        now_unix,
        ttl_secs,
    )
    .map_err(|e| anyhow!(e.to_string()))?;

    let state = Arc::new(LanState {
        store: MemObjStore::new(),
        vault_str: primary_vault.to_string(),
        offer_path: invite.offer_path(),
        join_path: invite.join_path(),
        welcome_path: invite.welcome_path(),
        join_burned: AtomicBool::new(false),
        join_arrived: Notify::new(),
        welcome_fetched: Notify::new(),
        welcome_deleted: Notify::new(),
    });
    let sem = Arc::new(Semaphore::new(MAX_LAN_CONCURRENT_CONNS));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let srv_state = state.clone();

    let task = tokio::spawn(async move {
        let mut conns = JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.wait_for(|stop| *stop) => break,
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    let Ok(permit) = sem.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let st = srv_state.clone();
                    conns.spawn(async move {
                        let _permit = permit;
                        let svc = service_fn(move |req| handle_lan_http(st.clone(), req));
                        let mut builder = http1::Builder::new();
                        builder.timer(TokioTimer::new());
                        builder.header_read_timeout(Some(LAN_HEADER_TIMEOUT));
                        builder.keep_alive(false);
                        let serve = builder.serve_connection(TokioIo::new(stream), svc);
                        drop(tokio::time::timeout(LAN_CONN_TIMEOUT, serve).await);
                    });
                }
            }
        }
        conns.abort_all();
        while conns.join_next().await.is_some() {}
    });

    Ok((
        LanPairServer {
            state,
            shutdown_tx,
            task: Some(task),
        },
        invite,
    ))
}

async fn handle_lan_http(
    state: Arc<LanState>,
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
    let raw_path = parts.uri.path();
    if raw_path.contains("..") {
        return reply(StatusCode::BAD_REQUEST, Vec::new());
    }
    let rel = raw_path.trim_start_matches('/');

    // Allow MKCOL ONLY on the exact ancestor collections of `<primary_vault>/a/`.
    if parts.method.as_str() == "MKCOL" {
        let trimmed = rel.trim_end_matches('/');
        let allowed_col = trimmed.is_empty()
            || trimmed == state.vault_str
            || trimmed == format!("{}/a", state.vault_str);
        return if allowed_col {
            reply(StatusCode::CREATED, Vec::new())
        } else {
            reply(StatusCode::NOT_FOUND, Vec::new())
        };
    }

    // Allow ONLY this invite's exact canonical `.o`, `.j`, and `.w` object names!
    let is_offer = rel == state.offer_path;
    let is_join = rel == state.join_path;
    let is_welcome = rel == state.welcome_path;
    if !(is_offer || is_join || is_welcome) {
        return reply(StatusCode::NOT_FOUND, Vec::new());
    }

    match parts.method {
        Method::GET => match state.store.get(rel, None).await {
            Ok(Some(bytes)) => {
                if is_welcome {
                    state.welcome_fetched.notify_waiters();
                }
                reply(StatusCode::OK, bytes)
            }
            Ok(None) => reply(StatusCode::NOT_FOUND, Vec::new()),
            Err(_) => reply(StatusCode::BAD_REQUEST, Vec::new()),
        },
        Method::PUT => {
            if !is_join {
                return reply(StatusCode::FORBIDDEN, Vec::new());
            }
            let Ok(Ok(collected)) = tokio::time::timeout(
                LAN_CONN_TIMEOUT,
                Limited::new(body, MAX_HTTP_PUT_BODY).collect(),
            )
            .await
            else {
                return reply(StatusCode::PAYLOAD_TOO_LARGE, Vec::new());
            };
            let data = collected.to_bytes();
            // Enforce irreversible single-use create-only server-side
            // regardless of whether the client sent `If-None-Match: *`!
            if state.join_burned.swap(true, Ordering::SeqCst) {
                return reply(StatusCode::PRECONDITION_FAILED, Vec::new());
            }
            match state.store.put(rel, &data, true).await {
                Ok(PutOutcome::Created) => {
                    state.join_arrived.notify_waiters();
                    reply(StatusCode::CREATED, Vec::new())
                }
                Ok(PutOutcome::AlreadyExists) => reply(StatusCode::PRECONDITION_FAILED, Vec::new()),
                Err(_) => reply(StatusCode::BAD_REQUEST, Vec::new()),
            }
        }
        Method::DELETE => {
            // Forbid unauthenticated DELETE on `.o` or `.j` (only `.w`
            // acknowledgment cleanup is permitted, and `join_burned` stays latched).
            if !is_welcome {
                return reply(StatusCode::FORBIDDEN, Vec::new());
            }
            drop(state.store.delete(rel).await);
            state.welcome_deleted.notify_waiters();
            reply(StatusCode::NO_CONTENT, Vec::new())
        }
        _ => reply(StatusCode::METHOD_NOT_ALLOWED, Vec::new()),
    }
}
