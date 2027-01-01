use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use http::Method;
use http_body_util::Full;
use potemkin_net::{
    ConnectRequest, ConnectionLimits, HttpClient, NetAuditEvent, NetAuditOutcome, NetDecision,
    NetErrno, NetError, NetworkPolicy, Protocol,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Mutex as AsyncMutex;
use wasmtime::{Caller, Linker};

use super::{
    PythonBridgeHost, WASI_EACCES, WASI_EADDRINUSE, WASI_EADDRNOTAVAIL, WASI_EAGAIN, WASI_EBADF,
    WASI_ECANCELED, WASI_ECONNABORTED, WASI_ECONNREFUSED, WASI_ECONNRESET, WASI_EFAULT,
    WASI_EHOSTUNREACH, WASI_EINVAL, WASI_EIO, WASI_ELOOP, WASI_ENAMETOOLONG, WASI_ENOBUFS,
    WASI_EPERM, WASI_ETIMEDOUT, get_memory, read_guest_bytes, write_i32, write_u32,
};

const MAX_NET_REQ_BYTES: usize = 16 * 1024 * 1024;
const MAX_SOCKET_IO_CHUNK: usize = 64 * 1024;
const MAX_PENDING_NET_RESULTS: usize = 1024;

pub(crate) struct BridgeSocket {
    reader: Arc<AsyncMutex<OwnedReadHalf>>,
    writer: Arc<AsyncMutex<OwnedWriteHalf>>,
    limits: ConnectionLimits,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    target: String,
    port: u16,
    _permit: Option<Box<dyn Send + Sync>>,
}

#[derive(Deserialize)]
struct HttpBridgeRequest {
    method: String,
    url: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    body_b64: String,
}

#[derive(Serialize)]
struct HttpBridgeResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body_b64: String,
}

#[derive(Serialize)]
struct HttpBridgeError {
    error: String,
    errno: i32,
}

pub(crate) fn add_net_to_linker<T: PythonBridgeHost>(
    linker: &mut Linker<T>,
) -> Result<(), wasmtime::Error> {
    const M: &str = "potemkin_net";

    linker.func_wrap_async(
        M,
        "host_http_request",
        |mut caller: Caller<'_, T>, (req_ptr, req_len, out_len_ptr): (i32, i32, i32)| {
            Box::new(async move {
                let mem = get_memory(&mut caller)?;
                if caller.data().python_bridge().cancel.is_cancelled() {
                    return Ok(-WASI_ECANCELED);
                }
                if caller.data().python_bridge().net_result_count() >= MAX_PENDING_NET_RESULTS {
                    return Ok(-WASI_ENOBUFS);
                }

                let raw = match read_guest_bytes(&mem, &caller, req_ptr, req_len, MAX_NET_REQ_BYTES)
                {
                    Ok(b) => b,
                    Err(e) => return Ok(-e),
                };

                let Ok(text) = std::str::from_utf8(&raw) else {
                    return Ok(-WASI_EINVAL);
                };
                let Ok(req) = serde_json::from_str::<HttpBridgeRequest>(text) else {
                    return Ok(-WASI_EINVAL);
                };
                let Ok(body_bytes) = BASE64.decode(req.body_b64.as_bytes()) else {
                    return Ok(-WASI_EINVAL);
                };

                let http_client = Arc::clone(&caller.data().python_bridge().http_client);
                let cancel = caller.data().python_bridge().cancel.clone();
                let timeout_dur = caller.data().python_bridge().limits.wall_timeout;

                let json_bytes =
                    match execute_http(&http_client, req, body_bytes, cancel, timeout_dur).await {
                        Ok(ok_resp) => match serde_json::to_vec(&ok_resp) {
                            Ok(b) => b,
                            Err(_) => return Ok(-WASI_EIO),
                        },
                        Err(err_resp) => match serde_json::to_vec(&err_resp) {
                            Ok(b) => b,
                            Err(_) => return Ok(-WASI_EIO),
                        },
                    };

                let Ok(json_len_u32) = u32::try_from(json_bytes.len()) else {
                    return Ok(-WASI_ENAMETOOLONG);
                };

                let handle = match caller
                    .data_mut()
                    .python_bridge_mut()
                    .insert_net_result(json_bytes)
                {
                    Ok(h) => h,
                    Err(e) => return Ok(-e),
                };

                if write_u32(&mem, &mut caller, out_len_ptr, json_len_u32).is_err() {
                    let _ = caller
                        .data_mut()
                        .python_bridge_mut()
                        .take_net_result(handle);
                    return Ok(-WASI_EFAULT);
                }

                Ok(handle)
            })
        },
    )?;

    linker.func_wrap(
        M,
        "host_net_read",
        |mut caller: Caller<'_, T>,
         handle: i32,
         out_ptr: i32,
         out_cap: i32|
         -> wasmtime::Result<i32> {
            let mem = get_memory(&mut caller)?;
            if handle < 0 {
                return Ok(-WASI_EBADF);
            }
            let Ok(off) = u32::try_from(out_ptr) else {
                return Ok(-WASI_EFAULT);
            };
            let Ok(cap) = u32::try_from(out_cap) else {
                return Ok(-WASI_EINVAL);
            };

            let Some(bytes) = caller.data().python_bridge().peek_net_result(handle) else {
                return Ok(-WASI_EBADF);
            };
            if (cap as usize) < bytes.len() {
                return Ok(-WASI_ENOBUFS);
            }
            let Ok(written_i32) = i32::try_from(bytes.len()) else {
                return Ok(-WASI_ENAMETOOLONG);
            };
            if mem.write(&mut caller, off as usize, &bytes).is_err() {
                return Ok(-WASI_EFAULT);
            }
            let _ = caller
                .data_mut()
                .python_bridge_mut()
                .take_net_result(handle);
            Ok(written_i32)
        },
    )?;

    linker.func_wrap_async(
        M,
        "host_socket_connect",
        |mut caller: Caller<'_, T>,
         (host_ptr, host_len, port, out_err_ptr): (i32, i32, i32, i32)| {
            Box::new(async move {
                let mem = get_memory(&mut caller)?;
                if caller.data().python_bridge().cancel.is_cancelled() {
                    let _ = maybe_write_err(&mem, &mut caller, out_err_ptr, WASI_ECANCELED);
                    return Ok(-WASI_ECANCELED);
                }

                let Some(port_u16) = u16::try_from(port).ok().filter(|&p| p > 0) else {
                    let _ = maybe_write_err(&mem, &mut caller, out_err_ptr, WASI_EINVAL);
                    return Ok(-WASI_EINVAL);
                };

                let host_bytes = match read_guest_bytes(&mem, &caller, host_ptr, host_len, 4096) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = maybe_write_err(&mem, &mut caller, out_err_ptr, e);
                        return Ok(-e);
                    }
                };
                let Ok(host) = std::str::from_utf8(&host_bytes) else {
                    let _ = maybe_write_err(&mem, &mut caller, out_err_ptr, WASI_EINVAL);
                    return Ok(-WASI_EINVAL);
                };
                let host = host.trim().to_owned();
                if host.is_empty() {
                    let _ = maybe_write_err(&mem, &mut caller, out_err_ptr, WASI_EINVAL);
                    return Ok(-WASI_EINVAL);
                }

                let policy = Arc::clone(&caller.data().python_bridge().net);
                let active_sockets = caller.data().python_bridge().socket_count();
                if active_sockets >= policy.policy_limits().max_concurrent_sockets.max(1) {
                    let _ = maybe_write_err(&mem, &mut caller, out_err_ptr, WASI_ENOBUFS);
                    return Ok(-WASI_ENOBUFS);
                }

                let socket = match connect_with_policy(&policy, &host, port_u16).await {
                    Ok(sock) => sock,
                    Err(errno) => {
                        if maybe_write_err(&mem, &mut caller, out_err_ptr, errno).is_err() {
                            return Ok(-WASI_EFAULT);
                        }
                        return Ok(-errno);
                    }
                };

                let sock_id = match caller.data_mut().python_bridge_mut().insert_socket(socket) {
                    Ok(id) => id,
                    Err(errno) => {
                        if maybe_write_err(&mem, &mut caller, out_err_ptr, errno).is_err() {
                            return Ok(-WASI_EFAULT);
                        }
                        return Ok(-errno);
                    }
                };

                if maybe_write_err(&mem, &mut caller, out_err_ptr, 0).is_err() {
                    let _ = caller.data_mut().python_bridge_mut().remove_socket(sock_id);
                    return Ok(-WASI_EFAULT);
                }
                Ok(sock_id)
            })
        },
    )?;

    linker.func_wrap_async(
        M,
        "host_socket_send",
        |mut caller: Caller<'_, T>, (sock_id, data_ptr, data_len): (i32, i32, i32)| {
            Box::new(async move {
                let mem = get_memory(&mut caller)?;
                if caller.data().python_bridge().cancel.is_cancelled() {
                    return Ok(-WASI_ECANCELED);
                }
                let Some(sock) = caller.data().python_bridge().get_socket(sock_id) else {
                    return Ok(-WASI_EBADF);
                };
                let policy = Arc::clone(&caller.data().python_bridge().net);

                let data = match read_guest_bytes(&mem, &caller, data_ptr, data_len, 1024 * 1024) {
                    Ok(b) => b,
                    Err(e) => return Ok(-e),
                };
                if data.is_empty() {
                    return Ok(0);
                }

                let want_len = data.len() as u64;
                let prev_tx = sock.tx_bytes.load(Ordering::SeqCst);
                let Some(next_tx) = prev_tx.checked_add(want_len) else {
                    return Ok(-WASI_ENOBUFS);
                };
                if next_tx > sock.limits.max_tx_bytes {
                    policy.on_audit(NetAuditEvent {
                        timestamp_ms: now_ms(),
                        kind: "quota_tx".to_owned(),
                        target: sock.target.clone(),
                        port: Some(sock.port),
                        tx_bytes: next_tx,
                        rx_bytes: sock.rx_bytes.load(Ordering::SeqCst),
                        outcome: NetAuditOutcome::QuotaExceeded,
                    });
                    return Ok(-WASI_ENOBUFS);
                }
                if policy.try_reserve_tx_bytes(want_len).is_err() {
                    policy.on_audit(NetAuditEvent {
                        timestamp_ms: now_ms(),
                        kind: "quota_tx".to_owned(),
                        target: sock.target.clone(),
                        port: Some(sock.port),
                        tx_bytes: want_len,
                        rx_bytes: 0,
                        outcome: NetAuditOutcome::QuotaExceeded,
                    });
                    return Ok(-WASI_ENOBUFS);
                }

                let mut writer = sock.writer.lock().await;
                let write_res =
                    tokio::time::timeout(sock.limits.idle_timeout, writer.write(&data)).await;
                match write_res {
                    Ok(Ok(n)) => {
                        sock.tx_bytes.fetch_add(n as u64, Ordering::SeqCst);
                        policy.on_audit(NetAuditEvent {
                            timestamp_ms: now_ms(),
                            kind: "tcp_send".to_owned(),
                            target: sock.target.clone(),
                            port: Some(sock.port),
                            tx_bytes: n as u64,
                            rx_bytes: 0,
                            outcome: NetAuditOutcome::Allowed,
                        });
                        Ok(i32::try_from(n).unwrap_or(i32::MAX))
                    }
                    Ok(Err(e)) => Ok(-map_io_err(&e)),
                    Err(_) => Ok(-WASI_ETIMEDOUT),
                }
            })
        },
    )?;

    linker.func_wrap_async(
        M,
        "host_socket_recv",
        |mut caller: Caller<'_, T>, (sock_id, out_ptr, out_cap): (i32, i32, i32)| {
            Box::new(async move {
                let mem = get_memory(&mut caller)?;
                if caller.data().python_bridge().cancel.is_cancelled() {
                    return Ok(-WASI_ECANCELED);
                }
                let Ok(off) = u32::try_from(out_ptr) else {
                    return Ok(-WASI_EFAULT);
                };
                let Ok(cap_u32) = u32::try_from(out_cap) else {
                    return Ok(-WASI_EINVAL);
                };
                if cap_u32 == 0 {
                    return Ok(0);
                }
                let Some(sock) = caller.data().python_bridge().get_socket(sock_id) else {
                    return Ok(-WASI_EBADF);
                };
                let policy = Arc::clone(&caller.data().python_bridge().net);

                let cur_rx = sock.rx_bytes.load(Ordering::SeqCst);
                let remaining = sock.limits.max_rx_bytes.saturating_sub(cur_rx);
                if remaining == 0 {
                    policy.on_audit(NetAuditEvent {
                        timestamp_ms: now_ms(),
                        kind: "quota_rx".to_owned(),
                        target: sock.target.clone(),
                        port: Some(sock.port),
                        tx_bytes: sock.tx_bytes.load(Ordering::SeqCst),
                        rx_bytes: cur_rx,
                        outcome: NetAuditOutcome::QuotaExceeded,
                    });
                    return Ok(-WASI_ENOBUFS);
                }

                let read_len = (cap_u32 as usize)
                    .min(MAX_SOCKET_IO_CHUNK)
                    .min(usize::try_from(remaining).unwrap_or(usize::MAX));
                let mut buf = vec![0u8; read_len];

                let read_res = {
                    let mut reader = sock.reader.lock().await;
                    tokio::time::timeout(sock.limits.idle_timeout, reader.read(&mut buf)).await
                };

                match read_res {
                    Ok(Ok(0)) => Ok(0),
                    Ok(Ok(n)) => {
                        if policy.try_reserve_rx_bytes(n as u64).is_err() {
                            policy.on_audit(NetAuditEvent {
                                timestamp_ms: now_ms(),
                                kind: "quota_rx".to_owned(),
                                target: sock.target.clone(),
                                port: Some(sock.port),
                                tx_bytes: 0,
                                rx_bytes: n as u64,
                                outcome: NetAuditOutcome::QuotaExceeded,
                            });
                            return Ok(-WASI_ENOBUFS);
                        }
                        if mem.write(&mut caller, off as usize, &buf[..n]).is_err() {
                            return Ok(-WASI_EFAULT);
                        }
                        sock.rx_bytes.fetch_add(n as u64, Ordering::SeqCst);
                        policy.on_audit(NetAuditEvent {
                            timestamp_ms: now_ms(),
                            kind: "tcp_recv".to_owned(),
                            target: sock.target.clone(),
                            port: Some(sock.port),
                            tx_bytes: 0,
                            rx_bytes: n as u64,
                            outcome: NetAuditOutcome::Allowed,
                        });
                        Ok(i32::try_from(n).unwrap_or(i32::MAX))
                    }
                    Ok(Err(e)) => Ok(-map_io_err(&e)),
                    Err(_) => Ok(-WASI_ETIMEDOUT),
                }
            })
        },
    )?;

    linker.func_wrap(
        M,
        "host_socket_close",
        |mut caller: Caller<'_, T>, sock_id: i32| -> i32 {
            if caller.data_mut().python_bridge_mut().remove_socket(sock_id) {
                0
            } else {
                -WASI_EBADF
            }
        },
    )?;

    Ok(())
}

fn maybe_write_err<T: PythonBridgeHost>(
    mem: &wasmtime::Memory,
    caller: &mut Caller<'_, T>,
    out_err_ptr: i32,
    errno: i32,
) -> Result<(), i32> {
    if out_err_ptr == 0 {
        return Ok(());
    }
    write_i32(mem, caller, out_err_ptr, errno)
}

async fn execute_http(
    client: &HttpClient,
    req: HttpBridgeRequest,
    body_bytes: Vec<u8>,
    cancel: crate::CancellationToken,
    timeout_dur: Option<std::time::Duration>,
) -> Result<HttpBridgeResponse, HttpBridgeError> {
    let method = Method::from_bytes(req.method.trim().as_bytes()).map_err(|e| HttpBridgeError {
        error: format!("invalid HTTP method: {e}"),
        errno: WASI_EINVAL,
    })?;

    let mut builder = http::Request::builder().method(method).uri(&req.url);
    for (k, v) in &req.headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    let http_req = builder
        .body(Full::new(Bytes::from(body_bytes)))
        .map_err(|e| HttpBridgeError {
            error: format!("invalid HTTP request: {e}"),
            errno: WASI_EINVAL,
        })?;

    let resp = tokio::select! {
        _ = cancel.cancelled() => {
            return Err(HttpBridgeError {
                error: "execution cancelled".to_owned(),
                errno: WASI_ECANCELED,
            });
        }
        _ = async {
            match timeout_dur {
                Some(d) => tokio::time::sleep(d).await,
                None => std::future::pending::<()>().await,
            }
        } => {
            return Err(HttpBridgeError {
                error: "HTTP request timed out".to_owned(),
                errno: WASI_ETIMEDOUT,
            });
        }
        res = client.send(http_req) => res.map_err(|e| HttpBridgeError {
            errno: map_net_error_to_wasi(&e),
            error: e.to_string(),
        })?,
    };

    Ok(HttpBridgeResponse {
        status: resp.status.as_u16(),
        headers: resp.headers,
        body_b64: BASE64.encode(&resp.body),
    })
}

async fn connect_with_policy(
    policy: &Arc<dyn NetworkPolicy>,
    host: &str,
    port: u16,
) -> Result<BridgeSocket, i32> {
    let trimmed_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);

    let (addrs, hostname_for_policy): (Vec<SocketAddr>, Option<String>) =
        if let Ok(ip) = trimmed_host.parse::<IpAddr>() {
            let norm = normalize_ip(ip);
            (vec![SocketAddr::new(norm, port)], None)
        } else {
            if let NetDecision::Deny {
                reason,
                posix_errno,
            } = policy.evaluate_dns(trimmed_host).await
            {
                policy.on_audit(NetAuditEvent {
                    timestamp_ms: now_ms(),
                    kind: "dns".to_owned(),
                    target: trimmed_host.to_owned(),
                    port: Some(port),
                    tx_bytes: 0,
                    rx_bytes: 0,
                    outcome: NetAuditOutcome::Denied { reason },
                });
                return Err(map_net_errno(posix_errno));
            }

            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((trimmed_host, port))
                .await
                .map_err(|_| WASI_EHOSTUNREACH)?
                .map(|sa| SocketAddr::new(normalize_ip(sa.ip()), sa.port()))
                .collect();
            if resolved.is_empty() {
                return Err(WASI_EHOSTUNREACH);
            }
            policy.on_audit(NetAuditEvent {
                timestamp_ms: now_ms(),
                kind: "dns".to_owned(),
                target: trimmed_host.to_owned(),
                port: Some(port),
                tx_bytes: 0,
                rx_bytes: 0,
                outcome: NetAuditOutcome::Allowed,
            });
            (resolved, Some(trimmed_host.to_owned()))
        };

    let mut chosen_limits: Option<ConnectionLimits> = None;
    for addr in &addrs {
        if !policy.allows_private_ips() && is_blocked_ssrf_ip(addr.ip()) {
            let reason = format!("SSRF protection blocked {} for {}", addr.ip(), host);
            policy.on_audit(NetAuditEvent {
                timestamp_ms: now_ms(),
                kind: "ssrf".to_owned(),
                target: host.to_owned(),
                port: Some(addr.port()),
                tx_bytes: 0,
                rx_bytes: 0,
                outcome: NetAuditOutcome::Denied { reason },
            });
            return Err(WASI_EACCES);
        }

        let req = ConnectRequest {
            host: hostname_for_policy.clone(),
            ip: addr.ip(),
            port: addr.port(),
            protocol: Protocol::Tcp,
        };
        match policy.evaluate_connect(&req).await {
            NetDecision::Allow { limits, .. } => {
                if chosen_limits.is_none() {
                    chosen_limits = Some(limits);
                }
            }
            NetDecision::Deny {
                reason,
                posix_errno,
            } => {
                policy.on_audit(NetAuditEvent {
                    timestamp_ms: now_ms(),
                    kind: "tcp_connect".to_owned(),
                    target: host.to_owned(),
                    port: Some(addr.port()),
                    tx_bytes: 0,
                    rx_bytes: 0,
                    outcome: NetAuditOutcome::Denied { reason },
                });
                return Err(map_net_errno(posix_errno));
            }
        }
    }

    let limits = chosen_limits.unwrap_or_else(|| policy.policy_limits().connection);
    let permit = policy
        .try_acquire_socket_permit()
        .map_err(|e| map_net_error_to_wasi(&e))?;

    let pinned_addr = addrs[0];
    let stream = tokio::time::timeout(limits.connect_timeout, TcpStream::connect(pinned_addr))
        .await
        .map_err(|_| WASI_ETIMEDOUT)?
        .map_err(|e| map_io_err(&e))?;

    policy.on_audit(NetAuditEvent {
        timestamp_ms: now_ms(),
        kind: "tcp_connect".to_owned(),
        target: host.to_owned(),
        port: Some(pinned_addr.port()),
        tx_bytes: 0,
        rx_bytes: 0,
        outcome: NetAuditOutcome::Allowed,
    });

    let (read_half, write_half) = stream.into_split();
    Ok(BridgeSocket {
        reader: Arc::new(AsyncMutex::new(read_half)),
        writer: Arc::new(AsyncMutex::new(write_half)),
        limits,
        tx_bytes: AtomicU64::new(0),
        rx_bytes: AtomicU64::new(0),
        target: host.to_owned(),
        port: pinned_addr.port(),
        _permit: permit,
    })
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    let is_this_network = oct[0] == 0;
    let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
    let is_reserved_high = oct[0] >= 240;

    is_this_network
        || v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || is_cgnat
        || is_reserved_high
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped);
    }

    let seg = v6.segments();

    if seg[..6] == [0, 0, 0, 0, 0, 0] {
        if v6.is_unspecified() || v6.is_loopback() {
            return true;
        }
        let embedded = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            seg[6] as u8,
            (seg[7] >> 8) as u8,
            seg[7] as u8,
        );
        return is_blocked_ipv4(embedded);
    }

    if seg[0] == 0x0064 && seg[1] == 0xff9b && (seg[2..6] == [0, 0, 0, 0] || seg[2] == 0x0001) {
        let embedded = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            seg[6] as u8,
            (seg[7] >> 8) as u8,
            seg[7] as u8,
        );
        if is_blocked_ipv4(embedded) {
            return true;
        }
    }

    if seg[0] == 0x2002 {
        let embedded = Ipv4Addr::new(
            (seg[1] >> 8) as u8,
            seg[1] as u8,
            (seg[2] >> 8) as u8,
            seg[2] as u8,
        );
        if is_blocked_ipv4(embedded) {
            return true;
        }
    }

    let is_site_local = (seg[0] & 0xffc0) == 0xfec0;

    v6.is_loopback()
        || v6.is_multicast()
        || v6.is_unspecified()
        || v6.is_unique_local()
        || v6.is_unicast_link_local()
        || is_site_local
}

fn map_net_errno(errno: NetErrno) -> i32 {
    match errno {
        NetErrno::Econnrefused => WASI_ECONNREFUSED,
        NetErrno::Ehostunreach => WASI_EHOSTUNREACH,
        NetErrno::Eacces => WASI_EACCES,
        NetErrno::Etimedout => WASI_ETIMEDOUT,
        NetErrno::Enobufs => WASI_ENOBUFS,
    }
}

fn map_net_error_to_wasi(err: &NetError) -> i32 {
    match err {
        NetError::Denied { errno, .. } => map_net_errno(*errno),
        NetError::SsrfBlocked(_) => WASI_EACCES,
        NetError::InvalidUrl(_) => WASI_EINVAL,
        NetError::DnsResolution(_) => WASI_EHOSTUNREACH,
        NetError::Timeout => WASI_ETIMEDOUT,
        NetError::QuotaExceeded(_) => WASI_ENOBUFS,
        NetError::RateLimited => WASI_EAGAIN,
        NetError::Tls(_) => WASI_ECONNRESET,
        NetError::Http(_) => WASI_EIO,
        NetError::Io(e) => map_io_err(e),
        NetError::TooManyRedirects => WASI_ELOOP,
        NetError::SecretResolution(_) => WASI_EACCES,
        NetError::Unsupported(_) => WASI_EPERM,
    }
}

fn map_io_err(err: &io::Error) -> i32 {
    match err.kind() {
        io::ErrorKind::AddrInUse => WASI_EADDRINUSE,
        io::ErrorKind::AddrNotAvailable => WASI_EADDRNOTAVAIL,
        io::ErrorKind::ConnectionAborted => WASI_ECONNABORTED,
        io::ErrorKind::ConnectionRefused => WASI_ECONNREFUSED,
        io::ErrorKind::ConnectionReset => WASI_ECONNRESET,
        io::ErrorKind::InvalidInput => WASI_EINVAL,
        io::ErrorKind::OutOfMemory => WASI_ENOBUFS,
        io::ErrorKind::PermissionDenied => WASI_EACCES,
        io::ErrorKind::TimedOut => WASI_ETIMEDOUT,
        io::ErrorKind::WouldBlock => WASI_EAGAIN,
        _ => WASI_EIO,
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
