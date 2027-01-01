//! IP-pinned HTTP/HTTPS client with manual redirect re-evaluation and secret reconstruction (Phase 1 `P1.10`).

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use http::header::{HeaderName, HeaderValue};
use http::{Method, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls_pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::governance::{TrafficGovernance, now_timestamp_ms};
use crate::ssrf::is_blocked_ssrf_ip;
use crate::{
    ConnectRequest, ConnectionLimits, HttpRequestMeta, NetAuditEvent, NetAuditOutcome, NetDecision,
    NetErrno, NetError, NetLimits, NetworkPolicy, Protocol, SecretResolver,
};

const SECRET_PREFIX: &str = "{{POTEMKIN_SECRET:";
const SECRET_SUFFIX: &str = "}}";

/// Pluggable host DNS resolver used by [`HttpClient`] (overridable for deterministic tests).
#[async_trait]
pub trait DnsResolver: Send + Sync {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, NetError>;
}

struct TokioDnsResolver;

#[async_trait]
impl DnsResolver for TokioDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, NetError> {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| NetError::DnsResolution(format!("{host}:{port}: {e}")))?
            .collect();
        if addrs.is_empty() {
            return Err(NetError::DnsResolution(format!(
                "{host}:{port}: no addresses returned"
            )));
        }
        Ok(addrs)
    }
}

/// Mediated HTTP response returned by [`HttpClient`].
#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: StatusCode,
    pub headers: Vec<(String, String)>,
    pub body: Bytes,
}

/// IP-pinned HTTP/TLS client enforcing [`NetworkPolicy`] and manual redirect re-evaluation (Phase 1 `P1.10`).
pub struct HttpClient {
    policy: Arc<dyn NetworkPolicy>,
    tls_connector: Option<TlsConnector>,
    secret_resolver: Option<Arc<dyn SecretResolver>>,
    dns_resolver: Arc<dyn DnsResolver>,
    limits_override: Option<NetLimits>,
    fallback_governance: Arc<TrafficGovernance>,
}

impl HttpClient {
    pub fn new(policy: Arc<dyn NetworkPolicy>) -> Self {
        let root_store =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_connector = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .ok()
        .map(|builder| {
            let mut cfg = builder
                .with_root_certificates(root_store)
                .with_no_client_auth();
            cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            TlsConnector::from(Arc::new(cfg))
        });
        let fallback_governance = Arc::new(TrafficGovernance::new(policy.policy_limits()));
        Self {
            policy,
            tls_connector,
            secret_resolver: None,
            dns_resolver: Arc::new(TokioDnsResolver),
            limits_override: None,
            fallback_governance,
        }
    }

    pub fn with_secret_resolver(mut self, resolver: Arc<dyn SecretResolver>) -> Self {
        self.secret_resolver = Some(resolver);
        self
    }

    pub fn with_dns_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.dns_resolver = resolver;
        self
    }

    pub fn with_tls_config(mut self, config: Arc<rustls::ClientConfig>) -> Self {
        self.tls_connector = Some(TlsConnector::from(config));
        self
    }

    pub fn with_limits(mut self, limits: NetLimits) -> Self {
        self.fallback_governance = Arc::new(TrafficGovernance::new(limits.clone()));
        self.limits_override = Some(limits);
        self
    }

    pub fn policy(&self) -> &Arc<dyn NetworkPolicy> {
        &self.policy
    }

    /// Execute a mediated HTTP/HTTPS request with IP-pinning, SSRF checks, quotas, and manual redirects.
    pub async fn send(&self, req: http::Request<Full<Bytes>>) -> Result<HttpResponse, NetError> {
        let net_limits = self
            .limits_override
            .clone()
            .unwrap_or_else(|| self.policy.policy_limits());
        let max_redirects = net_limits.max_redirects;

        let (parts, body) = req.into_parts();
        let mut current_method = parts.method;
        let mut current_url = parts
            .uri
            .to_string()
            .parse::<url::Url>()
            .map_err(|e| NetError::InvalidUrl(e.to_string()))?;

        let mut current_headers = Vec::with_capacity(parts.headers.len());
        for (name, val) in &parts.headers {
            let val_str = val
                .to_str()
                .map_err(|_| NetError::Http(format!("non-ASCII header value for {name}")))?;
            current_headers.push((name.as_str().to_owned(), val_str.to_owned()));
        }

        let collected = match body.collect().await {
            Ok(c) => c,
            Err(infallible) => match infallible {},
        };
        let mut current_body = collected.to_bytes();

        for hop in 0..=max_redirects {
            let (protocol, host_for_connect, host_header_str, port, ip_literal) =
                validate_url_target(&current_url)?;

            let meta = HttpRequestMeta {
                method: current_method.as_str().to_owned(),
                url: current_url.clone(),
                headers: current_headers.clone(),
                body_len: Some(current_body.len() as u64),
            };

            let (conn_limits, inject_headers) = match self.policy.evaluate_http(&meta).await {
                NetDecision::Allow {
                    limits,
                    inject_headers,
                } => (limits, inject_headers),
                NetDecision::Deny {
                    reason,
                    posix_errno,
                } => {
                    return Err(map_deny_error(
                        reason,
                        posix_errno,
                        ip_literal,
                        &self.policy,
                    ));
                }
            };

            if let NetDecision::Deny {
                reason,
                posix_errno,
            } = self.policy.evaluate_dns(&host_for_connect).await
            {
                return Err(map_deny_error(
                    reason,
                    posix_errno,
                    ip_literal,
                    &self.policy,
                ));
            }

            let addrs = if let Some(ip) = ip_literal {
                vec![SocketAddr::new(ip, port)]
            } else {
                self.dns_resolver.resolve(&host_for_connect, port).await?
            };

            if addrs.is_empty() {
                return Err(NetError::DnsResolution(format!(
                    "{host_for_connect}:{port}: no addresses returned"
                )));
            }

            // Validate EVERY returned IP against SSRF + Connect policy before dialing or charging TX quota.
            for addr in &addrs {
                if !self.policy.allows_private_ips() && is_blocked_ssrf_ip(addr.ip()) {
                    let reason = format!(
                        "SSRF protection blocked resolved IP {} for {}",
                        addr.ip(),
                        host_for_connect
                    );
                    self.policy.on_audit(NetAuditEvent {
                        timestamp_ms: now_timestamp_ms(),
                        kind: "ssrf".to_owned(),
                        target: host_for_connect.clone(),
                        port: Some(addr.port()),
                        tx_bytes: 0,
                        rx_bytes: 0,
                        outcome: NetAuditOutcome::Denied { reason },
                    });
                    return Err(NetError::SsrfBlocked(addr.ip()));
                }

                let connect_req = ConnectRequest {
                    host: Some(host_for_connect.clone()),
                    ip: addr.ip(),
                    port: addr.port(),
                    protocol,
                };
                if let NetDecision::Deny {
                    reason,
                    posix_errno,
                } = self.policy.evaluate_connect(&connect_req).await
                {
                    return Err(map_deny_error(
                        reason,
                        posix_errno,
                        Some(addr.ip()),
                        &self.policy,
                    ));
                }
            }

            let pinned_addr = addrs[0];
            let socket_permit = self.acquire_socket_permit()?;

            let resolved_headers = self
                .build_outgoing_headers(&host_for_connect, &current_headers, &inject_headers)
                .await?;

            let tx_len = current_body.len() as u64;
            if tx_len > conn_limits.max_tx_bytes {
                self.emit_quota_audit("quota_tx", &host_for_connect, Some(port), tx_len, 0);
                return Err(NetError::QuotaExceeded(format!(
                    "connection TX byte limit ({}) exceeded",
                    conn_limits.max_tx_bytes
                )));
            }
            self.reserve_tx(&host_for_connect, port, tx_len)?;

            let host_header = format_host_header(&current_url, &host_header_str, port);
            let target_path = format_request_target(&current_url);

            let res = self
                .execute_pinned_request(
                    protocol,
                    pinned_addr,
                    &host_for_connect,
                    ip_literal,
                    &host_header,
                    &target_path,
                    &current_url,
                    &current_method,
                    &resolved_headers,
                    current_body.clone(),
                    &conn_limits,
                )
                .await?;

            let status = res.status();
            let raw_res_headers = extract_response_headers(res.headers(), &self.policy);

            if let Some(content_len) = res
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                && content_len > conn_limits.max_rx_bytes
            {
                self.emit_quota_audit(
                    "quota_rx",
                    &host_for_connect,
                    Some(port),
                    tx_len,
                    content_len,
                );
                return Err(NetError::QuotaExceeded(format!(
                    "connection RX byte limit ({}) exceeded",
                    conn_limits.max_rx_bytes
                )));
            }

            let mut conn_rx_bytes: u64 = 0;
            let mut rx_buf = Vec::new();
            let mut body_stream = res.into_body();
            while let Some(frame_res) =
                tokio::time::timeout(conn_limits.idle_timeout, body_stream.frame())
                    .await
                    .map_err(|_| NetError::Timeout)?
            {
                let frame = frame_res.map_err(|e| NetError::Http(e.to_string()))?;
                if let Some(chunk) = frame.data_ref() {
                    let chunk_len = chunk.len() as u64;
                    let next_rx = conn_rx_bytes
                        .checked_add(chunk_len)
                        .ok_or_else(|| NetError::QuotaExceeded("RX size overflow".to_owned()))?;
                    if next_rx > conn_limits.max_rx_bytes {
                        self.emit_quota_audit(
                            "quota_rx",
                            &host_for_connect,
                            Some(port),
                            tx_len,
                            next_rx,
                        );
                        return Err(NetError::QuotaExceeded(format!(
                            "connection RX byte limit ({}) exceeded",
                            conn_limits.max_rx_bytes
                        )));
                    }
                    self.reserve_rx(&host_for_connect, port, chunk_len)?;
                    conn_rx_bytes = next_rx;
                    rx_buf.extend_from_slice(chunk);
                }
            }

            self.policy.on_audit(NetAuditEvent {
                timestamp_ms: now_timestamp_ms(),
                kind: "http_transfer".to_owned(),
                target: host_for_connect.clone(),
                port: Some(port),
                tx_bytes: tx_len,
                rx_bytes: conn_rx_bytes,
                outcome: NetAuditOutcome::Allowed,
            });

            // Release socket permit before proceeding to any redirect hop.
            drop(socket_permit);

            if is_redirect_status(status) {
                if hop >= max_redirects {
                    return Err(NetError::TooManyRedirects);
                }
                let location = raw_res_headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                    .map(|(_, v)| v.as_str())
                    .ok_or_else(|| {
                        NetError::Http(format!("redirect status {status} missing Location header"))
                    })?;

                current_url = current_url
                    .join(location)
                    .map_err(|e| NetError::InvalidUrl(format!("invalid redirect Location: {e}")))?;

                // Strip auth, cookies, and secret handles before hopping to a new target.
                current_headers.retain(|(k, v)| {
                    let lower = k.to_ascii_lowercase();
                    !matches!(
                        lower.as_str(),
                        "authorization" | "proxy-authorization" | "cookie"
                    ) && !contains_secret_handle(v)
                });

                if matches!(
                    status,
                    StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND | StatusCode::SEE_OTHER
                ) && current_method != Method::GET
                    && current_method != Method::HEAD
                {
                    current_method = Method::GET;
                    current_body = Bytes::new();
                    current_headers.retain(|(k, _)| {
                        let lower = k.to_ascii_lowercase();
                        lower != "content-length" && lower != "content-type"
                    });
                }
                continue;
            }

            return Ok(HttpResponse {
                status,
                headers: raw_res_headers,
                body: Bytes::from(rx_buf),
            });
        }

        Err(NetError::TooManyRedirects)
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_pinned_request(
        &self,
        protocol: Protocol,
        pinned_addr: SocketAddr,
        host_for_sni: &str,
        ip_literal: Option<IpAddr>,
        host_header: &str,
        target_path: &str,
        full_url: &url::Url,
        method: &Method,
        headers: &[(String, Zeroizing<String>)],
        body: Bytes,
        conn_limits: &ConnectionLimits,
    ) -> Result<http::Response<hyper::body::Incoming>, NetError> {
        let tcp_stream =
            tokio::time::timeout(conn_limits.connect_timeout, TcpStream::connect(pinned_addr))
                .await
                .map_err(|_| NetError::Timeout)?
                .map_err(NetError::Io)?;

        match protocol {
            Protocol::Http => {
                let io = TokioIo::new(tcp_stream);
                let (mut sender, conn) = tokio::time::timeout(
                    conn_limits.connect_timeout,
                    hyper::client::conn::http1::handshake(io),
                )
                .await
                .map_err(|_| NetError::Timeout)?
                .map_err(|e| NetError::Http(e.to_string()))?;

                tokio::spawn(async move {
                    let _ = conn.await;
                });

                let req =
                    build_hyper_request(method, target_path, Some(host_header), headers, body)?;
                tokio::time::timeout(conn_limits.idle_timeout, sender.send_request(req))
                    .await
                    .map_err(|_| NetError::Timeout)?
                    .map_err(|e| NetError::Http(e.to_string()))
            }
            Protocol::Https => {
                let connector = self
                    .tls_connector
                    .as_ref()
                    .ok_or_else(|| NetError::Tls("TLS connector unavailable".to_owned()))?;

                let server_name = if let Some(ip) = ip_literal {
                    ServerName::IpAddress(ip.into())
                } else {
                    ServerName::try_from(host_for_sni.to_owned())
                        .map_err(|e| NetError::Tls(format!("invalid TLS SNI name: {e}")))?
                };

                let tls_stream = tokio::time::timeout(
                    conn_limits.connect_timeout,
                    connector.connect(server_name, tcp_stream),
                )
                .await
                .map_err(|_| NetError::Timeout)?
                .map_err(|e| NetError::Tls(e.to_string()))?;

                let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                let io = TokioIo::new(tls_stream);

                if is_h2 {
                    let (mut sender, conn) = tokio::time::timeout(
                        conn_limits.connect_timeout,
                        hyper::client::conn::http2::handshake(TokioExecutor::new(), io),
                    )
                    .await
                    .map_err(|_| NetError::Timeout)?
                    .map_err(|e| NetError::Http(e.to_string()))?;

                    tokio::spawn(async move {
                        let _ = conn.await;
                    });

                    let req = build_hyper_request(method, full_url.as_str(), None, headers, body)?;
                    tokio::time::timeout(conn_limits.idle_timeout, sender.send_request(req))
                        .await
                        .map_err(|_| NetError::Timeout)?
                        .map_err(|e| NetError::Http(e.to_string()))
                } else {
                    let (mut sender, conn) = tokio::time::timeout(
                        conn_limits.connect_timeout,
                        hyper::client::conn::http1::handshake(io),
                    )
                    .await
                    .map_err(|_| NetError::Timeout)?
                    .map_err(|e| NetError::Http(e.to_string()))?;

                    tokio::spawn(async move {
                        let _ = conn.await;
                    });

                    let req =
                        build_hyper_request(method, target_path, Some(host_header), headers, body)?;
                    tokio::time::timeout(conn_limits.idle_timeout, sender.send_request(req))
                        .await
                        .map_err(|_| NetError::Timeout)?
                        .map_err(|e| NetError::Http(e.to_string()))
                }
            }
            Protocol::Tcp | Protocol::Udp => Err(NetError::Unsupported(
                "HttpClient supports only HTTP/HTTPS protocols".to_owned(),
            )),
        }
    }

    async fn build_outgoing_headers(
        &self,
        host: &str,
        request_headers: &[(String, String)],
        inject_headers: &[(String, Zeroizing<String>)],
    ) -> Result<Vec<(String, Zeroizing<String>)>, NetError> {
        let policy_stripped: HashSet<String> = self
            .policy
            .stripped_request_headers()
            .into_iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        let injected_names: HashSet<String> = inject_headers
            .iter()
            .map(|(n, _)| n.to_ascii_lowercase())
            .collect();

        let mut out = Vec::with_capacity(request_headers.len() + inject_headers.len());

        for (name, val) in request_headers {
            let lower = name.to_ascii_lowercase();
            if is_hop_by_hop_or_host(&lower)
                || policy_stripped.contains(&lower)
                || injected_names.contains(&lower)
            {
                continue;
            }
            let resolved = resolve_secret_handles(self.secret_resolver.as_ref(), host, val).await?;
            out.push((name.clone(), resolved));
        }

        for (name, val) in inject_headers {
            let lower = name.to_ascii_lowercase();
            if is_hop_by_hop_or_host(&lower) {
                continue;
            }
            let resolved = resolve_secret_handles(self.secret_resolver.as_ref(), host, val).await?;
            out.push((name.clone(), resolved));
        }

        Ok(out)
    }

    fn acquire_socket_permit(&self) -> Result<Box<dyn Send + Sync>, NetError> {
        if let Some(permit) = self.policy.try_acquire_socket_permit()? {
            return Ok(permit);
        }
        match self.fallback_governance.try_acquire_socket() {
            Ok(permit) => Ok(Box::new(permit)),
            Err(e) => {
                self.emit_quota_audit("socket", "socket_pool", None, 0, 0);
                Err(e)
            }
        }
    }

    fn reserve_tx(&self, target: &str, port: u16, bytes: u64) -> Result<(), NetError> {
        self.policy.try_reserve_tx_bytes(bytes)?;
        if self.limits_override.is_some()
            && let Err(e) = self.fallback_governance.try_reserve_tx(bytes)
        {
            self.emit_quota_audit("quota_tx", target, Some(port), bytes, 0);
            return Err(e);
        }
        Ok(())
    }

    fn reserve_rx(&self, target: &str, port: u16, bytes: u64) -> Result<(), NetError> {
        self.policy.try_reserve_rx_bytes(bytes)?;
        if self.limits_override.is_some()
            && let Err(e) = self.fallback_governance.try_reserve_rx(bytes)
        {
            self.emit_quota_audit("quota_rx", target, Some(port), 0, bytes);
            return Err(e);
        }
        Ok(())
    }

    fn emit_quota_audit(
        &self,
        kind: &str,
        target: &str,
        port: Option<u16>,
        tx_bytes: u64,
        rx_bytes: u64,
    ) {
        self.policy.on_audit(NetAuditEvent {
            timestamp_ms: now_timestamp_ms(),
            kind: kind.to_owned(),
            target: target.to_owned(),
            port,
            tx_bytes,
            rx_bytes,
            outcome: NetAuditOutcome::QuotaExceeded,
        });
    }
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClient").finish_non_exhaustive()
    }
}

fn validate_url_target(
    url: &url::Url,
) -> Result<(Protocol, String, String, u16, Option<IpAddr>), NetError> {
    let protocol = match url.scheme() {
        "http" => Protocol::Http,
        "https" => Protocol::Https,
        other => {
            return Err(NetError::Unsupported(format!(
                "unsupported URL scheme: {other}"
            )));
        }
    };

    let host_header = url
        .host_str()
        .ok_or_else(|| NetError::InvalidUrl("URL missing host".to_owned()))?
        .to_owned();

    let (normalized_host, ip_literal) = match url.host() {
        Some(url::Host::Domain(d)) => {
            let trimmed = d.trim_end_matches('.').to_ascii_lowercase();
            (trimmed, None)
        }
        Some(url::Host::Ipv4(v4)) => {
            let ip = IpAddr::V4(v4);
            (ip.to_string(), Some(ip))
        }
        Some(url::Host::Ipv6(v6)) => {
            let ip = IpAddr::V6(v6);
            (ip.to_string(), Some(ip))
        }
        None => return Err(NetError::InvalidUrl("URL missing host".to_owned())),
    };

    let port = url
        .port_or_known_default()
        .ok_or_else(|| NetError::InvalidUrl("URL missing valid port".to_owned()))?;

    Ok((protocol, normalized_host, host_header, port, ip_literal))
}

fn map_deny_error(
    reason: String,
    posix_errno: NetErrno,
    ip: Option<IpAddr>,
    policy: &Arc<dyn NetworkPolicy>,
) -> NetError {
    if posix_errno == NetErrno::Ehostunreach
        && !policy.allows_private_ips()
        && let Some(addr) = ip
        && is_blocked_ssrf_ip(addr)
    {
        return NetError::SsrfBlocked(addr);
    }
    if posix_errno == NetErrno::Enobufs {
        if reason.contains("rate limit") {
            return NetError::RateLimited;
        }
        if reason.contains("quota") || reason.contains("limit") {
            return NetError::QuotaExceeded(reason);
        }
    }
    NetError::Denied {
        reason,
        errno: posix_errno,
    }
}

fn build_hyper_request(
    method: &Method,
    uri: &str,
    host_header: Option<&str>,
    headers: &[(String, Zeroizing<String>)],
    body: Bytes,
) -> Result<http::Request<Full<Bytes>>, NetError> {
    let mut builder = http::Request::builder().method(method.clone()).uri(uri);
    if let Some(host) = host_header {
        builder = builder.header(http::header::HOST, host);
    }
    for (name, val) in headers {
        let hdr_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| NetError::Http(format!("invalid header name {name}: {e}")))?;
        let hdr_val = HeaderValue::from_str(val)
            .map_err(|e| NetError::Http(format!("invalid header value for {name}: {e}")))?;
        builder = builder.header(hdr_name, hdr_val);
    }
    builder
        .body(Full::new(body))
        .map_err(|e| NetError::Http(e.to_string()))
}

fn extract_response_headers(
    headers: &http::HeaderMap,
    policy: &Arc<dyn NetworkPolicy>,
) -> Vec<(String, String)> {
    let stripped: HashSet<String> = policy
        .stripped_response_headers()
        .into_iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let mut out = Vec::with_capacity(headers.len());
    for (name, val) in headers {
        let lower = name.as_str().to_ascii_lowercase();
        if stripped.contains(&lower) {
            continue;
        }
        if let Ok(s) = val.to_str() {
            out.push((name.as_str().to_owned(), s.to_owned()));
        }
    }
    out
}

fn format_host_header(url: &url::Url, host_header_str: &str, port: u16) -> String {
    let default_port = match url.scheme() {
        "http" => 80,
        "https" => 443,
        _ => port,
    };
    if url.port().is_some() && port != default_port {
        format!("{host_header_str}:{port}")
    } else {
        host_header_str.to_owned()
    }
}

fn format_request_target(url: &url::Url) -> String {
    let path = if url.path().is_empty() {
        "/"
    } else {
        url.path()
    };
    match url.query() {
        Some(q) => format!("{path}?{q}"),
        None => path.to_owned(),
    }
}

fn is_hop_by_hop_or_host(lower_name: &str) -> bool {
    matches!(
        lower_name,
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn contains_secret_handle(value: &str) -> bool {
    if let Some(start) = value.find(SECRET_PREFIX) {
        let after_prefix = &value[start + SECRET_PREFIX.len()..];
        after_prefix.contains(SECRET_SUFFIX)
    } else {
        false
    }
}

async fn resolve_secret_handles(
    resolver: Option<&Arc<dyn SecretResolver>>,
    host: &str,
    value: &str,
) -> Result<Zeroizing<String>, NetError> {
    if !contains_secret_handle(value) {
        return Ok(Zeroizing::new(value.to_owned()));
    }
    let secret_resolver = resolver.ok_or_else(|| {
        NetError::SecretResolution(
            "secret handle found in request header but no SecretResolver is configured".to_owned(),
        )
    })?;

    let mut out = Zeroizing::new(String::with_capacity(value.len()));
    let mut rest = value;
    while let Some(start) = rest.find(SECRET_PREFIX) {
        out.push_str(&rest[..start]);
        let handle_start = &rest[start..];
        let name_start = &handle_start[SECRET_PREFIX.len()..];
        let Some(end_idx) = name_start.find(SECRET_SUFFIX) else {
            out.push_str(handle_start);
            rest = "";
            break;
        };
        let secret_name = &name_start[..end_idx];
        if secret_name.is_empty() {
            return Err(NetError::SecretResolution(
                "empty secret handle name".to_owned(),
            ));
        }
        let full_handle = &handle_start[..SECRET_PREFIX.len() + end_idx + SECRET_SUFFIX.len()];
        let resolved = secret_resolver.resolve_for_host(full_handle, host).await?;
        out.push_str(&resolved);
        rest = &name_start[end_idx + SECRET_SUFFIX.len()..];
    }
    out.push_str(rest);
    Ok(out)
}
