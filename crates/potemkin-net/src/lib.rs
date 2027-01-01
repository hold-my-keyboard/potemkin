//! Network policy enforcement, SSRF guards, traffic governance, and IP-pinned HTTP/TLS mediation.

mod governance;
#[cfg(feature = "native-http")]
mod http_client;
mod policy;
mod ssrf;

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

#[cfg(feature = "native-http")]
pub use http_client::{DnsResolver, HttpClient, HttpResponse};
pub use policy::{
    AllowlistPolicy, NetAuditSink, PolicyEngine, PolicyRule, RecordingAuditSink, RuleAction,
};

/// POSIX error equivalents returned on network policy denials.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NetErrno {
    Econnrefused,
    Ehostunreach,
    Eacces,
    Etimedout,
    Enobufs,
}

impl fmt::Display for NetErrno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = match self {
            Self::Econnrefused => "ECONNREFUSED",
            Self::Ehostunreach => "EHOSTUNREACH",
            Self::Eacces => "EACCES",
            Self::Etimedout => "ETIMEDOUT",
            Self::Enobufs => "ENOBUFS",
        };
        f.write_str(code)
    }
}

/// Transport / application protocol evaluated by [`NetworkPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
    Http,
    Https,
}

/// Connection metadata passed to [`NetworkPolicy::evaluate_connect`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectRequest {
    pub host: Option<String>,
    pub ip: IpAddr,
    pub port: u16,
    pub protocol: Protocol,
}

/// HTTP request metadata passed to [`NetworkPolicy::evaluate_http`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequestMeta {
    pub method: String,
    pub url: url::Url,
    pub headers: Vec<(String, String)>,
    pub body_len: Option<u64>,
}

/// Per-connection byte & timeout ceilings enforced by the mediator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionLimits {
    pub max_tx_bytes: u64,
    pub max_rx_bytes: u64,
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            max_tx_bytes: 1024 * 1024,
            max_rx_bytes: 4 * 1024 * 1024,
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(30),
        }
    }
}

/// Session-wide network traffic limits & rate-limiting budget.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetLimits {
    pub session_tx_bytes: u64,
    pub session_rx_bytes: u64,
    pub requests_per_sec: u32,
    pub burst: u32,
    pub max_concurrent_sockets: usize,
    pub max_redirects: u8,
    pub connection: ConnectionLimits,
}

impl Default for NetLimits {
    fn default() -> Self {
        Self {
            session_tx_bytes: 16 * 1024 * 1024,
            session_rx_bytes: 64 * 1024 * 1024,
            requests_per_sec: 10,
            burst: 20,
            max_concurrent_sockets: 32,
            max_redirects: 5,
            connection: ConnectionLimits::default(),
        }
    }
}

/// Policy evaluation result.
#[derive(Clone, Debug)]
pub enum NetDecision {
    Allow {
        limits: ConnectionLimits,
        /// Optional host-injected headers (e.g., reconstructed auth secrets).
        inject_headers: Vec<(String, Zeroizing<String>)>,
    },
    Deny {
        reason: String,
        posix_errno: NetErrno,
    },
}

/// Audit event outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetAuditOutcome {
    Allowed,
    Denied { reason: String },
    QuotaExceeded,
}

/// Structured audit record emitted by [`NetworkPolicy::on_audit`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetAuditEvent {
    pub timestamp_ms: u64,
    pub kind: String,
    pub target: String,
    pub port: Option<u16>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub outcome: NetAuditOutcome,
}

/// Errors produced by network mediation and policy evaluation.
#[derive(Debug, Error)]
pub enum NetError {
    #[error("network access denied ({errno}): {reason}")]
    Denied { reason: String, errno: NetErrno },
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("DNS resolution failed: {0}")]
    DnsResolution(String),
    #[error("SSRF policy blocked address {0}")]
    SsrfBlocked(IpAddr),
    #[error("network operation timed out")]
    Timeout,
    #[error("network quota exceeded: {0}")]
    QuotaExceeded(String),
    #[error("rate limit exceeded")]
    RateLimited,
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("too many redirects")]
    TooManyRedirects,
    #[error("secret resolution failed: {0}")]
    SecretResolution(String),
    #[error("unsupported network operation: {0}")]
    Unsupported(String),
}

/// Host-side secret handle resolver implemented over `potemkin-vault` by `potemkin-runtime`.
#[async_trait]
pub trait SecretResolver: Send + Sync {
    async fn resolve_for_host(
        &self,
        handle: &str,
        host: &str,
    ) -> Result<Zeroizing<String>, NetError>;
}

/// Pluggable host network policy governing DNS, sockets, HTTP, and audit telemetry.
#[async_trait]
pub trait NetworkPolicy: Send + Sync {
    async fn evaluate_dns(&self, host: &str) -> NetDecision;
    async fn evaluate_connect(&self, req: &ConnectRequest) -> NetDecision;
    async fn evaluate_http(&self, req: &HttpRequestMeta) -> NetDecision;
    fn on_audit(&self, event: NetAuditEvent);

    /// Effective session and connection limits enforced by the mediator.
    fn policy_limits(&self) -> NetLimits {
        NetLimits::default()
    }

    /// Whether private/loopback/reserved IPs are explicitly opted in (false by default).
    fn allows_private_ips(&self) -> bool {
        false
    }

    /// Lowercased request header names to strip before forwarding upstream.
    fn stripped_request_headers(&self) -> Vec<String> {
        Vec::new()
    }

    /// Lowercased response header names to strip before returning to the guest.
    fn stripped_response_headers(&self) -> Vec<String> {
        Vec::new()
    }

    /// Acquire a policy-managed concurrent socket permit if tracked by the policy.
    fn try_acquire_socket_permit(&self) -> Result<Option<Box<dyn Send + Sync>>, NetError> {
        Ok(None)
    }

    /// Reserve outgoing session TX bytes against the policy quota.
    fn try_reserve_tx_bytes(&self, _bytes: u64) -> Result<(), NetError> {
        Ok(())
    }

    /// Reserve incoming session RX bytes against the policy quota.
    fn try_reserve_rx_bytes(&self, _bytes: u64) -> Result<(), NetError> {
        Ok(())
    }
}

/// Default-deny policy blocking all DNS, socket, and HTTP operations.
#[derive(Clone, Debug, Default)]
pub struct DefaultDenyPolicy;

impl DefaultDenyPolicy {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl NetworkPolicy for DefaultDenyPolicy {
    async fn evaluate_dns(&self, host: &str) -> NetDecision {
        NetDecision::Deny {
            reason: format!("default-deny policy blocks DNS lookup for {host}"),
            posix_errno: NetErrno::Eacces,
        }
    }

    async fn evaluate_connect(&self, req: &ConnectRequest) -> NetDecision {
        NetDecision::Deny {
            reason: format!(
                "default-deny policy blocks {:?} connection to {}:{}",
                req.protocol, req.ip, req.port
            ),
            posix_errno: NetErrno::Econnrefused,
        }
    }

    async fn evaluate_http(&self, req: &HttpRequestMeta) -> NetDecision {
        NetDecision::Deny {
            reason: format!("default-deny policy blocks HTTP {} {}", req.method, req.url),
            posix_errno: NetErrno::Eacces,
        }
    }

    fn on_audit(&self, _event: NetAuditEvent) {}
}

/// Host/CIDR rule target for [`AllowlistPolicy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleTarget {
    ExactHost(String),
    WildcardDomain(String),
    Cidr(IpNet),
}
