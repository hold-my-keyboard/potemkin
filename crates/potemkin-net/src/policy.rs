//! Ordered allow/deny network policy engine and audit sinks (Phase 1 `P1.7`–`P1.9`).

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use ipnet::IpNet;
use zeroize::Zeroizing;

use crate::governance::{TrafficGovernance, now_timestamp_ms};
use crate::ssrf::is_blocked_ssrf_ip;
use crate::{
    ConnectRequest, HttpRequestMeta, NetAuditEvent, NetAuditOutcome, NetDecision, NetErrno,
    NetError, NetLimits, NetworkPolicy, Protocol, RuleTarget,
};

/// Sink receiving structured [`NetAuditEvent`] telemetry.
pub trait NetAuditSink: Send + Sync {
    fn on_audit(&self, event: NetAuditEvent);
}

struct FnAuditSink<F>(F);

impl<F> NetAuditSink for FnAuditSink<F>
where
    F: Fn(NetAuditEvent) + Send + Sync,
{
    fn on_audit(&self, event: NetAuditEvent) {
        (self.0)(event);
    }
}

/// Thread-safe in-memory [`NetAuditSink`] recording emitted events for inspection.
#[derive(Debug, Default)]
pub struct RecordingAuditSink {
    events: Mutex<Vec<NetAuditEvent>>,
}

impl RecordingAuditSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> Vec<NetAuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn clear(&self) {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

impl NetAuditSink for RecordingAuditSink {
    fn on_audit(&self, event: NetAuditEvent) {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event);
    }
}

/// Action taken when a [`PolicyRule`] matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleAction {
    Allow,
    Deny,
}

/// Single ordered rule in [`AllowlistPolicy`] / [`PolicyEngine`].
#[derive(Clone, Debug)]
pub struct PolicyRule {
    pub action: RuleAction,
    pub target: Option<RuleTarget>,
    pub ports: Vec<u16>,
    pub protocols: Vec<Protocol>,
    pub path_prefixes: Vec<String>,
    pub inject_headers: Vec<(String, Zeroizing<String>)>,
}

impl PolicyRule {
    pub fn allow(target: RuleTarget) -> Self {
        Self {
            action: RuleAction::Allow,
            target: Some(normalize_rule_target(target)),
            ports: Vec::new(),
            protocols: Vec::new(),
            path_prefixes: Vec::new(),
            inject_headers: Vec::new(),
        }
    }

    pub fn deny(target: RuleTarget) -> Self {
        Self {
            action: RuleAction::Deny,
            target: Some(normalize_rule_target(target)),
            ports: Vec::new(),
            protocols: Vec::new(),
            path_prefixes: Vec::new(),
            inject_headers: Vec::new(),
        }
    }

    pub fn allow_any() -> Self {
        Self {
            action: RuleAction::Allow,
            target: None,
            ports: Vec::new(),
            protocols: Vec::new(),
            path_prefixes: Vec::new(),
            inject_headers: Vec::new(),
        }
    }

    pub fn deny_any() -> Self {
        Self {
            action: RuleAction::Deny,
            target: None,
            ports: Vec::new(),
            protocols: Vec::new(),
            path_prefixes: Vec::new(),
            inject_headers: Vec::new(),
        }
    }

    pub fn with_port(mut self, port: u16) -> Self {
        self.ports.push(port);
        self
    }

    pub fn with_ports(mut self, ports: impl IntoIterator<Item = u16>) -> Self {
        self.ports.extend(ports);
        self
    }

    pub fn with_protocol(mut self, protocol: Protocol) -> Self {
        self.protocols.push(protocol);
        self
    }

    pub fn with_protocols(mut self, protocols: impl IntoIterator<Item = Protocol>) -> Self {
        self.protocols.extend(protocols);
        self
    }

    pub fn with_path_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.path_prefixes.push(prefix.into());
        self
    }

    pub fn with_inject_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.inject_headers
            .push((name.into(), Zeroizing::new(value.into())));
        self
    }
}

/// Ordered allow/deny network policy with SSRF guards, traffic governance, and audit sinks (Phase 1 `P1.7`–`P1.9`).
#[derive(Clone)]
pub struct AllowlistPolicy {
    rules: Vec<PolicyRule>,
    allowed_targets: Vec<RuleTarget>,
    allowed_ports: Vec<u16>,
    denied_ports: Vec<u16>,
    allowed_protocols: Vec<Protocol>,
    denied_protocols: Vec<Protocol>,
    allowed_path_prefixes: Vec<String>,
    denied_path_prefixes: Vec<String>,
    stripped_request_headers: Vec<String>,
    stripped_response_headers: Vec<String>,
    limits: NetLimits,
    allow_private_ips: bool,
    audit_sink: Option<Arc<dyn NetAuditSink>>,
    governance: Arc<TrafficGovernance>,
}

/// Alias for [`AllowlistPolicy`] representing the full ordered rule engine.
pub type PolicyEngine = AllowlistPolicy;

impl Default for AllowlistPolicy {
    fn default() -> Self {
        let limits = NetLimits::default();
        let governance = Arc::new(TrafficGovernance::new(limits.clone()));
        Self {
            rules: Vec::new(),
            allowed_targets: Vec::new(),
            allowed_ports: Vec::new(),
            denied_ports: Vec::new(),
            allowed_protocols: Vec::new(),
            denied_protocols: Vec::new(),
            allowed_path_prefixes: Vec::new(),
            denied_path_prefixes: Vec::new(),
            stripped_request_headers: Vec::new(),
            stripped_response_headers: Vec::new(),
            limits,
            allow_private_ips: false,
            audit_sink: None,
            governance,
        }
    }
}

impl fmt::Debug for AllowlistPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AllowlistPolicy")
            .field("rules_len", &self.rules.len())
            .field("allowed_targets", &self.allowed_targets)
            .field("limits", &self.limits)
            .field("allow_private_ips", &self.allow_private_ips)
            .field("has_audit_sink", &self.audit_sink.is_some())
            .finish_non_exhaustive()
    }
}

impl AllowlistPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_limits(mut self, limits: NetLimits) -> Self {
        self.limits = limits.clone();
        self.governance = Arc::new(TrafficGovernance::new(limits));
        self
    }

    pub fn with_rule(mut self, mut rule: PolicyRule) -> Self {
        if let Some(target) = rule.target.take() {
            let norm = normalize_rule_target(target);
            if rule.action == RuleAction::Allow {
                self.allowed_targets.push(norm.clone());
            }
            rule.target = Some(norm);
        }
        self.rules.push(rule);
        self
    }

    pub fn allow_host(self, host: impl Into<String>) -> Self {
        self.with_rule(PolicyRule::allow(RuleTarget::ExactHost(host.into())))
    }

    pub fn deny_host(self, host: impl Into<String>) -> Self {
        self.with_rule(PolicyRule::deny(RuleTarget::ExactHost(host.into())))
    }

    pub fn allow_wildcard_domain(self, suffix: impl Into<String>) -> Self {
        self.with_rule(PolicyRule::allow(RuleTarget::WildcardDomain(suffix.into())))
    }

    pub fn deny_wildcard_domain(self, suffix: impl Into<String>) -> Self {
        self.with_rule(PolicyRule::deny(RuleTarget::WildcardDomain(suffix.into())))
    }

    pub fn allow_cidr(self, cidr: IpNet) -> Self {
        self.with_rule(PolicyRule::allow(RuleTarget::Cidr(cidr)))
    }

    pub fn deny_cidr(self, cidr: IpNet) -> Self {
        self.with_rule(PolicyRule::deny(RuleTarget::Cidr(cidr)))
    }

    pub fn allow_port(mut self, port: u16) -> Self {
        self.allowed_ports.push(port);
        self
    }

    pub fn deny_port(mut self, port: u16) -> Self {
        self.denied_ports.push(port);
        self
    }

    pub fn allow_protocol(mut self, protocol: Protocol) -> Self {
        self.allowed_protocols.push(protocol);
        self
    }

    pub fn deny_protocol(mut self, protocol: Protocol) -> Self {
        self.denied_protocols.push(protocol);
        self
    }

    pub fn allow_path_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.allowed_path_prefixes.push(prefix.into());
        self
    }

    pub fn deny_path_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.denied_path_prefixes.push(prefix.into());
        self
    }

    pub fn strip_request_header(mut self, name: impl Into<String>) -> Self {
        self.stripped_request_headers
            .push(name.into().to_ascii_lowercase());
        self
    }

    pub fn strip_response_header(mut self, name: impl Into<String>) -> Self {
        self.stripped_response_headers
            .push(name.into().to_ascii_lowercase());
        self
    }

    pub fn allow_private_ips(mut self, allow: bool) -> Self {
        self.allow_private_ips = allow;
        self
    }

    pub fn with_audit_sink(mut self, sink: Arc<dyn NetAuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }

    pub fn with_audit_callback(
        self,
        callback: impl Fn(NetAuditEvent) + Send + Sync + 'static,
    ) -> Self {
        self.with_audit_sink(Arc::new(FnAuditSink(callback)))
    }

    pub fn limits(&self) -> &NetLimits {
        &self.limits
    }

    pub fn allowed_targets(&self) -> &[RuleTarget] {
        &self.allowed_targets
    }

    pub fn is_private_ips_allowed(&self) -> bool {
        self.allow_private_ips
    }

    pub fn tx_bytes_used(&self) -> u64 {
        self.governance.tx_bytes_used()
    }

    pub fn rx_bytes_used(&self) -> u64 {
        self.governance.rx_bytes_used()
    }

    fn emit_audit(
        &self,
        kind: &str,
        target: impl Into<String>,
        port: Option<u16>,
        tx_bytes: u64,
        rx_bytes: u64,
        outcome: NetAuditOutcome,
    ) {
        if let Some(sink) = &self.audit_sink {
            sink.on_audit(NetAuditEvent {
                timestamp_ms: now_timestamp_ms(),
                kind: kind.to_owned(),
                target: target.into(),
                port,
                tx_bytes,
                rx_bytes,
                outcome,
            });
        }
    }

    fn check_global_port_protocol(
        &self,
        port: u16,
        protocol: Protocol,
    ) -> Option<(String, NetErrno)> {
        if self.denied_protocols.contains(&protocol) {
            return Some((
                format!("protocol {protocol:?} is explicitly denied"),
                NetErrno::Eacces,
            ));
        }
        if !self.allowed_protocols.is_empty() && !self.allowed_protocols.contains(&protocol) {
            return Some((
                format!("protocol {protocol:?} is not in allowed protocols"),
                NetErrno::Eacces,
            ));
        }
        if self.denied_ports.contains(&port) {
            return Some((
                format!("port {port} is explicitly denied"),
                NetErrno::Econnrefused,
            ));
        }
        if !self.allowed_ports.is_empty() && !self.allowed_ports.contains(&port) {
            return Some((
                format!("port {port} is not in allowed ports"),
                NetErrno::Econnrefused,
            ));
        }
        None
    }
}

#[async_trait]
impl NetworkPolicy for AllowlistPolicy {
    async fn evaluate_dns(&self, host: &str) -> NetDecision {
        let normalized = normalize_host(host);
        let parsed_ip = parse_ip_literal(&normalized);

        if let Some(ip) = parsed_ip
            && !self.allow_private_ips
            && is_blocked_ssrf_ip(ip)
        {
            let reason = format!("SSRF protection blocked private/reserved IP {ip}");
            self.emit_audit(
                "dns",
                host,
                None,
                0,
                0,
                NetAuditOutcome::Denied {
                    reason: reason.clone(),
                },
            );
            return NetDecision::Deny {
                reason,
                posix_errno: NetErrno::Ehostunreach,
            };
        }

        for rule in &self.rules {
            let target_matches = match &rule.target {
                None => true,
                Some(t) => target_matches_host_or_ip(t, &normalized, parsed_ip),
            };
            if !target_matches {
                continue;
            }
            match rule.action {
                RuleAction::Deny => {
                    // Only block at DNS stage if rule is unconditional across ports/protocols/paths.
                    if rule.ports.is_empty()
                        && rule.protocols.is_empty()
                        && rule.path_prefixes.is_empty()
                    {
                        let reason = format!("host {host} is denied by policy rule");
                        self.emit_audit(
                            "dns",
                            host,
                            None,
                            0,
                            0,
                            NetAuditOutcome::Denied {
                                reason: reason.clone(),
                            },
                        );
                        return NetDecision::Deny {
                            reason,
                            posix_errno: NetErrno::Eacces,
                        };
                    }
                }
                RuleAction::Allow => {
                    self.emit_audit("dns", host, None, 0, 0, NetAuditOutcome::Allowed);
                    return NetDecision::Allow {
                        limits: self.limits.connection.clone(),
                        inject_headers: Vec::new(),
                    };
                }
            }
        }

        let reason = format!("host {host} is not in allowlist");
        self.emit_audit(
            "dns",
            host,
            None,
            0,
            0,
            NetAuditOutcome::Denied {
                reason: reason.clone(),
            },
        );
        NetDecision::Deny {
            reason,
            posix_errno: NetErrno::Eacces,
        }
    }

    async fn evaluate_connect(&self, req: &ConnectRequest) -> NetDecision {
        let target_label = req.host.clone().unwrap_or_else(|| req.ip.to_string());

        if !self.allow_private_ips && is_blocked_ssrf_ip(req.ip) {
            let reason = format!("SSRF protection blocked private/reserved IP {}", req.ip);
            self.emit_audit(
                "connect",
                target_label,
                Some(req.port),
                0,
                0,
                NetAuditOutcome::Denied {
                    reason: reason.clone(),
                },
            );
            return NetDecision::Deny {
                reason,
                posix_errno: NetErrno::Ehostunreach,
            };
        }

        if let Some((reason, errno)) = self.check_global_port_protocol(req.port, req.protocol) {
            self.emit_audit(
                "connect",
                target_label,
                Some(req.port),
                0,
                0,
                NetAuditOutcome::Denied {
                    reason: reason.clone(),
                },
            );
            return NetDecision::Deny {
                reason,
                posix_errno: errno,
            };
        }

        let norm_host = req.host.as_deref().map(normalize_host);

        for rule in &self.rules {
            if !rule.ports.is_empty() && !rule.ports.contains(&req.port) {
                continue;
            }
            if !rule.protocols.is_empty() && !rule.protocols.contains(&req.protocol) {
                continue;
            }
            // Path-scoped rules:
            // - Deny rules cannot safely block at connect stage without a URL path.
            // - Allow rules with path prefixes must not grant raw TCP/UDP connections.
            if !rule.path_prefixes.is_empty()
                && (rule.action == RuleAction::Deny
                    || matches!(req.protocol, Protocol::Tcp | Protocol::Udp))
            {
                continue;
            }

            let target_matches = match &rule.target {
                None => true,
                Some(RuleTarget::Cidr(net)) => net.contains(&req.ip),
                Some(t) => norm_host
                    .as_deref()
                    .is_some_and(|h| target_matches_host_or_ip(t, h, Some(req.ip))),
            };

            if !target_matches {
                continue;
            }

            match rule.action {
                RuleAction::Deny => {
                    let reason =
                        format!("connection to {}:{} is denied by policy", req.ip, req.port);
                    self.emit_audit(
                        "connect",
                        target_label,
                        Some(req.port),
                        0,
                        0,
                        NetAuditOutcome::Denied {
                            reason: reason.clone(),
                        },
                    );
                    return NetDecision::Deny {
                        reason,
                        posix_errno: NetErrno::Econnrefused,
                    };
                }
                RuleAction::Allow => {
                    // HTTP/HTTPS rate limits are consumed once per request in `evaluate_http`
                    // so multi-IP connect validation does not double-charge tokens.
                    if matches!(req.protocol, Protocol::Tcp | Protocol::Udp)
                        && let Err(e) = self.governance.try_acquire_rate_limit()
                    {
                        let reason = e.to_string();
                        self.emit_audit(
                            "connect",
                            target_label,
                            Some(req.port),
                            0,
                            0,
                            NetAuditOutcome::Denied {
                                reason: reason.clone(),
                            },
                        );
                        return NetDecision::Deny {
                            reason,
                            posix_errno: NetErrno::Enobufs,
                        };
                    }
                    self.emit_audit(
                        "connect",
                        target_label,
                        Some(req.port),
                        0,
                        0,
                        NetAuditOutcome::Allowed,
                    );
                    return NetDecision::Allow {
                        limits: self.limits.connection.clone(),
                        inject_headers: Vec::new(),
                    };
                }
            }
        }

        let reason = format!("connection to {}:{} is not in allowlist", req.ip, req.port);
        self.emit_audit(
            "connect",
            target_label,
            Some(req.port),
            0,
            0,
            NetAuditOutcome::Denied {
                reason: reason.clone(),
            },
        );
        NetDecision::Deny {
            reason,
            posix_errno: NetErrno::Econnrefused,
        }
    }

    async fn evaluate_http(&self, req: &HttpRequestMeta) -> NetDecision {
        let protocol = match req.url.scheme() {
            "http" => Protocol::Http,
            "https" => Protocol::Https,
            other => {
                let reason = format!("unsupported URL scheme: {other}");
                self.emit_audit(
                    "http",
                    req.url.as_str(),
                    req.url.port(),
                    0,
                    0,
                    NetAuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                );
                return NetDecision::Deny {
                    reason,
                    posix_errno: NetErrno::Eacces,
                };
            }
        };

        let Some(host_str) = req.url.host_str() else {
            let reason = "HTTP URL missing host".to_owned();
            self.emit_audit(
                "http",
                req.url.as_str(),
                None,
                0,
                0,
                NetAuditOutcome::Denied {
                    reason: reason.clone(),
                },
            );
            return NetDecision::Deny {
                reason,
                posix_errno: NetErrno::Eacces,
            };
        };

        let Some(port) = req.url.port_or_known_default() else {
            let reason = "HTTP URL missing valid port".to_owned();
            self.emit_audit(
                "http",
                host_str,
                None,
                0,
                0,
                NetAuditOutcome::Denied {
                    reason: reason.clone(),
                },
            );
            return NetDecision::Deny {
                reason,
                posix_errno: NetErrno::Eacces,
            };
        };

        let normalized_host = normalize_host(host_str);
        let parsed_ip = match req.url.host() {
            Some(url::Host::Ipv4(v4)) => Some(IpAddr::V4(v4)),
            Some(url::Host::Ipv6(v6)) => Some(IpAddr::V6(v6)),
            _ => parse_ip_literal(&normalized_host),
        };

        if let Some(ip) = parsed_ip
            && !self.allow_private_ips
            && is_blocked_ssrf_ip(ip)
        {
            let reason = format!("SSRF protection blocked private/reserved IP {ip}");
            self.emit_audit(
                "http",
                host_str,
                Some(port),
                0,
                0,
                NetAuditOutcome::Denied {
                    reason: reason.clone(),
                },
            );
            return NetDecision::Deny {
                reason,
                posix_errno: NetErrno::Ehostunreach,
            };
        }

        if let Some((reason, errno)) = self.check_global_port_protocol(port, protocol) {
            self.emit_audit(
                "http",
                host_str,
                Some(port),
                0,
                0,
                NetAuditOutcome::Denied {
                    reason: reason.clone(),
                },
            );
            return NetDecision::Deny {
                reason,
                posix_errno: errno,
            };
        }

        let path = req.url.path();
        if path.contains("/../") || path.ends_with("/..") {
            let reason = format!("HTTP path traversal rejected: {path}");
            self.emit_audit(
                "http",
                host_str,
                Some(port),
                0,
                0,
                NetAuditOutcome::Denied {
                    reason: reason.clone(),
                },
            );
            return NetDecision::Deny {
                reason,
                posix_errno: NetErrno::Eacces,
            };
        }

        if self
            .denied_path_prefixes
            .iter()
            .any(|p| path_matches(p, path))
        {
            let reason = format!("HTTP path {path} is denied by policy");
            self.emit_audit(
                "http",
                host_str,
                Some(port),
                0,
                0,
                NetAuditOutcome::Denied {
                    reason: reason.clone(),
                },
            );
            return NetDecision::Deny {
                reason,
                posix_errno: NetErrno::Eacces,
            };
        }

        if !self.allowed_path_prefixes.is_empty()
            && !self
                .allowed_path_prefixes
                .iter()
                .any(|p| path_matches(p, path))
        {
            let reason = format!("HTTP path {path} is not in allowed path prefixes");
            self.emit_audit(
                "http",
                host_str,
                Some(port),
                0,
                0,
                NetAuditOutcome::Denied {
                    reason: reason.clone(),
                },
            );
            return NetDecision::Deny {
                reason,
                posix_errno: NetErrno::Eacces,
            };
        }

        for rule in &self.rules {
            if !rule.ports.is_empty() && !rule.ports.contains(&port) {
                continue;
            }
            if !rule.protocols.is_empty() && !rule.protocols.contains(&protocol) {
                continue;
            }
            if !rule.path_prefixes.is_empty()
                && !rule.path_prefixes.iter().any(|p| path_matches(p, path))
            {
                continue;
            }
            let target_matches = match &rule.target {
                None => true,
                Some(t) => target_matches_host_or_ip(t, &normalized_host, parsed_ip),
            };
            if !target_matches {
                continue;
            }

            match rule.action {
                RuleAction::Deny => {
                    let reason = format!("HTTP {} {} is denied by policy", req.method, req.url);
                    self.emit_audit(
                        "http",
                        host_str,
                        Some(port),
                        0,
                        0,
                        NetAuditOutcome::Denied {
                            reason: reason.clone(),
                        },
                    );
                    return NetDecision::Deny {
                        reason,
                        posix_errno: NetErrno::Eacces,
                    };
                }
                RuleAction::Allow => {
                    if let Err(e) = self.governance.try_acquire_rate_limit() {
                        let reason = e.to_string();
                        self.emit_audit(
                            "http",
                            host_str,
                            Some(port),
                            0,
                            0,
                            NetAuditOutcome::Denied {
                                reason: reason.clone(),
                            },
                        );
                        return NetDecision::Deny {
                            reason,
                            posix_errno: NetErrno::Enobufs,
                        };
                    }

                    if let Some(body_len) = req.body_len
                        && let Err(e) = self.governance.check_tx_available(body_len)
                    {
                        self.emit_audit(
                            "http",
                            host_str,
                            Some(port),
                            body_len,
                            0,
                            NetAuditOutcome::QuotaExceeded,
                        );
                        return NetDecision::Deny {
                            reason: e.to_string(),
                            posix_errno: NetErrno::Enobufs,
                        };
                    }

                    self.emit_audit("http", host_str, Some(port), 0, 0, NetAuditOutcome::Allowed);
                    return NetDecision::Allow {
                        limits: self.limits.connection.clone(),
                        inject_headers: rule.inject_headers.clone(),
                    };
                }
            }
        }

        let reason = format!("host {host_str} is not in allowlist");
        self.emit_audit(
            "http",
            host_str,
            Some(port),
            0,
            0,
            NetAuditOutcome::Denied {
                reason: reason.clone(),
            },
        );
        NetDecision::Deny {
            reason,
            posix_errno: NetErrno::Eacces,
        }
    }

    fn on_audit(&self, event: NetAuditEvent) {
        if let Some(sink) = &self.audit_sink {
            sink.on_audit(event);
        }
    }

    fn policy_limits(&self) -> NetLimits {
        self.limits.clone()
    }

    fn allows_private_ips(&self) -> bool {
        self.allow_private_ips
    }

    fn stripped_request_headers(&self) -> Vec<String> {
        self.stripped_request_headers.clone()
    }

    fn stripped_response_headers(&self) -> Vec<String> {
        self.stripped_response_headers.clone()
    }

    fn try_acquire_socket_permit(&self) -> Result<Option<Box<dyn Send + Sync>>, NetError> {
        match self.governance.try_acquire_socket() {
            Ok(permit) => Ok(Some(Box::new(permit))),
            Err(e) => {
                self.emit_audit(
                    "socket",
                    "socket_pool",
                    None,
                    0,
                    0,
                    NetAuditOutcome::QuotaExceeded,
                );
                Err(e)
            }
        }
    }

    fn try_reserve_tx_bytes(&self, bytes: u64) -> Result<(), NetError> {
        match self.governance.try_reserve_tx(bytes) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.emit_audit(
                    "quota_tx",
                    "session",
                    None,
                    bytes,
                    0,
                    NetAuditOutcome::QuotaExceeded,
                );
                Err(e)
            }
        }
    }

    fn try_reserve_rx_bytes(&self, bytes: u64) -> Result<(), NetError> {
        match self.governance.try_reserve_rx(bytes) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.emit_audit(
                    "quota_rx",
                    "session",
                    None,
                    0,
                    bytes,
                    NetAuditOutcome::QuotaExceeded,
                );
                Err(e)
            }
        }
    }
}

fn normalize_host(host: &str) -> String {
    let trimmed = host.trim().trim_end_matches('.');
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed)
        .trim_end_matches('.');
    let without_zone = match unbracketed.split_once('%') {
        Some((addr, _zone)) if addr.contains(':') => addr,
        _ => unbracketed,
    };
    without_zone.to_ascii_lowercase()
}

fn parse_ip_literal(normalized_host: &str) -> Option<IpAddr> {
    normalized_host.parse::<IpAddr>().ok()
}

fn normalize_rule_target(target: RuleTarget) -> RuleTarget {
    match target {
        RuleTarget::ExactHost(h) => RuleTarget::ExactHost(normalize_host(&h)),
        RuleTarget::WildcardDomain(d) => RuleTarget::WildcardDomain(normalize_host(&d)),
        RuleTarget::Cidr(net) => RuleTarget::Cidr(net),
    }
}

fn target_matches_host_or_ip(
    target: &RuleTarget,
    normalized_host: &str,
    parsed_ip: Option<IpAddr>,
) -> bool {
    match target {
        RuleTarget::ExactHost(h) => h == normalized_host,
        RuleTarget::WildcardDomain(pattern) => wildcard_matches(pattern, normalized_host),
        RuleTarget::Cidr(net) => parsed_ip.is_some_and(|ip| net.contains(&ip)),
    }
}

fn wildcard_matches(pattern: &str, normalized_host: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        has_nonempty_subdomain_prefix(normalized_host, suffix)
    } else {
        (!pattern.is_empty() && normalized_host == pattern)
            || has_nonempty_subdomain_prefix(normalized_host, pattern)
    }
}

fn has_nonempty_subdomain_prefix(host: &str, domain: &str) -> bool {
    if domain.is_empty() || domain.starts_with('.') {
        return false;
    }
    let hb = host.as_bytes();
    let db = domain.as_bytes();
    // Require at least 1 label byte + '.' + domain bytes.
    if hb.len() <= db.len() + 1 {
        return false;
    }
    let split = hb.len() - db.len();
    if &hb[split..] != db || hb[split - 1] != b'.' {
        return false;
    }
    let prefix = &hb[..split - 1];
    !prefix.is_empty() && !prefix.starts_with(b".") && !prefix.ends_with(b".")
}

fn path_matches(prefix: &str, path: &str) -> bool {
    if prefix.is_empty() || prefix == "/" {
        path.starts_with('/')
    } else if prefix.ends_with('/') {
        path.starts_with(prefix)
    } else {
        path == prefix || path.starts_with(&format!("{prefix}/"))
    }
}
