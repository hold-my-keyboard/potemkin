use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use potemkin_net::{
    ConnectRequest, HttpRequestMeta, NetAuditEvent, NetAuditOutcome, NetDecision, NetError,
    NetLimits, NetworkPolicy,
};
use potemkin_vault::{SandboxVault, SecretRedactor};
use tokio::sync::broadcast;

use crate::ExecEvent;
use crate::redact::current_redactor;

pub(crate) struct AuditingNetworkPolicy {
    inner: Arc<dyn NetworkPolicy>,
    events_tx: broadcast::Sender<ExecEvent>,
    vault: Arc<SandboxVault>,
    fallback_redactor: Arc<RwLock<SecretRedactor>>,
}

impl AuditingNetworkPolicy {
    pub(crate) fn new(
        inner: Arc<dyn NetworkPolicy>,
        events_tx: broadcast::Sender<ExecEvent>,
        vault: Arc<SandboxVault>,
        fallback_redactor: Arc<RwLock<SecretRedactor>>,
    ) -> Self {
        Self {
            inner,
            events_tx,
            vault,
            fallback_redactor,
        }
    }

    fn emit_event(&self, event: NetAuditEvent) {
        let redactor = current_redactor(&self.vault, &self.fallback_redactor);
        let ev = ExecEvent::NetEvent { event }.redacted(&redactor);
        let _ = self.events_tx.send(ev);
    }
}

fn now_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn decision_outcome(decision: &NetDecision) -> NetAuditOutcome {
    match decision {
        NetDecision::Allow { .. } => NetAuditOutcome::Allowed,
        NetDecision::Deny { reason, .. } => NetAuditOutcome::Denied {
            reason: reason.clone(),
        },
    }
}

impl NetworkPolicy for AuditingNetworkPolicy {
    fn evaluate_dns<'life0, 'life1, 'async_trait>(
        &'life0 self,
        host: &'life1 str,
    ) -> Pin<Box<dyn Future<Output = NetDecision> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let decision = self.inner.evaluate_dns(host).await;
            self.emit_event(NetAuditEvent {
                timestamp_ms: now_timestamp_ms(),
                kind: "dns".to_owned(),
                target: host.to_owned(),
                port: None,
                tx_bytes: 0,
                rx_bytes: 0,
                outcome: decision_outcome(&decision),
            });
            decision
        })
    }

    fn evaluate_connect<'life0, 'life1, 'async_trait>(
        &'life0 self,
        req: &'life1 ConnectRequest,
    ) -> Pin<Box<dyn Future<Output = NetDecision> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let decision = self.inner.evaluate_connect(req).await;
            let target = req.host.clone().unwrap_or_else(|| req.ip.to_string());
            self.emit_event(NetAuditEvent {
                timestamp_ms: now_timestamp_ms(),
                kind: "connect".to_owned(),
                target,
                port: Some(req.port),
                tx_bytes: 0,
                rx_bytes: 0,
                outcome: decision_outcome(&decision),
            });
            decision
        })
    }

    fn evaluate_http<'life0, 'life1, 'async_trait>(
        &'life0 self,
        req: &'life1 HttpRequestMeta,
    ) -> Pin<Box<dyn Future<Output = NetDecision> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            let decision = self.inner.evaluate_http(req).await;
            self.emit_event(NetAuditEvent {
                timestamp_ms: now_timestamp_ms(),
                kind: "http".to_owned(),
                target: req.url.to_string(),
                port: req.url.port_or_known_default(),
                tx_bytes: req.body_len.unwrap_or(0),
                rx_bytes: 0,
                outcome: decision_outcome(&decision),
            });
            decision
        })
    }

    fn on_audit(&self, event: NetAuditEvent) {
        self.inner.on_audit(event.clone());
        self.emit_event(event);
    }

    fn policy_limits(&self) -> NetLimits {
        self.inner.policy_limits()
    }

    fn allows_private_ips(&self) -> bool {
        self.inner.allows_private_ips()
    }

    fn stripped_request_headers(&self) -> Vec<String> {
        self.inner.stripped_request_headers()
    }

    fn stripped_response_headers(&self) -> Vec<String> {
        self.inner.stripped_response_headers()
    }

    fn try_acquire_socket_permit(&self) -> Result<Option<Box<dyn Send + Sync>>, NetError> {
        self.inner.try_acquire_socket_permit()
    }

    fn try_reserve_tx_bytes(&self, bytes: u64) -> Result<(), NetError> {
        self.inner.try_reserve_tx_bytes(bytes)
    }

    fn try_reserve_rx_bytes(&self, bytes: u64) -> Result<(), NetError> {
        self.inner.try_reserve_rx_bytes(bytes)
    }
}
