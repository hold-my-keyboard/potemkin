#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use http::StatusCode;
use http_body_util::Full;
use hyper::body::Bytes;
use ipnet::IpNet;
use potemkin_net::{
    AllowlistPolicy, ConnectRequest, ConnectionLimits, DefaultDenyPolicy, DnsResolver, HttpClient,
    HttpRequestMeta, NetAuditEvent, NetAuditOutcome, NetDecision, NetErrno, NetError, NetLimits,
    NetworkPolicy, PolicyEngine, PolicyRule, Protocol, RecordingAuditSink, RuleTarget,
    SecretResolver,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use zeroize::Zeroizing;

struct MockDnsResolver {
    map: Mutex<HashMap<String, Vec<Vec<IpAddr>>>>,
    calls: AtomicUsize,
}

impl MockDnsResolver {
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            calls: AtomicUsize::new(0),
        }
    }

    fn set(&self, host: &str, responses: Vec<Vec<IpAddr>>) {
        self.map
            .lock()
            .unwrap()
            .insert(host.to_ascii_lowercase(), responses);
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl DnsResolver for MockDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, NetError> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        let guard = self.map.lock().unwrap();
        let list = guard
            .get(&host.to_ascii_lowercase())
            .ok_or_else(|| NetError::DnsResolution(format!("no mock entry for {host}")))?;
        let ips = list
            .get(idx)
            .or_else(|| list.last())
            .ok_or_else(|| NetError::DnsResolution(format!("empty mock entry for {host}")))?;
        Ok(ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect())
    }
}

struct MockSecretResolver {
    secrets: HashMap<String, (Vec<String>, String)>,
    calls: AtomicUsize,
}

impl MockSecretResolver {
    fn new() -> Self {
        Self {
            secrets: HashMap::new(),
            calls: AtomicUsize::new(0),
        }
    }

    fn insert(&mut self, name: &str, allowed_hosts: Vec<&str>, value: &str) {
        let handle = format!("{{{{POTEMKIN_SECRET:{name}}}}}");
        self.secrets.insert(
            handle,
            (
                allowed_hosts.into_iter().map(str::to_owned).collect(),
                value.to_owned(),
            ),
        );
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl SecretResolver for MockSecretResolver {
    async fn resolve_for_host(
        &self,
        handle: &str,
        host: &str,
    ) -> Result<Zeroizing<String>, NetError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let (allowed, val) = self
            .secrets
            .get(handle)
            .ok_or_else(|| NetError::SecretResolution(format!("unknown secret handle {handle}")))?;
        if allowed.iter().any(|h| h.eq_ignore_ascii_case(host)) {
            Ok(Zeroizing::new(val.clone()))
        } else {
            Err(NetError::SecretResolution(format!(
                "handle {handle} is not authorized for host {host}"
            )))
        }
    }
}

async fn read_raw_http_request(socket: &mut tokio::net::TcpStream) -> String {
    let mut buf = vec![0u8; 8192];
    let mut total = Vec::new();
    loop {
        let n = socket.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        total.extend_from_slice(&buf[..n]);
        if total.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8_lossy(&total).into_owned()
}

#[tokio::test]
async fn default_deny_and_empty_policy_block_all_operations() {
    let default_deny = DefaultDenyPolicy::new();
    assert!(matches!(
        default_deny.evaluate_dns("example.com").await,
        NetDecision::Deny { .. }
    ));
    assert!(matches!(
        default_deny
            .evaluate_connect(&ConnectRequest {
                host: Some("example.com".to_owned()),
                ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                port: 443,
                protocol: Protocol::Https,
            })
            .await,
        NetDecision::Deny { .. }
    ));
    assert!(matches!(
        default_deny
            .evaluate_http(&HttpRequestMeta {
                method: "GET".to_owned(),
                url: "https://example.com/".parse().unwrap(),
                headers: vec![],
                body_len: None,
            })
            .await,
        NetDecision::Deny { .. }
    ));

    let sink = Arc::new(RecordingAuditSink::new());
    let empty_engine = PolicyEngine::new().with_audit_sink(sink.clone());
    assert!(matches!(
        empty_engine.evaluate_dns("example.com").await,
        NetDecision::Deny {
            posix_errno: NetErrno::Eacces,
            ..
        }
    ));
    assert!(matches!(
        empty_engine
            .evaluate_connect(&ConnectRequest {
                host: Some("example.com".to_owned()),
                ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                port: 80,
                protocol: Protocol::Http,
            })
            .await,
        NetDecision::Deny {
            posix_errno: NetErrno::Econnrefused,
            ..
        }
    ));
    assert_eq!(sink.events().len(), 2);
}

#[tokio::test]
async fn ordered_allow_deny_wildcard_and_exact_host_precedence() {
    let policy = AllowlistPolicy::new()
        .deny_host("evil.example.com")
        .allow_wildcard_domain("*.example.com");

    assert!(matches!(
        policy.evaluate_dns("evil.example.com").await,
        NetDecision::Deny { .. }
    ));
    assert!(matches!(
        policy.evaluate_dns("API.EXAMPLE.COM.").await,
        NetDecision::Allow { .. }
    ));
    // `*.example.com` matches subdomains only, not apex or unrelated suffix-colliding domains.
    assert!(matches!(
        policy.evaluate_dns("example.com").await,
        NetDecision::Deny { .. }
    ));
    assert!(matches!(
        policy.evaluate_dns("notexample.com").await,
        NetDecision::Deny { .. }
    ));

    // Conversely, specific allow before wildcard deny works in order.
    let inverse = AllowlistPolicy::new()
        .allow_host("good.example.com")
        .deny_wildcard_domain("*.example.com");
    assert!(matches!(
        inverse.evaluate_dns("good.example.com").await,
        NetDecision::Allow { .. }
    ));
    assert!(matches!(
        inverse.evaluate_dns("other.example.com").await,
        NetDecision::Deny { .. }
    ));
}

#[tokio::test]
async fn cidr_port_protocol_and_url_path_prefix_rules() {
    let cidr: IpNet = "203.0.113.0/24".parse().unwrap();
    let policy = AllowlistPolicy::new()
        .allow_cidr(cidr)
        .with_rule(
            PolicyRule::allow(RuleTarget::ExactHost("api.example.com".to_owned()))
                .with_port(443)
                .with_protocol(Protocol::Https)
                .with_path_prefix("/v1"),
        )
        .deny_port(22)
        .deny_protocol(Protocol::Udp);

    // CIDR connect check
    assert!(matches!(
        policy
            .evaluate_connect(&ConnectRequest {
                host: None,
                ip: "203.0.113.42".parse().unwrap(),
                port: 8443,
                protocol: Protocol::Tcp,
            })
            .await,
        NetDecision::Allow { .. }
    ));
    assert!(matches!(
        policy
            .evaluate_connect(&ConnectRequest {
                host: None,
                ip: "203.0.114.42".parse().unwrap(),
                port: 8443,
                protocol: Protocol::Tcp,
            })
            .await,
        NetDecision::Deny { .. }
    ));

    // Denied port & protocol override CIDR allow
    assert!(matches!(
        policy
            .evaluate_connect(&ConnectRequest {
                host: None,
                ip: "203.0.113.42".parse().unwrap(),
                port: 22,
                protocol: Protocol::Tcp,
            })
            .await,
        NetDecision::Deny { .. }
    ));
    assert!(matches!(
        policy
            .evaluate_connect(&ConnectRequest {
                host: None,
                ip: "203.0.113.42".parse().unwrap(),
                port: 53,
                protocol: Protocol::Udp,
            })
            .await,
        NetDecision::Deny { .. }
    ));

    // Path prefix matching on api.example.com
    assert!(matches!(
        policy
            .evaluate_http(&HttpRequestMeta {
                method: "GET".to_owned(),
                url: "https://api.example.com/v1/models".parse().unwrap(),
                headers: vec![],
                body_len: None,
            })
            .await,
        NetDecision::Allow { .. }
    ));
    assert!(matches!(
        policy
            .evaluate_http(&HttpRequestMeta {
                method: "GET".to_owned(),
                url: "https://api.example.com/v10/models".parse().unwrap(),
                headers: vec![],
                body_len: None,
            })
            .await,
        NetDecision::Deny { .. }
    ));
    assert!(matches!(
        policy
            .evaluate_http(&HttpRequestMeta {
                method: "GET".to_owned(),
                url: "http://api.example.com/v1/models".parse().unwrap(),
                headers: vec![],
                body_len: None,
            })
            .await,
        NetDecision::Deny { .. }
    ));
}

#[tokio::test]
async fn ssrf_blocks_loopback_metadata_and_ipv4_mapped_ipv6() {
    let policy = Arc::new(
        AllowlistPolicy::new()
            .allow_host("target.example.com")
            .allow_wildcard_domain("*.internal.test"),
    );

    let ssrf_ips = [
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.0.10",
        "0.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ];
    for ip_str in ssrf_ips {
        let decision = policy
            .evaluate_connect(&ConnectRequest {
                host: Some("target.example.com".to_owned()),
                ip: ip_str.parse().unwrap(),
                port: 80,
                protocol: Protocol::Http,
            })
            .await;
        assert!(
            matches!(
                decision,
                NetDecision::Deny {
                    posix_errno: NetErrno::Ehostunreach,
                    ..
                }
            ),
            "expected SSRF block for {ip_str}"
        );
    }

    let client = HttpClient::new(policy);
    for url in [
        "http://[::ffff:127.0.0.1]:8080/secret",
        "http://169.254.169.254/latest/meta-data/",
    ] {
        let req = http::Request::builder()
            .method("GET")
            .uri(url)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let err = client.send(req).await.unwrap_err();
        assert!(
            matches!(err, NetError::SsrfBlocked(_)),
            "expected SsrfBlocked for {url}, got {err:?}"
        );
    }
}

#[tokio::test]
async fn dns_rebinding_multi_ip_and_single_resolution_pinning() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = listener.local_addr().unwrap();
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_count_srv = Arc::clone(&conn_count);

    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            conn_count_srv.fetch_add(1, Ordering::SeqCst);
            let _ = read_raw_http_request(&mut sock).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });

    // Case A: Mock DNS returns [public_ip, 127.0.0.1]. Even though public_ip is first,
    // validating EVERY returned IP rejects the request before dialing any socket.
    let sink = Arc::new(RecordingAuditSink::new());
    let strict_policy = Arc::new(
        AllowlistPolicy::new()
            .allow_host("rebind.example.test")
            .with_audit_sink(sink.clone()),
    );
    let poisoned_dns = Arc::new(MockDnsResolver::new());
    poisoned_dns.set(
        "rebind.example.test",
        vec![vec![
            "93.184.216.34".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
        ]],
    );

    let client = HttpClient::new(strict_policy).with_dns_resolver(poisoned_dns);
    let req = http::Request::builder()
        .method("GET")
        .uri(format!(
            "http://rebind.example.test:{}/test",
            local_addr.port()
        ))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let err = client.send(req).await.unwrap_err();
    assert!(matches!(err, NetError::SsrfBlocked(ip) if ip == IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!(conn_count.load(Ordering::SeqCst), 0);
    assert!(
        sink.events()
            .iter()
            .any(|e| e.kind == "ssrf" && matches!(e.outcome, NetAuditOutcome::Denied { .. }))
    );

    // Case B: DNS is queried once per request and pinned to that resolved IP without TOCTOU re-lookup.
    let test_policy = Arc::new(
        AllowlistPolicy::new()
            .allow_host("pinned.example.test")
            .allow_private_ips(true),
    );
    let rebind_dns = Arc::new(MockDnsResolver::new());
    rebind_dns.set(
        "pinned.example.test",
        vec![
            vec!["127.0.0.1".parse().unwrap()],
            // If HttpClient foolishly re-resolved DNS on connect, it would fail on this unroutable IP:
            vec!["192.0.2.254".parse().unwrap()],
        ],
    );
    let pinned_client = HttpClient::new(test_policy).with_dns_resolver(rebind_dns.clone());
    let req = http::Request::builder()
        .method("GET")
        .uri(format!(
            "http://pinned.example.test:{}/hello",
            local_addr.port()
        ))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let res = pinned_client.send(req).await.unwrap();
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.body.as_ref(), b"ok");
    assert_eq!(rebind_dns.call_count(), 1);
    assert_eq!(conn_count.load(Ordering::SeqCst), 1);

    srv.abort();
}

#[tokio::test]
async fn http_302_redirect_to_localhost_is_blocked_and_secret_headers_stripped() {
    // Public mock server (allowed via allow_private_ips(true) for the mock host only).
    let public_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let public_port = public_listener.local_addr().unwrap().port();

    // Internal localhost secret server (NOT in allowlist!).
    let secret_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let secret_port = secret_listener.local_addr().unwrap().port();
    let secret_hits = Arc::new(AtomicUsize::new(0));
    let secret_hits_srv = Arc::clone(&secret_hits);

    let secret_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = secret_listener.accept().await {
            secret_hits_srv.fetch_add(1, Ordering::SeqCst);
            let _ = read_raw_http_request(&mut sock).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nSECRET")
                .await;
        }
    });

    let public_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = public_listener.accept().await {
            let raw = read_raw_http_request(&mut sock).await;
            let resp = if raw.starts_with("GET /redirect-ip ") {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{secret_port}/steal\r\nContent-Length: 0\r\n\r\n"
                )
            } else if raw.starts_with("GET /redirect-localhost ") {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://localhost:{secret_port}/steal\r\nContent-Length: 0\r\n\r\n"
                )
            } else if raw.starts_with("GET /hop1 ") {
                "HTTP/1.1 302 Found\r\nLocation: /hop2\r\nContent-Length: 0\r\n\r\n".to_owned()
            } else if raw.starts_with("GET /hop2 ") {
                // Ensure Authorization header was stripped on redirect hop!
                if raw.to_ascii_lowercase().contains("authorization:") {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 6\r\n\r\nleaked"
                        .to_owned()
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nclean".to_owned()
                }
            } else {
                "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n".to_owned()
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let sink = Arc::new(RecordingAuditSink::new());
    let policy = Arc::new(
        AllowlistPolicy::new()
            .allow_host("public.example.test")
            .allow_private_ips(true)
            .with_limits(NetLimits {
                max_redirects: 2,
                ..NetLimits::default()
            })
            .with_audit_sink(sink.clone()),
    );
    let dns = Arc::new(MockDnsResolver::new());
    dns.set(
        "public.example.test",
        vec![vec!["127.0.0.1".parse().unwrap()]],
    );

    let client = HttpClient::new(policy).with_dns_resolver(dns);

    // 1. 302 -> http://127.0.0.1:<secret_port>/steal MUST be blocked!
    let req = http::Request::builder()
        .method("GET")
        .uri(format!(
            "http://public.example.test:{public_port}/redirect-ip"
        ))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let err = client.send(req).await.unwrap_err();
    assert!(matches!(err, NetError::Denied { .. }));
    assert_eq!(secret_hits.load(Ordering::SeqCst), 0);

    // 2. 302 -> http://localhost:<secret_port>/steal MUST be blocked!
    let req = http::Request::builder()
        .method("GET")
        .uri(format!(
            "http://public.example.test:{public_port}/redirect-localhost"
        ))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let err = client.send(req).await.unwrap_err();
    assert!(matches!(err, NetError::Denied { .. }));
    assert_eq!(secret_hits.load(Ordering::SeqCst), 0);

    // 3. Allowed redirect strips Authorization header on hop2!
    let req = http::Request::builder()
        .method("GET")
        .uri(format!("http://public.example.test:{public_port}/hop1"))
        .header("Authorization", "Bearer top-secret")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let res = client.send(req).await.unwrap();
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.body.as_ref(), b"clean");

    // 4. Exceeding max_redirects fails with TooManyRedirects.
    let req = http::Request::builder()
        .method("GET")
        .uri(format!("http://public.example.test:{public_port}/loop"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let err = client.send(req).await.unwrap_err();
    assert!(matches!(err, NetError::TooManyRedirects));

    public_srv.abort();
    secret_srv.abort();
}

#[tokio::test]
async fn rate_limiting_concurrent_sockets_and_timeouts() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let release_slow = Arc::new(Notify::new());
    let release_slow_srv = Arc::clone(&release_slow);

    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let notify = Arc::clone(&release_slow_srv);
            tokio::spawn(async move {
                let raw = read_raw_http_request(&mut sock).await;
                if raw.starts_with("GET /slow ") {
                    notify.notified().await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
                        .await;
                } else if raw.starts_with("GET /hang ") {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                }
            });
        }
    });

    // 1. Token-bucket rate limit (burst = 2, requests_per_sec = 0)
    let rate_sink = Arc::new(RecordingAuditSink::new());
    let rate_policy = Arc::new(
        AllowlistPolicy::new()
            .allow_host("rate.example.test")
            .allow_private_ips(true)
            .with_limits(NetLimits {
                requests_per_sec: 0,
                burst: 2,
                ..NetLimits::default()
            })
            .with_audit_sink(rate_sink.clone()),
    );
    let dns = Arc::new(MockDnsResolver::new());
    dns.set(
        "rate.example.test",
        vec![vec!["127.0.0.1".parse().unwrap()]],
    );
    let rate_client = HttpClient::new(rate_policy).with_dns_resolver(dns);

    for _ in 0..2 {
        let req = http::Request::builder()
            .uri(format!("http://rate.example.test:{port}/fast"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(rate_client.send(req).await.unwrap().status, StatusCode::OK);
    }
    let req3 = http::Request::builder()
        .uri(format!("http://rate.example.test:{port}/fast"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert!(matches!(
        rate_client.send(req3).await.unwrap_err(),
        NetError::RateLimited
    ));
    assert!(
        rate_sink
            .events()
            .iter()
            .any(|e| matches!(&e.outcome, NetAuditOutcome::Denied { reason } if reason.contains("rate limit")))
    );

    // 2. Max concurrent sockets (1) + idle timeout
    let conc_sink = Arc::new(RecordingAuditSink::new());
    let conc_policy = Arc::new(
        AllowlistPolicy::new()
            .allow_host("conc.example.test")
            .allow_private_ips(true)
            .with_limits(NetLimits {
                max_concurrent_sockets: 1,
                connection: ConnectionLimits {
                    idle_timeout: Duration::from_millis(80),
                    ..ConnectionLimits::default()
                },
                ..NetLimits::default()
            })
            .with_audit_sink(conc_sink.clone()),
    );
    let dns2 = Arc::new(MockDnsResolver::new());
    dns2.set(
        "conc.example.test",
        vec![vec!["127.0.0.1".parse().unwrap()]],
    );
    let conc_client = Arc::new(HttpClient::new(conc_policy).with_dns_resolver(dns2));

    let c1 = Arc::clone(&conc_client);
    let slow_task = tokio::spawn(async move {
        let req = http::Request::builder()
            .uri(format!("http://conc.example.test:{port}/slow"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        c1.send(req).await
    });

    tokio::time::sleep(Duration::from_millis(20)).await;
    let req_concurrent = http::Request::builder()
        .uri(format!("http://conc.example.test:{port}/fast"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let err = conc_client.send(req_concurrent).await.unwrap_err();
    assert!(matches!(err, NetError::QuotaExceeded(_)));
    assert!(
        conc_sink
            .events()
            .iter()
            .any(|e| e.kind == "socket" && e.outcome == NetAuditOutcome::QuotaExceeded)
    );

    release_slow.notify_waiters();
    assert_eq!(slow_task.await.unwrap().unwrap().status, StatusCode::OK);

    // Idle timeout test
    let req_hang = http::Request::builder()
        .uri(format!("http://conc.example.test:{port}/hang"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert!(matches!(
        conc_client.send(req_hang).await.unwrap_err(),
        NetError::Timeout
    ));

    srv.abort();
}

#[tokio::test]
async fn tx_and_rx_byte_quota_cutoffs_and_audit_completeness() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let raw = read_raw_http_request(&mut sock).await;
            if raw.starts_with("GET /big ") {
                let body = "A".repeat(40);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            } else {
                let body = "1234567890";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let sink = Arc::new(RecordingAuditSink::new());
    let policy = Arc::new(
        AllowlistPolicy::new()
            .allow_host("quota.example.test")
            .allow_private_ips(true)
            .with_limits(NetLimits {
                session_tx_bytes: 20,
                session_rx_bytes: 15,
                connection: ConnectionLimits {
                    max_tx_bytes: 10,
                    max_rx_bytes: 20,
                    ..ConnectionLimits::default()
                },
                ..NetLimits::default()
            })
            .with_audit_sink(sink.clone()),
    );
    let dns = Arc::new(MockDnsResolver::new());
    dns.set(
        "quota.example.test",
        vec![vec!["127.0.0.1".parse().unwrap()]],
    );
    let client =
        HttpClient::new(Arc::clone(&policy) as Arc<dyn NetworkPolicy>).with_dns_resolver(dns);

    // 1. Per-connection TX limit (10) blocks 12-byte POST body.
    let req_tx_over = http::Request::builder()
        .method("POST")
        .uri(format!("http://quota.example.test:{port}/upload"))
        .body(Full::new(Bytes::from_static(b"123456789012")))
        .unwrap();
    assert!(matches!(
        client.send(req_tx_over).await.unwrap_err(),
        NetError::QuotaExceeded(_)
    ));

    // 2. Per-connection chunked RX limit (20) aborts 40-byte chunked stream.
    let req_rx_conn_over = http::Request::builder()
        .method("GET")
        .uri(format!("http://quota.example.test:{port}/big"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert!(matches!(
        client.send(req_rx_conn_over).await.unwrap_err(),
        NetError::QuotaExceeded(_)
    ));

    // 3. Session RX limit (15): 10-byte response succeeds, second 10-byte response fails.
    let policy2 = Arc::new(
        AllowlistPolicy::new()
            .allow_host("quota.example.test")
            .allow_private_ips(true)
            .with_limits(NetLimits {
                session_tx_bytes: 100,
                session_rx_bytes: 15,
                connection: ConnectionLimits {
                    max_tx_bytes: 100,
                    max_rx_bytes: 100,
                    ..ConnectionLimits::default()
                },
                ..NetLimits::default()
            })
            .with_audit_sink(sink.clone()),
    );
    let dns2 = Arc::new(MockDnsResolver::new());
    dns2.set(
        "quota.example.test",
        vec![vec!["127.0.0.1".parse().unwrap()]],
    );
    let client2 =
        HttpClient::new(Arc::clone(&policy2) as Arc<dyn NetworkPolicy>).with_dns_resolver(dns2);

    let ok_req = http::Request::builder()
        .method("POST")
        .uri(format!("http://quota.example.test:{port}/small"))
        .body(Full::new(Bytes::from_static(b"hello")))
        .unwrap();
    let res = client2.send(ok_req).await.unwrap();
    assert_eq!(res.body.len(), 10);
    assert_eq!(policy2.tx_bytes_used(), 5);
    assert_eq!(policy2.rx_bytes_used(), 10);

    let over_req = http::Request::builder()
        .method("GET")
        .uri(format!("http://quota.example.test:{port}/small"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert!(matches!(
        client2.send(over_req).await.unwrap_err(),
        NetError::QuotaExceeded(_)
    ));

    let events: Vec<NetAuditEvent> = sink.events();
    assert!(events.iter().all(|e| e.timestamp_ms > 0));
    assert!(
        events
            .iter()
            .any(|e| e.outcome == NetAuditOutcome::Allowed && e.rx_bytes == 10 && e.tx_bytes == 5)
    );
    assert!(
        events
            .iter()
            .any(|e| e.outcome == NetAuditOutcome::QuotaExceeded)
    );

    srv.abort();
}

#[tokio::test]
async fn secret_handle_reconstruction_and_header_stripping_scoped_to_allowlisted_host_and_path() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured_headers = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured_srv = Arc::clone(&captured_headers);

    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let raw = read_raw_http_request(&mut sock).await;
            captured_srv.lock().unwrap().push(raw);
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nSet-Cookie: session=secret\r\nX-Public: ok\r\nContent-Length: 2\r\n\r\nok",
                )
                .await;
        }
    });

    let mut secret_resolver = MockSecretResolver::new();
    secret_resolver.insert("API_KEY", vec!["api.example.test"], "sk-real-secret-999");
    let secret_resolver = Arc::new(secret_resolver);

    let policy = Arc::new(
        AllowlistPolicy::new()
            .with_rule(
                PolicyRule::allow(RuleTarget::ExactHost("api.example.test".to_owned()))
                    .with_path_prefix("/v1")
                    .with_inject_header("X-Policy-Auth", "{{POTEMKIN_SECRET:API_KEY}}"),
            )
            .allow_host("other.example.test")
            .strip_request_header("x-guest-leak")
            .strip_response_header("set-cookie")
            .allow_private_ips(true),
    );

    let dns = Arc::new(MockDnsResolver::new());
    dns.set("api.example.test", vec![vec!["127.0.0.1".parse().unwrap()]]);
    dns.set(
        "other.example.test",
        vec![vec!["127.0.0.1".parse().unwrap()]],
    );

    let client = HttpClient::new(policy)
        .with_dns_resolver(dns)
        .with_secret_resolver(Arc::clone(&secret_resolver) as Arc<dyn SecretResolver>);

    // 1. Disallowed path (/v2) on api.example.test is denied BEFORE secret resolution!
    let denied_path_req = http::Request::builder()
        .uri(format!("http://api.example.test:{port}/v2/data"))
        .header("Authorization", "Bearer {{POTEMKIN_SECRET:API_KEY}}")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert!(matches!(
        client.send(denied_path_req).await.unwrap_err(),
        NetError::Denied { .. }
    ));
    assert_eq!(secret_resolver.call_count(), 0);

    // 2. Allowed host in policy (other.example.test) NOT authorized for secret -> SecretResolution error!
    let unauth_host_req = http::Request::builder()
        .uri(format!("http://other.example.test:{port}/v1/data"))
        .header("Authorization", "Bearer {{POTEMKIN_SECRET:API_KEY}}")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert!(matches!(
        client.send(unauth_host_req).await.unwrap_err(),
        NetError::SecretResolution(_)
    ));
    assert!(captured_headers.lock().unwrap().is_empty());

    // 3. Allowed (host, path) reconstructs both request handle and policy inject_header,
    // strips x-guest-leak on request, and strips set-cookie on response!
    let ok_req = http::Request::builder()
        .uri(format!("http://api.example.test:{port}/v1/chat"))
        .header("Authorization", "Bearer {{POTEMKIN_SECRET:API_KEY}}")
        .header("X-Guest-Leak", "must-not-leave")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let res = client.send(ok_req).await.unwrap();
    assert_eq!(res.status, StatusCode::OK);
    assert!(
        res.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-public"))
    );
    assert!(
        !res.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
    );

    let sent_raw = captured_headers.lock().unwrap()[0].clone();
    assert!(sent_raw.contains("authorization: Bearer sk-real-secret-999"));
    assert!(
        sent_raw.contains("X-Policy-Auth: sk-real-secret-999")
            || sent_raw.contains("x-policy-auth: sk-real-secret-999")
    );
    assert!(!sent_raw.contains("POTEMKIN_SECRET"));
    assert!(!sent_raw.to_ascii_lowercase().contains("x-guest-leak"));

    srv.abort();
}

#[tokio::test]
async fn ssrf_blocks_siit_translated_and_teredo_ipv6() {
    let policy = Arc::new(AllowlistPolicy::new().allow_host("target.example.test"));

    for ip_str in [
        "::ffff:0:127.0.0.1",
        "::ffff:0:169.254.169.254",
        "2001::1",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
    ] {
        let decision = policy
            .evaluate_connect(&ConnectRequest {
                host: Some("target.example.test".to_owned()),
                ip: ip_str.parse().unwrap(),
                port: 443,
                protocol: Protocol::Https,
            })
            .await;
        assert!(
            matches!(
                decision,
                NetDecision::Deny {
                    posix_errno: NetErrno::Ehostunreach,
                    ..
                }
            ),
            "expected SSRF block for {ip_str}"
        );
    }

    let client = HttpClient::new(policy);
    for url in [
        "http://[::ffff:0:127.0.0.1]:8080/secret",
        "http://[::ffff:0:169.254.169.254]/latest/meta-data/",
        "http://[2001::1]:8080/tunnel",
    ] {
        let req = http::Request::builder()
            .method("GET")
            .uri(url)
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert!(
            matches!(
                client.send(req).await.unwrap_err(),
                NetError::SsrfBlocked(_)
            ),
            "expected SsrfBlocked for {url}"
        );
    }
}

#[tokio::test]
async fn wildcard_rejects_leading_dot_and_normalize_host_strips_dots_and_zone_ids() {
    let policy = AllowlistPolicy::new()
        .allow_wildcard_domain("*.example.com")
        .allow_host("exact.example.org");

    // Leading dot or multi-dot empty labels must NOT match *.example.com.
    for rejected in [
        ".example.com",
        "..example.com",
        "a..example.com",
        "example.com",
    ] {
        assert!(
            matches!(
                policy.evaluate_dns(rejected).await,
                NetDecision::Deny { .. }
            ),
            "expected {rejected} to be denied by *.example.com"
        );
    }

    // Multiple trailing dots normalize cleanly, and multi-byte UTF-8 prefixes do not panic.
    assert!(matches!(
        policy.evaluate_dns("sub.example.com...").await,
        NetDecision::Allow { .. }
    ));
    assert!(matches!(
        policy.evaluate_dns("ü.example.com").await,
        NetDecision::Allow { .. }
    ));
    assert!(matches!(
        policy.evaluate_dns("EXACT.EXAMPLE.ORG..").await,
        NetDecision::Allow { .. }
    ));

    // Trailing dots and IPv6 zone IDs must never bypass SSRF checks in evaluate_dns / evaluate_http.
    for bypass_host in [
        "[::1].",
        "[::1]..",
        "127.0.0.1..",
        "fe80::1%eth0",
        "[fe80::1%eth0].",
    ] {
        assert!(
            matches!(
                policy.evaluate_dns(bypass_host).await,
                NetDecision::Deny {
                    posix_errno: NetErrno::Ehostunreach,
                    ..
                }
            ),
            "expected SSRF block for {bypass_host}"
        );
    }
}

#[tokio::test]
async fn path_scoped_allow_rule_skips_raw_tcp_and_udp_connect() {
    let policy = AllowlistPolicy::new().with_rule(
        PolicyRule::allow(RuleTarget::ExactHost("api.example.com".to_owned()))
            .with_path_prefix("/v1"),
    );

    let public_ip: IpAddr = "93.184.216.34".parse().unwrap();

    // Raw TCP and UDP must NOT match a path-scoped HTTP Allow rule.
    for proto in [Protocol::Tcp, Protocol::Udp] {
        assert!(
            matches!(
                policy
                    .evaluate_connect(&ConnectRequest {
                        host: Some("api.example.com".to_owned()),
                        ip: public_ip,
                        port: 443,
                        protocol: proto,
                    })
                    .await,
                NetDecision::Deny { .. }
            ),
            "expected path-scoped Allow rule to skip {proto:?}"
        );
    }

    // HTTPS connect (paired with evaluate_http path checks) still matches.
    assert!(matches!(
        policy
            .evaluate_connect(&ConnectRequest {
                host: Some("api.example.com".to_owned()),
                ip: public_ip,
                port: 443,
                protocol: Protocol::Https,
            })
            .await,
        NetDecision::Allow { .. }
    ));
}

#[tokio::test]
async fn ssrf_and_dns_denied_post_do_not_consume_tx_bytes_used() {
    let policy = Arc::new(
        AllowlistPolicy::new()
            .allow_host("rebind.example.test")
            .deny_host("denied-dns.example.test")
            .with_limits(NetLimits {
                session_tx_bytes: 100,
                ..NetLimits::default()
            }),
    );

    let dns = Arc::new(MockDnsResolver::new());
    dns.set(
        "rebind.example.test",
        vec![vec!["127.0.0.1".parse().unwrap()]],
    );

    let client =
        HttpClient::new(Arc::clone(&policy) as Arc<dyn NetworkPolicy>).with_dns_resolver(dns);

    // 1. SSRF-blocked POST after DNS resolution must NOT consume session TX quota.
    let ssrf_post = http::Request::builder()
        .method("POST")
        .uri("http://rebind.example.test:8080/submit")
        .body(Full::new(Bytes::from_static(b"payload-of-20-bytes!")))
        .unwrap();
    assert!(matches!(
        client.send(ssrf_post).await.unwrap_err(),
        NetError::SsrfBlocked(_)
    ));
    assert_eq!(policy.tx_bytes_used(), 0);

    // 2. DNS-denied POST must NOT consume session TX quota.
    let dns_denied_post = http::Request::builder()
        .method("POST")
        .uri("http://denied-dns.example.test:8080/submit")
        .body(Full::new(Bytes::from_static(b"payload-of-20-bytes!")))
        .unwrap();
    assert!(matches!(
        client.send(dns_denied_post).await.unwrap_err(),
        NetError::Denied { .. }
    ));
    assert_eq!(policy.tx_bytes_used(), 0);
}
