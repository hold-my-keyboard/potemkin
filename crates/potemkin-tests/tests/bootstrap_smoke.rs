#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use potemkin::{
    AllowlistPolicy, DefaultDenyPolicy, ExecLimits, NetworkPolicy, Potemkin, SecretRedactor,
    SecretVisibility, VfsPath,
};
use potemkin_net::{ConnectRequest, NetDecision, Protocol};
use potemkin_runtime::WasmEngine;
use std::net::{IpAddr, Ipv4Addr};

#[test]
fn vfs_path_normalization_and_security_rejections() {
    assert_eq!(VfsPath::new("/a/b/../c/./d").unwrap().as_str(), "/a/c/d");
    assert_eq!(
        VfsPath::new("/tmp/foo:bar").unwrap().as_str(),
        "/tmp/foo:bar"
    );
    assert!(VfsPath::new("C:/Windows").is_err());
    assert!(VfsPath::new("\\\\?\\C:\\foo").is_err());
    assert!(VfsPath::new("//?/C:/foo").is_err());
    assert!(VfsPath::new("/tmp/bad\\path").is_err());
    assert!(VfsPath::new("/tmp/nul\0byte").is_err());
    assert!(VfsPath::new("relative/path").is_err());
}

#[tokio::test]
async fn default_deny_and_ssrf_guard() {
    let deny = DefaultDenyPolicy::new();
    assert!(matches!(
        deny.evaluate_dns("example.com").await,
        NetDecision::Deny { .. }
    ));

    let allow = AllowlistPolicy::new().allow_host("example.com");
    assert!(matches!(
        allow.evaluate_dns("example.com").await,
        NetDecision::Allow { .. }
    ));
    let ssrf = allow
        .evaluate_connect(&ConnectRequest {
            host: Some("example.com".to_owned()),
            ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            port: 443,
            protocol: Protocol::Https,
        })
        .await;
    assert!(matches!(ssrf, NetDecision::Deny { .. }));
}

#[tokio::test]
async fn builder_and_secret_metadata_smoke() {
    let session = Potemkin::builder()
        .user("faber")
        .limits(ExecLimits::audio_safe())
        .secret(
            "API_KEY",
            "super-secret-token-1234",
            SecretVisibility::ProtectedSecret {
                description: Some("test key".to_owned()),
                allowed_hosts: vec!["api.example.com".to_owned()],
                allowed_bridges: vec![],
            },
        )
        .build()
        .await
        .unwrap();

    let meta = session.secret_metadata().unwrap();
    assert_eq!(meta.len(), 1);
    assert_eq!(meta[0].handle, "{{POTEMKIN_SECRET:API_KEY}}");

    let mut redactor = SecretRedactor::new();
    redactor
        .register("API_KEY", "super-secret-token-1234", false)
        .unwrap();
    assert_eq!(
        redactor.redact_str("leaked super-secret-token-1234 here"),
        "leaked [REDACTED:API_KEY] here"
    );

    let engine = WasmEngine::new().unwrap();
    assert_eq!(engine.cached_modules_len(), 0);
}
