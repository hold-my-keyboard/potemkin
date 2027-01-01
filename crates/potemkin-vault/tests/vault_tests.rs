#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine as _;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use potemkin_vault::{
    EnvPolicy, GlobalProfile, SandboxVault, SecretRedactor, SecretVisibility, VaultError,
    VaultLockMode, format_secret_handle,
};

const RFC3986_UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TestTempDir {
    path: PathBuf,
}

impl TestTempDir {
    fn new(prefix: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "potemkin-vault-test-{prefix}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn assert_no_temp_siblings(dir: &Path) {
    let entries = std::fs::read_dir(dir).expect("read dir");
    for entry in entries {
        let name = entry.expect("dir entry").file_name();
        let name_str = name.to_string_lossy();
        assert!(
            !name_str.contains(".tmp."),
            "leftover temp file found after atomic write: {name_str}"
        );
    }
}

fn lowercase_percent(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            out.push('%');
            out.push(char::from(bytes[i + 1].to_ascii_lowercase()));
            out.push(char::from(bytes[i + 2].to_ascii_lowercase()));
            i += 3;
        } else {
            let ch = s[i..].chars().next().expect("valid utf8 char");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[test]
fn global_profile_load_default_and_persistence_roundtrip() {
    let default_profile = GlobalProfile::load_default().expect("load_default should succeed");
    // Cargo sets CARGO_MANIFEST_DIR in host env; GlobalProfile must never inherit raw host env.
    assert!(
        !default_profile
            .default_env()
            .contains_key("CARGO_MANIFEST_DIR")
    );
    assert!(!default_profile.default_env().contains_key("PATH"));

    let dir = TestTempDir::new("profile");
    let profile_path = dir.path().join("nested").join("global_profile.json");

    let mut profile = GlobalProfile::new();
    profile.set_var("EDITOR", "nvim");
    profile.set_var("LANG", "en_US.UTF-8");
    profile.default_packs.push("coreutils".to_owned());

    profile
        .save_to_path(&profile_path)
        .expect("save_to_path should succeed");
    assert_no_temp_siblings(profile_path.parent().expect("parent"));

    let loaded = GlobalProfile::load_from_path(&profile_path).expect("load_from_path");
    assert_eq!(loaded, profile);
}

#[test]
fn env_policy_three_tier_resolution_and_zero_host_inheritance() {
    let mut profile = GlobalProfile::new();
    profile.set_var("LANG", "en_US.UTF-8");
    profile.set_var("GLOBAL_VAR", "from-global");
    profile.set_var("SHARED_KEY", "tier2-global");

    let vault = SandboxVault::new();
    vault
        .set("VAULT_PUBLIC", "guest-val", SecretVisibility::GuestVisible)
        .expect("set guest visible");
    vault
        .set("SHARED_KEY", "tier3-vault", SecretVisibility::GuestVisible)
        .expect("set shared key");
    vault
        .set(
            "API_TOKEN",
            "super-secret-token-value",
            SecretVisibility::ProtectedSecret {
                description: Some("External API key".to_owned()),
                allowed_hosts: vec!["api.example.com".to_owned()],
                allowed_bridges: vec![],
            },
        )
        .expect("set protected secret");

    let policy = EnvPolicy::new("faber")
        .with_global_profile(profile)
        .env_from_host("CARGO_MANIFEST_DIR")
        .env_map_from_host("CARGO_PKG_NAME", "MAPPED_PKG")
        .env("SHARED_KEY", "tier3-explicit")
        .env("EXPLICIT_ONLY", "explicit");

    let resolved = policy.resolve(Some(&vault)).expect("resolve env");

    // Tier 1 synthetic defaults
    assert_eq!(
        resolved.get("HOME").map(String::as_str),
        Some("/home/faber")
    );
    assert_eq!(resolved.get("USER").map(String::as_str), Some("faber"));
    assert_eq!(resolved.get("LOGNAME").map(String::as_str), Some("faber"));
    assert_eq!(resolved.get("SHELL").map(String::as_str), Some("/bin/bash"));
    assert_eq!(
        resolved.get("PATH").map(String::as_str),
        Some("/usr/local/bin:/usr/bin:/bin")
    );
    assert_eq!(
        resolved.get("TERM").map(String::as_str),
        Some("xterm-256color")
    );

    // Tier 2 -> Tier 3 precedence
    assert_eq!(
        resolved.get("LANG").map(String::as_str),
        Some("en_US.UTF-8")
    );
    assert_eq!(
        resolved.get("GLOBAL_VAR").map(String::as_str),
        Some("from-global")
    );
    assert_eq!(
        resolved.get("VAULT_PUBLIC").map(String::as_str),
        Some("guest-val")
    );
    assert_eq!(
        resolved.get("SHARED_KEY").map(String::as_str),
        Some("tier3-explicit")
    );
    assert_eq!(
        resolved.get("EXPLICIT_ONLY").map(String::as_str),
        Some("explicit")
    );

    // Cherry-picked host vars only; unpicked host vars must stay absent
    assert_eq!(
        resolved.get("CARGO_MANIFEST_DIR").map(String::as_str),
        std::env::var("CARGO_MANIFEST_DIR").ok().as_deref()
    );
    assert_eq!(
        resolved.get("MAPPED_PKG").map(String::as_str),
        std::env::var("CARGO_PKG_NAME").ok().as_deref()
    );
    assert!(!resolved.contains_key("CARGO_PKG_NAME"));
    assert!(!resolved.contains_key("CARGO_PKG_VERSION"));

    // ProtectedSecret must NEVER appear in guest env or EnvPolicy::resolve()
    assert!(!resolved.contains_key("API_TOKEN"));
    let guest_env = vault.get_guest_env().expect("get_guest_env");
    assert!(!guest_env.contains_key("API_TOKEN"));
    assert!(
        !resolved
            .values()
            .any(|v| v.contains("super-secret-token-value"))
    );
}

#[test]
fn sandbox_vault_metadata_reconstruction_and_strict_allowlists() {
    let vault = SandboxVault::new();
    vault
        .set("PUBLIC_CFG", "non-secret", SecretVisibility::GuestVisible)
        .expect("set public");
    vault
        .set(
            "OPENAI_KEY",
            "sk-test-secret-987654",
            SecretVisibility::ProtectedSecret {
                description: Some("OpenAI API key".to_owned()),
                allowed_hosts: vec!["api.openai.com".to_owned(), "*.example.com".to_owned()],
                allowed_bridges: vec!["faber".to_owned(), "media-*".to_owned()],
            },
        )
        .expect("set protected");
    vault
        .set(
            "UNSAFE_WILDCARD",
            "should-never-reconstruct",
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec!["*".to_owned()],
                allowed_bridges: vec!["*".to_owned()],
            },
        )
        .expect("set bare wildcard");

    let meta = vault.secret_metadata().expect("secret_metadata");
    assert_eq!(meta.len(), 2);
    assert_eq!(meta[0].name, "OPENAI_KEY");
    assert_eq!(meta[0].handle, "{{POTEMKIN_SECRET:OPENAI_KEY}}");
    assert_eq!(meta[0].description.as_deref(), Some("OpenAI API key"));
    // Metadata must never contain raw secret value
    let meta_json = serde_json::to_string(&meta).expect("serialize metadata");
    assert!(!meta_json.contains("sk-test-secret-987654"));

    let handle = format_secret_handle("OPENAI_KEY");

    // Approved exact (case-insensitive DNS) & wildcard subdomain hosts
    assert_eq!(
        vault
            .reconstruct_for_host(&handle, "api.openai.com")
            .expect("exact host")
            .as_str(),
        "sk-test-secret-987654"
    );
    assert_eq!(
        vault
            .reconstruct_for_host(&handle, "API.OPENAI.COM")
            .expect("case-insensitive host")
            .as_str(),
        "sk-test-secret-987654"
    );
    assert_eq!(
        vault
            .reconstruct_for_host(&handle, "svc.example.com")
            .expect("wildcard subdomain")
            .as_str(),
        "sk-test-secret-987654"
    );
    assert_eq!(
        vault
            .reconstruct_for_host(&handle, "deep.svc.example.com")
            .expect("deep wildcard subdomain")
            .as_str(),
        "sk-test-secret-987654"
    );

    // Unapproved / bypass host patterns strictly refused
    for bad_host in [
        "evil.com",
        "example.com",
        "notexample.com",
        ".example.com",
        "api.openai.com:443",
        "api.openai.com/v1",
        "user@api.openai.com",
        "",
    ] {
        let err = vault
            .reconstruct_for_host(&handle, bad_host)
            .expect_err("unapproved host must fail");
        assert!(
            matches!(err, VaultError::UnauthorizedTarget { .. }),
            "expected UnauthorizedTarget for {bad_host:?}, got {err:?}"
        );
    }

    // Approved & unapproved bridges
    assert_eq!(
        vault
            .reconstruct_for_bridge(&handle, "faber")
            .expect("exact bridge")
            .as_str(),
        "sk-test-secret-987654"
    );
    assert_eq!(
        vault
            .reconstruct_for_bridge(&handle, "media-render")
            .expect("wildcard bridge")
            .as_str(),
        "sk-test-secret-987654"
    );
    for bad_bridge in ["blender", "faber-other", "media-/escape", ""] {
        assert!(matches!(
            vault.reconstruct_for_bridge(&handle, bad_bridge),
            Err(VaultError::UnauthorizedTarget { .. })
        ));
    }

    // Bare "*" allowlist must be strictly refused
    let unsafe_handle = format_secret_handle("UNSAFE_WILDCARD");
    assert!(matches!(
        vault.reconstruct_for_host(&unsafe_handle, "anything.com"),
        Err(VaultError::UnauthorizedTarget { .. })
    ));
    assert!(matches!(
        vault.reconstruct_for_bridge(&unsafe_handle, "anything"),
        Err(VaultError::UnauthorizedTarget { .. })
    ));

    // GuestVisible & unknown handles must be refused
    assert!(matches!(
        vault.reconstruct_for_host(&format_secret_handle("PUBLIC_CFG"), "api.openai.com"),
        Err(VaultError::UnauthorizedTarget { .. })
    ));
    assert!(matches!(
        vault.reconstruct_for_host(&format_secret_handle("MISSING"), "api.openai.com"),
        Err(VaultError::UnauthorizedTarget { .. })
    ));
}

#[test]
fn redactor_rejects_short_secrets_unless_opted_in() {
    let mut redactor = SecretRedactor::new();
    assert!(matches!(
        redactor.register_secret("EMPTY", ""),
        Err(VaultError::InvalidSecret(_))
    ));
    assert!(matches!(
        redactor.register_secret("SHORT1", "a"),
        Err(VaultError::InvalidSecret(_))
    ));
    assert!(matches!(
        redactor.register_secret("SHORT3", "abc"),
        Err(VaultError::InvalidSecret(_))
    ));
    assert!(matches!(
        redactor.register_secret_with_options("SHORT3", "abc", false),
        Err(VaultError::InvalidSecret(_))
    ));

    redactor
        .register_secret_with_options("SHORT_OK", "abc", true)
        .expect("allow_short=true should succeed");
    assert_eq!(
        redactor.redact_str("prefix abc suffix"),
        "prefix [REDACTED:SHORT_OK] suffix"
    );
}

#[test]
fn redactor_longest_match_first_prevents_partial_leaks() {
    let mut redactor = SecretRedactor::new();
    redactor
        .register_secret("BASE_KEY", "sk-live-1234")
        .expect("register short");
    redactor
        .register_secret("FULL_KEY", "sk-live-12345678")
        .expect("register long");

    let out = redactor.redact_str("Authorization: Bearer sk-live-12345678 and sk-live-1234");
    assert_eq!(
        out,
        "Authorization: Bearer [REDACTED:FULL_KEY] and [REDACTED:BASE_KEY]"
    );

    // Padded Base64 must win over unpadded Base64 so no trailing `=` leaks
    let mut b64_redactor = SecretRedactor::new();
    b64_redactor
        .register_secret("FOUR", "abcd")
        .expect("register 4-byte");
    let padded = base64::engine::general_purpose::STANDARD.encode(b"abcd");
    assert!(padded.ends_with("=="));
    assert_eq!(
        b64_redactor.redact_str(&format!("hdr={padded}&ok=1")),
        "hdr=[REDACTED:FOUR]&ok=1"
    );
}

#[test]
fn redactor_stream_exhaustive_split_boundaries_all_encodings_and_utf8() {
    let secret = "sk+live/99=\"\n\\🦀";
    let mut redactor = SecretRedactor::new();
    redactor
        .register_secret("API_SECRET", secret)
        .expect("register secret");

    let b64_std = base64::engine::general_purpose::STANDARD.encode(secret.as_bytes());
    let b64_std_nopad = base64::engine::general_purpose::STANDARD_NO_PAD.encode(secret.as_bytes());
    let b64_url = base64::engine::general_purpose::URL_SAFE.encode(secret.as_bytes());
    let b64_url_nopad = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret.as_bytes());
    let hex_lower = hex::encode(secret.as_bytes());
    let hex_upper = hex::encode_upper(secret.as_bytes());
    let pct_non_alnum_upper = utf8_percent_encode(secret, NON_ALPHANUMERIC).to_string();
    let pct_non_alnum_lower = lowercase_percent(&pct_non_alnum_upper);
    let pct_rfc_upper = utf8_percent_encode(secret, RFC3986_UNRESERVED).to_string();
    let pct_rfc_lower = lowercase_percent(&pct_rfc_upper);
    let json_body = {
        let s = serde_json::to_string(secret).expect("json encode");
        s[1..s.len() - 1].to_owned()
    };

    let payload = format!(
        "prefix-é-日本語-🦀|\
         raw={secret}|\
         b64s={b64_std}|\
         b64sn={b64_std_nopad}|\
         b64u={b64_url}|\
         b64un={b64_url_nopad}|\
         hexl={hex_lower}|\
         hexu={hex_upper}|\
         pctau={pct_non_alnum_upper}|\
         pctal={pct_non_alnum_lower}|\
         pctru={pct_rfc_upper}|\
         pctrl={pct_rfc_lower}|\
         json=\"{json_body}\"|\
         suffix-🦀-é"
    );

    let expected = "prefix-é-日本語-🦀|\
         raw=[REDACTED:API_SECRET]|\
         b64s=[REDACTED:API_SECRET]|\
         b64sn=[REDACTED:API_SECRET]|\
         b64u=[REDACTED:API_SECRET]|\
         b64un=[REDACTED:API_SECRET]|\
         hexl=[REDACTED:API_SECRET]|\
         hexu=[REDACTED:API_SECRET]|\
         pctau=[REDACTED:API_SECRET]|\
         pctal=[REDACTED:API_SECRET]|\
         pctru=[REDACTED:API_SECRET]|\
         pctrl=[REDACTED:API_SECRET]|\
         json=\"[REDACTED:API_SECRET]\"|\
         suffix-🦀-é";

    assert_eq!(redactor.redact_str(&payload), expected);

    let payload_bytes = payload.as_bytes();

    // 1. Split at EVERY single byte offset (including mid-UTF-8 and mid-needle!)
    for split in 0..=payload_bytes.len() {
        let mut stream = redactor.stream();
        let mut collected = String::new();
        collected.push_str(&stream.push_bytes(&payload_bytes[..split]));
        collected.push_str(&stream.push_bytes(&payload_bytes[split..]));
        collected.push_str(&stream.finish());
        assert_eq!(
            collected, expected,
            "mismatch at 2-way byte split offset {split}"
        );
    }

    // 2. 1-byte-at-a-time streaming
    {
        let mut stream = redactor.stream();
        let mut collected = String::new();
        for b in payload_bytes {
            collected.push_str(&stream.push_bytes(std::slice::from_ref(b)));
        }
        collected.push_str(&stream.finish());
        assert_eq!(collected, expected, "mismatch in 1-byte streaming");
    }

    // 3. Prime-sized chunks (3, 5, 7 bytes)
    for chunk_size in [3usize, 5, 7] {
        let mut stream = redactor.stream();
        let mut collected = String::new();
        for chunk in payload_bytes.chunks(chunk_size) {
            collected.push_str(&stream.push_bytes(chunk));
        }
        collected.push_str(&stream.finish());
        assert_eq!(
            collected, expected,
            "mismatch in {chunk_size}-byte chunking"
        );
    }
}

#[test]
fn redactor_stream_utf8_boundaries_without_secrets_and_truncated_eof() {
    let redactor = SecretRedactor::new();
    let input = "hello é 日本語 🦀 world";
    let mut stream = redactor.stream();
    let mut out = String::new();
    for byte in input.as_bytes() {
        out.push_str(&stream.push_bytes(std::slice::from_ref(byte)));
    }
    out.push_str(&stream.finish());
    assert_eq!(out, input);

    // Truncated trailing 4-byte emoji at EOF must emit U+FFFD cleanly on finish()
    let mut trunc_stream = redactor.stream();
    let mut trunc_out = trunc_stream.push_bytes(b"ok ");
    trunc_out.push_str(&trunc_stream.push_bytes(&[0xF0, 0x9F]));
    assert_eq!(trunc_out, "ok ");
    trunc_out.push_str(&trunc_stream.finish());
    assert_eq!(trunc_out, "ok \u{FFFD}");
}

#[test]
fn encrypted_passphrase_roundtrip_disk_opacity_and_lock_lifecycle() {
    let dir = TestTempDir::new("passphrase");
    let vault_path = dir.path().join("sandbox.vault");

    let secret_val = "sk-ant-api03-very-sensitive-token-xyz";
    let blob_val = b"VFS_SNAPSHOT_BINARY_SECRET_PAYLOAD_999";

    let vault = SandboxVault::new();
    assert_eq!(vault.lock_mode(), VaultLockMode::Unlocked);
    assert!(!vault.is_locked());

    vault
        .set(
            "GUEST_FOO",
            "guest-bar-visible",
            SecretVisibility::GuestVisible,
        )
        .expect("set guest");
    vault
        .set(
            "ANTHROPIC_KEY",
            secret_val,
            SecretVisibility::ProtectedSecret {
                description: Some("Anthropic API key".to_owned()),
                allowed_hosts: vec!["api.anthropic.com".to_owned()],
                allowed_bridges: vec!["claude-bridge".to_owned()],
            },
        )
        .expect("set secret");
    vault
        .put_blob("vfs_overlay_snap", blob_val)
        .expect("put_blob");

    let passphrase = b"correct-horse-battery-staple";
    vault
        .save_encrypted(&vault_path, VaultLockMode::EncryptedPassphrase, passphrase)
        .expect("save_encrypted");
    assert_no_temp_siblings(dir.path());
    assert_eq!(vault.lock_mode(), VaultLockMode::EncryptedPassphrase);

    // Raw disk scan: zero plaintext secrets, keys, or blob bytes may appear on disk
    let disk_bytes = std::fs::read(&vault_path).expect("read disk vault");
    for needle in [
        secret_val.as_bytes(),
        b"ANTHROPIC_KEY",
        b"GUEST_FOO",
        b"guest-bar-visible",
        b"vfs_overlay_snap",
        blob_val,
    ] {
        assert!(
            !disk_bytes.windows(needle.len()).any(|w| w == needle),
            "plaintext leaked on disk: {:?}",
            String::from_utf8_lossy(needle)
        );
    }

    // Wrong passphrase must fail with InvalidCredentials
    assert!(matches!(
        SandboxVault::open_encrypted(&vault_path, b"wrong-passphrase"),
        Err(VaultError::InvalidCredentials)
    ));

    // Reopen with right passphrase
    let reopened = SandboxVault::open_encrypted(&vault_path, passphrase).expect("open_encrypted");
    assert_eq!(reopened.lock_mode(), VaultLockMode::EncryptedPassphrase);
    assert!(!reopened.is_locked());
    assert_eq!(
        reopened
            .get_guest_env()
            .expect("guest env")
            .get("GUEST_FOO")
            .map(String::as_str),
        Some("guest-bar-visible")
    );
    assert_eq!(
        reopened
            .reconstruct_for_host(&format_secret_handle("ANTHROPIC_KEY"), "api.anthropic.com")
            .expect("reconstruct host")
            .as_str(),
        secret_val
    );
    assert_eq!(
        reopened
            .get_blob("vfs_overlay_snap")
            .expect("get_blob")
            .as_deref()
            .map(Vec::as_slice),
        Some(blob_val.as_slice())
    );

    // In-memory edit before lock() is preserved across lock() -> unlock_passphrase()
    reopened
        .put_blob("post_open_blob", b"updated-blob-bytes")
        .expect("put_blob post open");
    reopened.lock();
    assert!(reopened.is_locked());

    // All reads/writes refused while locked
    assert!(matches!(reopened.get_guest_env(), Err(VaultError::Locked)));
    assert!(matches!(
        reopened.secret_metadata(),
        Err(VaultError::Locked)
    ));
    assert!(matches!(
        reopened.reconstruct_for_host(&format_secret_handle("ANTHROPIC_KEY"), "api.anthropic.com"),
        Err(VaultError::Locked)
    ));
    assert!(matches!(
        reopened.reconstruct_for_bridge(&format_secret_handle("ANTHROPIC_KEY"), "claude-bridge"),
        Err(VaultError::Locked)
    ));
    assert!(matches!(
        reopened.get_blob("vfs_overlay_snap"),
        Err(VaultError::Locked)
    ));
    assert!(matches!(
        reopened.put_blob("k", b"v"),
        Err(VaultError::Locked)
    ));
    assert!(matches!(
        reopened.set("k", "v", SecretVisibility::GuestVisible),
        Err(VaultError::Locked)
    ));
    assert!(matches!(reopened.redactor(), Err(VaultError::Locked)));
    assert!(matches!(
        reopened.save_encrypted(&vault_path, VaultLockMode::EncryptedPassphrase, passphrase),
        Err(VaultError::Locked)
    ));
    assert!(matches!(
        EnvPolicy::new("user").resolve(Some(&reopened)),
        Err(VaultError::Locked)
    ));

    // Wrong unlock modes/passphrases fail without unlocking
    assert!(matches!(
        reopened.unlock_passphrase(b"bad-pw"),
        Err(VaultError::InvalidCredentials)
    ));
    assert!(matches!(
        reopened.unlock_key(&[7u8; 32]),
        Err(VaultError::InvalidCredentials)
    ));
    assert!(reopened.is_locked());

    // Correct unlock restores entries and blobs
    reopened
        .unlock_passphrase(passphrase)
        .expect("unlock_passphrase");
    assert!(!reopened.is_locked());
    assert_eq!(
        reopened
            .get_blob("post_open_blob")
            .expect("get post_open_blob")
            .as_deref()
            .map(Vec::as_slice),
        Some(b"updated-blob-bytes".as_slice())
    );
}

#[test]
fn encrypted_key_provider_and_open_locked_roundtrip() {
    let dir = TestTempDir::new("key-provider");
    let vault_path = dir.path().join("key.vault");

    let key = [0x42u8; 32];
    let wrong_key = [0x43u8; 32];

    let vault = SandboxVault::new();
    vault
        .set(
            "ELEVEN_KEY",
            "eleven-secret-9999",
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec!["api.elevenlabs.io".to_owned()],
                allowed_bridges: vec![],
            },
        )
        .expect("set");
    vault.put_blob("snap", b"blob-data-123").expect("put_blob");

    // Wrong-length credential refused
    assert!(matches!(
        vault.save_encrypted(
            &vault_path,
            VaultLockMode::EncryptedKeyProvider,
            b"too-short"
        ),
        Err(VaultError::InvalidCredentials)
    ));

    vault
        .save_encrypted(&vault_path, VaultLockMode::EncryptedKeyProvider, &key)
        .expect("save_encrypted");

    assert!(matches!(
        SandboxVault::open_encrypted(&vault_path, &wrong_key),
        Err(VaultError::InvalidCredentials)
    ));

    let locked = SandboxVault::open_locked(&vault_path).expect("open_locked");
    assert!(locked.is_locked());
    assert_eq!(locked.lock_mode(), VaultLockMode::EncryptedKeyProvider);
    assert!(matches!(
        locked.unlock_key(&wrong_key),
        Err(VaultError::InvalidCredentials)
    ));
    assert!(matches!(
        locked.unlock_passphrase(b"pass"),
        Err(VaultError::InvalidCredentials)
    ));

    locked.unlock_key(&key).expect("unlock_key");
    assert!(!locked.is_locked());
    assert_eq!(
        locked
            .get_blob("snap")
            .expect("get_blob")
            .as_deref()
            .map(Vec::as_slice),
        Some(b"blob-data-123".as_slice())
    );
    assert_eq!(
        locked
            .reconstruct_for_host(&format_secret_handle("ELEVEN_KEY"), "api.elevenlabs.io")
            .expect("reconstruct")
            .as_str(),
        "eleven-secret-9999"
    );
}

#[test]
fn aead_tamper_detection_across_every_header_nonce_ciphertext_and_tag_offset() {
    let dir = TestTempDir::new("tamper");
    let vault_path = dir.path().join("tamper.vault");
    let tamper_path = dir.path().join("tamper-bitflip.vault");

    let key = [0xA5u8; 32];
    let vault = SandboxVault::new();
    vault
        .set(
            "TOKEN",
            "secret-tamper-check-value",
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec!["api.example.com".to_owned()],
                allowed_bridges: vec![],
            },
        )
        .expect("set");
    vault
        .put_blob("overlay", b"overlay-contents-0123456789")
        .expect("put_blob");
    vault
        .save_encrypted(&vault_path, VaultLockMode::EncryptedKeyProvider, &key)
        .expect("save");

    let original = std::fs::read(&vault_path).expect("read original");
    assert!(original.len() > 83 + 16);

    // Flip 1 bit at every byte offset across header (magic, version, mode, params, salt, nonce, key_check, crc), ciphertext, and Poly1305 tag!
    for offset in 0..original.len() {
        let mut mutated = original.clone();
        mutated[offset] ^= 0x01;
        std::fs::write(&tamper_path, &mutated).expect("write mutated");
        let res = SandboxVault::open_encrypted(&tamper_path, &key);
        assert!(
            matches!(res, Err(VaultError::TamperedOrCorrupt)),
            "bit-flip at offset {offset}/{} was not caught as TamperedOrCorrupt: {res:?}",
            original.len()
        );
    }

    // Truncated container must also fail with TamperedOrCorrupt
    for trunc_len in [0usize, 1, 8, 82, 83, original.len() - 1] {
        std::fs::write(&tamper_path, &original[..trunc_len]).expect("write truncated");
        let res = SandboxVault::open_encrypted(&tamper_path, &key);
        assert!(
            matches!(res, Err(VaultError::TamperedOrCorrupt)),
            "truncation to {trunc_len} bytes was not caught as TamperedOrCorrupt: {res:?}"
        );
    }
}

#[test]
fn passphrase_aead_tamper_detection_header_salt_nonce_ciphertext_tag() {
    let dir = TestTempDir::new("tamper-pw");
    let vault_path = dir.path().join("pw.vault");
    let tamper_path = dir.path().join("pw-bitflip.vault");
    let passphrase = b"passphrase-tamper-test";

    let vault = SandboxVault::new();
    vault
        .set("K", "secret-val-1234", SecretVisibility::GuestVisible)
        .expect("set");
    vault.put_blob("b", b"blob").expect("put_blob");
    vault
        .save_encrypted(&vault_path, VaultLockMode::EncryptedPassphrase, passphrase)
        .expect("save");

    let original = std::fs::read(&vault_path).expect("read original");
    // Sample critical offsets: magic(0), version(8), mode(10), m_cost(11), salt(23), nonce(39), key_check(63), crc(79), ciphertext(83), tag(len-1)
    for offset in [0, 8, 10, 11, 23, 39, 63, 79, 83, original.len() - 1] {
        let mut mutated = original.clone();
        mutated[offset] ^= 0x80;
        std::fs::write(&tamper_path, &mut mutated).expect("write mutated");
        let res = SandboxVault::open_encrypted(&tamper_path, passphrase);
        assert!(
            matches!(res, Err(VaultError::TamperedOrCorrupt)),
            "passphrase bit-flip at offset {offset} was not caught as TamperedOrCorrupt: {res:?}"
        );
    }
}

#[test]
fn sandbox_vault_redactor_only_redacts_protected_secrets_and_handles_json_slash_and_spaces() {
    let vault = SandboxVault::new();
    vault
        .set(
            "VISIBLE_VAL",
            "plain-visible-1234",
            SecretVisibility::GuestVisible,
        )
        .expect("set visible");
    vault
        .set(
            "PATH_SECRET",
            "tok en/with spaces+plus",
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec!["api.example.com".to_owned()],
                allowed_bridges: vec![],
            },
        )
        .expect("set protected");

    let redactor = vault.redactor().expect("build redactor");
    let mut stream = redactor.stream();
    let msg = "visible=plain-visible-1234 json_slash=tok en\\/with spaces+plus form=tok+en%2fwith+spaces%2bplus";
    let mut out = stream.push_str(&msg[..25]);
    out.push_str(&stream.push_str(&msg[25..]));
    out.push_str(&stream.finish());
    assert_eq!(
        out,
        "visible=plain-visible-1234 json_slash=[REDACTED:PATH_SECRET] form=[REDACTED:PATH_SECRET]"
    );
}

#[test]
fn save_encrypted_rejects_unlocked_mode_and_corrupt_profile_errors() {
    let dir = TestTempDir::new("errors");
    let vault_path = dir.path().join("unlocked.vault");
    let vault = SandboxVault::new();
    assert!(matches!(
        vault.save_encrypted(&vault_path, VaultLockMode::Unlocked, b""),
        Err(VaultError::Crypto(_))
    ));
    assert!(!vault_path.exists());

    let missing = dir.path().join("missing.json");
    assert!(matches!(
        GlobalProfile::load_from_path(&missing),
        Err(VaultError::Io(_))
    ));

    let corrupt = dir.path().join("corrupt.json");
    std::fs::write(&corrupt, b"{not valid json").expect("write corrupt");
    assert!(matches!(
        GlobalProfile::load_from_path(&corrupt),
        Err(VaultError::Serialization(_))
    ));
}

fn crc32_ieee_test(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

#[test]
fn host_matches_multibyte_utf8_and_trailing_dot_no_panic() {
    let vault = SandboxVault::new();
    vault
        .set(
            "KEY",
            "secret-utf8-host-val",
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec!["*.example.com".to_owned(), "api.openai.com.".to_owned()],
                allowed_bridges: vec![],
            },
        )
        .expect("set protected");

    let handle = format_secret_handle("KEY");

    // Must not panic when slicing multi-byte UTF-8 hostnames
    assert!(matches!(
        vault.reconstruct_for_host(&handle, "aaa🦀example.com"),
        Err(VaultError::UnauthorizedTarget { .. })
    ));
    assert_eq!(
        vault
            .reconstruct_for_host(&handle, "aaa🦀.example.com")
            .expect("utf8 subdomain")
            .as_str(),
        "secret-utf8-host-val"
    );
    assert_eq!(
        vault
            .reconstruct_for_host(&handle, "sub.example.com.")
            .expect("trailing dot wildcard")
            .as_str(),
        "secret-utf8-host-val"
    );
    assert_eq!(
        vault
            .reconstruct_for_host(&handle, "api.openai.com")
            .expect("trailing dot pattern")
            .as_str(),
        "secret-utf8-host-val"
    );
    assert!(matches!(
        vault.reconstruct_for_host(&handle, "."),
        Err(VaultError::UnauthorizedTarget { .. })
    ));
}

#[test]
fn forged_crc_extreme_argon2_params_rejected_immediately() {
    let dir = TestTempDir::new("forged-argon2");
    let vault_path = dir.path().join("extreme.vault");
    let forged_path = dir.path().join("forged.vault");
    let passphrase = b"test-pw";

    let vault = SandboxVault::new();
    vault
        .set("K", "val-1234", SecretVisibility::GuestVisible)
        .expect("set");
    vault
        .save_encrypted(&vault_path, VaultLockMode::EncryptedPassphrase, passphrase)
        .expect("save");

    let original = std::fs::read(&vault_path).expect("read original");

    // Forge extreme m_cost (16 GiB), t_cost (100_000), p_cost (100) and recompute header CRC-32
    for (offset, val) in [(11usize, 16 * 1024 * 1024u32), (15, 100_000), (19, 100)] {
        let mut forged = original.clone();
        forged[offset..offset + 4].copy_from_slice(&val.to_le_bytes());
        let crc = crc32_ieee_test(&forged[..79]);
        forged[79..83].copy_from_slice(&crc.to_le_bytes());
        std::fs::write(&forged_path, &forged).expect("write forged");

        assert!(matches!(
            SandboxVault::open_locked(&forged_path),
            Err(VaultError::TamperedOrCorrupt)
        ));
        assert!(matches!(
            SandboxVault::open_encrypted(&forged_path, passphrase),
            Err(VaultError::TamperedOrCorrupt)
        ));
    }
}

#[test]
fn sandbox_vault_rejects_empty_protected_secret() {
    let vault = SandboxVault::new();
    assert!(matches!(
        vault.set(
            "EMPTY_SECRET",
            "",
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec!["api.example.com".to_owned()],
                allowed_bridges: vec![],
            },
        ),
        Err(VaultError::InvalidSecret(_))
    ));
    assert!(matches!(
        vault.set(
            "",
            "valid-secret",
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec![],
                allowed_bridges: vec![],
            },
        ),
        Err(VaultError::InvalidSecret(_))
    ));

    // Empty GuestVisible env values remain permitted and valid secrets still build a redactor
    vault
        .set("EMPTY_ENV", "", SecretVisibility::GuestVisible)
        .expect("empty guest env allowed");
    vault
        .set(
            "REAL_SECRET",
            "secret-9999",
            SecretVisibility::ProtectedSecret {
                description: None,
                allowed_hosts: vec![],
                allowed_bridges: vec![],
            },
        )
        .expect("valid secret");
    let redactor = vault.redactor().expect("redactor succeeds");
    assert_eq!(
        redactor.redact_str("val=secret-9999"),
        "val=[REDACTED:REAL_SECRET]"
    );
}

#[test]
fn redactor_scrubs_ensure_ascii_html_json_and_mixed_case_hex_percent() {
    let secret = "J<k>&é/🦀";
    let mut redactor = SecretRedactor::new();
    redactor
        .register_secret("MIXED_SECRET", secret)
        .expect("register");

    // 1. Mixed-case hex (lowercase, uppercase, alternating)
    let raw_hex = hex::encode(secret.as_bytes());
    let mixed_hex: String = raw_hex
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if i.is_multiple_of(2) {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();

    // 2. Mixed-case percent-encoding (%3c vs %3E vs %2f)
    let pct_upper = utf8_percent_encode(secret, NON_ALPHANUMERIC).to_string();
    let mut pct_mixed = String::new();
    let mut pct_idx = 0usize;
    let pct_bytes = pct_upper.as_bytes();
    let mut i = 0;
    while i < pct_bytes.len() {
        if pct_bytes[i] == b'%' && i + 2 < pct_bytes.len() {
            pct_mixed.push('%');
            if pct_idx.is_multiple_of(2) {
                pct_mixed.push(char::from(pct_bytes[i + 1].to_ascii_lowercase()));
                pct_mixed.push(char::from(pct_bytes[i + 2].to_ascii_uppercase()));
            } else {
                pct_mixed.push(char::from(pct_bytes[i + 1].to_ascii_uppercase()));
                pct_mixed.push(char::from(pct_bytes[i + 2].to_ascii_lowercase()));
            }
            pct_idx += 1;
            i += 3;
        } else {
            let ch = pct_upper[i..].chars().next().expect("char");
            pct_mixed.push(ch);
            i += ch.len_utf8();
        }
    }

    // 3. Python json.dumps(..., ensure_ascii=True) + HTML-safe escapes (and mixed case \uXXXX)
    let py_ensure_ascii = r"J<k>&\u00e9/\ud83e\udd80";
    let html_safe_json = r"J\u003ck\u003e\u0026\u00e9\/\uD83E\uDD80";
    let html_safe_utf8 = r"J\u003Ck\u003E\u0026é/🦀";

    let payload = format!(
        "hex={mixed_hex} pct={pct_mixed} py=\"{py_ensure_ascii}\" html=\"{html_safe_json}\" htmlu=\"{html_safe_utf8}\""
    );
    let expected = "hex=[REDACTED:MIXED_SECRET] pct=[REDACTED:MIXED_SECRET] py=\"[REDACTED:MIXED_SECRET]\" html=\"[REDACTED:MIXED_SECRET]\" htmlu=\"[REDACTED:MIXED_SECRET]\"";

    assert_eq!(redactor.redact_str(&payload), expected);

    // Exhaustive 2-way split across every byte offset on RedactorStream
    let bytes = payload.as_bytes();
    for split in 0..=bytes.len() {
        let mut stream = redactor.stream();
        let mut out = stream.push_bytes(&bytes[..split]);
        out.push_str(&stream.push_bytes(&bytes[split..]));
        out.push_str(&stream.finish());
        assert_eq!(out, expected, "split mismatch at offset {split}");
    }
}
