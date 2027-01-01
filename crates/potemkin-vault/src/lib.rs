//! Layered environment profiles, sandbox KV/secret vault, egress redaction, and AEAD storage.

mod profile;
mod redactor;
mod vault;

use thiserror::Error;

pub use profile::{EnvPolicy, GlobalProfile};
pub use redactor::{RedactorStream, SecretRedactor};
pub use vault::{SandboxVault, SecretMetadata, SecretVisibility, VaultLockMode};

/// Prefix/suffix format for opaque protected-secret handles (`{{POTEMKIN_SECRET:<NAME>}}`).
pub fn format_secret_handle(name: &str) -> String {
    format!("{{{{POTEMKIN_SECRET:{name}}}}}")
}

/// Errors produced by vault, environment policy, redaction, and AEAD envelope operations.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault is locked")]
    Locked,
    #[error("invalid vault credentials")]
    InvalidCredentials,
    #[error("invalid secret: {0}")]
    InvalidSecret(String),
    #[error("vault container is tampered or corrupt")]
    TamperedOrCorrupt,
    #[error("secret handle {handle} is not authorized for target {target}")]
    UnauthorizedTarget { handle: String, target: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("cryptographic error: {0}")]
    Crypto(String),
}
