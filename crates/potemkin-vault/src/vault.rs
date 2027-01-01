use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::Path;
use std::sync::RwLock;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    Key, XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use rand::{TryRng as _, rngs::SysRng};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{SecretRedactor, VaultError, format_secret_handle};

const CONTAINER_MAGIC: &[u8; 8] = b"PTMKVLT1";
const CONTAINER_VERSION: u16 = 1;
const MODE_PASSPHRASE: u8 = 1;
const MODE_KEY_PROVIDER: u8 = 2;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_CHECK_LEN: usize = 16;
const AEAD_TAG_LEN: usize = 16;
const HEADER_BODY_LEN: usize = 8 + 2 + 1 + 4 + 4 + 4 + SALT_LEN + NONCE_LEN + KEY_CHECK_LEN;
const HEADER_LEN: usize = HEADER_BODY_LEN + 4;
const KEY_CHECK_NONCE: [u8; NONCE_LEN] = *b"PTMK_VAULT_KEY_CHECK_V01";
const KEY_CHECK_AAD: &[u8] = b"PTMK_KEY_CHECK_AAD_V01";
const MAX_ARGON2_M_COST: u32 = 256 * 1024;
const MAX_ARGON2_T_COST: u32 = 16;
const MAX_ARGON2_P_COST: u32 = 16;

/// Visibility and reconstruction policy for a sandbox KV entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecretVisibility {
    /// Non-sensitive value materialized directly into the guest environment.
    GuestVisible,
    /// Protected secret: exposed to AI/guest only as metadata and an opaque handle.
    ProtectedSecret {
        description: Option<String>,
        allowed_hosts: Vec<String>,
        allowed_bridges: Vec<String>,
    },
}

/// Metadata-only secret descriptor safe to expose to AI models and harnesses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub name: String,
    pub handle: String,
    pub description: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub allowed_bridges: Vec<String>,
}

/// At-rest encryption mode for a [`SandboxVault`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum VaultLockMode {
    #[default]
    Unlocked,
    EncryptedPassphrase,
    EncryptedKeyProvider,
}

#[derive(Clone)]
struct VaultEntry {
    value: Zeroizing<String>,
    visibility: SecretVisibility,
}

struct VaultState {
    entries: BTreeMap<String, VaultEntry>,
    blobs: BTreeMap<String, Zeroizing<Vec<u8>>>,
    lock_mode: VaultLockMode,
    locked: bool,
    master_key: Option<Zeroizing<[u8; 32]>>,
    sealed_container: Option<Vec<u8>>,
}

impl Drop for VaultState {
    fn drop(&mut self) {
        self.entries.clear();
        self.blobs.clear();
        if let Some(mut key) = self.master_key.take() {
            key.zeroize();
        }
        if let Some(mut sealed) = self.sealed_container.take() {
            sealed.zeroize();
        }
    }
}

#[derive(Serialize, Deserialize)]
struct SerializedEntry {
    value: String,
    visibility: SecretVisibility,
}

impl Drop for SerializedEntry {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct VaultPayload {
    entries: BTreeMap<String, SerializedEntry>,
    blobs: BTreeMap<String, Vec<u8>>,
}

impl Drop for VaultPayload {
    fn drop(&mut self) {
        self.entries.clear();
        for blob in self.blobs.values_mut() {
            blob.zeroize();
        }
        self.blobs.clear();
    }
}

struct ParsedHeader {
    mode: VaultLockMode,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    key_check: [u8; KEY_CHECK_LEN],
}

/// Typed KV, protected secret, and encrypted blob store for a Potemkin sandbox (Phase 1 `P1.19`, `P1.21`).
pub struct SandboxVault {
    state: RwLock<VaultState>,
}

impl SandboxVault {
    /// Create a new unlocked, empty [`SandboxVault`].
    pub fn new() -> Self {
        Self {
            state: RwLock::new(VaultState {
                entries: BTreeMap::new(),
                blobs: BTreeMap::new(),
                lock_mode: VaultLockMode::Unlocked,
                locked: false,
                master_key: None,
                sealed_container: None,
            }),
        }
    }

    /// Insert or update a KV entry or `ProtectedSecret`.
    pub fn set(
        &self,
        key: &str,
        value: &str,
        visibility: SecretVisibility,
    ) -> Result<(), VaultError> {
        if matches!(visibility, SecretVisibility::ProtectedSecret { .. })
            && (key.is_empty() || value.is_empty())
        {
            return Err(VaultError::InvalidSecret(format!(
                "protected secret {key} name and value must not be empty"
            )));
        }
        let mut guard = self
            .state
            .write()
            .map_err(|_| VaultError::Crypto("vault state lock poisoned".to_owned()))?;
        if guard.locked {
            return Err(VaultError::Locked);
        }
        guard.entries.insert(
            key.to_owned(),
            VaultEntry {
                value: Zeroizing::new(value.to_owned()),
                visibility,
            },
        );
        Ok(())
    }

    /// Materialize only `GuestVisible` entries for the guest POSIX environment.
    ///
    /// `ProtectedSecret` entries are never included.
    pub fn get_guest_env(&self) -> Result<BTreeMap<String, String>, VaultError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VaultError::Crypto("vault state lock poisoned".to_owned()))?;
        if guard.locked {
            return Err(VaultError::Locked);
        }
        let mut env = BTreeMap::new();
        for (k, entry) in &guard.entries {
            if matches!(entry.visibility, SecretVisibility::GuestVisible) {
                env.insert(k.clone(), (*entry.value).clone());
            }
        }
        Ok(env)
    }

    /// Return metadata-only descriptors (never raw values) for all `ProtectedSecret` entries.
    pub fn secret_metadata(&self) -> Result<Vec<SecretMetadata>, VaultError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VaultError::Crypto("vault state lock poisoned".to_owned()))?;
        if guard.locked {
            return Err(VaultError::Locked);
        }
        let mut out = Vec::new();
        for (name, entry) in &guard.entries {
            if let SecretVisibility::ProtectedSecret {
                description,
                allowed_hosts,
                allowed_bridges,
            } = &entry.visibility
            {
                out.push(SecretMetadata {
                    name: name.clone(),
                    handle: format_secret_handle(name),
                    description: description.clone(),
                    allowed_hosts: allowed_hosts.clone(),
                    allowed_bridges: allowed_bridges.clone(),
                });
            }
        }
        Ok(out)
    }

    /// Reconstruct a `ProtectedSecret` strictly for an allowlisted target host (exact or `*.domain`).
    pub fn reconstruct_for_host(
        &self,
        handle: &str,
        host: &str,
    ) -> Result<Zeroizing<String>, VaultError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VaultError::Crypto("vault state lock poisoned".to_owned()))?;
        if guard.locked {
            return Err(VaultError::Locked);
        }
        for (name, entry) in &guard.entries {
            if format_secret_handle(name) == handle
                && let SecretVisibility::ProtectedSecret { allowed_hosts, .. } = &entry.visibility
            {
                if allowed_hosts.iter().any(|pat| host_matches(pat, host)) {
                    return Ok(entry.value.clone());
                }
                return Err(VaultError::UnauthorizedTarget {
                    handle: handle.to_owned(),
                    target: host.to_owned(),
                });
            }
        }
        Err(VaultError::UnauthorizedTarget {
            handle: handle.to_owned(),
            target: host.to_owned(),
        })
    }

    /// Reconstruct a `ProtectedSecret` strictly for an allowlisted host command bridge.
    pub fn reconstruct_for_bridge(
        &self,
        handle: &str,
        bridge: &str,
    ) -> Result<Zeroizing<String>, VaultError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VaultError::Crypto("vault state lock poisoned".to_owned()))?;
        if guard.locked {
            return Err(VaultError::Locked);
        }
        for (name, entry) in &guard.entries {
            if format_secret_handle(name) == handle
                && let SecretVisibility::ProtectedSecret {
                    allowed_bridges, ..
                } = &entry.visibility
            {
                if allowed_bridges
                    .iter()
                    .any(|pat| bridge_matches(pat, bridge))
                {
                    return Ok(entry.value.clone());
                }
                return Err(VaultError::UnauthorizedTarget {
                    handle: handle.to_owned(),
                    target: bridge.to_owned(),
                });
            }
        }
        Err(VaultError::UnauthorizedTarget {
            handle: handle.to_owned(),
            target: bridge.to_owned(),
        })
    }

    /// Store an opaque binary blob (e.g., persisted VFS snapshot/overlay) protected under the vault envelope.
    pub fn put_blob(&self, key: &str, bytes: &[u8]) -> Result<(), VaultError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| VaultError::Crypto("vault state lock poisoned".to_owned()))?;
        if guard.locked {
            return Err(VaultError::Locked);
        }
        guard
            .blobs
            .insert(key.to_owned(), Zeroizing::new(bytes.to_vec()));
        Ok(())
    }

    /// Retrieve a stored binary blob if present.
    pub fn get_blob(&self, key: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VaultError::Crypto("vault state lock poisoned".to_owned()))?;
        if guard.locked {
            return Err(VaultError::Locked);
        }
        Ok(guard.blobs.get(key).cloned())
    }

    /// Return the configured [`VaultLockMode`].
    pub fn lock_mode(&self) -> VaultLockMode {
        self.state
            .read()
            .map(|g| g.lock_mode)
            .unwrap_or(VaultLockMode::Unlocked)
    }

    /// Return whether the vault is currently locked.
    pub fn is_locked(&self) -> bool {
        self.state.read().map(|g| g.locked).unwrap_or(true)
    }

    /// Wipe all in-memory plaintext entries, blobs, and master keys (`zeroize`), marking the vault locked.
    ///
    /// If the vault is configured with an encrypted mode and holds an active master key, any
    /// in-memory edits are re-sealed into the encrypted envelope before wiping plaintext.
    pub fn lock(&self) {
        if let Ok(mut guard) = self.state.write() {
            if !guard.locked
                && guard.lock_mode != VaultLockMode::Unlocked
                && let (Some(master_key), Some(existing)) =
                    (guard.master_key.as_ref(), guard.sealed_container.as_ref())
                && let Ok(parsed) = parse_header(existing)
                && let Ok(re_sealed) =
                    seal_with_existing_params(&guard.entries, &guard.blobs, &parsed, master_key)
            {
                guard.sealed_container = Some(re_sealed);
            }

            guard.entries.clear();
            guard.blobs.clear();
            if let Some(mut key) = guard.master_key.take() {
                key.zeroize();
            }
            guard.locked = true;
        }
    }

    /// Unlock a passphrase-encrypted vault by deriving the key via `Argon2id` and verifying the AEAD tag.
    pub fn unlock_passphrase(&self, passphrase: &[u8]) -> Result<(), VaultError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| VaultError::Crypto("vault state lock poisoned".to_owned()))?;
        let Some(container) = guard.sealed_container.as_ref() else {
            return Err(VaultError::InvalidCredentials);
        };
        let (mode, entries, blobs, master_key) = open_container_bytes(
            container,
            Some(VaultLockMode::EncryptedPassphrase),
            passphrase,
        )?;
        if guard.locked {
            guard.entries = entries;
            guard.blobs = blobs;
            guard.lock_mode = mode;
            guard.master_key = Some(master_key);
            guard.locked = false;
        }
        Ok(())
    }

    /// Unlock a key-provider-encrypted vault using the caller's 32-byte key and verifying the AEAD tag.
    pub fn unlock_key(&self, key: &[u8; 32]) -> Result<(), VaultError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| VaultError::Crypto("vault state lock poisoned".to_owned()))?;
        let Some(container) = guard.sealed_container.as_ref() else {
            return Err(VaultError::InvalidCredentials);
        };
        let (mode, entries, blobs, master_key) =
            open_container_bytes(container, Some(VaultLockMode::EncryptedKeyProvider), key)?;
        if guard.locked {
            guard.entries = entries;
            guard.blobs = blobs;
            guard.lock_mode = mode;
            guard.master_key = Some(master_key);
            guard.locked = false;
        }
        Ok(())
    }

    /// Atomically encrypt and persist all KV entries, `ProtectedSecret`s, and blobs to `path`.
    pub fn save_encrypted(
        &self,
        path: &Path,
        mode: VaultLockMode,
        credential: &[u8],
    ) -> Result<(), VaultError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| VaultError::Crypto("vault state lock poisoned".to_owned()))?;
        if guard.locked {
            return Err(VaultError::Locked);
        }

        let (container_bytes, master_key) =
            seal_container(&guard.entries, &guard.blobs, mode, credential)?;
        atomic_write_file(path, &container_bytes)?;

        guard.lock_mode = mode;
        if let Some(mut old_key) = guard.master_key.replace(master_key) {
            old_key.zeroize();
        }
        if let Some(mut old_sealed) = guard.sealed_container.replace(container_bytes) {
            old_sealed.zeroize();
        }
        Ok(())
    }

    /// Open and decrypt an encrypted vault container from `path`, verifying credentials and AEAD tag.
    pub fn open_encrypted(path: &Path, credential: &[u8]) -> Result<Self, VaultError> {
        let container_bytes = std::fs::read(path)?;
        let (mode, entries, blobs, master_key) =
            open_container_bytes(&container_bytes, None, credential)?;
        Ok(Self {
            state: RwLock::new(VaultState {
                entries,
                blobs,
                lock_mode: mode,
                locked: false,
                master_key: Some(master_key),
                sealed_container: Some(container_bytes),
            }),
        })
    }

    /// Open an encrypted vault container from `path` in a locked state without decrypting yet.
    ///
    /// Validates the container header and CRC-32 checksum; call [`Self::unlock_passphrase`] or
    /// [`Self::unlock_key`] to decrypt.
    pub fn open_locked(path: &Path) -> Result<Self, VaultError> {
        let container_bytes = std::fs::read(path)?;
        let parsed = parse_header(&container_bytes)?;
        Ok(Self {
            state: RwLock::new(VaultState {
                entries: BTreeMap::new(),
                blobs: BTreeMap::new(),
                lock_mode: parsed.mode,
                locked: true,
                master_key: None,
                sealed_container: Some(container_bytes),
            }),
        })
    }

    /// Build a [`SecretRedactor`] pre-populated with all registered `ProtectedSecret`s.
    pub fn redactor(&self) -> Result<SecretRedactor, VaultError> {
        let guard = self
            .state
            .read()
            .map_err(|_| VaultError::Crypto("vault state lock poisoned".to_owned()))?;
        if guard.locked {
            return Err(VaultError::Locked);
        }
        let mut redactor = SecretRedactor::new();
        for (name, entry) in &guard.entries {
            if matches!(entry.visibility, SecretVisibility::ProtectedSecret { .. })
                && !name.is_empty()
                && !entry.value.is_empty()
            {
                redactor.register(name, &entry.value, true)?;
            }
        }
        Ok(redactor)
    }
}

impl Default for SandboxVault {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for SandboxVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SandboxVault").finish_non_exhaustive()
    }
}

pub(crate) fn atomic_write_file(path: &Path, data: &[u8]) -> Result<(), VaultError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            VaultError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "target path has no valid file name",
            ))
        })?;
    let parent_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let pid = std::process::id();
    let mut attempt = 0u32;
    let (tmp_path, mut file) = loop {
        let mut rand_bytes = [0u8; 4];
        fill_random(&mut rand_bytes)?;
        let suffix = hex::encode(rand_bytes);
        let candidate = parent_dir.join(format!(".{file_name}.tmp.{pid}.{suffix}"));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }

        match opts.open(&candidate) {
            Ok(f) => break (candidate, f),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && attempt < 8 => {
                attempt += 1;
            }
            Err(err) => return Err(VaultError::Io(err)),
        }
    };

    let write_res = (|| -> Result<(), std::io::Error> {
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();

    drop(file);

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(VaultError::Io(err));
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(VaultError::Io(err));
    }

    Ok(())
}

fn fill_random(buf: &mut [u8]) -> Result<(), VaultError> {
    SysRng
        .try_fill_bytes(buf)
        .map_err(|e| VaultError::Crypto(format!("CSPRNG failure: {e}")))
}

fn seal_container(
    entries: &BTreeMap<String, VaultEntry>,
    blobs: &BTreeMap<String, Zeroizing<Vec<u8>>>,
    mode: VaultLockMode,
    credential: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), VaultError> {
    let mut salt = [0u8; SALT_LEN];
    let (mode_byte, m_cost, t_cost, p_cost, enc_key, key_check) = match mode {
        VaultLockMode::Unlocked => {
            return Err(VaultError::Crypto(
                "save_encrypted requires EncryptedPassphrase or EncryptedKeyProvider".to_owned(),
            ));
        }
        VaultLockMode::EncryptedPassphrase => {
            fill_random(&mut salt)?;
            let m_cost = Params::DEFAULT_M_COST;
            let t_cost = Params::DEFAULT_T_COST;
            let p_cost = Params::DEFAULT_P_COST;
            let (key, chk) = derive_passphrase_key(credential, &salt, m_cost, t_cost, p_cost)?;
            (MODE_PASSPHRASE, m_cost, t_cost, p_cost, key, chk)
        }
        VaultLockMode::EncryptedKeyProvider => {
            let key_arr: [u8; 32] = credential
                .try_into()
                .map_err(|_| VaultError::InvalidCredentials)?;
            let key = Zeroizing::new(key_arr);
            let chk = compute_key_provider_check(&key)?;
            (MODE_KEY_PROVIDER, 0, 0, 0, key, chk)
        }
    };

    let container = build_and_encrypt(
        entries, blobs, mode_byte, m_cost, t_cost, p_cost, &salt, &key_check, &enc_key,
    )?;
    Ok((container, enc_key))
}

fn seal_with_existing_params(
    entries: &BTreeMap<String, VaultEntry>,
    blobs: &BTreeMap<String, Zeroizing<Vec<u8>>>,
    parsed: &ParsedHeader,
    master_key: &Zeroizing<[u8; 32]>,
) -> Result<Vec<u8>, VaultError> {
    let mode_byte = match parsed.mode {
        VaultLockMode::EncryptedPassphrase => MODE_PASSPHRASE,
        VaultLockMode::EncryptedKeyProvider => MODE_KEY_PROVIDER,
        VaultLockMode::Unlocked => return Err(VaultError::TamperedOrCorrupt),
    };
    build_and_encrypt(
        entries,
        blobs,
        mode_byte,
        parsed.m_cost,
        parsed.t_cost,
        parsed.p_cost,
        &parsed.salt,
        &parsed.key_check,
        master_key,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_and_encrypt(
    entries: &BTreeMap<String, VaultEntry>,
    blobs: &BTreeMap<String, Zeroizing<Vec<u8>>>,
    mode_byte: u8,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt: &[u8; SALT_LEN],
    key_check: &[u8; KEY_CHECK_LEN],
    enc_key: &Zeroizing<[u8; 32]>,
) -> Result<Vec<u8>, VaultError> {
    let mut nonce = [0u8; NONCE_LEN];
    loop {
        fill_random(&mut nonce)?;
        if nonce != KEY_CHECK_NONCE {
            break;
        }
    }

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(CONTAINER_MAGIC);
    header.extend_from_slice(&CONTAINER_VERSION.to_le_bytes());
    header.push(mode_byte);
    header.extend_from_slice(&m_cost.to_le_bytes());
    header.extend_from_slice(&t_cost.to_le_bytes());
    header.extend_from_slice(&p_cost.to_le_bytes());
    header.extend_from_slice(salt);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(key_check);
    let crc = crc32_ieee(&header);
    header.extend_from_slice(&crc.to_le_bytes());

    let payload_bytes = serialize_payload(entries, blobs)?;
    let cipher = XChaCha20Poly1305::new(&Key::from(**enc_key));
    let xnonce = XNonce::from(nonce);
    let ciphertext = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: payload_bytes.as_slice(),
                aad: header.as_slice(),
            },
        )
        .map_err(|e| VaultError::Crypto(format!("AEAD encryption failed: {e}")))?;

    let mut out = header;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

type DecryptedVaultData = (
    VaultLockMode,
    BTreeMap<String, VaultEntry>,
    BTreeMap<String, Zeroizing<Vec<u8>>>,
    Zeroizing<[u8; 32]>,
);

fn open_container_bytes(
    bytes: &[u8],
    expected_mode: Option<VaultLockMode>,
    credential: &[u8],
) -> Result<DecryptedVaultData, VaultError> {
    let parsed = parse_header(bytes)?;

    if let Some(expected) = expected_mode
        && parsed.mode != expected
    {
        return Err(VaultError::InvalidCredentials);
    }

    let (enc_key, actual_check) = match parsed.mode {
        VaultLockMode::EncryptedPassphrase => derive_passphrase_key(
            credential,
            &parsed.salt,
            parsed.m_cost,
            parsed.t_cost,
            parsed.p_cost,
        )?,
        VaultLockMode::EncryptedKeyProvider => {
            let key_arr: [u8; 32] = credential
                .try_into()
                .map_err(|_| VaultError::InvalidCredentials)?;
            let key = Zeroizing::new(key_arr);
            let chk = compute_key_provider_check(&key)?;
            (key, chk)
        }
        VaultLockMode::Unlocked => return Err(VaultError::TamperedOrCorrupt),
    };

    if !ct_eq(&actual_check, &parsed.key_check) {
        return Err(VaultError::InvalidCredentials);
    }

    let header = &bytes[..HEADER_LEN];
    let ciphertext = &bytes[HEADER_LEN..];

    let cipher = XChaCha20Poly1305::new(&Key::from(*enc_key));
    let xnonce = XNonce::from(parsed.nonce);
    let plaintext = cipher
        .decrypt(
            &xnonce,
            Payload {
                msg: ciphertext,
                aad: header,
            },
        )
        .map_err(|_| VaultError::TamperedOrCorrupt)?;
    let plaintext = Zeroizing::new(plaintext);

    let (entries, blobs) = deserialize_payload(&plaintext)?;
    Ok((parsed.mode, entries, blobs, enc_key))
}

fn parse_header(bytes: &[u8]) -> Result<ParsedHeader, VaultError> {
    if bytes.len() < HEADER_LEN + AEAD_TAG_LEN {
        return Err(VaultError::TamperedOrCorrupt);
    }

    if &bytes[0..8] != CONTAINER_MAGIC {
        return Err(VaultError::TamperedOrCorrupt);
    }

    let version = u16::from_le_bytes([bytes[8], bytes[9]]);
    if version != CONTAINER_VERSION {
        return Err(VaultError::TamperedOrCorrupt);
    }

    let mode = match bytes[10] {
        MODE_PASSPHRASE => VaultLockMode::EncryptedPassphrase,
        MODE_KEY_PROVIDER => VaultLockMode::EncryptedKeyProvider,
        _ => return Err(VaultError::TamperedOrCorrupt),
    };

    let stored_crc = u32::from_le_bytes([
        bytes[HEADER_BODY_LEN],
        bytes[HEADER_BODY_LEN + 1],
        bytes[HEADER_BODY_LEN + 2],
        bytes[HEADER_BODY_LEN + 3],
    ]);
    if crc32_ieee(&bytes[..HEADER_BODY_LEN]) != stored_crc {
        return Err(VaultError::TamperedOrCorrupt);
    }

    let m_cost = u32::from_le_bytes([bytes[11], bytes[12], bytes[13], bytes[14]]);
    let t_cost = u32::from_le_bytes([bytes[15], bytes[16], bytes[17], bytes[18]]);
    let p_cost = u32::from_le_bytes([bytes[19], bytes[20], bytes[21], bytes[22]]);

    if mode == VaultLockMode::EncryptedPassphrase
        && (m_cost > MAX_ARGON2_M_COST
            || t_cost > MAX_ARGON2_T_COST
            || p_cost > MAX_ARGON2_P_COST
            || Params::new(m_cost, t_cost, p_cost, Some(32 + KEY_CHECK_LEN)).is_err())
    {
        return Err(VaultError::TamperedOrCorrupt);
    }

    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&bytes[23..39]);

    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&bytes[39..63]);

    let mut key_check = [0u8; KEY_CHECK_LEN];
    key_check.copy_from_slice(&bytes[63..79]);

    Ok(ParsedHeader {
        mode,
        m_cost,
        t_cost,
        p_cost,
        salt,
        nonce,
        key_check,
    })
}

fn derive_passphrase_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<(Zeroizing<[u8; 32]>, [u8; KEY_CHECK_LEN]), VaultError> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32 + KEY_CHECK_LEN))
        .map_err(|_| VaultError::TamperedOrCorrupt)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut okm = Zeroizing::new([0u8; 32 + KEY_CHECK_LEN]);
    argon2
        .hash_password_into(passphrase, salt, &mut *okm)
        .map_err(|e| VaultError::Crypto(format!("Argon2id KDF failed: {e}")))?;

    let mut enc_key = Zeroizing::new([0u8; 32]);
    enc_key.copy_from_slice(&okm[..32]);
    let mut key_check = [0u8; KEY_CHECK_LEN];
    key_check.copy_from_slice(&okm[32..]);
    Ok((enc_key, key_check))
}

fn compute_key_provider_check(
    key: &Zeroizing<[u8; 32]>,
) -> Result<[u8; KEY_CHECK_LEN], VaultError> {
    let cipher = XChaCha20Poly1305::new(&Key::from(**key));
    let xnonce = XNonce::from(KEY_CHECK_NONCE);
    let tag_vec = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: &[],
                aad: KEY_CHECK_AAD,
            },
        )
        .map_err(|e| VaultError::Crypto(format!("key check computation failed: {e}")))?;
    let tag: [u8; KEY_CHECK_LEN] = tag_vec
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::Crypto("unexpected key check tag length".to_owned()))?;
    Ok(tag)
}

fn serialize_payload(
    entries: &BTreeMap<String, VaultEntry>,
    blobs: &BTreeMap<String, Zeroizing<Vec<u8>>>,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut ser_entries = BTreeMap::new();
    for (k, v) in entries {
        ser_entries.insert(
            k.clone(),
            SerializedEntry {
                value: (*v.value).clone(),
                visibility: v.visibility.clone(),
            },
        );
    }

    let mut ser_blobs = BTreeMap::new();
    for (k, v) in blobs {
        ser_blobs.insert(k.clone(), (**v).clone());
    }

    let payload = VaultPayload {
        entries: ser_entries,
        blobs: ser_blobs,
    };
    let encoded = serde_json::to_vec(&payload)?;
    Ok(Zeroizing::new(encoded))
}

type DeserializedEntriesAndBlobs = (
    BTreeMap<String, VaultEntry>,
    BTreeMap<String, Zeroizing<Vec<u8>>>,
);

fn deserialize_payload(plaintext: &[u8]) -> Result<DeserializedEntriesAndBlobs, VaultError> {
    let mut payload: VaultPayload =
        serde_json::from_slice(plaintext).map_err(|_| VaultError::TamperedOrCorrupt)?;

    let mut entries = BTreeMap::new();
    let raw_entries = std::mem::take(&mut payload.entries);
    for (k, mut se) in raw_entries {
        let val = std::mem::take(&mut se.value);
        let vis = se.visibility.clone();
        entries.insert(
            k,
            VaultEntry {
                value: Zeroizing::new(val),
                visibility: vis,
            },
        );
    }

    let mut blobs = BTreeMap::new();
    let raw_blobs = std::mem::take(&mut payload.blobs);
    for (k, bytes) in raw_blobs {
        blobs.insert(k, Zeroizing::new(bytes));
    }

    Ok((entries, blobs))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn crc32_ieee(data: &[u8]) -> u32 {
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

fn strip_single_trailing_dot(s: &str) -> &str {
    s.strip_suffix('.').unwrap_or(s)
}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    !host.bytes().any(|b| {
        b.is_ascii_whitespace() || matches!(b, b'/' | b'\\' | b':' | b'?' | b'#' | b'@' | b'\0')
    })
}

fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern = strip_single_trailing_dot(pattern);
    let host = strip_single_trailing_dot(host);
    if pattern.is_empty() || pattern == "*" || !is_valid_host(host) {
        return false;
    }
    if !pattern.contains('*') {
        return is_valid_host(pattern) && pattern.eq_ignore_ascii_case(host);
    }
    let Some(domain) = pattern.strip_prefix("*.") else {
        return false;
    };
    if domain.contains('*') || !is_valid_host(domain) {
        return false;
    }
    let suffix = &pattern[1..]; // ".example.com"
    let host_bytes = host.as_bytes();
    let suffix_bytes = suffix.as_bytes();
    host_bytes.len() > suffix_bytes.len()
        && host_bytes[host_bytes.len() - suffix_bytes.len()..].eq_ignore_ascii_case(suffix_bytes)
}

fn is_valid_bridge(bridge: &str) -> bool {
    !bridge.is_empty()
        && !bridge
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'\\' | b'\0'))
}

fn bridge_matches(pattern: &str, bridge: &str) -> bool {
    if pattern.is_empty() || pattern == "*" || !is_valid_bridge(bridge) {
        return false;
    }
    if !pattern.contains('*') {
        return is_valid_bridge(pattern) && pattern == bridge;
    }
    let Some((prefix, suffix)) = pattern.split_once('*') else {
        return false;
    };
    if suffix.contains('*') || (prefix.is_empty() && suffix.is_empty()) {
        return false;
    }
    bridge.len() >= prefix.len() + suffix.len()
        && bridge.starts_with(prefix)
        && bridge.ends_with(suffix)
}
