use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{SandboxVault, VaultError, vault::atomic_write_file};

/// Safe host-level Potemkin defaults stored independently of raw `std::env` (Phase 1 `P1.18`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalProfile {
    pub default_env: BTreeMap<String, String>,
    pub default_packs: Vec<String>,
}

impl GlobalProfile {
    /// Construct an empty [`GlobalProfile`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Resolve the platform-specific config path for the global Potemkin profile.
    pub fn default_path() -> Option<PathBuf> {
        user_config_dir().map(|dir| dir.join("potemkin").join("global_profile.json"))
    }

    /// Load the global profile from the user config directory if present, returning empty defaults if absent.
    ///
    /// Never populates sandbox variables from raw host `std::env`.
    pub fn load_default() -> Result<Self, VaultError> {
        let Some(path) = Self::default_path() else {
            return Ok(Self::default());
        };
        match std::fs::read(&path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(VaultError::Io(err)),
        }
    }

    /// Load a [`GlobalProfile`] from an explicit JSON file path.
    pub fn load_from_path(path: &Path) -> Result<Self, VaultError> {
        let bytes = std::fs::read(path)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Atomically persist this [`GlobalProfile`] to `path`.
    pub fn save_to_path(&self, path: &Path) -> Result<(), VaultError> {
        let json = serde_json::to_vec_pretty(self)?;
        atomic_write_file(path, &json)
    }

    /// Set a default guest environment variable in this profile.
    pub fn set_var(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.default_env.insert(key.into(), value.into());
    }

    /// Inspect configured default environment variables.
    pub fn default_env(&self) -> &BTreeMap<String, String> {
        &self.default_env
    }
}

fn user_config_dir() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(appdata));
        }
        std::env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(|p| PathBuf::from(p).join(".config"))
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg));
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join("Library").join("Application Support"))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return Some(PathBuf::from(xdg));
        }
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join(".config"))
    }
}

/// 3-tier environment resolution policy (synthetic Linux -> `GlobalProfile` -> sandbox overrides).
#[derive(Clone, Debug)]
pub struct EnvPolicy {
    user: String,
    global_profile: Option<GlobalProfile>,
    overrides: BTreeMap<String, String>,
    host_cherry_picks: Vec<(String, String)>,
}

impl EnvPolicy {
    /// Create a policy for `user` with synthetic Linux defaults and zero host env inheritance.
    pub fn new(user: impl Into<String>) -> Self {
        Self {
            user: user.into(),
            global_profile: None,
            overrides: BTreeMap::new(),
            host_cherry_picks: Vec::new(),
        }
    }

    /// Attach Tier-2 [`GlobalProfile`] defaults.
    pub fn with_global_profile(mut self, profile: GlobalProfile) -> Self {
        self.global_profile = Some(profile);
        self
    }

    /// Add an explicit Tier-3 guest environment override.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.overrides.insert(key.into(), value.into());
        self
    }

    /// Explicitly cherry-pick a single host environment variable into the guest under the same key.
    pub fn env_from_host(mut self, key: impl Into<String>) -> Self {
        let k = key.into();
        self.host_cherry_picks.push((k.clone(), k));
        self
    }

    /// Explicitly cherry-pick a host environment variable into the guest under `guest_key`.
    pub fn env_map_from_host(
        mut self,
        host_key: impl Into<String>,
        guest_key: impl Into<String>,
    ) -> Self {
        self.host_cherry_picks
            .push((host_key.into(), guest_key.into()));
        self
    }

    /// Resolve the guest POSIX environment map without inheriting raw host `std::env`.
    ///
    /// Precedence order (later overrides earlier):
    /// 1. Synthetic Linux defaults (`HOME`, `USER`, `LOGNAME`, `SHELL`, `PATH`, `TERM`, `LANG`)
    /// 2. [`GlobalProfile`] defaults
    /// 3. [`SandboxVault`] `GuestVisible` entries (never `ProtectedSecret`)
    /// 4. Explicit `.env_from_host` / `.env_map_from_host` cherry-picks
    /// 5. Explicit `.env` overrides
    pub fn resolve(
        &self,
        vault: Option<&SandboxVault>,
    ) -> Result<BTreeMap<String, String>, VaultError> {
        let mut out = BTreeMap::new();
        out.insert(String::from("HOME"), format!("/home/{}", self.user));
        out.insert(String::from("USER"), self.user.clone());
        out.insert(String::from("LOGNAME"), self.user.clone());
        out.insert(String::from("SHELL"), String::from("/bin/bash"));
        out.insert(
            String::from("PATH"),
            String::from("/usr/local/bin:/usr/bin:/bin"),
        );
        out.insert(String::from("TERM"), String::from("xterm-256color"));
        out.insert(String::from("LANG"), String::from("C.UTF-8"));

        if let Some(profile) = &self.global_profile {
            for (k, v) in &profile.default_env {
                out.insert(k.clone(), v.clone());
            }
        }

        if let Some(vault) = vault {
            for (k, v) in vault.get_guest_env()? {
                out.insert(k, v);
            }
        }

        for (host_k, guest_k) in &self.host_cherry_picks {
            if let Ok(val) = std::env::var(host_k) {
                out.insert(guest_k.clone(), val);
            }
        }

        for (k, v) in &self.overrides {
            out.insert(k.clone(), v.clone());
        }

        Ok(out)
    }
}

impl Default for EnvPolicy {
    fn default() -> Self {
        Self::new("user")
    }
}
