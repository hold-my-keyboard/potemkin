//! Browser (`wasm32-unknown-unknown`) adapter for Potemkin faux-Linux sandboxes.
//!
//! Exposes [`PotemkinWeb`] via `wasm-bindgen`, combining:
//! - `potemkin-vfs` faux-Linux rootfs (`/etc`, `/proc`, `/sys`, `/dev/dsp`, `/home/<user>`, `/tmp`,
//!   `/workspace`)
//! - `potemkin-vault` secret/env isolation & redaction
//! - `potemkin-net` default-deny network policy descriptor
//! - `potemkin-audio` `CaptureAudioBackend` queue for browser Web Audio playback
//! - Compact built-in POSIX shell evaluator with delegation metadata for WASI Preview 1 guest
//!   packs executed in JS (`web/wasi-p1.js`).

mod shell;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use potemkin_audio::{AudioBackend, AudioPolicy, CaptureAudioBackend};
use potemkin_net::DefaultDenyPolicy;
use potemkin_vault::{SandboxVault, SecretRedactor, SecretVisibility};
use potemkin_vfs::{
    DefaultTelemetryProvider, FileType, MemoryMount, OpenFlags, ProcessContextInfo, VfsMount,
    VfsPath, VfsSnapshot, VirtualRoot,
};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
struct DirEntryJson {
    name: String,
    file_type: String,
    len: u64,
    mode: String,
}

#[derive(Serialize)]
struct StatJson {
    path: String,
    file_type: String,
    len: u64,
    mode: String,
    uid: u32,
    gid: u32,
    readonly: bool,
}

#[derive(Serialize)]
struct MountJson {
    path: String,
    fs_type: String,
    readonly: bool,
}

#[derive(Serialize, Deserialize)]
struct WebSnapshot {
    user: String,
    cwd: String,
    env: BTreeMap<String, String>,
    home: VfsSnapshot,
    tmp: VfsSnapshot,
    workspace: VfsSnapshot,
}

#[derive(Serialize)]
struct AudioClipMeta {
    sample_rate: u32,
    channels: u16,
    frames: usize,
    samples_len: usize,
    duration_ms: u64,
}

#[derive(Serialize)]
pub(crate) struct DelegatedCall {
    pub(crate) cmd: String,
    pub(crate) args: Vec<String>,
    pub(crate) stdin: String,
}

#[derive(Serialize)]
pub(crate) struct ExecResultJson {
    pub(crate) exit_code: i32,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) cwd: String,
    pub(crate) delegated: Option<DelegatedCall>,
}

/// Interactive Potemkin faux-Linux sandbox running directly inside WebAssembly in the browser.
#[wasm_bindgen]
pub struct PotemkinWeb {
    user: String,
    cwd: VfsPath,
    last_status: i32,
    env: BTreeMap<String, String>,
    vfs: Arc<VirtualRoot>,
    home_fs: Arc<MemoryMount>,
    tmp_fs: Arc<MemoryMount>,
    workspace_fs: Arc<MemoryMount>,
    vault: SandboxVault,
    _net: DefaultDenyPolicy,
    audio_backend: Arc<CaptureAudioBackend>,
    audio_policy: AudioPolicy,
    pending_pcm: Vec<f32>,
}

#[wasm_bindgen]
impl PotemkinWeb {
    /// Create a new browser Potemkin faux-Linux sandbox for `user` (defaults to `"user"`).
    #[wasm_bindgen(constructor)]
    pub fn new(user: Option<String>) -> Result<PotemkinWeb, JsValue> {
        let user = user
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "user".to_owned());

        let vfs = Arc::new(
            VirtualRoot::faux_linux(&user, Arc::new(DefaultTelemetryProvider)).map_err(js_err)?,
        );
        let home_fs = Arc::new(MemoryMount::unbounded());
        let tmp_fs = Arc::new(MemoryMount::unbounded_with_type("tmpfs"));
        let workspace_fs = Arc::new(MemoryMount::unbounded());

        let _ = tmp_fs.set_mode(&VfsPath::root(), 0o1777);
        let _ = home_fs.set_owner(&VfsPath::root(), 1000, 1000);
        let _ = workspace_fs.set_owner(&VfsPath::root(), 1000, 1000);

        let home_path = if user == "root" {
            VfsPath::new("/root").map_err(js_err)?
        } else {
            VfsPath::new(&format!("/home/{user}")).map_err(js_err)?
        };
        let tmp_path = VfsPath::new("/tmp").map_err(js_err)?;
        let workspace_path = VfsPath::new("/workspace").map_err(js_err)?;

        vfs.mount(home_path.clone(), Arc::clone(&home_fs) as Arc<dyn VfsMount>)
            .map_err(js_err)?;
        vfs.mount(tmp_path, Arc::clone(&tmp_fs) as Arc<dyn VfsMount>)
            .map_err(js_err)?;
        vfs.mount(
            workspace_path.clone(),
            Arc::clone(&workspace_fs) as Arc<dyn VfsMount>,
        )
        .map_err(js_err)?;

        let mut env = BTreeMap::new();
        env.insert("USER".to_owned(), user.clone());
        env.insert("LOGNAME".to_owned(), user.clone());
        env.insert("HOME".to_owned(), home_path.as_str().to_owned());
        env.insert("PWD".to_owned(), workspace_path.as_str().to_owned());
        env.insert("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned());
        env.insert("SHELL".to_owned(), "/bin/bash".to_owned());
        env.insert("TERM".to_owned(), "xterm-256color".to_owned());
        env.insert("LANG".to_owned(), "C.UTF-8".to_owned());

        let vault = SandboxVault::new();
        let seed_ctx = ProcessContextInfo {
            pid: 1,
            uid: 1000,
            gid: 1000,
            umask: 0o022,
            cwd: workspace_path.clone(),
            open_fds: Vec::new(),
        };
        let welcome = b"Welcome to Potemkin Faux Linux (Browser Wasm)\nTry: uname -a, sudo id, cat /proc/mounts, speaker-test -t sine -f 440 -d 250\n";
        if let Ok(mut f) = vfs.open_with_ctx(
            &seed_ctx,
            &VfsPath::new("/workspace/README.txt").unwrap_or(workspace_path.clone()),
            OpenFlags {
                write: true,
                create: true,
                truncate: true,
                mode: 0o644,
                ..Default::default()
            },
        ) {
            let _ = f.write(welcome);
        }

        let audio_backend = Arc::new(CaptureAudioBackend::new());
        let audio_policy = AudioPolicy {
            allow_playback: true,
            allow_capture: false,
            redact_device_names: true,
            max_playback_duration: Some(Duration::from_secs(10)),
            volume_gain: 0.75,
        };

        Ok(Self {
            user,
            cwd: workspace_path,
            last_status: 0,
            env,
            vfs,
            home_fs,
            tmp_fs,
            workspace_fs,
            vault,
            _net: DefaultDenyPolicy::new(),
            audio_backend,
            audio_policy,
            pending_pcm: Vec::new(),
        })
    }

    /// Execute a shell line inside the sandbox and return a JSON [`ExecResultJson`] string.
    pub fn exec(&mut self, script: &str) -> String {
        let mut res = shell::eval_script(self, script);
        let redactor = self
            .vault
            .redactor()
            .unwrap_or_else(|_| SecretRedactor::new());
        res.stdout = redactor.redact_str(&res.stdout);
        res.stderr = redactor.redact_str(&res.stderr);
        res.cwd = self.cwd.as_str().to_owned();
        self.last_status = res.exit_code;
        serde_json::to_string(&res).unwrap_or_else(|e| {
            format!(
                "{{\"exit_code\":1,\"stdout\":\"\",\"stderr\":\"{}\",\"cwd\":\"{}\",\"delegated\":null}}",
                e.to_string().replace('"', "'"),
                self.cwd.as_str()
            )
        })
    }

    /// Current working directory inside the sandbox.
    pub fn cwd(&self) -> String {
        self.cwd.as_str().to_owned()
    }

    /// Current sandbox username.
    pub fn user(&self) -> String {
        self.user.clone()
    }

    /// Set a protected secret in the sandbox vault (redacted from stdout/stderr automatically).
    pub fn set_secret(&self, name: &str, value: &str) -> Result<(), JsValue> {
        self.vault
            .set(
                name,
                value,
                SecretVisibility::ProtectedSecret {
                    description: Some("browser secret".to_owned()),
                    allowed_hosts: Vec::new(),
                    allowed_bridges: Vec::new(),
                },
            )
            .map_err(js_err)
    }

    /// List entries inside a VFS directory as JSON.
    pub fn vfs_list_dir(&self, path: &str) -> Result<String, JsValue> {
        let resolved = self.resolve_path(path).map_err(js_err)?;
        let ctx = self.proc_ctx(1000, 1000);
        let entries = self
            .vfs
            .read_dir_with_ctx(&ctx, &resolved)
            .map_err(js_err)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            let child = resolved.join(&entry.name).ok();
            let (len, mode) = child
                .and_then(|p| self.vfs.stat_with_ctx(&ctx, &p, false).ok())
                .map(|m| (m.len, format!("{:o}", m.mode)))
                .unwrap_or((0, "0".to_owned()));
            out.push(DirEntryJson {
                name: entry.name,
                file_type: file_type_label(entry.file_type).to_owned(),
                len,
                mode,
            });
        }
        serde_json::to_string(&out).map_err(js_err)
    }

    /// Read raw bytes from a VFS file.
    pub fn vfs_read_bytes(&self, path: &str) -> Result<Vec<u8>, JsValue> {
        let resolved = self.resolve_path(path).map_err(js_err)?;
        self.read_file_internal(&resolved, 1000, 1000)
            .map_err(js_err)
    }

    /// Create an executable stub at `/usr/bin/<name>` so `bash.wasm` resolves it through `PATH`.
    pub fn register_bin_stub(&self, name: &str) -> Result<(), JsValue> {
        if name.is_empty() || name.contains('/') || name.contains('\0') {
            return Err(JsValue::from_str("invalid command name"));
        }
        let path = VfsPath::new(&format!("/usr/bin/{name}")).map_err(js_err)?;
        let root_ctx = self.proc_ctx(0, 0);
        let _ = self
            .vfs
            .open_with_ctx(
                &root_ctx,
                &path,
                OpenFlags {
                    write: true,
                    create: true,
                    mode: 0o755,
                    ..Default::default()
                },
            )
            .map_err(js_err)?;
        Ok(())
    }

    /// Write raw bytes to a VFS file (creating or truncating it).
    pub fn vfs_write_bytes(&self, path: &str, bytes: &[u8]) -> Result<(), JsValue> {
        let resolved = self.resolve_path(path).map_err(js_err)?;
        self.write_file_internal(&resolved, bytes, false, 1000, 1000)
            .map_err(js_err)
    }

    /// Create a directory inside the VFS.
    pub fn vfs_mkdir(&self, path: &str) -> Result<(), JsValue> {
        let resolved = self.resolve_path(path).map_err(js_err)?;
        let ctx = self.proc_ctx(1000, 1000);
        self.vfs
            .mkdir_with_ctx(&ctx, &resolved, 0o755)
            .map_err(js_err)
    }

    /// Remove a file or empty directory inside the VFS.
    pub fn vfs_unlink(&self, path: &str) -> Result<(), JsValue> {
        let resolved = self.resolve_path(path).map_err(js_err)?;
        let ctx = self.proc_ctx(1000, 1000);
        match self.vfs.stat_with_ctx(&ctx, &resolved, false) {
            Ok(meta) if meta.file_type == FileType::Dir => {
                self.vfs.rmdir_with_ctx(&ctx, &resolved).map_err(js_err)
            }
            _ => self.vfs.unlink_with_ctx(&ctx, &resolved).map_err(js_err),
        }
    }

    /// Return file metadata as JSON.
    pub fn vfs_stat_json(&self, path: &str) -> Result<String, JsValue> {
        let resolved = self.resolve_path(path).map_err(js_err)?;
        let ctx = self.proc_ctx(1000, 1000);
        let meta = self
            .vfs
            .stat_with_ctx(&ctx, &resolved, true)
            .map_err(js_err)?;
        serde_json::to_string(&StatJson {
            path: resolved.as_str().to_owned(),
            file_type: file_type_label(meta.file_type).to_owned(),
            len: meta.len,
            mode: format!("{:o}", meta.mode),
            uid: meta.uid,
            gid: meta.gid,
            readonly: meta.readonly,
        })
        .map_err(js_err)
    }

    /// Return active VFS mounts as JSON.
    pub fn vfs_mounts_json(&self) -> String {
        let list: Vec<MountJson> = self
            .vfs
            .mounts()
            .unwrap_or_default()
            .into_iter()
            .map(|(path, stat, ro)| MountJson {
                path: path.as_str().to_owned(),
                fs_type: stat.fs_type,
                readonly: ro,
            })
            .collect();
        serde_json::to_string(&list).unwrap_or_else(|_| "[]".to_owned())
    }

    /// Export writable mounts (`/home/<user>`, `/tmp`, `/workspace`) and env as a base64 snapshot.
    pub fn vfs_snapshot_b64(&self) -> Result<String, JsValue> {
        let snap = WebSnapshot {
            user: self.user.clone(),
            cwd: self.cwd.as_str().to_owned(),
            env: self.env.clone(),
            home: self.home_fs.export_snapshot().map_err(js_err)?,
            tmp: self.tmp_fs.export_snapshot().map_err(js_err)?,
            workspace: self.workspace_fs.export_snapshot().map_err(js_err)?,
        };
        let bytes = serde_json::to_vec(&snap).map_err(js_err)?;
        Ok(BASE64.encode(bytes))
    }

    /// Restore writable mounts and env from a base64 snapshot created by [`Self::vfs_snapshot_b64`].
    pub fn vfs_restore_b64(&mut self, b64: &str) -> Result<(), JsValue> {
        let bytes = BASE64.decode(b64.trim()).map_err(js_err)?;
        let snap: WebSnapshot = serde_json::from_slice(&bytes).map_err(js_err)?;
        self.home_fs.import_snapshot(&snap.home).map_err(js_err)?;
        self.tmp_fs.import_snapshot(&snap.tmp).map_err(js_err)?;
        self.workspace_fs
            .import_snapshot(&snap.workspace)
            .map_err(js_err)?;
        if let Ok(p) = VfsPath::new(&snap.cwd) {
            self.cwd = p;
        }
        self.env = snap.env;
        Ok(())
    }

    /// Enable or disable microphone capture policy (default: `false`).
    pub fn set_allow_capture(&mut self, allow: bool) {
        self.audio_policy.allow_capture = allow;
    }

    /// Set playback output gain (`0.0..=1.0`).
    pub fn set_volume_gain(&mut self, gain: f32) {
        self.audio_policy.volume_gain = if gain.is_nan() {
            0.0
        } else {
            gain.clamp(0.0, 1.0)
        };
    }

    /// Drain queued audio clips, staging their interleaved `f32` PCM for [`Self::drain_audio_samples`].
    pub fn drain_audio_json(&mut self) -> String {
        let clips = self.audio_backend.drain_played();
        let mut metas = Vec::with_capacity(clips.len());
        self.pending_pcm.clear();
        for clip in clips {
            let ch = usize::from(clip.spec.channels.max(1));
            let frames = clip.samples.len() / ch;
            let duration_ms = if clip.spec.sample_rate > 0 {
                (frames as u64).saturating_mul(1000) / u64::from(clip.spec.sample_rate)
            } else {
                0
            };
            metas.push(AudioClipMeta {
                sample_rate: clip.spec.sample_rate,
                channels: clip.spec.channels,
                frames,
                samples_len: clip.samples.len(),
                duration_ms,
            });
            self.pending_pcm.extend(clip.samples);
        }
        serde_json::to_string(&metas).unwrap_or_else(|_| "[]".to_owned())
    }

    /// Take the flat interleaved `f32` PCM buffer staged by the last [`Self::drain_audio_json`] call.
    pub fn drain_audio_samples(&mut self) -> Vec<f32> {
        std::mem::take(&mut self.pending_pcm)
    }

    /// Return audio devices visible under the current [`AudioPolicy`] as JSON.
    pub fn audio_devices_json(&self) -> String {
        let devs = self
            .audio_backend
            .list_devices(&self.audio_policy)
            .unwrap_or_default();
        serde_json::to_string(&devs).unwrap_or_else(|_| "[]".to_owned())
    }
}

impl PotemkinWeb {
    pub(crate) fn proc_ctx(&self, uid: u32, gid: u32) -> ProcessContextInfo {
        ProcessContextInfo {
            pid: 10,
            uid,
            gid,
            umask: 0o022,
            cwd: self.cwd.clone(),
            open_fds: Vec::new(),
        }
    }

    pub(crate) fn resolve_path(&self, raw: &str) -> Result<VfsPath, String> {
        let home = self
            .env
            .get("HOME")
            .map(String::as_str)
            .unwrap_or("/home/user");
        let expanded = if raw == "~" {
            home.to_owned()
        } else if let Some(rest) = raw.strip_prefix("~/") {
            format!("{home}/{rest}")
        } else {
            raw.to_owned()
        };

        let joined = if expanded.starts_with('/') {
            expanded
        } else {
            format!("{}/{}", self.cwd.as_str().trim_end_matches('/'), expanded)
        };

        let mut parts = Vec::new();
        for seg in joined.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
        let normalized = if parts.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", parts.join("/"))
        };
        VfsPath::new(&normalized).map_err(|e| e.to_string())
    }

    pub(crate) fn read_file_internal(
        &self,
        path: &VfsPath,
        uid: u32,
        gid: u32,
    ) -> Result<Vec<u8>, String> {
        let ctx = self.proc_ctx(uid, gid);
        let mut f = self
            .vfs
            .open_with_ctx(
                &ctx,
                path,
                OpenFlags {
                    read: true,
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = f.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    }

    pub(crate) fn write_file_internal(
        &self,
        path: &VfsPath,
        bytes: &[u8],
        append: bool,
        uid: u32,
        gid: u32,
    ) -> Result<(), String> {
        let ctx = self.proc_ctx(uid, gid);
        let mut f = self
            .vfs
            .open_with_ctx(
                &ctx,
                path,
                OpenFlags {
                    write: true,
                    create: true,
                    truncate: !append,
                    append,
                    mode: 0o644,
                    ..Default::default()
                },
            )
            .map_err(|e| e.to_string())?;
        let mut written = 0usize;
        while written < bytes.len() {
            let n = f.write(&bytes[written..]).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            written += n;
        }
        let _ = f.flush();
        Ok(())
    }
}

pub(crate) fn file_type_label(ft: FileType) -> &'static str {
    match ft {
        FileType::File => "file",
        FileType::Dir => "dir",
        FileType::Symlink => "symlink",
        FileType::CharDevice => "char",
        FileType::BlockDevice => "block",
        FileType::Fifo => "fifo",
    }
}

fn js_err(err: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&err.to_string())
}
