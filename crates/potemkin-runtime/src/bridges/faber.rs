//! Reference Faber Studio in-process RPC/CLI bridge (`/usr/bin/faber`, `P6.4`).
//!
//! Dispatches `faber` subcommands (`status`, `probe`, `render`, `tracks`) strictly in-process
//! via [`FaberRpcClient`] without spawning any OS child process.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use potemkin_vfs::VfsPath;
use serde::{Deserialize, Serialize};

use crate::{ExecOutput, ExitStatus, HostBridgePolicy, HostCommandBridge, RuntimeError};

/// Live audio engine status returned by [`FaberRpcClient::status`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaberStatus {
    pub engine_version: String,
    pub sample_rate_hz: u32,
    pub buffer_frames: u32,
    pub project_loaded: bool,
    pub active_project: Option<String>,
}

/// Track descriptor inside a Faber Studio project.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FaberTrackInfo {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub muted: bool,
    pub solo: bool,
    pub gain_db: f64,
}

/// Metadata summary returned by [`FaberRpcClient::probe_project`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FaberProjectInfo {
    pub project_path: String,
    pub title: String,
    pub bpm: f64,
    pub sample_rate_hz: u32,
    pub duration_secs: f64,
    pub tracks: Vec<FaberTrackInfo>,
}

/// Render parameters passed to [`FaberRpcClient::render_stem`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaberRenderRequest {
    pub project_path: PathBuf,
    pub track_id: Option<String>,
    pub output_path: PathBuf,
    pub format: String,
    pub sample_rate_hz: Option<u32>,
}

/// Render summary returned by [`FaberRpcClient::render_stem`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaberRenderResult {
    pub output_path: PathBuf,
    pub frames_written: u64,
    pub sample_rate_hz: u32,
    pub channels: u16,
    pub bytes_written: u64,
}

/// In-process RPC client contract implemented by a host Faber Studio instance (or mock).
#[async_trait]
pub trait FaberRpcClient: Send + Sync {
    async fn status(&self) -> Result<FaberStatus, RuntimeError>;
    async fn probe_project(&self, project_path: &Path) -> Result<FaberProjectInfo, RuntimeError>;
    async fn list_tracks(&self, project_path: &Path) -> Result<Vec<FaberTrackInfo>, RuntimeError>;
    async fn render_stem(
        &self,
        request: FaberRenderRequest,
    ) -> Result<FaberRenderResult, RuntimeError>;
}

/// Host command bridge exposing [`FaberRpcClient`] inside the sandbox as `/usr/bin/faber`
/// without spawning any OS process.
#[derive(Clone)]
pub struct FaberRpcBridge {
    name: String,
    client: Arc<dyn FaberRpcClient>,
    policy: HostBridgePolicy,
}

impl std::fmt::Debug for FaberRpcBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FaberRpcBridge")
            .field("name", &self.name)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl FaberRpcBridge {
    /// Create a bridge wrapping `client` with the default locked-down Faber policy
    /// (subcommands `status`, `probe`, `render`, `tracks`; VFS mounts `/workspace`, `/home`).
    pub fn new(client: Arc<dyn FaberRpcClient>) -> Self {
        Self {
            name: String::from("faber"),
            client,
            policy: default_faber_policy(),
        }
    }

    /// Override the exposed virtual command name (defaults to `"faber"` -> `/usr/bin/faber`).
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Override `allowed_vfs_mounts` in the bridge policy.
    pub fn with_allowed_mounts(mut self, mounts: Vec<VfsPath>) -> Self {
        self.policy.allowed_vfs_mounts = mounts;
        self
    }

    /// Override the invocation timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.policy.timeout = timeout;
        self
    }

    /// Override the maximum stdout/stderr capture size.
    pub fn with_max_output_bytes(mut self, max_output_bytes: usize) -> Self {
        self.policy.max_output_bytes = max_output_bytes;
        self
    }

    /// Borrow the underlying [`FaberRpcClient`].
    pub fn client(&self) -> &Arc<dyn FaberRpcClient> {
        &self.client
    }
}

/// Build the default [`HostBridgePolicy`] for `/usr/bin/faber`.
pub fn default_faber_policy() -> HostBridgePolicy {
    let default_mounts: Vec<VfsPath> = ["/workspace", "/home"]
        .into_iter()
        .filter_map(|raw| VfsPath::new(raw).ok())
        .collect();

    HostBridgePolicy {
        allowed_subcommands: vec![
            String::from("status"),
            String::from("probe"),
            String::from("render"),
            String::from("tracks"),
        ],
        allowed_flags: vec![
            String::from("--json"),
            String::from("-j"),
            String::from("--track"),
            String::from("-t"),
            String::from("--out"),
            String::from("-o"),
            String::from("--output"),
            String::from("--format"),
            String::from("-f"),
            String::from("--sample-rate"),
            String::from("-r"),
        ],
        denied_flags: Vec::new(),
        allowed_vfs_mounts: default_mounts,
        stage_temp_dir: true,
        scrubbed_env_allowlist: Vec::new(),
        timeout: Duration::from_secs(30),
        max_output_bytes: 1024 * 1024,
    }
}

#[derive(Debug)]
enum ParsedFaberCommand {
    Status {
        json: bool,
    },
    Probe {
        project_path: PathBuf,
        json: bool,
    },
    Tracks {
        project_path: PathBuf,
        json: bool,
    },
    Render {
        request: FaberRenderRequest,
        json: bool,
    },
}

#[async_trait]
impl HostCommandBridge for FaberRpcBridge {
    fn name(&self) -> &str {
        &self.name
    }

    fn policy(&self) -> &HostBridgePolicy {
        &self.policy
    }

    async fn invoke(
        &self,
        args: &[String],
        staged_cwd: &Path,
        _env: &BTreeMap<String, String>,
        _stdin: &[u8],
    ) -> Result<ExecOutput, RuntimeError> {
        let started = Instant::now();
        let parsed = parse_faber_args(args, staged_cwd)?;

        let stdout_bytes = match parsed {
            ParsedFaberCommand::Status { json } => {
                let status = self.client.status().await?;
                if json {
                    serialize_json_line(&status)?
                } else {
                    format!(
                        "faber {} | {} Hz | {} frames | project_loaded={}\n",
                        status.engine_version,
                        status.sample_rate_hz,
                        status.buffer_frames,
                        status.project_loaded
                    )
                    .into_bytes()
                }
            }
            ParsedFaberCommand::Probe { project_path, json } => {
                let info = self.client.probe_project(&project_path).await?;
                if json {
                    serialize_json_line(&info)?
                } else {
                    format!(
                        "title={} bpm={:.1} sample_rate={} duration={:.2}s tracks={}\n",
                        info.title,
                        info.bpm,
                        info.sample_rate_hz,
                        info.duration_secs,
                        info.tracks.len()
                    )
                    .into_bytes()
                }
            }
            ParsedFaberCommand::Tracks { project_path, json } => {
                let tracks = self.client.list_tracks(&project_path).await?;
                if json {
                    serialize_json_line(&tracks)?
                } else {
                    let mut out = String::new();
                    for t in &tracks {
                        out.push_str(&format!(
                            "{}\t{}\t{}\tmuted={}\tsolo={}\tgain_db={:.1}\n",
                            t.id, t.name, t.kind, t.muted, t.solo, t.gain_db
                        ));
                    }
                    out.into_bytes()
                }
            }
            ParsedFaberCommand::Render { request, json } => {
                let res = self.client.render_stem(request).await?;
                if json {
                    serialize_json_line(&res)?
                } else {
                    format!(
                        "rendered {} frames ({} bytes) -> {}\n",
                        res.frames_written,
                        res.bytes_written,
                        res.output_path.display()
                    )
                    .into_bytes()
                }
            }
        };

        Ok(ExecOutput {
            status: ExitStatus::success(),
            stdout: stdout_bytes,
            stderr: Vec::new(),
            truncated: false,
            duration: started.elapsed(),
        })
    }
}

fn serialize_json_line<T: Serialize>(value: &T) -> Result<Vec<u8>, RuntimeError> {
    let mut vec = serde_json::to_vec_pretty(value)
        .map_err(|e| RuntimeError::Io(std::io::Error::other(format!("json encode error: {e}"))))?;
    vec.push(b'\n');
    Ok(vec)
}

fn parse_faber_args(
    args: &[String],
    staged_cwd: &Path,
) -> Result<ParsedFaberCommand, RuntimeError> {
    let mut json = false;
    let mut track_id: Option<String> = None;
    let mut out_raw: Option<String> = None;
    let mut format = String::from("wav");
    let mut sample_rate_hz: Option<u32> = None;
    let mut positionals: Vec<String> = Vec::new();

    let mut idx = 0usize;
    while idx < args.len() {
        let arg = &args[idx];
        if arg.contains('\0') {
            return Err(RuntimeError::BridgeDenied(
                "argument contains NUL byte".to_owned(),
            ));
        }

        if arg == "--json" || arg == "-j" {
            json = true;
            idx += 1;
            continue;
        }

        if let Some((flag, inline)) = arg.split_once('=') {
            match flag {
                "--track" | "-t" => track_id = Some(require_non_empty(flag, inline)?),
                "--out" | "-o" | "--output" => out_raw = Some(require_non_empty(flag, inline)?),
                "--format" | "-f" => format = validate_audio_format(inline)?,
                "--sample-rate" | "-r" => sample_rate_hz = Some(parse_sample_rate(inline)?),
                other => {
                    return Err(RuntimeError::BridgeDenied(format!(
                        "unsupported faber flag '{other}'"
                    )));
                }
            }
            idx += 1;
            continue;
        }

        if arg.starts_with('-') && arg.len() > 1 {
            match arg.as_str() {
                "--track" | "-t" => {
                    let val = take_flag_value(args, &mut idx, arg)?;
                    track_id = Some(require_non_empty(arg, &val)?);
                }
                "--out" | "-o" | "--output" => {
                    let val = take_flag_value(args, &mut idx, arg)?;
                    out_raw = Some(require_non_empty(arg, &val)?);
                }
                "--format" | "-f" => {
                    let val = take_flag_value(args, &mut idx, arg)?;
                    format = validate_audio_format(&val)?;
                }
                "--sample-rate" | "-r" => {
                    let val = take_flag_value(args, &mut idx, arg)?;
                    sample_rate_hz = Some(parse_sample_rate(&val)?);
                }
                other => {
                    return Err(RuntimeError::BridgeDenied(format!(
                        "unsupported faber flag '{other}'"
                    )));
                }
            }
            idx += 1;
            continue;
        }

        positionals.push(arg.clone());
        idx += 1;
    }

    let Some(subcommand) = positionals.first().map(String::as_str) else {
        return Err(RuntimeError::BridgeDenied(
            "missing faber subcommand (expected status, probe, render, or tracks)".to_owned(),
        ));
    };

    match subcommand {
        "status" => {
            if positionals.len() > 1 {
                return Err(RuntimeError::BridgeDenied(
                    "faber status takes no positional arguments".to_owned(),
                ));
            }
            Ok(ParsedFaberCommand::Status { json })
        }
        "probe" => {
            if positionals.len() != 2 {
                return Err(RuntimeError::BridgeDenied(
                    "faber probe requires exactly one <project_path> argument".to_owned(),
                ));
            }
            let project_path = resolve_staged_path(&positionals[1], staged_cwd)?;
            Ok(ParsedFaberCommand::Probe { project_path, json })
        }
        "tracks" => {
            if positionals.len() != 2 {
                return Err(RuntimeError::BridgeDenied(
                    "faber tracks requires exactly one <project_path> argument".to_owned(),
                ));
            }
            let project_path = resolve_staged_path(&positionals[1], staged_cwd)?;
            Ok(ParsedFaberCommand::Tracks { project_path, json })
        }
        "render" => {
            if positionals.len() != 2 {
                return Err(RuntimeError::BridgeDenied(
                    "faber render requires <project_path> and --out <output_path>".to_owned(),
                ));
            }
            let project_path = resolve_staged_path(&positionals[1], staged_cwd)?;
            let out_str = out_raw.ok_or_else(|| {
                RuntimeError::BridgeDenied("faber render requires --out <output_path>".to_owned())
            })?;
            let output_path = resolve_staged_path(&out_str, staged_cwd)?;
            Ok(ParsedFaberCommand::Render {
                request: FaberRenderRequest {
                    project_path,
                    track_id,
                    output_path,
                    format,
                    sample_rate_hz,
                },
                json,
            })
        }
        other => Err(RuntimeError::BridgeDenied(format!(
            "unsupported faber subcommand '{other}'"
        ))),
    }
}

fn take_flag_value(args: &[String], idx: &mut usize, flag: &str) -> Result<String, RuntimeError> {
    let Some(next) = args.get(*idx + 1) else {
        return Err(RuntimeError::BridgeDenied(format!(
            "flag '{flag}' requires a value"
        )));
    };
    if next.starts_with('-') && next.len() > 1 {
        return Err(RuntimeError::BridgeDenied(format!(
            "flag '{flag}' requires a value before '{next}'"
        )));
    }
    *idx += 1;
    Ok(next.clone())
}

fn require_non_empty(flag: &str, raw: &str) -> Result<String, RuntimeError> {
    if raw.trim().is_empty() {
        return Err(RuntimeError::BridgeDenied(format!(
            "flag '{flag}' must not be empty"
        )));
    }
    Ok(raw.to_owned())
}

fn validate_audio_format(raw: &str) -> Result<String, RuntimeError> {
    let lower = raw.to_ascii_lowercase();
    match lower.as_str() {
        "wav" | "flac" | "aiff" => Ok(lower),
        _ => Err(RuntimeError::BridgeDenied(format!(
            "unsupported audio format '{raw}' (expected wav, flac, or aiff)"
        ))),
    }
}

fn parse_sample_rate(raw: &str) -> Result<u32, RuntimeError> {
    let hz = raw
        .parse::<u32>()
        .map_err(|_| RuntimeError::BridgeDenied(format!("invalid sample rate '{raw}'")))?;
    if !(8_000..=384_000).contains(&hz) {
        return Err(RuntimeError::BridgeDenied(format!(
            "sample rate {hz} Hz out of supported range [8000, 384000]"
        )));
    }
    Ok(hz)
}

fn resolve_staged_path(raw: &str, staged_cwd: &Path) -> Result<PathBuf, RuntimeError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(RuntimeError::BridgeDenied(
            "path argument must not be empty or contain NUL".to_owned(),
        ));
    }

    let p = Path::new(raw);
    if p.is_absolute() {
        return Ok(p.to_path_buf());
    }

    // Resolve relative paths cleanly under `staged_cwd`, rejecting upward `..` traversal.
    let mut depth = 0usize;
    let mut rel = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => {
                rel.push(seg);
                depth += 1;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if depth == 0 {
                    return Err(RuntimeError::BridgeDenied(format!(
                        "relative path '{raw}' escapes staged working directory"
                    )));
                }
                depth -= 1;
                rel.pop();
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(RuntimeError::BridgeDenied(format!(
                    "disallowed path prefix in '{raw}'"
                )));
            }
        }
    }

    Ok(staged_cwd.join(rel))
}

/// Recorded RPC invocation captured by [`MockFaberRpcClient`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FaberMockCall {
    Status,
    ProbeProject(PathBuf),
    ListTracks(PathBuf),
    RenderStem(FaberRenderRequest),
}

/// Deterministic in-process mock [`FaberRpcClient`] for tests and examples.
///
/// Inspects staged project files on disk and writes valid PCM WAV bytes during `render_stem`
/// so [`crate::bridge::BridgeCommandProvider`] CoW sync-back can persist rendered stems into VFS.
#[derive(Debug)]
pub struct MockFaberRpcClient {
    status: FaberStatus,
    default_tracks: Vec<FaberTrackInfo>,
    calls: Mutex<Vec<FaberMockCall>>,
}

impl Default for MockFaberRpcClient {
    fn default() -> Self {
        Self::new()
    }
}

impl MockFaberRpcClient {
    pub fn new() -> Self {
        Self {
            status: FaberStatus {
                engine_version: String::from("0.9.0-mock"),
                sample_rate_hz: 48_000,
                buffer_frames: 256,
                project_loaded: true,
                active_project: Some(String::from("untitled.faber")),
            },
            default_tracks: vec![
                FaberTrackInfo {
                    id: String::from("drums"),
                    name: String::from("Drums Bus"),
                    kind: String::from("audio"),
                    muted: false,
                    solo: false,
                    gain_db: -1.5,
                },
                FaberTrackInfo {
                    id: String::from("bass"),
                    name: String::from("Sub Bass"),
                    kind: String::from("midi"),
                    muted: false,
                    solo: false,
                    gain_db: -3.0,
                },
            ],
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Snapshot all recorded RPC calls.
    pub fn calls(&self) -> Vec<FaberMockCall> {
        self.calls.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn record(&self, call: FaberMockCall) {
        if let Ok(mut g) = self.calls.lock() {
            g.push(call);
        }
    }
}

#[derive(Deserialize)]
struct ProjectFileJson {
    title: Option<String>,
    bpm: Option<f64>,
    sample_rate_hz: Option<u32>,
    duration_secs: Option<f64>,
    tracks: Option<Vec<FaberTrackInfo>>,
}

#[async_trait]
impl FaberRpcClient for MockFaberRpcClient {
    async fn status(&self) -> Result<FaberStatus, RuntimeError> {
        self.record(FaberMockCall::Status);
        Ok(self.status.clone())
    }

    async fn probe_project(&self, project_path: &Path) -> Result<FaberProjectInfo, RuntimeError> {
        self.record(FaberMockCall::ProbeProject(project_path.to_path_buf()));
        let raw = std::fs::read(project_path)?;
        let fallback_title = project_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("project")
            .to_owned();

        if let Ok(parsed) = serde_json::from_slice::<ProjectFileJson>(&raw) {
            return Ok(FaberProjectInfo {
                project_path: project_path.display().to_string(),
                title: parsed.title.unwrap_or(fallback_title),
                bpm: parsed.bpm.unwrap_or(120.0),
                sample_rate_hz: parsed.sample_rate_hz.unwrap_or(self.status.sample_rate_hz),
                duration_secs: parsed.duration_secs.unwrap_or(16.0),
                tracks: parsed.tracks.unwrap_or_else(|| self.default_tracks.clone()),
            });
        }

        Ok(FaberProjectInfo {
            project_path: project_path.display().to_string(),
            title: fallback_title,
            bpm: 120.0,
            sample_rate_hz: self.status.sample_rate_hz,
            duration_secs: 16.0,
            tracks: self.default_tracks.clone(),
        })
    }

    async fn list_tracks(&self, project_path: &Path) -> Result<Vec<FaberTrackInfo>, RuntimeError> {
        self.record(FaberMockCall::ListTracks(project_path.to_path_buf()));
        let info = self.probe_project(project_path).await?;
        Ok(info.tracks)
    }

    async fn render_stem(
        &self,
        request: FaberRenderRequest,
    ) -> Result<FaberRenderResult, RuntimeError> {
        self.record(FaberMockCall::RenderStem(request.clone()));
        // Verify source project exists in staged workspace.
        let _ = std::fs::metadata(&request.project_path)?;

        if let Some(parent) = request.output_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let sample_rate_hz = request.sample_rate_hz.unwrap_or(self.status.sample_rate_hz);
        let channels: u16 = 2;
        let frames: u64 = 480;
        let pcm_bytes = encode_pcm16_wav(sample_rate_hz, channels, frames as usize);
        std::fs::write(&request.output_path, &pcm_bytes)?;

        Ok(FaberRenderResult {
            output_path: request.output_path,
            frames_written: frames,
            sample_rate_hz,
            channels,
            bytes_written: pcm_bytes.len() as u64,
        })
    }
}

fn encode_pcm16_wav(sample_rate: u32, channels: u16, frames: usize) -> Vec<u8> {
    let bytes_per_sample = 2u16;
    let block_align = channels * bytes_per_sample;
    let byte_rate = sample_rate * u32::from(block_align);
    let data_len = (frames * usize::from(block_align)) as u32;
    let riff_size = 36u32.saturating_add(data_len);

    let mut out = Vec::with_capacity(44 + data_len as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    for frame in 0..frames {
        let sample = if frame % 2 == 0 { 1024i16 } else { -1024i16 };
        for _ in 0..channels {
            out.extend_from_slice(&sample.to_le_bytes());
        }
    }
    out
}
