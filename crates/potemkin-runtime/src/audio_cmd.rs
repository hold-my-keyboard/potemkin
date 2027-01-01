//! Virtual Linux audio CLI commands (`aplay`, `play`, `speaker-test`, `arecord`) wired directly
//! to a host [`AudioBackend`] and [`AudioPolicy`] (`potemkin-audio`).

use std::io::SeekFrom;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use potemkin_audio::{
    AudioBackend, AudioError, AudioPolicy, AudioStreamSpec, decode_wav, encode_wav,
    generate_sine_wave,
};
use potemkin_vfs::{OpenFlags, ProcessContextInfo};

use crate::proc::{VirtualFd, read_fd_to_end, write_fd_all};
use crate::registry::CommandRegistry;
use crate::{CommandProvider, ExitStatus, ProcessContext, RuntimeError};

/// Register virtual Linux audio commands (`aplay`, `play`, `speaker-test`, `arecord`) into
/// `registry`, backed by the given [`AudioBackend`] and [`AudioPolicy`].
pub fn register_audio_commands(
    registry: &CommandRegistry,
    backend: Arc<dyn AudioBackend>,
    policy: AudioPolicy,
) {
    for name in ["aplay", "play", "speaker-test", "arecord"] {
        registry.register_provider(Arc::new(AudioCommandProvider {
            name: name.to_owned(),
            backend: Arc::clone(&backend),
            policy: policy.clone(),
        }));
    }
}

struct AudioCommandProvider {
    name: String,
    backend: Arc<dyn AudioBackend>,
    policy: AudioPolicy,
}

#[async_trait]
impl CommandProvider for AudioCommandProvider {
    fn name(&self) -> &str {
        &self.name
    }

    async fn execute(&self, ctx: ProcessContext) -> Result<ExitStatus, RuntimeError> {
        let code = match self.name.as_str() {
            "aplay" | "play" => run_aplay(&ctx, &self.backend, &self.policy).await?,
            "speaker-test" => run_speaker_test(&ctx, &self.backend, &self.policy).await?,
            "arecord" => run_arecord(&ctx, &self.backend, &self.policy).await?,
            _ => 127,
        };
        Ok(ExitStatus(code))
    }
}

fn proc_info(ctx: &ProcessContext) -> ProcessContextInfo {
    ProcessContextInfo {
        pid: ctx.pid,
        uid: ctx.uid,
        gid: ctx.gid,
        umask: ctx.umask,
        cwd: ctx.cwd.clone(),
        open_fds: Vec::new(),
    }
}

async fn write_stderr(ctx: &ProcessContext, msg: &str) {
    if let Some(fd) = ctx.fd_table.get(2) {
        let _ = write_fd_all(fd, msg.as_bytes()).await;
    }
}

async fn write_stdout(ctx: &ProcessContext, msg: &str) {
    if let Some(fd) = ctx.fd_table.get(1) {
        let _ = write_fd_all(fd, msg.as_bytes()).await;
    }
}

fn read_vfs_bytes(ctx: &ProcessContext, raw_path: &str) -> Result<Vec<u8>, String> {
    let vfs_path = crate::shell::resolve_vfs_path(&ctx.cwd, raw_path).map_err(|e| e.to_string())?;
    let info = proc_info(ctx);
    let mut file = ctx
        .vfs
        .open_with_ctx(
            &info,
            &vfs_path,
            OpenFlags {
                read: true,
                ..Default::default()
            },
        )
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn write_vfs_bytes(ctx: &ProcessContext, raw_path: &str, bytes: &[u8]) -> Result<(), String> {
    let vfs_path = crate::shell::resolve_vfs_path(&ctx.cwd, raw_path).map_err(|e| e.to_string())?;
    let info = proc_info(ctx);
    let mut file = ctx
        .vfs
        .open_with_ctx(
            &info,
            &vfs_path,
            OpenFlags {
                read: true,
                write: true,
                create: true,
                truncate: true,
                ..Default::default()
            },
        )
        .map_err(|e| e.to_string())?;
    let _ = file.seek(SeekFrom::Start(0));
    let mut pos = 0;
    while pos < bytes.len() {
        let n = file.write(&bytes[pos..]).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        pos += n;
    }
    Ok(())
}

async fn run_aplay(
    ctx: &ProcessContext,
    backend: &Arc<dyn AudioBackend>,
    policy: &AudioPolicy,
) -> Result<i32, RuntimeError> {
    let mut list_only = false;
    let mut file_arg: Option<&str> = None;
    let mut i = 0;
    while i < ctx.args.len() {
        match ctx.args[i].as_str() {
            "-l" | "-L" => list_only = true,
            "-q" | "--quiet" => {}
            "-h" | "--help" => {
                write_stdout(ctx, "Usage: aplay [-l] [-q] [FILE.wav | -]\n").await;
                return Ok(0);
            }
            arg => {
                file_arg = Some(arg);
                break;
            }
        }
        i += 1;
    }

    if list_only {
        match backend.list_devices(policy) {
            Ok(devs) => {
                for (idx, d) in devs.iter().enumerate() {
                    write_stdout(
                        ctx,
                        &format!(
                            "card {idx}: {} [{:?}], {} Hz, {} ch\n",
                            d.name, d.kind, d.default_sample_rate, d.channels
                        ),
                    )
                    .await;
                }
                return Ok(0);
            }
            Err(e) => {
                write_stderr(ctx, &format!("aplay: {e}\n")).await;
                return Ok(1);
            }
        }
    }

    let wav_bytes = match file_arg {
        Some(path) if path != "-" => match read_vfs_bytes(ctx, path) {
            Ok(b) => b,
            Err(e) => {
                write_stderr(ctx, &format!("aplay: {path}: {e}\n")).await;
                return Ok(1);
            }
        },
        _ => {
            if let Some(stdin) = ctx.fd_table.get(0) {
                read_fd_to_end(stdin, ctx.limits.max_memory_bytes).await?
            } else {
                Vec::new()
            }
        }
    };

    let (spec, samples) = match decode_wav(&wav_bytes) {
        Ok(res) => res,
        Err(e) => {
            write_stderr(ctx, &format!("aplay: invalid WAV: {e}\n")).await;
            return Ok(1);
        }
    };

    let b = Arc::clone(backend);
    let p = policy.clone();
    let res = tokio::task::spawn_blocking(move || b.play_pcm(spec, &samples, &p))
        .await
        .map_err(|e| RuntimeError::Io(std::io::Error::other(e.to_string())))?;

    match res {
        Ok(stats) => {
            write_stdout(
                ctx,
                &format!(
                    "Playing WAVE: {} Hz, {} ch, {} frames ({} ms)\n",
                    stats.sample_rate, stats.channels, stats.frames_played, stats.duration_ms
                ),
            )
            .await;
            Ok(0)
        }
        Err(e) => {
            write_stderr(ctx, &format!("aplay: {e}\n")).await;
            Ok(1)
        }
    }
}

async fn run_speaker_test(
    ctx: &ProcessContext,
    backend: &Arc<dyn AudioBackend>,
    policy: &AudioPolicy,
) -> Result<i32, RuntimeError> {
    let mut freq_hz = 440.0f32;
    let mut duration_ms = 250u64;
    let mut sample_rate = 44_100u32;
    let mut loops = 1usize;

    let mut i = 0;
    while i < ctx.args.len() {
        match ctx.args[i].as_str() {
            "-f" | "--frequency" => {
                if let Some(v) = ctx.args.get(i + 1)
                    && let Ok(parsed) = v.parse::<f32>()
                {
                    freq_hz = parsed.max(20.0);
                    i += 1;
                }
            }
            "-d" | "--duration-ms" => {
                if let Some(v) = ctx.args.get(i + 1)
                    && let Ok(parsed) = v.parse::<u64>()
                {
                    duration_ms = parsed.max(1);
                    i += 1;
                }
            }
            "-r" | "--rate" => {
                if let Some(v) = ctx.args.get(i + 1)
                    && let Ok(parsed) = v.parse::<u32>()
                {
                    sample_rate = parsed.max(1);
                    i += 1;
                }
            }
            "-l" | "--nloops" => {
                if let Some(v) = ctx.args.get(i + 1)
                    && let Ok(parsed) = v.parse::<usize>()
                {
                    loops = parsed.max(1);
                    i += 1;
                }
            }
            "-t" => {
                i += 1; // accept e.g. `-t sine`
            }
            "-h" | "--help" => {
                write_stdout(
                    ctx,
                    "Usage: speaker-test [-t sine] [-f HZ] [-d MS] [-r RATE] [-l LOOPS]\n",
                )
                .await;
                return Ok(0);
            }
            _ => {}
        }
        i += 1;
    }

    let one = generate_sine_wave(freq_hz, Duration::from_millis(duration_ms), sample_rate);
    let mut all = Vec::with_capacity(one.len().saturating_mul(loops));
    for _ in 0..loops {
        all.extend_from_slice(&one);
    }
    let spec = AudioStreamSpec {
        sample_rate,
        channels: 1,
    };

    let b = Arc::clone(backend);
    let p = policy.clone();
    let res = tokio::task::spawn_blocking(move || b.play_pcm(spec, &all, &p))
        .await
        .map_err(|e| RuntimeError::Io(std::io::Error::other(e.to_string())))?;

    match res {
        Ok(stats) => {
            write_stdout(
                ctx,
                &format!(
                    "speaker-test: played {} Hz sine ({} ms, {} frames)\n",
                    freq_hz, stats.duration_ms, stats.frames_played
                ),
            )
            .await;
            Ok(0)
        }
        Err(e) => {
            write_stderr(ctx, &format!("speaker-test: {e}\n")).await;
            Ok(1)
        }
    }
}

async fn run_arecord(
    ctx: &ProcessContext,
    backend: &Arc<dyn AudioBackend>,
    policy: &AudioPolicy,
) -> Result<i32, RuntimeError> {
    let mut secs = 1.0f64;
    let mut sample_rate = 44_100u32;
    let mut channels = 1u16;
    let mut out_path: Option<&str> = None;

    let mut i = 0;
    while i < ctx.args.len() {
        match ctx.args[i].as_str() {
            "-d" | "--duration" => {
                if let Some(v) = ctx.args.get(i + 1)
                    && let Ok(parsed) = v.parse::<f64>()
                {
                    secs = parsed.max(0.01);
                    i += 1;
                }
            }
            "-r" | "--rate" => {
                if let Some(v) = ctx.args.get(i + 1)
                    && let Ok(parsed) = v.parse::<u32>()
                {
                    sample_rate = parsed.max(1);
                    i += 1;
                }
            }
            "-c" | "--channels" => {
                if let Some(v) = ctx.args.get(i + 1)
                    && let Ok(parsed) = v.parse::<u16>()
                {
                    channels = parsed.max(1);
                    i += 1;
                }
            }
            "-h" | "--help" => {
                write_stdout(
                    ctx,
                    "Usage: arecord [-d SECS] [-r RATE] [-c CH] [FILE.wav]\n",
                )
                .await;
                return Ok(0);
            }
            arg => {
                out_path = Some(arg);
                break;
            }
        }
        i += 1;
    }

    let spec = AudioStreamSpec {
        sample_rate,
        channels,
    };
    let b = Arc::clone(backend);
    let p = policy.clone();
    let res =
        tokio::task::spawn_blocking(move || b.record_pcm(spec, Duration::from_secs_f64(secs), &p))
            .await
            .map_err(|e| RuntimeError::Io(std::io::Error::other(e.to_string())))?;

    let samples = match res {
        Ok(s) => s,
        Err(AudioError::CaptureDenied) => {
            write_stderr(
                ctx,
                "arecord: EACCES: audio capture denied by host policy\n",
            )
            .await;
            return Ok(1);
        }
        Err(e) => {
            write_stderr(ctx, &format!("arecord: {e}\n")).await;
            return Ok(1);
        }
    };

    let wav_bytes = encode_wav(spec, &samples);
    match out_path {
        Some(path) if path != "-" => {
            if let Err(e) = write_vfs_bytes(ctx, path, &wav_bytes) {
                write_stderr(ctx, &format!("arecord: {path}: {e}\n")).await;
                return Ok(1);
            }
            Ok(0)
        }
        _ => {
            if let Some(VirtualFd::PipeWriter(w)) = ctx.fd_table.get(1) {
                let _ = w.write(&wav_bytes).await;
            } else if let Some(fd) = ctx.fd_table.get(1) {
                let _ = write_fd_all(fd, &wav_bytes).await;
            }
            Ok(0)
        }
    }
}
