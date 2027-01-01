//! Policy-gated host audio I/O for Potemkin sandboxes.
//!
//! Provides:
//! - [`AudioBackend`] trait for playback, recording, and device enumeration.
//! - [`AudioPolicy`] with default-deny microphone capture (`allow_capture: false`),
//!   synthetic device name redaction (`redact_device_names: true`), gain clamping,
//!   and optional max playback duration.
//! - [`NullAudioBackend`] for headless/CI environments.
//! - [`CaptureAudioBackend`] for deterministic tests and browser Web Audio queues.
//! - [`CpalAudioBackend`] (desktop `cpal-backend` feature) for real host speakers/mic.
//! - Pure-Rust WAV encode/decode helpers ([`decode_wav`], [`encode_wav`], [`generate_sine_wave`]).

mod wav;

#[cfg(all(feature = "cpal-backend", not(target_arch = "wasm32")))]
mod cpal_backend;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(all(feature = "cpal-backend", not(target_arch = "wasm32")))]
pub use cpal_backend::CpalAudioBackend;
pub use wav::{decode_wav, encode_wav, generate_sine_wave};

/// Errors produced by audio backends and WAV encoding/decoding.
#[derive(Debug, Error)]
pub enum AudioError {
    #[error("audio playback denied by policy")]
    PlaybackDenied,
    #[error("audio capture (microphone) denied by policy")]
    CaptureDenied,
    #[error("no audio device available: {0}")]
    NoDevice(String),
    #[error("unsupported audio format: {0}")]
    UnsupportedFormat(String),
    #[error("invalid audio data: {0}")]
    InvalidData(String),
    #[error("audio backend error: {0}")]
    Backend(String),
}

/// Direction of an audio endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AudioDeviceKind {
    Output,
    Input,
}

/// Metadata describing an audio endpoint visible to the sandbox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioDeviceInfo {
    pub id: String,
    pub name: String,
    pub kind: AudioDeviceKind,
    pub default_sample_rate: u32,
    pub channels: u16,
}

/// Format of an interleaved `f32` PCM buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioStreamSpec {
    pub sample_rate: u32,
    pub channels: u16,
}

impl AudioStreamSpec {
    /// Standard 44.1 kHz mono PCM stream spec.
    pub const fn mono_44k1() -> Self {
        Self {
            sample_rate: 44_100,
            channels: 1,
        }
    }

    /// Standard 48 kHz stereo PCM stream spec.
    pub const fn stereo_48k() -> Self {
        Self {
            sample_rate: 48_000,
            channels: 2,
        }
    }

    /// Validate that sample rate and channel count are non-zero.
    pub fn validate(&self) -> Result<(), AudioError> {
        if self.sample_rate == 0 || self.channels == 0 {
            return Err(AudioError::InvalidData(format!(
                "invalid stream spec: {} Hz, {} ch",
                self.sample_rate, self.channels
            )));
        }
        Ok(())
    }
}

/// Host policy governing what audio operations a sandbox is permitted to perform.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AudioPolicy {
    /// Allow playback to the configured [`AudioBackend`].
    pub allow_playback: bool,
    /// Allow microphone capture. Defaults to `false` (default-deny).
    pub allow_capture: bool,
    /// Replace real host hardware device strings with synthetic Potemkin names.
    pub redact_device_names: bool,
    /// Optional maximum single playback duration (`None` = unbounded).
    pub max_playback_duration: Option<Duration>,
    /// Linear output gain clamped to `0.0..=1.0`.
    pub volume_gain: f32,
}

impl Default for AudioPolicy {
    fn default() -> Self {
        Self {
            allow_playback: true,
            allow_capture: false,
            redact_device_names: true,
            max_playback_duration: None,
            volume_gain: 1.0,
        }
    }
}

impl AudioPolicy {
    /// Deny both playback and capture.
    pub fn disabled() -> Self {
        Self {
            allow_playback: false,
            allow_capture: false,
            ..Self::default()
        }
    }

    /// Clamp configured gain safely into `0.0..=1.0`.
    pub fn clamped_gain(&self) -> f32 {
        if self.volume_gain.is_nan() {
            0.0
        } else {
            self.volume_gain.clamp(0.0, 1.0)
        }
    }

    /// Optionally truncate interleaved PCM samples to `max_playback_duration`.
    pub fn apply_to_samples(&self, spec: AudioStreamSpec, samples: &[f32]) -> Vec<f32> {
        let max_samples = match self.max_playback_duration {
            Some(dur) => {
                let frames = (dur.as_secs_f64() * f64::from(spec.sample_rate)).floor() as usize;
                frames
                    .saturating_mul(usize::from(spec.channels))
                    .min(samples.len())
            }
            None => samples.len(),
        };
        let gain = self.clamped_gain();
        samples[..max_samples]
            .iter()
            .map(|&s| (s * gain).clamp(-1.0, 1.0))
            .collect()
    }
}

/// Summary returned after playing a PCM buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybackStats {
    pub frames_played: u64,
    pub sample_rate: u32,
    pub channels: u16,
    pub duration_ms: u64,
}

impl PlaybackStats {
    pub(crate) fn from_pcm(spec: AudioStreamSpec, sample_count: usize) -> Self {
        let ch = u64::from(spec.channels.max(1));
        let frames = (sample_count as u64) / ch;
        let duration_ms = if spec.sample_rate > 0 {
            frames.saturating_mul(1000) / u64::from(spec.sample_rate)
        } else {
            0
        };
        Self {
            frames_played: frames,
            sample_rate: spec.sample_rate,
            channels: spec.channels,
            duration_ms,
        }
    }
}

/// Pluggable audio I/O backend attached to a Potemkin sandbox.
pub trait AudioBackend: Send + Sync {
    /// List available audio devices after applying `policy.redact_device_names`.
    fn list_devices(&self, policy: &AudioPolicy) -> Result<Vec<AudioDeviceInfo>, AudioError>;

    /// Play interleaved `f32` PCM (`-1.0..=1.0`) according to `policy`.
    fn play_pcm(
        &self,
        spec: AudioStreamSpec,
        interleaved_f32: &[f32],
        policy: &AudioPolicy,
    ) -> Result<PlaybackStats, AudioError>;

    /// Record interleaved `f32` PCM for `duration` according to `policy`.
    fn record_pcm(
        &self,
        spec: AudioStreamSpec,
        duration: Duration,
        policy: &AudioPolicy,
    ) -> Result<Vec<f32>, AudioError>;
}

/// Silent no-op backend for headless/CI environments with no audio hardware.
#[derive(Clone, Copy, Debug, Default)]
pub struct NullAudioBackend;

impl AudioBackend for NullAudioBackend {
    fn list_devices(&self, policy: &AudioPolicy) -> Result<Vec<AudioDeviceInfo>, AudioError> {
        let mut devs = Vec::new();
        if policy.allow_playback {
            devs.push(AudioDeviceInfo {
                id: String::from("null-out-0"),
                name: String::from("Potemkin Virtual Output (null)"),
                kind: AudioDeviceKind::Output,
                default_sample_rate: 48_000,
                channels: 2,
            });
        }
        if policy.allow_capture {
            devs.push(AudioDeviceInfo {
                id: String::from("null-in-0"),
                name: String::from("Potemkin Virtual Input (null)"),
                kind: AudioDeviceKind::Input,
                default_sample_rate: 48_000,
                channels: 1,
            });
        }
        Ok(devs)
    }

    fn play_pcm(
        &self,
        spec: AudioStreamSpec,
        interleaved_f32: &[f32],
        policy: &AudioPolicy,
    ) -> Result<PlaybackStats, AudioError> {
        spec.validate()?;
        if !policy.allow_playback {
            return Err(AudioError::PlaybackDenied);
        }
        let processed = policy.apply_to_samples(spec, interleaved_f32);
        Ok(PlaybackStats::from_pcm(spec, processed.len()))
    }

    fn record_pcm(
        &self,
        spec: AudioStreamSpec,
        duration: Duration,
        policy: &AudioPolicy,
    ) -> Result<Vec<f32>, AudioError> {
        spec.validate()?;
        if !policy.allow_capture {
            return Err(AudioError::CaptureDenied);
        }
        let frames = (duration.as_secs_f64() * f64::from(spec.sample_rate)).round() as usize;
        Ok(vec![0.0; frames.saturating_mul(usize::from(spec.channels))])
    }
}

/// Recorded PCM clip captured by [`CaptureAudioBackend`].
#[derive(Clone, Debug, PartialEq)]
pub struct CapturedAudioClip {
    pub spec: AudioStreamSpec,
    pub samples: Vec<f32>,
}

/// In-memory audio backend used by deterministic tests and the browser Web Audio queue.
#[derive(Clone, Debug, Default)]
pub struct CaptureAudioBackend {
    played: Arc<Mutex<Vec<CapturedAudioClip>>>,
    canned_input: Arc<Mutex<Vec<f32>>>,
}

impl CaptureAudioBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed synthetic input PCM samples returned by subsequent [`AudioBackend::record_pcm`] calls.
    pub fn set_canned_input(&self, samples: Vec<f32>) {
        if let Ok(mut guard) = self.canned_input.lock() {
            *guard = samples;
        }
    }

    /// Return a cloned snapshot of all played clips without draining them.
    pub fn played_clips(&self) -> Vec<CapturedAudioClip> {
        self.played.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Remove and return all queued played clips (used by browser Web Audio playback).
    pub fn drain_played(&self) -> Vec<CapturedAudioClip> {
        self.played
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }
}

impl AudioBackend for CaptureAudioBackend {
    fn list_devices(&self, policy: &AudioPolicy) -> Result<Vec<AudioDeviceInfo>, AudioError> {
        let mut devs = Vec::new();
        if policy.allow_playback {
            devs.push(AudioDeviceInfo {
                id: String::from("virtual-out-0"),
                name: String::from("Potemkin Virtual Output"),
                kind: AudioDeviceKind::Output,
                default_sample_rate: 44_100,
                channels: 2,
            });
        }
        if policy.allow_capture {
            devs.push(AudioDeviceInfo {
                id: String::from("virtual-in-0"),
                name: String::from("Potemkin Virtual Input"),
                kind: AudioDeviceKind::Input,
                default_sample_rate: 44_100,
                channels: 1,
            });
        }
        Ok(devs)
    }

    fn play_pcm(
        &self,
        spec: AudioStreamSpec,
        interleaved_f32: &[f32],
        policy: &AudioPolicy,
    ) -> Result<PlaybackStats, AudioError> {
        spec.validate()?;
        if !policy.allow_playback {
            return Err(AudioError::PlaybackDenied);
        }
        let processed = policy.apply_to_samples(spec, interleaved_f32);
        let stats = PlaybackStats::from_pcm(spec, processed.len());
        let mut guard = self
            .played
            .lock()
            .map_err(|_| AudioError::Backend("capture lock poisoned".to_owned()))?;
        guard.push(CapturedAudioClip {
            spec,
            samples: processed,
        });
        Ok(stats)
    }

    fn record_pcm(
        &self,
        spec: AudioStreamSpec,
        duration: Duration,
        policy: &AudioPolicy,
    ) -> Result<Vec<f32>, AudioError> {
        spec.validate()?;
        if !policy.allow_capture {
            return Err(AudioError::CaptureDenied);
        }
        let wanted_frames = (duration.as_secs_f64() * f64::from(spec.sample_rate)).round() as usize;
        let wanted = wanted_frames.saturating_mul(usize::from(spec.channels));
        let canned = self
            .canned_input
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        if canned.is_empty() {
            Ok(vec![0.0; wanted])
        } else {
            let mut out = Vec::with_capacity(wanted);
            for i in 0..wanted {
                out.push(canned[i % canned.len()]);
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn wav_pcm_roundtrip_and_sine_generation() {
        let spec = AudioStreamSpec::mono_44k1();
        let sine = generate_sine_wave(440.0, Duration::from_millis(50), spec.sample_rate);
        assert!(sine.len() >= 2200);
        let encoded = encode_wav(spec, &sine);
        let (decoded_spec, decoded) = decode_wav(&encoded).unwrap();
        assert_eq!(decoded_spec, spec);
        assert_eq!(decoded.len(), sine.len());
        let max_err = sine
            .iter()
            .zip(decoded.iter())
            .map(|(a, b)| (a - b).abs())
            .fold(0.0f32, f32::max);
        assert!(max_err < 0.001, "max quantization err: {max_err}");
    }

    #[test]
    fn capture_backend_enforces_default_deny_mic_and_gain() {
        let backend = CaptureAudioBackend::new();
        let policy = AudioPolicy {
            volume_gain: 0.5,
            ..AudioPolicy::default()
        };
        assert!(!policy.allow_capture);
        let rec = backend.record_pcm(
            AudioStreamSpec::mono_44k1(),
            Duration::from_millis(10),
            &policy,
        );
        assert!(matches!(rec, Err(AudioError::CaptureDenied)));

        let stats = backend
            .play_pcm(AudioStreamSpec::mono_44k1(), &[1.0, -1.0, 0.5], &policy)
            .unwrap();
        assert_eq!(stats.frames_played, 3);
        let clips = backend.drain_played();
        assert_eq!(clips.len(), 1);
        assert_eq!(clips[0].samples, vec![0.5, -0.5, 0.25]);
    }
}
