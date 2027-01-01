//! Desktop host audio backend built on `cpal`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{SampleFormat, StreamConfig};

use crate::{
    AudioBackend, AudioDeviceInfo, AudioDeviceKind, AudioError, AudioPolicy, AudioStreamSpec,
    PlaybackStats,
};

/// Real host audio backend powered by [`cpal`].
///
/// Falls back cleanly to [`AudioError::NoDevice`] when run on machines with no audio hardware.
#[derive(Clone, Copy, Debug, Default)]
pub struct CpalAudioBackend;

impl CpalAudioBackend {
    pub fn new() -> Self {
        Self
    }
}

fn resample_and_remix(
    src_spec: AudioStreamSpec,
    src: &[f32],
    dst_rate: u32,
    dst_channels: u16,
) -> Vec<f32> {
    let src_ch = usize::from(src_spec.channels.max(1));
    let dst_ch = usize::from(dst_channels.max(1));
    let src_frames = src.len() / src_ch;
    if src_frames == 0 || src_spec.sample_rate == 0 || dst_rate == 0 {
        return Vec::new();
    }
    let ratio = f64::from(src_spec.sample_rate) / f64::from(dst_rate);
    let dst_frames = ((src_frames as f64) / ratio).ceil() as usize;
    let mut out = Vec::with_capacity(dst_frames.saturating_mul(dst_ch));

    for df in 0..dst_frames {
        let src_pos = (df as f64) * ratio;
        let i0 = (src_pos.floor() as usize).min(src_frames.saturating_sub(1));
        let i1 = (i0 + 1).min(src_frames.saturating_sub(1));
        let frac = (src_pos - i0 as f64) as f32;
        for dc in 0..dst_ch {
            let sc = dc % src_ch;
            let s0 = src[i0 * src_ch + sc];
            let s1 = src[i1 * src_ch + sc];
            out.push(s0 + (s1 - s0) * frac);
        }
    }
    out
}

impl AudioBackend for CpalAudioBackend {
    fn list_devices(&self, policy: &AudioPolicy) -> Result<Vec<AudioDeviceInfo>, AudioError> {
        let host = cpal::default_host();
        let mut out = Vec::new();

        if policy.allow_playback
            && let Some(dev) = host.default_output_device()
            && let Ok(cfg) = dev.default_output_config()
        {
            let name = if policy.redact_device_names {
                String::from("Potemkin Host Output")
            } else {
                dev.id()
                    .map(|id| id.to_string())
                    .unwrap_or_else(|_| String::from("default-output"))
            };
            out.push(AudioDeviceInfo {
                id: String::from("host-out-0"),
                name,
                kind: AudioDeviceKind::Output,
                default_sample_rate: cfg.sample_rate(),
                channels: cfg.channels(),
            });
        }

        if policy.allow_capture
            && let Some(dev) = host.default_input_device()
            && let Ok(cfg) = dev.default_input_config()
        {
            let name = if policy.redact_device_names {
                String::from("Potemkin Host Input")
            } else {
                dev.id()
                    .map(|id| id.to_string())
                    .unwrap_or_else(|_| String::from("default-input"))
            };
            out.push(AudioDeviceInfo {
                id: String::from("host-in-0"),
                name,
                kind: AudioDeviceKind::Input,
                default_sample_rate: cfg.sample_rate(),
                channels: cfg.channels(),
            });
        }

        Ok(out)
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
        if processed.is_empty() {
            return Ok(stats);
        }

        let host = cpal::default_host();
        let device = host
            .default_output_device()
            .ok_or_else(|| AudioError::NoDevice("no default output device".to_owned()))?;
        let supported = device
            .default_output_config()
            .map_err(|e| AudioError::Backend(e.to_string()))?;
        let cfg: StreamConfig = supported.config();
        let data = Arc::new(resample_and_remix(
            spec,
            &processed,
            cfg.sample_rate,
            cfg.channels,
        ));
        let cursor = Arc::new(Mutex::new(0usize));
        let total = data.len();
        let wait_ms = stats.duration_ms.saturating_add(40);

        let data_cb = Arc::clone(&data);
        let cursor_cb = Arc::clone(&cursor);
        let stream = match supported.sample_format() {
            SampleFormat::F32 => device.build_output_stream(
                cfg,
                move |out: &mut [f32], _| {
                    if let Ok(mut pos) = cursor_cb.lock() {
                        for slot in out.iter_mut() {
                            if *pos < total {
                                *slot = data_cb[*pos];
                                *pos += 1;
                            } else {
                                *slot = 0.0;
                            }
                        }
                    }
                },
                |err| tracing::warn!("cpal output stream error: {err}"),
                None,
            ),
            SampleFormat::I16 => device.build_output_stream(
                cfg,
                move |out: &mut [i16], _| {
                    if let Ok(mut pos) = cursor_cb.lock() {
                        for slot in out.iter_mut() {
                            if *pos < total {
                                *slot = (data_cb[*pos].clamp(-1.0, 1.0) * 32767.0).round() as i16;
                                *pos += 1;
                            } else {
                                *slot = 0;
                            }
                        }
                    }
                },
                |err| tracing::warn!("cpal output stream error: {err}"),
                None,
            ),
            other => {
                return Err(AudioError::UnsupportedFormat(format!(
                    "unsupported cpal sample format: {other:?}"
                )));
            }
        }
        .map_err(|e| AudioError::Backend(e.to_string()))?;

        stream
            .play()
            .map_err(|e| AudioError::Backend(e.to_string()))?;
        std::thread::sleep(Duration::from_millis(wait_ms));
        drop(stream);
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
        let host = cpal::default_host();
        let device = host
            .default_input_device()
            .ok_or_else(|| AudioError::NoDevice("no default input device".to_owned()))?;
        let supported = device
            .default_input_config()
            .map_err(|e| AudioError::Backend(e.to_string()))?;
        let cfg: StreamConfig = supported.config();
        let captured = Arc::new(Mutex::new(Vec::<f32>::new()));
        let cap_cb = Arc::clone(&captured);

        let stream = match supported.sample_format() {
            SampleFormat::F32 => device.build_input_stream(
                cfg,
                move |data: &[f32], _| {
                    if let Ok(mut g) = cap_cb.lock() {
                        g.extend_from_slice(data);
                    }
                },
                |err| tracing::warn!("cpal input stream error: {err}"),
                None,
            ),
            SampleFormat::I16 => device.build_input_stream(
                cfg,
                move |data: &[i16], _| {
                    if let Ok(mut g) = cap_cb.lock() {
                        g.extend(data.iter().map(|&s| f32::from(s) / 32768.0));
                    }
                },
                |err| tracing::warn!("cpal input stream error: {err}"),
                None,
            ),
            other => {
                return Err(AudioError::UnsupportedFormat(format!(
                    "unsupported cpal input format: {other:?}"
                )));
            }
        }
        .map_err(|e| AudioError::Backend(e.to_string()))?;

        stream
            .play()
            .map_err(|e| AudioError::Backend(e.to_string()))?;
        std::thread::sleep(duration);
        drop(stream);

        let raw = captured.lock().map(|g| g.clone()).unwrap_or_default();
        Ok(resample_and_remix(
            AudioStreamSpec {
                sample_rate: cfg.sample_rate,
                channels: cfg.channels,
            },
            &raw,
            spec.sample_rate,
            spec.channels,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpal_list_devices_does_not_panic() {
        let backend = CpalAudioBackend::new();
        let policy = AudioPolicy::default();
        let _ = backend.list_devices(&policy);
    }
}
