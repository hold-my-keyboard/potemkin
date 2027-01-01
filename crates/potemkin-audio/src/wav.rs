//! Pure-Rust WAV encoder, decoder, and sine-wave generator (zero external deps, wasm32-safe).

use std::f32::consts::TAU;
use std::time::Duration;

use crate::{AudioError, AudioStreamSpec};

/// Generate a mono `f32` sine wave (`-0.8..=0.8`) at `freq_hz` for `duration`.
pub fn generate_sine_wave(freq_hz: f32, duration: Duration, sample_rate: u32) -> Vec<f32> {
    if sample_rate == 0 || freq_hz <= 0.0 {
        return Vec::new();
    }
    let frames = (duration.as_secs_f64() * f64::from(sample_rate)).round() as usize;
    let sr = sample_rate as f32;
    (0..frames)
        .map(|i| 0.8 * (TAU * freq_hz * (i as f32) / sr).sin())
        .collect()
}

/// Encode interleaved `f32` PCM (`-1.0..=1.0`) as a 16-bit PCM RIFF WAV byte buffer.
pub fn encode_wav(spec: AudioStreamSpec, samples: &[f32]) -> Vec<u8> {
    let channels = spec.channels.max(1);
    let sample_rate = spec.sample_rate.max(1);
    let bits_per_sample: u16 = 16;
    let block_align = channels.saturating_mul(bits_per_sample / 8);
    let byte_rate = sample_rate.saturating_mul(u32::from(block_align));
    let data_len = (samples.len().saturating_mul(2)).min(u32::MAX as usize) as u32;
    let riff_len = 36u32.saturating_add(data_len);

    let mut out = Vec::with_capacity(44 + data_len as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_len.to_le_bytes());
    out.extend_from_slice(b"WAVE");

    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&bits_per_sample.to_le_bytes());

    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    for &s in samples.iter().take((data_len / 2) as usize) {
        let clamped = if s.is_nan() { 0.0 } else { s.clamp(-1.0, 1.0) };
        let pcm16 = (clamped * 32767.0).round() as i16;
        out.extend_from_slice(&pcm16.to_le_bytes());
    }
    out
}

/// Decode a RIFF WAV buffer (8-bit unsigned, 16/24/32-bit signed PCM, or 32-bit IEEE float) into
/// interleaved `f32` PCM.
pub fn decode_wav(bytes: &[u8]) -> Result<(AudioStreamSpec, Vec<f32>), AudioError> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err(AudioError::InvalidData("not a RIFF/WAVE file".to_owned()));
    }

    let mut offset = 12usize;
    let mut format_tag: Option<u16> = None;
    let mut channels: u16 = 0;
    let mut sample_rate: u32 = 0;
    let mut bits_per_sample: u16 = 0;
    let mut data_slice: Option<&[u8]> = None;

    while offset + 8 <= bytes.len() {
        let id = &bytes[offset..offset + 4];
        let chunk_len = u32::from_le_bytes([
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]) as usize;
        let payload_start = offset + 8;
        let payload_end = payload_start.saturating_add(chunk_len).min(bytes.len());
        let payload = &bytes[payload_start..payload_end];

        if id == b"fmt " && payload.len() >= 16 {
            format_tag = Some(u16::from_le_bytes([payload[0], payload[1]]));
            channels = u16::from_le_bytes([payload[2], payload[3]]);
            sample_rate = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
            bits_per_sample = u16::from_le_bytes([payload[14], payload[15]]);
        } else if id == b"data" {
            data_slice = Some(payload);
        }

        // Chunks are word-aligned (padded to even byte count).
        let padded = chunk_len.saturating_add(chunk_len & 1);
        offset = payload_start.saturating_add(padded);
    }

    let Some(fmt) = format_tag else {
        return Err(AudioError::InvalidData("missing fmt chunk".to_owned()));
    };
    let Some(data) = data_slice else {
        return Err(AudioError::InvalidData("missing data chunk".to_owned()));
    };
    let spec = AudioStreamSpec {
        sample_rate,
        channels,
    };
    spec.validate()?;

    let samples = match (fmt, bits_per_sample) {
        (1, 8) => data
            .iter()
            .map(|&b| (f32::from(b) - 128.0) / 128.0)
            .collect(),
        (1, 16) => data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| f32::from(i16::from_le_bytes(c)) / 32768.0)
            .collect(),
        (1, 24) => data
            .as_chunks::<3>()
            .0
            .iter()
            .map(|&c| {
                let raw =
                    ((i32::from(c[2]) << 24) | (i32::from(c[1]) << 16) | (i32::from(c[0]) << 8))
                        >> 8;
                (raw as f32) / 8_388_608.0
            })
            .collect(),
        (1, 32) => data
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| (i32::from_le_bytes(c) as f32) / 2_147_483_648.0)
            .collect(),
        (3, 32) => data
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&c| f32::from_le_bytes(c).clamp(-1.0, 1.0))
            .collect(),
        other => {
            return Err(AudioError::UnsupportedFormat(format!(
                "WAV format_tag={} bits_per_sample={}",
                other.0, other.1
            )));
        }
    };

    Ok((spec, samples))
}
