#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    unsafe_code
)]

use std::env;
use std::fs::{self, File};
use std::io::BufWriter;
use std::path::Path;
use std::process::ExitCode;

use hound::{SampleFormat as HoundSampleFormat, WavReader, WavSpec, WavWriter};
use rubato::audioadapter_buffers::owned::InterleavedOwned;
use rubato::{
    Async, FixedAsync, Resampler, SincInterpolationParameters, SincInterpolationType,
    WindowFunction,
};
use serde::Serialize;
use symphonia::core::audio::sample::{Sample as SymSample, SampleFormat as SymSampleFormat};
use symphonia::core::codecs::audio::AudioDecoderOptions;
use symphonia::core::errors::Error as SymError;
use symphonia::core::formats::probe::Hint;
use symphonia::core::formats::{FormatOptions, TrackType};
use symphonia::core::io::MediaSourceStream;
use symphonia::core::meta::MetadataOptions;

type DynResult<T> = Result<T, String>;

fn applet_name(raw: &str) -> &str {
    raw.rsplit(['/', '\\']).next().unwrap_or(raw)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let argv0 = args
        .first()
        .map(|s| applet_name(s.as_str()))
        .unwrap_or("audio");

    let (cmd, rest): (&str, &[String]) = if argv0 == "audio" || argv0 == "audio-tools" {
        if args.len() < 2 {
            print_top_usage();
            return ExitCode::from(2);
        }
        (applet_name(&args[1]), &args[2..])
    } else {
        (argv0, args.get(1..).unwrap_or(&[]))
    };

    let code = match cmd {
        "audio-probe" | "probe" => run_probe(rest),
        "audio-trim" | "trim" => run_trim(rest),
        "audio-resample" | "resample" => run_resample(rest),
        "audio-convert" | "convert" => run_convert(rest),
        "--help" | "-h" | "help" => {
            print_top_usage();
            0
        }
        "--version" | "-V" | "version" => {
            println!("potemkin-audio 0.1.0");
            0
        }
        other => {
            eprintln!("audio-tools: unknown applet '{other}'");
            127
        }
    };
    ExitCode::from(code)
}

fn print_top_usage() {
    println!(
        "potemkin-audio 0.1.0 (multi-call WASI audio CLI)\n\
         Usage:\n\
         \taudio-tools <applet> [ARGS...]\n\
         \t<applet> [ARGS...]\n\n\
         Applets:\n\
         \taudio-probe     Probe format, codec, sample rate, channels, bit depth, and duration\n\
         \taudio-trim      Trim a WAV file by --start / --end / --duration seconds\n\
         \taudio-resample  Resample a WAV file to a target --rate <hz> via rubato\n\
         \taudio-convert   Decode WAV/FLAC/OGG/MP3 via symphonia and write normalized WAV/PCM"
    );
}

// ============================================================================
// audio-probe
// ============================================================================

#[derive(Debug, Clone, Serialize, PartialEq)]
struct ProbeInfo {
    path: String,
    format: String,
    format_long: String,
    codec: String,
    codec_long: String,
    sample_rate: Option<u32>,
    channels: Option<usize>,
    bits_per_sample: Option<u32>,
    sample_format: Option<String>,
    frames: Option<u64>,
    duration_secs: Option<f64>,
}

fn run_probe(args: &[String]) -> u8 {
    let mut json = false;
    let mut inputs: Vec<String> = Vec::new();

    for arg in args {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("Usage: audio-probe [--json] <INPUT>");
                return 0;
            }
            "--version" | "-V" => {
                println!("audio-probe (potemkin-audio) 0.1.0");
                return 0;
            }
            "--json" | "-j" => json = true,
            _ if arg.starts_with('-') && arg != "-" => {
                eprintln!("audio-probe: unknown option '{arg}'");
                return 2;
            }
            _ => inputs.push(arg.clone()),
        }
    }

    if inputs.len() != 1 {
        eprintln!("audio-probe: expected exactly one <INPUT> file");
        return 2;
    }

    match probe_file(Path::new(&inputs[0])) {
        Ok(info) => {
            if json {
                match serde_json::to_string_pretty(&info) {
                    Ok(text) => println!("{text}"),
                    Err(e) => {
                        eprintln!("audio-probe: JSON serialization failed: {e}");
                        return 1;
                    }
                }
            } else {
                println!("path: {}", info.path);
                println!("format: {} ({})", info.format, info.format_long);
                println!("codec: {} ({})", info.codec, info.codec_long);
                println!(
                    "sample_rate: {}",
                    info.sample_rate
                        .map_or_else(|| "unknown".to_owned(), |r| format!("{r} Hz"))
                );
                println!(
                    "channels: {}",
                    info.channels
                        .map_or_else(|| "unknown".to_owned(), |c| c.to_string())
                );
                println!(
                    "bits_per_sample: {}",
                    info.bits_per_sample
                        .map_or_else(|| "unknown".to_owned(), |b| b.to_string())
                );
                if let Some(fmt) = &info.sample_format {
                    println!("sample_format: {fmt}");
                }
                println!(
                    "frames: {}",
                    info.frames
                        .map_or_else(|| "unknown".to_owned(), |f| f.to_string())
                );
                println!(
                    "duration_secs: {}",
                    info.duration_secs
                        .map_or_else(|| "unknown".to_owned(), |d| format!("{d:.6}"))
                );
            }
            0
        }
        Err(e) => {
            eprintln!("audio-probe: {e}");
            1
        }
    }
}

fn sym_sample_format_bits(fmt: SymSampleFormat) -> u32 {
    match fmt {
        SymSampleFormat::U8 | SymSampleFormat::S8 => 8,
        SymSampleFormat::U16 | SymSampleFormat::S16 => 16,
        SymSampleFormat::U24 | SymSampleFormat::S24 => 24,
        SymSampleFormat::U32 | SymSampleFormat::S32 | SymSampleFormat::F32 => 32,
        SymSampleFormat::F64 => 64,
    }
}

fn probe_file(path: &Path) -> DynResult<ProbeInfo> {
    let file = File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let mss = MediaSourceStream::new(Box::new(file), Default::default());

    let mut hint = Hint::new();
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        hint.with_extension(ext);
    }

    let mut format = symphonia::default::get_probe()
        .probe(
            &hint,
            mss,
            FormatOptions::default(),
            MetadataOptions::default(),
        )
        .map_err(|e| format!("failed to probe {}: {e}", path.display()))?;

    let fmt_info = format.format_info();
    let format_short = fmt_info.short_name.to_owned();
    let format_long = fmt_info.long_name.to_owned();
    let track = format
        .default_track(TrackType::Audio)
        .ok_or_else(|| format!("no audio track found in {}", path.display()))?
        .clone();

    let audio_params = track
        .codec_params
        .as_ref()
        .and_then(|p| p.audio())
        .ok_or_else(|| format!("missing audio codec parameters in {}", path.display()))?;

    let (codec, codec_long) =
        match symphonia::default::get_codecs().get_audio_decoder(audio_params.codec) {
            Some(reg) => (
                reg.codec.info.short_name.to_owned(),
                reg.codec.info.long_name.to_owned(),
            ),
            None => (
                audio_params.codec.to_string(),
                audio_params.codec.to_string(),
            ),
        };

    let sample_rate = audio_params.sample_rate;
    let channels = audio_params.channels.as_ref().map(|c| c.count());
    let bits_per_sample = audio_params
        .bits_per_coded_sample
        .or(audio_params.bits_per_sample)
        .or_else(|| audio_params.sample_format.map(sym_sample_format_bits));
    let sample_format = audio_params.sample_format.map(|f| format!("{f:?}"));

    let mut frames = track.num_frames;
    let mut duration_secs = match (track.time_base, track.duration) {
        (Some(tb), Some(dur)) => tb.calc_duration(dur).map(|t| t.as_secs_f64()),
        _ => None,
    };

    // Fallback: if container headers omitted duration/frame count (common on unindexed OGG/MP3),
    // scan packet durations without full PCM synthesis.
    if duration_secs.is_none() || frames.is_none() {
        let mut total_dur: u64 = 0;
        let track_id = track.id;
        while let Ok(Some(pkt)) = format.next_packet() {
            if pkt.track_id == track_id {
                total_dur = total_dur.saturating_add(pkt.dur.get());
            }
        }
        if total_dur > 0 {
            if frames.is_none() {
                frames = Some(total_dur);
            }
            if duration_secs.is_none() {
                duration_secs = track
                    .time_base
                    .and_then(|tb| {
                        tb.calc_duration(symphonia::core::units::Duration::from(total_dur))
                    })
                    .map(|t| t.as_secs_f64())
                    .or_else(|| sample_rate.map(|sr| total_dur as f64 / f64::from(sr)));
            }
        }
    }

    if duration_secs.is_none()
        && let (Some(f), Some(sr)) = (frames, sample_rate)
        && sr > 0
    {
        duration_secs = Some(f as f64 / f64::from(sr));
    }

    Ok(ProbeInfo {
        path: path.display().to_string(),
        format: format_short,
        format_long,
        codec,
        codec_long,
        sample_rate,
        channels,
        bits_per_sample,
        sample_format,
        frames,
        duration_secs,
    })
}

// ============================================================================
// audio-trim
// ============================================================================

fn parse_opt_value(args: &[String], idx: &mut usize, flag: &str) -> DynResult<String> {
    if let Some((_, v)) = args[*idx].split_once('=') {
        return Ok(v.to_owned());
    }
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("option '{flag}' requires a value"))
}

fn parse_non_neg_f64(val: &str, flag: &str) -> DynResult<f64> {
    let parsed: f64 = val
        .parse()
        .map_err(|_| format!("invalid numeric value for {flag}: '{val}'"))?;
    if !parsed.is_finite() || parsed < 0.0 {
        return Err(format!("{flag} must be a finite non-negative number"));
    }
    Ok(parsed)
}

fn run_trim(args: &[String]) -> u8 {
    let mut start_sec: f64 = 0.0;
    let mut end_sec: Option<f64> = None;
    let mut duration_sec: Option<f64> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--help" || arg == "-h" {
            println!(
                "Usage: audio-trim [--start <SEC>] [--end <SEC> | --duration <SEC>] <INPUT.wav> <OUTPUT.wav>"
            );
            return 0;
        }
        if arg == "--version" || arg == "-V" {
            println!("audio-trim (potemkin-audio) 0.1.0");
            return 0;
        }
        if arg == "--start" || arg.starts_with("--start=") || arg == "-s" {
            match parse_opt_value(args, &mut i, "--start")
                .and_then(|v| parse_non_neg_f64(&v, "--start"))
            {
                Ok(v) => start_sec = v,
                Err(e) => {
                    eprintln!("audio-trim: {e}");
                    return 2;
                }
            }
        } else if arg == "--end" || arg.starts_with("--end=") || arg == "-e" {
            match parse_opt_value(args, &mut i, "--end")
                .and_then(|v| parse_non_neg_f64(&v, "--end"))
            {
                Ok(v) => end_sec = Some(v),
                Err(e) => {
                    eprintln!("audio-trim: {e}");
                    return 2;
                }
            }
        } else if arg == "--duration" || arg.starts_with("--duration=") || arg == "-d" {
            match parse_opt_value(args, &mut i, "--duration")
                .and_then(|v| parse_non_neg_f64(&v, "--duration"))
            {
                Ok(v) => duration_sec = Some(v),
                Err(e) => {
                    eprintln!("audio-trim: {e}");
                    return 2;
                }
            }
        } else if arg.starts_with('-') {
            eprintln!("audio-trim: unknown option '{arg}'");
            return 2;
        } else {
            positional.push(arg.clone());
        }
        i += 1;
    }

    if end_sec.is_some() && duration_sec.is_some() {
        eprintln!("audio-trim: --end and --duration cannot be specified together");
        return 2;
    }
    if positional.len() != 2 {
        eprintln!("audio-trim: expected <INPUT.wav> <OUTPUT.wav>");
        return 2;
    }

    let resolved_end = end_sec.or_else(|| duration_sec.map(|d| start_sec + d));
    if let Some(e) = resolved_end
        && e < start_sec
    {
        eprintln!("audio-trim: --end ({e}) must be >= --start ({start_sec})");
        return 2;
    }

    match trim_wav(
        Path::new(&positional[0]),
        Path::new(&positional[1]),
        start_sec,
        resolved_end,
    ) {
        Ok(frames_written) => {
            println!("Wrote {frames_written} frames to {}", positional[1]);
            0
        }
        Err(e) => {
            eprintln!("audio-trim: {e}");
            1
        }
    }
}

fn trim_wav(input: &Path, output: &Path, start_sec: f64, end_sec: Option<f64>) -> DynResult<usize> {
    let mut reader = WavReader::open(input)
        .map_err(|e| format!("failed to open WAV {}: {e}", input.display()))?;
    let spec = reader.spec();
    let channels = usize::from(spec.channels);
    if channels == 0 || spec.sample_rate == 0 {
        return Err("invalid WAV metadata (zero channels or zero sample rate)".to_owned());
    }

    let total_frames = reader.duration() as usize;
    let start_frame =
        ((start_sec * f64::from(spec.sample_rate)).round() as usize).min(total_frames);
    let end_frame = match end_sec {
        Some(e) => ((e * f64::from(spec.sample_rate)).round() as usize).min(total_frames),
        None => total_frames,
    };
    let end_frame = end_frame.max(start_frame);
    let keep_frames = end_frame - start_frame;

    enum TrimSamples {
        Int(Vec<i32>),
        Float(Vec<f32>),
    }

    let samples = match spec.sample_format {
        HoundSampleFormat::Int => {
            let mut kept = Vec::with_capacity(keep_frames * channels);
            let skip = start_frame * channels;
            let take = keep_frames * channels;
            for (idx, sample) in reader.samples::<i32>().enumerate() {
                let s = sample.map_err(|e| format!("WAV read error: {e}"))?;
                if idx >= skip && idx < skip + take {
                    kept.push(s);
                }
            }
            TrimSamples::Int(kept)
        }
        HoundSampleFormat::Float => {
            let mut kept = Vec::with_capacity(keep_frames * channels);
            let skip = start_frame * channels;
            let take = keep_frames * channels;
            for (idx, sample) in reader.samples::<f32>().enumerate() {
                let s = sample.map_err(|e| format!("WAV read error: {e}"))?;
                if idx >= skip && idx < skip + take {
                    kept.push(s);
                }
            }
            TrimSamples::Float(kept)
        }
    };

    ensure_parent_dir(output)?;
    let out_file =
        File::create(output).map_err(|e| format!("failed to create {}: {e}", output.display()))?;
    let mut writer = WavWriter::new(BufWriter::new(out_file), spec)
        .map_err(|e| format!("failed to initialize WAV writer: {e}"))?;

    let written_frames = match samples {
        TrimSamples::Int(buf) => {
            let frames = buf.len() / channels;
            for s in buf {
                writer
                    .write_sample(s)
                    .map_err(|e| format!("WAV write error: {e}"))?;
            }
            frames
        }
        TrimSamples::Float(buf) => {
            let frames = buf.len() / channels;
            for s in buf {
                writer
                    .write_sample(s)
                    .map_err(|e| format!("WAV write error: {e}"))?;
            }
            frames
        }
    };

    writer
        .finalize()
        .map_err(|e| format!("WAV finalize error: {e}"))?;
    Ok(written_frames)
}

// ============================================================================
// audio-resample
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum OutputBitFormat {
    Pcm16,
    Pcm24,
    Pcm32,
    Float32,
}

impl OutputBitFormat {
    fn parse(raw: &str) -> DynResult<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "16" | "s16" | "i16" => Ok(Self::Pcm16),
            "24" | "s24" | "i24" => Ok(Self::Pcm24),
            "32" | "s32" | "i32" => Ok(Self::Pcm32),
            "f32" | "float" | "float32" => Ok(Self::Float32),
            _ => Err(format!(
                "unsupported bit format '{raw}' (expected 16, 24, 32, or f32)"
            )),
        }
    }

    fn from_wav_spec(spec: WavSpec) -> DynResult<Self> {
        match (spec.sample_format, spec.bits_per_sample) {
            (HoundSampleFormat::Float, 32) => Ok(Self::Float32),
            (HoundSampleFormat::Int, 8 | 16) => Ok(Self::Pcm16),
            (HoundSampleFormat::Int, 24) => Ok(Self::Pcm24),
            (HoundSampleFormat::Int, 32) => Ok(Self::Pcm32),
            _ => Err(format!(
                "unsupported WAV spec: {:?} {} bits",
                spec.sample_format, spec.bits_per_sample
            )),
        }
    }

    fn into_wav_spec(self, channels: u16, sample_rate: u32) -> WavSpec {
        match self {
            Self::Pcm16 => WavSpec {
                channels,
                sample_rate,
                bits_per_sample: 16,
                sample_format: HoundSampleFormat::Int,
            },
            Self::Pcm24 => WavSpec {
                channels,
                sample_rate,
                bits_per_sample: 24,
                sample_format: HoundSampleFormat::Int,
            },
            Self::Pcm32 => WavSpec {
                channels,
                sample_rate,
                bits_per_sample: 32,
                sample_format: HoundSampleFormat::Int,
            },
            Self::Float32 => WavSpec {
                channels,
                sample_rate,
                bits_per_sample: 32,
                sample_format: HoundSampleFormat::Float,
            },
        }
    }
}

fn run_resample(args: &[String]) -> u8 {
    let mut target_rate: Option<u32> = None;
    let mut bits: Option<OutputBitFormat> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--help" || arg == "-h" {
            println!(
                "Usage: audio-resample --rate <HZ> [--bits <16|24|32|f32>] <INPUT.wav> <OUTPUT.wav>"
            );
            return 0;
        }
        if arg == "--version" || arg == "-V" {
            println!("audio-resample (potemkin-audio) 0.1.0");
            return 0;
        }
        if arg == "--rate" || arg.starts_with("--rate=") || arg == "-r" {
            match parse_opt_value(args, &mut i, "--rate").and_then(|v| parse_sample_rate(&v)) {
                Ok(r) => target_rate = Some(r),
                Err(e) => {
                    eprintln!("audio-resample: {e}");
                    return 2;
                }
            }
        } else if arg == "--bits" || arg.starts_with("--bits=") || arg == "-b" {
            match parse_opt_value(args, &mut i, "--bits").and_then(|v| OutputBitFormat::parse(&v)) {
                Ok(b) => bits = Some(b),
                Err(e) => {
                    eprintln!("audio-resample: {e}");
                    return 2;
                }
            }
        } else if arg.starts_with('-') {
            eprintln!("audio-resample: unknown option '{arg}'");
            return 2;
        } else {
            positional.push(arg.clone());
        }
        i += 1;
    }

    let Some(out_rate) = target_rate else {
        eprintln!("audio-resample: missing required --rate <HZ>");
        return 2;
    };
    if positional.len() != 2 {
        eprintln!("audio-resample: expected <INPUT.wav> <OUTPUT.wav>");
        return 2;
    }

    match resample_wav(
        Path::new(&positional[0]),
        Path::new(&positional[1]),
        out_rate,
        bits,
    ) {
        Ok((in_frames, out_frames)) => {
            println!(
                "Resampled {in_frames} frames -> {out_frames} frames at {out_rate} Hz ({})",
                positional[1]
            );
            0
        }
        Err(e) => {
            eprintln!("audio-resample: {e}");
            1
        }
    }
}

fn parse_sample_rate(raw: &str) -> DynResult<u32> {
    let r: u32 = raw
        .parse()
        .map_err(|_| format!("invalid sample rate '{raw}'"))?;
    if r == 0 || r > 768_000 {
        return Err(format!(
            "sample rate {r} out of valid range (1..=768000 Hz)"
        ));
    }
    Ok(r)
}

fn read_wav_f64(input: &Path) -> DynResult<(WavSpec, Vec<f64>)> {
    let mut reader = WavReader::open(input)
        .map_err(|e| format!("failed to open WAV {}: {e}", input.display()))?;
    let spec = reader.spec();
    if spec.channels == 0 || spec.sample_rate == 0 {
        return Err("invalid WAV metadata (zero channels or zero sample rate)".to_owned());
    }

    let samples = match spec.sample_format {
        HoundSampleFormat::Int => {
            let bits = spec.bits_per_sample;
            if bits == 0 || bits > 32 {
                return Err(format!("unsupported integer WAV bit depth: {bits}"));
            }
            let scale = (1_u64 << (bits - 1)) as f64;
            let mut out = Vec::with_capacity(reader.len() as usize);
            for sample in reader.samples::<i32>() {
                let s = sample.map_err(|e| format!("WAV read error: {e}"))?;
                out.push((f64::from(s) / scale).clamp(-1.0, 1.0));
            }
            out
        }
        HoundSampleFormat::Float => {
            let mut out = Vec::with_capacity(reader.len() as usize);
            for sample in reader.samples::<f32>() {
                let s = sample.map_err(|e| format!("WAV read error: {e}"))?;
                out.push(f64::from(s));
            }
            out
        }
    };

    Ok((spec, samples))
}

fn write_wav_f64(output: &Path, spec: WavSpec, samples: &[f64]) -> DynResult<usize> {
    let channels = usize::from(spec.channels);
    if channels == 0 {
        return Err("output channel count cannot be zero".to_owned());
    }
    ensure_parent_dir(output)?;
    let out_file =
        File::create(output).map_err(|e| format!("failed to create {}: {e}", output.display()))?;
    let mut writer = WavWriter::new(BufWriter::new(out_file), spec)
        .map_err(|e| format!("failed to initialize WAV writer: {e}"))?;

    match spec.sample_format {
        HoundSampleFormat::Int => {
            let bits = spec.bits_per_sample;
            let min_val = -(1_i64 << (bits - 1));
            let max_val = (1_i64 << (bits - 1)) - 1;
            let scale = (1_u64 << (bits - 1)) as f64;
            for &v in samples {
                let clamped = if v.is_finite() {
                    v.clamp(-1.0, 1.0)
                } else {
                    0.0
                };
                let scaled = (clamped * scale).round() as i64;
                let quantized = scaled.clamp(min_val, max_val) as i32;
                writer
                    .write_sample(quantized)
                    .map_err(|e| format!("WAV write error: {e}"))?;
            }
        }
        HoundSampleFormat::Float => {
            for &v in samples {
                let clean = if v.is_finite() { v as f32 } else { 0.0 };
                writer
                    .write_sample(clean)
                    .map_err(|e| format!("WAV write error: {e}"))?;
            }
        }
    }

    writer
        .finalize()
        .map_err(|e| format!("WAV finalize error: {e}"))?;
    Ok(samples.len() / channels)
}

fn resample_interleaved_f64(
    interleaved: &[f64],
    channels: usize,
    in_rate: u32,
    out_rate: u32,
) -> DynResult<Vec<f64>> {
    if channels == 0 {
        return Err("channel count must be > 0".to_owned());
    }
    if in_rate == 0 || out_rate == 0 {
        return Err("sample rates must be > 0".to_owned());
    }
    let in_frames = interleaved.len() / channels;
    if in_frames == 0 || in_rate == out_rate {
        return Ok(interleaved.to_vec());
    }

    let ratio = f64::from(out_rate) / f64::from(in_rate);
    let params = SincInterpolationParameters {
        sinc_len: 128,
        f_cutoff: None,
        interpolation: SincInterpolationType::Cubic,
        oversampling_factor: 128,
        window: WindowFunction::BlackmanHarris2,
    };

    let chunk_size = 1024;
    let mut resampler =
        Async::<f64>::new_sinc(ratio, 1.1, &params, chunk_size, channels, FixedAsync::Input)
            .map_err(|e| format!("resampler initialization failed: {e}"))?;

    let input_buf = InterleavedOwned::new_from(
        interleaved[..in_frames * channels].to_vec(),
        channels,
        in_frames,
    )
    .map_err(|e| format!("failed to prepare resampler input buffer: {e:?}"))?;

    let output_buf = resampler
        .process_all(&input_buf, in_frames, None)
        .map_err(|e| format!("resampling failed: {e}"))?;

    Ok(output_buf.take_data())
}

fn resample_wav(
    input: &Path,
    output: &Path,
    out_rate: u32,
    bits_override: Option<OutputBitFormat>,
) -> DynResult<(usize, usize)> {
    let (in_spec, samples) = read_wav_f64(input)?;
    let channels = usize::from(in_spec.channels);
    let in_frames = samples.len() / channels;
    let out_fmt = match bits_override {
        Some(b) => b,
        None => OutputBitFormat::from_wav_spec(in_spec)?,
    };
    let resampled = resample_interleaved_f64(&samples, channels, in_spec.sample_rate, out_rate)?;
    let out_spec = out_fmt.into_wav_spec(in_spec.channels, out_rate);
    let out_frames = write_wav_f64(output, out_spec, &resampled)?;
    Ok((in_frames, out_frames))
}

// ============================================================================
// audio-convert
// ============================================================================

fn run_convert(args: &[String]) -> u8 {
    let mut target_rate: Option<u32> = None;
    let mut bits = OutputBitFormat::Pcm16;
    let mut target_channels: Option<usize> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--help" || arg == "-h" {
            println!(
                "Usage: audio-convert [--rate <HZ>] [--bits <16|24|32|f32>] [--channels <N>] <INPUT> <OUTPUT.wav>"
            );
            return 0;
        }
        if arg == "--version" || arg == "-V" {
            println!("audio-convert (potemkin-audio) 0.1.0");
            return 0;
        }
        if arg == "--rate" || arg.starts_with("--rate=") || arg == "-r" {
            match parse_opt_value(args, &mut i, "--rate").and_then(|v| parse_sample_rate(&v)) {
                Ok(r) => target_rate = Some(r),
                Err(e) => {
                    eprintln!("audio-convert: {e}");
                    return 2;
                }
            }
        } else if arg == "--bits" || arg.starts_with("--bits=") || arg == "-b" {
            match parse_opt_value(args, &mut i, "--bits").and_then(|v| OutputBitFormat::parse(&v)) {
                Ok(b) => bits = b,
                Err(e) => {
                    eprintln!("audio-convert: {e}");
                    return 2;
                }
            }
        } else if arg == "--channels" || arg.starts_with("--channels=") || arg == "-c" {
            match parse_opt_value(args, &mut i, "--channels").and_then(|v| {
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("invalid channel count '{v}'"))?;
                if n == 0 || n > 16 {
                    return Err(format!("channel count {n} out of supported range (1..=16)"));
                }
                Ok(n)
            }) {
                Ok(c) => target_channels = Some(c),
                Err(e) => {
                    eprintln!("audio-convert: {e}");
                    return 2;
                }
            }
        } else if arg.starts_with('-') {
            eprintln!("audio-convert: unknown option '{arg}'");
            return 2;
        } else {
            positional.push(arg.clone());
        }
        i += 1;
    }

    if positional.len() != 2 {
        eprintln!("audio-convert: expected <INPUT> <OUTPUT.wav>");
        return 2;
    }

    match convert_to_wav(
        Path::new(&positional[0]),
        Path::new(&positional[1]),
        target_rate,
        bits,
        target_channels,
    ) {
        Ok((out_frames, out_rate, out_ch)) => {
            println!(
                "Converted {} -> {} ({out_frames} frames, {out_rate} Hz, {out_ch} ch)",
                positional[0], positional[1]
            );
            0
        }
        Err(e) => {
            eprintln!("audio-convert: {e}");
            1
        }
    }
}

fn decode_with_symphonia(input: &Path) -> DynResult<(u32, usize, Vec<f64>)> {
    let file = File::open(input).map_err(|e| format!("failed to open {}: {e}", input.display()))?;
    let mss = MediaSourceStream::new(Box::new(file), Default::default());

    let mut hint = Hint::new();
    if let Some(ext) = input.extension().and_then(|e| e.to_str()) {
        hint.with_extension(ext);
    }

    let mut format = symphonia::default::get_probe()
        .probe(
            &hint,
            mss,
            FormatOptions::default(),
            MetadataOptions::default(),
        )
        .map_err(|e| format!("failed to probe {}: {e}", input.display()))?;

    let track = format
        .default_track(TrackType::Audio)
        .ok_or_else(|| format!("no audio track found in {}", input.display()))?
        .clone();

    let audio_params = track
        .codec_params
        .as_ref()
        .and_then(|p| p.audio())
        .ok_or_else(|| format!("missing audio codec parameters in {}", input.display()))?;

    let mut decoder = symphonia::default::get_codecs()
        .make_audio_decoder(audio_params, &AudioDecoderOptions::default())
        .map_err(|e| format!("unsupported audio codec in {}: {e}", input.display()))?;

    let track_id = track.id;
    let mut sample_rate = audio_params.sample_rate;
    let mut channels = audio_params.channels.as_ref().map(|c| c.count());
    let mut pcm_f64: Vec<f64> = Vec::new();
    let mut scratch: Vec<f64> = Vec::new();

    loop {
        let packet = match format.next_packet() {
            Ok(Some(packet)) => packet,
            Ok(None) => break,
            Err(SymError::ResetRequired) => {
                decoder.reset();
                continue;
            }
            Err(e) => return Err(format!("demux error in {}: {e}", input.display())),
        };

        if packet.track_id != track_id {
            continue;
        }

        match decoder.decode(&packet) {
            Ok(audio_buf) => {
                let spec = audio_buf.spec();
                if sample_rate.is_none() {
                    sample_rate = Some(spec.rate());
                }
                if channels.is_none() {
                    channels = Some(spec.channels().count());
                }
                let needed = audio_buf.samples_interleaved();
                if needed > 0 {
                    scratch.resize(needed, f64::MID);
                    audio_buf.copy_to_slice_interleaved(&mut scratch);
                    pcm_f64.extend_from_slice(&scratch);
                }
            }
            Err(SymError::IoError(_)) | Err(SymError::DecodeError(_)) => continue,
            Err(e) => return Err(format!("decode error in {}: {e}", input.display())),
        }
    }

    let final_rate = sample_rate
        .ok_or_else(|| format!("could not determine sample rate of {}", input.display()))?;
    let final_channels = channels
        .ok_or_else(|| format!("could not determine channel count of {}", input.display()))?;
    if final_channels == 0 || final_rate == 0 {
        return Err(format!(
            "invalid decoded audio parameters for {}",
            input.display()
        ));
    }

    Ok((final_rate, final_channels, pcm_f64))
}

fn remix_channels(samples: &[f64], src_ch: usize, dst_ch: usize) -> Vec<f64> {
    if src_ch == dst_ch {
        return samples.to_vec();
    }
    let frames = samples.len() / src_ch;
    let mut out = Vec::with_capacity(frames * dst_ch);
    for frame in 0..frames {
        let base = frame * src_ch;
        if dst_ch == 1 {
            let sum: f64 = samples[base..base + src_ch].iter().sum();
            out.push((sum / src_ch as f64).clamp(-1.0, 1.0));
        } else if src_ch == 1 {
            let mono = samples[base];
            for _ in 0..dst_ch {
                out.push(mono);
            }
        } else {
            for c in 0..dst_ch {
                out.push(samples[base + (c % src_ch)]);
            }
        }
    }
    out
}

fn convert_to_wav(
    input: &Path,
    output: &Path,
    target_rate: Option<u32>,
    bits: OutputBitFormat,
    target_channels: Option<usize>,
) -> DynResult<(usize, u32, u16)> {
    let (src_rate, src_ch, decoded) = decode_with_symphonia(input)?;

    let (ch, ch_samples) = match target_channels {
        Some(dst_ch) if dst_ch != src_ch => (dst_ch, remix_channels(&decoded, src_ch, dst_ch)),
        _ => (src_ch, decoded),
    };

    let out_rate = target_rate.unwrap_or(src_rate);
    let final_samples = if out_rate != src_rate {
        resample_interleaved_f64(&ch_samples, ch, src_rate, out_rate)?
    } else {
        ch_samples
    };

    let ch_u16 = u16::try_from(ch).map_err(|_| format!("too many channels: {ch}"))?;
    let out_spec = bits.into_wav_spec(ch_u16, out_rate);
    let out_frames = write_wav_f64(output, out_spec, &final_samples)?;
    Ok((out_frames, out_rate, ch_u16))
}

fn ensure_parent_dir(path: &Path) -> DynResult<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::TAU;

    fn write_test_sine_wav(
        path: &Path,
        rate: u32,
        channels: u16,
        secs: f64,
        freq: f64,
    ) -> DynResult<()> {
        let spec = WavSpec {
            channels,
            sample_rate: rate,
            bits_per_sample: 16,
            sample_format: HoundSampleFormat::Int,
        };
        let mut writer =
            WavWriter::create(path, spec).map_err(|e| format!("create test wav: {e}"))?;
        let total_frames = (f64::from(rate) * secs).round() as usize;
        for n in 0..total_frames {
            let t = n as f64 / f64::from(rate);
            let s = (TAU * freq * t).sin() * 0.5;
            let i16_val = (s * f64::from(i16::MAX)).round() as i16;
            for _ in 0..channels {
                writer
                    .write_sample(i16_val)
                    .map_err(|e| format!("write sample: {e}"))?;
            }
        }
        writer.finalize().map_err(|e| format!("finalize: {e}"))?;
        Ok(())
    }

    #[test]
    fn probe_trim_resample_convert_roundtrip() -> DynResult<()> {
        let base = env::temp_dir().join(format!("potemkin_audio_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).map_err(|e| e.to_string())?;

        let src = base.join("tone.wav");
        write_test_sine_wav(&src, 44100, 2, 1.0, 440.0)?;

        let probed = probe_file(&src)?;
        assert_eq!(probed.format, "wave");
        assert_eq!(probed.sample_rate, Some(44100));
        assert_eq!(probed.channels, Some(2));
        assert_eq!(probed.bits_per_sample, Some(16));
        assert_eq!(probed.frames, Some(44100));
        let dur = probed.duration_secs.ok_or("missing duration")?;
        assert!((dur - 1.0).abs() < 1e-3);

        // Verify JSON serialization of ProbeInfo
        let json_str = serde_json::to_string_pretty(&probed).map_err(|e| e.to_string())?;
        assert!(json_str.contains("\"sample_rate\": 44100"));

        let trimmed = base.join("trimmed.wav");
        let kept = trim_wav(&src, &trimmed, 0.25, Some(0.75))?;
        assert_eq!(kept, 22050);

        let resampled = base.join("resampled.wav");
        let (in_f, out_f) = resample_wav(&trimmed, &resampled, 48000, None)?;
        assert_eq!(in_f, 22050);
        assert!((out_f as isize - 24000).abs() <= 1);
        let probed_res = probe_file(&resampled)?;
        assert_eq!(probed_res.sample_rate, Some(48000));
        assert_eq!(probed_res.channels, Some(2));

        let converted = base.join("converted.wav");
        let (conv_f, conv_r, conv_c) = convert_to_wav(
            &resampled,
            &converted,
            Some(16000),
            OutputBitFormat::Pcm16,
            Some(1),
        )?;
        assert_eq!(conv_r, 16000);
        assert_eq!(conv_c, 1);
        assert!((conv_f as isize - 8000).abs() <= 2);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn applet_name_strips_paths() {
        assert_eq!(applet_name("/usr/bin/audio-probe"), "audio-probe");
        assert_eq!(applet_name("C:\\bin\\audio-trim"), "audio-trim");
        assert_eq!(applet_name("audio-tools"), "audio-tools");
    }
}
