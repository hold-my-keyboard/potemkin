# Potemkin Audio CLI Pack (`packs/audio/`)

Pure-Rust WASI (`wasm32-wasip1`) multi-call audio CLI crate (`potemkin-audio`) built on `symphonia 0.6.1`, `hound 3.5.1`, and `rubato 5.2.0` with zero host audio hardware backends.

## Commands

Invocable either directly via `argv[0]` symlink or as `audio-tools <subcommand>`:

- `audio-probe [--json] <INPUT>` — Probe container format, codec, sample rate, channel count, bit depth, frame count, and duration (WAV, FLAC, OGG/Vorbis, MP3, AAC, AIFF, CAF, MKV, MP4/M4A).
- `audio-trim [--start <SEC>] [--end <SEC> | --duration <SEC>] <INPUT.wav> <OUTPUT.wav>` — Trim WAV audio cleanly while preserving sample rate, channels, and bit depth.
- `audio-resample --rate <HZ> [--bits <16|24|32|f32>] <INPUT.wav> <OUTPUT.wav>` — Sinc-interpolated resampling via `rubato` + `hound`.
- `audio-convert [--rate <HZ>] [--bits <16|24|32|f32>] [--channels <N>] <INPUT> <OUTPUT.wav>` — Decode WAV/FLAC/OGG/MP3 via `symphonia`, optionally remix/resample, and write normalized WAV/PCM via `hound`.

## Build

```bash
./packs/audio/build.sh
```

Outputs under `packs/cache/dist/audio/` (gitignored):
- `audio.wasm`
- `manifest.json` (`PackManifest` `id: "audio"`, `target: "wasip1"`, SHA-256 verified)
