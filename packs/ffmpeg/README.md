# Potemkin Optional FFmpeg WASI Pack (`packs/ffmpeg/`)

Opt-in reproducible source build recipe for a trimmed **FFmpeg `7.1.1`** build targeting `wasm32-wasip1` via `wasi-sdk-35.0`.

## Design & Gating

- **Opt-in only (zero base embedder overhead):** FFmpeg is *not* built or bundled by default, and base `potemkin` embedders pay zero binary-size or compile-time overhead unless they enable the `ffmpeg` feature flag and explicitly load `packs/cache/dist/ffmpeg/manifest.json` via `PackLoader`.
- **When to use `packs/audio/` vs `packs/ffmpeg/`:**
  - Use **`packs/audio/`** (`audio.wasm`, ~1.4 MiB, pure Rust) for lightweight WAV/FLAC/OGG/MP3 probing, trimming, resampling, and PCM normalization.
  - Use **`packs/ffmpeg/`** only when full FFmpeg container remuxing, transcoding, audio/image filtering, or `ffprobe` inspection inside the Wasm sandbox is required.
- **LGPL/GPL boundary:** The recipe configures FFmpeg with LGPL-compatible built-in codecs/containers (no `--enable-gpl` / `--enable-nonfree` external libraries).

## Reproducible Build

```bash
# Verify pinned FFmpeg 7.1.1 source checksum only:
./packs/ffmpeg/build.sh --verify-only

# Inspect resolved wasi-sdk-35.0 & trimmed configure flags:
./packs/ffmpeg/build.sh --dry-run

# Full source build (outputs to gitignored packs/cache/dist/ffmpeg/):
./packs/ffmpeg/build.sh
```

## Pinned Inputs & Trimmed Configuration

- **Source:** `ffmpeg-7.1.1.tar.xz` (`sha256: 733984395e0dbbe5c046abda2dc49a5544e7e0e1e2366bba849222ae9e3a03b1`)
- **Toolchain:** `wasi-sdk-35.0` + `wasm-tools v1.264.0` (fetched/verified by `packs/scripts/fetch-toolchain.sh`)
- **Core WASI flags:** `--disable-asm --disable-pthreads --disable-network --disable-autodetect --enable-small --disable-hwaccels --disable-devices`
- **Enabled surface:** `ffmpeg` + `ffprobe` with `file`/`pipe` protocols and trimmed audio/image/container codecs (`pcm_*`, `wav`, `flac`, `vorbis`, `opus`, `mp3`, `aac`, `alac`, `png`, `mjpeg`, `webp`, `gif`, `bmp`, `matroska`, `webm`, `mp4`, `mov`, `mpegts`) plus core filters (`aresample`, `aformat`, `volume`, `loudnorm`, `scale`, `crop`, `fps`).
- **Emitted `PackManifest` (`packs/cache/dist/ffmpeg/manifest.json`):** `id: "ffmpeg"`, `version: "7.1.1"`, `target: "wasip1"`, binaries `ffmpeg.wasm` (`["ffmpeg"]`) and `ffprobe.wasm` (`["ffprobe"]`), verified via real SHA-256 digests.
