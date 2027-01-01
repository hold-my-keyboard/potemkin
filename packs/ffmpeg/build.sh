#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CACHE_DIR="${POTEMKIN_PACKS_CACHE:-${PACKS_DIR}/cache}"
SRC_DIR="${CACHE_DIR}/src"
BUILD_ROOT="${CACHE_DIR}/build/ffmpeg"
DIST_DIR="${CACHE_DIR}/dist/ffmpeg"

FFMPEG_VERSION="7.1.1"
FFMPEG_TARBALL="ffmpeg-${FFMPEG_VERSION}.tar.xz"
FFMPEG_URL="https://ffmpeg.org/releases/${FFMPEG_TARBALL}"
FFMPEG_SHA256="733984395e0dbbe5c046abda2dc49a5544e7e0e1e2366bba849222ae9e3a03b1"

DRY_RUN=0
VERIFY_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --dry-run) DRY_RUN=1 ;;
    --verify-only) VERIFY_ONLY=1 ;;
    -h|--help)
      cat <<'EOF'
Usage: build.sh [--dry-run] [--verify-only]

Opt-in reproducible source build recipe for trimmed FFmpeg 7.1.1 targeting
wasm32-wasip1 via wasi-sdk-35.0.

Options:
  --verify-only  Download/verify pinned FFmpeg 7.1.1 source SHA-256 without building.
  --dry-run      Print resolved toolchain & configure flags without compiling.

Environment overrides:
  WASI_SDK_PATH         Existing wasi-sdk-35.0 installation directory.
  WASM_TOOLS_BIN        Existing wasm-tools executable path.
  POTEMKIN_PACKS_CACHE  Override packs/cache directory.
  FFMPEG_BUILD_JOBS     Parallel make jobs (default: host CPU count).
EOF
      exit 0
      ;;
    *)
      echo "Unknown argument: ${arg}" >&2
      exit 1
      ;;
  esac
done

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "${file}" | awk '{print $1}'
  else
    echo "ERROR: neither sha256sum nor shasum found" >&2
    exit 1
  fi
}

fetch_and_verify() {
  local url="$1"
  local dest="$2"
  local expected_sha="$3"
  if [[ ! -f "${dest}" ]] || [[ "$(sha256_file "${dest}")" != "${expected_sha}" ]]; then
    echo "[ffmpeg] Downloading $(basename "${dest}")..."
    curl -fsSL --retry 3 -o "${dest}.tmp" "${url}"
    mv "${dest}.tmp" "${dest}"
  fi
  local actual
  actual="$(sha256_file "${dest}")"
  if [[ "${actual}" != "${expected_sha}" ]]; then
    echo "ERROR: SHA-256 mismatch for ${dest}" >&2
    echo "  expected: ${expected_sha}" >&2
    echo "  actual:   ${actual}" >&2
    exit 1
  fi
}

detect_cpus() {
  if command -v nproc >/dev/null 2>&1; then
    nproc
  elif command -v sysctl >/dev/null 2>&1; then
    sysctl -n hw.ncpu
  else
    echo 4
  fi
}

JOBS="${FFMPEG_BUILD_JOBS:-$(detect_cpus)}"

if [[ -z "${WASI_SDK_PATH:-}" ]] || [[ -z "${WASM_TOOLS_BIN:-}" ]]; then
  eval "$("${PACKS_DIR}/scripts/fetch-toolchain.sh" --print-env)"
fi

WASI_SYSROOT="${WASI_SDK_PATH}/share/wasi-sysroot"
WASI_CC="${WASI_SDK_PATH}/bin/clang"
WASI_CXX="${WASI_SDK_PATH}/bin/clang++"
WASI_AR="${WASI_SDK_PATH}/bin/llvm-ar"
WASI_RANLIB="${WASI_SDK_PATH}/bin/llvm-ranlib"
WASI_NM="${WASI_SDK_PATH}/bin/llvm-nm"

CONFIGURE_FLAGS=(
  --prefix="${BUILD_ROOT}/install"
  --enable-cross-compile
  --target-os=none
  --arch=wasm32
  --cpu=generic
  --cc="${WASI_CC}"
  --cxx="${WASI_CXX}"
  --ld="${WASI_CC}"
  --ar="${WASI_AR}"
  --ranlib="${WASI_RANLIB}"
  --nm="${WASI_NM}"
  --strip=true
  --extra-cflags="--target=wasm32-wasip1 --sysroot=${WASI_SYSROOT} -O2 -D_WASI_EMULATED_SIGNAL -D_WASI_EMULATED_PROCESS_CLOCKS -D_WASI_EMULATED_MMAN -D_WASI_EMULATED_GETPID"
  --extra-ldflags="--target=wasm32-wasip1 --sysroot=${WASI_SYSROOT} -lwasi-emulated-signal -lwasi-emulated-process-clocks -lwasi-emulated-mman -lwasi-emulated-getpid"
  --disable-asm
  --disable-pthreads
  --disable-network
  --disable-autodetect
  --enable-small
  --disable-debug
  --disable-doc
  --disable-shared
  --enable-static
  --disable-hwaccels
  --disable-devices
  --disable-programs
  --enable-ffmpeg
  --enable-ffprobe
  --disable-everything
  --enable-protocol=file,pipe
  --enable-demuxer=wav,flac,ogg,mp3,aac,aiff,matroska,mov,mpegts,image2,image2pipe,gif,rawvideo,pcm_s16le,pcm_s24le,pcm_s32le,pcm_f32le
  --enable-muxer=wav,flac,ogg,mp3,adts,aiff,matroska,webm,mp4,mov,mpegts,image2,image2pipe,gif,rawvideo,null,pcm_s16le,pcm_s24le,pcm_s32le,pcm_f32le
  --enable-decoder=pcm_s16le,pcm_s16be,pcm_s24le,pcm_s24be,pcm_s32le,pcm_s32be,pcm_f32le,pcm_f64le,pcm_u8,flac,vorbis,opus,mp3,mp2,aac,alac,png,mjpeg,webp,gif,bmp,rawvideo
  --enable-encoder=pcm_s16le,pcm_s24le,pcm_s32le,pcm_f32le,pcm_u8,flac,vorbis,opus,aac,alac,png,mjpeg,gif,bmp,rawvideo
  --enable-parser=aac,flac,mpegaudio,opus,vorbis,mjpeg,png,webp,gif
  --enable-filter=aresample,aformat,anull,atrim,asetpts,volume,loudnorm,scale,crop,fps,format,null,trim,setpts
  --enable-bsf=aac_adtstoasc,extract_extradata
)

if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[ffmpeg] Dry-run configuration:"
  echo "  WASI_SDK_PATH=${WASI_SDK_PATH}"
  echo "  WASM_TOOLS_BIN=${WASM_TOOLS_BIN}"
  echo "  FFMPEG_TARBALL=${FFMPEG_TARBALL} (sha256=${FFMPEG_SHA256})"
  printf '  %s\n' "${CONFIGURE_FLAGS[@]}"
  exit 0
fi

mkdir -p "${SRC_DIR}" "${BUILD_ROOT}" "${DIST_DIR}"

echo "[ffmpeg] Fetching & verifying FFmpeg ${FFMPEG_VERSION}..."
fetch_and_verify "${FFMPEG_URL}" "${SRC_DIR}/${FFMPEG_TARBALL}" "${FFMPEG_SHA256}"
echo "[ffmpeg] Verified ${FFMPEG_TARBALL} (sha256=${FFMPEG_SHA256})"

if [[ "${VERIFY_ONLY}" -eq 1 ]]; then
  exit 0
fi

FFMPEG_SRC="${SRC_DIR}/ffmpeg-${FFMPEG_VERSION}"
if [[ ! -f "${FFMPEG_SRC}/configure" ]]; then
  echo "[ffmpeg] Extracting ${FFMPEG_TARBALL}..."
  rm -rf "${FFMPEG_SRC}"
  tar -xJf "${SRC_DIR}/${FFMPEG_TARBALL}" -C "${SRC_DIR}"
fi

WASM_BUILD="${BUILD_ROOT}/wasi"
rm -rf "${WASM_BUILD}"
mkdir -p "${WASM_BUILD}"

echo "[ffmpeg] Configuring trimmed FFmpeg ${FFMPEG_VERSION} for wasm32-wasip1..."
(
  cd "${WASM_BUILD}"
  "${FFMPEG_SRC}/configure" "${CONFIGURE_FLAGS[@]}"
  echo "[ffmpeg] Compiling ffmpeg & ffprobe (-j${JOBS})..."
  make -j"${JOBS}" ffmpeg ffprobe
)

FFMPEG_DST="${DIST_DIR}/ffmpeg.wasm"
FFPROBE_DST="${DIST_DIR}/ffprobe.wasm"
cp "${WASM_BUILD}/ffmpeg" "${FFMPEG_DST}"
cp "${WASM_BUILD}/ffprobe" "${FFPROBE_DST}"

if [[ -n "${WASM_TOOLS_BIN:-}" ]] && [[ -x "${WASM_TOOLS_BIN}" ]]; then
  "${WASM_TOOLS_BIN}" strip -o "${FFMPEG_DST}.stripped" "${FFMPEG_DST}" && mv "${FFMPEG_DST}.stripped" "${FFMPEG_DST}"
  "${WASM_TOOLS_BIN}" strip -o "${FFPROBE_DST}.stripped" "${FFPROBE_DST}" && mv "${FFPROBE_DST}.stripped" "${FFPROBE_DST}"
fi

SHA_FFMPEG="$(sha256_file "${FFMPEG_DST}")"
SHA_FFPROBE="$(sha256_file "${FFPROBE_DST}")"

cat > "${DIST_DIR}/manifest.json" <<EOF
{
  "id": "ffmpeg",
  "version": "${FFMPEG_VERSION}",
  "license": "LGPL-2.1-or-later",
  "binaries": [
    {
      "id": "ffmpeg",
      "rel_path": "ffmpeg.wasm",
      "sha256": "${SHA_FFMPEG}",
      "target": "wasip1",
      "symlinks": ["ffmpeg"]
    },
    {
      "id": "ffprobe",
      "rel_path": "ffprobe.wasm",
      "sha256": "${SHA_FFPROBE}",
      "target": "wasip1",
      "symlinks": ["ffprobe"]
    }
  ],
  "overlays": []
}
EOF

echo "[ffmpeg] Built ${FFMPEG_DST} ($(wc -c < "${FFMPEG_DST}") bytes, sha256=${SHA_FFMPEG})"
echo "[ffmpeg] Built ${FFPROBE_DST} ($(wc -c < "${FFPROBE_DST}") bytes, sha256=${SHA_FFPROBE})"
