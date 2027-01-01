#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CACHE_DIR="${POTEMKIN_PACKS_CACHE:-${PACKS_DIR}/cache}"
TARGET_DIR="${CACHE_DIR}/build/audio"
DIST_DIR="${CACHE_DIR}/dist/audio"
TARGET="wasm32-wasip1"

mkdir -p "${TARGET_DIR}" "${DIST_DIR}"

echo "[audio] Building potemkin-audio (symphonia 0.6.1, hound 3.5.1, rubato 5.2.0) for ${TARGET}..."
cargo build \
  --manifest-path "${SCRIPT_DIR}/Cargo.toml" \
  --target "${TARGET}" \
  --target-dir "${TARGET_DIR}" \
  --release

WASM_SRC="${TARGET_DIR}/${TARGET}/release/audio.wasm"
WASM_DST="${DIST_DIR}/audio.wasm"
cp "${WASM_SRC}" "${WASM_DST}"

STRIP_BIN="${WASM_TOOLS_BIN:-}"
if [[ -z "${STRIP_BIN}" ]]; then
  for candidate in "${CACHE_DIR}"/toolchain/wasm-tools-*/wasm-tools; do
    if [[ -x "${candidate}" ]]; then
      STRIP_BIN="${candidate}"
      break
    fi
  done
fi

if [[ -n "${STRIP_BIN}" ]] && [[ -x "${STRIP_BIN}" ]]; then
  "${STRIP_BIN}" strip -o "${WASM_DST}.stripped" "${WASM_DST}" && mv "${WASM_DST}.stripped" "${WASM_DST}"
fi

if command -v sha256sum >/dev/null 2>&1; then
  SHA256="$(sha256sum "${WASM_DST}" | awk '{print $1}')"
else
  SHA256="$(shasum -a 256 "${WASM_DST}" | awk '{print $1}')"
fi

cat > "${DIST_DIR}/manifest.json" <<EOF
{
  "id": "audio",
  "version": "0.1.0",
  "license": "MIT OR Apache-2.0",
  "binaries": [
    {
      "id": "audio",
      "rel_path": "audio.wasm",
      "sha256": "${SHA256}",
      "target": "wasip1",
      "symlinks": [
        "audio-tools",
        "audio-probe",
        "audio-trim",
        "audio-resample",
        "audio-convert"
      ]
    }
  ],
  "overlays": []
}
EOF

echo "[audio] Built ${WASM_DST} ($(wc -c < "${WASM_DST}") bytes, sha256=${SHA256})"
