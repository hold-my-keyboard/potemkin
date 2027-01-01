#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CACHE_DIR="${POTEMKIN_PACKS_CACHE:-${PACKS_DIR}/cache}"
TARGET_DIR="${CACHE_DIR}/build/archive"
DIST_DIR="${CACHE_DIR}/dist/archive"
TARGET="wasm32-wasip1"

mkdir -p "${TARGET_DIR}" "${DIST_DIR}"

echo "[archive] Building potemkin-archive for ${TARGET}..."
cargo build \
  --manifest-path "${SCRIPT_DIR}/Cargo.toml" \
  --target "${TARGET}" \
  --target-dir "${TARGET_DIR}" \
  --release

WASM_SRC="${TARGET_DIR}/${TARGET}/release/archive.wasm"
WASM_DST="${DIST_DIR}/archive.wasm"
cp "${WASM_SRC}" "${WASM_DST}"

if [[ -n "${WASM_TOOLS_BIN:-}" ]] && [[ -x "${WASM_TOOLS_BIN}" ]]; then
  "${WASM_TOOLS_BIN}" strip -o "${WASM_DST}.stripped" "${WASM_DST}" && mv "${WASM_DST}.stripped" "${WASM_DST}"
fi

if command -v sha256sum >/dev/null 2>&1; then
  SHA256="$(sha256sum "${WASM_DST}" | awk '{print $1}')"
else
  SHA256="$(shasum -a 256 "${WASM_DST}" | awk '{print $1}')"
fi

cat > "${DIST_DIR}/manifest.json" <<EOF
{
  "id": "archive",
  "version": "0.1.0",
  "license": "MIT OR Apache-2.0",
  "binaries": [
    {
      "id": "archive",
      "rel_path": "archive.wasm",
      "sha256": "${SHA256}",
      "target": "wasip1",
      "symlinks": [
        "tar",
        "gzip",
        "gunzip",
        "zcat",
        "zip",
        "unzip"
      ]
    }
  ],
  "overlays": []
}
EOF

echo "[archive] Built ${WASM_DST} ($(wc -c < "${WASM_DST}") bytes, sha256=${SHA256})"
