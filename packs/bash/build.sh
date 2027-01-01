#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CACHE_DIR="${POTEMKIN_PACKS_CACHE:-${PACKS_DIR}/cache}"
TARGET_DIR="${CACHE_DIR}/build/bash"
DIST_DIR="${CACHE_DIR}/dist/bash"
TARGET="wasm32-wasip1"

if [[ -z "${WASM_TOOLS_BIN:-}" ]] && [[ -x "${CACHE_DIR}/toolchain/wasm-tools-1.264.0-x86_64-linux/wasm-tools" ]]; then
  WASM_TOOLS_BIN="${CACHE_DIR}/toolchain/wasm-tools-1.264.0-x86_64-linux/wasm-tools"
fi

mkdir -p "${TARGET_DIR}" "${DIST_DIR}"

echo "[bash] Building potemkin-bash (brush-core 0.6.0 + brush-builtins 0.3.0) for ${TARGET}..."
cargo build \
  --manifest-path "${SCRIPT_DIR}/Cargo.toml" \
  --target "${TARGET}" \
  --target-dir "${TARGET_DIR}" \
  --release

WASM_SRC="${TARGET_DIR}/${TARGET}/release/bash.wasm"
WASM_DST="${DIST_DIR}/bash.wasm"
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
  "id": "bash",
  "version": "0.6.0",
  "license": "MIT",
  "binaries": [
    {
      "id": "bash",
      "rel_path": "bash.wasm",
      "sha256": "${SHA256}",
      "target": "wasip1",
      "symlinks": ["bash", "sh"]
    }
  ],
  "overlays": []
}
EOF

echo "[bash] Built ${WASM_DST} ($(wc -c < "${WASM_DST}") bytes, sha256=${SHA256})"
