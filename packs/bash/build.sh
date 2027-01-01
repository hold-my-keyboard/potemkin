#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CACHE_DIR="${POTEMKIN_PACKS_CACHE:-${PACKS_DIR}/cache}"
DOWNLOADS_DIR="${CACHE_DIR}/downloads"
TARGET_DIR="${CACHE_DIR}/build/bash"
PATCHED_BRUSH="${CACHE_DIR}/build/brush-core-0.6.0"
DIST_DIR="${CACHE_DIR}/dist/bash"
TARGET="wasm32-wasip1"
BRUSH_CRATE="${DOWNLOADS_DIR}/brush-core-0.6.0.crate"
BRUSH_URL="https://static.crates.io/crates/brush-core/brush-core-0.6.0.crate"

if [[ -z "${WASM_TOOLS_BIN:-}" ]] && [[ -x "${CACHE_DIR}/toolchain/wasm-tools-1.264.0-x86_64-linux/wasm-tools" ]]; then
  WASM_TOOLS_BIN="${CACHE_DIR}/toolchain/wasm-tools-1.264.0-x86_64-linux/wasm-tools"
fi

mkdir -p "${DOWNLOADS_DIR}" "${TARGET_DIR}" "${DIST_DIR}"

if [[ ! -f "${BRUSH_CRATE}" ]]; then
  echo "[bash] Downloading brush-core 0.6.0 crate..."
  curl -fsSL -o "${BRUSH_CRATE}" "${BRUSH_URL}"
fi

echo "[bash] Extracting and patching brush-core 0.6.0 for Potemkin WASI..."
rm -rf "${PATCHED_BRUSH}"
mkdir -p "${CACHE_DIR}/build"
tar -xzf "${BRUSH_CRATE}" -C "${CACHE_DIR}/build"
python3 "${SCRIPT_DIR}/patch-brush-core.py" "${PATCHED_BRUSH}"

echo "[bash] Building potemkin-bash (patched brush-core 0.6.0 + brush-builtins 0.3.0) for ${TARGET}..."
cargo build \
  --manifest-path "${SCRIPT_DIR}/Cargo.toml" \
  --config "patch.crates-io.brush-core.path=\"${PATCHED_BRUSH}\"" \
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
  "version": "0.6.0-potemkin.1",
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
