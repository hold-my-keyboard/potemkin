#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CACHE_DIR="${POTEMKIN_PACKS_CACHE:-${PACKS_DIR}/cache}"
TARGET_DIR="${CACHE_DIR}/build/text"
UPSTREAM_ROOT="${CACHE_DIR}/build/text-upstream"
DIST_DIR="${CACHE_DIR}/dist/text"
TARGET="wasm32-wasip1"

if [[ -z "${WASI_SDK_PATH:-}" ]] || [[ -z "${WASM_TOOLS_BIN:-}" ]]; then
  eval "$("${PACKS_DIR}/scripts/fetch-toolchain.sh" --print-env)"
fi

export CC_wasm32_wasip1="${WASI_SDK_PATH}/bin/clang"
export AR_wasm32_wasip1="${WASI_SDK_PATH}/bin/llvm-ar"
export WASI_SYSROOT="${WASI_SDK_PATH}/share/wasi-sysroot"
export CFLAGS_wasm32_wasip1="--sysroot=${WASI_SYSROOT} -D_WASI_EMULATED_SIGNAL -D_WASI_EMULATED_PROCESS_CLOCKS"

mkdir -p "${TARGET_DIR}" "${UPSTREAM_ROOT}" "${DIST_DIR}"

echo "[text] Building potemkin-text (find, xargs, grep, sed, awk) for ${TARGET}..."
cargo build \
  --manifest-path "${SCRIPT_DIR}/Cargo.toml" \
  --target "${TARGET}" \
  --target-dir "${TARGET_DIR}" \
  --release

for bin in find xargs grep sed awk; do
  cp "${TARGET_DIR}/${TARGET}/release/${bin}.wasm" "${DIST_DIR}/${bin}.wasm"
done

echo "[text] Building diffutils 0.6.0 for ${TARGET}..."
CARGO_TARGET_DIR="${TARGET_DIR}" cargo install \
  diffutils \
  --version 0.6.0 \
  --locked \
  --target "${TARGET}" \
  --root "${UPSTREAM_ROOT}" \
  --force
cp "${UPSTREAM_ROOT}/bin/diffutils.wasm" "${DIST_DIR}/diffutils.wasm"

echo "[text] Building jaq 3.3.0 (--no-default-features) for ${TARGET}..."
CARGO_TARGET_DIR="${TARGET_DIR}" cargo install \
  jaq \
  --version 3.3.0 \
  --no-default-features \
  --locked \
  --target "${TARGET}" \
  --root "${UPSTREAM_ROOT}" \
  --force
cp "${UPSTREAM_ROOT}/bin/jaq.wasm" "${DIST_DIR}/jaq.wasm"

strip_and_hash() {
  local file="$1"
  if [[ -n "${WASM_TOOLS_BIN:-}" ]] && [[ -x "${WASM_TOOLS_BIN}" ]]; then
    "${WASM_TOOLS_BIN}" strip -o "${file}.stripped" "${file}" && mv "${file}.stripped" "${file}"
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${file}" | awk '{print $1}'
  else
    shasum -a 256 "${file}" | awk '{print $1}'
  fi
}

SHA_FIND="$(strip_and_hash "${DIST_DIR}/find.wasm")"
SHA_XARGS="$(strip_and_hash "${DIST_DIR}/xargs.wasm")"
SHA_DIFFUTILS="$(strip_and_hash "${DIST_DIR}/diffutils.wasm")"
SHA_GREP="$(strip_and_hash "${DIST_DIR}/grep.wasm")"
SHA_SED="$(strip_and_hash "${DIST_DIR}/sed.wasm")"
SHA_AWK="$(strip_and_hash "${DIST_DIR}/awk.wasm")"
SHA_JAQ="$(strip_and_hash "${DIST_DIR}/jaq.wasm")"

cat > "${DIST_DIR}/manifest.json" <<EOF
{
  "id": "text",
  "version": "0.1.0",
  "license": "MIT OR Apache-2.0",
  "binaries": [
    {
      "id": "find",
      "rel_path": "find.wasm",
      "sha256": "${SHA_FIND}",
      "target": "wasip1",
      "symlinks": ["find"]
    },
    {
      "id": "xargs",
      "rel_path": "xargs.wasm",
      "sha256": "${SHA_XARGS}",
      "target": "wasip1",
      "symlinks": ["xargs"]
    },
    {
      "id": "diffutils",
      "rel_path": "diffutils.wasm",
      "sha256": "${SHA_DIFFUTILS}",
      "target": "wasip1",
      "symlinks": ["diff", "cmp"]
    },
    {
      "id": "grep",
      "rel_path": "grep.wasm",
      "sha256": "${SHA_GREP}",
      "target": "wasip1",
      "symlinks": ["grep"]
    },
    {
      "id": "sed",
      "rel_path": "sed.wasm",
      "sha256": "${SHA_SED}",
      "target": "wasip1",
      "symlinks": ["sed"]
    },
    {
      "id": "awk",
      "rel_path": "awk.wasm",
      "sha256": "${SHA_AWK}",
      "target": "wasip1",
      "symlinks": ["awk"]
    },
    {
      "id": "jaq",
      "rel_path": "jaq.wasm",
      "sha256": "${SHA_JAQ}",
      "target": "wasip1",
      "symlinks": ["jaq", "jq"]
    }
  ],
  "overlays": []
}
EOF

echo "[text] Built all binaries in ${DIST_DIR}"
ls -lh "${DIST_DIR}"/*.wasm
