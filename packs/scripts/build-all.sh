#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CACHE_DIR="${POTEMKIN_PACKS_CACHE:-${PACKS_DIR}/cache}"

echo "=== [1/5] Fetching & verifying pinned WASI toolchain ==="
"${SCRIPT_DIR}/fetch-toolchain.sh"
eval "$("${SCRIPT_DIR}/fetch-toolchain.sh" --print-env)"

echo "=== [2/5] Building Coreutils Pack (P3.4) ==="
"${PACKS_DIR}/coreutils/build.sh"

echo "=== [3/5] Building Search / Diff / Text Pack (P3.5) ==="
"${PACKS_DIR}/text/build.sh"

echo "=== [4/5] Building Archive & Compression Pack (P3.6) ==="
"${PACKS_DIR}/archive/build.sh"

echo "=== [5/5] Verifying SHA-256 manifests, WASI smoke tests & startup benchmarks (P3.7) ==="
cargo run \
  --manifest-path "${SCRIPT_DIR}/bench/Cargo.toml" \
  --target-dir "${CACHE_DIR}/build/bench" \
  --release \
  -- "${CACHE_DIR}/dist" "${SCRIPT_DIR}/BENCHMARKS.md"

echo ""
echo "All Wasm userland packs built and verified under ${CACHE_DIR}/dist/"
