#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

WASM_BINDGEN="${WASM_BINDGEN_BIN:-}"
if [ -z "$WASM_BINDGEN" ]; then
  if [ -x "$ROOT_DIR/packs/cache/toolchain/wasm-bindgen/wasm-bindgen" ]; then
    WASM_BINDGEN="$ROOT_DIR/packs/cache/toolchain/wasm-bindgen/wasm-bindgen"
  elif command -v wasm-bindgen >/dev/null 2>&1; then
    WASM_BINDGEN="$(command -v wasm-bindgen)"
  else
    echo "ERROR: wasm-bindgen CLI not found. Install wasm-bindgen 0.2.132 or set WASM_BINDGEN_BIN." >&2
    exit 1
  fi
fi

MANIFEST="$ROOT_DIR/crates/potemkin-web/Cargo.toml"
OUT_DIR="$ROOT_DIR/web/pkg"
TARGET_DIR="$ROOT_DIR/crates/potemkin-web/target"

echo "==> Building potemkin-web (wasm32-unknown-unknown --release)"
cargo build \
  --manifest-path "$MANIFEST" \
  --target wasm32-unknown-unknown \
  --release

echo "==> Generating JS bindings via $WASM_BINDGEN"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"
"$WASM_BINDGEN" \
  --target web \
  --out-dir "$OUT_DIR" \
  "$TARGET_DIR/wasm32-unknown-unknown/release/potemkin_web.wasm"

echo "==> Built web/pkg:"
ls -lh "$OUT_DIR"
