#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CACHE_DIR="${POTEMKIN_PACKS_CACHE:-${PACKS_DIR}/cache}"
TARGET_DIR="${CACHE_DIR}/build/coreutils"
DIST_DIR="${CACHE_DIR}/dist/coreutils"
TARGET="wasm32-wasip1"

mkdir -p "${TARGET_DIR}" "${DIST_DIR}"

echo "[coreutils] Building potemkin-coreutils (uutils 0.13.0 + WASI applets) for ${TARGET}..."
cargo build \
  --manifest-path "${SCRIPT_DIR}/Cargo.toml" \
  --target "${TARGET}" \
  --target-dir "${TARGET_DIR}" \
  --release

WASM_SRC="${TARGET_DIR}/${TARGET}/release/coreutils.wasm"
WASM_DST="${DIST_DIR}/coreutils.wasm"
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
  "id": "coreutils",
  "version": "0.13.0",
  "license": "MIT",
  "binaries": [
    {
      "id": "coreutils",
      "rel_path": "coreutils.wasm",
      "sha256": "${SHA256}",
      "target": "wasip1",
      "symlinks": [
        "[", "arch", "b2sum", "base32", "base64", "basename", "basenc", "cat",
        "chmod", "cksum", "comm", "cp", "csplit", "cut", "date", "dd", "dir",
        "dircolors", "dirname", "du", "echo", "env", "expand", "expr", "factor",
        "false", "fmt", "fold", "head", "hexdump", "hostid", "join", "link",
        "ln", "ls", "md5sum", "mkdir", "mktemp", "mv", "nl", "nproc", "numfmt",
        "od", "paste", "pathchk", "pr", "printenv", "printf", "ptx", "pwd",
        "readlink", "realpath", "rm", "rmdir", "seq", "sha1sum", "sha224sum",
        "sha256sum", "sha384sum", "sha512sum", "shred", "shuf", "sleep", "sort",
        "split", "stat", "sum", "tac", "tail", "tee", "test", "touch", "tr",
        "true", "truncate", "tsort", "tty", "uname", "unexpand", "uniq",
        "unlink", "vdir", "wc", "xxd", "yes"
      ]
    }
  ],
  "overlays": []
}
EOF

echo "[coreutils] Built ${WASM_DST} ($(wc -c < "${WASM_DST}") bytes, sha256=${SHA256})"
