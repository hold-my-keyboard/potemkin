#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACKS_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
CACHE_DIR="${POTEMKIN_PACKS_CACHE:-${PACKS_DIR}/cache}"
TOOLCHAIN_DIR="${CACHE_DIR}/toolchain"
DOWNLOAD_DIR="${TOOLCHAIN_DIR}/downloads"

WASI_SDK_VERSION="35.0"
WASI_SDK_TAG="wasi-sdk-35"
WASM_TOOLS_VERSION="1.264.0"
WASM_TOOLS_TAG="v1.264.0"

PRINT_ENV=0
VERIFY_ONLY=0
for arg in "$@"; do
  case "${arg}" in
    --print-env) PRINT_ENV=1 ;;
    --verify-only) VERIFY_ONLY=1 ;;
    -h|--help)
      cat <<'EOF'
Usage: fetch-toolchain.sh [--print-env] [--verify-only]

Downloads and SHA-256 verifies pinned wasi-sdk (35.0) and wasm-tools (v1.264.0)
into packs/cache/toolchain/.

Environment overrides:
  WASI_SDK_PATH       Use an existing wasi-sdk installation directory.
  WASM_TOOLS_BIN      Use an existing wasm-tools executable path.
  POTEMKIN_PACKS_CACHE Override packs/cache directory.
EOF
      exit 0
      ;;
    *)
      echo "Unknown argument: ${arg}" >&2
      exit 1
      ;;
  esac
done

log() {
  if [[ "${PRINT_ENV}" -eq 0 ]]; then
    echo "$@"
  else
    echo "$@" >&2
  fi
}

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

verify_sha256() {
  local file="$1"
  local expected="$2"
  local actual
  actual="$(sha256_file "${file}")"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "ERROR: SHA-256 mismatch for ${file}" >&2
    echo "  expected: ${expected}" >&2
    echo "  actual:   ${actual}" >&2
    exit 1
  fi
}

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
  Linux:x86_64|Linux:amd64)
    WASI_SDK_ASSET="wasi-sdk-${WASI_SDK_VERSION}-x86_64-linux.tar.gz"
    WASI_SDK_SHA256="92848e3c1e3ba924d88489232ab916af7e7ff143ae9dd5f0e437ee0ba4e88d72"
    WASM_TOOLS_ASSET="wasm-tools-${WASM_TOOLS_VERSION}-x86_64-linux.tar.gz"
    WASM_TOOLS_SHA256="cd8f0476b2cf39b5ea938b1617cfd26b288323049ba623db111b49da718fd4a1"
    ;;
  Linux:aarch64|Linux:arm64)
    WASI_SDK_ASSET="wasi-sdk-${WASI_SDK_VERSION}-arm64-linux.tar.gz"
    WASI_SDK_SHA256="9f80f1cf1a9fcbcd205a9ac1f0a73b3e979b1f21a91838969429a4fd6401c76d"
    WASM_TOOLS_ASSET="wasm-tools-${WASM_TOOLS_VERSION}-aarch64-linux.tar.gz"
    WASM_TOOLS_SHA256="1646cc35fb7c740c466595608588ee82e98b09f46b3976c6c79340c942df5bda"
    ;;
  Darwin:arm64)
    WASI_SDK_ASSET="wasi-sdk-${WASI_SDK_VERSION}-arm64-macos.tar.gz"
    WASI_SDK_SHA256="257b6c4cf1fa06006418c59e7c53a5ccf7d7020a8f18698ddef5550c17db3109"
    WASM_TOOLS_ASSET="wasm-tools-${WASM_TOOLS_VERSION}-aarch64-macos.tar.gz"
    WASM_TOOLS_SHA256="d62e818727b3ee2d7c90835ab8cf6f0c5aea3eb14e02ea883dc8332b8ee6a3f1"
    ;;
  Darwin:x86_64)
    WASI_SDK_ASSET="wasi-sdk-${WASI_SDK_VERSION}-x86_64-macos.tar.gz"
    WASI_SDK_SHA256="6499bc021cfe4d9130505ea54e3fa2334c994db8839051fb400eefbbe55f3b52"
    WASM_TOOLS_ASSET="wasm-tools-${WASM_TOOLS_VERSION}-x86_64-macos.tar.gz"
    WASM_TOOLS_SHA256="e020bcf6662325d98a3d95ada4650e8195aad2e466458b08d967b75ca02e8192"
    ;;
  MINGW*:x86_64|MSYS*:x86_64|CYGWIN*:x86_64)
    WASI_SDK_ASSET="wasi-sdk-${WASI_SDK_VERSION}-x86_64-windows.tar.gz"
    WASI_SDK_SHA256="1b7b1a913800d15a033e70ec0d2ea5809023e683e08d0d57fd88c752545935ab"
    WASM_TOOLS_ASSET="wasm-tools-${WASM_TOOLS_VERSION}-x86_64-windows.zip"
    WASM_TOOLS_SHA256="6426c58f28d0b835967e68a82f3b0d34e73371b5095df0c58d4b374731fc2d45"
    ;;
  *)
    echo "ERROR: Unsupported host platform ${OS}:${ARCH}" >&2
    exit 1
    ;;
esac

mkdir -p "${TOOLCHAIN_DIR}" "${DOWNLOAD_DIR}"

RESOLVED_WASI_SDK="${WASI_SDK_PATH:-}"
if [[ -n "${RESOLVED_WASI_SDK}" ]]; then
  if [[ ! -d "${RESOLVED_WASI_SDK}" ]]; then
    echo "ERROR: WASI_SDK_PATH=${RESOLVED_WASI_SDK} does not exist" >&2
    exit 1
  fi
  log "Using WASI_SDK_PATH override: ${RESOLVED_WASI_SDK}"
else
  WASI_SDK_URL="https://github.com/WebAssembly/wasi-sdk/releases/download/${WASI_SDK_TAG}/${WASI_SDK_ASSET}"
  WASI_SDK_ARCHIVE="${DOWNLOAD_DIR}/${WASI_SDK_ASSET}"
  WASI_SDK_EXTRACT_NAME="${WASI_SDK_ASSET%.tar.gz}"
  RESOLVED_WASI_SDK="${TOOLCHAIN_DIR}/${WASI_SDK_EXTRACT_NAME}"

  if [[ "${VERIFY_ONLY}" -eq 1 ]]; then
    if [[ ! -f "${WASI_SDK_ARCHIVE}" ]]; then
      echo "ERROR: missing ${WASI_SDK_ARCHIVE}" >&2
      exit 1
    fi
    verify_sha256 "${WASI_SDK_ARCHIVE}" "${WASI_SDK_SHA256}"
    log "Verified ${WASI_SDK_ASSET}"
  else
    if [[ ! -f "${WASI_SDK_ARCHIVE}" ]] || [[ "$(sha256_file "${WASI_SDK_ARCHIVE}")" != "${WASI_SDK_SHA256}" ]]; then
      log "Downloading ${WASI_SDK_ASSET}..."
      curl -fsSL --retry 3 -o "${WASI_SDK_ARCHIVE}.tmp" "${WASI_SDK_URL}"
      mv "${WASI_SDK_ARCHIVE}.tmp" "${WASI_SDK_ARCHIVE}"
    fi
    verify_sha256 "${WASI_SDK_ARCHIVE}" "${WASI_SDK_SHA256}"
    if [[ ! -x "${RESOLVED_WASI_SDK}/bin/clang" ]]; then
      log "Extracting ${WASI_SDK_ASSET}..."
      rm -rf "${RESOLVED_WASI_SDK}"
      tar -xzf "${WASI_SDK_ARCHIVE}" -C "${TOOLCHAIN_DIR}"
    fi
    log "Ready: wasi-sdk ${WASI_SDK_VERSION} at ${RESOLVED_WASI_SDK}"
  fi
fi

RESOLVED_WASM_TOOLS="${WASM_TOOLS_BIN:-}"
if [[ -n "${RESOLVED_WASM_TOOLS}" ]]; then
  if [[ ! -x "${RESOLVED_WASM_TOOLS}" ]]; then
    echo "ERROR: WASM_TOOLS_BIN=${RESOLVED_WASM_TOOLS} is not executable" >&2
    exit 1
  fi
  log "Using WASM_TOOLS_BIN override: ${RESOLVED_WASM_TOOLS}"
else
  WASM_TOOLS_URL="https://github.com/bytecodealliance/wasm-tools/releases/download/${WASM_TOOLS_TAG}/${WASM_TOOLS_ASSET}"
  WASM_TOOLS_ARCHIVE="${DOWNLOAD_DIR}/${WASM_TOOLS_ASSET}"
  if [[ "${WASM_TOOLS_ASSET}" == *.zip ]]; then
    WASM_TOOLS_EXTRACT_NAME="${WASM_TOOLS_ASSET%.zip}"
    WASM_TOOLS_EXE="wasm-tools.exe"
  else
    WASM_TOOLS_EXTRACT_NAME="${WASM_TOOLS_ASSET%.tar.gz}"
    WASM_TOOLS_EXE="wasm-tools"
  fi
  WASM_TOOLS_DIR="${TOOLCHAIN_DIR}/${WASM_TOOLS_EXTRACT_NAME}"
  RESOLVED_WASM_TOOLS="${WASM_TOOLS_DIR}/${WASM_TOOLS_EXE}"

  if [[ "${VERIFY_ONLY}" -eq 1 ]]; then
    if [[ ! -f "${WASM_TOOLS_ARCHIVE}" ]]; then
      echo "ERROR: missing ${WASM_TOOLS_ARCHIVE}" >&2
      exit 1
    fi
    if [[ -n "${WASM_TOOLS_SHA256}" ]]; then
      verify_sha256 "${WASM_TOOLS_ARCHIVE}" "${WASM_TOOLS_SHA256}"
    fi
    log "Verified ${WASM_TOOLS_ASSET}"
  else
    if [[ ! -f "${WASM_TOOLS_ARCHIVE}" ]] || { [[ -n "${WASM_TOOLS_SHA256}" ]] && [[ "$(sha256_file "${WASM_TOOLS_ARCHIVE}")" != "${WASM_TOOLS_SHA256}" ]]; }; then
      log "Downloading ${WASM_TOOLS_ASSET}..."
      curl -fsSL --retry 3 -o "${WASM_TOOLS_ARCHIVE}.tmp" "${WASM_TOOLS_URL}"
      mv "${WASM_TOOLS_ARCHIVE}.tmp" "${WASM_TOOLS_ARCHIVE}"
    fi
    if [[ -n "${WASM_TOOLS_SHA256}" ]]; then
      verify_sha256 "${WASM_TOOLS_ARCHIVE}" "${WASM_TOOLS_SHA256}"
    fi
    if [[ ! -x "${RESOLVED_WASM_TOOLS}" ]]; then
      log "Extracting ${WASM_TOOLS_ASSET}..."
      rm -rf "${WASM_TOOLS_DIR}"
      if [[ "${WASM_TOOLS_ASSET}" == *.zip ]]; then
        unzip -q -o "${WASM_TOOLS_ARCHIVE}" -d "${TOOLCHAIN_DIR}"
      else
        tar -xzf "${WASM_TOOLS_ARCHIVE}" -C "${TOOLCHAIN_DIR}"
      fi
    fi
    log "Ready: wasm-tools ${WASM_TOOLS_VERSION} at ${RESOLVED_WASM_TOOLS}"
  fi
fi

if [[ "${PRINT_ENV}" -eq 1 ]]; then
  printf 'export WASI_SDK_PATH=%q\n' "${RESOLVED_WASI_SDK}"
  printf 'export WASM_TOOLS_BIN=%q\n' "${RESOLVED_WASM_TOOLS}"
fi
