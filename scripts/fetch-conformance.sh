#!/usr/bin/env bash
set -euo pipefail

# Fetches pinned upstream conformance suites into gitignored packs/cache/conformance/.
# Safe and idempotent to re-run.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${POTEMKIN_CONFORMANCE_DIR:-$ROOT_DIR/packs/cache/conformance}"
mkdir -p "$CACHE_DIR"

OILS_SHA="d981959df2551e767244ccfcb97ded0b71962c43"
BASH_VER="5.2.37"
COREUTILS_VER="9.13"
JQ_TAG="jq-1.8.2"

# 1. Oils (oils-for-unix/oils) spec/*.test.sh
if [ ! -d "$CACHE_DIR/oils/spec" ]; then
  echo "==> Fetching Oils spec suite ($OILS_SHA)..."
  mkdir -p "$CACHE_DIR/oils"
  curl -fsSL "https://github.com/oils-for-unix/oils/archive/${OILS_SHA}.tar.gz" \
    | tar -xz -C "$CACHE_DIR/oils" --strip-components=1 "oils-${OILS_SHA}/spec"
else
  echo "==> Oils spec suite already cached at $CACHE_DIR/oils/spec"
fi

# 2. GNU Bash upstream tests/
if [ ! -d "$CACHE_DIR/gnu-bash/tests" ]; then
  echo "==> Fetching GNU Bash $BASH_VER test suite..."
  mkdir -p "$CACHE_DIR/gnu-bash"
  curl -fsSL "https://ftp.gnu.org/gnu/bash/bash-${BASH_VER}.tar.gz" \
    | tar -xz -C "$CACHE_DIR/gnu-bash" --strip-components=1 "bash-${BASH_VER}/tests"
else
  echo "==> GNU Bash tests already cached at $CACHE_DIR/gnu-bash/tests"
fi

# 3. jqlang/jq upstream tests/jq.test
if [ ! -f "$CACHE_DIR/jq/jq.test" ]; then
  echo "==> Fetching jqlang/jq $JQ_TAG jq.test..."
  mkdir -p "$CACHE_DIR/jq"
  curl -fsSL "https://raw.githubusercontent.com/jqlang/jq/${JQ_TAG}/tests/jq.test" \
    -o "$CACHE_DIR/jq/jq.test"
else
  echo "==> jq.test already cached at $CACHE_DIR/jq/jq.test"
fi

# 4. GNU coreutils upstream tests/
if [ ! -d "$CACHE_DIR/gnu-coreutils/tests" ]; then
  echo "==> Fetching GNU coreutils $COREUTILS_VER test suite..."
  mkdir -p "$CACHE_DIR/gnu-coreutils"
  curl -fsSL "https://ftp.gnu.org/gnu/coreutils/coreutils-${COREUTILS_VER}.tar.xz" \
    | tar -xJ -C "$CACHE_DIR/gnu-coreutils" --strip-components=1 "coreutils-${COREUTILS_VER}/tests"
else
  echo "==> GNU coreutils tests already cached at $CACHE_DIR/gnu-coreutils/tests"
fi

echo "==> Conformance corpora ready under $CACHE_DIR"
ls -la "$CACHE_DIR"
