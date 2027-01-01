# Potemkin Wasm Userland Packs (`packs/`)

Reproducible build recipes, pinned toolchain verification, and benchmark harness for Potemkin's modular WASI (`wasm32-wasip1`) userland packs.

## Layout

- `scripts/fetch-toolchain.sh` — Downloads and SHA-256-verifies pinned `wasi-sdk-35.0` and `wasm-tools v1.264.0` into `packs/cache/toolchain/` (gitignored). Supports `WASI_SDK_PATH` and `WASM_TOOLS_BIN` environment overrides.
- `scripts/build-all.sh` — Builds all packs (`coreutils`, `text`, `archive`), verifies `manifest.json` SHA-256 digests, runs WASI execution smoke tests via Wasmtime `52.0.1`, and writes `scripts/BENCHMARKS.md`.
- `scripts/bench/` — Standalone Wasmtime `52.0.1` manifest verifier, smoke-test suite, and cold/warm/`.cwasm` startup benchmark runner.
- `coreutils/` — Multi-call `coreutils.wasm` combining `uutils/coreutils 0.13.0` (`feat_wasm` + `uu_env`) with pure-Rust WASI applets for `chmod`, `stat`, `du`, `xxd`, and `hexdump` (`85` symlinks).
- `text/` — Text, search, diff, and JSON tools: `find.wasm` (`findutils 0.11.0`), `xargs.wasm` (`findutils 0.11.0`), `diffutils.wasm` (`diffutils 0.6.0` -> `diff`, `cmp`), `grep.wasm`, `sed.wasm`, `awk.wasm`, and `jaq.wasm` (`jaq 3.3.0 --no-default-features` -> `jaq`, `jq`).
- `archive/` — Pure-Rust multi-call `archive.wasm` providing `tar`, `gzip`, `gunzip`, `zcat`, `zip`, and `unzip`.

## Quick Start

```bash
# 1. Fetch & verify toolchain (optional if using WASI_SDK_PATH / WASM_TOOLS_BIN)
./packs/scripts/fetch-toolchain.sh

# 2. Build, verify, smoke-test, and benchmark all packs
./packs/scripts/build-all.sh
```

Artifacts and `manifest.json` files are written to `packs/cache/dist/<pack>/` (gitignored).

## Overrides & Prerequisites

- Rust `wasm32-wasip1` target (`rustup target add wasm32-wasip1`).
- Optional environment overrides:
  - `WASI_SDK_PATH`: path to an existing `wasi-sdk-35.0` installation.
  - `WASM_TOOLS_BIN`: path to an existing `wasm-tools` binary.
  - `POTEMKIN_PACKS_CACHE`: custom cache/dist output directory (defaults to `packs/cache`).

## Notes on WASI Semantics

- `uutils` `du`, `stat`, and `chmod` rely on `std::os::unix` / `rustix` host extensions excluded from `feat_wasm`; `potemkin-coreutils` provides clean pure-Rust WASI implementations in `packs/coreutils/src/wasi_applets.rs` so every listed command executes cleanly under Wasmtime.
- `findutils::xargs` compiles cleanly to `wasm32-wasip1` (`xargs.wasm`), while actual child-process spawning inside `xargs` pipelines is mediated by Potemkin's runtime shell/process layer in `potemkin-runtime` / Phase 4 `potemkin:proc`.
