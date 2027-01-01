# Changelog

All notable changes to **Potemkin** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project intends to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) starting at `1.0.0`.

## [Unreleased]

### Added
- **Real Bash inside Wasmtime & browser (`packs/bash/` -> `bash.wasm`):** Compiled `brush-core 0.6.0` + `brush-builtins 0.3.0` to `wasm32-wasip1` (`4.4 MB`) with a `PotemkinProcessLauncher` wired to `potemkin_proc::{host_spawn, host_read_result}` and faux-Linux builtins (`sudo`, `id`, `whoami`, `groups`, `hostname`, `mount`, `free`, `uptime`, `ps`, `which`). Added `Pack::bash()`, auto-loading in `potemkin-tui`, `uid`/`gid` support in `proc_host`, `register_chmod_command` provider, `/usr/bin/<bridge>` stubs, and `HarnessSession::exec_bash` routing through `bash.wasm` whenever loaded.
- **Browser `bash.wasm` execution:** Wired `potemkin_proc` and synchronous `WebAssembly.Instance` dispatch into `web/wasi-p1.js`, added `PotemkinWeb::register_bin_stub`, and probed `/packs/bash/bash.wasm` in `web/app.js` so the exact same `bash.wasm` runs in the browser alongside `jq`, Web Audio, and VFS preview.
- **Measured `bash.wasm` conformance results (inside Wasmtime):**
  - Oils (`oils-for-unix`) spec (36 suites, 1,097 cases): **609 / 781 runnable pass** (+35 vs host shell; 172 failed: 88 stdout, 73 status, 9 timeout, 2 contained Wasm traps; 316 skipped).
  - GNU Bash `5.2.37` (28 suites): **2 / 28 exact match** (`invert`, `strip`), 23 diffs, 2 timeouts (`set-e`, `test`), 1 contained Wasm trap (`redir`).
  - GNU coreutils `9.13` behavioral checks: **20 / 20 pass** inside `bash.wasm`.
- **Fixed `/usr/bin` self-loop symlinks** in `conformance_oils.rs` and `conformance_gnu_bash.rs` (now regular `0o755` stubs + `/bin/{bash,sh}` symlinks on rootfs).
- **Host-side audio crate (`potemkin-audio`) & virtual Linux audio CLI:** Added `AudioBackend`, `AudioPolicy` (default-deny mic capture `allow_capture: false`, device name redaction, gain clamping), `NullAudioBackend`, `CaptureAudioBackend`, optional `CpalAudioBackend` (`system-audio` feature), pure-Rust WAV decode/encode/sine helpers, synthetic `/dev/dsp`, `/usr/bin/{aplay,play,speaker-test,arecord}`, `.audio_backend(...)` / `.audio_policy(...)` / `.with_system_audio()` on `PotemkinBuilder`, and `--system-audio` on `potemkin-tui`.
- **Browser faux-Linux support (`crates/potemkin-web` + `web/`):** Built standalone `wasm32-unknown-unknown` adapter (`753 KB` release `.wasm` via `./scripts/build-web.sh`), made `potemkin-vfs`, `potemkin-vault`, `potemkin-net`, and `potemkin-audio` compile cleanly to `wasm32-unknown-unknown`, and added a browser UI (`web/index.html`, `web/app.js`, `web/web-audio.js`, `web/wasi-p1.js`, `web/serve.mjs`) with live shell, VFS browser/preview, `localStorage` snapshot/restore, Web Audio playback, and browser WASI Preview 1 tool execution.
- **Upstream industry conformance runners (`scripts/fetch-conformance.sh` + `crates/potemkin-tests/tests/`):**
  - `conformance_oils`: Oils (`oils-for-unix`) spec runner (**574 / 781 runnable pass**, 207 failed, 316 skipped across 36 suites, 1,097 total cases).
  - `conformance_gnu_bash`: GNU Bash `5.2.37` runner (**2 / 28 suites exact match** — `invert`, `strip`; 26 diff/error).
  - `conformance_upstream_tools`: `jqlang/jq` `jq-1.8.2` runner vs `jaq.wasm` (**339 / 525 pass**, 186 failed, 19 `%%FAIL` skipped) and GNU coreutils `9.13` behavioral checks (**20 / 20 pass**).
  - `conformance_posix_fs`: `pjdfstest`-style POSIX VFS compliance runner (**3 / 3 suites pass**).
  - Full Oils/GNU Bash/jq sweeps are gated behind `POTEMKIN_FULL_CONFORMANCE=1` so `./scripts/gate.sh` stays fast.
- **Shell `chmod` builtin:** Added octal, symbolic, and `-R` `chmod` builtin in `potemkin-runtime` after `gnu_coreutils_behavioral_verification` exposed that WASI Preview 1 `coreutils.wasm` `chmod` is a no-op.

### Fixed
- **Zero crashes in `bash.wasm` (and zero GNU Bash timeouts):** Added `potemkin_proc::{host_getpid, host_stat}` (Wasmtime + browser), reproducible `packs/bash/patch-brush-core.py` (replacing panicking `std::process::id()` with `host_getpid()` for `$$` and `$BASHPID`, opening `/dev/null` in `open_null_file`, and wiring real POSIX `PathExt` checks via `host_stat`), eager `tokio::spawn` in `PotemkinProcessLauncher`, `PWD` forwarding, and piped `stdin` handling for `cat` in `web/wasi-p1.js`.
  - Oils spec inside `bash.wasm`: **614 / 781 runnable pass** (**0 crashes**, up from 609; 86 stdout diff, 71 status diff, 10 timeout, 316 skipped).
  - GNU Bash `5.2.37` inside `bash.wasm`: **2 / 28 exact match**, **0 crashes**, **0 timeouts** (down from 1 crash + 2 timeouts), 26 diffs.
  - GNU coreutils `9.13` behavioral checks inside `bash.wasm`: **20 / 20 pass**.
- Shell conformance fixes in `potemkin-runtime`: `eval_script_with_flow()` propagating `ControlFlow` out of `eval` and `source`, `eval --` support, `printf %q` / integer precision zero-padding / char & octal constants, and associative array quoted subscript lookup.
- Added missing `wasi_snapshot_preview1` imports (`path_link`, `path_readlink`, `path_rename`, `path_symlink`, `path_filestat_set_times`, `fd_advise`, `fd_filestat_set_size`) to `web/wasi-p1.js` so `jaq.wasm` and `coreutils.wasm` instantiate cleanly in the browser.

### Changed
- **Unbounded, 100% configurable `ExecLimits` by default:** Every cap (`max_memory_bytes`, `wall_timeout`, `max_output_bytes`, `max_processes`, `max_subshell_depth`) is now `Option<...>` and defaults to `None` (no artificial walls unless the embedder opts in via fluent setters, CLI flags, `ExecLimits::conservative()`, or `ExecLimits::audio_safe()`).
- **First-class disk-backed sandbox directories (`SandboxStorage::DiskBacked`):** Added `.sandbox_dir(path)` on `PotemkinBuilder`, `--sandbox-dir <PATH>` on `potemkin-tui`, and unbounded `MemoryMount` defaults when using `SandboxStorage::InMemory` so large temp files/models/audio go straight to disk with zero RAM storage and persist cleanly across sessions.
- **Per-limit CLI overrides in `potemkin-tui`:** Added `--max-memory-mb`, `--timeout-secs`, `--max-output-mb`, `--max-processes`, `--max-subshell-depth`, and `--worker-threads`.

### Planned
- Drive Oils failures (`207`) and GNU Bash diffs (`26`) down to zero unexpected failures with audited skip lists.
- Run full upstream GNU coreutils shell suite and `grep`/`sed`/`awk`/`findutils` upstream suites.
- Expand native CI parity across **Linux, macOS, and Windows**, plus `cargo audit`, `cargo deny`, and fuzzing.
- Track progress in [ROADMAP-PLAN.md](ROADMAP-PLAN.md).

## [0.1.0] - 2026-12-31

### Added
- **Modular 8-crate Rust workspace** (Edition 2024, `resolver = "3"`, `unsafe_code = "deny"` across workspace crates, panic-free library `src/`):
  - `potemkin-vfs`: Virtual POSIX filesystem with in-memory root/home/tmp, capability-confined `HostMount` (`ReadOnly` and `ReadWrite`), portable in-memory `VfsSnapshot` export/import, and coherent synthetic `/proc`, `/sys`, `/dev`, and `/etc`.
  - `potemkin-net`: Default-deny host network policy engine (`AllowlistPolicy`), IP-pinned `HttpClient` with SSRF/private-IP and redirect-hop blocking, TX/RX byte and rate quotas, and structured audit events.
  - `potemkin-vault`: Zero raw host `std::env` inheritance, tiered `GlobalProfile` + `EnvPolicy`, per-sandbox KV/secret store, optional at-rest `Argon2id` + `XChaCha20-Poly1305` encryption (`zeroize` on drop), `ProtectedSecret` opaque handles with boundary-only reconstruction, and streaming multi-encoding `SecretRedactor` for all AI egress.
  - `potemkin-runtime`: Wasmtime (`wasm32-wasip1` / `wasm32-wasip2`) engine with `.cwasm` caching, `StoreLimits` memory caps, epoch-interruption timeouts, async `brush-parser`-backed Bash/POSIX shell with virtual PIDs/pipes/redirects/passwordless virtual `sudo`, Python `subprocess` & network host bridges, and three-tier `/usr/bin` command dispatch including opt-in `HostCommandBridge` (`ExternalBinaryBridge`, `FaberRpcBridge`, `BlenderBridge`).
  - `potemkin-packs`: SHA-256 verified pack loader + reproducible Wasm build recipes for `uutils/coreutils` (~80 Linux tools), text/search/diff tools (`find`, `xargs`, `grep`, `sed`, `awk`, `diff`/`cmp`, `jaq`/`jq`), archive tools (`tar`/`gzip`/`zip`), pure-Rust audio CLI tools (`symphonia`/`hound`/`rubato`), optional FFmpeg profile, and CPython `3.14.10` (`python3.wasm` + stdlib).
  - `potemkin-harness`: Provider-agnostic AI tool interface (`bash`, `python`, `read_file`, `write_file`, `list_files`), redacted streaming `ExecEvent` bus, and session checkpointing with zero TUI or LLM-client dependencies.
  - `potemkin`: Ergonomic facade crate (`Potemkin::builder()`) and [docs/EMBEDDING.md](docs/EMBEDDING.md) for embedding into apps like Faber Studio / `fluers`.
  - `potemkin-tui`: Standalone 4-pane `ratatui` terminal cockpit + pluggable OpenAI/Anthropic/local LLM harness, masked vault unlock, and headless `exec` mode.
- **Verification baseline (v0.1.0):**
  - Workspace gates (`fmt`, `clippy --all-targets --all-features -- -D warnings`, `test`, `doc --no-deps`), adversarial security/escape test suite, and golden parity fixtures.
  - Upstream **CPython `3.14.10` `Lib/test`** runner (`313/433` modules passing, 0 unexpected failures, audited skip list in `cpython_expected_skips.toml`).
  - Starter shell (`95` cases) and coreutils (`58` cases) conformance fixtures.
  - `cargo audit` skipped locally (`cargo-audit` not installed on build machine).
- **Removed before release:** Removed Copy-on-Write (`CopyOnWriteMount`, `mount_cow`, `cow_*`, `vfs_diff`, `--cow`) to keep the VFS lean and avoid polluting the AI tool list. Optional advanced mount layers can plug into `VfsMount` later (e.g. via `panfuse`).
- **Rust audit fixes:** Closed internal module visibility leaks in `potemkin-runtime` (`wasm::{engine,runner,stdio,telemetry}` and `shell::state`), replaced integer-cast pointer lookups with strict-provenance `.cast::<()>().addr()`, removed dead helper code, added `version = "0.1.0"` and full package metadata across workspace `Cargo.toml` manifests, stripped Cargo semver-metadata warning from `toml`, and removed hardcoded local path from `docs/TEAMWORK.md`.
- **Licensing:** Dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`).
