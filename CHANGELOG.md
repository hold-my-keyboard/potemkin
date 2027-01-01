# Changelog

All notable changes to **Potemkin** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project intends to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) starting at `1.0.0`.

## [Unreleased]

### Changed
- **Unbounded, 100% configurable `ExecLimits` by default:** Every cap (`max_memory_bytes`, `wall_timeout`, `max_output_bytes`, `max_processes`, `max_subshell_depth`) is now `Option<...>` and defaults to `None` (no artificial walls unless the embedder opts in via fluent setters, CLI flags, `ExecLimits::conservative()`, or `ExecLimits::audio_safe()`).
- **First-class disk-backed sandbox directories (`SandboxStorage::DiskBacked`):** Added `.sandbox_dir(path)` on `PotemkinBuilder`, `--sandbox-dir <PATH>` on `potemkin-tui`, and unbounded `MemoryMount` defaults when using `SandboxStorage::InMemory` so large temp files/models/audio go straight to disk with zero RAM storage and persist cleanly across sessions.
- **Per-limit CLI overrides in `potemkin-tui`:** Added `--max-memory-mb`, `--timeout-secs`, `--max-output-mb`, `--max-processes`, `--max-subshell-depth`, and `--worker-threads`.

### Planned
- Wire and run the upstream **Oils (`oils-for-unix`)** Bash/POSIX spec suite (~2,000+ cases) and **GNU Bash `tests/run-all`** inside Potemkin.
- Wire and run upstream **GNU coreutils / `uutils`**, **GNU `grep`/`sed`/`awk`/`findutils`**, and **`jq`** test suites inside Potemkin.
- Run **`pjdfstest`-style POSIX filesystem checks** across `MemoryMount` and `HostMount`.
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
