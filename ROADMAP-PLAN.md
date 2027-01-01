# Potemkin — Roadmap & Conformance Plan

> **Where Potemkin stands today, and what it takes to prove it's a rock-solid fake Linux on Windows, macOS, and Linux.**

Potemkin `v0.1.0` has the full 8-crate architecture working end-to-end on Linux—including real compiled Wasmtime packs (`uutils` coreutils, `find`/`grep`/`sed`/`awk`/`diff`/`jq`, `tar`/`gzip`/`zip`, audio tools, and real CPython `3.14.10`), a custom Bash/POSIX shell, default-deny networking, encrypted vault + LLM output redaction, host bridges, and a working demo TUI.

What `v0.1.0` does **not** have yet is full upstream battle-testing for the shell, Linux core tools, POSIX filesystem edge cases, and native Windows/macOS execution. Closing those exact gaps is the entire focus of the roadmap below.

---

## Honest Current Status (`v0.1.0` Baseline)

| Area | Status Today | What's Verified | What's Missing |
| :--- | :--- | :--- | :--- |
| **Core Rust Crates (8 crates)** | Built | `fmt`, `clippy -D warnings`, `doc -D warnings`, 203+ unit/integration tests, 0 `unsafe` in workspace crates, 0 panics in lib `src/` | `cargo audit` CI run, native Windows/macOS test runs |
| **Python 3 (`python3.wasm`)** | Built (`3.14.10`) | **Real upstream CPython `Lib/test`:** 313/433 modules pass, 0 unexpected failures | Shrink non-kernel skips; test real pure-Python packages (`pytest`, `pyyaml`, `jinja2`, `click`) |
| **Bash / POSIX Shell** | Built (`brush-parser` AST + VFS evaluator) | 95 custom starter cases (91 passed, 4 expected skips) | **Real upstream Oils spec suite (~2,000+ cases) & GNU Bash `tests/run-all`** |
| **Linux Core Tools (`uutils`, `grep`, `sed`, `awk`, `find`, `jq`, `tar`)** | Built (real `.wasm` packs) | 58 custom starter cases (44 passed, 14 expected skips) | **Real upstream GNU coreutils / `uutils`, GNU grep/sed/awk/find, and `jq` test suites** |
| **Faux Linux VFS (`/proc`, `/sys`, `/dev`, `sudo`, host mounts)** | Built | Unit, property, and security/escape tests on Linux | **`pjdfstest`-style POSIX VFS compliance suite** + native Windows/macOS host-mount testing |
| **Security & Vault (`potemkin-net`, `potemkin-vault`)** | Built | SSRF/redirect/quota tests, AEAD tamper tests, multi-encoding egress redaction tests | Independent red-team/fuzzing pass + `cargo audit` |
| **Embedding (`fluers` / Faber Studio) & `potemkin-tui`** | Built | Embedding guide, 4 examples, 4-pane TUI verified in `TestBackend` & PTY | Live integration inside Faber Studio with real `faberd` RPC bridge |

---

## Phase A — Real Official Bash & POSIX Shell Conformance (Top Priority)

**Goal:** Stop relying on 95 hand-written shell tests. Run the actual industry-standard shell test suites directly inside Potemkin and fix every real bug they uncover.

- [ ] **R1.1 — Oils (`oils-for-unix`) Spec Test Suite:**
  - Fetch/pin the upstream Oils `spec/*.test.sh` corpus (~2,000+ POSIX & Bash behavioral tests covering quoting, word splitting, `IFS`, arrays, associative arrays, parameter expansion, globbing, `extglob`, redirections, heredocs, process substitution, traps, subshells, functions, `local`, `set -e`/`-u`/`-o pipefail`, arithmetic, `[[ ... ]]`, and builtins).
  - Build a Potemkin runner harness that parses and executes Oils `.test.sh` assertions directly inside Potemkin (comparing against Bash/POSIX expected outputs).
  - Maintain a strict, audited `oils_expected_skips.toml` containing **only** genuinely WASI/sandbox-impossible kernel behaviors (e.g., real OS job control `SIGTSTP`/`fg`/`bg`, real kernel `fork` PIDs).
  - Iterate until **0 unexpected failures** across the full POSIX + Bash spec subset.
- [ ] **R1.2 — GNU Bash Upstream Test Suite (`tests/run-all`):**
  - Pin an upstream GNU Bash source release and run its `tests/*.tests` scripts inside Potemkin (with coreutils + text packs mounted) against GNU Bash's golden `.right` outputs.
  - Fix shell parser/evaluator/builtin divergences surfaced by GNU Bash tests; record any unsupported interactive/job-control tests in an audited skip file.
- [ ] **R1.3 — POSIX `sh` Portability Suite (`yash` / `modernish` / POSIX.1-2017 subset):**
  - Run strict POSIX shell mode checks so portable `#!/bin/sh` scripts behave identically to Linux.

---

## Phase B — Real Official Linux Coreutils & CLI Tool Conformance

**Goal:** Prove that the compiled Linux userland (`coreutils.wasm`, `find`, `xargs`, `grep`, `sed`, `awk`, `diff`, `cmp`, `jq`/`jaq`, `tar`/`gzip`/`zip`) behaves like real Linux when hit by upstream test suites—and fix every VFS/WASI edge case those suites expose.

- [ ] **R2.1 — Upstream GNU Coreutils & `uutils/coreutils` Test Suites:**
  - Run upstream shell-based tests for core file, stream, and metadata tools (`cp`, `mv`, `rm`, `ln`, `mkdir`, `rmdir`, `ls`, `stat`, `chmod`, `touch`, `cat`, `head`, `tail`, `wc`, `sort`, `uniq`, `cut`, `tr`, `tee`, `dd`, `base64`, `sha256sum`, `mktemp`, `readlink`, `realpath`, `du`, `env`, `printf`, `seq`, `split`).
  - Fix underlying `potemkin-vfs` and WASI preview1/preview2 adapter edge cases (error codes, flags, symlink handling, directory iteration, truncation, permissions).
- [ ] **R2.2 — Upstream Text, Search, Diff & JSON Suites:**
  - Run upstream test cases for **`grep`**, **`sed`**, **`awk`**, **`findutils` (`find`, `xargs`)**, **`diffutils` (`diff`, `cmp`)**, and **`jq` / `jaq` (`.test` files)** inside Potemkin.
  - Verify complex real-world multi-stage pipelines (`find -print0 | xargs -0 grep | sed | awk | sort | uniq | jq`) under backpressure and large inputs.
- [ ] **R2.3 — Archive & Audio Pack Stress Tests:**
  - Test `tar`/`gzip`/`zip` against nested archives, symlinks, zip-slip / path-traversal attacks, and round-trip binary integrity.
  - Test `audio.wasm` against real WAV/MP3/FLAC/OGG fixtures (probing, trimming, resampling, mixing, normalization).

---

## Phase C — True Faux-Linux Filesystem & System Semantics

**Goal:** Make the virtual Linux environment hold up under strict POSIX filesystem and system-probe torture testing.

- [ ] **R3.1 — POSIX Filesystem Rules Suite (`pjdfstest`-style):**
  - Port and run POSIX filesystem semantics checks across both `MemoryMount` and `HostMount`:
    - Open-file `unlink` (file remains readable/writable via open fd until last fd closes)
    - Atomic `rename` (file-over-file, empty-dir-over-empty-dir, `ENOTEMPTY`, `EISDIR`, `ENOTDIR`, cross-mount `EXDEV`)
    - `O_CREAT | O_EXCL`, `O_TRUNC`, `O_APPEND`, `O_NOFOLLOW`, `O_DIRECTORY`
    - Symlink resolution, relative symlinks, dangling symlinks, `ELOOP` depth limit, `stat` vs `lstat`
    - Hardlink `nlink` reference counting, `chmod`/`umask`, `ReadOnly` mount enforcement (`EROFS` even under virtual `uid=0`)
- [ ] **R3.2 — Synthetic Linux Telemetry Coherence:**
  - Verify `df`, `du`, `mount`, `lsblk`, `free`, `nproc`, `ps`, `uptime`, `id`, `whoami`, `uname -a`, `/proc/mounts`, `/proc/meminfo`, `/proc/cpuinfo`, `/proc/self/*`, `/sys/block/*`, and `/dev/{null,zero,urandom,stdin,stdout,stderr,fd/*}` stay 100% consistent with each other and leak zero host hardware/paths/users.

---

## Phase D — CPython 3 Deepening & Real-World Python Ecosystem

**Goal:** Push CPython inside Potemkin beyond `313/433` passing `Lib/test` modules and prove real everyday AI Python workflows work seamlessly.

- [ ] **R4.1 — Audit & Shrink `cpython_expected_skips.toml`:**
  - Review every non-kernel skip in `crates/potemkin-tests/fixtures/conformance/cpython/cpython_expected_skips.toml` (especially VFS/time/path/tar/socket edge cases) and fix every fixable failure inside Potemkin.
- [ ] **R4.2 — Real Pure-Python Package Smoke Suite:**
  - Install/mount and run popular pure-Python packages (`pytest`, `pyyaml`, `jinja2`, `click`, `packaging`) inside Potemkin via the wheelhouse workflow.
- [ ] **R4.3 — Python ↔ Bash ↔ Host Bridge Stress Tests:**
  - Verify nested `bash -> python3 -> subprocess -> bash -> coreutils / host-bridge`, streaming large outputs, policy-blocked vs allowed HTTPS requests with `ProtectedSecret` header injection, and hard timeout/OOM recovery.

---

## Phase E — Native 3-OS Parity (Windows, macOS & Linux CI)

**Goal:** Prove Potemkin delivers the exact same fake Linux on Windows, macOS, and Linux—not just "probably compiles".

- [ ] **R5.1 — Native GitHub Actions CI Matrix:**
  - Run full workspace tests, `HostMount` confinement/symlink-escape tests, golden parity transcripts, and conformance suites natively on `ubuntu-latest`, `macos-latest`, and `windows-latest`.
  - Verify Windows-specific edge cases (`\` vs `/`, drive letters `C:\`, UNC paths `\\?\`, case-insensitive host NTFS behind case-sensitive virtual POSIX paths, CRLF vs LF).
- [ ] **R5.2 — Automated Security & Dependency Gates:**
  - Run `cargo audit` and `cargo deny` on every CI run.
  - Add fuzz targets (`cargo-fuzz`) for `VfsPath` normalization, `SecretRedactor` chunk boundaries, `AllowlistPolicy` URL/IP parsing, and archive extraction.

---

## Phase F — Real-World Embedding & Future Extensions

**Goal:** Prove Potemkin in real production use inside **Faber Studio** / **`fluers`**, and keep the VFS cleanly extensible.

- [ ] **R6.1 — Faber Studio / `fluers` Integration:**
  - Embed `potemkin` into `fluers` / Faber Studio using a real `faberd` RPC `HostCommandBridge` (`/usr/bin/faber`), `ExecLimits::audio_safe()`, and isolated sandbox workspace folders.
  - Verify zero audio dropouts or UI stalls under heavy Python/bash/audio sandbox workloads.
- [ ] **R6.2 — Pack Distribution & Startup Performance:**
  - Add release packaging & optional download/checksum verification for sidecar `.wasm` packs (including optional trimmed FFmpeg pack) and benchmark cold vs `.cwasm`-cached startup across all 3 OSes.
- [ ] **R6.3 — Optional Future `panfuse` Mount Backend:**
  - Implement an optional `panfuse`-backed `VfsMount` adapter (kept behind a separate crate or feature flag) if host-visible virtual mounts or advanced storage layers are needed later—keeping base Potemkin zero-FUSE by default.
