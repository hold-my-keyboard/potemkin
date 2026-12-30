# Potemkin — Architecture & Phased Implementation Plan

> **Canonical living plan & progress checklist.** Prepared for multi-agent `/teamwork` execution.
> Companion docs: [ARCHITECTURE.md](ARCHITECTURE.md) (Rust trait contracts & embedder API) · [TEAMWORK.md](TEAMWORK.md) (wave schedule & worker briefs).
> Update checkboxes in this document only after all verification gates pass on `main`.

---

## 1. Mission & Product Constraints

Potemkin provides an **embeddable, cross-platform faux-Linux POSIX sandbox and AI harness** in Rust so AI agents inside host applications (primary target: **Faber Studio** via **fluers**) get safe, genuine `bash` + Rust coreutils + full `python3` + optional media/host-bridged tools on **Linux, macOS, and Windows**.

### Non-Negotiable Principles
1. **Zero external host requirements:** No Docker, no kernel FUSE drivers, no system Python, no root privileges. Everything ships as Rust crates + Wasmtime + modular Wasm packs.
2. **Real-time & UI host safety (Faber Studio constraint):** Guest execution never blocks host UI or real-time audio (`faberd`) threads. Every execution enforces hard Wasmtime linear memory limits, fuel/epoch preemption, stdout/stderr caps, wall-clock timeouts, and immediate cancellation.
3. **Identical faux Linux on Windows, macOS, and Linux:** Every spun-up instance gets a normal default Linux subsystem (standard FHS tree, default user + `/home/<user>`, wide-open passwordless virtual `sudo` inside the sandbox, arbitrary host mounts at any path like `/data` or `/home/<user>/project`, and coherent synthetic `/proc`, `/sys`, `/dev`, and drive/device telemetry). Host OS quirks and real host hardware/drives never leak across boundaries.
4. **Strict one-way crate modularity:** Core crates (`vfs`, `net`, `runtime`, `packs`, `harness`, `potemkin`) contain **zero** TUI or LLM-provider dependencies. `fluers` embeds only the layers and packs it wants.
5. **Bidirectional default-deny & prompt-injection resilience:** Empty VFS except explicit mounts; **zero raw host env inheritance**; tiered global Potemkin profile + per-sandbox KV/secret store where strong-security keys (`ProtectedSecret`) **never reach the AI model raw** (exposed only as metadata + opaque handles reconstructed strictly at approved host network/bridge boundaries, backed by a streaming LLM egress redactor replacing raw/encoded leaks with `[REDACTED:<KEY_NAME>]`); **optional at-rest AEAD encryption** (`Argon2id` + `XChaCha20-Poly1305`) so persisted sandbox files and keys stay opaque even to a rogue AI on the host until unlocked; deny-all network unless explicitly allowed; opt-in host bridges with path translation, arg validation, and scrubbed env.
6. **Conformance-driven Definition of Done:** Quality is measured by running upstream **POSIX/Bash**, **coreutils**, and **CPython `Lib/test`** suites directly inside Potemkin, plus adversarial sandbox-escape tests.

### Rust Engineering Standards (Mandatory for All Crates & Workers)
- **Edition & Resolver:** Rust `edition = "2024"`, workspace `resolver = "3"`, `rustfmt.toml` (`max_width = 100`).
- **Panic-free library code:** Zero `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()` in non-test code under `src/` across all library crates. Propagate typed errors via `Result` (`thiserror`).
- **Minimal public API:** Default to private or `pub(crate)`. Expose only intentional external contracts.
- **Strict `unsafe` hygiene:** Avoid `unsafe`; any unavoidable `unsafe` block/impl requires an adjacent `// SAFETY:` proof (and `# Safety` docs on `unsafe fn`).
- **Deterministic verification gates before marking any task done:**
  - `cargo clippy --workspace --all-targets --all-features -- -D warnings`
  - `cargo test --workspace`
  - `cargo doc --workspace --no-deps`
  - `cargo audit` (report explicitly if missing)

---

## 2. Workspace Architecture & Crate Ownership Map

Each crate has strict single-responsibility boundaries so `/teamwork` workers can own crates in parallel without merge conflicts.

```text
potemkin-tui (bin: ratatui demo + built-in AI harness + optional vault unlock)
     └──► potemkin (facade crate: clean builder API for fluers / Faber Studio)
             ├──► potemkin-harness (LLM tool schemas, streaming ExecEvents, session state)
             ├──► potemkin-packs   (Wasm pack loader, SHA-256 manifests, uutils, CPython, audio)
             └──► potemkin-runtime (Wasmtime engine, WASI bindings, shell, virtual procs, bridges)
                     ├──► potemkin-vfs   (POSIX VFS, mounts, CoW overlays, /proc /sys /dev)
                     ├──► potemkin-net   (NetworkPolicy trait, DNS/IP/HTTP mediation, caps, audit)
                     └──► potemkin-vault (global/sandbox env profiles, KV store, optional AEAD lock)
```

| Crate | Path | Responsibility | Depends On (Internal) |
| :--- | :--- | :--- | :--- |
| `potemkin-vfs` | `crates/potemkin-vfs` | Virtual POSIX FS, mount table, `MemoryMount`, scoped host mounts, `CopyOnWriteMount` + diff/commit/rollback, `/proc`, `/sys`, `/dev`, faux `/home` & `/etc`, virtual perms/symlinks | *(none)* |
| `potemkin-net` | `crates/potemkin-net` | `NetworkPolicy` trait, default-deny engine, domain/CIDR allow/deny, SSRF/private-IP guard, byte & rate caps, HTTP/TLS proxy & secret-injection hooks, audit sink | *(none)* |
| `potemkin-vault` | `crates/potemkin-vault` | Global Potemkin env/config profile, per-sandbox KV & secret store (`GuestVisible` vs `ProtectedSecret` opaque handles + `SecretMetadata`), streaming LLM egress `SecretRedactor`, optional at-rest AEAD container encryption (`Argon2id` + `XChaCha20-Poly1305` + `zeroize`) | *(none)* |
| `potemkin-runtime` | `crates/potemkin-runtime` | Wasmtime `Engine` + module cache, WASI preview1/2 host adapters wired to `vfs` & `net`, layered env resolution via `vault`, shell evaluator, virtual fd/pipe/process manager, `CommandProvider` (built-in / Wasm / `HostCommandBridge`), resource limits & cancellation | `potemkin-vfs`, `potemkin-net`, `potemkin-vault` |
| `potemkin-packs` | `crates/potemkin-packs` | Pack manifest format, SHA-256 verification, precompiled `.cwasm` caching, build/fetch recipes for `uutils/coreutils`, CPython 3 (`wasm32-wasip1`), optional audio/FFmpeg packs | `potemkin-vfs`, `potemkin-runtime` |
| `potemkin-harness` | `crates/potemkin-harness` | AI-facing session & tool layer (`bash`, `python`, file ops, VFS diff/commit), JSON tool schemas, structured streaming event bus (`ExecEvent`), `fluers` integration helpers | `potemkin-vfs`, `potemkin-net`, `potemkin-vault`, `potemkin-runtime`, `potemkin-packs` |
| `potemkin` | `crates/potemkin` | Thin ergonomic facade re-exporting stable builder/session API (`Potemkin::builder()...`) with feature flags (`python`, `coreutils`, `audio`, `ffmpeg`, `vault-crypto`, `harness`) | `potemkin-vfs`, `potemkin-net`, `potemkin-vault`, `potemkin-runtime`, `potemkin-packs`, `potemkin-harness` |
| `potemkin-tui` | `crates/potemkin-tui` | Standalone `ratatui` TUI + pluggable LLM harness dogfooding the public `potemkin` API (chat, terminal, VFS/CoW diff inspector, live network/bridge audit monitor, interactive vault unlock prompt) | `potemkin` |

---

## 3. Core Technical Decisions & Risk Register

| Frontier | Decision / Strategy | Key Risk & Mitigation |
| :--- | :--- | :--- |
| **Shell Engine** | Evaluate `brush-core` (`0.6.x`) VFS/process hookability in a dedicated Phase 2 spike; if `brush-core` couples tightly to host `std::fs`/`std::process`, reuse `brush-parser` (Bash AST) with a Potemkin-native async POSIX/Bash evaluator backed directly by `potemkin-vfs` and virtual processes. | **Risk:** Host OS leakage on Windows or awkward `fork` semantics. **Mitigation:** Spike gate in `P2.1` verifies zero host `std::fs`/`std::process` calls before full buildout. |
| **Wasm Runtime Target** | Pin `wasmtime` (`52.x`) + `wasmtime-wasi` + `wasmtime-wasi-http`, supporting both **`wasm32-wasip1`** (needed for Tier-2 CPython 3 & many C/WASI builds) and **`wasm32-wasip2`** (Rust components & `uutils`). | **Risk:** WASI preview1 vs preview2 divergence in VFS/sockets. **Mitigation:** Centralize all host VFS/network logic in `potemkin-vfs`/`potemkin-net` and bridge both preview1 & preview2 adapters to the same core traits. |
| **Virtual Process & Pipes** | In-process async virtual process spawner with per-process virtual fd tables (`stdin`/`stdout`/`stderr`/extra fds), bounded async pipes, subshell state cloning (cwd, env, umask, shell vars), and cooperative cancellation. | **Risk:** Deadlocks on pipe backpressure or runaway subshell recursion. **Mitigation:** Bounded pipe buffers, concurrent stage tasks in pipelines, hard max-process/depth cap per session. |
| **Python `subprocess` & Networking** | Compile/bundle CPython 3 (`wasm32-wasip1`) with read-only stdlib mounted at `/usr/lib/python3.x`. Route Python `socket`/`urllib`/`http.client` through `potemkin-net` (via WASI sockets/HTTP + thin sitecustomize/shim where WASI lacks POSIX socket parity). Bridge `subprocess`/`os.system` into Potemkin's `CommandProvider`. | **Risk:** Stock WASI CPython disables `subprocess` and some `socket` features. **Mitigation:** Track exact gaps in Phase 4; add small host-import WASI extension (`potemkin:proc` / `potemkin:net`) + minimal Python stdlib hook/patch kept cleanly versioned in `packs/python/`. |
| **Host-Bridged Tools** | Uniform `CommandProvider` trait registers host bridges at `/usr/bin/<name>`. Every call validates args/policy, translates allowed VFS paths to staged host paths, scrubs env vars, runs under timeout, and syncs outputs back to VFS. | **Risk:** Path traversal or arbitrary command execution via bridged binary flags (e.g., Blender `--python-expr`). **Mitigation:** Per-bridge typed policy & argument allow/deny rules; bridges are disabled by default and opt-in per embedder. |
| **Faber Studio Safety** | All execution runs on a dedicated Tokio/blocking worker pool with explicit Wasmtime `StoreLimits`, epoch ticker thread for instant interruption, and optional `CopyOnWriteMount` for project directories. | **Risk:** Memory/CPU spikes affecting live audio or corrupting open `.faber` project files. **Mitigation:** Hard memory cap + epoch preemption + CoW transactional staging by default for mounted workspaces. |

---

## 4. Teamwork Coordination Rules

When executing this plan with `/teamwork`:
- **Contract-first phasing:** Phase 0 locks shared trait signatures (`Vfs`, `Mount`, `NetworkPolicy`, `CommandProvider`, `ExecEvent`) before parallel lanes start. Workers must not break cross-crate trait signatures without coordinator approval.
- **File ownership boundaries:** Each worker owns strictly its assigned crate directory (`crates/<crate>/`) and its unit/integration tests. Shared root files (`Cargo.toml`, `docs/PLAN.md`) are updated by the coordinator (or a single designated merge step).
- **One canonical checklist:** Every task ID below (`P0.1` .. `P7.6`) maps 1:1 to a discrete deliverable with an explicit verification criterion. Check off `[x]` only after all Rust gates pass.

---

## 5. Phased Roadmap & Progress Checklist

### Phase 0 — Workspace Bootstrap & Shared Trait Contracts
**Goal:** Compiling, lint-clean Cargo workspace with locked cross-crate traits, CI/gate script, and zero stub warnings so Phase 1 lanes can run fully in parallel.
**Parallelism:** Sequential bootstrap (1 worker).

- [ ] **P0.1** Initialize Cargo workspace (`Cargo.toml`, `edition = "2024"`, `resolver = "3"`, pinned workspace deps: `wasmtime`, `wasmtime-wasi`, `wasmtime-wasi-http`, `tokio`, `thiserror`, `tracing`, `serde`, `serde_json`, `ratatui`, `clap`).
- [ ] **P0.2** Scaffold all 8 crates (`potemkin-vfs`, `potemkin-net`, `potemkin-vault`, `potemkin-runtime`, `potemkin-packs`, `potemkin-harness`, `potemkin`, `potemkin-tui`) with minimal public module structure and workspace lints (`clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::todo`, `clippy::unimplemented` denied in lib code).
- [ ] **P0.3** Define and freeze v0.1 core trait contracts & error types:
  - `potemkin-vfs`: `VfsPath`, `OpenFlags`, `Metadata`, `FileType`, `DirEntry`, `VfsMount`, `VfsError` (mapped to POSIX `Errno`).
  - `potemkin-net`: `NetworkPolicy`, `NetRequest`, `NetDecision`, `NetLimits`, `NetAuditEvent`, `NetError`.
  - `potemkin-vault`: `GlobalProfile`, `EnvPolicy`, `KvStore`, `SecretVisibility` (`GuestVisible` | `ProtectedSecret`), `SecretMetadata`, `SecretRedactor`, `VaultLockMode`, `VaultError`.
  - `potemkin-runtime`: `CommandProvider`, `ExecRequest`, `ExecOutput`, `ExecLimits`, `ProcessContext`, `HostCommandBridge`.
  - `potemkin-harness`: `ExecEvent`, `ToolDefinition`, `SessionConfig`.
- [ ] **P0.4** Add `scripts/gate.sh` (runs `fmt --check`, `clippy --workspace --all-targets --all-features -- -D warnings`, `test --workspace`, `doc --workspace --no-deps`, `cargo audit`) and GitHub Actions workflow template for Linux, macOS, and Windows.
- [ ] **P0.5** **Phase 0 Gate:** All crates compile cleanly and `scripts/gate.sh` passes green.

---

### Phase 1 — Core Isolation Engines (VFS, Network Policy, Vault/KV, Wasmtime Core)
**Goal:** Rock-solid sandbox primitives—isolated POSIX VFS, default-deny host network mediation, layered env/KV store with optional at-rest encryption, and resource-bounded Wasmtime execution—tested independently and together.
**Parallelism:** **4 independent `/teamwork` lanes** (zero overlapping files).

#### Lane 1A — Virtual POSIX Filesystem (`potemkin-vfs`)
- [ ] **P1.1** Implement strict POSIX path canonicalizer (`VfsPath`): always `/`-separated, case-sensitive, `.`/`..` normalization, NUL-byte rejection, zero host-OS path separator leakage on Windows.
- [ ] **P1.2** Implement `MemoryMount`: full in-memory inode tree supporting files, directories, symlinks, hardlinks, virtual UID/GID/mode bits (`chmod`, `umask`), timestamps, rename atomicity, and `stat`/`lstat`.
- [ ] **P1.3** Implement `HostMount` (`ReadOnly` and `ReadWrite`): maps a virtual mountpoint to a host directory using `cap-std`/canonical boundary checks with strict symlink-escape protection across Linux, macOS, and Windows.
- [ ] **P1.4** Implement `CopyOnWriteMount`: layered overlay over any base mount (whiteouts for deletes, upper-layer writes) with `diff()` (added/modified/deleted summary + byte diffs), `commit()`, and `rollback()` for safe Faber Studio workspace editing.
- [ ] **P1.5** Implement `VirtualRoot` arbitrary-path mount router (allowing host mounts at `/data`, `/home/<user>/...`, `/workspace`, etc.) + default faux Linux subsystem bootstrap:
  - Standard FHS tree (`/bin`, `/usr`, `/etc`, `/var`, `/opt`, `/mnt`, `/root`, `/tmp`, `/home/<user>` with default dotfiles)
  - `DevFsMount`: `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random`, `/dev/stdin`, `/dev/stdout`, `/dev/stderr`, `/dev/fd/*`, `/dev/tty`, and synthetic block-device stubs matching active mounts
  - `ProcFsMount` & `SysFsMount`: dynamic `/proc/mounts`, `/proc/meminfo` (reflecting `ExecLimits`), `/proc/cpuinfo`, `/proc/uptime`, `/proc/version`, `/proc/self/*`, `/sys/block/*`, `/sys/devices/system/cpu/*` + `statvfs` quota reporting for `df`/`mount`/`lsblk`
  - Synthetic `/etc/*`: `os-release`, `hostname`, `passwd`, `group`, `sudoers` (`NOPASSWD: ALL`), `hosts`, `resolv.conf`, `mtab`
- [ ] **P1.6** Comprehensive unit + property tests for `potemkin-vfs` (symlink loops, `..` traversal escapes, arbitrary nested host mountpoints like `/home/user/data`, CoW whiteouts/commits, cross-mount renames `EXDEV`, permission bits, `statvfs` / `/proc/mounts` consistency, and verifying `ReadOnly` host mounts stay `EROFS` even under virtual `uid=0`).

#### Lane 1B — Host Network Policy & Mediation (`potemkin-net`)
- [ ] **P1.7** Implement `PolicyEngine` (default-deny): ordered allow/deny rules by exact host, wildcard domain (`*.example.com`), CIDR/IP range, port, and protocol (TCP/UDP/HTTP/HTTPS).
- [ ] **P1.8** Implement SSRF & local-network protection: block loopback (`127.0.0.0/8`, `::1`), RFC 1918 private ranges, link-local (`169.254.0.0/16`, `fe80::/10`), and cloud metadata IPs by default (post-DNS resolution check to defeat DNS rebinding).
- [ ] **P1.9** Implement traffic governance: per-session & per-connection byte quotas (TX/RX), request rate limiting (token bucket), max concurrent sockets, connect/idle timeouts, and structured `NetAuditEvent` emission.
- [ ] **P1.10** Implement HTTP/HTTPS mediation layer (request/response header inspection/stripping, URL path rules, and scoped `ProtectedSecret` handle reconstruction / auth header injection strictly on allowlisted `(domain, path)` targets).
- [ ] **P1.11** Comprehensive unit & mock-server tests for `potemkin-net` (allow/deny precedence, DNS rebinding rejection, quota cutoff, audit log completeness).

#### Lane 1C — Wasmtime Execution Core (`potemkin-runtime`)
- [ ] **P1.12** Implement `WasmEngine` wrapper over `wasmtime` (`52.x`): shared `Engine` with epoch interruption enabled, compiled module LRU/disk cache (`.cwasm`), and explicit `StoreLimits` (memory, tables, instances).
- [ ] **P1.13** Implement WASI preview1 & preview2 VFS host adapters routing every WASI file/dir/fd syscall directly into `potemkin-vfs` (zero direct host-OS preopens bypassing `potemkin-vfs`).
- [ ] **P1.14** Implement WASI sockets & `wasi:http` host adapters routing all DNS, TCP/UDP, and HTTP traffic through `potemkin-net`, translating policy denials to clean POSIX errors (`ECONNREFUSED`/`EHOSTUNREACH`).
- [ ] **P1.15** Implement audio-safe async runner: dedicated worker pool, epoch-ticker timeout/cancellation enforcement, bounded stdout/stderr capture + live streaming channel.
- [ ] **P1.16** Integration tests executing real tiny `wasm32-wasip1` and `wasm32-wasip2` test fixtures: file I/O against `potemkin-vfs`, blocked vs allowed network calls, infinite-loop epoch kill, and OOM memory cap recovery.
#### Lane 1D — Layered Env Profiles, Sandbox KV Store & Optional Encryption (`potemkin-vault`)
- [ ] **P1.18** Implement `GlobalProfile` (host-level safe Potemkin config/env defaults stored independently of raw host `std::env`) + `EnvPolicy` precedence layering (synthetic Linux defaults → global Potemkin profile → per-sandbox KV/overrides → explicit cherry-picked host mappings).
- [ ] **P1.19** Implement `SandboxVault` real KV & secret store supporting `GuestVisible` vs `ProtectedSecret` (opaque handles `{{POTEMKIN_SECRET:<NAME>}}` + `SecretMetadata` safe for AI prompts, boundary-only secret reconstruction for approved hosts/bridges, atomic persistence, and `zeroize`-on-drop for key/secret material).
- [ ] **P1.20** Implement streaming `SecretRedactor` for all outbound AI/harness surfaces (`stdout`, `stderr`, `read_file`, `vfs_diff`, `ExecEvent`, error strings): scrubs every registered `ProtectedSecret` across raw, Base64, URL-encoded, hex, and JSON-escaped forms into `[REDACTED:<KEY_NAME>]` across chunk boundaries so raw secrets never reach the AI model even if echoed back by an external API.
- [ ] **P1.21** Implement optional at-rest container encryption (`VaultLockMode::Unlocked` default; `EncryptedPassphrase` using `Argon2id` + `XChaCha20-Poly1305` AEAD; `EncryptedKeyProvider` for caller/OS-keyring keys) covering persisted KV entries and serialized VFS snapshots/overlays—requiring unlock before mounting or reading.
- [ ] **P1.22** Unit, streaming-chunk & tamper tests for `potemkin-vault` (wrong passphrase rejection, ciphertext tamper detection, zero plaintext leakage on disk when locked, `ProtectedSecret` never serialized into guest env maps, handle reconstruction refused on unapproved hosts, and multi-chunk split-boundary redaction tests for raw/base64/URL/hex encodings).

- [ ] **P1.17** **Phase 1 Gate:** All 4 lanes merged; full workspace gates green; zero host leaks and encrypted vault lock/unlock verified in integration tests.

---

### Phase 2 — Faux Linux Shell, Pipelines & Unified Command Dispatch
**Goal:** A POSIX/Bash-compatible shell running completely inside the faux Linux VFS, supporting pipes, redirects, subshells, variables, and unified `/usr/bin` dispatch across built-ins, Wasm binaries, and opt-in host bridges.
**Parallelism:** `P2.1` spike first, then **2 parallel lanes** (Shell/Process engine + Host Bridge subsystem).

- [ ] **P2.1** **Spike Gate:** Prototype `brush-core` (`0.6.x`) integration vs `brush-parser` + custom Potemkin evaluator. Record decision ADR in `docs/adr/001-shell-engine.md` proving zero host `std::fs`/`std::process` usage on Linux & Windows.
- [ ] **P2.2** Implement virtual process, environment & fd model: strict zero-host-env-inheritance (`EnvPolicy` with synthetic Linux defaults + explicit cherry-pick/remap APIs), per-process cwd, env, umask, virtual PID/PPID, fd table (`0`, `1`, `2`, custom fds), bounded async pipes, file redirections (`<`, `>`, `>>`, `2>&1`, `<>`, heredocs `<<`, herestrings `<<<`).
- [ ] **P2.3** Implement shell execution features: pipelines (`|`, `pipefail`), logical lists (`&&`, `||`, `;`), subshells `(...)`, command substitution `$(...)`, quoting/expansion (`$VAR`, `${VAR:-default}`, globbing against `potemkin-vfs`, arithmetic `$((...))`), functions, loops (`for`, `while`, `until`), conditionals (`if`, `case`, `[[ ... ]]`, `[ ... ]`), `trap`/`exit`/`return`.
- [ ] **P2.4** Implement core shell builtins & virtual Linux system commands:
  - Standard builtins: `cd`, `pwd`, `export`, `unset`, `local`, `set`, `shopt`, `read`, `echo`, `printf`, `test`/`[`, `true`, `false`, `which`/`type`/`command`, `umask`, `alias`, `source`/`.`, `eval`, `exec`, `shift`
  - Synthetic Linux identity, privilege & telemetry commands wired directly to `potemkin-vfs` / virtual process table: passwordless wide-open virtual `sudo` & `su` (elevates to virtual `uid=0` inside the sandbox while strictly enforcing host `ReadOnly` mount & network boundaries), `id`, `whoami`, `groups`, `uname`, `hostname`, `nproc`, `uptime`, `ps`, `free`, `df`, `mount`, `lsblk` (returning coherent synthetic drives/mounts/devices with zero host leakage)
- [ ] **P2.5** Implement unified `CommandRegistry` mapped into `/bin` and `/usr/bin` (with `PATH` resolution, shebang `#!/usr/bin/env python3` and `#!/bin/bash` dispatch, executable bit checks).
- [ ] **P2.6** Implement `HostCommandBridge` framework:
  - Cross-platform host binary / in-process async Rust handler abstraction
  - Virtual-to-host path translation (strictly limited to explicitly permitted VFS mounts, staging via temp dir for memory/CoW mounts and syncing outputs back)
  - Per-bridge arg allow/deny policy, scrubbed host environment, timeout/cancellation, and audit events
- [ ] **P2.7** Integration tests covering complex shell scripts, multi-stage pipes (`wasm -> builtin -> wasm -> host-bridge`), subshell isolation, shebang execution, and cancellation mid-pipeline.
- [ ] **P2.8** **Phase 2 Gate:** Shell + process manager + host bridge pass all tests and workspace gates.

---

### Phase 3 — Rust Linux Userland Packs (`potemkin-packs`: Coreutils & CLI Tools)
**Goal:** A complete, reproducible, modular Wasm Linux userland (`uutils/coreutils` + text/search/JSON/archive tools) mounted into `/usr/bin` with fast cached startup.
**Parallelism:** **2 parallel lanes** (Pack loader/manifest infra + Wasm tool build pipelines).

#### Lane 3A — Pack Registry & Artifact Infrastructure (`potemkin-packs`)
- [ ] **P3.1** Define `PackManifest` schema (pack ID, version, WASI target, SHA-256 digests, binary-to-`/usr/bin/*` symlink map, read-only data overlay mounts, license metadata).
- [ ] **P3.2** Implement `PackLoader`: loads embedded/bundled or disk-cached packs, verifies SHA-256, mounts symlinks + read-only assets into `potemkin-vfs`, and precompiles/caches Wasmtime `.cwasm` artifacts keyed by engine fingerprint.
- [ ] **P3.3** Support lazy module instantiation & multi-call dispatch (`argv[0]` routing for single multi-call `coreutils.wasm` binary to minimize disk/memory footprint).

#### Lane 3B — Wasm Userland Pack Builds (`packs/`)
- [ ] **P3.4** Create reproducible build recipe for **Coreutils Pack** (`uutils/coreutils` compiled to WASI as multi-call binary covering `ls`, `cat`, `cp`, `mv`, `rm`, `mkdir`, `rmdir`, `touch`, `head`, `tail`, `wc`, `sort`, `uniq`, `cut`, `tr`, `tee`, `chmod`, `ln`, `readlink`, `realpath`, `stat`, `du`, `env`, `seq`, `basename`, `dirname`, `mktemp`, `base64`, `sha256sum`, `md5sum`, `date`, `sleep`, `yes`, `od`, `xxd`/hexdump, etc.).
- [ ] **P3.5** Create reproducible build recipes for **Search / Diff / Text Pack**: `uutils/findutils` (`find`, `xargs`), `uutils/diffutils` (`diff`, `cmp`), `grep`/`ripgrep`-compatible search, `sed`, `awk` (WASI-compiled Rust or pure-C `mawk`/`awk`), and `jaq`/`jq` JSON CLI.
- [ ] **P3.6** Add **Archive & Compression Pack** (`tar`, `gzip`/`gunzip`, `zip`/`unzip` in pure Rust/WASI) so agents can inspect and build archives safely inside the VFS.
- [ ] **P3.7** Benchmark cold & warm pack startup latency and verify multi-call `coreutils.wasm` runs cleanly on Linux, macOS, and Windows.
- [ ] **P3.8** **Phase 3 Gate:** A realistic Linux shell pipeline (`find | xargs grep | sort | uniq | jq`) runs end-to-end purely inside Potemkin Wasmtime with zero host binaries invoked.

---

### Phase 4 — Full CPython 3 Inside Wasmtime
**Goal:** Genuine CPython 3 (`python3`) running inside Wasmtime, seamlessly callable from bash (and vice versa), with stdlib, virtual site-packages, policy-controlled networking, and `subprocess` support.
**Parallelism:** **2 parallel lanes** (CPython WASI build & packaging + Runtime/stdlib integration shims).

- [ ] **P4.1** Create reproducible CPython 3 (`wasm32-wasip1`, Python 3.12/3.13+) build & packaging script (`packs/python/`) bundling `python3.wasm` + pruned/complete stdlib (`Lib/`) mounted read-only at `/usr/lib/python3.x`.
- [ ] **P4.2** Wire Python environment defaults (`PYTHONHOME`, `PYTHONPATH`, `PYTHONDONTWRITEBYTECODE` or `/tmp` pycache, UTF-8 mode, `/home/<user>/.local/lib/python3.x/site-packages` writable overlay).
- [ ] **P4.3** Implement **Python ↔ Potemkin Process Bridge**: expose a minimal host import (`potemkin:proc`) + thin Python `sitecustomize.py` / `_potemkin_subprocess` adapter so `subprocess.run`, `subprocess.Popen`, `os.system`, and `os.popen` inside Wasm Python spawn Potemkin virtual processes (bash, coreutils, host bridges) with full pipes & exit codes.
- [ ] **P4.4** Implement **Python ↔ `potemkin-net` Bridge**: verify `socket`, `http.client`, `urllib.request`, and TLS (`ssl` / host-mediated HTTPS adapter) obey `potemkin-net` allowlists, SSRF blocks, rate limits, and audit logging identically to native Python.
- [ ] **P4.5** Document & implement pure-Python wheel/package installation workflow (offline wheelhouse mount or policy-gated install into `/home/<user>/.local`) plus roadmap hook for statically linked WASI C extensions (e.g., `numpy`).
- [ ] **P4.6** End-to-end tests: bash piping into `python3 -c ...`, `#!/usr/bin/env python3` scripts, Python calling `subprocess.run(["grep", ...])`, Python reading/writing CoW workspace files, Python HTTP blocked vs allowed by `potemkin-net`, and infinite-loop/OOM Python safely terminated without crashing host.
- [ ] **P4.7** **Phase 4 Gate:** Full bash ↔ Python bidirectional workflows pass all tests and workspace gates.

---

### Phase 5 — Upstream Conformance Suites, Security Audit & Cross-Platform Parity
**Goal:** Drive POSIX, shell, coreutils, and Python compatibility to production grade using real upstream test suites and adversarial security tests across all 3 OSes.
**Parallelism:** **4 independent `/teamwork` lanes** (Shell suite, Coreutils suite, CPython `regrtest`, Security/Cross-platform suite).

#### Lane 5A — Shell & POSIX Conformance
- [ ] **P5.1** Build conformance test harness (`tests/conformance/shell/`) running upstream POSIX `sh` tests + Oil/Osh spec suite + GNU bash compatibility cases inside Potemkin.
- [ ] **P5.2** Maintain versioned `expected_skips.toml` (only explicitly justified kernel-impossible features); iteratively fix shell/VFS/fd bugs until **0 unexpected failures**.

#### Lane 5B — Coreutils Conformance
- [ ] **P5.3** Build conformance runner (`tests/conformance/coreutils/`) running `uutils/coreutils` & GNU coreutils behavioral test suites inside Potemkin.
- [ ] **P5.4** Fix VFS metadata/symlink/permission/pipe edge cases surfaced by tests until **0 unexpected failures**.

#### Lane 5C — CPython `Lib/test` (`regrtest`) Conformance
- [ ] **P5.5** Build automated runner executing CPython's upstream `Lib/test` suite inside Potemkin Wasmtime, generating machine-readable pass/fail/skip reports.
- [ ] **P5.6** Maintain audited `cpython_expected_skips.toml` (strictly scoped to genuinely unsupported WASI kernel features such as `os.fork`, `AF_UNIX`, `multiprocessing`, `ctypes` native dlopen) and fix all other failures until **0 unexpected failures**.

#### Lane 5D — Adversarial Security & Cross-Platform Parity
- [ ] **P5.7** Build security & escape test suite (`tests/security/`):
  - Path traversal (`../../etc/passwd`, Windows `C:\` / `\\?\` / UNC injection, NUL bytes)
  - Symlink escape (pre-existing & newly created symlinks pointing outside host mounts)
  - Resource exhaustion (CPU spin loop, memory bomb, fork/subshell bomb, pipe deadlock, huge stdout flood, disk/inode exhaustion in `MemoryMount`)
  - Network bypass (raw IP SSRF, IPv6-mapped IPv4 `::ffff:127.0.0.1`, DNS rebinding, redirect-to-localhost)
  - Prompt-injection & bidirectional secret exfiltration (`env`, `printenv`, `/proc/self/environ`, Python `os.environ`, base64/hex/URL-encoded echo attempts, echo-server header reflection, unapproved-host handle exfiltration, host-bridge env dump—asserting zero raw host env vars or `ProtectedSecret` bytes ever escape to guest stdout or AI tool outputs, always returning `[REDACTED:<KEY_NAME>]`; plus host-side scan verifying locked encrypted sandbox containers contain zero plaintext KV secrets or VFS file contents on disk)
  - Host-bridge argument injection & env-var exfiltration
- [ ] **P5.8** Cross-platform parity CI verification: run identical golden transcripts on **Linux, macOS, and Windows** asserting byte-for-byte identical stdout, stderr, exit codes, and VFS diffs.
- [ ] **P5.9** **Phase 5 Gate:** All conformance suites report 0 unexpected failures, security suite passes 100%, and 3-OS CI is green.

---

### Phase 6 — Media Packs, Host Bridges & Faber Studio / `fluers` Integration
**Goal:** Ship optional audio/media Wasm packs, reference host bridges, and the clean embeddable `potemkin` + `potemkin-harness` API ready to drop into Faber Studio and `fluers`.
**Parallelism:** **3 parallel lanes** (Media packs, Host-bridge adapters, `potemkin`/`potemkin-harness` API).

#### Lane 6A — Optional Audio & Media Wasm Packs
- [ ] **P6.1** Build **Audio CLI Pack** (pure Rust WASI tools built on `symphonia`, `hound`, `rubato` + WASI-compiled `sox`/`lame`/`flac`/`opus-tools` with hardware audio backends disabled) for fast WAV/MP3/FLAC/OGG probing, trimming, resampling, and conversion.
- [ ] **P6.2** Build optional **FFmpeg WASI Pack** (trimmed audio/image/video codec profile, `--disable-asm`, `--disable-pthreads`) gated behind opt-in pack loading so base embedders pay zero binary size overhead.

#### Lane 6B — Reference Cross-Platform Host Bridges
- [ ] **P6.3** Implement reusable `ExternalBinaryBridge` helper (cross-platform binary discovery on Linux/macOS/Windows, argument schema validation, path staging, timeout enforcement).
- [ ] **P6.4** Implement reference **Faber Studio IPC/CLI bridge** example (showing how an embedder registers `/usr/bin/faber` backed by an in-process async Rust handler without spawning any OS process).
- [ ] **P6.5** Implement optional reference **Blender headless bridge** example (`blender -b` strictly scoped to staged workspace files with disallowed script flags configurable by policy).

#### Lane 6C — Embeddable Facade & AI Harness (`potemkin` + `potemkin-harness`)
- [ ] **P6.6** Build ergonomic `Potemkin::builder()` facade in `crates/potemkin`: mount presets, network policy presets (`offline()`, `allow_domains(...)`), pack selection, resource profiles (`faber_audio_safe()`), and host-bridge registration.
- [ ] **P6.7** Implement `potemkin-harness`:
  - Provider-agnostic tool definitions & JSON schemas (`bash`, `python`, `read_file`, `write_file`, `list_files`, `vfs_diff`)
  - Structured async `ExecEvent` stream (stdout/stderr deltas, process start/exit, VFS changes, network allow/block events, bridge invocations) routed unconditionally through `potemkin-vault::SecretRedactor` before leaving the harness, plus `secret_metadata()` exposure so the AI knows available key names/handles without ever seeing raw key material
  - Session lifecycle: create, persist/snapshot VFS state, CoW diff preview, commit/discard workspace edits, clean drop/shutdown
- [ ] **P6.8** Write `fluers` embedding guide & minimal working example (`examples/embed_minimal.rs`, `examples/faber_cow_workflow.rs`).
- [ ] **P6.9** **Phase 6 Gate:** External integration example embeds `potemkin` with zero TUI/LLM deps, runs audio + Python + CoW diff/commit + bridged command cleanly, and passes all workspace gates.

---

### Phase 7 — Rich TUI & Out-of-the-Box AI Harness (`potemkin-tui`)
**Goal:** Ship a polished, interactive `ratatui` TUI + AI agent harness built exclusively on the public `potemkin` crate—serving as both a live showcase and day-to-day dogfooding cockpit.
**Parallelism:** **2 parallel lanes** (LLM client/agent loop + `ratatui` UI/inspection panes).

- [ ] **P7.1** Implement pluggable LLM client adapter inside `potemkin-tui` (OpenAI-compatible & Anthropic APIs, local OpenAI-compatible endpoints like llama.cpp/Ollama, streaming tool calls, API key via env/config—never exposed inside the sandbox!).
- [ ] **P7.2** Implement `ratatui` layout & interaction:
  - **Agent & Chat Pane:** streaming assistant messages, tool-call cards, approve/reject controls for host bridges or CoW commits
  - **Live Sandbox Shell Pane:** interactive faux-Linux terminal & real-time streaming command output + instant cancel (`Ctrl-C` / kill button)
  - **VFS & CoW Diff Inspector:** tree view of `/workspace`, `/home`, `/tmp` with live colorized diff of pending CoW edits and one-key commit/rollback
  - **Security & Network Audit Pane:** live feed of allowed/blocked network requests, byte counters, CPU/fuel/memory gauges, and host-bridge invocations
- [ ] **P7.3** Add CLI flags (`potemkin-tui --workspace ./dir --cow --allow-host ... --pack coreutils,python,audio --bridge ... --vault ./sandbox.vault` with interactive masked passphrase prompt when locked) and headless scripting mode (`potemkin-tui exec ...`) for quick testing.
- [ ] **P7.4** Visual & interactive verification: run rendered TUI across resize/scroll/key-input scenarios, capture screenshots/terminal frames, and visually inspect for layout/clipping/color/input regressions.
- [ ] **P7.5** **Phase 7 Gate:** End-to-end live AI session executes multi-step bash + Python + audio/file workflows in `potemkin-tui`, blocks disallowed network/FS escapes visibly in the audit pane, and passes all workspace gates (`clippy`, `test`, `doc`, `audit`).

---

## 6. Quick Progress Rollup

| Phase | Scope | Status |
| :--- | :--- | :--- |
| **Phase 0** | Workspace bootstrap, trait contracts, lints & CI gates | `Not Started` |
| **Phase 1** | Core isolation (`potemkin-vfs`, `potemkin-net`, `potemkin-runtime` Wasmtime) | `Not Started` |
| **Phase 2** | Faux Linux shell, virtual processes/pipes, `HostCommandBridge` | `Not Started` |
| **Phase 3** | Rust Linux userland packs (`uutils`, search/diff/JSON/archive) | `Not Started` |
| **Phase 4** | Full CPython 3 in Wasmtime + `subprocess`/network bridges | `Not Started` |
| **Phase 5** | Upstream conformance suites (Shell, Coreutils, CPython) + security + 3-OS parity | `Not Started` |
| **Phase 6** | Audio/FFmpeg packs, reference bridges, `potemkin` + `potemkin-harness` (`fluers` ready) | `Not Started` |
| **Phase 7** | Rich `potemkin-tui` + built-in AI harness demo | `Not Started` |
