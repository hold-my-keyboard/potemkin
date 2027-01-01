# Potemkin

An embeddable Rust sandbox and AI harness that gives AI agents a self-contained **fake Linux environment** (Bash, ~80 Linux CLI tools, real Python 3.14, and optional audio tools) powered by Wasmtime—with **no Docker, no FUSE drivers, no host Python, and no raw access to your computer**.

Built so apps like **Faber Studio** (via **`fluers`**) can give an AI real shell and Python power without handing it keys to the user's machine.

> **Why the name?** A *Potemkin village* is a carefully constructed facade that looks completely real from the inside. To an AI agent inside Potemkin, it's just a normal Linux box (`/home`, `/tmp`, `/etc`, `/proc`, `/sys`, `/dev`, `bash`, `python3`, `grep`, `sudo`). Behind the scenes, every folder, network request, environment variable, secret, CPU limit, and opt-in host tool is controlled by your app.

---

## Honest Status (`v0.1.0` + unreleased conformance/audio/browser work)

Potemkin is a **working early release (`v0.1.0`)**, built and tested on Linux (plus a working **browser Wasm** target via `potemkin-web`). Here is exactly what works today, what the real upstream test suites measured, and what still needs work:

### What works today
- **Modular 9-crate Rust workspace + browser crate** (Edition 2024, zero `unsafe` in workspace crates, zero `.unwrap()`/`.expect()`/`panic!()` in non-test library `src/`).
- **Virtual Linux filesystem (`potemkin-vfs`):** Confined disk-backed sandboxes (`.sandbox_dir(...)` / `--sandbox-dir` puts `/home/<user>`, `/tmp`, `/var`, and `/workspace` straight on your SSD so huge files use zero RAM and persist across sessions) or optional unbounded in-memory mode, synthetic `/proc`, `/sys`, and `/dev` (including `/dev/dsp`), passwordless fake `sudo`, portable in-memory `snapshot`/`restore`, and arbitrary confined host mounts (`ReadOnly` / `ReadWrite` via `cap-std`). Read-only mounts stay read-only even under virtual `uid=0`.
- **100% configurable limits (off by default):** Every resource cap (`max_memory_bytes`, `wall_timeout`, `max_output_bytes`, `max_processes`, `max_subshell_depth`, in-memory quotas) is `Option<...>` and defaults to **`None` (unbounded)**. Enable only the caps you want via builder setters, CLI flags, or presets like `ExecLimits::audio_safe()` / `ExecLimits::conservative()`. *(Note: standard 32-bit Wasm guests still have the WebAssembly spec 4 GiB per-process linear memory limit.)*
- **Host audio I/O (`potemkin-audio`):** Pluggable `AudioBackend` with `NullAudioBackend` (default headless), `CaptureAudioBackend` (tests + browser Web Audio queue), and optional `CpalAudioBackend` (`system-audio` feature / `--system-audio` on desktop). Microphone capture (`arecord`) is **denied by default** (`allow_capture: false`), device names are redacted, and synthetic `/dev/dsp` plus `/usr/bin/{aplay,play,speaker-test,arecord}` work out of the box.
- **Browser support (`crates/potemkin-web` + `web/`):** Runs Potemkin faux Linux and the **same `bash.wasm` binary** directly in the browser (`wasm32-unknown-unknown`, **752 KB** release adapter) with live shell, VFS browser + file preview, `localStorage` snapshot/restore, Web Audio playback (`speaker-test`, `aplay`), policy-gated mic toggle, and synchronous WASI Preview 1 tool dispatch (`web/wasi-p1.js`, verified with `echo '{"a":42}' | jq .a` → `42` inside `bash.wasm`).
- **Network firewall (`potemkin-net`):** Default-deny outbound policy with domain/CIDR allowlists, post-DNS IP pinning (blocks SSRF and DNS rebinding), redirect-hop checks, byte/rate limits, and audit events.
- **Secrets & vault (`potemkin-vault`):** Never inherits raw host `std::env`. Supports tiered env config (synthetic Linux defaults → global Potemkin profile → per-sandbox overrides), a real per-sandbox KV/secret store, optional at-rest encryption (`Argon2id` + `XChaCha20-Poly1305`), opaque `ProtectedSecret` handles reconstructed only at approved host boundaries, and a streaming redactor that scrubs raw/base64/URL/hex/JSON-escaped secrets from every output going back to the AI.
- **Wasmtime runtime, real Bash & host bridges (`potemkin-runtime` + `packs/bash`):** Real Bash-compatible shell (`brush-core 0.6.0` + `brush-builtins 0.3.0`) compiled to **`bash.wasm`** (`4.4 MB`) runs **completely inside Wasmtime** (and inside the browser via `web/wasi-p1.js`), routing external tools, `sudo`, `chmod`, audio commands, and opt-in host bridges (`ExternalBinaryBridge`, `FaberRpcBridge`, `BlenderBridge`) through Potemkin's `potemkin_proc` sandbox bridge. *(Falls back to the embedded host `ShellEngine` only when `bash.wasm` is not loaded.)*
- **Real compiled Wasm tool packs (`potemkin-packs` + `packs/`):** Reproducible build scripts and SHA-256 verified manifests for:
  - `uutils/coreutils` (`coreutils.wasm`, ~80 tools)
  - Text, search & JSON tools (`find`, `xargs`, `grep`, `sed`, `awk`, `diff`/`cmp`, `jaq`/`jq`)
  - Archive tools (`tar`, `gzip`, `zip`)
  - Pure-Rust audio CLI pack (`symphonia`, `hound`, `rubato`) + optional FFmpeg build recipe
  - **CPython `3.14.10`** (`python3.wasm` + stdlib)
- **Clean AI harness & demo TUI (`potemkin-harness`, `potemkin`, `potemkin-tui`):** Clean 5-tool surface (`bash`, `python`, `read_file`, `write_file`, `list_files`) with zero TUI or LLM-client dependencies in the 8 library crates, plus a 4-pane `ratatui` terminal cockpit with OpenAI/Anthropic/local LLM streaming, masked vault unlock, and `--system-audio`.

### Measured upstream conformance results (Linux)
- **CPython `3.14.10` `Lib/test`:** **313 / 433 modules pass**, 0 unexpected failures (skips are audited WASI kernel limits like `fork`, `multiprocessing`, and `ctypes`).
- **POSIX VFS (`conformance_posix_fs`, `pjdfstest`-style):** **3 / 3 suites pass** (`MemoryMount`, `HostMount` RW/RO, cross-mount `EXDEV`, and `/dev`/`/proc`/`/sys` coherence).
- **GNU coreutils `9.13` behavioral checks (inside `bash.wasm`):** **20 / 20 checks pass** (including `ls`, `cp`, `mv`, `rm`, `ln`, `chmod`, `stat`, `sort`, `uniq`, `cut`, `tr`, `wc`, `head`, `tail`, `base64`, `sha256sum`, `seq`, `split`, `basename`, `dirname`).
- **Upstream `jqlang/jq` (`jq-1.8.2` `jq.test` vs `jaq.wasm`):** **339 / 525 passed**, 186 failed, 19 `%%FAIL` skipped.
- **Upstream Oils (`oils-for-unix`) spec suite (inside `bash.wasm`, 36 suites, 1,097 cases):** **609 / 781 runnable passed** (+35 vs host shell), 172 failed (88 output diff, 73 exit-code diff, 9 timeout, 2 Wasm crash safely contained), 316 skipped.
- **Upstream GNU Bash `5.2.37` (inside `bash.wasm`, 28 suites):** **2 / 28 suites exact match** (`invert`, `strip`), 26 diff/error (23 output/wording diffs, 2 timeouts on `set-e` and `test`, 1 Wasm crash on `redir` safely contained inside Wasmtime).
- **Cross-platform CI:** Built and verified on Linux and browser (`wasm32-unknown-unknown`) so far. Native Windows and macOS runtime test runs (especially Windows host-mount confinement and CRLF/case-sensitivity edge cases) are still ahead.
- **Security audit tool:** `cargo audit` has not been run yet on this build machine (`cargo-audit` is not installed locally).

---

## Workspace Layout

```text
potemkin-tui (demo 4-pane terminal app + LLM harness + vault unlock + --system-audio)
  └──► potemkin (facade crate: Potemkin::builder() for Faber Studio / fluers)
        ├──► potemkin-harness  (5 AI tools, redacted ExecEvent stream, snapshots)
        ├──► potemkin-packs    (SHA-256 verified Wasm pack loader & .cwasm cache)
        └──► potemkin-runtime  (Wasmtime, shell, virtual procs, Python, audio CLI & host bridges)
              ├──► potemkin-vfs   (virtual Linux FS, confined host mounts, /proc /sys /dev)
              ├──► potemkin-net   (default-deny firewall, SSRF guard, audit)
              ├──► potemkin-vault (env profiles, KV store, AEAD lock, secret redactor)
              └──► potemkin-audio (AudioBackend, AudioPolicy, WAV I/O, optional cpal backend)

potemkin-web (standalone wasm32-unknown-unknown browser crate + web/ Web Audio & WASI p1 UI)
  └──► potemkin-vfs (no host-fs), potemkin-net (no native-http), potemkin-vault, potemkin-audio (no cpal)
```

---

## Quick Start

### Run the verification gates
```bash
./scripts/gate.sh
```

### Run the browser faux-Linux app
```bash
./scripts/build-web.sh
node web/serve.mjs
# Open http://127.0.0.1:4173
```

### Run full upstream conformance sweeps
```bash
./scripts/fetch-conformance.sh
POTEMKIN_FULL_CONFORMANCE=1 cargo test -p potemkin-tests --test conformance_oils -- --nocapture
POTEMKIN_FULL_CONFORMANCE=1 cargo test -p potemkin-tests --test conformance_gnu_bash -- --nocapture
POTEMKIN_FULL_CONFORMANCE=1 cargo test -p potemkin-tests --test conformance_upstream_tools -- --nocapture
cargo test -p potemkin-tests --test conformance_posix_fs -- --nocapture
```

### Run the demo TUI or a one-shot sandbox command
```bash
# Interactive 4-pane TUI (mock LLM by default; offline network unless --allow-host is passed)
# Add --system-audio to route aplay/play/speaker-test/arecord to host speakers/mic via cpal
cargo run -p potemkin-tui -- --pack coreutils,text,python3

# One-shot bash script using a disk-backed sandbox dir (zero RAM file storage, persists on SSD)
cargo run -p potemkin-tui -- --sandbox-dir ./my-sandbox --pack coreutils,python3 \
  exec "ls -la /workspace && python3 -c 'print(2 + 2)'"
```

Pass `--provider openai` (or `anthropic` / `local`) with `--api-key-env <VAR>` to connect a live model. The host API key is never passed into the sandbox.

### Embed in a Rust app (e.g. `fluers` / Faber Studio)
```rust
use potemkin::{NetworkPresets, Potemkin};

let session = Potemkin::builder()
    .user("faber")
    .sandbox_dir("./sandboxes/faber-01") // /home, /tmp, /var, /workspace straight on disk
    .network(NetworkPresets::offline())
    .mount_ro("/samples", "./samples")
    // All limits default to unbounded (`None`); opt in if you want caps:
    // .limits(ExecLimits::audio_safe())
    .build()
    .await?;

let out = session.exec_bash("uname -a && ls /samples").await?;
println!("{}", String::from_utf8_lossy(&out.stdout));
```

See [docs/EMBEDDING.md](docs/EMBEDDING.md) for feature flags, host bridges, `ProtectedSecret` handles, and snapshot/restore details.

---

## Documentation

- **[ROADMAP-PLAN.md](ROADMAP-PLAN.md)** — Honest status snapshot and the plan to pass real upstream Oils/GNU Bash, GNU coreutils, `pjdfstest`, and 3-OS CI suites.
- **[CHANGELOG.md](CHANGELOG.md)** — Release history (`v0.1.0` and unreleased plans).
- **[docs/EMBEDDING.md](docs/EMBEDDING.md)** — Integration guide for embedding Potemkin into `fluers` / Faber Studio.
- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — Crate boundaries, trait contracts, faux-Linux layout, vault design, and host bridges.
- **[docs/PLAN.md](docs/PLAN.md)** — Original v0.1.0 phased build checklist and completion record.
- **[docs/TEAMWORK.md](docs/TEAMWORK.md)** — Multi-agent wave layout and mandatory Rust engineering rules.

---

## License

Dual-licensed under either of:

- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- **MIT License** ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.
