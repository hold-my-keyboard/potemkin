# Potemkin

> A convincing faux-Linux world in a box—powered by Wasmtime, embeddable in any Rust app, identical across Linux, macOS, and Windows.

**Potemkin** is a modular, cross-platform POSIX execution sandbox and AI harness built in Rust for embedding into applications like **Faber Studio** and **fluers**. To an AI agent inside, it looks and behaves like a real Linux environment (`/home`, `/tmp`, `/usr/bin`, bash, Rust coreutils, full CPython 3, pipes, standard POSIX errors). Behind the curtain, every filesystem mount, network socket, resource cap, and opt-in host-bridged tool is strictly stage-managed by the host.

## Core Design Goals

- **Zero host runtime dependencies:** Pure Rust + Wasmtime + modular Wasm tool packs—no Docker, no FUSE drivers, no system Python.
- **Identical faux Linux on all 3 OSes:** Deterministic POSIX paths (`/`), virtual permissions/symlinks, faux user/home, and consistent CLI tools on Linux, macOS, and Windows.
- **Host-controlled networking & VFS:** Default-deny network policy (allowlists, SSRF blocks, byte/rate limits, audit hooks) and pluggable VFS mounts (in-memory, read-only, scoped host, copy-on-write transactional overlays).
- **Three-tier `/usr/bin` command dispatch:** Built-in Rust utilities, sandboxed Wasm guest binaries (`uutils`, `python3.wasm`, audio/FFmpeg packs), and opt-in cross-platform **host bridges** (e.g., `faber`, `blender`) exposed seamlessly inside bash/Python.
- **Conformance-driven:** Validated against real upstream Bash/POSIX, coreutils, and CPython (`Lib/test`) test suites.
- **Dogfooded TUI harness:** Includes `potemkin-tui`, a rich TUI + AI harness built exclusively on the public library crates.

## Planned Workspace Layout

```text
potemkin-tui (demo TUI + built-in AI harness + optional vault unlock)
  └──► potemkin (ergonomic facade crate for Faber Studio / fluers)
        ├──► potemkin-harness  (AI tool schemas, streaming events, session API)
        ├──► potemkin-packs    (modular Wasm packs: uutils, CPython 3, audio/FFmpeg)
        └──► potemkin-runtime  (Wasmtime engine, shell, virtual procs, host bridges, limits)
              ├──► potemkin-vfs   (POSIX VFS, mounts, CoW overlays, /proc /sys /dev)
              ├──► potemkin-net   (network policy, DNS/IP/HTTP mediation, rate caps, audit)
              └──► potemkin-vault (global/sandbox env profiles, KV store, optional at-rest encryption)
```

## Documentation & `/teamwork` Prep

- **[docs/PLAN.md](docs/PLAN.md)** — Phased implementation roadmap (`P0.1`–`P7.5`), conformance gates, risk register, and the canonical living progress checklist.
- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — Concrete Rust trait contracts (`VfsMount`, `NetworkPolicy`, `CommandProvider`, `HostCommandBridge`), faux-Linux layout, CoW workflow, Python bridges, and target `fluers` / Faber Studio embedder API.
- **[docs/TEAMWORK.md](docs/TEAMWORK.md)** — Wave-by-wave `/teamwork` kickoff playbook, non-overlapping crate ownership lanes, and mandatory Rust quality gates.

### Resuming Later
Open this repo, start `/teamwork`, and point the coordinator at `docs/TEAMWORK.md`, `docs/ARCHITECTURE.md`, and `docs/PLAN.md` starting from the first unchecked phase (`Phase 0`).
