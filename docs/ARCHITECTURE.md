# Potemkin — Architecture & Interface Contracts

> Concrete crate boundaries, Rust trait sketches, and data flows so Phase 0 can lock APIs cleanly and Phase 1+ `/teamwork` lanes can build in parallel without interface drift.

---

## 1. Why Potemkin Exists

Every application embedding an AI agent (e.g., **Faber Studio** via **fluers**) faces an awkward binary choice:
1. **Hand-roll dozens of bespoke JSON tools** — brittle, high maintenance, and constantly missing basic glue (filtering, piping, scripting, batch transforms).
2. **Give the agent raw host `bash` / `python3`** — dangerous (unbounded disk, secrets, network, destructive commands) and broken cross-platform (Windows PowerShell/paths/missing coreutils vs macOS BSD vs Linux GNU).

**Potemkin** creates a third option: an **embeddable, deterministic faux-Linux environment** inside Wasmtime that looks 100% real to the AI on Linux, macOS, and Windows, while the host retains absolute control over every file, packet, CPU cycle, memory byte, and opt-in host tool.

---

## 2. High-Level Runtime Topology

```text
┌───────────────────────────────────────────────────────────────────────────┐
│ Host Application (Faber Studio / fluers / potemkin-tui)                   │
│                                                                           │
│  Potemkin Session (potemkin + potemkin-harness)                           │
│   ├── Mount Policy ──────► potemkin-vfs (VirtualRoot, CoW, /proc /sys)    │
│   ├── Net Policy ────────► potemkin-net (default-deny, SSRF, caps, audit) │
│   ├── Env & Secrets ─────► potemkin-vault (global/sandbox KV, AEAD lock)  │
│   ├── Tool Packs ────────► potemkin-packs (uutils, python3.wasm, audio)   │
│   └── Opt-in Bridges ────► HostCommandBridge (/usr/bin/faber, blender)    │
│                                                                           │
│  ┌──────────────────── potemkin-runtime (worker pool) ──────────────────┐ │
│  │  Shell Evaluator (POSIX/Bash)                                        │ │
│  │   └── Virtual Process & Pipe Manager (virtual PIDs, fds, subshells)  │ │
│  │        ├── Built-in Rust Commands                                    │ │
│  │        ├── Wasmtime Sandbox (fuel/epoch + StoreLimits)               │ │
│  │        │     ├── coreutils.wasm (uutils multi-call)                  │ │
│  │        │     ├── python3.wasm (CPython 3 + stdlib + proc/net bridge) │ │
│  │        │     └── optional audio / ffmpeg .wasm packs                 │ │
│  │        └── HostCommandBridge (path-translated, scrubbed, audited)    │ │
│  └──────────────────────────────────────────────────────────────────────┘ │
└───────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Core Trait Contracts (v0.1 Reference)

> These signatures are the blueprint for Phase 0 (`P0.3`). All library crates must remain panic-free (`Result<T, E>`, zero `.unwrap()`/`.expect()`/`panic!()` in `src/`) and keep implementation details `pub(crate)`.

### 3.1 `potemkin-vfs`

```rust
/// Normalized, case-sensitive POSIX path always starting with `/`.
/// Rejects NUL bytes and collapses `.`/`..` without ever touching host OS path semantics.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VfsPath(String);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PosixErrno {
    Eperm, Enoent, Eio, Ebadf, Eacces, Eexist, Exdev,
    Enotdir, Eisdir, Einval, Enospc, Erofs, Eloop, Enametoolong, Enotempty,
}

#[derive(Clone, Debug)]
pub struct Metadata {
    pub file_type: FileType, // File, Dir, Symlink, CharDevice, Fifo
    pub len: u64,
    pub mode: u32,           // POSIX permission bits (e.g. 0o755, 0o644)
    pub uid: u32,
    pub gid: u32,
    pub readonly: bool,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub ino: u64,
    pub nlink: u32,
}

pub trait VfsMount: Send + Sync {
    fn open(&self, rel: &VfsPath, flags: OpenFlags) -> Result<Box<dyn VfsFile>, VfsError>;
    fn stat(&self, rel: &VfsPath, follow_symlinks: bool) -> Result<Metadata, VfsError>;
    fn read_dir(&self, rel: &VfsPath) -> Result<Vec<DirEntry>, VfsError>;
    fn mkdir(&self, rel: &VfsPath, mode: u32) -> Result<(), VfsError>;
    fn unlink(&self, rel: &VfsPath) -> Result<(), VfsError>;
    fn rmdir(&self, rel: &VfsPath) -> Result<(), VfsError>;
    fn rename(&self, from: &VfsPath, to: &VfsPath) -> Result<(), VfsError>;
    fn symlink(&self, target: &str, link: &VfsPath) -> Result<(), VfsError>;
    fn readlink(&self, rel: &VfsPath) -> Result<String, VfsError>;
    fn set_mode(&self, rel: &VfsPath, mode: u32) -> Result<(), VfsError>;
}
```

#### Standard Faux Linux Root Layout & Arbitrary Host Mounts
Every Potemkin instance boots with a complete, normal-looking default Linux userland, default user, and home directory—while allowing the embedder to mount host directories at **any** virtual path (e.g. `/data`, `/workspace`, `/home/<user>/project`, `/mnt/samples`) as `ReadOnly`, `ReadWrite`, or `CopyOnWriteMount`.

| Virtual Path | Default Backing | Purpose |
| :--- | :--- | :--- |
| `/` | `MemoryMount` (FHS root skeleton) | Standard Linux FHS (`/bin`, `/usr`, `/etc`, `/var`, `/opt`, `/mnt`, `/root`, `/home`, `/tmp`) |
| `/bin`, `/usr/bin` | Pack-populated virtual executables + bridge stubs | `bash`, `sh`, `sudo`, `python3`, `uutils`, opt-in host bridges |
| `/usr/lib/python3.x` | Read-only pack overlay | CPython stdlib |
| `/etc` | Synthetic `MemoryMount` (writable inside sandbox) | `os-release`, `hostname`, `passwd`, `group`, `sudoers`, `hosts`, `resolv.conf`, `mtab` |
| `/proc` | **Dynamic `ProcFsMount`** | Live synthetic `/proc/mounts`, `/proc/meminfo`, `/proc/cpuinfo`, `/proc/uptime`, `/proc/version`, `/proc/self/{cwd,cmdline,exe,fd}`, `/proc/<pid>/*` |
| `/sys` | **Dynamic `SysFsMount`** | Minimal synthetic `/sys/block/*`, `/sys/class/*`, `/sys/devices/system/cpu/*` for device/drive enumeration |
| `/dev` | **Dynamic `DevFsMount`** | `/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random`, `/dev/stdin`, `/dev/stdout`, `/dev/stderr`, `/dev/fd/*`, `/dev/tty`, virtual block device stubs matching mounted drives |
| `/tmp`, `/var/tmp` | Bounded `MemoryMount` (size & inode quota) | Ephemeral scratch space |
| `/home/<user>` | Bounded `MemoryMount` (default `/home/user` or custom) | Normal Linux home (`.bashrc`, `.profile`, `.local`, `.config`, `.cache`) |
| *Custom host mounts* | `ReadOnly`, `ReadWrite`, or `CopyOnWriteMount` | Mounted anywhere the host chooses (`/data`, `/workspace`, `/home/<user>/project`, etc.) |

#### Coherent Synthetic Linux Probes ("Fake Normal Shit" Consistently)
Coreutils, Python libraries, and shell scripts routinely inspect drives, memory, CPUs, devices, and privileges. Potemkin exposes a **single consistent synthetic hardware/OS model** across `/proc`, `/sys`, `/dev`, and CLI tools—never leaking real host drives, host RAM, host usernames, or host interfaces:
- **Drives & mounts (`df`, `mount`, `findmnt`, `lsblk`, `/proc/mounts`, `/sys/block/*`):** Dynamically derived from Potemkin's actual mount table (`potemkin-rootfs` on `/`, `tmpfs` on `/tmp`, virtual `virtblk*` / `hostfs` entries for `/data` or `/home/<user>/project`) with accurate quota/usage stats (`statvfs`).
- **Memory & CPU (`free`, `nproc`, `lscpu`, `/proc/meminfo`, `/proc/cpuinfo`):** Reflects the sandbox's configured `ExecLimits` (e.g., configured memory ceiling and virtual CPU count), so tools auto-tune safely without assuming host RAM/cores.
- **Processes (`ps`, `uptime`, `/proc/<pid>/*`, `/proc/self/*`):** Reflects Potemkin's live virtual process table.
- **Passwordless virtual `sudo` / `su` / `id`:** Inside the sandbox, nothing is dangerous to the host—so `sudo` is wide open by default (`NOPASSWD: ALL` in `/etc/sudoers`), elevating the command to virtual `uid=0`/`gid=0` seamlessly so scripts calling `sudo ...` never stall on prompts or EACCES inside the faux root. **Hard host boundaries still hold unconditionally:** virtual `uid=0` can never write to a `ReadOnly` host mount (`EROFS`), bypass `potemkin-net` policy, escape mount boundaries, or override `ExecLimits`.

#### Copy-on-Write (`CopyOnWriteMount`) Workflow for Faber Studio
1. Host mounts a live project directory under `/workspace` wrapped in `CopyOnWriteMount`.
2. AI runs bash/Python freely; all creates, edits, renames, and deletes land in the upper in-memory/temp layer (deletes recorded as whiteouts). Live host files remain untouched.
3. Host calls `cow.diff()` to inspect added/modified/deleted files (surfaced in Faber UI or `potemkin-tui`).
4. Host calls `cow.commit()` (atomic apply to base mount) or `cow.rollback()` (instant clean discard).

---

### 3.2 `potemkin-net`

```rust
#[derive(Clone, Debug)]
pub enum NetDecision {
    Allow {
        limits: ConnectionLimits,
        /// Optional host-injected HTTP headers (e.g. API keys kept out of sandbox env).
        inject_headers: Vec<(String, String)>,
    },
    Deny {
        reason: String,
        posix_errno: NetErrno, // Econnrefused | Ehostunreach | Eacces
    },
}

#[async_trait::async_trait]
pub trait NetworkPolicy: Send + Sync {
    async fn evaluate_dns(&self, host: &str) -> NetDecision;
    async fn evaluate_connect(&self, req: &ConnectRequest) -> NetDecision;
    async fn evaluate_http(&self, req: &HttpRequestMeta) -> NetDecision;
    fn on_audit(&self, event: NetAuditEvent);
}
```

#### Bidirectional Isolation: Prompt-Injection Defense & Optional At-Rest Vault Encryption (`potemkin-vault`)
Potemkin protects **both directions** of the boundary—the host from a prompt-injected AI inside the sandbox, *and* persisted sandbox state/secrets from a rogue AI or scraper running on the host:

1. **Zero raw host env inheritance:** Host `std::env::vars()` (LLM API keys, `GITHUB_TOKEN`, cloud creds, `SSH_AUTH_SOCK`, host `PATH`/`HOME`/`USER`) is **never** automatically exposed inside the sandbox or `/proc/*/environ`.
2. **Three-tier Environment & Config Precedence (explicit, auditable):**
   - **Layer 1 — Synthetic Linux defaults:** `HOME=/home/<user>`, `USER=<user>`, `LOGNAME=<user>`, `SHELL=/bin/bash`, `PATH=/usr/local/bin:/usr/bin:/bin`, `TERM=xterm-256color`, `LANG=C.UTF-8`.
   - **Layer 2 — Global Potemkin profile (host user config, opt-in):** Safe shared defaults configured once for every sandbox spun up on that machine (e.g. git author, locale/TZ, preferred editor, default safe vars, shared pack/policy presets)—completely separate from raw host `std::env`.
   - **Layer 3 — Per-sandbox overrides & cherry-picked mappings:** Instance-specific env vars stored in the sandbox's KV store or passed via builder (`.env(k, v)`, `.env_from_host(k)`, `.env_map_from_host(host_k, guest_k)`).
3. **Built-in Sandbox KV & Secret Store (`potemkin-vault`) + Opaque Secret Handles & Egress Scrubbing:**
   - Every sandbox backs its per-sandbox env vars, config values, and API credentials in a typed KV store with explicit visibility & security classes:
     - `GuestVisible` — non-sensitive config materialized directly into the sandbox environment.
     - `ProtectedSecret` — flagged strong-security secrets (API keys, auth tokens, passwords, signing keys) that **never reach the AI model raw**:
       - **Metadata & opaque handle only:** The AI/harness sees only the key's name, description, and allowed scope (e.g., handle `{{POTEMKIN_SECRET:MY_API_KEY}}` or metadata listing `"MY_API_KEY" -> ["api.example.com"]`).
       - **Trusted-boundary reconstruction:** When the AI passes a handle in a network call (`potemkin-net`) or authorized `HostCommandBridge`, the host reconstructs the real value **only** at the trusted boundary and **only** when the target host/bridge matches the secret's allowlist (attempting to send the handle to an unapproved host or `echo` it fails/stays opaque).
       - **Streaming LLM Egress Redactor (`SecretRedactor`):** Every output stream crossing from Potemkin back to the AI model (`stdout`, `stderr`, `read_file`, `vfs_diff`, `ExecEvent`, error traces) is scrubbed for every registered `ProtectedSecret` (including raw, URL-encoded, Base64, hex, and JSON-escaped variants) and replaced with `[REDACTED:<KEY_NAME>]`—preserving metadata so the AI and harness stay coherent while guaranteeing raw secrets never enter the LLM context window (even if a remote server echoes headers back!).
   - All secret buffers and derived keys are wiped from memory on drop (`zeroize`).
4. **Optional At-Rest Sandbox Encryption (Off by Default):**
   - Ephemeral/dev sandboxes run with zero password friction by default.
   - Persisted sandboxes (VFS snapshots/overlays + per-sandbox KV store + env/secrets) can opt into **envelope encryption** (`Argon2id` KDF + `XChaCha20-Poly1305` AEAD, unlocked via interactive passphrase, host key callback, or OS keyring).
   - While locked, the sandbox container is opaque ciphertext on disk—so a rogue AI or untrusted process running on the host cannot mount, inspect, or harvest keys/files from the sandbox without unlocking it.
5. **Host-bridge scrubbing:** `HostCommandBridge` launches native tools with a scrubbed env by default (separate explicit per-bridge allowlist if needed), preventing prompt-injected args from dumping host secrets through a bridged binary.

```rust
pub enum SecretVisibility {
    /// Non-sensitive value materialized directly into the guest's POSIX environment.
    GuestVisible,
    /// Strong-security secret: raw bytes never reach the AI model.
    /// Exposed only as metadata + opaque handle (`{{POTEMKIN_SECRET:<NAME>}}`),
    /// reconstructed strictly at approved host network/bridge boundaries,
    /// and scrubbed from all outbound streams (`[REDACTED:<NAME>]`).
    ProtectedSecret {
        description: Option<String>,
        allowed_hosts: Vec<String>,
        allowed_bridges: Vec<String>,
    },
}

/// Metadata-only view safe to expose to the AI model and harness prompts.
pub struct SecretMetadata {
    pub name: String,
    pub handle: String, // e.g. "{{POTEMKIN_SECRET:ELEVENLABS_API_KEY}}"
    pub description: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub allowed_bridges: Vec<String>,
}

pub enum VaultLockMode {
    /// Default: unencrypted ephemeral or plaintext local store (zero unlock friction).
    Unlocked,
    /// Encrypted at rest (Argon2id + XChaCha20-Poly1305); requires unlock before mounting/reading.
    EncryptedPassphrase,
    /// Encrypted at rest using a caller-supplied 32-byte key / OS keyring provider.
    EncryptedKeyProvider,
}
```

#### Non-Negotiable Network Guardrails
- **Default-deny:** Empty policy denies all DNS, TCP, UDP, and HTTP traffic.
- **Post-resolution IP check:** Domain allowlists resolve DNS on the host, then re-validate every returned IP against blocked CIDR ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`, IPv4-mapped IPv6 `::ffff:*`) before connecting—defeating DNS rebinding and SSRF.
- **Secret isolation:** Embedders can inject auth headers at the host HTTP mediation boundary so API tokens never appear in sandbox environment variables or memory.

---

### 3.3 `potemkin-runtime`

#### Unified Three-Tier Command Dispatch
Every executable under `/bin` and `/usr/bin` resolves through one interface—completely indistinguishable to bash pipes, `which`, exit codes, or Python `subprocess`:

```rust
#[async_trait::async_trait]
pub trait CommandProvider: Send + Sync {
    /// Executable name (e.g. "python3", "grep", "faber", "blender").
    fn name(&self) -> &str;
    /// Spawn/run the command attached to the virtual process context (fds, cwd, env, vfs, net).
    async fn execute(&self, ctx: ProcessContext) -> Result<ExitStatus, RuntimeError>;
}
```

| Tier | Implementation | Examples | Isolation Boundary |
| :--- | :--- | :--- | :--- |
| **1. Built-in Rust** | Native async Rust operating strictly on `potemkin-vfs` | Shell builtins (`cd`, `export`, `test`, `printf`, `uname`) | Pure Rust + VFS traits |
| **2. Wasm Guest** | Wasmtime `Store` + WASI p1/p2 adapters wired to `vfs` & `net` | `coreutils.wasm`, `python3.wasm`, `sox.wasm`, `ffmpeg.wasm` | Wasmtime linear memory + epoch/fuel caps |
| **3. Host Bridge** | Opt-in `HostCommandBridge` registered by embedder | `/usr/bin/faber` (in-process RPC), `/usr/bin/blender` (scoped native binary) | Explicit arg policy + staged VFS path translation + env scrub + timeout |

#### Host Bridge Path Staging Contract
When an embedder registers an external native binary via `HostCommandBridge`:
1. Bridge parses/validates args against a typed per-tool policy (rejecting disallowed flags, e.g. arbitrary code execution switches if locked down).
2. Virtual paths referencing permitted mounts (e.g. `/workspace/mix.wav`) are mapped to host paths—or materialized into a per-invocation temp staging dir when backed by `MemoryMount` or `CopyOnWriteMount`.
3. Native process runs with a **scrubbed environment**, fixed working directory, stdout/stderr byte caps, and wall-clock timeout.
4. Modified/created files in the staging dir are synced back into `potemkin-vfs` before returning the exit code.

#### Audio-Safe Resource Limits (`ExecLimits`)
- `max_memory_bytes`: Hard Wasmtime `StoreLimits` linear memory ceiling per guest instance.
- `wall_timeout`: Enforced via Wasmtime epoch interruption ticker (preempts tight infinite loops in milliseconds without OS thread killing).
- `max_output_bytes`: Hard cap on buffered stdout/stderr (with clean truncation marker + streaming backpressure).
- `max_processes` & `max_subshell_depth`: Prevents fork/subshell bombs.
- `worker_threads`: Dedicated background Tokio/blocking pool completely isolated from Faber Studio's real-time audio and UI threads.

---

### 3.4 Python ↔ Potemkin Bridges (Phase 4 Design)

Stock `wasm32-wasip1` CPython disables `subprocess` and lacks full POSIX BSD socket coverage. Potemkin closes those gaps cleanly without maintaining a massive CPython fork:
1. **Process bridge (`potemkin:proc`):** Expose a small Wasmtime host import allowing a guest to request virtual process execution through the parent session's `CommandRegistry` (inheriting the exact same VFS, `NetworkPolicy`, remaining timeout, and `max_processes` budget). A tiny read-only `sitecustomize.py` wires `subprocess.Popen` / `os.system` to this host import.
2. **Network bridge (`potemkin:net`):** Route WASI sockets and high-level HTTP/TLS requests through `potemkin-net`. Where WASI preview1 lacks TLS/cert-store support inside CPython's `ssl` module, provide a host-mediated TLS socket/HTTP transport so `urllib.request` / `http.client` / `requests` work transparently against `potemkin-net` allowlists while TLS verification and policy stay host-controlled.

---

### 3.5 Ergonomic Embedder API (`potemkin` + `potemkin-harness`)

Target ergonomics for embedding into **Faber Studio** / **fluers**:

```rust
let session = Potemkin::builder()
    .user("faber") // boots normal faux Linux + /home/faber + wide-open virtual sudo
    .with_global_profile(GlobalProfile::load_default()?) // optional safe host-wide Potemkin defaults
    .with_vault(Vault::open_encrypted(&vault_path, passphrase)?) // optional at-rest encryption (off by default)
    .env("FABER_PROJECT_NAME", "track-01") // per-sandbox override (raw host env stays hidden)
    .env_from_host("TZ")                   // optional explicit host env cherry-pick
    .mount_cow("/home/faber/project", &project_dir)?
    .mount_ro("/data/samples", &sample_pack_dir)?
    .network(NetworkPolicy::offline()) // or allow_domains(["api.example.com"]) with vault HostInjectOnly auth
    .limits(ExecLimits::audio_safe())
    .with_pack(Pack::coreutils())
    .with_pack(Pack::python3())
    .with_pack(Pack::audio_tools())
    .with_host_bridge("faber", FaberRpcBridge::new(faberd_client))
    .build()
    .await?;

// Direct shell or Python execution with live streaming events:
let out = session.exec_bash("python3 analyze.py /workspace/take1.wav | head -n 20").await?;

// Or expose standard AI tools straight to fluers:
let tools = session.harness().tool_definitions(); // bash, python, read_file, write_file, vfs_diff
```

---

## 4. Open Decisions to Resolve During Execution

| ID | Decision Point | Resolved In | Options / Criteria |
| :--- | :--- | :--- | :--- |
| **OD-1** | Shell core: `brush-core` vs `brush-parser` + custom VFS evaluator | Phase 2 (`P2.1` spike) | Pick `brush-core` only if all FS & process syscalls can be intercepted cleanly on Linux, macOS, and Windows with zero host leakage; otherwise build directly on `brush-parser` AST. |
| **OD-2** | CPython WASI distribution: self-built CI artifact vs pinned upstream release | Phase 4 (`P4.1`) | Prefer reproducible `Platforms/WASI` build script pinned to an exact CPython tag + SHA-256 release cache so builds are deterministic and auditable. |
| **OD-3** | Pack bundling mode for Faber Studio | Phase 3 / Phase 6 | Support both sidecar pack files (fast dev iteration, optional download for FFmpeg) and `include_bytes!`/embedded packs (single-binary distribution). |
| **OD-4** | `wgpu` optional GPU compute/render pack | Post-v0.1 (future Phase 8) | Keep `CommandProvider` and Wasmtime linker extensible so a future `potemkin-gpu` capability pack slots in cleanly without changing core crates. |
