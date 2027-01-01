# Embedding Potemkin in Rust Applications (`fluers` / Faber Studio Guide)

Potemkin is an embeddable, deterministic faux-Linux Wasmtime sandbox and AI tool harness designed to run safely inside real-time desktop and audio applications (such as **Faber Studio** via **fluers**) without Docker, FUSE drivers, host Python, or root privileges.

---

## 1. Crate Setup & Dependency Isolation

Add `potemkin` to your application `Cargo.toml`:

```toml
[dependencies]
potemkin = { path = "../potemkin/crates/potemkin" }
```

### Zero TUI / Zero LLM-Client Guarantee

All 8 Potemkin library crates (`potemkin-vfs`, `potemkin-net`, `potemkin-vault`, `potemkin-audio`, `potemkin-runtime`, `potemkin-packs`, `potemkin-harness`, `potemkin`) contain **zero** terminal UI (`ratatui`, `crossterm`) and **zero** HTTP/LLM-provider client (`reqwest`) dependencies. `fluers` owns the LLM API loop; Potemkin provides provider-agnostic `ToolDefinition` JSON schemas, `call_tool(...)`, and redacted `ExecEvent` streams.

### Feature Flags

| Feature | Default | Purpose |
| :--- | :--- | :--- |
| `coreutils` | Yes | Enables POSIX coreutils sidecar pack presets |
| `harness` | Yes | Enables AI tool definitions and harness helpers |
| `python` | No | Sidecar CPython 3.14 WASI runtime preset |
| `audio` | No | Pure-Rust audio CLI pack (`symphonia`/`hound`/`rubato`) |
| `system-audio` | No | Enables `CpalAudioBackend` (`cpal`) for host speakers/mic via `potemkin-audio/cpal-backend` |
| `ffmpeg` | No | Optional FFmpeg WASI pack preset |
| `vault-crypto` | No | At-rest `Argon2id` + `XChaCha20-Poly1305` vault encryption |
| `embed-coreutils`, `embed-python`, `embed-audio` | No | Opt-in static embedding flags (compile cleanly with zero `.wasm` present) |

Both `--no-default-features` and `--all-features` compile cleanly without prebuilt `.wasm` files at compile time.

---

## 2. Real-Time Audio & UI Thread Safety (`ExecLimits::audio_safe()`)

Never run AI tool calls on an audio callback thread or UI render thread. Potemkin executes all Wasmtime compilation (`spawn_blocking`), Wasm guest execution (blocking worker pool + epoch-interruption background ticker), and shell evaluation on Tokio background tasks.

All resource limits in `ExecLimits` (`max_memory_bytes`, `wall_timeout`, `max_output_bytes`, `max_processes`, `max_subshell_depth`) are `Option<...>` and **default to `None` (unbounded)**—so sandboxes never hit arbitrary artificial ceilings unless you opt in. For disk-backed `/home`, `/tmp`, `/var`, and `/workspace` (zero RAM file storage, persisted straight to SSD), call `.sandbox_dir("./sandboxes/my-box")` on `Potemkin::builder()`.

Use `ExecLimits::audio_safe()` (or `ExecLimits::conservative()` / per-field setters like `.max_memory_bytes(...)`) when your host app explicitly wants strict latency/memory budgets:

```rust
use potemkin::{ExecLimits, NetworkPresets, Potemkin};

let session = Potemkin::builder()
    .user("faber")
    .limits(ExecLimits::audio_safe())
    .network(NetworkPresets::offline())
    .build()
    .await?;
```

`ExecLimits::audio_safe()` enforces:
- **Linear memory ceiling (`StoreLimits`):** `128 MiB` per guest store
- **Wall-clock timeout (epoch interruption):** `15s`
- **Bounded stdout/stderr capture:** `1 MiB`
- **Virtual process / subshell depth caps:** `32` processes, depth `8`
- **Worker concurrency cap:** `1` Wasm worker permit (nested guest `subprocess` calls inherit budget safely without deadlocking)

To abort a long-running tool invocation from a UI Stop button or `Ctrl-C` handler without corrupting the session, call:

```rust
session.cancel_active();
```

---

## 3. Scoped Host Mounts & Snapshots (`snapshot` / `restore`)

Mount writable host project directories with `.mount_rw("/workspace", &project_dir)` and reference sample libraries with `.mount_ro("/samples", &samples_dir)`:

1. **Read-only reference mounts:** `MountKind::ReadOnly` prevents guest modifications (`EROFS`) even under virtual `uid=0`.
2. **Scoped read-write mounts:** `MountKind::ReadWrite` restricts host access strictly to the mounted directory via `cap-std` confinement and blocks escaping symlinks or path traversal.
3. **Checkpointing (`snapshot` / `restore`):**
   - `let bytes = session.snapshot()?;` captures writable `/home/<user>`, `/tmp`, and `/` `MemoryMount` state into portable bytes (and stores a copy in `vault.put_blob("harness.snapshot", &bytes)`).
   - `session.restore(&bytes)?;` rewinds the in-memory sandbox state back to that checkpoint.

---

## 4. Zero-Leakage Secrets (`ProtectedSecret` & `SecretRedactor`)

Potemkin never inherits host `std::env` into the sandbox. Use `SecretVisibility::ProtectedSecret` for API tokens and credentials:

```rust
use potemkin::{Potemkin, SecretVisibility};

let session = Potemkin::builder()
    .secret(
        "FABER_API_KEY",
        "sk-live-real-secret-value",
        SecretVisibility::ProtectedSecret {
            description: Some("Faber Cloud mastering API key".into()),
            allowed_hosts: vec!["api.faber.example".into()],
            allowed_bridges: vec!["faber".into()],
        },
    )
    .build()
    .await?;
```

- **What the AI and guest see:** Only `SecretMetadata` (`name`, `description`, `allowed_hosts`, `allowed_bridges`) and the opaque handle `{{POTEMKIN_SECRET:FABER_API_KEY}}`. Raw values never enter guest env or `/proc/*/environ`.
- **Where reconstruction happens:** Only inside the host `potemkin-net` HTTP mediator (for `allowed_hosts`) or `BridgeCommandProvider` (for `allowed_bridges`).
- **Unconditional egress scrubbing:** Every `ExecEvent` (including chunk-split `StdoutDelta`/`StderrDelta` via `RedactorStream`), `ExecOutput`, `call_tool` JSON output (`bash`, `python`, `read_file`, `list_files`), and `HarnessError` message is scrubbed through `SecretRedactor` (`[REDACTED:FABER_API_KEY]`, covering raw, padded/unpadded standard & URL-safe Base64, upper/lower hex, upper/lower percent-encoding, and JSON-escaped variants).

---

## 5. Opt-In Host Command Bridges (`HostCommandBridge`)

Expose host application capabilities (such as Faber Studio project RPCs or headless CLI tools) at `/usr/bin/<name>` via `HostCommandBridge`:

```rust
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;
use potemkin::{ExecOutput, HostCommandBridge};
use potemkin_runtime::{ExitStatus, HostBridgePolicy, RuntimeError};
use potemkin_vfs::VfsPath;
```

- Configure `HostBridgePolicy` with `allowed_subcommands`, `allowed_flags` / `denied_flags`, `allowed_vfs_mounts`, `scrubbed_env_allowlist`, `timeout`, and `max_output_bytes`.
- Enable `stage_temp_dir: true` when the bridge operates on `MemoryMount` paths: Potemkin stages permitted VFS mounts into a temporary host directory, translates VFS path arguments to staged host paths, invokes the bridge, and syncs changes back into the sandbox VFS.
- Register with `.with_host_bridge("faber", my_bridge)`.

---

## 6. Host Audio & Browser Embedding

### Desktop Audio (`potemkin-audio` / `system-audio`)
Every session exposes synthetic `/dev/dsp` and virtual `/usr/bin/{aplay,play,speaker-test,arecord}` wired to `AudioBackend` + `AudioPolicy` (`allow_capture: false` by default so microphone access is opt-in, device names redacted):

```rust
use potemkin::{AudioPolicy, Potemkin};

let session = Potemkin::builder()
    .with_system_audio() // requires `features = ["system-audio"]` (cpal)
    .audio_policy(AudioPolicy {
        allow_capture: false,
        ..AudioPolicy::default()
    })
    .build()
    .await?;
```

Without `system-audio`, sessions default to `NullAudioBackend`; tests and browser apps use `CaptureAudioBackend` to inspect or play queued `f32` PCM clips.

### Browser (`crates/potemkin-web` + `web/`)
`potemkin-vfs` (`--no-default-features`), `potemkin-vault`, `potemkin-net` (`--no-default-features`), and `potemkin-audio` (`--no-default-features`) all compile cleanly to `wasm32-unknown-unknown`. Build and serve the browser demo with:

```bash
./scripts/build-web.sh
node web/serve.mjs
```

---

## 7. AI Agent Tool Loop

`HarnessSession` / `PotemkinSession` exposes 5 standard provider-agnostic tools via `tool_definitions()` and `call_tool(name, args)`:

- `bash` (`{ "script": string }`)
- `python` (`{ "code": string }`)
- `read_file` (`{ "path": string, "offset"?: int, "limit"?: int }`)
- `write_file` (`{ "path": string, "content": string, "create_dirs"?: bool }`)
- `list_files` (`{ "path"?: string, "recursive"?: bool, "max_entries"?: int }`)

Subscribe to `session.subscribe_events()` to stream live redacted `ExecEvent`s (`ProcessStarted`, `StdoutDelta`, `StderrDelta`, `ProcessExited`, `VfsChanged`, `NetEvent`, `BridgeInvoked`, `Error`) into your application UI or telemetry log.
