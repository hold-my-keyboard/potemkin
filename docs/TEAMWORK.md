# Potemkin — `/teamwork` Kickoff Playbook

> Use this guide when starting a multi-agent `/teamwork` session on `potemkin` later.
> Canonical task checklist lives in [PLAN.md](PLAN.md); trait contracts live in [ARCHITECTURE.md](ARCHITECTURE.md).

---

## 1. Before Launching `/teamwork`

1. Open your local checkout of `potemkin` (`<repo-root>`) as the workspace.
2. Check current progress in [PLAN.md](PLAN.md) (`Section 5` and `Section 6`).
3. Verify local toolchain prerequisites:
   - Rust stable (`edition = "2024"`), `rustup target add wasm32-wasip1 wasm32-wasip2`
   - Optional for Phase 3/4 pack builds: `wasi-sdk` / `wasm-tools` (noted in Phase 3/4 tasks)
   - Optional for security gate: `cargo-audit` (`cargo install cargo-audit`)

---

## 2. Recommended `/teamwork` Wave Schedule

Run one wave per phase so trait boundaries stay locked and workers never collide on files.

### Wave 0 — Bootstrap (1 Worker, Sequential)
- **Tasks:** `P0.1` – `P0.5`
- **Scope:** Root `Cargo.toml`, 8 crate scaffolds (including `potemkin-vault`), frozen v0.1 traits from [ARCHITECTURE.md](ARCHITECTURE.md), workspace panic-ban lints, `scripts/gate.sh`, CI matrix.
- **Stop Gate:** `scripts/gate.sh` green before spawning Wave 1.

### Wave 1 — Core Isolation Engines (4 Parallel Workers)
| Worker Role | Owns Exclusively | Tasks |
| :--- | :--- | :--- |
| `vfs-engineer` | `crates/potemkin-vfs/` | `P1.1` – `P1.6` |
| `net-engineer` | `crates/potemkin-net/` | `P1.7` – `P1.11` |
| `vault-engineer` | `crates/potemkin-vault/` | `P1.18` – `P1.22` |
| `runtime-engineer` | `crates/potemkin-runtime/` | `P1.12` – `P1.16` |

- **Coordinator Merge (`P1.17`):** Merge all 4 branches, wire integration tests across `vfs` + `net` + `vault` + `runtime`, run `scripts/gate.sh`.

### Wave 2 — Shell & Host Bridges (Spike, then 2 Parallel Workers)
1. **Spike (`P2.1`):** 1 worker writes `docs/adr/001-shell-engine.md` proving zero host `std::fs`/`std::process` usage on Linux & Windows.
2. **Parallel execution:**
   - `shell-engineer` (`crates/potemkin-runtime/src/shell/`, `proc/`): `P2.2` – `P2.5`
   - `bridge-engineer` (`crates/potemkin-runtime/src/bridge/`): `P2.6`
3. **Merge & Gate (`P2.7` – `P2.8`):** Multi-stage pipe + host-bridge integration tests.

### Wave 3 — Rust Linux Userland Packs (2 Parallel Workers)
- `packs-infra-engineer` (`crates/potemkin-packs/`): `P3.1` – `P3.3`
- `userland-pack-builder` (`packs/coreutils/`, `packs/text/`, `packs/archive/`): `P3.4` – `P3.7`
- **Gate (`P3.8`):** End-to-end pure-Wasm pipeline test (`find | xargs grep | sort | uniq | jq`).

### Wave 4 — Full CPython 3 in Wasmtime (2 Parallel Workers)
- `python-pack-engineer` (`packs/python/`): `P4.1` – `P4.2`, `P4.5`
- `python-bridge-engineer` (`crates/potemkin-runtime/src/python_bridge/` + `sitecustomize.py`): `P4.3` – `P4.4`, `P4.6`
- **Gate (`P4.7`):** Bidirectional bash ↔ Python + `subprocess` + policy-gated HTTP + OOM/timeout recovery.

### Wave 5 — Conformance & Security Hardening (4 Parallel Workers)
| Worker Role | Owns Exclusively | Tasks |
| :--- | :--- | :--- |
| `shell-conformance` | `tests/conformance/shell/` (+ targeted shell fixes) | `P5.1` – `P5.2` |
| `coreutils-conformance` | `tests/conformance/coreutils/` (+ targeted VFS fixes) | `P5.3` – `P5.4` |
| `python-conformance` | `tests/conformance/cpython/` (+ `cpython_expected_skips.toml`) | `P5.5` – `P5.6` |
| `security-auditor` | `tests/security/` + 3-OS golden parity harness | `P5.7` – `P5.8` |

- **Gate (`P5.9`):** 0 unexpected failures across all conformance suites, 100% security test pass, Linux/macOS/Windows parity green.

### Wave 6 — Media Packs, Bridges & `fluers` Embedding (3 Parallel Workers)
- `media-packs-engineer` (`packs/audio/`, `packs/ffmpeg/`): `P6.1` – `P6.2`
- `host-bridges-engineer` (`crates/potemkin-runtime/src/bridges/`, `examples/`): `P6.3` – `P6.5`
- `facade-harness-engineer` (`crates/potemkin-harness/`, `crates/potemkin/`): `P6.6` – `P6.8`
- **Gate (`P6.9`):** Clean external embedding example with zero TUI/LLM dependencies.

### Wave 7 — `potemkin-tui` Demo & Harness (2 Parallel Workers)
- `llm-client-engineer` (`crates/potemkin-tui/src/llm/`, `cli.rs`): `P7.1`, `P7.3`
- `tui-ui-engineer` (`crates/potemkin-tui/src/ui/`, `app.rs`): `P7.2`, `P7.4`
- **Gate (`P7.5`):** Rendered visual/interactive TUI inspection + live end-to-end AI workflow verification.

---

## 3. Non-Negotiable Worker Rules

Include these verbatim in every worker brief:
1. **Stay inside your crate lane:** Do not edit files outside your assigned crate or change frozen trait signatures in `potemkin-vfs`/`potemkin-net`/`potemkin-vault`/`potemkin-runtime` without coordinator sign-off.
2. **Zero panics in library `src/`:** Never use `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, or `unimplemented!()` outside `#[cfg(test)]`, `tests/`, `examples/`, or `benches/`.
3. **Minimal visibility:** Keep items private or `pub(crate)` unless part of the documented public contract.
4. **Strict `unsafe` discipline:** Avoid `unsafe`; any required `unsafe` block or `unsafe impl` must have a complete adjacent `// SAFETY:` proof.
5. **Run all deterministic gates before reporting done:**
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   cargo test --workspace
   cargo doc --workspace --no-deps
   cargo audit # report explicitly if cargo-audit is not installed
   ```
6. **UI verification (Wave 7):** Render `potemkin-tui`, verify live keyboard/resize/scroll interaction, and visually inspect captured output before declaring done.
7. **Checkbox discipline:** Only the coordinator checks off `[x]` items in [PLAN.md](PLAN.md) after merging and verifying gates pass on `main`.
