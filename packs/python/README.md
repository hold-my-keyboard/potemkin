# Potemkin CPython 3 (`v3.14.10`, `wasm32-wasip1`) Pack (`packs/python/`)

Reproducible build, stdlib packaging, host-import ABI, and pure-Python wheel workflow for Potemkin's sandboxed CPython 3 runtime.

## Contents

- `build.sh` — Fetches & SHA-256-verifies pinned CPython `v3.14.10`, `zlib 1.3.1`, and `sqlite 3.49.1`, compiles `Modules/_potemkin.c` statically into `python3.wasm` (`wasm32-wasip1` via `wasi-sdk-35.0`), strips debug sections via `wasm-tools`, packages deterministic `ustar` overlays (`stdlib.tar` + `lib_test.tar`), and emits `manifest.json` + `manifest-test.json`.
- `Modules/_potemkin.c` — Built-in C extension (`_potemkin`) backed by frozen Wasm host imports in `potemkin_proc` and `potemkin_net`.
- `install_wheel.sh` — Offline/host-staged pure-Python `.whl` installer targeting `/home/<user>/.local/lib/python3.14/site-packages` or generating a read-only `ustar` wheelhouse overlay archive.

## Quick Build

```bash
./packs/python/build.sh
```

Outputs under `packs/cache/dist/python/` (gitignored):
- `python3.wasm` — Stripped CPython `3.14.10` (`wasm32-wasip1`) with built-in `_potemkin`, `zlib`, `_sqlite3`, HACL* `hashlib` primitives (`_md5`, `_sha1`, `_sha2`, `_sha3`, `_blake2`, `_hmac`), `pyexpat`, `_elementtree`, `_decimal`, `_json`, and `_socket`.
- `stdlib.tar` — Deterministic uncompressed POSIX `ustar` archive mounted read-only at `/usr/lib/python3.14` (excludes `test/`, `__pycache__/`, and `sitecustomize.py`; includes `_sysconfigdata__wasi_wasm32-wasi.py` and `site-packages/`).
- `lib_test.tar` — Deterministic uncompressed POSIX `ustar` archive of CPython `Lib/test/` for mounting at `/usr/lib/python3.14/test` in Phase 5 (`P5.5`) conformance runs.
- `manifest.json` — Standard `PackManifest` (`python3`, `python`, `python3.14` symlinks + `/usr/lib/python3.14` -> `stdlib.tar` overlay).
- `manifest-test.json` — Conformance `PackManifest` adding `/usr/lib/python3.14/test` -> `lib_test.tar`.

## Runtime Environment Defaults

`potemkin-runtime::python_bridge` configures the following defaults inside the sandbox (zero raw host `std::env` inheritance):
- `PYTHONHOME=/usr`
- `PYTHONPATH=/usr/local/lib/python3.14:/usr/lib/python3.14:/home/<user>/.local/lib/python3.14/site-packages`
- `PYTHONDONTWRITEBYTECODE=1`
- `PYTHONUTF8=1`

`sitecustomize.py` is owned by `potemkin-runtime` and mounted read-only at `/usr/local/lib/python3.14/sitecustomize.py` (ahead of `/usr/lib/python3.14` on `PYTHONPATH`) so `stdlib.tar` remains completely free of `sitecustomize.py`.

## Pure-Python Wheel & Package Installation Workflow (`P4.5`)

Because `wasm32-wasip1` has no dynamic shared library loader (`dlopen`) and Potemkin disables arbitrary internet installs by default (`DefaultDenyPolicy`), packages are provisioned via pure-Python `.whl` archives:

### Option A: Writable User `site-packages` Overlay / Host Mount
Extract pure-Python `.whl` files into the host directory mounted at `/home/<user>/.local/lib/python3.14/site-packages`:

```bash
./packs/python/install_wheel.sh \
  --target /path/to/sandbox-home/sandbox/.local/lib/python3.14/site-packages \
  ./wheelhouse/*.whl
```

### Option B: Read-Only Offline Wheelhouse Pack Overlay
Build a deterministic `ustar` archive from local `.whl` files and mount it via `PackOverlay` (e.g., at `/home/<user>/.local/lib/python3.14/site-packages` or `/opt/python/site-packages`):

```bash
./packs/python/install_wheel.sh \
  --overlay-tar ./packs/cache/dist/python/wheelhouse.tar \
  ./wheelhouse/*.whl
```

`install_wheel.sh` validates `*.dist-info/WHEEL` tags (`*-none-any`), blocks Zip-Slip traversal, rejects native `.so`/`.pyd`/`.dll`/`.dylib` payloads, and rejects overwriting `sitecustomize.py`.

### Option C: Policy-Gated In-Sandbox Install (`potemkin-net` Allowlist)
When `AllowlistPolicy` permits `pypi.org` / `files.pythonhosted.org`, guest Python can download pure-Python `.whl` archives via `urllib.request` (bridged through `potemkin-net`) and extract them using standard-library `zipfile` into `/home/<user>/.local/lib/python3.14/site-packages`.

## Roadmap Hook: Statically Linked WASI C Extensions

CPython on `wasm32-wasip1` links all C extensions statically via `Modules/Setup.local` and `Modules/config.c`. To bundle native scientific/DSP packages (e.g., `numpy`, `scipy` subsets, or `pydantic-core`) in future custom Potemkin profiles:

1. Cross-compile the extension's C/Rust sources to `wasm32-wasip1` static archives (`.a`) using `wasi-sdk-35.0` or `cargo build --target wasm32-wasip1` (`staticlib`), matching `_potemkin.c` + `zlib`/`sqlite3` in `build.sh`.
2. Add the module init symbols (`PyInit_<mod>`) and `.a` archive flags to a custom `Modules/Setup.local` fragment (e.g., `packs/python/extensions.Setup.local`) before `configure` / `makesetup`.
3. Package the pure-Python wrapper tree from the package's wheel (`install_wheel.sh --allow-wasm-abi --overlay-tar ...`) alongside the custom `python3.wasm` binary in a derived `PackManifest`.
4. (Future WASI `wasip2` component / shared-library `dlopen` milestone): once CPython's `emscripten`/`wasi` dynamic-linking (`--enable-wasm-dynamic-linking`) stabilizes on Wasmtime, sidecar `.wasm` extension modules can be verified via `PackManifest` SHA-256 digests and loaded from read-only `/usr/lib/python3.14/lib-dynload/`.
