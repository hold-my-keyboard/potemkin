# Potemkin Wasm Userland Pack Benchmarks (`P3.7`)

- **Runtime:** `wasmtime 52.0.1` + `wasmtime-wasi 52.0.1` (`wasm32-wasip1`)
- **Host:** Linux `x86_64` (`x86_64`)
- **Metrics:**
  - **Cold (compile + run):** `Module::new` + `Linker::instantiate` + `_start`
  - **`.cwasm` (deserialize + run, median of 5):** `Module::deserialize` + `Linker::instantiate` + `_start`
  - **Warm (instantiate + run, median / p95 of 20):** cached `Module` + `Linker::instantiate` + `_start`

| Pack | Binary / Applet | `.wasm` Size | `.cwasm` Size | Cold (ms) | `.cwasm` Load (ms) | Warm Median (ms) | Warm p95 (ms) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `coreutils` | `coreutils (echo)` | 8.03 MiB (8422210 B) | 16.25 MiB | 188.66 | 1.58 | 0.07 | 0.16 |
| `coreutils` | `coreutils (sort)` | 8.03 MiB (8422210 B) | 16.25 MiB | 198.75 | 1.64 | 0.12 | 0.26 |
| `coreutils` | `coreutils (sha256sum)` | 8.03 MiB (8422210 B) | 16.25 MiB | 195.65 | 1.77 | 0.09 | 0.24 |
| `text` | `find` | 2.68 MiB (2809004 B) | 5.39 MiB | 81.68 | 0.62 | 0.09 | 0.26 |
| `text` | `xargs (--help)` | 0.32 MiB (338982 B) | 0.92 MiB | 22.45 | 0.27 | 0.10 | 0.14 |
| `text` | `diffutils (diff)` | 1.38 MiB (1447083 B) | 3.20 MiB | 64.53 | 0.96 | 0.60 | 0.71 |
| `text` | `grep` | 0.97 MiB (1015994 B) | 2.27 MiB | 49.11 | 0.55 | 0.07 | 0.10 |
| `text` | `sed` | 0.95 MiB (995710 B) | 2.22 MiB | 49.56 | 0.39 | 0.05 | 0.07 |
| `text` | `awk` | 1.13 MiB (1187099 B) | 2.64 MiB | 54.28 | 0.49 | 0.05 | 0.15 |
| `text` | `jaq (jq)` | 4.45 MiB (4668418 B) | 10.50 MiB | 135.26 | 1.23 | 0.34 | 0.51 |
| `archive` | `archive (gzip)` | 0.43 MiB (447223 B) | 1.21 MiB | 27.97 | 0.30 | 0.09 | 0.20 |
