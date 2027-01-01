//! Wasmtime execution core, `.cwasm` caching, custom WASI p1/p2 VFS & socket virtualization,
//! and audio-safe async runner.

mod bindings;
pub(crate) mod engine;
pub(crate) mod runner;
pub(crate) mod sha256;
pub(crate) mod stdio;
pub(crate) mod telemetry;
mod vfs_adapter;
mod wasi_p1;
mod wasi_p2_fs;
mod wasi_p2_http;
mod wasi_p2_net;

pub use engine::{WasmEngine, WasmFormat, detect_wasm_format};
pub use runner::{WasmCommandProvider, WasmRunner};
pub use stdio::{OutputChannel, OutputDeltaCallback};
pub use telemetry::RuntimeTelemetryProvider;
