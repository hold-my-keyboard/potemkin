//! Shared Wasmtime engine, LRU + disk `.cwasm` cache, `StoreLimits`, and epoch ticker.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use lru::LruCache;
use wasmtime::component::Component;
use wasmtime::{
    Cache, CacheConfig, Config, Engine, Module, ResourceLimiter, StoreLimits, StoreLimitsBuilder,
};

use super::sha256::sha256_hex;
use super::telemetry::RuntimeTelemetryProvider;
use crate::{ExecLimits, RuntimeError};

/// Default interval between background epoch increments.
pub(crate) const DEFAULT_EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(10);

/// Reason a Wasm store execution was interrupted by the epoch callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CancelReason {
    Timeout,
    Cancelled,
}

/// Detected WebAssembly binary format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WasmFormat {
    /// Core Wasm module (`wasm32-wasip1` / `wasi_snapshot_preview1`).
    CoreModule,
    /// Wasm Component Model binary (`wasm32-wasip2`).
    Component,
}

/// Detect whether `bytes` is a core Wasm module or a Component Model binary.
pub fn detect_wasm_format(bytes: &[u8]) -> Result<WasmFormat, RuntimeError> {
    if bytes.len() < 8 || &bytes[0..4] != b"\0asm" {
        return Err(RuntimeError::Wasm(
            "invalid WebAssembly binary: missing \\0asm magic".to_owned(),
        ));
    }
    match &bytes[4..8] {
        [0x01, 0x00, 0x00, 0x00] => Ok(WasmFormat::CoreModule),
        // Component binaries encode version=0x0d..0x0e with layer=0x0100 in bytes 4..8.
        [_, 0x00, 0x01, 0x00] => Ok(WasmFormat::Component),
        other => Err(RuntimeError::Wasm(format!(
            "unsupported WebAssembly version/layer header: {other:02x?}"
        ))),
    }
}

/// Resource limiter wrapping [`StoreLimits`] and tracking linear memory ceiling hits.
pub(crate) struct PotemkinResourceLimiter {
    inner: StoreLimits,
    memory_limit_hit: bool,
    current_memory_bytes: usize,
    telemetry: Option<Arc<RuntimeTelemetryProvider>>,
}

impl PotemkinResourceLimiter {
    pub(crate) fn new(
        limits: &ExecLimits,
        telemetry: Option<Arc<RuntimeTelemetryProvider>>,
    ) -> Self {
        let mut builder = StoreLimitsBuilder::new();
        if let Some(mem_bytes) = limits.max_memory_bytes {
            builder = builder.memory_size(mem_bytes);
        }
        let inner = builder
            .table_elements(65_536)
            .instances(16)
            .memories(16)
            .tables(16)
            .build();
        Self {
            inner,
            memory_limit_hit: false,
            current_memory_bytes: 0,
            telemetry,
        }
    }

    pub(crate) fn memory_limit_hit(&self) -> bool {
        self.memory_limit_hit
    }
}

impl Drop for PotemkinResourceLimiter {
    fn drop(&mut self) {
        if self.current_memory_bytes > 0
            && let Some(telemetry) = &self.telemetry
        {
            telemetry.sub_used_memory(self.current_memory_bytes as u64);
        }
    }
}

impl ResourceLimiter for PotemkinResourceLimiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        match self.inner.memory_growing(current, desired, maximum) {
            Ok(true) => {
                if let Some(telemetry) = &self.telemetry {
                    if desired >= current {
                        telemetry.add_used_memory((desired - current) as u64);
                    } else {
                        telemetry.sub_used_memory((current - desired) as u64);
                    }
                }
                self.current_memory_bytes = desired;
                Ok(true)
            }
            Ok(false) => {
                self.memory_limit_hit = true;
                Ok(false)
            }
            Err(e) => {
                self.memory_limit_hit = true;
                Err(e)
            }
        }
    }

    fn memory_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
        self.memory_limit_hit = true;
        self.inner.memory_grow_failed(error)
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.inner.table_growing(current, desired, maximum)
    }

    fn table_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
        self.inner.table_grow_failed(error)
    }

    fn instances(&self) -> usize {
        self.inner.instances()
    }

    fn tables(&self) -> usize {
        self.inner.tables()
    }

    fn memories(&self) -> usize {
        self.inner.memories()
    }
}

struct EpochTicker {
    stop_signal: Arc<(Mutex<bool>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl EpochTicker {
    fn start(engine: Engine, interval: Duration) -> Result<Self, RuntimeError> {
        let stop_signal = Arc::new((Mutex::new(false), Condvar::new()));
        let signal_clone = Arc::clone(&stop_signal);
        let handle = std::thread::Builder::new()
            .name("potemkin-epoch-ticker".to_owned())
            .spawn(move || {
                let (lock, cvar) = &*signal_clone;
                let Ok(mut guard) = lock.lock() else {
                    return;
                };
                while !*guard {
                    let wait_res = cvar.wait_timeout(guard, interval);
                    match wait_res {
                        Ok((g, _)) => {
                            guard = g;
                            if *guard {
                                break;
                            }
                            engine.increment_epoch();
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(RuntimeError::Io)?;
        Ok(Self {
            stop_signal,
            handle: Some(handle),
        })
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.stop_signal;
        if let Ok(mut guard) = lock.lock() {
            *guard = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct WasmEngineInner {
    engine: Engine,
    engine_fingerprint: String,
    cache_dir: Option<PathBuf>,
    module_cache: Mutex<LruCache<String, Module>>,
    component_cache: Mutex<LruCache<String, Component>>,
    _ticker: EpochTicker,
}

/// Shared Wasmtime engine with epoch interruption, LRU module/component cache, and optional disk cache (Phase 1 `P1.12`).
#[derive(Clone)]
pub struct WasmEngine {
    inner: Arc<WasmEngineInner>,
}

impl WasmEngine {
    /// Create a new [`WasmEngine`] with default in-memory LRU capacity (32) and no disk cache.
    pub fn new() -> Result<Self, RuntimeError> {
        Self::with_cache(None, 32)
    }

    /// Create a new [`WasmEngine`] with optional disk cache directory and explicit LRU capacity.
    pub fn with_cache(cache_dir: Option<&Path>, lru_capacity: usize) -> Result<Self, RuntimeError> {
        let mut config = Config::new();
        config.epoch_interruption(true);
        config.wasm_component_model(true);
        config.max_wasm_stack(16 * 1024 * 1024);
        config.async_stack_size(18 * 1024 * 1024);

        let canonical_cache_dir = if let Some(dir) = cache_dir {
            std::fs::create_dir_all(dir)?;
            let abs = std::fs::canonicalize(dir)?;
            let mut cache_cfg = CacheConfig::new();
            cache_cfg.with_directory(&abs);
            let cache = Cache::new(cache_cfg)
                .map_err(|e| RuntimeError::Wasm(format!("cache init failed: {e}")))?;
            config.cache(Some(cache));
            Some(abs)
        } else {
            None
        };

        let engine = Engine::new(&config).map_err(|e| RuntimeError::Wasm(e.to_string()))?;
        let mut hasher = DefaultHasher::new();
        engine.precompile_compatibility_hash().hash(&mut hasher);
        let engine_fingerprint = format!("{:016x}", hasher.finish());

        let cap = NonZeroUsize::new(lru_capacity.max(1))
            .ok_or_else(|| RuntimeError::Wasm("invalid cache capacity".to_owned()))?;
        let ticker = EpochTicker::start(engine.clone(), DEFAULT_EPOCH_TICK_INTERVAL)?;

        tracing::debug!(
            engine_fingerprint = %engine_fingerprint,
            "initialized WasmEngine with epoch interruption and async support"
        );

        Ok(Self {
            inner: Arc::new(WasmEngineInner {
                engine,
                engine_fingerprint,
                cache_dir: canonical_cache_dir,
                module_cache: Mutex::new(LruCache::new(cap)),
                component_cache: Mutex::new(LruCache::new(cap)),
                _ticker: ticker,
            }),
        })
    }

    /// Borrow the underlying [`wasmtime::Engine`].
    pub fn engine(&self) -> &Engine {
        &self.inner.engine
    }

    /// Return the compatibility fingerprint of this engine's compiler configuration.
    pub fn engine_fingerprint(&self) -> &str {
        &self.inner.engine_fingerprint
    }

    /// Number of core modules currently cached in memory.
    pub fn cached_modules_len(&self) -> usize {
        self.inner.module_cache.lock().map(|c| c.len()).unwrap_or(0)
    }

    /// Number of components currently cached in memory.
    pub fn cached_components_len(&self) -> usize {
        self.inner
            .component_cache
            .lock()
            .map(|c| c.len())
            .unwrap_or(0)
    }

    /// Compute cache key combining engine fingerprint and content SHA-256.
    pub fn cache_key(&self, wasm_bytes: &[u8]) -> String {
        format!(
            "{}_{}",
            self.inner.engine_fingerprint,
            sha256_hex(wasm_bytes)
        )
    }

    /// Compile (or return cached) core [`wasmtime::Module`] for `wasm_bytes`.
    pub fn compile_module(&self, wasm_bytes: &[u8]) -> Result<Module, RuntimeError> {
        let key = self.cache_key(wasm_bytes);
        if let Ok(mut guard) = self.inner.module_cache.lock()
            && let Some(module) = guard.get(&key)
        {
            return Ok(module.clone());
        }
        let module = Module::new(&self.inner.engine, wasm_bytes)
            .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
        if let Ok(mut guard) = self.inner.module_cache.lock() {
            guard.put(key, module.clone());
        }
        Ok(module)
    }

    /// Compile (or return cached) [`wasmtime::component::Component`] for `wasm_bytes`.
    pub fn compile_component(&self, wasm_bytes: &[u8]) -> Result<Component, RuntimeError> {
        let key = self.cache_key(wasm_bytes);
        if let Ok(mut guard) = self.inner.component_cache.lock()
            && let Some(component) = guard.get(&key)
        {
            return Ok(component.clone());
        }
        let component = Component::new(&self.inner.engine, wasm_bytes)
            .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
        if let Ok(mut guard) = self.inner.component_cache.lock() {
            guard.put(key, component.clone());
        }
        Ok(component)
    }

    /// Persist a precompiled `.cwasm` artifact to `cache_dir` keyed by engine fingerprint & content SHA-256.
    pub fn write_cwasm_cache(&self, wasm_bytes: &[u8]) -> Result<Option<PathBuf>, RuntimeError> {
        let Some(dir) = &self.inner.cache_dir else {
            return Ok(None);
        };
        let key = self.cache_key(wasm_bytes);
        let dest = dir.join(format!("{key}.cwasm"));
        if dest.exists() {
            return Ok(Some(dest));
        }
        let serialized = match detect_wasm_format(wasm_bytes)? {
            WasmFormat::CoreModule => self
                .compile_module(wasm_bytes)?
                .serialize()
                .map_err(|e| RuntimeError::Wasm(e.to_string()))?,
            WasmFormat::Component => self
                .compile_component(wasm_bytes)?
                .serialize()
                .map_err(|e| RuntimeError::Wasm(e.to_string()))?,
        };
        let tmp = dir.join(format!("{key}.cwasm.tmp"));
        std::fs::write(&tmp, serialized)?;
        std::fs::rename(&tmp, &dest)?;
        Ok(Some(dest))
    }
}

impl std::fmt::Debug for WasmEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmEngine")
            .field("engine_fingerprint", &self.inner.engine_fingerprint)
            .field("cached_modules", &self.cached_modules_len())
            .field("cached_components", &self.cached_components_len())
            .finish_non_exhaustive()
    }
}
