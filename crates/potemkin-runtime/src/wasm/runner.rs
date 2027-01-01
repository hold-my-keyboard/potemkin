//! Audio-safe async Wasm guest runner (`wasm32-wasip1` and `wasm32-wasip2`),
//! enforcing `ExecLimits`, `CancellationToken`, bounded stdio capture, and `RuntimeTelemetryProvider`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use potemkin_net::NetworkPolicy;
use potemkin_vfs::{ProcessContextInfo, VfsPath, VirtualFdInfo, VirtualProcessInfo};
use tokio::sync::Semaphore;
use wasmtime::component::{Linker as ComponentLinker, ResourceTable};
use wasmtime::{Linker, Store, UpdateDeadline};
use wasmtime_wasi::cli::WasiCli;
use wasmtime_wasi::cli::WasiCliView as _;
use wasmtime_wasi::p2::bindings::Command;
use wasmtime_wasi::random::{WasiRandom, WasiRandomView as _};
use wasmtime_wasi::{I32Exit, WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpCtxView, WasiHttpView};

use super::bindings::wasi::{filesystem, sockets};
use super::engine::{
    CancelReason, PotemkinResourceLimiter, WasmEngine, WasmFormat, detect_wasm_format,
};
use super::stdio::{
    BoundedCapture, GuestInputSource, GuestOutputSink, OutputChannel, OutputDeltaCallback,
};
use super::telemetry::RuntimeTelemetryProvider;
use super::vfs_adapter::VfsAdapter;
use super::wasi_p1::{PotemkinP1State, add_wasi_p1_to_linker};
use super::wasi_p2_fs::{PotemkinFs, PotemkinFsView};
use super::wasi_p2_http::PotemkinHttpHooks;
use super::wasi_p2_net::{PotemkinNet, PotemkinNetView};
use crate::proc::VirtualFd;
use crate::python_bridge::{
    ACTIVE_PROCESS_BUDGET, CURRENT_SPAWN_DEPTH, IN_WASM_WORKER, ProcessBudget, PythonBridgeState,
    add_python_bridge_to_linker, current_active_registry, lookup_nested_sink, with_active_registry,
};
use crate::{
    CommandProvider, CommandRegistry, ExecOutput, ExitStatus, ProcessContext, RuntimeError,
    RuntimeEvent,
};

struct ProcessTelemetryGuard {
    pid: u32,
    telemetry: Option<Arc<RuntimeTelemetryProvider>>,
}

impl Drop for ProcessTelemetryGuard {
    fn drop(&mut self) {
        if let Some(telemetry) = &self.telemetry {
            telemetry.unregister_process(self.pid);
        }
    }
}

struct PotemkinP2State {
    wasi: WasiCtx,
    http: WasiHttpCtx,
    http_hooks: PotemkinHttpHooks,
    table: ResourceTable,
    vfs_adapter: VfsAdapter,
    preopens: Vec<(VfsPath, String)>,
    policy: Arc<dyn NetworkPolicy>,
    dns_cache: HashMap<IpAddr, String>,
    max_io_size: usize,
    store_limits: PotemkinResourceLimiter,
    cancel_reason: Option<CancelReason>,
}

impl WasiView for PotemkinP2State {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for PotemkinP2State {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            ctx: &mut self.http,
            table: &mut self.table,
            hooks: &mut self.http_hooks,
        }
    }
}

impl PotemkinP2State {
    fn vfs_view(&mut self) -> PotemkinFsView<'_> {
        PotemkinFsView {
            adapter: &self.vfs_adapter,
            table: &mut self.table,
            preopens: &self.preopens,
            max_io_size: self.max_io_size,
        }
    }

    fn net_view(&mut self) -> PotemkinNetView<'_> {
        PotemkinNetView {
            policy: &self.policy,
            table: &mut self.table,
            dns_cache: &mut self.dns_cache,
            max_io_size: self.max_io_size,
        }
    }
}

/// Audio-safe Wasmtime runner executing `wasm32-wasip1` modules and `wasm32-wasip2` components
/// over `potemkin-vfs` and `potemkin-net` (Phase 1 `P1.15`).
#[derive(Clone)]
pub struct WasmRunner {
    engine: WasmEngine,
    telemetry: Option<Arc<RuntimeTelemetryProvider>>,
    worker_permits: Arc<Semaphore>,
    registry: Option<Arc<CommandRegistry>>,
}

impl WasmRunner {
    /// Create a new [`WasmRunner`] bound to a shared [`WasmEngine`].
    pub fn new(engine: WasmEngine, worker_threads: usize) -> Self {
        Self {
            engine,
            telemetry: None,
            worker_permits: Arc::new(Semaphore::new(worker_threads.max(1))),
            registry: None,
        }
    }

    /// Attach a [`RuntimeTelemetryProvider`] updated live during Wasm execution.
    pub fn with_telemetry(mut self, telemetry: Arc<RuntimeTelemetryProvider>) -> Self {
        self.telemetry = Some(telemetry);
        self
    }

    /// Attach a [`CommandRegistry`] used by guest subprocess bridges (`potemkin_proc`).
    pub fn with_registry(mut self, registry: Arc<CommandRegistry>) -> Self {
        self.registry = Some(registry);
        self
    }

    /// Borrow the underlying [`WasmEngine`].
    pub fn engine(&self) -> &WasmEngine {
        &self.engine
    }

    /// Execute a Wasm guest (`wasm32-wasip1` or `wasm32-wasip2`) inside `ctx`, capturing bounded
    /// stdout/stderr and optionally streaming chunks to `delta_cb`.
    pub async fn run_bytes(
        &self,
        wasm_bytes: &[u8],
        ctx: &ProcessContext,
        stdin: Vec<u8>,
        delta_cb: Option<OutputDeltaCallback>,
    ) -> Result<ExecOutput, RuntimeError> {
        if ctx.cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }

        let nested_info = ctx.events.as_ref().and_then(lookup_nested_sink);
        let in_nested_worker =
            IN_WASM_WORKER.try_with(|v| *v).unwrap_or(false) || nested_info.is_some();

        let _permit = if in_nested_worker {
            None
        } else {
            Some(
                self.worker_permits
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| RuntimeError::Cancelled)?,
            )
        };

        let (process_budget, spawn_depth) = if let Some((budget, depth)) = nested_info {
            (budget, depth)
        } else if let Ok(budget) = ACTIVE_PROCESS_BUDGET.try_with(Arc::clone) {
            let depth = CURRENT_SPAWN_DEPTH.try_with(|d| *d).unwrap_or(0);
            (budget, depth)
        } else {
            (
                Arc::new(ProcessBudget::new(
                    ctx.limits.max_processes,
                    ctx.limits.max_subshell_depth,
                )),
                0,
            )
        };

        if ctx.cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }

        let started_at = Instant::now();
        let format = detect_wasm_format(wasm_bytes)?;
        let bytes_owned = wasm_bytes.to_vec();
        let engine = self.engine.clone();

        // Compile off async executor threads to preserve audio/UI thread latency.
        let compiled = tokio::task::spawn_blocking(move || match format {
            WasmFormat::CoreModule => engine
                .compile_module(&bytes_owned)
                .map(CompiledGuest::Module),
            WasmFormat::Component => engine
                .compile_component(&bytes_owned)
                .map(CompiledGuest::Component),
        })
        .await
        .map_err(|e| RuntimeError::Wasm(format!("worker join error: {e}")))??;

        if ctx.cancel.is_cancelled() {
            return Err(RuntimeError::Cancelled);
        }

        let mut argv = Vec::with_capacity(1 + ctx.args.len());
        argv.push(ctx.argv0.clone());
        argv.extend(ctx.args.iter().cloned());

        if let Some(sink) = &ctx.events {
            sink.emit(RuntimeEvent::ProcessStarted {
                pid: ctx.pid,
                program: ctx.argv0.clone(),
                argv: argv.clone(),
            });
        }

        if let Some(telemetry) = &self.telemetry {
            telemetry.register_process(VirtualProcessInfo {
                pid: ctx.pid,
                ppid: ctx.ppid,
                uid: ctx.uid,
                gid: ctx.gid,
                state: 'R',
                cmdline: argv.join(" "),
                cwd: ctx.cwd.clone(),
            });
        }
        let _telemetry_guard = ProcessTelemetryGuard {
            pid: ctx.pid,
            telemetry: self.telemetry.clone(),
        };

        let capture = BoundedCapture::new(ctx.limits.max_output_bytes, delta_cb);
        let stdin_fd = ctx.fd_table.get(0).cloned().unwrap_or(VirtualFd::Stdin);
        let stdout_fd = ctx.fd_table.get(1).cloned().unwrap_or(VirtualFd::Stdout);
        let stderr_fd = ctx.fd_table.get(2).cloned().unwrap_or(VirtualFd::Stderr);

        let guest_stdin = GuestInputSource::new(stdin_fd, stdin);
        let guest_stdout = GuestOutputSink::new(OutputChannel::Stdout, capture.clone(), stdout_fd);
        let guest_stderr = GuestOutputSink::new(OutputChannel::Stderr, capture.clone(), stderr_fd);

        let open_fds: Vec<VirtualFdInfo> = [0u32, 1, 2]
            .into_iter()
            .filter_map(|fd| {
                ctx.fd_table.get(fd).map(|vfd| VirtualFdInfo {
                    fd,
                    target: format!("{vfd:?}"),
                    flags: 0,
                })
            })
            .collect();

        let proc_info = ProcessContextInfo {
            pid: ctx.pid,
            uid: ctx.uid,
            gid: ctx.gid,
            umask: ctx.umask,
            cwd: ctx.cwd.clone(),
            open_fds,
        };
        let adapter = VfsAdapter::new(Arc::clone(&ctx.vfs), proc_info, ctx.events.clone());

        let engine_for_exec = self.engine.clone();
        let telemetry_for_exec = self.telemetry.clone();
        let registry_for_exec = self.registry.clone().or_else(current_active_registry);
        let ctx_cloned = ctx.clone();

        // Execute inside spawn_blocking driving the Tokio handle so tight CPU bursts or blocking
        // Wasm calls never starve the caller's Tokio runtime / audio threads.
        let handle = tokio::runtime::Handle::current();
        let exec_res = tokio::task::spawn_blocking(move || {
            let process_budget_for_scope = Arc::clone(&process_budget);
            let registry_for_scope = registry_for_exec.clone();
            let run_fut = async move {
                match compiled {
                    CompiledGuest::Module(module) => {
                        execute_p1(
                            &engine_for_exec,
                            module,
                            adapter,
                            guest_stdin,
                            guest_stdout,
                            guest_stderr,
                            argv,
                            &ctx_cloned,
                            telemetry_for_exec,
                            registry_for_exec,
                            process_budget,
                            spawn_depth,
                        )
                        .await
                    }
                    CompiledGuest::Component(component) => {
                        execute_p2(
                            &engine_for_exec,
                            component,
                            adapter,
                            guest_stdin,
                            guest_stdout,
                            guest_stderr,
                            argv,
                            &ctx_cloned,
                            telemetry_for_exec,
                        )
                        .await
                    }
                }
            };
            let scoped_fut = IN_WASM_WORKER.scope(
                true,
                ACTIVE_PROCESS_BUDGET.scope(
                    process_budget_for_scope,
                    CURRENT_SPAWN_DEPTH.scope(spawn_depth, async move {
                        if let Some(reg) = registry_for_scope {
                            with_active_registry(reg, run_fut).await
                        } else {
                            run_fut.await
                        }
                    }),
                ),
            );
            handle.block_on(scoped_fut)
        })
        .await
        .map_err(|e| RuntimeError::Wasm(format!("worker join error: {e}")))?;

        let status = exec_res?;
        if let Some(sink) = &ctx.events {
            sink.emit(RuntimeEvent::ProcessExited {
                pid: ctx.pid,
                code: status.code(),
            });
        }

        let (stdout, stderr, truncated) = capture.finish();
        Ok(ExecOutput {
            status,
            stdout,
            stderr,
            truncated,
            duration: started_at.elapsed(),
        })
    }
}

enum CompiledGuest {
    Module(wasmtime::Module),
    Component(wasmtime::component::Component),
}

#[allow(clippy::too_many_arguments)]
async fn execute_p1(
    engine: &WasmEngine,
    module: wasmtime::Module,
    adapter: VfsAdapter,
    stdin: GuestInputSource,
    stdout: GuestOutputSink,
    stderr: GuestOutputSink,
    argv: Vec<String>,
    ctx: &ProcessContext,
    telemetry: Option<Arc<RuntimeTelemetryProvider>>,
    registry: Option<Arc<CommandRegistry>>,
    process_budget: Arc<ProcessBudget>,
    spawn_depth: usize,
) -> Result<ExitStatus, RuntimeError> {
    let mut linker: Linker<PotemkinP1State> = Linker::new(engine.engine());
    add_wasi_p1_to_linker(&mut linker).map_err(|e| RuntimeError::Wasm(e.to_string()))?;
    add_python_bridge_to_linker(&mut linker).map_err(|e| RuntimeError::Wasm(e.to_string()))?;

    let limiter = PotemkinResourceLimiter::new(&ctx.limits, telemetry.clone());
    let python_bridge = PythonBridgeState::from_context(
        ctx,
        registry,
        telemetry.clone(),
        process_budget,
        spawn_depth,
    );
    let state = PotemkinP1State::new(
        adapter,
        stdin,
        stdout,
        stderr,
        argv,
        &ctx.env,
        limiter,
        ctx.pid,
        telemetry,
        python_bridge,
    );

    let mut store = Store::new(engine.engine(), state);
    store.limiter(|s| &mut s.store_limits);

    let exec_deadline: Option<Instant> = ctx
        .limits
        .wall_timeout
        .and_then(|d| Instant::now().checked_add(d));
    let cancel_epoch = ctx.cancel.clone();
    store.set_epoch_deadline(1);
    store.epoch_deadline_callback(move |mut store_ctx| {
        if cancel_epoch.is_cancelled() {
            store_ctx.data_mut().cancel_reason = Some(CancelReason::Cancelled);
            return Err(wasmtime::Error::msg("cancelled"));
        }
        if let Some(deadline) = exec_deadline
            && Instant::now() >= deadline
        {
            store_ctx.data_mut().cancel_reason = Some(CancelReason::Timeout);
            return Err(wasmtime::Error::msg("timeout"));
        }
        Ok(UpdateDeadline::Yield(1))
    });

    let cancel_select = ctx.cancel.clone();
    let tokio_deadline = exec_deadline.map(tokio::time::Instant::from_std);
    tokio::select! {
        biased;
        _ = cancel_select.cancelled() => Err(RuntimeError::Cancelled),
        _ = async {
            match tokio_deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending::<()>().await,
            }
        } => Err(RuntimeError::Timeout),
        res = async {
            let instance = match linker.instantiate_async(&mut store, &module).await {
                Ok(inst) => inst,
                Err(err) => {
                    return Err(classify_wasm_error(
                        &store.data().cancel_reason,
                        &store.data().store_limits,
                        err,
                    ));
                }
            };

            let start = instance
                .get_typed_func::<(), ()>(&mut store, "_start")
                .map_err(|e| RuntimeError::Wasm(format!("missing _start export: {e}")))?;

            match start.call_async(&mut store, ()).await {
                Ok(()) => Ok(ExitStatus::success()),
                Err(err) => {
                    if let Some(exit) = err.downcast_ref::<I32Exit>() {
                        return Ok(ExitStatus(exit.0));
                    }
                    Err(classify_wasm_error(
                        &store.data().cancel_reason,
                        &store.data().store_limits,
                        err,
                    ))
                }
            }
        } => res,
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_p2(
    engine: &WasmEngine,
    component: wasmtime::component::Component,
    adapter: VfsAdapter,
    stdin: GuestInputSource,
    stdout: GuestOutputSink,
    stderr: GuestOutputSink,
    argv: Vec<String>,
    ctx: &ProcessContext,
    telemetry: Option<Arc<RuntimeTelemetryProvider>>,
) -> Result<ExitStatus, RuntimeError> {
    let mut linker: ComponentLinker<PotemkinP2State> = ComponentLinker::new(engine.engine());

    // Bind WASI io, clocks, random/random, and cli/{stdin,stdout,stderr} (zero preopened_dir or host net).
    wasmtime_wasi::p2::add_to_linker_proxy_interfaces_async(&mut linker)
        .map_err(|e| RuntimeError::Wasm(e.to_string()))?;

    {
        use wasmtime_wasi::p2::bindings::{cli, random};
        cli::exit::add_to_linker::<PotemkinP2State, WasiCli>(&mut linker, PotemkinP2State::cli)
            .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
        cli::environment::add_to_linker::<PotemkinP2State, WasiCli>(
            &mut linker,
            PotemkinP2State::cli,
        )
        .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
        cli::terminal_input::add_to_linker::<PotemkinP2State, WasiCli>(
            &mut linker,
            PotemkinP2State::cli,
        )
        .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
        cli::terminal_output::add_to_linker::<PotemkinP2State, WasiCli>(
            &mut linker,
            PotemkinP2State::cli,
        )
        .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
        cli::terminal_stdin::add_to_linker::<PotemkinP2State, WasiCli>(
            &mut linker,
            PotemkinP2State::cli,
        )
        .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
        cli::terminal_stdout::add_to_linker::<PotemkinP2State, WasiCli>(
            &mut linker,
            PotemkinP2State::cli,
        )
        .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
        cli::terminal_stderr::add_to_linker::<PotemkinP2State, WasiCli>(
            &mut linker,
            PotemkinP2State::cli,
        )
        .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
        random::insecure::add_to_linker::<PotemkinP2State, WasiRandom>(&mut linker, |s| s.random())
            .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
        random::insecure_seed::add_to_linker::<PotemkinP2State, WasiRandom>(&mut linker, |s| {
            s.random()
        })
        .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
    }

    // Bind custom Potemkin VFS and NetworkPolicy adapters.
    filesystem::types::add_to_linker::<PotemkinP2State, PotemkinFs>(
        &mut linker,
        PotemkinP2State::vfs_view,
    )
    .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
    filesystem::preopens::add_to_linker::<PotemkinP2State, PotemkinFs>(
        &mut linker,
        PotemkinP2State::vfs_view,
    )
    .map_err(|e| RuntimeError::Wasm(e.to_string()))?;

    sockets::instance_network::add_to_linker::<PotemkinP2State, PotemkinNet>(
        &mut linker,
        PotemkinP2State::net_view,
    )
    .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
    sockets::network::add_to_linker::<PotemkinP2State, PotemkinNet>(
        &mut linker,
        &Default::default(),
        PotemkinP2State::net_view,
    )
    .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
    sockets::ip_name_lookup::add_to_linker::<PotemkinP2State, PotemkinNet>(
        &mut linker,
        PotemkinP2State::net_view,
    )
    .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
    sockets::tcp_create_socket::add_to_linker::<PotemkinP2State, PotemkinNet>(
        &mut linker,
        PotemkinP2State::net_view,
    )
    .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
    sockets::tcp::add_to_linker::<PotemkinP2State, PotemkinNet>(
        &mut linker,
        PotemkinP2State::net_view,
    )
    .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
    sockets::udp_create_socket::add_to_linker::<PotemkinP2State, PotemkinNet>(
        &mut linker,
        PotemkinP2State::net_view,
    )
    .map_err(|e| RuntimeError::Wasm(e.to_string()))?;
    sockets::udp::add_to_linker::<PotemkinP2State, PotemkinNet>(
        &mut linker,
        PotemkinP2State::net_view,
    )
    .map_err(|e| RuntimeError::Wasm(e.to_string()))?;

    wasmtime_wasi_http::p2::add_only_http_to_linker_async(&mut linker)
        .map_err(|e| RuntimeError::Wasm(e.to_string()))?;

    let mut wasi_builder = WasiCtx::builder();
    wasi_builder
        .args(&argv)
        .initial_cwd(ctx.cwd.as_str())
        .stdin(stdin)
        .stdout(stdout)
        .stderr(stderr);
    for (k, v) in &ctx.env {
        wasi_builder.env(k, v);
    }
    let wasi = wasi_builder.build();

    let mut preopens = vec![(VfsPath::root(), "/".to_owned())];
    if ctx.cwd.as_str() != "/"
        && let Ok((m, rel)) = ctx.vfs.resolve_mount(&ctx.cwd)
        && m.stat(&rel, true)
            .is_ok_and(|meta| meta.file_type == potemkin_vfs::FileType::Dir)
    {
        preopens.push((ctx.cwd.clone(), ctx.cwd.to_string()));
    }

    let limiter = PotemkinResourceLimiter::new(&ctx.limits, telemetry);
    let state = PotemkinP2State {
        wasi,
        http: WasiHttpCtx::new(),
        http_hooks: PotemkinHttpHooks::new(Arc::clone(&ctx.net), Arc::clone(&ctx.vault)),
        table: ResourceTable::new(),
        vfs_adapter: adapter,
        preopens,
        policy: Arc::clone(&ctx.net),
        dns_cache: HashMap::new(),
        max_io_size: 64 * 1024,
        store_limits: limiter,
        cancel_reason: None,
    };

    let mut store = Store::new(engine.engine(), state);
    store.limiter(|s| &mut s.store_limits);

    let exec_deadline: Option<Instant> = ctx
        .limits
        .wall_timeout
        .and_then(|d| Instant::now().checked_add(d));
    let cancel_epoch = ctx.cancel.clone();
    store.set_epoch_deadline(1);
    store.epoch_deadline_callback(move |mut store_ctx| {
        if cancel_epoch.is_cancelled() {
            store_ctx.data_mut().cancel_reason = Some(CancelReason::Cancelled);
            return Err(wasmtime::Error::msg("cancelled"));
        }
        if let Some(deadline) = exec_deadline
            && Instant::now() >= deadline
        {
            store_ctx.data_mut().cancel_reason = Some(CancelReason::Timeout);
            return Err(wasmtime::Error::msg("timeout"));
        }
        Ok(UpdateDeadline::Yield(1))
    });

    let cancel_select = ctx.cancel.clone();
    let tokio_deadline = exec_deadline.map(tokio::time::Instant::from_std);
    tokio::select! {
        biased;
        _ = cancel_select.cancelled() => Err(RuntimeError::Cancelled),
        _ = async {
            match tokio_deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending::<()>().await,
            }
        } => Err(RuntimeError::Timeout),
        res = async {
            let command = match Command::instantiate_async(&mut store, &component, &linker).await {
                Ok(cmd) => cmd,
                Err(err) => {
                    return Err(classify_wasm_error(
                        &store.data().cancel_reason,
                        &store.data().store_limits,
                        err,
                    ));
                }
            };

            match command.wasi_cli_run().call_run(&mut store).await {
                Ok(Ok(())) => Ok(ExitStatus::success()),
                Ok(Err(())) => Ok(ExitStatus(1)),
                Err(err) => {
                    if let Some(exit) = err.downcast_ref::<I32Exit>() {
                        return Ok(ExitStatus(exit.0));
                    }
                    Err(classify_wasm_error(
                        &store.data().cancel_reason,
                        &store.data().store_limits,
                        err,
                    ))
                }
            }
        } => res,
    }
}

fn classify_wasm_error(
    cancel_reason: &Option<CancelReason>,
    limiter: &PotemkinResourceLimiter,
    err: wasmtime::Error,
) -> RuntimeError {
    match cancel_reason {
        Some(CancelReason::Cancelled) => return RuntimeError::Cancelled,
        Some(CancelReason::Timeout) => return RuntimeError::Timeout,
        None => {}
    }
    if limiter.memory_limit_hit() {
        return RuntimeError::MemoryLimit;
    }
    let msg = err.to_string();
    if msg.contains("memory minimum size") && msg.contains("exceeds memory limits") {
        return RuntimeError::MemoryLimit;
    }
    RuntimeError::Wasm(msg)
}

/// [`CommandProvider`] wrapping a Wasm binary executed by [`WasmRunner`].
pub struct WasmCommandProvider {
    name: String,
    wasm_bytes: Arc<[u8]>,
    runner: WasmRunner,
}

impl WasmCommandProvider {
    /// Create a new [`WasmCommandProvider`] for `name` and `wasm_bytes`.
    pub fn new(
        name: impl Into<String>,
        wasm_bytes: impl Into<Arc<[u8]>>,
        runner: WasmRunner,
    ) -> Self {
        Self {
            name: name.into(),
            wasm_bytes: wasm_bytes.into(),
            runner,
        }
    }
}

#[async_trait]
impl CommandProvider for WasmCommandProvider {
    fn name(&self) -> &str {
        &self.name
    }

    async fn execute(&self, ctx: ProcessContext) -> Result<ExitStatus, RuntimeError> {
        let out = self
            .runner
            .run_bytes(&self.wasm_bytes, &ctx, Vec::new(), None)
            .await?;
        Ok(out.status)
    }
}
