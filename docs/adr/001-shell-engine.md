# ADR-001: Shell Engine Selection (`brush-core 0.6.0` vs. `brush-parser 0.5.0` + Potemkin-Native Evaluator)

- **Status:** Accepted (Phase 2 Spike Gate `P2.1`, resolves `OD-1` in `docs/ARCHITECTURE.md`)
- **Scope:** `potemkin-runtime` (`src/shell/`, `src/proc/`, `src/registry.rs`) across `P2.2`–`P2.5`
- **Targets Evaluated:** `brush-core 0.6.0`, `brush-parser 0.5.0` (from pinned workspace lockfile)

---

## 1. Decision

**Reject `brush-core 0.6.0`. Adopt `brush-parser 0.5.0` paired with a Potemkin-native async POSIX/Bash evaluator** implemented directly over `potemkin-vfs` (`VirtualRoot`, `VfsPath`, `ProcessContextInfo`), `potemkin-vault` (`EnvPolicy`, `SandboxVault`), and `potemkin-runtime` (`FdTable`, `VirtualFd`, `bounded_pipe`, `ProcessContext`, `CommandRegistry`, `ExecLimits`, `CancellationToken`).

When `P2.2` begins, `crates/potemkin-runtime/Cargo.toml` will depend on `brush-parser.workspace = true` (and `brush-core` will not be linked into `potemkin-runtime`).

---

## 2. Context & Acceptance Criteria (`OD-1`)

Per `docs/ARCHITECTURE.md` (`OD-1`) and `SPEC.md` (§1, §3.4), Potemkin requires:
1. **Zero host leakage on Linux, macOS, and Windows:** Every path lookup, glob, redirection, `cd`, `[[ ... ]]` file test, `PATH` search, fd operation, subshell, pipeline, env variable, UID/GID check, and external command launch MUST operate strictly on Potemkin's virtual POSIX root (`potemkin-vfs`), `EnvPolicy`, and virtual process/fd tables—with zero `std::fs`, `std::process`, `std::env`, `tokio::fs`, `tokio::process`, or OS fd/libc calls.
2. **Identical faux-Linux semantics on all 3 host OSes:** Windows drive letters, `\` separators, `PATHEXT`, case-insensitive path globbing, `NUL`, and host `OSTYPE`/`USERPROFILE`/`SystemRoot` must never surface in the sandbox.
3. **Real-time audio/UI host safety:** Subshells, pipelines, command substitutions, and heredocs must run as bounded, cooperatively cancellable async tasks with `ExecLimits` enforcement (`max_processes`, `max_subshell_depth`, `max_output_bytes`, `wall_timeout`).

---

## 3. Evidence Audit: `brush-core 0.6.0`

Inspection of the cached `brush-core 0.6.0` crate source (`index.crates.io-1949cf8c6b5b557f/brush-core-0.6.0/`) establishes that `brush-core` is tightly coupled to the host OS across every execution path and exposes **no** trait to virtualize filesystem, fd, pipe, environment, user, or process-ID state.

### 3.1 Extension Traits Are Insufficient (`src/extensions.rs`)
`brush_core::extensions::ShellExtensions` (`src/extensions.rs:12-19`) only parameterizes three behaviors:
- `ErrorFormatter` (`src/extensions.rs:44-59`)
- `ProcessLauncher` (`src/extensions.rs:92-120`: `spawn(&self, LaunchRequest)` and `exec(&self, LaunchRequest)`)
- `TaskSpawner` (`src/extensions.rs:147-174`: `spawn` and `spawn_blocking`)

There is **no** VFS trait, **no** open-file/pipe factory trait, **no** environment/user/identity trait, and **no** path-resolution hook. Implementing `ProcessLauncher` only intercepts external process spawning *after* `brush-core` has already resolved paths, opened redirections, and globbed against the host OS.

### 3.2 Direct Host OS Calls in `brush-core 0.6.0`

| Subsystem | Exact File & Symbol Evidence | Host OS Coupling / Leakage |
| :--- | :--- | :--- |
| **Working directory & `cd`** | `src/shell.rs:249` (`Shell::new`), `src/shell/fs.rs:21-36` (`Shell::set_working_dir`) | Calls `std::env::current_dir()` on init if `working_dir` is `None`; calls `std::fs::metadata(&abs_path)` directly on host `PathBuf` in `set_working_dir`. |
| **Redirections & `open_file`** | `src/shell/fs.rs:237-263` (`Shell::open_file`), `src/interp.rs:1777, 1801, 2000` (`setup_redirect`, `setup_redirect_output_and_error_to`) | Instantiates `std::fs::File::options()`, checks `expanded_file_path.is_file()` on host FS, calls `options.open(path_to_open)`, and calls `sys::fs::try_open_special_file` (`src/sys/windows/fs.rs:150-165` opens host `"NUL"` via `std::fs::File::options()...open("NUL")`; `src/sys/unix/fs.rs:214-221` opens host `/dev/null`). |
| **`OpenFiles` & `ExecutionParameters`** | `src/openfiles.rs:16-57, 138-171, 320-328`, `src/interp.rs:35-43` (`ExecutionParameters`), `src/sys/unix/fd.rs:40, 84-86` | `OpenFile` is a `#[non_exhaustive]` enum holding `std::io::Stdin`, `std::io::Stdout`, `std::io::Stderr`, `Arc<std::fs::File>`, `Arc<std::io::PipeReader>`, `Arc<std::io::PipeWriter>`, or `Box<dyn Stream>`. `OpenFiles::new()` captures host `std::io::{stdin, stdout, stderr}()`. On Unix, `Stream` (`openfiles.rs:22-28`) and `OpenFile::try_clone_to_owned` (`openfiles.rs:139`) require real `std::os::fd::{OwnedFd, BorrowedFd}`, preventing pure virtual/VFS streams from crossing into process launches. `sys/unix/fd.rs` reads host `/proc/self/fd` or `/dev/fd` via `std::fs::read_dir` + `BorrowedFd::borrow_raw`. |
| **Pipes, heredocs, process & cmd substitution** | `src/sys/os_pipes.rs:3`, `src/interp.rs:501, 782-783, 2051, 2090, 2101`, `src/commands.rs:860-873` (`invoke_command_in_subshell_and_get_output`) | Pipelines (`spawn_pipeline_processes`), `coproc`, process substitutions (`<(...)`/`>(...)`), heredocs/herestrings (`setup_open_file_with_contents`), and `$(...)` command substitutions directly allocate OS pipes via `std::io::pipe()`, plus `nix::fcntl::fcntl(..., F_SETPIPE_SZ)` on Linux (`src/interp.rs:2101`). |
| **Globbing / pathname expansion** | `src/patterns.rs:287, 309-328` (`Pattern::expand`), `src/sys/windows/fs.rs:219-318` | Calls host `p.symlink_metadata()` and `current_path.read_dir()` (`std::fs::DirEntry`). On Windows, `sys::windows::fs` defaults `default_case_insensitive_path_expansion()` to `true`, splits on both `/` and `\`, and recognizes `C:` drive roots in `pattern_path_root`. |
| **`[[ ... ]]` & `test` file predicates** | `src/extendedtests.rs:90-186, 301-325`, `src/sys/unix/fs.rs:15-66`, `src/sys/windows/fs.rs:86-140` | Directly calls `path.exists()`, `path.is_dir()`, `path.is_file()`, `path.is_symlink()`, `path.metadata()`, `nix::unistd::access(...)` (Unix), and `PATHEXT` + `metadata().permissions().readonly()` (Windows). |
| **`PATH` search & script sourcing** | `src/pathsearch.rs:37-40, 70-92, 143-152`, `src/shell/fs.rs:92-214`, `src/shell/execution.rs:30, 121-126` | Calls `path.read_dir()`, `path.metadata()`, `entry.file_type()`, `sys::fs::resolve_executable`, `path.exists()`, and `std::fs::File::options()` for `.` / `source` and script execution. `sys/unix/fs.rs:159-211` calls `nix::libc::confstr(_CS_PATH)`. `sys/windows/fs.rs:19-26, 177-200` reads host `std::env::var("PATHEXT")`, `"SystemRoot"`, and `"USERPROFILE"`. |
| **Environment, identity, PIDs & `OSTYPE`** | `src/sys/unix/env.rs:7`, `src/sys/windows/env.rs:21`, `src/wellknownvars.rs:89, 339, 349, 395, 436, 470, 536`, `src/expansion.rs:1319, 2306`, `src/sys/unix/users.rs`, `src/sys/windows/users.rs` | `get_host_env_vars()` reads `std::env::vars()`. Even with `do_not_inherit_env: true`, `wellknownvars.rs` and `expansion.rs` leak host `std::process::id()` (`$$`, `BASHPID`), `hostname::get()` (`HOSTNAME`), `std::env::consts::{ARCH, OS}` (`OSTYPE="windows"` on Windows), `PPID`, `uzers::get_user_by_name` (`~user`), `check_elevation::is_elevated()` + `whoami::username()` + `std::env::home_dir()` on Windows. |
| **External processes & signals** | `src/sys/tokio_process.rs:21-109`, `src/processes.rs:73-121`, `src/sys/unix/signal.rs` | `DefaultProcessLauncher` spawns `tokio::process::Command`; `ChildProcess::wait` listens for real OS `SIGTSTP`/`SIGCHLD`/`Ctrl-C` and polls host `pid` via `nix::sys::signal::kill`. |
| **History & dependency footprint** | `src/history.rs:208, 852`, `Cargo.toml:162-219` | History reads/writes `std::fs::File`. Crate unconditionally pulls host OS crates on native targets: `nix`, `libc`, `command-fds`, `uzers`, `terminal_size`, `terminfo`, `hostname`, `check_elevation`, `whoami`, `tokio` (`process`, `net`, `signal`). |

### 3.3 Linux & Windows Zero-Host-Leakage Assessment for `brush-core`
`brush-core 0.6.0` **fails** the zero-host-leakage gate on both Linux and Windows:
- **Linux:** Every shell redirection, glob (`ls /etc/*`), `[[ -f /etc/passwd ]]`, `source`, `cd`, `pipe()`, `$(...)`, `$$`, `~root`, and `$HOSTNAME` touches the host Linux kernel/filesystem/procfs instead of `potemkin-vfs`.
- **Windows:** In addition to touching the host filesystem, `brush-core` injects Windows drive-letter globbing (`C:`), `\` separator handling, case-insensitive globbing, `PATHEXT` resolution, `NUL` special-file fallback, `SystemRoot`/`USERPROFILE` default paths, `OSTYPE=windows`, and `whoami`/`check_elevation` host user identity—directly violating Potemkin's identical faux-Linux subsystem requirement.

Note: Although `brush-core` includes `cfg(target_family = "wasm")` stubs (`src/sys/wasm/`), those only compile when the *host binary itself* targets `wasm32`, not when Potemkin runs as a native Rust library on Linux/macOS/Windows embedding Wasmtime.

---

## 4. Evidence Audit: `brush-parser 0.5.0`

Inspection of `brush-parser 0.5.0` (`index.crates.io-1949cf8c6b5b557f/brush-parser-0.5.0/`) establishes that it is a clean, pure-Rust POSIX/Bash frontend with **zero** host I/O or process dependencies.

### 4.1 Dependencies (`Cargo.toml` / `Cargo.toml.orig`)
Required runtime dependencies: `bon`, `cached`, `indenter`, `peg`, `thiserror`, `tracing`, `utf8-chars` (plus optional `arbitrary`, `miette`, `serde`, `winnow`).
- **Zero** `std::fs`, `std::process`, `std::env`, `tokio`, `nix`, `libc`, `uzers`, `whoami`, or Windows/Unix platform dependencies.
- Source audit across `src/` confirms only two `std::path` / `std::fs` occurrences: `From<PathBuf> for SourceInfo` (`src/parser/mod.rs:72`, pure string formatting) and `std::fs::File::open` strictly inside `#[cfg(test)] mod snapshot_tests` (`src/snapshot_tests.rs:30`).

### 4.2 Provided Grammar & AST Modules
- `tokenizer.rs`: Full POSIX/Bash lexer (`tokenize_str`, `TokenizerOptions` with `extglob`, `posix_mode`, `sh_mode`), heredoc body capture, quoting, comments, reserved words.
- `parser/` (`Parser<R: std::io::BufRead>`, `ParserOptions`, `ParserImpl::Peg`): Produces `ast::Program` (`CompleteCommand` -> `CompoundList` -> `AndOrList` -> `Pipeline` with `!` and `|&` -> `Command` (`Simple`, `Compound`, `Function`, `ExtendedTest`)).
- `ast.rs`: `SimpleCommand` (assignments, words, `IoRedirect`s, process substitutions), `CompoundCommand` (`Subshell`, `BraceGroup`, `IfClause`, `CaseClause`, `ForClause`, `ArithmeticForClause`, `WhileClause`, `UntilClause`, `CoprocessCommand`, `TimeCommand`, `ArithmeticCommand`), `IoRedirect` (`File`, `OutputAndError`, `HereDocument`, `HereString`, `Fd`, `Duplicate`).
- `word.rs`: Word piece AST (`Text`, `SingleQuotedText`, `AnsiCQuotedText`, `DoubleQuotedSequence`, `TildeExpansion`, `ParameterExpansion` covering `${var:-default}`, `${#var}`, `${var%pat}`, `${var/pat/rep}`, `${var@op}`, slicing, indirect `${!var}`, `CommandSubstitution` `$(...)`, `BackquotedCommandSubstitution`, `EscapeSequence`, `ArithmeticExpression`).
- `arithmetic.rs`: Full `peg`-based C-style arithmetic parser (`ArithmeticExpr` with assignments, ternary, logical/bitwise/shift/power `**`, pre/post `++`/`--`, array subscripts).
- `pattern.rs`: `pattern_to_regex_str` and `pattern_has_glob_metacharacters` supporting `*`, `?`, `[...]` character classes/ranges, and `extglob` (`@()`, `+()`, `*()`, `?()`, `!()`).
- `test_command.rs`: Full POSIX `[` / `test` expression parser (`TestExpr`, `-a`/`-o`/`!`/`(...)`, unary & binary file/string/integer predicates).

---

## 5. Evaluator Design Blueprint (`P2.2`–`P2.5`)

To satisfy `SPEC.md` §3.4 and §4 with zero host leakage and full workspace lint compliance (`unsafe_code = "deny"`, `unwrap_used` / `expect_used` / `panic` / `todo` / `unimplemented` denied in `src/`):

### 5.1 Virtual Process, FD & State Model (`P2.2`, `src/proc/`, `src/shell/`)
1. **Extend `proc::{FdTable, VirtualFd, PipeReader, PipeWriter, bounded_pipe}`**:
   - Wire `VirtualFd` async read/write/close/flush operations cleanly for `VfsFile(Arc<Mutex<Box<dyn VfsFile>>>)`, `PipeReader`, `PipeWriter`, `DevNull`, `DevZero`, and session `Stdin`/`Stdout`/`Stderr` pipe endpoints.
   - Track a shared `Arc<ProcessTable>` per session allocating monotonic virtual `pid`/`ppid`, tracking active `VirtualProcessInfo` (exported to `potemkin-vfs::SystemTelemetryProvider` for `/proc/<pid>/*` and `ps`), and enforcing `ExecLimits::max_processes`.
2. **`ShellState` (zero host `PathBuf` / `std::env`):**
   - `cwd: VfsPath` (canonical `/`-separated POSIX path; never `std::path::PathBuf`), `old_pwd: Option<VfsPath>`, `dir_stack: Vec<VfsPath>`.
   - `uid: u32`, `gid: u32`, `umask: u32` (converted to `potemkin_vfs::ProcessContextInfo` on every VFS call).
   - `vars: BTreeMap<String, ShellVar>` (seeded exclusively from `potemkin_vault::EnvPolicy` synthetic Linux defaults + `GlobalProfile` + sandbox `GuestVisible` KV entries; includes scalar, integer `-i`, readonly `-r`, exported `-x`, indexed & associative arrays, plus local-variable scope frames for function calls).
   - Dynamic/special vars: `$$` (root shell virtual PID), `$BASHPID` (current subshell virtual PID), `$PPID`, `$?`, `$!`, `$0`, `$#`, `$@`, `$*`, `$_`, `$PWD`, `$OLDPWD`, `$BASH_SUBSHELL`, `$PIPESTATUS`, `$LINENO`, `$RANDOM`, `$OSTYPE` (`"linux-gnu"`), `$HOSTTYPE` (`"x86_64"`).
   - `functions: BTreeMap<String, ast::FunctionDefinition>`, `aliases: BTreeMap<String, String>`, `traps: BTreeMap<TrapSignal, String>`, `options: ShellOptions` (`errexit`, `nounset`, `pipefail`, `xtrace`, `noclobber`, `noglob`, `extglob`, `nullglob`, `dotglob`, `allexport`).
   - `subshell_depth: usize` checked against `ExecLimits::max_subshell_depth`.
3. **Redirections & Heredocs:**
   - Resolve target strings relative to `ShellState::cwd` into `VfsPath`.
   - Map `ast::IoFileRedirectKind` to `potemkin_vfs::OpenFlags` (honoring `noclobber` via `create_new: true` when not `>|`), intercept `/dev/stdin`, `/dev/stdout`, `/dev/stderr`, and `/dev/fd/<n>` against `FdTable` before opening `VirtualRoot::open_with_ctx`.
   - Implement `2>&1`, `n>&m`, `n<&m`, `n>&-` via `FdTable::dup2` / `FdTable::close`.
   - Materialize heredocs (`<<`) and herestrings (`<<<`) into an in-memory readable `VirtualFd` (or bounded async feeder task writing to `bounded_pipe`) so arbitrarily sized heredocs never deadlock.
   - Enforce `ExecLimits::max_output_bytes` at the session stdout/stderr pipe drain, marking `ExecOutput::truncated = true` on cap hit.

### 5.2 Execution, Expansions & VFS Globbing (`P2.3`, `src/shell/`)
1. **Word Expansion Pipeline:**
   - `WordPiece` evaluation -> brace expansion -> tilde expansion (`~` -> `$HOME`, `~user` -> parsed from virtual `/etc/passwd` via `VirtualRoot`) -> parameter expansion (`${var:-default}`, `:=`, `:?`, `:+`, `${#var}`, `${var#pat}`, `##`, `%`, `%%`, `/pat/rep`, `//`, slicing `${var:off:len}`, case `${var^}`/`,`, indirect `${!var}`) -> command substitution `$(...)` / `` `...` `` (cloned `ShellState` subshell writing to `bounded_pipe`, trimming trailing `\n`) -> `$((...))` arithmetic -> IFS field splitting -> VFS pathname globbing -> quote removal.
2. **VFS-Only Globbing (`src/shell/glob.rs`):**
   - Split patterns strictly on `/` (never `\`, never drive letters).
   - Detect metacharacters via `brush_parser::pattern::pattern_has_glob_metacharacters`.
   - Walk segments using `VirtualRoot::read_dir_with_ctx` (matching hidden dotfiles only when pattern component starts with `.` or `dotglob` is set) and `VirtualRoot::stat_with_ctx(..., false)` for literal segments (matching bash inclusion of dangling symlinks). Sort expanded results deterministically in byte/UTF-8 order; respect `nullglob`.
   - Perform pattern matching against `brush_parser::pattern` using a pure-Rust matcher (no OS calls, identical behavior across Linux/macOS/Windows).
3. **Async Control Flow & Pipelines:**
   - Walk `brush_parser::ast` using boxed async futures (`Pin<Box<dyn Future<...> + Send>>`) at recursive boundaries (`CompoundList`, `AndOrList`, `Pipeline`, `Command`, `CompoundCommand`).
   - Run multi-stage pipelines concurrently via `tokio::spawn`, allocating `(PipeWriter, PipeReader)` via `bounded_pipe`, immediately dropping unused pipe ends in parent and sibling tasks so EOF propagates cleanly, and respecting `CancellationToken` + `ExecLimits::wall_timeout` across every stage.
   - Support `[[ ... ]]` (`ExtendedTestExpr`) and `[ ... ]` / `test` (`brush_parser::test_command::parse`) using `VirtualRoot::stat_with_ctx` and DAC/ownership checks against `ProcessContextInfo` (so `-e`, `-f`, `-d`, `-L`, `-r`, `-w`, `-x`, `-s`, `-O`, `-G`, `-nt`, `-ot`, `-ef` reflect VFS truth on all OSes).

### 5.3 Builtins, Virtual `sudo` & Telemetry (`P2.4`, `src/shell/builtins.rs`)
- **Shell & POSIX builtins:** `cd`, `pwd`, `export`, `unset`, `local`, `declare`/`typeset`, `readonly`, `set`, `shopt`, `read`, `echo`, `printf`, `test`/`[`, `true`, `false`, `which`/`type`/`command`, `umask`, `alias`/`unalias`, `source`/`.`, `eval`, `exec`, `shift`, `exit`, `return`, `break`, `continue`, `trap`, `pushd`/`popd`/`dirs`.
- **Faux-Linux privilege & telemetry commands:**
  - `sudo` / `su`: passwordless virtual elevation (`NOPASSWD: ALL` per `/etc/sudoers`) running target command/subshell with `uid = 0, gid = 0` in `ProcessContext` / `ProcessContextInfo` while strictly honoring `ReadOnly` mount `EROFS`, `NetworkPolicy`, and `ExecLimits`.
  - `id`, `whoami`, `groups`: resolved from `ProcessContext::{uid, gid}` + virtual `/etc/passwd` and `/etc/group`.
  - `uname`, `hostname`, `nproc`, `uptime`, `ps`, `free`, `df`, `mount`, `lsblk`: resolved strictly from `VirtualRoot` (`/proc/*`, `/sys/*`, `/etc/hostname`, `VirtualRoot::mounts`, `ProcessTable`, `ExecLimits`) with zero host leakage.

### 5.4 Unified Command Dispatch & Shebangs (`P2.5`, `src/registry.rs`, `src/shell/dispatch.rs`)
- Resolution order for simple commands: (1) special builtins (in POSIX mode), (2) shell functions, (3) regular builtins, (4) `CommandRegistry` / VFS executable lookup.
- If command contains `/`, resolve to `VfsPath` relative to `cwd`; otherwise search `PATH` entries via `VfsPath::join` + `VirtualRoot::stat_with_ctx`.
- Verify executable permission bit (`mode & 0o111 != 0`, or root/owner/group match) before dispatch.
- Check file header for `#!`: if present, parse interpreter + optional single arg (resolving `/usr/bin/env <prog>` via `PATH`), then dispatch interpreter via `CommandRegistry::get_provider` with `[optional_arg, script_vfs_path, args...]`.
- Otherwise resolve provider via `CommandRegistry::get_provider` (built-in Rust command, Wasm pack binary, or `HostCommandBridge` adapter), spawning with a freshly constructed `ProcessContext` (`pid`, `ppid`, `uid`, `gid`, `umask`, `cwd`, exported `env`, `FdTable`, `Arc<VirtualRoot>`, `Arc<dyn NetworkPolicy>`, `Arc<SandboxVault>`, `events`, `ExecLimits`, `CancellationToken`).

---

## 6. Consequences

- **Positive:**
  - Guarantees 100% zero host `std::fs` / `std::process` / `std::env` / OS fd leakage across Linux, macOS, and Windows.
  - Eliminates `nix`, `libc`, `uzers`, `whoami`, `check_elevation`, `hostname`, `terminal_size`, `terminfo`, and `command-fds` from Potemkin's shell engine dependency tree.
  - Retains full POSIX + Bash syntax fidelity (heredocs, arrays, `${...}` parameter ops, `[[ ... ]]`, `(( ... ))`, `extglob`, functions, `coproc`) via `brush-parser 0.5.0`.
  - Cleanly aligns with `potemkin-runtime`'s existing `FdTable`, `VirtualFd`, `bounded_pipe`, `ProcessContext`, and `CommandRegistry` contracts.
- **Trade-offs / Mitigations:**
  - Potemkin owns the AST evaluator and builtin implementations (`P2.2`–`P2.5`). Mitigation: Phase 5 (`P5.1`–`P5.2`) runs an automated POSIX/Bash/Osh conformance suite inside Potemkin to drive edge-case compatibility to production grade.
