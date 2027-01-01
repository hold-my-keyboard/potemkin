use std::collections::BTreeMap;
use std::sync::Arc;

use brush_parser::ast;
use potemkin_net::NetworkPolicy;
use potemkin_vault::SandboxVault;
use potemkin_vfs::{ProcessContextInfo, VfsPath, VirtualRoot};

use crate::proc::{CancellationToken, FdTable, VirtualProcessTable};
use crate::registry::CommandRegistry;
use crate::{ExecLimits, RuntimeError, RuntimeEventSink};

/// Value stored in a shell variable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VarValue {
    Scalar(String),
    IndexedArray(BTreeMap<usize, String>),
    AssocArray(BTreeMap<String, String>),
}

impl VarValue {
    pub fn as_scalar(&self) -> String {
        match self {
            Self::Scalar(s) => s.clone(),
            Self::IndexedArray(map) => map.get(&0).cloned().unwrap_or_default(),
            Self::AssocArray(map) => map.get("0").cloned().unwrap_or_default(),
        }
    }
}

/// Shell variable metadata and value.
#[derive(Clone, Debug)]
pub struct ShellVar {
    pub value: VarValue,
    pub exported: bool,
    pub readonly: bool,
    pub integer: bool,
    pub nameref: bool,
}

impl ShellVar {
    pub fn scalar(value: impl Into<String>, exported: bool) -> Self {
        Self {
            value: VarValue::Scalar(value.into()),
            exported,
            readonly: false,
            integer: false,
            nameref: false,
        }
    }
}

/// Configurable shell behavior flags (`set` / `shopt`).
#[derive(Clone, Debug)]
pub struct ShellOptions {
    pub errexit: bool,
    pub nounset: bool,
    pub pipefail: bool,
    pub xtrace: bool,
    pub noclobber: bool,
    pub noglob: bool,
    pub allexport: bool,
    pub verbose: bool,
    pub posix: bool,
    pub extglob: bool,
    pub nullglob: bool,
    pub dotglob: bool,
    pub nocaseglob: bool,
}

impl Default for ShellOptions {
    fn default() -> Self {
        Self {
            errexit: false,
            nounset: false,
            pipefail: false,
            xtrace: false,
            noclobber: false,
            noglob: false,
            allexport: false,
            verbose: false,
            posix: false,
            extglob: true,
            nullglob: false,
            dotglob: false,
            nocaseglob: false,
        }
    }
}

impl ShellOptions {
    /// Format `$-` active single-letter option flags.
    pub fn flags_string(&self) -> String {
        let mut s = String::from("hB");
        if self.allexport {
            s.push('a');
        }
        if self.errexit {
            s.push('e');
        }
        if self.noglob {
            s.push('f');
        }
        if self.nounset {
            s.push('u');
        }
        if self.verbose {
            s.push('v');
        }
        if self.xtrace {
            s.push('x');
        }
        if self.noclobber {
            s.push('C');
        }
        s
    }

    /// Look up a `set -o` option by name.
    pub fn get_named(&self, name: &str) -> Option<bool> {
        match name {
            "errexit" => Some(self.errexit),
            "nounset" => Some(self.nounset),
            "pipefail" => Some(self.pipefail),
            "xtrace" => Some(self.xtrace),
            "noclobber" => Some(self.noclobber),
            "noglob" => Some(self.noglob),
            "allexport" => Some(self.allexport),
            "verbose" => Some(self.verbose),
            "posix" => Some(self.posix),
            _ => None,
        }
    }

    /// Set or clear a `set -o` option by name.
    pub fn set_named(&mut self, name: &str, val: bool) -> bool {
        match name {
            "errexit" => self.errexit = val,
            "nounset" => self.nounset = val,
            "pipefail" => self.pipefail = val,
            "xtrace" => self.xtrace = val,
            "noclobber" => self.noclobber = val,
            "noglob" => self.noglob = val,
            "allexport" => self.allexport = val,
            "verbose" => self.verbose = val,
            "posix" => self.posix = val,
            _ => return false,
        }
        true
    }

    /// Look up a `shopt` option by name.
    pub fn get_shopt(&self, name: &str) -> Option<bool> {
        match name {
            "extglob" => Some(self.extglob),
            "nullglob" => Some(self.nullglob),
            "dotglob" => Some(self.dotglob),
            "nocaseglob" => Some(self.nocaseglob),
            _ => None,
        }
    }

    /// Set or clear a `shopt` option by name.
    pub fn set_shopt(&mut self, name: &str, val: bool) -> bool {
        match name {
            "extglob" => self.extglob = val,
            "nullglob" => self.nullglob = val,
            "dotglob" => self.dotglob = val,
            "nocaseglob" => self.nocaseglob = val,
            _ => return false,
        }
        true
    }
}

/// Trap target signal / pseudo-signal.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TrapSignal {
    Exit,
    Err,
    Debug,
    Return,
    Named(String),
}

impl TrapSignal {
    pub fn parse(spec: &str) -> Option<Self> {
        let upper = spec.trim().to_ascii_uppercase();
        let stripped = upper.strip_prefix("SIG").unwrap_or(&upper);
        match stripped {
            "0" | "EXIT" => Some(Self::Exit),
            "ERR" => Some(Self::Err),
            "DEBUG" => Some(Self::Debug),
            "RETURN" => Some(Self::Return),
            "1" | "HUP" => Some(Self::Named("HUP".to_owned())),
            "2" | "INT" => Some(Self::Named("INT".to_owned())),
            "3" | "QUIT" => Some(Self::Named("QUIT".to_owned())),
            "9" | "KILL" => Some(Self::Named("KILL".to_owned())),
            "15" | "TERM" => Some(Self::Named("TERM".to_owned())),
            "10" | "USR1" => Some(Self::Named("USR1".to_owned())),
            "12" | "USR2" => Some(Self::Named("USR2".to_owned())),
            other if !other.is_empty() && other.chars().all(|c| c.is_ascii_alphanumeric()) => {
                Some(Self::Named(other.to_owned()))
            }
            _ => None,
        }
    }

    pub fn display_name(&self) -> String {
        match self {
            Self::Exit => "EXIT".to_owned(),
            Self::Err => "ERR".to_owned(),
            Self::Debug => "DEBUG".to_owned(),
            Self::Return => "RETURN".to_owned(),
            Self::Named(s) => s.clone(),
        }
    }
}

/// Non-local control flow signals propagated across AST nodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlFlow {
    None,
    Break(usize),
    Continue(usize),
    Return(i32),
    Exit(i32),
}

/// Execution state for an in-process virtual shell session or subshell.
#[derive(Clone)]
pub struct ShellState {
    pub cwd: VfsPath,
    pub old_pwd: Option<VfsPath>,
    pub dir_stack: Vec<VfsPath>,
    pub uid: u32,
    pub gid: u32,
    pub umask: u32,
    pub vars: BTreeMap<String, ShellVar>,
    pub scopes: Vec<BTreeMap<String, Option<ShellVar>>>,
    pub arg0: String,
    pub positional_args: Vec<String>,
    pub last_status: i32,
    pub cmd_sub_status: Option<i32>,
    pub pipestatus: Vec<i32>,
    pub last_bg_pid: Option<u32>,
    pub functions: BTreeMap<String, ast::FunctionDefinition>,
    pub aliases: BTreeMap<String, String>,
    pub traps: BTreeMap<TrapSignal, String>,
    pub options: ShellOptions,
    pub subshell_depth: usize,
    pub loop_depth: usize,
    pub function_depth: usize,
    pub root_pid: u32,
    pub current_pid: u32,
    pub ppid: u32,
    pub lineno: usize,
    pub random_state: u64,
    pub getopts_ind: usize,
    pub getopts_sub_ind: usize,
    pub suppress_errexit: bool,
    pub in_trap: bool,
    pub fd_table: FdTable,
    pub vfs: Arc<VirtualRoot>,
    pub net: Arc<dyn NetworkPolicy>,
    pub vault: Arc<SandboxVault>,
    pub events: Option<Arc<dyn RuntimeEventSink>>,
    pub limits: ExecLimits,
    pub cancel: CancellationToken,
    pub proc_table: Arc<VirtualProcessTable>,
    pub registry: Arc<CommandRegistry>,
}

impl ShellState {
    /// Construct initial [`ShellState`] from a [`crate::ProcessContext`].
    pub fn from_context(
        ctx: &crate::ProcessContext,
        proc_table: Arc<VirtualProcessTable>,
        registry: Arc<CommandRegistry>,
        root_pid: u32,
    ) -> Self {
        let mut vars = BTreeMap::new();
        for (k, v) in &ctx.env {
            vars.insert(k.clone(), ShellVar::scalar(v.clone(), true));
        }
        vars.entry("IFS".to_owned())
            .or_insert_with(|| ShellVar::scalar(" \t\n", false));
        vars.entry("PATH".to_owned())
            .or_insert_with(|| ShellVar::scalar("/usr/local/bin:/usr/bin:/bin", true));
        vars.entry("SHELL".to_owned())
            .or_insert_with(|| ShellVar::scalar("/bin/bash", true));
        vars.entry("OSTYPE".to_owned())
            .or_insert_with(|| ShellVar::scalar("linux-gnu", false));
        vars.entry("HOSTTYPE".to_owned())
            .or_insert_with(|| ShellVar::scalar("x86_64", false));
        vars.entry("MACHTYPE".to_owned())
            .or_insert_with(|| ShellVar::scalar("x86_64-pc-linux-gnu", false));
        vars.insert("PWD".to_owned(), ShellVar::scalar(ctx.cwd.as_str(), true));
        vars.insert("OPTIND".to_owned(), ShellVar::scalar("1", false));

        let arg0 = if ctx.argv0.is_empty() {
            "/bin/bash".to_owned()
        } else {
            ctx.argv0.clone()
        };

        Self {
            cwd: ctx.cwd.clone(),
            old_pwd: ctx.env.get("OLDPWD").and_then(|s| VfsPath::new(s).ok()),
            dir_stack: vec![ctx.cwd.clone()],
            uid: ctx.uid,
            gid: ctx.gid,
            umask: ctx.umask,
            vars,
            scopes: Vec::new(),
            arg0,
            positional_args: ctx.args.clone(),
            last_status: 0,
            cmd_sub_status: None,
            pipestatus: vec![0],
            last_bg_pid: None,
            functions: BTreeMap::new(),
            aliases: BTreeMap::new(),
            traps: BTreeMap::new(),
            options: ShellOptions::default(),
            subshell_depth: 0,
            loop_depth: 0,
            function_depth: 0,
            root_pid,
            current_pid: root_pid,
            ppid: ctx.ppid,
            lineno: 1,
            random_state: 0x517c_c1b7_2722_0a95 ^ u64::from(root_pid),
            getopts_ind: 1,
            getopts_sub_ind: 0,
            suppress_errexit: false,
            in_trap: false,
            fd_table: ctx.fd_table.clone(),
            vfs: Arc::clone(&ctx.vfs),
            net: Arc::clone(&ctx.net),
            vault: Arc::clone(&ctx.vault),
            events: ctx.events.clone(),
            limits: ctx.limits.clone(),
            cancel: ctx.cancel.clone(),
            proc_table,
            registry,
        }
    }

    /// Build a [`ProcessContextInfo`] matching the current virtual shell identity and fds.
    pub fn proc_info(&self) -> ProcessContextInfo {
        VirtualProcessTable::context_info(
            self.current_pid,
            self.uid,
            self.gid,
            self.umask,
            &self.cwd,
            &self.fd_table,
        )
    }

    /// Build a [`crate::ProcessContext`] for spawning an external/registry command.
    pub fn child_process_context(
        &self,
        child_pid: u32,
        argv0: String,
        args: Vec<String>,
        fd_table: FdTable,
        env_overrides: &BTreeMap<String, String>,
    ) -> crate::ProcessContext {
        let mut env = self.exported_env();
        for (k, v) in env_overrides {
            env.insert(k.clone(), v.clone());
        }
        crate::ProcessContext {
            pid: child_pid,
            ppid: self.current_pid,
            uid: self.uid,
            gid: self.gid,
            umask: self.umask,
            cwd: self.cwd.clone(),
            env,
            argv0,
            args,
            fd_table,
            vfs: Arc::clone(&self.vfs),
            net: Arc::clone(&self.net),
            vault: Arc::clone(&self.vault),
            events: self.events.clone(),
            limits: self.limits.clone(),
            cancel: self.cancel.clone(),
        }
    }

    /// Spawn a tracked subshell state (enforcing `max_subshell_depth` and `max_processes`).
    pub fn fork_subshell(&self, cmdline: &str) -> Result<Self, RuntimeError> {
        let next_depth = self.subshell_depth.saturating_add(1);
        let child_pid = self.proc_table.spawn_process(
            self.current_pid,
            self.uid,
            self.gid,
            self.umask,
            self.cwd.clone(),
            cmdline,
            &[],
            &self.fd_table,
            next_depth,
            &self.limits,
        )?;
        let mut child = self.clone();
        child.subshell_depth = next_depth;
        child.ppid = self.current_pid;
        child.current_pid = child_pid;
        child.traps.clear();
        Ok(child)
    }

    /// Compute exported environment map for child commands.
    pub fn exported_env(&self) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        for (k, var) in &self.vars {
            if var.exported
                && let VarValue::Scalar(val) = &var.value
            {
                env.insert(k.clone(), val.clone());
            }
        }
        env.insert("PWD".to_owned(), self.cwd.as_str().to_owned());
        if let Some(old) = &self.old_pwd {
            env.insert("OLDPWD".to_owned(), old.as_str().to_owned());
        }
        env
    }

    /// Return the IFS string (defaulting to space/tab/newline if unset).
    pub fn ifs(&self) -> String {
        match self.vars.get("IFS") {
            Some(var) => var.value.as_scalar(),
            None => " \t\n".to_owned(),
        }
    }

    /// Advance and return the next pseudo-random `$RANDOM` value (0..=32767).
    pub fn next_random(&mut self) -> u16 {
        let mut x = self.random_state;
        if x == 0 {
            x = 0x9e37_79b9_7f4a_7c15;
        }
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.random_state = x;
        ((x >> 16) & 0x7fff) as u16
    }

    /// Read a variable or dynamic shell parameter by name.
    pub fn get_var(&mut self, name: &str) -> Option<String> {
        let resolved = self.resolve_nameref(name);
        match resolved.as_str() {
            "PWD" => Some(self.cwd.as_str().to_owned()),
            "OLDPWD" => self.old_pwd.as_ref().map(|p| p.as_str().to_owned()),
            "UID" | "EUID" => Some(self.uid.to_string()),
            "GID" => Some(self.gid.to_string()),
            "PPID" => Some(self.ppid.to_string()),
            "BASHPID" => Some(self.current_pid.to_string()),
            "BASH_SUBSHELL" => Some(self.subshell_depth.to_string()),
            "LINENO" => Some(self.lineno.to_string()),
            "RANDOM" => Some(self.next_random().to_string()),
            "PIPESTATUS" => self.pipestatus.first().map(i32::to_string),
            _ => self.vars.get(&resolved).map(|v| v.value.as_scalar()),
        }
    }

    /// Read a variable entry without mutating `$RANDOM` (for `nounset`/`-v` checks).
    pub fn peek_var(&self, name: &str) -> Option<ShellVar> {
        let resolved = self.resolve_nameref(name);
        match resolved.as_str() {
            "PWD" => Some(ShellVar::scalar(self.cwd.as_str(), true)),
            "OLDPWD" => self
                .old_pwd
                .as_ref()
                .map(|p| ShellVar::scalar(p.as_str(), true)),
            "UID" | "EUID" => Some(ShellVar::scalar(self.uid.to_string(), false)),
            "GID" => Some(ShellVar::scalar(self.gid.to_string(), false)),
            "PPID" => Some(ShellVar::scalar(self.ppid.to_string(), false)),
            "BASHPID" => Some(ShellVar::scalar(self.current_pid.to_string(), false)),
            "BASH_SUBSHELL" => Some(ShellVar::scalar(self.subshell_depth.to_string(), false)),
            "LINENO" => Some(ShellVar::scalar(self.lineno.to_string(), false)),
            "RANDOM" => Some(ShellVar::scalar("0", false)),
            "PIPESTATUS" => {
                let mut map = BTreeMap::new();
                for (i, code) in self.pipestatus.iter().enumerate() {
                    map.insert(i, code.to_string());
                }
                Some(ShellVar {
                    value: VarValue::IndexedArray(map),
                    exported: false,
                    readonly: false,
                    integer: false,
                    nameref: false,
                })
            }
            _ => self.vars.get(&resolved).cloned(),
        }
    }

    pub fn resolve_nameref(&self, name: &str) -> String {
        let mut current = name.to_owned();
        for _ in 0..8 {
            if let Some(var) = self.vars.get(&current)
                && var.nameref
            {
                let next = var.value.as_scalar();
                if !next.is_empty() && next != current {
                    current = next;
                    continue;
                }
            }
            break;
        }
        current
    }

    /// Assign a scalar variable value, respecting `readonly`, `integer`, and `allexport`.
    pub fn set_scalar(&mut self, name: &str, value: String) -> Result<(), String> {
        let target = self.resolve_nameref(name);
        if let Some(existing) = self.vars.get(&target)
            && existing.readonly
        {
            return Err(format!("{target}: readonly variable"));
        }
        if target == "OPTIND"
            && let Ok(idx) = value.parse::<usize>()
        {
            self.getopts_ind = idx.max(1);
            self.getopts_sub_ind = 0;
        }
        let is_integer = self.vars.get(&target).is_some_and(|v| v.integer);
        let computed_val = if is_integer {
            crate::shell::arith::eval_scalar_as_arith(self, &value, 0)
                .unwrap_or(0)
                .to_string()
        } else {
            value
        };
        let allexport = self.options.allexport;
        if let Some(existing) = self.vars.get_mut(&target) {
            match &mut existing.value {
                VarValue::Scalar(s) => *s = computed_val,
                VarValue::IndexedArray(map) => {
                    map.insert(0, computed_val);
                }
                VarValue::AssocArray(map) => {
                    map.insert("0".to_owned(), computed_val);
                }
            }
            if allexport {
                existing.exported = true;
            }
        } else {
            self.vars
                .insert(target, ShellVar::scalar(computed_val, allexport));
        }
        Ok(())
    }

    /// Update `OPTIND` from `getopts` without resetting `getopts_sub_ind`.
    pub fn set_optind_from_getopts(&mut self, idx: usize) {
        self.getopts_ind = idx.max(1);
        let val = self.getopts_ind.to_string();
        if let Some(existing) = self.vars.get_mut("OPTIND") {
            if !existing.readonly {
                existing.value = VarValue::Scalar(val);
            }
        } else {
            self.vars.insert(
                "OPTIND".to_owned(),
                ShellVar::scalar(val, self.options.allexport),
            );
        }
    }

    /// Append to a scalar or indexed array variable (`VAR+=...`).
    pub fn append_scalar(&mut self, name: &str, suffix: &str) -> Result<(), String> {
        let target = self.resolve_nameref(name);
        let is_integer = self.vars.get(&target).is_some_and(|v| v.integer);
        let cur = self
            .peek_var(&target)
            .map(|v| v.value.as_scalar())
            .unwrap_or_default();
        if is_integer {
            let cur_n = crate::shell::arith::eval_scalar_as_arith(self, &cur, 0).unwrap_or(0);
            let add_n = crate::shell::arith::eval_scalar_as_arith(self, suffix, 0).unwrap_or(0);
            self.set_scalar(&target, cur_n.wrapping_add(add_n).to_string())
        } else {
            self.set_scalar(&target, format!("{cur}{suffix}"))
        }
    }

    /// Mark a variable as local in the innermost active function scope.
    pub fn mark_local(&mut self, name: &str) {
        if let Some(frame) = self.scopes.last_mut()
            && !frame.contains_key(name)
        {
            frame.insert(name.to_owned(), self.vars.get(name).cloned());
        }
    }

    pub fn push_scope(&mut self) {
        self.scopes.push(BTreeMap::new());
    }

    pub fn pop_scope(&mut self) {
        if let Some(frame) = self.scopes.pop() {
            for (name, prev) in frame {
                match prev {
                    Some(var) => {
                        self.vars.insert(name, var);
                    }
                    None => {
                        self.vars.remove(&name);
                    }
                }
            }
        }
    }

    /// Unset a variable by name.
    pub fn unset_var(&mut self, name: &str) -> Result<(), String> {
        if let Some(var) = self.vars.get(name)
            && var.readonly
        {
            return Err(format!("{name}: cannot unset: readonly variable"));
        }
        self.vars.remove(name);
        Ok(())
    }

    /// Return the current home directory from `$HOME` or `/etc/passwd`.
    pub fn home_dir(&self) -> VfsPath {
        if let Some(var) = self.vars.get("HOME") {
            let s = var.value.as_scalar();
            if !s.is_empty()
                && let Ok(p) = VfsPath::new(&s)
            {
                return p;
            }
        }
        if let Some(home) = lookup_user_home(&self.vfs, &self.proc_info(), self.uid) {
            return home;
        }
        VfsPath::root()
    }
}

/// Look up a user's home directory from virtual `/etc/passwd` by username.
pub fn lookup_username_home(
    vfs: &VirtualRoot,
    proc_info: &ProcessContextInfo,
    username: &str,
) -> Option<VfsPath> {
    let content = read_vfs_text(vfs, proc_info, "/etc/passwd")?;
    for line in content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 6 && parts[0] == username {
            return VfsPath::new(parts[5]).ok();
        }
    }
    None
}

/// Look up a user's home directory from virtual `/etc/passwd` by UID.
pub fn lookup_user_home(
    vfs: &VirtualRoot,
    proc_info: &ProcessContextInfo,
    uid: u32,
) -> Option<VfsPath> {
    let uid_str = uid.to_string();
    let content = read_vfs_text(vfs, proc_info, "/etc/passwd")?;
    for line in content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 6 && parts[2] == uid_str {
            return VfsPath::new(parts[5]).ok();
        }
    }
    None
}

/// Read a small UTF-8 file from VFS if accessible.
pub fn read_vfs_text(
    vfs: &VirtualRoot,
    proc_info: &ProcessContextInfo,
    abs_path: &str,
) -> Option<String> {
    let path = VfsPath::new(abs_path).ok()?;
    let flags = potemkin_vfs::OpenFlags {
        read: true,
        ..Default::default()
    };
    let mut file = vfs.open_with_ctx(proc_info, &path, flags).ok()?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() > 1024 * 1024 {
            break;
        }
    }
    String::from_utf8(out).ok()
}

/// Resolve a user-supplied path string relative to `cwd` into a canonical [`VfsPath`].
/// Never treats `\` as separator or Windows drive letters as roots.
pub fn resolve_vfs_path(cwd: &VfsPath, raw: &str) -> Result<VfsPath, potemkin_vfs::VfsError> {
    if raw.starts_with('/') {
        VfsPath::new(raw)
    } else if raw.is_empty() {
        Ok(cwd.clone())
    } else {
        cwd.join(raw)
    }
}
