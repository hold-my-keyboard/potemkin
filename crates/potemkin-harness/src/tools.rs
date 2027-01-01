use std::collections::{BTreeSet, VecDeque};
use std::io::SeekFrom;

use potemkin_runtime::shell::resolve_vfs_path;
use potemkin_vault::SecretRedactor;
use potemkin_vfs::{FileType, OpenFlags, ProcessContextInfo, VfsError, VfsPath};
use serde::Deserialize;

use crate::redact::{current_redactor, redact_harness_error, redact_json_value, refresh_redactor};
use crate::{HarnessError, HarnessSession, ToolDefinition};

pub(crate) fn standard_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: String::from("bash"),
            description: String::from("Execute a POSIX/Bash script inside the Potemkin sandbox."),
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "script": {
                        "type": "string",
                        "description": "POSIX/Bash script to execute."
                    }
                },
                "required": ["script"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: String::from("python"),
            description: String::from("Execute Python 3 code inside the Potemkin sandbox."),
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "code": {
                        "type": "string",
                        "description": "Python 3 source code to execute."
                    }
                },
                "required": ["code"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: String::from("read_file"),
            description: String::from(
                "Read UTF-8 file contents from the sandbox virtual filesystem.",
            ),
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Virtual file path (absolute or relative to the session working directory)."
                    },
                    "offset": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional byte offset to start reading from."
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional maximum number of bytes to read."
                    }
                },
                "required": ["path"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: String::from("write_file"),
            description: String::from(
                "Write UTF-8 text content to a writable path in the sandbox virtual filesystem.",
            ),
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Virtual file path (absolute or relative to the session working directory)."
                    },
                    "content": {
                        "type": "string",
                        "description": "UTF-8 text content to write."
                    },
                    "create_dirs": {
                        "type": "boolean",
                        "description": "Create missing parent directories automatically (default: true)."
                    }
                },
                "required": ["path", "content"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: String::from("list_files"),
            description: String::from(
                "List files and directories inside the sandbox virtual filesystem.",
            ),
            parameters_schema: serde_json::json!({
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Virtual directory path to list (defaults to the session working directory)."
                    },
                    "recursive": {
                        "type": "boolean",
                        "description": "Recursively list subdirectories (default: false)."
                    },
                    "max_entries": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Maximum number of entries to return (default: 500)."
                    }
                },
                "additionalProperties": false
            }),
        },
    ]
}

#[derive(Deserialize)]
struct BashArgs {
    script: String,
}

#[derive(Deserialize)]
struct PythonArgs {
    code: String,
}

#[derive(Deserialize)]
struct ReadFileArgs {
    path: String,
    #[serde(default)]
    offset: u64,
    #[serde(default)]
    limit: Option<usize>,
}

#[derive(Deserialize)]
struct WriteFileArgs {
    path: String,
    content: String,
    #[serde(default = "default_true")]
    create_dirs: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct ListFilesArgs {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    recursive: bool,
    #[serde(default)]
    max_entries: Option<usize>,
}

pub(crate) async fn dispatch_call_tool(
    session: &HarnessSession,
    name: &str,
    args: serde_json::Value,
) -> Result<serde_json::Value, HarnessError> {
    let redactor = refresh_redactor(&session.config().vault, session.fallback_redactor())?;

    let res = match name {
        "bash" => handle_bash(session, args).await,
        "python" => handle_python(session, args).await,
        "read_file" => handle_read_file(session, args, &redactor),
        "write_file" => handle_write_file(session, args),
        "list_files" => handle_list_files(session, args),
        other => Err(HarnessError::UnknownTool(other.to_owned())),
    };

    match res {
        Ok(val) => {
            let fresh_redactor =
                current_redactor(&session.config().vault, session.fallback_redactor());
            Ok(redact_json_value(val, &fresh_redactor))
        }
        Err(err) => {
            let fresh_redactor =
                current_redactor(&session.config().vault, session.fallback_redactor());
            Err(redact_harness_error(err, &fresh_redactor))
        }
    }
}

fn parse_args<T: for<'de> Deserialize<'de>>(
    tool: &str,
    args: serde_json::Value,
) -> Result<T, HarnessError> {
    serde_json::from_value(args)
        .map_err(|e| HarnessError::InvalidArgs(format!("{tool} arguments: {e}")))
}

async fn handle_bash(
    session: &HarnessSession,
    args: serde_json::Value,
) -> Result<serde_json::Value, HarnessError> {
    let parsed: BashArgs = parse_args("bash", args)?;
    let out = session.exec_bash(&parsed.script).await?;
    let duration_ms = u64::try_from(out.duration.as_millis()).unwrap_or(u64::MAX);
    Ok(serde_json::json!({
        "exit_code": out.status.code(),
        "stdout": String::from_utf8_lossy(&out.stdout),
        "stderr": String::from_utf8_lossy(&out.stderr),
        "truncated": out.truncated,
        "duration_ms": duration_ms,
    }))
}

async fn handle_python(
    session: &HarnessSession,
    args: serde_json::Value,
) -> Result<serde_json::Value, HarnessError> {
    let parsed: PythonArgs = parse_args("python", args)?;
    let out = session.exec_python(&parsed.code).await?;
    let duration_ms = u64::try_from(out.duration.as_millis()).unwrap_or(u64::MAX);
    Ok(serde_json::json!({
        "exit_code": out.status.code(),
        "stdout": String::from_utf8_lossy(&out.stdout),
        "stderr": String::from_utf8_lossy(&out.stderr),
        "truncated": out.truncated,
        "duration_ms": duration_ms,
    }))
}

fn handle_read_file(
    session: &HarnessSession,
    args: serde_json::Value,
    redactor: &SecretRedactor,
) -> Result<serde_json::Value, HarnessError> {
    let parsed: ReadFileArgs = parse_args("read_file", args)?;
    let vfs_path = resolve_vfs_path(session.default_cwd(), &parsed.path)?;
    let proc_info = session.default_proc_info();

    let mut file = session.vfs().open_with_ctx(
        &proc_info,
        &vfs_path,
        OpenFlags {
            read: true,
            ..Default::default()
        },
    )?;

    if parsed.offset > 0 {
        file.seek(SeekFrom::Start(parsed.offset))
            .map_err(|e| HarnessError::Vfs(VfsError::Io(e.to_string())))?;
    }

    let max_cap = session.limits().max_output_bytes.map(|n| n.max(64 * 1024));
    let max_read = match (parsed.limit, max_cap) {
        (Some(0), _) => {
            return Err(HarnessError::InvalidArgs(
                "read_file limit must be at least 1".to_owned(),
            ));
        }
        (Some(l), Some(cap)) => Some(l.min(cap)),
        (Some(l), None) => Some(l),
        (None, cap) => cap,
    };

    let mut buf = Vec::new();
    let mut scratch = [0u8; 8192];
    let mut truncated = false;

    while max_read.is_none_or(|m| buf.len() < m) {
        let want = match max_read {
            Some(m) => (m - buf.len()).min(scratch.len()),
            None => scratch.len(),
        };
        let n = file.read(&mut scratch[..want])?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&scratch[..n]);
    }

    if max_read.is_some_and(|m| buf.len() == m) {
        let mut probe = [0u8; 1];
        if let Ok(n) = file.read(&mut probe)
            && n > 0
        {
            truncated = true;
        }
    }

    let content = redactor.redact_str(&String::from_utf8_lossy(&buf));
    let bytes_read = buf.len();
    Ok(serde_json::json!({
        "path": vfs_path.as_str(),
        "content": content,
        "bytes_read": bytes_read,
        "truncated": truncated,
    }))
}

fn handle_write_file(
    session: &HarnessSession,
    args: serde_json::Value,
) -> Result<serde_json::Value, HarnessError> {
    let parsed: WriteFileArgs = parse_args("write_file", args)?;
    let vfs_path = resolve_vfs_path(session.default_cwd(), &parsed.path)?;
    let proc_info = session.default_proc_info();

    if parsed.create_dirs
        && let Some(parent) = vfs_path.parent()
    {
        ensure_dirs(session, &proc_info, &parent)?;
    }

    let mut file = session.vfs().open_with_ctx(
        &proc_info,
        &vfs_path,
        OpenFlags {
            write: true,
            create: true,
            truncate: true,
            mode: 0o644,
            ..Default::default()
        },
    )?;

    let bytes = parsed.content.as_bytes();
    let mut written = 0usize;
    while written < bytes.len() {
        let n = file.write(&bytes[written..])?;
        if n == 0 {
            return Err(HarnessError::Vfs(VfsError::Io(
                "VFS write returned 0 bytes".to_owned(),
            )));
        }
        written += n;
    }
    file.flush()?;

    Ok(serde_json::json!({
        "path": vfs_path.as_str(),
        "bytes_written": bytes.len(),
    }))
}

fn ensure_dirs(
    session: &HarnessSession,
    proc_info: &ProcessContextInfo,
    dir: &VfsPath,
) -> Result<(), HarnessError> {
    if dir.as_str() == "/" {
        return Ok(());
    }
    let mut cur = VfsPath::root();
    for seg in dir.as_str().split('/').filter(|s| !s.is_empty()) {
        cur = cur.join(seg)?;
        match session.vfs().stat_with_ctx(proc_info, &cur, true) {
            Ok(meta) => {
                if meta.file_type != FileType::Dir {
                    return Err(HarnessError::Vfs(VfsError::NotADirectory(cur.to_string())));
                }
            }
            Err(VfsError::NotFound(_)) => {
                match session.vfs().mkdir_with_ctx(proc_info, &cur, 0o755) {
                    Ok(()) | Err(VfsError::AlreadyExists(_)) => {}
                    Err(e) => return Err(HarnessError::Vfs(e)),
                }
            }
            Err(e) => return Err(HarnessError::Vfs(e)),
        }
    }
    Ok(())
}

fn handle_list_files(
    session: &HarnessSession,
    args: serde_json::Value,
) -> Result<serde_json::Value, HarnessError> {
    let parsed: ListFilesArgs = parse_args("list_files", args)?;
    let target = match parsed.path {
        Some(raw) => resolve_vfs_path(session.default_cwd(), &raw)?,
        None => session.default_cwd().clone(),
    };
    let max_entries = parsed.max_entries.unwrap_or(500).clamp(1, 5000);
    let proc_info = session.default_proc_info();

    let mut items = Vec::new();
    let mut truncated = false;

    if !parsed.recursive {
        let mut entries = session.vfs().read_dir_with_ctx(&proc_info, &target)?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            if items.len() >= max_entries {
                truncated = true;
                break;
            }
            let child_path = target.join(&entry.name)?;
            let size = session
                .vfs()
                .stat_with_ctx(&proc_info, &child_path, false)
                .map(|m| m.len)
                .unwrap_or(0);
            items.push(serde_json::json!({
                "path": child_path.as_str(),
                "name": entry.name,
                "type": file_type_label(entry.file_type),
                "size": size,
            }));
        }
    } else {
        let mut queue = VecDeque::new();
        let mut visited = BTreeSet::new();
        queue.push_back(target.clone());
        visited.insert(target.clone());

        while let Some(dir) = queue.pop_front() {
            let mut entries = session.vfs().read_dir_with_ctx(&proc_info, &dir)?;
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            for entry in entries {
                if items.len() >= max_entries {
                    truncated = true;
                    break;
                }
                let child_path = dir.join(&entry.name)?;
                let size = session
                    .vfs()
                    .stat_with_ctx(&proc_info, &child_path, false)
                    .map(|m| m.len)
                    .unwrap_or(0);
                items.push(serde_json::json!({
                    "path": child_path.as_str(),
                    "name": entry.name,
                    "type": file_type_label(entry.file_type),
                    "size": size,
                }));
                if entry.file_type == FileType::Dir && visited.insert(child_path.clone()) {
                    queue.push_back(child_path);
                }
            }
            if truncated {
                break;
            }
        }
    }

    Ok(serde_json::json!({
        "path": target.as_str(),
        "entries": items,
        "truncated": truncated,
    }))
}

fn file_type_label(ft: FileType) -> &'static str {
    match ft {
        FileType::File => "file",
        FileType::Dir => "dir",
        FileType::Symlink => "symlink",
        FileType::CharDevice => "char_device",
        FileType::Fifo => "fifo",
        FileType::BlockDevice => "block_device",
    }
}
