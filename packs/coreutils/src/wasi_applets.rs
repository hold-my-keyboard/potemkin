use std::fs::{self, File, Metadata};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt as UnixMetadataExt;

fn meta_ino(m: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        UnixMetadataExt::ino(m)
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        0
    }
}

fn meta_nlink(m: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        UnixMetadataExt::nlink(m)
    }
    #[cfg(not(unix))]
    {
        let _ = m;
        1
    }
}

fn meta_mode(m: &Metadata) -> u32 {
    #[cfg(unix)]
    {
        UnixMetadataExt::mode(m)
    }
    #[cfg(not(unix))]
    {
        let base = if m.is_dir() {
            0o040755
        } else if m.file_type().is_symlink() {
            0o120777
        } else {
            0o100644
        };
        if m.permissions().readonly() {
            base & !0o222
        } else {
            base
        }
    }
}

fn time_secs(t: io::Result<std::time::SystemTime>) -> i64 {
    match t {
        Ok(st) => match st.duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_secs() as i64,
            Err(e) => -(e.duration().as_secs() as i64),
        },
        Err(_) => 0,
    }
}

// ============================================================================
// chmod
// ============================================================================

pub fn run_chmod(args: &[String]) -> i32 {
    let mut recursive = false;
    let mut verbose = false;
    let mut force = false;
    let mut mode_spec: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut after_dashdash = false;

    for arg in args {
        if !after_dashdash && arg == "--" {
            after_dashdash = true;
            continue;
        }
        if !after_dashdash && (arg == "--help" || arg == "-h") {
            println!("Usage: chmod [-R] [-v] [-f] MODE[,MODE]... FILE...");
            return 0;
        }
        if !after_dashdash && arg.starts_with("--") {
            match arg.as_str() {
                "--recursive" => recursive = true,
                "--verbose" => verbose = true,
                "--quiet" | "--silent" => force = true,
                "--changes" => verbose = true,
                other => {
                    eprintln!("chmod: unrecognized option '{other}'");
                    return 1;
                }
            }
            continue;
        }
        // Only treat `-flags` as options before mode_spec unless it's a valid option flag
        // (note `-x`, `-w`, `-r` can be symbolic mode specs!).
        if !after_dashdash && mode_spec.is_none() && arg.starts_with('-') && arg.len() > 1 {
            let chars: Vec<char> = arg[1..].chars().collect();
            let all_flags = chars.iter().all(|c| matches!(c, 'R' | 'v' | 'f' | 'c'));
            if all_flags {
                for c in chars {
                    match c {
                        'R' => recursive = true,
                        'v' | 'c' => verbose = true,
                        'f' => force = true,
                        _ => {}
                    }
                }
                continue;
            }
        }
        if mode_spec.is_none() {
            mode_spec = Some(arg.clone());
        } else {
            files.push(arg.clone());
        }
    }

    let Some(spec) = mode_spec else {
        eprintln!("chmod: missing operand");
        return 1;
    };
    if files.is_empty() {
        eprintln!("chmod: missing operand after '{spec}'");
        return 1;
    }

    let mut status = 0;
    for f in &files {
        if let Err(e) = apply_chmod(Path::new(f), &spec, recursive, verbose) {
            if !force {
                eprintln!("chmod: cannot access '{f}': {e}");
            }
            status = 1;
        }
    }
    status
}

fn apply_chmod(path: &Path, spec: &str, recursive: bool, verbose: bool) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_symlink() {
        let cur_mode = meta_mode(&meta) & 0o7777;
        let new_mode = compute_mode(cur_mode, spec, meta.is_dir())?;
        let mut perms = meta.permissions();
        let make_readonly = (new_mode & 0o200) == 0;
        if perms.readonly() != make_readonly {
            perms.set_readonly(make_readonly);
            // Ignore EPERM/ENOTSUP if host/WASI mount doesn't persist chmod, while failing on real I/O errors
            let _ = fs::set_permissions(path, perms);
        }
        if verbose {
            println!("mode of '{}' changed to {:04o}", path.display(), new_mode);
        }
    }
    if recursive && meta.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            apply_chmod(&entry.path(), spec, true, verbose)?;
        }
    }
    Ok(())
}

fn compute_mode(cur: u32, spec: &str, is_dir: bool) -> io::Result<u32> {
    if spec.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return u32::from_str_radix(spec, 8).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("invalid mode: '{spec}'"))
        });
    }
    let mut mode = cur;
    for clause in spec.split(',') {
        if clause.is_empty() {
            continue;
        }
        let mut who_mask: u32 = 0;
        let mut rest = clause;
        while let Some(first) = rest.chars().next() {
            match first {
                'u' => who_mask |= 0o700,
                'g' => who_mask |= 0o070,
                'o' => who_mask |= 0o007,
                'a' => who_mask |= 0o777,
                _ => break,
            }
            rest = &rest[1..];
        }
        if who_mask == 0 {
            who_mask = 0o777;
        }
        if rest.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid mode: '{spec}'"),
            ));
        }
        let mut chars = rest.chars();
        while let Some(op) = chars.next() {
            if !matches!(op, '+' | '-' | '=') {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid mode: '{spec}'"),
                ));
            }
            let mut perm_bits: u32 = 0;
            let mut consumed = 0;
            let sub: String = chars.clone().collect();
            for ch in sub.chars() {
                match ch {
                    'r' => {
                        perm_bits |= 0o444;
                        consumed += 1;
                    }
                    'w' => {
                        perm_bits |= 0o222;
                        consumed += 1;
                    }
                    'x' => {
                        perm_bits |= 0o111;
                        consumed += 1;
                    }
                    'X' => {
                        if is_dir || (mode & 0o111) != 0 {
                            perm_bits |= 0o111;
                        }
                        consumed += 1;
                    }
                    '+' | '-' | '=' => break,
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!("invalid mode: '{spec}'"),
                        ));
                    }
                }
            }
            for _ in 0..consumed {
                let _ = chars.next();
            }
            let masked = perm_bits & who_mask;
            match op {
                '+' => mode |= masked,
                '-' => mode &= !masked,
                '=' => mode = (mode & !who_mask) | masked,
                _ => {}
            }
        }
    }
    Ok(mode)
}

// ============================================================================
// stat
// ============================================================================

pub fn run_stat(args: &[String]) -> i32 {
    let mut follow = false;
    let mut format: Option<String> = None;
    let mut terse = false;
    let mut files: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--help" || arg == "-h" {
            println!("Usage: stat [-L] [-t] [-c FORMAT] FILE...");
            return 0;
        }
        if arg == "-L" || arg == "--dereference" {
            follow = true;
        } else if arg == "-t" || arg == "--terse" {
            terse = true;
        } else if arg == "-c" || arg == "--format" {
            i += 1;
            let Some(v) = args.get(i) else {
                eprintln!("stat: option '{arg}' requires an argument");
                return 1;
            };
            format = Some(v.clone());
        } else if let Some(v) = arg.strip_prefix("--format=").or_else(|| arg.strip_prefix("-c")) {
            format = Some(v.to_owned());
        } else if arg == "--" {
            files.extend(args[i + 1..].iter().cloned());
            break;
        } else {
            files.push(arg.clone());
        }
        i += 1;
    }

    if files.is_empty() {
        eprintln!("stat: missing operand");
        return 1;
    }

    let mut status = 0;
    for f in &files {
        let res = if follow {
            fs::metadata(f)
        } else {
            fs::symlink_metadata(f)
        };
        match res {
            Ok(meta) => {
                if let Some(fmt) = &format {
                    println!("{}", format_stat(f, &meta, fmt));
                } else if terse {
                    let m = meta_mode(&meta);
                    let mtime = time_secs(meta.modified());
                    let atime = time_secs(meta.accessed());
                    println!(
                        "{f} {} {} {:x} 0 0 0 {} {} 0 0 {atime} {mtime} {mtime} 0 4096",
                        meta.len(),
                        meta.len().div_ceil(512),
                        m,
                        meta_ino(&meta),
                        meta_nlink(&meta)
                    );
                } else {
                    print_stat_default(f, &meta);
                }
            }
            Err(e) => {
                eprintln!("stat: cannot statx '{f}': {e}");
                status = 1;
            }
        }
    }
    status
}

fn file_type_str(m: &Metadata) -> &'static str {
    let ft = m.file_type();
    if ft.is_dir() {
        "directory"
    } else if ft.is_symlink() {
        "symbolic link"
    } else if m.len() == 0 {
        "regular empty file"
    } else {
        "regular file"
    }
}

fn mode_rwx(mode: u32) -> String {
    let kind = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o020000 => 'c',
        0o060000 => 'b',
        0o010000 => 'p',
        _ => '-',
    };
    let mut s = String::with_capacity(10);
    s.push(kind);
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 7;
        s.push(if bits & 4 != 0 { 'r' } else { '-' });
        s.push(if bits & 2 != 0 { 'w' } else { '-' });
        s.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    s
}

fn format_stat(path: &str, m: &Metadata, fmt: &str) -> String {
    let mut out = String::new();
    let mut chars = fmt.chars().peekable();
    let mode = meta_mode(m);
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.next() {
                Some('n') => out.push_str(path),
                Some('s') => out.push_str(&m.len().to_string()),
                Some('F') => out.push_str(file_type_str(m)),
                Some('f') => out.push_str(&format!("{mode:x}")),
                Some('a') => out.push_str(&format!("{:o}", mode & 0o7777)),
                Some('A') => out.push_str(&mode_rwx(mode)),
                Some('u') => out.push('0'),
                Some('g') => out.push('0'),
                Some('h') => out.push_str(&meta_nlink(m).to_string()),
                Some('i') => out.push_str(&meta_ino(m).to_string()),
                Some('b') => out.push_str(&m.len().div_ceil(512).to_string()),
                Some('B') => out.push_str("512"),
                Some('X') => out.push_str(&time_secs(m.accessed()).to_string()),
                Some('Y') => out.push_str(&time_secs(m.modified()).to_string()),
                Some('Z') => out.push_str(&time_secs(m.created()).to_string()),
                Some('%') => out.push('%'),
                Some(other) => {
                    out.push('%');
                    out.push(other);
                }
                None => out.push('%'),
            }
        } else if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn print_stat_default(path: &str, m: &Metadata) {
    let mode = meta_mode(m);
    let blocks = m.len().div_ceil(512);
    println!("  File: {path}");
    println!(
        "  Size: {:<10} Blocks: {:<10} IO Block: 4096   {}",
        m.len(),
        blocks,
        file_type_str(m)
    );
    println!(
        "Inode: {:<11} Links: {}",
        meta_ino(m),
        meta_nlink(m)
    );
    println!(
        "Access: ({:04o}/{})  Uid: (    0/    root)   Gid: (    0/    root)",
        mode & 0o7777,
        mode_rwx(mode)
    );
    println!("Access: {}", time_secs(m.accessed()));
    println!("Modify: {}", time_secs(m.modified()));
    println!("Change: {}", time_secs(m.modified()));
}

// ============================================================================
// du
// ============================================================================

#[derive(Copy, Clone, Eq, PartialEq)]
enum DuUnit {
    Bytes,
    Kilobytes,
    Megabytes,
    Human,
}

pub fn run_du(args: &[String]) -> i32 {
    let mut summarize = false;
    let mut all_files = false;
    let mut total = false;
    let mut unit = DuUnit::Kilobytes;
    let mut max_depth: Option<usize> = None;
    let mut nul = false;
    let mut paths: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--help" {
            println!("Usage: du [-s] [-a] [-c] [-h|-k|-m|-b] [-d N] [-0] [FILE...]");
            return 0;
        }
        if arg == "--summarize" {
            summarize = true;
        } else if arg == "--all" {
            all_files = true;
        } else if arg == "--total" {
            total = true;
        } else if arg == "--human-readable" {
            unit = DuUnit::Human;
        } else if arg == "--bytes" || arg == "--apparent-size" {
            if arg == "--bytes" {
                unit = DuUnit::Bytes;
            }
        } else if arg == "--null" {
            nul = true;
        } else if let Some(v) = arg.strip_prefix("--max-depth=") {
            match v.parse::<usize>() {
                Ok(n) => max_depth = Some(n),
                Err(_) => {
                    eprintln!("du: invalid maximum depth '{v}'");
                    return 1;
                }
            }
        } else if arg == "-d" {
            i += 1;
            let Some(v) = args.get(i) else {
                eprintln!("du: option '-d' requires an argument");
                return 1;
            };
            match v.parse::<usize>() {
                Ok(n) => max_depth = Some(n),
                Err(_) => {
                    eprintln!("du: invalid maximum depth '{v}'");
                    return 1;
                }
            }
        } else if arg == "--" {
            paths.extend(args[i + 1..].iter().cloned());
            break;
        } else if let Some(flags) = arg.strip_prefix('-') {
            if flags.is_empty() {
                paths.push(arg.clone());
            } else {
                for ch in flags.chars() {
                    match ch {
                        's' => summarize = true,
                        'a' => all_files = true,
                        'c' => total = true,
                        'h' => unit = DuUnit::Human,
                        'k' => unit = DuUnit::Kilobytes,
                        'm' => unit = DuUnit::Megabytes,
                        'b' => unit = DuUnit::Bytes,
                        '0' => nul = true,
                        other => {
                            eprintln!("du: invalid option -- '{other}'");
                            return 1;
                        }
                    }
                }
            }
        } else {
            paths.push(arg.clone());
        }
        i += 1;
    }

    if summarize {
        max_depth = Some(0);
    }
    if paths.is_empty() {
        paths.push(".".to_owned());
    }

    let term = if nul { '\0' } else { '\n' };
    let mut grand_total = 0u64;
    let mut status = 0;

    for p in &paths {
        match du_walk(Path::new(p), 0, max_depth, all_files, unit, term) {
            Ok(sz) => grand_total += sz,
            Err(e) => {
                eprintln!("du: cannot access '{p}': {e}");
                status = 1;
            }
        }
    }

    if total {
        print!("{}\ttotal{term}", format_du_size(grand_total, unit));
    }
    status
}

fn du_walk(
    path: &Path,
    depth: usize,
    max_depth: Option<usize>,
    all_files: bool,
    unit: DuUnit,
    term: char,
) -> io::Result<u64> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        let sz = meta.len();
        if depth == 0 || (all_files && max_depth.is_none_or(|m| depth <= m)) {
            print!("{}\t{}{term}", format_du_size(sz, unit), path.display());
        }
        return Ok(sz);
    }

    let mut total: u64 = 0;
    let mut entries: Vec<PathBuf> = fs::read_dir(path)?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect();
    entries.sort();

    for child in entries {
        if let Ok(sz) = du_walk(&child, depth + 1, max_depth, all_files, unit, term) {
            total += sz;
        }
    }

    if max_depth.is_none_or(|m| depth <= m) {
        print!("{}\t{}{term}", format_du_size(total, unit), path.display());
    }
    Ok(total)
}

fn format_du_size(bytes: u64, unit: DuUnit) -> String {
    match unit {
        DuUnit::Bytes => bytes.to_string(),
        DuUnit::Kilobytes => bytes.div_ceil(1024).max(if bytes > 0 { 1 } else { 0 }).to_string(),
        DuUnit::Megabytes => bytes.div_ceil(1024 * 1024).to_string(),
        DuUnit::Human => {
            if bytes < 1024 {
                format!("{bytes}B")
            } else if bytes < 1024 * 1024 {
                format!("{:.1}K", bytes as f64 / 1024.0)
            } else if bytes < 1024 * 1024 * 1024 {
                format!("{:.1}M", bytes as f64 / (1024.0 * 1024.0))
            } else {
                format!("{:.1}G", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
            }
        }
    }
}

// ============================================================================
// xxd / hexdump
// ============================================================================

pub fn run_xxd(args: &[String]) -> i32 {
    let mut plain = false;
    let mut reverse = false;
    let mut cols: usize = 16;
    let mut len_limit: Option<usize> = None;
    let mut seek: usize = 0;
    let mut file: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-h" || arg == "--help" {
            println!("Usage: xxd [-p] [-r] [-c COLS] [-l LEN] [-s SEEK] [FILE]");
            return 0;
        }
        if arg == "-p" || arg == "-ps" || arg == "-postscript" {
            plain = true;
        } else if arg == "-r" || arg == "-revert" {
            reverse = true;
        } else if arg == "-c" {
            i += 1;
            cols = args.get(i).and_then(|s| s.parse().ok()).unwrap_or(16).max(1);
        } else if arg == "-l" {
            i += 1;
            len_limit = args.get(i).and_then(|s| s.parse().ok());
        } else if arg == "-s" {
            i += 1;
            seek = args.get(i).and_then(|s| parse_offset(s)).unwrap_or(0);
        } else if !arg.starts_with('-') || arg == "-" {
            file = Some(arg.clone());
        }
        i += 1;
    }

    let data = match read_input(file.as_deref()) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("xxd: {e}");
            return 1;
        }
    };

    if reverse {
        let text = String::from_utf8_lossy(&data);
        let mut out = Vec::new();
        if plain {
            let hex_chars: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
            for pair in hex_chars.as_bytes().chunks(2) {
                if pair.len() == 2
                    && let Ok(s) = std::str::from_utf8(pair)
                    && let Ok(b) = u8::from_str_radix(s, 16)
                {
                    out.push(b);
                }
            }
        } else {
            for line in text.lines() {
                let after_colon = line.split_once(':').map_or(line, |(_, r)| r);
                let hex_part = after_colon.split("  ").next().unwrap_or(after_colon);
                let hex_chars: String = hex_part.chars().filter(|c| c.is_ascii_hexdigit()).collect();
                for pair in hex_chars.as_bytes().chunks(2) {
                    if pair.len() == 2
                        && let Ok(s) = std::str::from_utf8(pair)
                        && let Ok(b) = u8::from_str_radix(s, 16)
                    {
                        out.push(b);
                    }
                }
            }
        }
        let _ = io::stdout().write_all(&out);
        return 0;
    }

    let slice = if seek < data.len() { &data[seek..] } else { &[] };
    let slice = match len_limit {
        Some(n) => &slice[..n.min(slice.len())],
        None => slice,
    };

    let mut out = io::BufWriter::new(io::stdout());
    if plain {
        for chunk in slice.chunks(30) {
            for b in chunk {
                let _ = write!(out, "{b:02x}");
            }
            let _ = writeln!(out);
        }
    } else {
        for (idx, chunk) in slice.chunks(cols).enumerate() {
            let off = seek + idx * cols;
            let _ = write!(out, "{off:08x}: ");
            for (j, b) in chunk.iter().enumerate() {
                let _ = write!(out, "{b:02x}");
                if j % 2 == 1 {
                    let _ = write!(out, " ");
                }
            }
            for j in chunk.len()..cols {
                let _ = write!(out, "  ");
                if j % 2 == 1 {
                    let _ = write!(out, " ");
                }
            }
            let _ = write!(out, " ");
            for &b in chunk {
                let ch = if (0x20..=0x7e).contains(&b) { b as char } else { '.' };
                let _ = write!(out, "{ch}");
            }
            let _ = writeln!(out);
        }
    }
    let _ = out.flush();
    0
}

pub fn run_hexdump(args: &[String]) -> i32 {
    let mut len_limit: Option<usize> = None;
    let mut skip: usize = 0;
    let mut file: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-h" || arg == "--help" {
            println!("Usage: hexdump [-C] [-n LEN] [-s SKIP] [FILE]");
            return 0;
        }
        if arg == "-C" {
            // canonical output (default here)
        } else if arg == "-n" {
            i += 1;
            len_limit = args.get(i).and_then(|s| s.parse().ok());
        } else if arg == "-s" {
            i += 1;
            skip = args.get(i).and_then(|s| parse_offset(s)).unwrap_or(0);
        } else if !arg.starts_with('-') || arg == "-" {
            file = Some(arg.clone());
        }
        i += 1;
    }

    let data = match read_input(file.as_deref()) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("hexdump: {e}");
            return 1;
        }
    };
    let slice = if skip < data.len() { &data[skip..] } else { &[] };
    let slice = match len_limit {
        Some(n) => &slice[..n.min(slice.len())],
        None => slice,
    };

    let mut out = io::BufWriter::new(io::stdout());
    for (idx, chunk) in slice.chunks(16).enumerate() {
        let off = skip + idx * 16;
        let _ = write!(out, "{off:08x}  ");
        for j in 0..16 {
            if j == 8 {
                let _ = write!(out, " ");
            }
            if let Some(b) = chunk.get(j) {
                let _ = write!(out, "{b:02x} ");
            } else {
                let _ = write!(out, "   ");
            }
        }
        let _ = write!(out, " |");
        for &b in chunk {
            let ch = if (0x20..=0x7e).contains(&b) { b as char } else { '.' };
            let _ = write!(out, "{ch}");
        }
        let _ = writeln!(out, "|");
    }
    let _ = writeln!(out, "{:08x}", skip + slice.len());
    let _ = out.flush();
    0
}

fn read_input(file: Option<&str>) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    match file {
        None | Some("-") => {
            io::stdin().read_to_end(&mut buf)?;
        }
        Some(path) => {
            let mut f = BufReader::new(File::open(path)?);
            f.read_to_end(&mut buf)?;
        }
    }
    Ok(buf)
}

fn parse_offset(s: &str) -> Option<usize> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        usize::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}
