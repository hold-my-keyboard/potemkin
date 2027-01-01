use std::env;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

fn applet_name(raw: &str) -> &str {
    raw.rsplit(['/', '\\']).next().unwrap_or(raw)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let argv0 = args.first().map(|s| applet_name(s.as_str())).unwrap_or("archive");

    let (cmd, rest): (&str, &[String]) = if argv0 == "archive" {
        if args.len() < 2 {
            print_top_usage();
            return ExitCode::from(2);
        }
        (applet_name(&args[1]), &args[2..])
    } else {
        (argv0, args.get(1..).unwrap_or(&[]))
    };

    let code = match cmd {
        "tar" => run_tar(rest),
        "gzip" => run_gzip(rest, false, false),
        "gunzip" => run_gzip(rest, true, false),
        "zcat" => run_gzip(rest, true, true),
        "zip" => run_zip(rest),
        "unzip" => run_unzip(rest),
        "--help" | "-h" => {
            print_top_usage();
            0
        }
        other => {
            eprintln!("archive: unknown applet '{other}'");
            127
        }
    };
    ExitCode::from(code)
}

fn print_top_usage() {
    println!(
        "potemkin-archive 0.1.0 (multi-call binary)\n\
         Applets: tar, gzip, gunzip, zcat, zip, unzip"
    );
}

// ============================================================================
// tar
// ============================================================================

#[derive(Copy, Clone, Eq, PartialEq)]
enum TarMode {
    Create,
    Extract,
    List,
}

fn run_tar(args: &[String]) -> u8 {
    let mut mode: Option<TarMode> = None;
    let mut gzip = false;
    let mut verbose = false;
    let mut file: Option<String> = None;
    let mut directory: Option<PathBuf> = None;
    let mut strip_components: usize = 0;
    let mut paths: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            paths.extend(args[i + 1..].iter().cloned());
            break;
        }
        if arg == "--help" {
            println!(
                "Usage: tar [-c|-x|-t] [-z] [-v] [-f ARCHIVE] [-C DIR] [--strip-components=N] [FILE...]"
            );
            return 0;
        }
        if arg == "--version" {
            println!("tar (potemkin-archive) 0.1.0");
            return 0;
        }
        if let Some(val) = arg.strip_prefix("--file=") {
            file = Some(val.to_owned());
            i += 1;
            continue;
        }
        if arg == "--file" {
            i += 1;
            let Some(v) = args.get(i) else {
                eprintln!("tar: option '--file' requires an argument");
                return 2;
            };
            file = Some(v.clone());
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--directory=") {
            directory = Some(PathBuf::from(val));
            i += 1;
            continue;
        }
        if arg == "--directory" {
            i += 1;
            let Some(v) = args.get(i) else {
                eprintln!("tar: option '--directory' requires an argument");
                return 2;
            };
            directory = Some(PathBuf::from(v));
            i += 1;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--strip-components=") {
            match val.parse::<usize>() {
                Ok(n) => strip_components = n,
                Err(_) => {
                    eprintln!("tar: invalid --strip-components value: {val}");
                    return 2;
                }
            }
            i += 1;
            continue;
        }
        if arg == "--create" {
            mode = Some(TarMode::Create);
            i += 1;
            continue;
        }
        if arg == "--extract" || arg == "--get" {
            mode = Some(TarMode::Extract);
            i += 1;
            continue;
        }
        if arg == "--list" {
            mode = Some(TarMode::List);
            i += 1;
            continue;
        }
        if arg == "--gzip" || arg == "--gunzip" {
            gzip = true;
            i += 1;
            continue;
        }
        if arg == "--verbose" {
            verbose = true;
            i += 1;
            continue;
        }

        // Bundled short flags (also handle classic `tar czf ...` if first arg has no leading `-`)
        let flags_str = if let Some(stripped) = arg.strip_prefix('-') {
            if stripped.is_empty() {
                paths.push(arg.clone());
                i += 1;
                continue;
            }
            stripped
        } else if i == 0 && mode.is_none() {
            arg.as_str()
        } else {
            paths.push(arg.clone());
            i += 1;
            continue;
        };

        let chars: Vec<char> = flags_str.chars().collect();
        let mut idx = 0;
        while idx < chars.len() {
            match chars[idx] {
                'c' => mode = Some(TarMode::Create),
                'x' => mode = Some(TarMode::Extract),
                't' => mode = Some(TarMode::List),
                'z' => gzip = true,
                'v' => verbose = true,
                'f' => {
                    let rest: String = chars[idx + 1..].iter().collect();
                    if !rest.is_empty() {
                        file = Some(rest);
                    } else {
                        i += 1;
                        let Some(v) = args.get(i) else {
                            eprintln!("tar: option '-f' requires an argument");
                            return 2;
                        };
                        file = Some(v.clone());
                    }
                    break;
                }
                'C' => {
                    let rest: String = chars[idx + 1..].iter().collect();
                    if !rest.is_empty() {
                        directory = Some(PathBuf::from(rest));
                    } else {
                        i += 1;
                        let Some(v) = args.get(i) else {
                            eprintln!("tar: option '-C' requires an argument");
                            return 2;
                        };
                        directory = Some(PathBuf::from(v));
                    }
                    break;
                }
                other => {
                    eprintln!("tar: invalid option -- '{other}'");
                    return 2;
                }
            }
            idx += 1;
        }
        i += 1;
    }

    let Some(mode) = mode else {
        eprintln!("tar: must specify one of -c, -x, or -t");
        return 2;
    };

    let res = match mode {
        TarMode::Create => tar_create(file.as_deref(), directory.as_deref(), gzip, verbose, &paths),
        TarMode::Extract => tar_extract(
            file.as_deref(),
            directory.as_deref(),
            gzip,
            verbose,
            strip_components,
            &paths,
        ),
        TarMode::List => tar_list(file.as_deref(), gzip, verbose, &paths),
    };

    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("tar: {e}");
            1
        }
    }
}

fn open_tar_reader(file: Option<&str>) -> io::Result<Box<dyn Read>> {
    match file {
        None | Some("-") => {
            let mut buf = Vec::new();
            io::stdin().read_to_end(&mut buf)?;
            Ok(Box::new(io::Cursor::new(buf)))
        }
        Some(path) => Ok(Box::new(BufReader::new(File::open(path)?))),
    }
}

fn tar_create(
    file: Option<&str>,
    directory: Option<&Path>,
    gzip: bool,
    verbose: bool,
    paths: &[String],
) -> io::Result<()> {
    if paths.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cowardly refusing to create an empty archive",
        ));
    }

    let writer: Box<dyn Write> = match file {
        None | Some("-") => Box::new(BufWriter::new(io::stdout())),
        Some(path) => Box::new(BufWriter::new(File::create(path)?)),
    };

    if gzip {
        let enc = GzEncoder::new(writer, Compression::default());
        let mut builder = tar::Builder::new(enc);
        tar_append_paths(&mut builder, directory, verbose, paths)?;
        let enc = builder.into_inner()?;
        enc.finish()?.flush()?;
    } else {
        let mut builder = tar::Builder::new(writer);
        tar_append_paths(&mut builder, directory, verbose, paths)?;
        builder.into_inner()?.flush()?;
    }
    Ok(())
}

fn build_tar_header(src: &Path, meta: &fs::Metadata) -> io::Result<tar::Header> {
    let mut hdr = tar::Header::new_gnu();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    hdr.set_mtime(mtime);
    hdr.set_uid(0);
    hdr.set_gid(0);
    if meta.is_dir() {
        hdr.set_entry_type(tar::EntryType::Directory);
        hdr.set_mode(if meta.permissions().readonly() { 0o555 } else { 0o755 });
        hdr.set_size(0);
    } else if meta.file_type().is_symlink() {
        let target = fs::read_link(src)?;
        hdr.set_entry_type(tar::EntryType::Symlink);
        hdr.set_link_name(&target)?;
        hdr.set_mode(0o777);
        hdr.set_size(0);
    } else {
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_mode(if meta.permissions().readonly() { 0o444 } else { 0o644 });
        hdr.set_size(meta.len());
    }
    Ok(hdr)
}

fn tar_append_one<W: Write>(
    builder: &mut tar::Builder<W>,
    src: &Path,
    name_in_tar: &Path,
) -> io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    let mut hdr = build_tar_header(src, &meta)?;
    if meta.is_dir() || meta.file_type().is_symlink() {
        builder.append_data(&mut hdr, name_in_tar, io::empty())
    } else {
        let f = File::open(src)?;
        builder.append_data(&mut hdr, name_in_tar, BufReader::new(f))
    }
}

fn tar_append_paths<W: Write>(
    builder: &mut tar::Builder<W>,
    directory: Option<&Path>,
    verbose: bool,
    paths: &[String],
) -> io::Result<()> {
    for raw in paths {
        let src = match directory {
            Some(dir) if !Path::new(raw).is_absolute() => dir.join(raw),
            _ => PathBuf::from(raw),
        };
        let archive_name = raw.trim_start_matches("./").trim_start_matches('/');
        let archive_name = if archive_name.is_empty() { "." } else { archive_name };

        if src.is_dir() {
            for entry in WalkDir::new(&src) {
                let entry = entry.map_err(io::Error::other)?;
                let rel = entry
                    .path()
                    .strip_prefix(&src)
                    .unwrap_or(entry.path());
                let name_in_tar = if rel.as_os_str().is_empty() {
                    PathBuf::from(archive_name)
                } else {
                    Path::new(archive_name).join(rel)
                };
                if verbose {
                    println!("{}", name_in_tar.display());
                }
                tar_append_one(builder, entry.path(), &name_in_tar)?;
            }
        } else {
            if verbose {
                println!("{archive_name}");
            }
            tar_append_one(builder, &src, Path::new(archive_name))?;
        }
    }
    Ok(())
}

fn tar_extract(
    file: Option<&str>,
    directory: Option<&Path>,
    gzip: bool,
    verbose: bool,
    strip_components: usize,
    filters: &[String],
) -> io::Result<()> {
    let reader = open_tar_reader(file)?;
    let dest = directory.unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dest)?;

    if gzip {
        let dec = GzDecoder::new(reader);
        tar_unpack_stream(dec, dest, verbose, strip_components, filters)
    } else {
        tar_unpack_stream(reader, dest, verbose, strip_components, filters)
    }
}

fn tar_unpack_stream<R: Read>(
    reader: R,
    dest: &Path,
    verbose: bool,
    strip_components: usize,
    filters: &[String],
) -> io::Result<()> {
    let mut archive = tar::Archive::new(reader);
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let orig_path = entry.path()?.into_owned();
        if !filters.is_empty() && !matches_tar_filter(&orig_path, filters) {
            continue;
        }
        let stripped: PathBuf = orig_path.components().skip(strip_components).collect();
        if stripped.as_os_str().is_empty() {
            continue;
        }
        let safe_rel = sanitize_relative_path(&stripped)?;
        if safe_rel.as_os_str().is_empty() {
            continue;
        }
        if verbose {
            println!("{}", safe_rel.display());
        }
        let out_path = dest.join(&safe_rel);
        let etype = entry.header().entry_type();
        if etype.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else if etype.is_symlink() || etype.is_hard_link() {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let _ = entry.unpack(&out_path);
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = BufWriter::new(File::create(&out_path)?);
            io::copy(&mut entry, &mut out)?;
            out.flush()?;
        }
    }
    Ok(())
}

fn tar_list(file: Option<&str>, gzip: bool, verbose: bool, filters: &[String]) -> io::Result<()> {
    let reader = open_tar_reader(file)?;
    if gzip {
        tar_list_stream(GzDecoder::new(reader), verbose, filters)
    } else {
        tar_list_stream(reader, verbose, filters)
    }
}

fn tar_list_stream<R: Read>(reader: R, verbose: bool, filters: &[String]) -> io::Result<()> {
    let mut archive = tar::Archive::new(reader);
    for entry_res in archive.entries()? {
        let entry = entry_res?;
        let path = entry.path()?.into_owned();
        if !filters.is_empty() && !matches_tar_filter(&path, filters) {
            continue;
        }
        if verbose {
            let mode = entry.header().mode().unwrap_or(0o644);
            let size = entry.header().size().unwrap_or(0);
            let kind = if entry.header().entry_type().is_dir() { 'd' } else { '-' };
            println!("{kind}{mode:04o} {size:>8} {}", path.display());
        } else {
            println!("{}", path.display());
        }
    }
    Ok(())
}

fn matches_tar_filter(path: &Path, filters: &[String]) -> bool {
    let s = path.to_string_lossy();
    filters.iter().any(|f| {
        let f = f.trim_end_matches('/');
        s == f || s.starts_with(&format!("{f}/"))
    })
}

fn sanitize_relative_path(path: &Path) -> io::Result<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(p) => clean.push(p),
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                if !clean.pop() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("unsafe path traversal in archive: {}", path.display()),
                    ));
                }
            }
        }
    }
    Ok(clean)
}

// ============================================================================
// gzip / gunzip / zcat
// ============================================================================

fn run_gzip(args: &[String], default_decompress: bool, default_stdout: bool) -> u8 {
    let mut decompress = default_decompress;
    let mut to_stdout = default_stdout;
    let mut keep = false;
    let mut force = false;
    let mut test_only = false;
    let mut level: u32 = 6;
    let mut files: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            files.extend(args[i + 1..].iter().cloned());
            break;
        }
        if arg == "--help" || arg == "-h" {
            println!("Usage: gzip [-d] [-c] [-k] [-f] [-t] [-1..-9] [FILE...]");
            return 0;
        }
        if arg == "--decompress" || arg == "--uncompress" {
            decompress = true;
        } else if arg == "--stdout" || arg == "--to-stdout" {
            to_stdout = true;
        } else if arg == "--keep" {
            keep = true;
        } else if arg == "--force" {
            force = true;
        } else if arg == "--test" {
            test_only = true;
            decompress = true;
        } else if arg == "--no-name" || arg == "--quiet" || arg == "--verbose" {
            // accepted no-ops for compatibility
        } else if arg == "-" {
            files.push("-".to_owned());
        } else if let Some(flags) = arg.strip_prefix('-') {
            for ch in flags.chars() {
                match ch {
                    'd' => decompress = true,
                    'c' => to_stdout = true,
                    'k' => keep = true,
                    'f' => force = true,
                    't' => {
                        test_only = true;
                        decompress = true;
                    }
                    'n' | 'q' | 'v' => {}
                    '1'..='9' => level = ch.to_digit(10).unwrap_or(6),
                    other => {
                        eprintln!("gzip: invalid option -- '{other}'");
                        return 2;
                    }
                }
            }
        } else {
            files.push(arg.clone());
        }
        i += 1;
    }

    if files.is_empty() {
        files.push("-".to_owned());
    }

    let mut status = 0u8;
    for f in &files {
        let res = if f == "-" {
            if test_only {
                let mut dec = GzDecoder::new(io::stdin());
                io::copy(&mut dec, &mut io::sink()).map(|_| ())
            } else if decompress {
                let mut dec = GzDecoder::new(io::stdin());
                let mut out = BufWriter::new(io::stdout());
                io::copy(&mut dec, &mut out).and_then(|_| out.flush())
            } else {
                let mut enc = GzEncoder::new(BufWriter::new(io::stdout()), Compression::new(level));
                io::copy(&mut io::stdin(), &mut enc)
                    .and_then(|_| enc.finish())
                    .and_then(|mut w| w.flush())
            }
        } else {
            gzip_file(f, decompress, to_stdout, keep, force, test_only, level)
        };
        if let Err(e) = res {
            eprintln!("gzip: {f}: {e}");
            status = 1;
        }
    }
    status
}

fn gzip_file(
    path: &str,
    decompress: bool,
    to_stdout: bool,
    keep: bool,
    force: bool,
    test_only: bool,
    level: u32,
) -> io::Result<()> {
    if test_only {
        let f = BufReader::new(File::open(path)?);
        let mut dec = GzDecoder::new(f);
        io::copy(&mut dec, &mut io::sink())?;
        return Ok(());
    }

    if decompress {
        let input = BufReader::new(File::open(path)?);
        let mut dec = GzDecoder::new(input);
        if to_stdout {
            let mut out = BufWriter::new(io::stdout());
            io::copy(&mut dec, &mut out)?;
            out.flush()?;
        } else {
            let out_name = path
                .strip_suffix(".gz")
                .or_else(|| path.strip_suffix(".tgz"))
                .map(|s| {
                    if path.ends_with(".tgz") {
                        format!("{s}.tar")
                    } else {
                        s.to_owned()
                    }
                })
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "unknown suffix -- ignored")
                })?;
            if Path::new(&out_name).exists() && !force {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{out_name} already exists"),
                ));
            }
            let mut out = BufWriter::new(File::create(&out_name)?);
            io::copy(&mut dec, &mut out)?;
            out.flush()?;
            if !keep {
                fs::remove_file(path)?;
            }
        }
    } else {
        let mut input = BufReader::new(File::open(path)?);
        if to_stdout {
            let mut enc = GzEncoder::new(BufWriter::new(io::stdout()), Compression::new(level));
            io::copy(&mut input, &mut enc)?;
            enc.finish()?.flush()?;
        } else {
            let out_name = format!("{path}.gz");
            if Path::new(&out_name).exists() && !force {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{out_name} already exists"),
                ));
            }
            let mut enc = GzEncoder::new(BufWriter::new(File::create(&out_name)?), Compression::new(level));
            io::copy(&mut input, &mut enc)?;
            enc.finish()?.flush()?;
            if !keep {
                fs::remove_file(path)?;
            }
        }
    }
    Ok(())
}

// ============================================================================
// zip / unzip
// ============================================================================

fn run_zip(args: &[String]) -> u8 {
    let mut recursive = false;
    let mut quiet = false;
    let mut junk_paths = false;
    let mut level: i64 = 6;
    let mut positional: Vec<String> = Vec::new();

    for arg in args {
        if arg == "--help" || arg == "-h" {
            println!("Usage: zip [-r] [-q] [-j] [-0..-9] ARCHIVE.zip FILE...");
            return 0;
        }
        if let Some(flags) = arg.strip_prefix('-') {
            if flags.is_empty() {
                positional.push(arg.clone());
                continue;
            }
            for ch in flags.chars() {
                match ch {
                    'r' => recursive = true,
                    'q' => quiet = true,
                    'j' => junk_paths = true,
                    '0'..='9' => level = i64::from(ch.to_digit(10).unwrap_or(6)),
                    other => {
                        eprintln!("zip: invalid option -- '{other}'");
                        return 2;
                    }
                }
            }
        } else {
            positional.push(arg.clone());
        }
    }

    if positional.len() < 2 {
        eprintln!("zip: usage: zip [-r] [-q] ARCHIVE.zip FILE...");
        return 2;
    }

    let archive_path = &positional[0];
    let inputs = &positional[1..];

    let res = (|| -> io::Result<()> {
        let file = File::create(archive_path)?;
        let mut zw = ZipWriter::new(BufWriter::new(file));
        let method = if level == 0 {
            CompressionMethod::Stored
        } else {
            CompressionMethod::Deflated
        };
        let opts = SimpleFileOptions::default()
            .compression_method(method)
            .compression_level(Some(level));

        for inp in inputs {
            let p = Path::new(inp);
            if p.is_dir() {
                if !recursive {
                    let name = format!("{}/", inp.trim_end_matches('/'));
                    zw.add_directory(&name, opts)?;
                    if !quiet {
                        println!("  adding: {name}");
                    }
                } else {
                    for entry in WalkDir::new(p) {
                        let entry = entry.map_err(io::Error::other)?;
                        let ep = entry.path();
                        let name_path = if junk_paths {
                            if entry.file_type().is_dir() {
                                continue;
                            }
                            PathBuf::from(ep.file_name().unwrap_or_default())
                        } else {
                            ep.strip_prefix(".").unwrap_or(ep).to_path_buf()
                        };
                        let name = name_path.to_string_lossy().replace('\\', "/");
                        if entry.file_type().is_dir() {
                            let dname = if name.ends_with('/') { name } else { format!("{name}/") };
                            zw.add_directory(&dname, opts)?;
                            if !quiet {
                                println!("  adding: {dname}");
                            }
                        } else {
                            zw.start_file(&name, opts)?;
                            let mut f = File::open(ep)?;
                            io::copy(&mut f, &mut zw)?;
                            if !quiet {
                                println!("  adding: {name}");
                            }
                        }
                    }
                }
            } else {
                let name = if junk_paths {
                    p.file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .into_owned()
                } else {
                    inp.trim_start_matches("./").to_owned()
                };
                zw.start_file(&name, opts)?;
                let mut f = File::open(p)?;
                io::copy(&mut f, &mut zw)?;
                if !quiet {
                    println!("  adding: {name}");
                }
            }
        }
        zw.finish()?.flush()?;
        Ok(())
    })();

    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("zip: {e}");
            1
        }
    }
}

fn run_unzip(args: &[String]) -> u8 {
    let mut dest_dir: Option<PathBuf> = None;
    let mut list_only = false;
    let mut quiet = false;
    let mut overwrite = false;
    let mut never_overwrite = false;
    let mut to_stdout = false;
    let mut test_only = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--help" || arg == "-h" {
            println!("Usage: unzip [-l] [-q] [-o] [-n] [-p] [-t] [-d DIR] ARCHIVE.zip [FILE...]");
            return 0;
        }
        if arg == "-d" {
            i += 1;
            let Some(v) = args.get(i) else {
                eprintln!("unzip: option '-d' requires an argument");
                return 2;
            };
            dest_dir = Some(PathBuf::from(v));
        } else if let Some(flags) = arg.strip_prefix('-') {
            for ch in flags.chars() {
                match ch {
                    'l' => list_only = true,
                    'q' => quiet = true,
                    'o' => overwrite = true,
                    'n' => never_overwrite = true,
                    'p' => to_stdout = true,
                    't' => test_only = true,
                    other => {
                        eprintln!("unzip: invalid option -- '{other}'");
                        return 2;
                    }
                }
            }
        } else {
            positional.push(arg.clone());
        }
        i += 1;
    }

    let Some(archive_path) = positional.first() else {
        eprintln!("unzip: missing archive filename");
        return 2;
    };
    let filters = &positional[1..];

    let res = (|| -> io::Result<()> {
        let file = File::open(archive_path)?;
        let mut za = ZipArchive::new(BufReader::new(file))?;

        if list_only {
            println!("  Length      Name");
            println!("---------  ----");
            let mut total = 0u64;
            for idx in 0..za.len() {
                let entry = za.by_index(idx)?;
                if !filters.is_empty() && !filters.iter().any(|f| entry.name() == f) {
                    continue;
                }
                total += entry.size();
                println!("{:>9}  {}", entry.size(), entry.name());
            }
            println!("---------  ----");
            println!("{total:>9}");
            return Ok(());
        }

        let base = dest_dir.unwrap_or_else(|| PathBuf::from("."));
        if !to_stdout && !test_only {
            fs::create_dir_all(&base)?;
        }

        for idx in 0..za.len() {
            let mut entry = za.by_index(idx)?;
            if !filters.is_empty() && !filters.iter().any(|f| entry.name() == f) {
                continue;
            }
            if test_only {
                io::copy(&mut entry, &mut io::sink())?;
                continue;
            }
            if to_stdout {
                if !entry.is_dir() {
                    let mut out = BufWriter::new(io::stdout());
                    io::copy(&mut entry, &mut out)?;
                    out.flush()?;
                }
                continue;
            }
            let safe_rel = sanitize_relative_path(Path::new(entry.name()))?;
            if safe_rel.as_os_str().is_empty() {
                continue;
            }
            let out_path = base.join(&safe_rel);
            if entry.is_dir() {
                fs::create_dir_all(&out_path)?;
            } else {
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent)?;
                }
                if out_path.exists() {
                    if never_overwrite {
                        continue;
                    }
                    if !overwrite {
                        // Non-interactive sandbox: overwrite safely by default unless -n
                    }
                }
                if !quiet {
                    println!("  inflating: {}", out_path.display());
                }
                let mut out = BufWriter::new(File::create(&out_path)?);
                io::copy(&mut entry, &mut out)?;
                out.flush()?;
            }
        }
        Ok(())
    })();

    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("unzip: {e}");
            1
        }
    }
}
