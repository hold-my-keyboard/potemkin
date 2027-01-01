use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

use uucore::locale;

mod wasi_applets;

const VERSION: &str = "0.13.0";

const APPLETS: &[&str] = &[
    "[", "arch", "b2sum", "base32", "base64", "basename", "basenc", "cat", "chmod", "cksum",
    "comm", "cp", "csplit", "cut", "date", "dd", "dir", "dircolors", "dirname", "du", "echo",
    "env", "expand", "expr", "factor", "false", "fmt", "fold", "head", "hexdump", "hostid",
    "join", "link", "ln", "ls", "md5sum", "mkdir", "mktemp", "mv", "nl", "nproc", "numfmt", "od",
    "paste", "pathchk", "pr", "printenv", "printf", "ptx", "pwd", "readlink", "realpath", "rm",
    "rmdir", "seq", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum", "shred",
    "shuf", "sleep", "sort", "split", "stat", "sum", "tac", "tail", "tee", "test", "touch", "tr",
    "true", "truncate", "tsort", "tty", "uname", "unexpand", "uniq", "unlink", "vdir", "wc",
    "xxd", "yes",
];

fn basename(raw: &str) -> &str {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    base.strip_suffix(".wasm").unwrap_or(base)
}

fn canonical_locale_name(util: &str) -> &str {
    match util {
        "[" => "test",
        "dir" | "vdir" => "ls",
        other => other,
    }
}

fn init_uucore_locale(util: &str) {
    let canonical = canonical_locale_name(util);
    let _ = locale::setup_localization(canonical);
}

fn print_usage() {
    println!(
        "coreutils {VERSION} (potemkin multi-call WASI binary)\n\n\
         Usage: coreutils [function [arguments...]]\n\
                coreutils --list\n\n\
         Currently defined functions:\n    {}",
        APPLETS.join(", ")
    );
}

fn main() -> ExitCode {
    let mut args_iter = uucore::args_os();
    let Some(argv0_os) = args_iter.next() else {
        print_usage();
        return ExitCode::FAILURE;
    };
    let argv0_str = argv0_os.to_string_lossy();
    let exe_name = basename(&argv0_str);

    let (util_name, rest): (String, Vec<OsString>) = if exe_name == "coreutils" {
        let Some(next) = args_iter.next() else {
            print_usage();
            return ExitCode::FAILURE;
        };
        let s = next.to_string_lossy().into_owned();
        if s == "--list" {
            let mut out = io::stdout().lock();
            for a in APPLETS {
                let _ = writeln!(out, "{a}");
            }
            return ExitCode::SUCCESS;
        }
        if s == "--version" || s == "-V" {
            println!("coreutils {VERSION} (potemkin multi-call WASI binary)");
            return ExitCode::SUCCESS;
        }
        if s == "--help" || s == "-h" {
            print_usage();
            return ExitCode::SUCCESS;
        }
        (s, args_iter.collect())
    } else {
        (exe_name.to_owned(), args_iter.collect())
    };

    let util_os = OsString::from(&util_name);
    let full_args = std::iter::once(util_os).chain(rest.iter().cloned());

    let code: i32 = match util_name.as_str() {
        // Pure-Rust WASI applets (POSIX metadata / chmod / stat / du / xxd / hexdump)
        "chmod" => {
            let str_args: Vec<String> = rest.iter().map(|s| s.to_string_lossy().into_owned()).collect();
            wasi_applets::run_chmod(&str_args)
        }
        "stat" => {
            let str_args: Vec<String> = rest.iter().map(|s| s.to_string_lossy().into_owned()).collect();
            wasi_applets::run_stat(&str_args)
        }
        "du" => {
            let str_args: Vec<String> = rest.iter().map(|s| s.to_string_lossy().into_owned()).collect();
            wasi_applets::run_du(&str_args)
        }
        "xxd" => {
            let str_args: Vec<String> = rest.iter().map(|s| s.to_string_lossy().into_owned()).collect();
            wasi_applets::run_xxd(&str_args)
        }
        "hexdump" => {
            let str_args: Vec<String> = rest.iter().map(|s| s.to_string_lossy().into_owned()).collect();
            wasi_applets::run_hexdump(&str_args)
        }
        // uutils/coreutils 0.13.0 WASI applets
        "[" | "test" => {
            init_uucore_locale("test");
            uu_test::uumain(full_args)
        }
        "arch" => { init_uucore_locale("arch"); uu_arch::uumain(full_args) }
        "b2sum" => { init_uucore_locale("b2sum"); uu_b2sum::uumain(full_args) }
        "base32" => { init_uucore_locale("base32"); uu_base32::uumain(full_args) }
        "base64" => { init_uucore_locale("base64"); uu_base64::uumain(full_args) }
        "basename" => { init_uucore_locale("basename"); uu_basename::uumain(full_args) }
        "basenc" => { init_uucore_locale("basenc"); uu_basenc::uumain(full_args) }
        "cat" => { init_uucore_locale("cat"); uu_cat::uumain(full_args) }
        "cksum" => { init_uucore_locale("cksum"); uu_cksum::uumain(full_args) }
        "comm" => { init_uucore_locale("comm"); uu_comm::uumain(full_args) }
        "cp" => { init_uucore_locale("cp"); uu_cp::uumain(full_args) }
        "csplit" => { init_uucore_locale("csplit"); uu_csplit::uumain(full_args) }
        "cut" => { init_uucore_locale("cut"); uu_cut::uumain(full_args) }
        "date" => { init_uucore_locale("date"); uu_date::uumain(full_args) }
        "dd" => { init_uucore_locale("dd"); uu_dd::uumain(full_args) }
        "dir" => { init_uucore_locale("dir"); uu_dir::uumain(full_args) }
        "dircolors" => { init_uucore_locale("dircolors"); uu_dircolors::uumain(full_args) }
        "dirname" => { init_uucore_locale("dirname"); uu_dirname::uumain(full_args) }
        "echo" => { init_uucore_locale("echo"); uu_echo::uumain(full_args) }
        "env" => { init_uucore_locale("env"); uu_env::uumain(full_args) }
        "expand" => { init_uucore_locale("expand"); uu_expand::uumain(full_args) }
        "expr" => { init_uucore_locale("expr"); uu_expr::uumain(full_args) }
        "factor" => { init_uucore_locale("factor"); uu_factor::uumain(full_args) }
        "false" => { init_uucore_locale("false"); uu_false::uumain(full_args) }
        "fmt" => { init_uucore_locale("fmt"); uu_fmt::uumain(full_args) }
        "fold" => { init_uucore_locale("fold"); uu_fold::uumain(full_args) }
        "head" => { init_uucore_locale("head"); uu_head::uumain(full_args) }
        "hostid" => { init_uucore_locale("hostid"); uu_hostid::uumain(full_args) }
        "join" => { init_uucore_locale("join"); uu_join::uumain(full_args) }
        "link" => { init_uucore_locale("link"); uu_link::uumain(full_args) }
        "ln" => { init_uucore_locale("ln"); uu_ln::uumain(full_args) }
        "ls" => { init_uucore_locale("ls"); uu_ls::uumain(full_args) }
        "md5sum" => { init_uucore_locale("md5sum"); uu_md5sum::uumain(full_args) }
        "mkdir" => { init_uucore_locale("mkdir"); uu_mkdir::uumain(full_args) }
        "mktemp" => { init_uucore_locale("mktemp"); uu_mktemp::uumain(full_args) }
        "mv" => { init_uucore_locale("mv"); uu_mv::uumain(full_args) }
        "nl" => { init_uucore_locale("nl"); uu_nl::uumain(full_args) }
        "nproc" => { init_uucore_locale("nproc"); uu_nproc::uumain(full_args) }
        "numfmt" => { init_uucore_locale("numfmt"); uu_numfmt::uumain(full_args) }
        "od" => { init_uucore_locale("od"); uu_od::uumain(full_args) }
        "paste" => { init_uucore_locale("paste"); uu_paste::uumain(full_args) }
        "pathchk" => { init_uucore_locale("pathchk"); uu_pathchk::uumain(full_args) }
        "pr" => { init_uucore_locale("pr"); uu_pr::uumain(full_args) }
        "printenv" => { init_uucore_locale("printenv"); uu_printenv::uumain(full_args) }
        "printf" => { init_uucore_locale("printf"); uu_printf::uumain(full_args) }
        "ptx" => { init_uucore_locale("ptx"); uu_ptx::uumain(full_args) }
        "pwd" => { init_uucore_locale("pwd"); uu_pwd::uumain(full_args) }
        "readlink" => { init_uucore_locale("readlink"); uu_readlink::uumain(full_args) }
        "realpath" => { init_uucore_locale("realpath"); uu_realpath::uumain(full_args) }
        "rm" => { init_uucore_locale("rm"); uu_rm::uumain(full_args) }
        "rmdir" => { init_uucore_locale("rmdir"); uu_rmdir::uumain(full_args) }
        "seq" => { init_uucore_locale("seq"); uu_seq::uumain(full_args) }
        "sha1sum" => { init_uucore_locale("sha1sum"); uu_sha1sum::uumain(full_args) }
        "sha224sum" => { init_uucore_locale("sha224sum"); uu_sha224sum::uumain(full_args) }
        "sha256sum" => { init_uucore_locale("sha256sum"); uu_sha256sum::uumain(full_args) }
        "sha384sum" => { init_uucore_locale("sha384sum"); uu_sha384sum::uumain(full_args) }
        "sha512sum" => { init_uucore_locale("sha512sum"); uu_sha512sum::uumain(full_args) }
        "shred" => { init_uucore_locale("shred"); uu_shred::uumain(full_args) }
        "shuf" => { init_uucore_locale("shuf"); uu_shuf::uumain(full_args) }
        "sleep" => { init_uucore_locale("sleep"); uu_sleep::uumain(full_args) }
        "sort" => { init_uucore_locale("sort"); uu_sort::uumain(full_args) }
        "split" => { init_uucore_locale("split"); uu_split::uumain(full_args) }
        "sum" => { init_uucore_locale("sum"); uu_sum::uumain(full_args) }
        "tac" => { init_uucore_locale("tac"); uu_tac::uumain(full_args) }
        "tail" => { init_uucore_locale("tail"); uu_tail::uumain(full_args) }
        "tee" => { init_uucore_locale("tee"); uu_tee::uumain(full_args) }
        "touch" => { init_uucore_locale("touch"); uu_touch::uumain(full_args) }
        "tr" => { init_uucore_locale("tr"); uu_tr::uumain(full_args) }
        "true" => { init_uucore_locale("true"); uu_true::uumain(full_args) }
        "truncate" => { init_uucore_locale("truncate"); uu_truncate::uumain(full_args) }
        "tsort" => { init_uucore_locale("tsort"); uu_tsort::uumain(full_args) }
        "tty" => { init_uucore_locale("tty"); uu_tty::uumain(full_args) }
        "uname" => { init_uucore_locale("uname"); uu_uname::uumain(full_args) }
        "unexpand" => { init_uucore_locale("unexpand"); uu_unexpand::uumain(full_args) }
        "uniq" => { init_uucore_locale("uniq"); uu_uniq::uumain(full_args) }
        "unlink" => { init_uucore_locale("unlink"); uu_unlink::uumain(full_args) }
        "vdir" => { init_uucore_locale("vdir"); uu_vdir::uumain(full_args) }
        "wc" => { init_uucore_locale("wc"); uu_wc::uumain(full_args) }
        "yes" => { init_uucore_locale("yes"); uu_yes::uumain(full_args) }
        other => {
            eprintln!("coreutils: unknown program '{other}'");
            127
        }
    };

    u8::try_from(code).map_or(ExitCode::FAILURE, ExitCode::from)
}
