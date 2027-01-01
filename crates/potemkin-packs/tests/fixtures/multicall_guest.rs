use std::fs::{self, OpenOptions};
use std::io::Write;

fn main() {
    let mut args = std::env::args();
    let argv0 = args.next().unwrap_or_default();
    let rest: Vec<String> = args.collect();
    let applet = argv0.rsplit('/').next().unwrap_or(&argv0);

    match applet {
        "greet" | "altgreet" => {
            println!("APPLET:{applet}:{argv0}:{}", rest.join(" "));
        }
        "readoverlay" => {
            let path = rest.first().map(String::as_str).unwrap_or("");
            match fs::read_to_string(path) {
                Ok(content) => println!("OVERLAY:{}", content.trim_end()),
                Err(err) => {
                    eprintln!("readoverlay failed for {path}: {err}");
                    std::process::exit(3);
                }
            }
            if let Some(ro_write_path) = rest.get(1) {
                let write_res = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(ro_write_path)
                    .and_then(|mut f| f.write_all(b"tamper"));
                match write_res {
                    Ok(()) => {
                        eprintln!("unexpectedly wrote to readonly path {ro_write_path}");
                        std::process::exit(4);
                    }
                    Err(_) => println!("RO_WRITE_BLOCKED"),
                }
            }
        }
        "multicall" => {
            println!("PRIMARY:{argv0}:{}", rest.join(" "));
        }
        other => {
            eprintln!("unknown applet: {other} (argv0={argv0})");
            std::process::exit(2);
        }
    }
}
