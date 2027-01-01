use std::ffi::OsString;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = match std::env::args_os()
        .map(OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(a) => a,
        Err(bad) => {
            eprintln!(
                "xargs: invalid (non-UTF-8) argument: {}",
                bad.to_string_lossy()
            );
            return ExitCode::from(1);
        }
    };
    let strs: Vec<&str> = args.iter().map(String::as_str).collect();
    let code = findutils::xargs::xargs_main(&strs);
    u8::try_from(code).map_or(ExitCode::FAILURE, ExitCode::from)
}
