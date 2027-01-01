//! Standalone `ratatui` TUI & AI harness dogfooding the public `potemkin` crate (Phase 7).

mod app;
mod cli;
mod llm;
mod ui;

use std::io::{self, BufRead, Write};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use crossterm::event::{self, DisableMouseCapture, EnableMouseCapture, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use zeroize::Zeroizing;

use crate::app::{App, AppLaunchConfig};
use crate::cli::{
    Cli, CliCommand, VaultOpenStatus, build_session_from_cli, inspect_vault, resolve_llm_config,
    unlock_vault_with_passphrase,
};
use crate::llm::build_llm_client;

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::var_os("RUST_LOG").is_some() {
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(io::stderr)
            .init();
    }

    let cli = Cli::parse();

    if let Some(CliCommand::Exec { ref script }) = cli.command {
        return run_headless_exec(&cli, script).await;
    }

    run_interactive_tui(cli).await
}

async fn run_headless_exec(cli: &Cli, script: &[String]) -> ExitCode {
    let vault = match &cli.vault {
        Some(path) => match inspect_vault(path) {
            Ok(VaultOpenStatus::Ready(v)) => Some(v),
            Ok(VaultOpenStatus::NeedsPassphrase(locked_path)) => {
                let passphrase: Zeroizing<String> = match std::env::var("POTEMKIN_VAULT_PASSPHRASE")
                {
                    Ok(val) => Zeroizing::new(val),
                    Err(_) => match prompt_passphrase_line(&locked_path) {
                        Ok(val) => val,
                        Err(err) => {
                            let _ =
                                writeln!(io::stderr(), "failed to read vault passphrase: {err}");
                            return ExitCode::FAILURE;
                        }
                    },
                };
                match unlock_vault_with_passphrase(&locked_path, passphrase.as_bytes()) {
                    Ok(v) => Some(v),
                    Err(err) => {
                        let _ = writeln!(io::stderr(), "failed to unlock vault: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            Err(err) => {
                let _ = writeln!(io::stderr(), "failed to open vault: {err}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let session = match build_session_from_cli(cli, vault).await {
        Ok(s) => s,
        Err(err) => {
            let _ = writeln!(io::stderr(), "failed to initialize Potemkin session: {err}");
            return ExitCode::FAILURE;
        }
    };

    let joined = script.join(" ");
    let exec_res = session.exec_bash(&joined).await;
    let _ = session.shutdown().await;

    match exec_res {
        Ok(out) => {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(&out.stdout);
            let _ = stdout.flush();
            let mut stderr = io::stderr().lock();
            let _ = stderr.write_all(&out.stderr);
            let _ = stderr.flush();
            let code = u8::try_from(out.status.code().clamp(0, 255)).unwrap_or(1);
            ExitCode::from(code)
        }
        Err(err) => {
            let _ = writeln!(io::stderr(), "execution failed: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_interactive_tui(cli: Cli) -> ExitCode {
    let llm_config = resolve_llm_config(&cli);
    let model_label = llm_config.model.clone();
    let llm_client = match build_llm_client(llm_config) {
        Ok(c) => c,
        Err(err) => {
            let _ = writeln!(io::stderr(), "failed to initialize LLM client: {err}");
            return ExitCode::FAILURE;
        }
    };

    let launch = AppLaunchConfig::from_cli(&cli, model_label);

    let mut app = match &cli.vault {
        Some(path) => match inspect_vault(path) {
            Ok(VaultOpenStatus::Ready(vault)) => {
                match build_session_from_cli(&cli, Some(vault)).await {
                    Ok(session) => App::new_workspace(Arc::new(session), llm_client, launch),
                    Err(err) => {
                        let _ = writeln!(io::stderr(), "failed to initialize session: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            Ok(VaultOpenStatus::NeedsPassphrase(locked_path)) => {
                App::new_locked(locked_path, cli, llm_client, launch)
            }
            Err(err) => {
                let _ = writeln!(io::stderr(), "failed to inspect vault: {err}");
                return ExitCode::FAILURE;
            }
        },
        None => match build_session_from_cli(&cli, None).await {
            Ok(session) => App::new_workspace(Arc::new(session), llm_client, launch),
            Err(err) => {
                let _ = writeln!(io::stderr(), "failed to initialize session: {err}");
                return ExitCode::FAILURE;
            }
        },
    };

    app.refresh_vfs_now().await;

    let _guard = match TerminalGuard::enter() {
        Ok(g) => g,
        Err(err) => {
            let _ = writeln!(io::stderr(), "failed to enter TUI terminal mode: {err}");
            app.shutdown().await;
            return ExitCode::FAILURE;
        }
    };

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(err) => {
            let _ = writeln!(io::stderr(), "failed to create terminal: {err}");
            app.shutdown().await;
            return ExitCode::FAILURE;
        }
    };

    let res = tui_event_loop(&mut terminal, &mut app).await;
    app.shutdown().await;

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr(), "TUI loop error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn tui_event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
) -> io::Result<()> {
    loop {
        app.tick().await;
        terminal.draw(|frame| ui::render(frame, app))?;

        if app.should_quit {
            break;
        }

        if event::poll(Duration::from_millis(25))? {
            match event::read()? {
                Event::Key(key) => app.handle_key_event(key),
                Event::Mouse(mouse) => app.handle_mouse_event(mouse),
                Event::Resize(_, _) => {}
                Event::FocusGained | Event::FocusLost | Event::Paste(_) => {}
            }
            while event::poll(Duration::from_millis(0))? {
                match event::read()? {
                    Event::Key(key) => app.handle_key_event(key),
                    Event::Mouse(mouse) => app.handle_mouse_event(mouse),
                    Event::Resize(_, _) => {}
                    Event::FocusGained | Event::FocusLost | Event::Paste(_) => {}
                }
            }
        }
    }
    Ok(())
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        execute!(io::stdout(), EnterAlternateScreen, EnableMouseCapture)?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen, DisableMouseCapture);
    }
}

fn prompt_passphrase_line(path: &std::path::Path) -> io::Result<Zeroizing<String>> {
    let mut stderr = io::stderr().lock();
    write!(stderr, "Passphrase for {}: ", path.display())?;
    stderr.flush()?;
    let mut line = Zeroizing::new(String::new());
    io::stdin().lock().read_line(&mut line)?;
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}
