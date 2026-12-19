#![cfg_attr(windows, windows_subsystem = "windows")]

mod common;
#[cfg(all(unix, not(target_os = "macos")))]
mod linux_tray;
#[cfg(target_os = "macos")]
mod macos_tray;
mod menu;
#[cfg(windows)]
mod win_tray;

use app_core::AppPaths;
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};

#[derive(Parser, Debug)]
#[command(
    name = "agdeck-tray",
    version,
    about = "AgDeck cross-platform system tray & zero-flash TUN-free launcher helper (Windows / macOS / Linux)"
)]
struct TrayCli {
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<TrayCmd>,
}

#[derive(Subcommand, Debug)]
enum TrayCmd {
    /// Run resident system tray icon (default when invoked without arguments)
    Tray {
        /// Exit quietly without a popup if another tray instance for this data dir is already running
        #[arg(long)]
        quiet_if_running: bool,
        /// Internal flag: wait up to 6s for an outgoing tray instance to release its lock during self-update restart
        #[arg(long, hide = true)]
        wait_for_restart: bool,
    },
    /// Zero-flash direct TUN-free launch invoked by desktop shortcuts
    Launch {
        #[arg(long, default_value = "app")]
        target: String,
        #[arg(long)]
        gui_notify: bool,
    },
    /// Internal zero-flash windowless trampoline for spawning Electron GUI apps without a console
    #[command(name = "_spawn-detached", hide = true)]
    SpawnDetached {
        #[arg(long)]
        work_dir: Option<PathBuf>,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
}

fn main() {
    if let Some(code) = proxy_core::try_run_ssh_askpass_helper() {
        std::process::exit(code);
    }

    let is_internal_trampoline = std::env::args_os()
        .nth(1)
        .is_some_and(|a| a == "_spawn-detached");

    let cli = match TrayCli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            if is_internal_trampoline {
                std::process::exit(2);
            }
            use clap::error::ErrorKind;
            match e.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    #[cfg(windows)]
                    common::show_info("AgDeck Tray", &e.to_string());
                    #[cfg(not(windows))]
                    print!("{e}");
                }
                _ => {
                    #[cfg(windows)]
                    common::show_error("AgDeck Tray", &e.to_string());
                    #[cfg(not(windows))]
                    eprint!("{e}");
                    std::process::exit(2);
                }
            }
            return;
        }
    };

    // Fast path: internal windowless trampoline (never touches data_dir or shows modal dialogs).
    if let Some(TrayCmd::SpawnDetached { work_dir, cmd }) = cli.command {
        if !run_spawn_detached(work_dir.as_deref(), &cmd) {
            std::process::exit(1);
        }
        return;
    }

    let paths = match AppPaths::resolve(cli.data_dir.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            common::show_error("AgDeck", &e.to_string());
            std::process::exit(1);
        }
    };
    let _ = paths.ensure_dirs();
    let _ = runtime_core::cleanup_stale_old_binaries(None);

    match cli.command.unwrap_or(TrayCmd::Tray {
        quiet_if_running: false,
        wait_for_restart: false,
    }) {
        TrayCmd::Launch { target, gui_notify } => {
            if !common::run_direct_launch(&paths, cli.data_dir.as_deref(), &target, gui_notify) {
                std::process::exit(1);
            }
        }
        TrayCmd::Tray {
            quiet_if_running,
            wait_for_restart,
        } => {
            #[cfg(windows)]
            win_tray::run_tray_loop(paths, cli.data_dir, quiet_if_running, wait_for_restart);
            #[cfg(target_os = "macos")]
            macos_tray::run_tray_loop(paths, cli.data_dir, quiet_if_running, wait_for_restart);
            #[cfg(all(unix, not(target_os = "macos")))]
            linux_tray::run_tray_loop(paths, cli.data_dir, quiet_if_running, wait_for_restart);
        }
        TrayCmd::SpawnDetached { .. } => unreachable!(),
    }
}

fn run_spawn_detached(work_dir: Option<&Path>, cmd: &[String]) -> bool {
    let Some((exe, args)) = cmd.split_first() else {
        return false;
    };
    let mut proc = std::process::Command::new(exe);
    proc.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if let Some(dir) = work_dir {
        proc.current_dir(dir);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        proc.creation_flags(CREATE_NEW_PROCESS_GROUP);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        proc.process_group(0);
    }
    proc.spawn().is_ok()
}
