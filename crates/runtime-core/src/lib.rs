pub mod discovery;
pub mod error;
pub mod launcher;
pub mod orchestrator;
pub mod powertools;
pub mod process;
pub mod shortcut;
pub mod tray;
pub mod uac_bridge;

pub use discovery::{find_agy_cli_exe, find_antigravity_app_exe, find_antigravity_ide_exe};
pub use error::{Result, RuntimeError};
pub use launcher::{
    BYPASS_CHROMIUM, BYPASS_CSV, LaunchOptions, LaunchPlan, LaunchReport, LaunchTarget,
    build_clean_env, build_launch_plan, format_shell_proxy_env, format_shell_proxy_env_strict,
    launch_gui_target, run_agy_with_proxy, verify_fail_closed_gate,
};
pub use orchestrator::{
    RestoreBackupReport, SwitchOptions, SwitchReport, restore_keyring_backup_safe,
    switch_account_fail_closed,
};
pub use powertools::{
    PowertoolsStatus, inspect_powertools_proxy, is_powertools_installed, sync_powertools_proxy,
};
pub use process::{
    force_kill_image, is_antigravity_app_running, is_antigravity_ide_running,
    stop_antigravity_graceful,
};
pub use shortcut::{
    ShortcutStatus, create_desktop_shortcut, create_desktop_shortcut_at, inspect_shortcut,
    remove_desktop_shortcut, resolve_desktop_dir,
};
pub use tray::{
    TRAY_WINDOW_CLASS, TrayStatus, ensure_tray_started, find_tray_exe,
    format_tray_autostart_command, inspect_tray_status, is_tray_autostart_enabled, is_tray_running,
    set_tray_autostart, stop_tray_helper, tray_instance_hash, tray_mutex_name, tray_window_title,
};
pub use uac_bridge::{
    PatchOp, UacWorkerEnvelope, execute_patch_op_direct, is_elevated, quote_windows_arg,
    run_patch_with_ondemand_uac,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn clean_env_scrubs_poisoned_vars_and_injects_proxy() {
        let mut overrides = BTreeMap::new();
        overrides.insert("HTTP_PROXY".into(), "http://127.0.0.1:7890".into());
        overrides.insert("NO_PROXY".into(), BYPASS_CSV.into());
        let env = build_clean_env(&overrides, true);
        assert_eq!(
            env.get("HTTP_PROXY").map(String::as_str),
            Some("http://127.0.0.1:7890")
        );
        assert!(!env.contains_key("ELECTRON_RUN_AS_NODE"));
        assert!(!env.contains_key("AGY_POWERTOOLS_PROXY_SPEC"));
    }

    #[test]
    fn shell_proxy_env_formats_all_shells() {
        let pwsh = format_shell_proxy_env("pwsh", 7897, true);
        assert!(pwsh.contains("$env:HTTPS_PROXY = 'http://127.0.0.1:7897'"));
        assert!(pwsh.contains("$env:GODEBUG = 'http2client=0'"));
        let bash = format_shell_proxy_env("bash", 7890, false);
        assert!(bash.contains("export HTTPS_PROXY='http://127.0.0.1:7890'"));
        assert!(!bash.contains("GODEBUG"));
    }

    #[test]
    fn quote_windows_arg_handles_spaces_quotes_and_trailing_backslashes() {
        assert_eq!(quote_windows_arg("plain"), "plain");
        assert_eq!(
            quote_windows_arg(r"C:\Program Files\AgDeck\"),
            r#""C:\Program Files\AgDeck\\""#
        );
        assert_eq!(quote_windows_arg(r#"a"b\c\"d"#), r#""a\"b\c\\\"d""#);
    }

    #[test]
    fn process_path_boundary_and_arg_tokenizer_and_strict_shell_env() {
        use std::path::{Path, PathBuf};
        let app_exe =
            Path::new(r"C:\Users\Alice\AppData\Local\Programs\Antigravity\Antigravity.exe");
        let app_ls = PathBuf::from(
            r"C:\Users\Alice\AppData\Local\Programs\Antigravity\resources\language_server.exe",
        );
        let ide_exe =
            PathBuf::from(r"C:\Users\Alice\AppData\Local\Programs\Antigravity IDE\Antigravity.exe");

        assert!(process::path_matches_dir_or_file(
            Some(&app_ls),
            Some(app_exe)
        ));
        // Sibling directory sharing a prefix (`Antigravity IDE` vs `Antigravity`) MUST NOT match!
        assert!(!process::path_matches_dir_or_file(
            Some(&ide_exe),
            Some(app_exe)
        ));
        // Fail-closed when process image path cannot be queried.
        assert!(!process::path_matches_dir_or_file(None, Some(app_exe)));

        // Quote-aware tokenizer preserves paths with spaces and strips quotes cleanly.
        let toks = launcher::tokenize_args(
            r#"--user-data-dir "C:\My Data\Profile 1" --proxy-server http://evil:1 --foo=bar"#,
        );
        assert_eq!(
            toks,
            vec![
                "--user-data-dir",
                r"C:\My Data\Profile 1",
                "--proxy-server",
                "http://evil:1",
                "--foo=bar"
            ]
        );

        assert!(format_shell_proxy_env_strict("bogus-shell", 7890, false).is_err());
        assert!(format_shell_proxy_env_strict("cmd", 7890, true).is_ok());
    }

    #[test]
    fn tray_identity_and_autostart_command_are_deterministic_and_quoted() {
        use std::path::Path;
        let tmp = tempfile::TempDir::new().unwrap();
        let paths = app_core::AppPaths::from_root(tmp.path().join("Data Dir"));
        let mutex = tray_mutex_name(&paths);
        let title = tray_window_title(&paths);
        assert!(mutex.starts_with("Local\\AgDeckTraySingleInstance_"));
        assert!(title.starts_with("AgDeck Tray ["));

        let cmd = format_tray_autostart_command(
            Path::new(r"C:\Program Files\AgDeck\agdeck-tray.exe"),
            Some(Path::new(r"C:\My Data\AgDeck")),
        );
        assert_eq!(
            cmd,
            r#""C:\Program Files\AgDeck\agdeck-tray.exe" --data-dir "C:\My Data\AgDeck" tray --quiet-if-running"#
        );
    }
}
