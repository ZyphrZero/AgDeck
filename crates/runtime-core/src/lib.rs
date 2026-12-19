pub mod discovery;
pub mod error;
pub mod launcher;
pub mod oauth_discovery;
pub mod orchestrator;
pub mod powertools;
pub mod process;
pub mod quota_service;
pub mod shortcut;
pub mod tray;
pub mod uac_bridge;
pub mod updater;
pub mod wsl_sync;

pub use discovery::{find_agy_cli_exe, find_antigravity_app_exe, find_antigravity_ide_exe};
pub use error::{Result, RuntimeError};
pub use launcher::{
    BYPASS_CHROMIUM, BYPASS_CHROMIUM_NO_TELEMETRY, BYPASS_CSV, BYPASS_CSV_NO_TELEMETRY,
    LaunchOptions, LaunchPlan, LaunchReport, LaunchTarget, augment_agy_cli_args, build_clean_env,
    build_launch_plan, effective_bypass_chromium, effective_bypass_csv, format_shell_proxy_env,
    format_shell_proxy_env_strict, format_shell_proxy_env_with_options, launch_gui_target,
    run_agy_with_proxy, verify_fail_closed_gate,
};
pub use oauth_discovery::{
    DiscoveredOAuthClients, discover_local_antigravity_oauth_clients,
    ensure_oauth_clients_available, extract_oauth_clients_from_bytes,
};
pub use orchestrator::{
    LocalImportReport, RestoreBackupReport, SwitchOptions, SwitchReport,
    capture_or_import_local_accounts, resolve_smart_switch_target, restore_keyring_backup_safe,
    select_next_switchable_account, switch_account_fail_closed,
};
pub use powertools::{
    PowertoolsStatus, inspect_powertools_proxy, is_powertools_installed, sync_powertools_proxy,
};
pub use process::{
    ProcSnapshotEntry, cleanup_suspended_agy_in_parent_shell, ensure_antigravity_log_directories,
    find_standalone_agy_cli_pids, find_target_language_server_pids, force_kill_image,
    is_antigravity_app_running, is_antigravity_ide_running, language_server_pids_from_roots,
    snapshot_process_tree, stop_antigravity_graceful, wait_for_language_server_respawn_excluding,
    wait_for_target_language_server_respawn_excluding,
};
pub use quota_service::{
    AccountProxyRoute, BanProbeReport, BatchQuotaRefreshReport, build_socks5_proxy_url,
    probe_single_account_ban, refresh_all_accounts_quota, refresh_single_account_quota,
    resolve_account_proxy_route,
};
pub use shortcut::{
    ShortcutStatus, create_desktop_shortcut, create_desktop_shortcut_at, inspect_shortcut,
    remove_desktop_shortcut, resolve_desktop_dir,
};
pub use tray::{
    TRAY_WINDOW_CLASS, TraySingleInstanceGuard, TrayStartOutcome, TrayStatus,
    TuiSingleInstanceGuard, acquire_tray_single_instance, acquire_tray_single_instance_with_retry,
    acquire_tui_single_instance, clear_current_tray_instance_record, ensure_console_stdio_attached,
    ensure_tray_started, find_cli_exe, find_cli_exe_near, find_tray_exe, find_tray_exe_near,
    focus_existing_tui_window, format_tray_autostart_command, inspect_tray_status,
    is_running_tray_stale, is_same_exe_path, is_tray_autostart_enabled, is_tray_running,
    is_tui_running, refresh_tui_instance_hwnd, set_tray_autostart, should_sync_autostart_command,
    spawn_console_process, spawn_tray_restart_process, start_tray_from_exe, stop_tray_helper,
    tray_instance_hash, tray_mutex_name, tray_window_title, tui_mutex_name,
    write_current_tray_instance_record,
};
pub use uac_bridge::{
    PatchOp, UacWorkerEnvelope, execute_patch_op_direct, is_elevated, quote_windows_arg,
    run_patch_with_ondemand_uac,
};
pub use updater::{
    AUTO_CHECK_TTL_SECS, CURRENT_VERSION, ERROR_RETRY_TTL_SECS, GITHUB_REPO, InstallLayout,
    RELEASES_PAGE_URL, ReleaseAssetInfo, UpdateApplyOptions, UpdateApplyReport, UpdateCheckCache,
    apply_github_release_update, apply_release_archive_bytes, check_github_release_update,
    cleanup_stale_old_binaries, detect_install_layout, is_newer_version, open_release_page,
    parse_github_release_json, parse_release_version, parse_sha256sums_for_asset,
    select_platform_release_asset, select_release_asset_for_target,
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
        assert!(pwsh.contains("play.googleapis.com"));
        assert!(pwsh.contains("$env:OTEL_SDK_DISABLED = 'true'"));
        let bash = format_shell_proxy_env_with_options("bash", 7890, false, false, false).unwrap();
        assert!(bash.contains("export HTTPS_PROXY='http://127.0.0.1:7890'"));
        assert!(!bash.contains("GODEBUG"));
        assert!(!bash.contains("play.googleapis.com"));
        assert!(!bash.contains("OTEL_SDK_DISABLED"));
    }

    #[test]
    fn augment_agy_cli_args_injects_flag_only_for_acp_subcommand() {
        let plain = vec!["-p".to_string(), "hello".to_string()];
        assert_eq!(augment_agy_cli_args(&plain, true), plain);
        assert_eq!(augment_agy_cli_args(&[], true), Vec::<String>::new());

        let acp = vec!["acp".to_string(), "--stdio".to_string()];
        assert_eq!(
            augment_agy_cli_args(&acp, true),
            vec![
                "acp".to_string(),
                "--disable-telemetry".to_string(),
                "--stdio".to_string()
            ]
        );
        assert_eq!(augment_agy_cli_args(&acp, false), acp);

        let acp_help = vec!["acp".to_string(), "--help".to_string()];
        assert_eq!(augment_agy_cli_args(&acp_help, true), acp_help);

        let acp_explicit = vec!["acp".to_string(), "--disable_telemetry=false".to_string()];
        assert_eq!(augment_agy_cli_args(&acp_explicit, true), acp_explicit);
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
        #[cfg(windows)]
        let (app_exe, app_ls, ide_exe) = (
            Path::new(r"C:\Users\Alice\AppData\Local\Programs\Antigravity\Antigravity.exe"),
            PathBuf::from(
                r"C:\Users\Alice\AppData\Local\Programs\Antigravity\resources\language_server.exe",
            ),
            PathBuf::from(r"C:\Users\Alice\AppData\Local\Programs\Antigravity IDE\Antigravity.exe"),
        );
        #[cfg(not(windows))]
        let (app_exe, app_ls, ide_exe) = (
            Path::new("/Applications/Antigravity.app/Contents/MacOS/Antigravity"),
            PathBuf::from("/Applications/Antigravity.app/Contents/Resources/bin/language_server"),
            PathBuf::from("/Applications/Antigravity IDE.app/Contents/MacOS/Antigravity"),
        );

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

    #[test]
    fn tray_and_cli_exe_resolution_supports_hidden_bin_and_flat_layouts() {
        let tmp = tempfile::TempDir::new().unwrap();
        #[cfg(windows)]
        let (cli_name, tray_name) = ("agdeck.exe", "agdeck-tray.exe");
        #[cfg(not(windows))]
        let (cli_name, tray_name) = ("agdeck", "agdeck-tray");

        // Layout 1: single-entry package with hidden bin\ subfolder (preferred over sibling)
        let pkg = tmp.path().join("pkg");
        let pkg_bin = pkg.join("bin");
        std::fs::create_dir_all(&pkg_bin).unwrap();
        let pkg_cli = pkg.join(cli_name);
        let pkg_hidden_tray = pkg_bin.join(tray_name);
        let pkg_sibling_tray = pkg.join(tray_name);
        std::fs::write(&pkg_cli, b"cli").unwrap();
        std::fs::write(&pkg_hidden_tray, b"tray-bin").unwrap();
        std::fs::write(&pkg_sibling_tray, b"tray-sib").unwrap();

        assert_eq!(find_tray_exe_near(&pkg_cli), Some(pkg_hidden_tray.clone()));
        assert_eq!(find_cli_exe_near(&pkg_hidden_tray), Some(pkg_cli.clone()));

        // Layout 2: flat cargo target\release layout
        let flat = tmp.path().join("flat");
        std::fs::create_dir_all(&flat).unwrap();
        let flat_cli = flat.join(cli_name);
        let flat_tray = flat.join(tray_name);
        std::fs::write(&flat_cli, b"cli").unwrap();
        std::fs::write(&flat_tray, b"tray").unwrap();

        assert_eq!(find_tray_exe_near(&flat_cli), Some(flat_tray.clone()));
        assert_eq!(find_cli_exe_near(&flat_tray), Some(flat_cli));
    }

    #[test]
    fn stale_tray_detection_and_autostart_sync_work_accurately() {
        use std::path::Path;

        let old_debug = Path::new(r"E:\GitHub\AgDeck\target\debug\agdeck-tray.exe");
        let new_dist = Path::new(r"E:\GitHub\AgDeck\dist\AgDeck\bin\agdeck-tray.exe");
        // Different binary paths are always stale even when creation time is newer than mtime.
        assert!(is_running_tray_stale(
            old_debug,
            2_000,
            new_dist,
            Some(1_000)
        ));

        // Same path with older/equal disk mtime is up to date (including \\?\ extended prefix & casing on Windows).
        #[cfg(windows)]
        let extended_same = Path::new(r"\\?\e:\github\agdeck\dist\agdeck\bin\AGDECK-TRAY.EXE");
        #[cfg(not(windows))]
        let extended_same = new_dist;
        assert!(!is_running_tray_stale(
            extended_same,
            2_000,
            new_dist,
            Some(2_000)
        ));
        assert!(!is_running_tray_stale(
            extended_same,
            2_000,
            new_dist,
            Some(1_500)
        ));

        // Same path rebuilt on disk AFTER the tray process started -> stale.
        assert!(is_running_tray_stale(
            extended_same,
            2_000,
            new_dist,
            Some(2_001)
        ));

        // Autostart sync updates moved default entry, skips identical path and --data-dir overrides.
        assert!(should_sync_autostart_command(
            r#""E:\GitHub\AgDeck\target\release\agdeck-tray.exe" tray --quiet-if-running"#,
            new_dist,
            None
        ));
        assert!(!should_sync_autostart_command(
            r#""E:\GitHub\AgDeck\dist\AgDeck\bin\agdeck-tray.exe" tray --quiet-if-running"#,
            new_dist,
            None
        ));
        assert!(!should_sync_autostart_command(
            r#""E:\GitHub\AgDeck\target\release\agdeck-tray.exe" tray --quiet-if-running"#,
            new_dist,
            Some(Path::new(r"C:\Temp\Isolated"))
        ));
        assert!(!should_sync_autostart_command(
            r#""E:\GitHub\AgDeck\target\release\agdeck-tray.exe" --data-dir "C:\Custom" tray --quiet-if-running"#,
            new_dist,
            None
        ));
    }

    #[test]
    fn direct_local_mode_gate_and_quota_route_work_without_ssh_or_clash_rules() {
        let tmp = tempfile::TempDir::new().unwrap();
        let paths = app_core::AppPaths::from_root(tmp.path());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let mut cfg = app_core::AppConfig::default();
        cfg.proxy.mode = app_core::ProxyMode::DirectLocal;
        cfg.proxy.mixed_port = Some(port);
        assert!(cfg.exits.is_empty());

        // Open local proxy port passes launch gate & quota routing with zero SSH exits or Clash scripts.
        assert_eq!(verify_fail_closed_gate(&paths, &cfg).unwrap(), port);

        let acc = app_core::AccountRecord {
            index: 1,
            email: "local@example.com".into(),
            alias: None,
            bound_exit_id: None,
            refresh_token: Some("1//ref".into()),
            access_token: "ya29.tok".into(),
            expires_at_ms: 1_900_000_000_000,
            id_token: None,
            client_kind: app_core::OAuthClientKind::Personal,
            oauth_client_key: None,
            is_gcp_tos: false,
            project_id: None,
            device_profile: None,
            device_history: Vec::new(),
            created_at: "2026-12-05T00:00:00Z".into(),
            last_used_at: None,
        };
        let secrets = app_core::SecretStore::default();
        assert_eq!(
            resolve_account_proxy_route(&paths, &cfg, &secrets, &acc),
            AccountProxyRoute::Proxy {
                url: format!("http://127.0.0.1:{port}"),
                via_label: format!("local:{port}"),
            }
        );

        // Once the local proxy stops listening, DirectLocal still refuses unproxied launch/quota!
        drop(listener);
        assert!(verify_fail_closed_gate(&paths, &cfg).is_err());
        assert!(matches!(
            resolve_account_proxy_route(&paths, &cfg, &secrets, &acc),
            AccountProxyRoute::Unavailable(_)
        ));
    }

    #[test]
    fn windows_command_line_builder_quotes_spaces_in_exe_and_data_dir() {
        use std::path::Path;
        let cmd = tray::build_windows_command_line(
            Path::new(r"C:\Program Files\AgDeck\agdeck.exe"),
            &["--data-dir".into(), r"C:\My Data\AgDeck".into()],
        );
        assert_eq!(
            cmd,
            r#""C:\Program Files\AgDeck\agdeck.exe" --data-dir "C:\My Data\AgDeck""#
        );
    }

    #[test]
    fn process_tree_descendant_ls_isolation_and_wsl_helpers() {
        use std::path::{Path, PathBuf};

        let snap = vec![
            ProcSnapshotEntry {
                pid: 100,
                ppid: 1,
                is_stopped: false,
                name_lower: "antigravity".into(),
                exe_path: Some(PathBuf::from(
                    "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
                )),
                args_lower: "/applications/antigravity.app/contents/macos/antigravity".into(),
            },
            ProcSnapshotEntry {
                pid: 101,
                ppid: 100,
                is_stopped: false,
                name_lower: "antigravity helper (renderer)".into(),
                exe_path: Some(PathBuf::from(
                    "/Applications/Antigravity.app/Contents/Frameworks/Antigravity Helper (Renderer).app/Contents/MacOS/Antigravity Helper (Renderer)",
                )),
                args_lower: "--type=renderer".into(),
            },
            ProcSnapshotEntry {
                pid: 102,
                ppid: 100,
                is_stopped: false,
                name_lower: "language_server_macos_arm".into(),
                exe_path: Some(PathBuf::from(
                    "/Applications/Antigravity.app/Contents/Resources/bin/language_server_macos_arm",
                )),
                args_lower: "language_server_macos_arm".into(),
            },
            ProcSnapshotEntry {
                pid: 200,
                ppid: 1,
                is_stopped: false,
                name_lower: "antigravity".into(),
                exe_path: Some(PathBuf::from(
                    "/Applications/Antigravity IDE.app/Contents/MacOS/Antigravity",
                )),
                args_lower: "/applications/antigravity ide.app/contents/macos/antigravity".into(),
            },
            ProcSnapshotEntry {
                pid: 201,
                ppid: 200,
                is_stopped: false,
                name_lower: "antigravity helper (extension)".into(),
                exe_path: Some(PathBuf::from(
                    "/Applications/Antigravity IDE.app/Contents/Frameworks/Antigravity Helper.app/Contents/MacOS/Antigravity Helper",
                )),
                args_lower: "--type=utility".into(),
            },
            // IDE 2.6+/2.9+ spawns external `~/.gemini/bin/agy --hub` under extension host child (PID 201)!
            ProcSnapshotEntry {
                pid: 202,
                ppid: 201,
                is_stopped: false,
                name_lower: "agy".into(),
                exe_path: Some(PathBuf::from("/Users/alice/.gemini/bin/agy")),
                args_lower: "/users/alice/.gemini/bin/agy --hub".into(),
            },
        ];

        let app_roots = process::find_app_gui_pids_in_snapshot(
            &snap,
            Some(Path::new(
                "/Applications/Antigravity.app/Contents/MacOS/Antigravity",
            )),
        );
        let ide_roots = process::find_ide_pids_in_snapshot(
            &snap,
            Some(Path::new(
                "/Applications/Antigravity IDE.app/Contents/MacOS/Antigravity",
            )),
        );
        assert_eq!(app_roots, vec![100]);
        assert_eq!(ide_roots, vec![200]);

        // APP hot-switch finds ONLY PID 102 (`language_server_macos_arm`), never IDE's `agy` (PID 202)!
        assert_eq!(
            language_server_pids_from_roots(&snap, &app_roots),
            vec![102]
        );
        // IDE hot-switch walks 200 -> 201 -> 202 (`~/.gemini/bin/agy --hub`), never APP's PID 102!
        assert_eq!(
            language_server_pids_from_roots(&snap, &ide_roots),
            vec![202]
        );

        // WSL helper unit checks
        assert_eq!(
            wsl_sync::extract_wsl_distro(r"\\wsl.localhost\Ubuntu-24.04\home\alice\.gemini"),
            Some("Ubuntu-24.04".into())
        );
        let sample_utf16: Vec<u8> = "\u{feff}Ubuntu\r\nDebian\r\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert!(wsl_sync::parse_running_wsl_output(&sample_utf16, "ubuntu"));
        assert!(!wsl_sync::parse_running_wsl_output(&sample_utf16, "Arch"));
        let homes = vec![
            PathBuf::from(r"\\wsl.localhost\Ubuntu\home\alice"),
            PathBuf::from(r"\\wsl.localhost\Ubuntu\home\bob"),
            PathBuf::from(r"\\wsl.localhost\Debian\home\carol"),
        ];
        // Partial failure in Ubuntu skips Ubuntu reload while keeping Debian (#4240).
        assert_eq!(
            wsl_sync::resolve_reload_signal_distros(&homes, &[true, false, true]),
            vec!["Debian".to_string()]
        );
    }

    #[cfg(any(windows, unix))]
    #[test]
    fn tui_single_instance_mutex_blocks_second_console_and_isolates_data_dirs() {
        let tmp = tempfile::TempDir::new().unwrap();
        let paths_a = app_core::AppPaths::from_root(tmp.path().join("data-a"));
        let paths_b = app_core::AppPaths::from_root(tmp.path().join("data-b"));

        assert!(!is_tui_running(&paths_a));
        let guard_a = acquire_tui_single_instance(&paths_a)
            .unwrap()
            .expect("first console instance must acquire mutex");
        assert!(is_tui_running(&paths_a));
        assert!(paths_a.root().join("tui-instance.json").is_file());

        // Second console targeting the SAME data dir must be rejected!
        assert!(acquire_tui_single_instance(&paths_a).unwrap().is_none());

        // A distinct data dir must remain independent.
        let guard_b = acquire_tui_single_instance(&paths_b)
            .unwrap()
            .expect("distinct data dir must acquire its own console mutex");
        assert!(is_tui_running(&paths_b));

        drop(guard_b);
        drop(guard_a);
        assert!(!is_tui_running(&paths_a));
        assert!(!paths_a.root().join("tui-instance.json").exists());

        // Re-acquiring after clean drop must succeed again.
        let guard_a2 = acquire_tui_single_instance(&paths_a).unwrap();
        assert!(guard_a2.is_some());

        // Tray single-instance lock must behave identically across Windows and Unix.
        assert!(!is_tray_running(&paths_a));
        let tray_a = acquire_tray_single_instance(&paths_a)
            .unwrap()
            .expect("first tray instance must acquire lock");
        assert!(is_tray_running(&paths_a));
        assert!(acquire_tray_single_instance(&paths_a).unwrap().is_none());
        let tray_b = acquire_tray_single_instance(&paths_b)
            .unwrap()
            .expect("distinct data dir tray must be independent");
        assert!(is_tray_running(&paths_b));
        drop(tray_b);
        drop(tray_a);
        assert!(!is_tray_running(&paths_a));
    }
}
