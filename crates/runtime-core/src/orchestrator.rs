use crate::discovery::{find_antigravity_app_exe, find_antigravity_ide_exe};
use crate::error::{Result, RuntimeError};
use crate::launcher::{
    LaunchOptions, LaunchReport, LaunchTarget, launch_gui_target, verify_fail_closed_gate,
};
use crate::process::{
    find_app_gui_pids, find_app_language_server_pids, find_ide_pids, force_kill_matching,
    is_antigravity_app_gui_running, is_antigravity_app_running_at, is_antigravity_ide_running_at,
    stop_antigravity_graceful_at, stop_antigravity_ide_graceful_at,
};
use account_core::{
    KEYRING_TARGET, KEYRING_USER, WriteCredentialsOptions, apply_account_credentials_offline,
    backup_current_keyring, decode_credential_bytes, list_keyring_backups, load_vault,
    parse_keyring_account, read_keyring_backup_raw, save_vault, write_gemini_files,
    write_windows_credential_raw,
};
use app_core::{AppConfig, AppPaths, ExitProfile, SecretStore, acquire_process_lock};
use proxy_core::{
    ExitLinkState, RouteState, live_config_matches_exit_and_pins, quick_exit_state,
    resolve_client_context, win_tcp,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct SwitchOptions {
    pub write_keyring: bool,
    pub write_files: bool,
    /// Advanced hot-switch: kill only `language_server` when the active exit did not change and gate is already healthy.
    pub hot_kill_ls_only: bool,
    /// Write credentials offline without launching Antigravity afterward.
    pub no_launch: bool,
    /// Launch in live monitor console window instead of detached background.
    pub monitor_window: bool,
    pub target: LaunchTarget,
}

impl Default for SwitchOptions {
    fn default() -> Self {
        Self {
            write_keyring: cfg!(windows),
            write_files: true,
            hot_kill_ls_only: false,
            no_launch: false,
            monitor_window: false,
            target: LaunchTarget::App,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwitchReport {
    pub account_index: u32,
    pub email: String,
    pub exit_switched_to: Option<String>,
    pub direct_exit_ip: Option<String>,
    pub backup_path: Option<String>,
    pub launch: Option<LaunchReport>,
    pub logs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreBackupReport {
    pub backup_filename: String,
    pub email: Option<String>,
    pub files_synced: usize,
    pub launch: Option<LaunchReport>,
    pub logs: Vec<String>,
}

fn resolve_target_exe(target: LaunchTarget, config: &AppConfig) -> Option<PathBuf> {
    match target {
        LaunchTarget::App => find_antigravity_app_exe(&config.targets.antigravity_app_exe),
        LaunchTarget::Ide => find_antigravity_ide_exe(&config.targets.antigravity_ide_exe),
        LaunchTarget::Cli => None,
    }
}

fn stop_target_cleanly(
    target: LaunchTarget,
    target_exe: Option<&std::path::Path>,
    logs: &mut Vec<String>,
) -> Result<bool> {
    match target {
        LaunchTarget::App => {
            let was_running = is_antigravity_app_running_at(target_exe);
            if !was_running {
                return Ok(false);
            }
            logs.push("Closing running Antigravity APP instance...".into());
            if !stop_antigravity_graceful_at(target_exe, 8) {
                let ok_gui = force_kill_matching(|| find_app_gui_pids(target_exe), 12);
                let ok_ls = force_kill_matching(|| find_app_language_server_pids(target_exe), 8);
                if !ok_gui || !ok_ls {
                    return Err(RuntimeError::ProcessRunning(
                        "Unable to close Antigravity / language_server; close it manually so stale tokens are not written back.".into(),
                    ));
                }
            }
            logs.push("Antigravity APP closed cleanly".into());
            Ok(true)
        }
        LaunchTarget::Ide => {
            let was_running = is_antigravity_ide_running_at(target_exe);
            if !was_running {
                return Ok(false);
            }
            logs.push("Closing running Antigravity IDE instance...".into());
            if !stop_antigravity_ide_graceful_at(target_exe, 8) {
                let ok_ide = force_kill_matching(|| find_ide_pids(target_exe), 12);
                if !ok_ide {
                    return Err(RuntimeError::ProcessRunning(
                        "Unable to close Antigravity IDE; close it manually before switching."
                            .into(),
                    ));
                }
            }
            logs.push("Antigravity IDE closed cleanly".into());
            Ok(true)
        }
        LaunchTarget::Cli => Ok(false),
    }
}

/// Stop ALL running Antigravity GUI/backend clients that share `gemini:antigravity` & `~/.gemini/*`.
fn stop_all_shared_clients(config: &AppConfig, logs: &mut Vec<String>) -> Result<()> {
    let app_exe = find_antigravity_app_exe(&config.targets.antigravity_app_exe);
    let ide_exe = find_antigravity_ide_exe(&config.targets.antigravity_ide_exe);
    stop_target_cleanly(LaunchTarget::App, app_exe.as_deref(), logs)?;
    stop_target_cleanly(LaunchTarget::Ide, ide_exe.as_deref(), logs)?;
    Ok(())
}

/// Explicitly verify a bound exit is live and matches the proxy client's active Fail-Closed config
/// regardless of `pin_google` setting.
fn is_bound_exit_live_and_healthy(
    paths: &AppPaths,
    config: &AppConfig,
    bound_exit: &ExitProfile,
) -> bool {
    if !config
        .proxy
        .active_exit_id
        .as_deref()
        .is_some_and(|id| id.eq_ignore_ascii_case(&bound_exit.id))
    {
        return false;
    }
    let ctx = resolve_client_context(&config.proxy);
    if !ctx.is_running || !win_tcp::is_local_port_open(ctx.mixed_port, 500) {
        return false;
    }
    if ctx.route_state != RouteState::On {
        return false;
    }
    let live_yaml = std::fs::read_to_string(&ctx.live_config_path).unwrap_or_default();
    if !live_config_matches_exit_and_pins(&live_yaml, bound_exit, &config.proxy) {
        return false;
    }
    matches!(
        quick_exit_state(paths, bound_exit),
        ExitLinkState::Listening | ExitLinkState::Connected
    )
}

/// Complete Fail-Closed offline account switch workflow:
/// 0. Acquire cross-process lock, reload fresh config/secrets, and validate ALL inputs & gates BEFORE stopping any process
/// 1. Stop Antigravity APP & IDE cleanly (or kill `language_server` only when hot-switch + healthy gate allow)
/// 2. If the account binds an exit that differs (or Fail-Closed gate isn't healthy), activate exit and save `active_exit_id` ONLY on success
/// 3. Backup current Keyring (DPAPI) and offline-write Keyring + `~/.gemini/*` (ZERO network!)
/// 4. Launch via unified TUN-free proxy launcher with Fail-Closed pre-check & patch watch
pub fn switch_account_fail_closed(
    paths: &AppPaths,
    config: &mut AppConfig,
    secrets: &SecretStore,
    query: &str,
    opts: &SwitchOptions,
) -> Result<SwitchReport> {
    let _lock = acquire_process_lock(paths)?;

    // Reload latest persisted config/secrets under lock so concurrent edits are never overwritten.
    if paths.config_file().exists() {
        *config = AppConfig::load_or_default(paths)?;
    }
    let fresh_secrets = if paths.secrets_file().exists() {
        SecretStore::load_or_default(paths)?
    } else {
        secrets.clone()
    };

    // 0. Upfront validation BEFORE side effects.
    if !opts.no_launch && opts.target == LaunchTarget::Cli {
        return Err(RuntimeError::NotFound(
            "Target 'cli' cannot be GUI-launched; pass --no-launch or choose --target app|ide"
                .into(),
        ));
    }
    if !opts.write_keyring && !opts.write_files {
        return Err(account_core::AccountError::Account(
            "Both keyring and ~/.gemini file targets are disabled".into(),
        )
        .into());
    }

    let mut store = load_vault(paths)?;
    let target_acc = store
        .find(query)
        .map_err(account_core::AccountError::Account)?
        .cloned()
        .ok_or_else(|| {
            account_core::AccountError::Account(format!("Account not found: {query}"))
        })?;

    if target_acc
        .refresh_token
        .as_deref()
        .is_none_or(|t| t.trim().is_empty())
    {
        return Err(account_core::AccountError::Account(format!(
            "Account {} is missing refresh_token; please re-login before switching",
            target_acc.email
        ))
        .into());
    }

    let bound_exit_profile = if let Some(ref bound_id) = target_acc.bound_exit_id {
        let p = config.find_exit(bound_id).cloned().ok_or_else(|| {
            RuntimeError::Proxy(proxy_core::ProxyError::ExitConfig(format!(
                "Bound exit '{}' for {} no longer exists",
                bound_id, target_acc.email
            )))
        })?;
        Some(p)
    } else {
        None
    };

    let target_exe = resolve_target_exe(opts.target, config);
    if !opts.no_launch && target_exe.is_none() {
        return Err(RuntimeError::NotFound(format!(
            "{} executable not found (pass --no-launch to switch credentials only)",
            opts.target.as_str()
        )));
    }

    // For accounts without a bound exit, verify Fail-Closed gate upfront BEFORE closing any client!
    if bound_exit_profile.is_none() && !opts.no_launch {
        let _ = verify_fail_closed_gate(paths, config)?;
    }

    let mut logs = Vec::new();
    let mut exit_switched_to = None;
    let mut direct_exit_ip = None;

    let gate_already_ok = match bound_exit_profile.as_ref() {
        Some(bound) => is_bound_exit_live_and_healthy(paths, config, bound),
        None => true,
    };

    // Hot-switch is ONLY safe when exit does NOT need switching/rebuilding, target is APP, and IDE is not running.
    let ide_exe = find_antigravity_ide_exe(&config.targets.antigravity_ide_exe);
    let ide_running = is_antigravity_ide_running_at(ide_exe.as_deref());
    let app_gui_was_running = is_antigravity_app_gui_running(target_exe.as_deref());
    let can_hot_switch = opts.hot_kill_ls_only
        && gate_already_ok
        && opts.target == LaunchTarget::App
        && !ide_running;

    // 1. Stop running client(s) BEFORE touching exit or shared credentials.
    if can_hot_switch {
        let ls_pids = find_app_language_server_pids(target_exe.as_deref());
        if !ls_pids.is_empty() {
            if !force_kill_matching(|| find_app_language_server_pids(target_exe.as_deref()), 10) {
                return Err(RuntimeError::ProcessRunning(
                    "Unable to terminate language_server.exe; aborting hot-switch to prevent stale-token writeback.".into(),
                ));
            }
            logs.push("Hot-switch: terminated language_server subprocess only".into());
        } else {
            logs.push("Hot-switch: language_server was not running".into());
        }
    } else {
        stop_all_shared_clients(config, &mut logs)?;
    }

    // 2. Enforce bound exit switch (only if exit changed OR Fail-Closed gate isn't already healthy).
    if let Some(ref bound_exit) = bound_exit_profile {
        if !gate_already_ok {
            let report =
                proxy_core::enable_exit_flow(paths, config, &fresh_secrets, Some(bound_exit))?;
            // Persist active_exit_id ONLY after enable_exit_flow succeeded.
            config.set_active_exit(&bound_exit.id)?;
            config.save(paths)?;
            direct_exit_ip = report.direct_ip.clone();
            exit_switched_to = Some(bound_exit.name.clone());
            logs.push(format!(
                "Activated bound exit '{}' ({})",
                bound_exit.name,
                bound_exit.display_endpoint()
            ));
            logs.extend(report.logs);
        } else {
            logs.push(format!(
                "Bound exit '{}' is already active and Fail-Closed healthy (zero network switch)",
                bound_exit.name
            ));
        }
    }

    // 3. Offline credential commit (STRICTLY zero network; rolls back Keyring if file write fails).
    let cred_report = apply_account_credentials_offline(
        paths,
        &target_acc,
        &WriteCredentialsOptions {
            write_keyring: opts.write_keyring,
            write_files: opts.write_files,
        },
    )?;
    if let Some(ref b) = cred_report.backup_file {
        logs.push(format!("Backed up previous Keyring -> {}", b.display()));
    }
    for w in &cred_report.warnings {
        logs.push(format!("[WARN] {w}"));
    }
    if cred_report.keyring_written {
        logs.push("Updated Windows Credential Manager (gemini:antigravity)".into());
    }
    if !cred_report.files_written.is_empty() {
        logs.push(format!(
            "Updated {} ~/.gemini credential file(s) (APP / CLI / IDE 2.9+ backend)",
            cred_report.files_written.len()
        ));
    }

    // 4. Persist last_used_at in DPAPI vault.
    if let Some(rec) = store
        .accounts
        .iter_mut()
        .find(|a| a.index == target_acc.index)
    {
        rec.last_used_at = Some(chrono::Utc::now().to_rfc3339());
    }
    save_vault(paths, &store)?;

    // 5. Launch via unified TUN-free proxy launcher unless `--no-launch` or hot-switch kept GUI open.
    let launch = if opts.no_launch || (can_hot_switch && app_gui_was_running) {
        None
    } else {
        let lrep = launch_gui_target(
            paths,
            config,
            opts.target,
            &LaunchOptions {
                monitor_window: opts.monitor_window,
                restart_if_running: false,
                skip_probe: false,
            },
        )?;
        if let Some(ref pw) = lrep.patch_warning {
            logs.push(format!("[WARN] {pw}"));
        }
        if let Some(ref prw) = lrep.probe_warning {
            logs.push(format!("[WARN] {prw}"));
        }
        logs.push(format!(
            "Launched {} via TUN-free proxy {}",
            lrep.target.as_str(),
            lrep.proxy_url
        ));
        Some(lrep)
    };

    Ok(SwitchReport {
        account_index: target_acc.index,
        email: target_acc.email,
        exit_switched_to,
        direct_exit_ip,
        backup_path: cred_report.backup_file.map(|p| p.display().to_string()),
        launch,
        logs,
    })
}

/// Safely restore a DPAPI Keyring backup (0-based index, 0 = latest):
/// 1. Read chosen backup bytes upfront, then snapshot currently active Keyring so nothing is lost
/// 2. Stop all shared Antigravity clients cleanly to prevent stale-token writeback
/// 3. Write exact lossless bytes back to Windows Credential Manager
/// 4. Sync `~/.gemini/*` files if the backup decodes as a valid account JSON (warns otherwise)
/// 5. Optionally relaunch target in Fail-Closed TUN-free proxy mode
pub fn restore_keyring_backup_safe(
    paths: &AppPaths,
    config: &AppConfig,
    backup_index: usize,
    no_launch: bool,
    target: LaunchTarget,
) -> Result<RestoreBackupReport> {
    let _lock = acquire_process_lock(paths)?;
    let backups = list_keyring_backups(paths)?;
    let chosen = backups.get(backup_index).ok_or_else(|| {
        account_core::AccountError::Account(format!(
            "Keyring backup index {backup_index} not found (available: {})",
            backups.len()
        ))
    })?;
    let raw_bytes = Zeroizing::new(read_keyring_backup_raw(&chosen.path)?);
    if raw_bytes.is_empty() {
        return Err(
            account_core::AccountError::Account("Selected keyring backup is empty".into()).into(),
        );
    }

    let mut logs = Vec::new();
    stop_all_shared_clients(config, &mut logs)?;

    // Snapshot currently active Keyring before overwriting so an unbacked-up login is never lost.
    if let Ok(Some(pre_bak)) = backup_current_keyring(paths) {
        logs.push(format!(
            "Snapshotted current Keyring before restore -> {}",
            pre_bak.display()
        ));
    }

    write_windows_credential_raw(KEYRING_TARGET, KEYRING_USER, &raw_bytes)?;
    logs.push(format!(
        "Restored Windows Credential Manager from {}",
        chosen.filename
    ));

    let decoded = Zeroizing::new(decode_credential_bytes(&raw_bytes));
    let mut files_synced = 0usize;
    let mut email = chosen.summary.email.clone();
    if let Some(rec) = parse_keyring_account(&decoded) {
        email = Some(rec.email.clone());
        let written = write_gemini_files(&rec, None)?;
        files_synced = written.len();
        logs.push(format!(
            "Synchronized {files_synced} ~/.gemini credential file(s)"
        ));
    } else {
        logs.push(
            "[WARN] Backup payload could not be parsed as account JSON; Windows Keyring was restored losslessly, but ~/.gemini/* files were NOT modified."
                .into(),
        );
    }

    let target_exe = resolve_target_exe(target, config);
    let launch = if !no_launch && target != LaunchTarget::Cli && target_exe.is_some() {
        match launch_gui_target(
            paths,
            config,
            target,
            &LaunchOptions {
                monitor_window: false,
                restart_if_running: false,
                skip_probe: true,
            },
        ) {
            Ok(lrep) => {
                logs.push(format!(
                    "Relaunched {} via TUN-free proxy {}",
                    lrep.target.as_str(),
                    lrep.proxy_url
                ));
                Some(lrep)
            }
            Err(e) => {
                logs.push(format!(
                    "[WARN] Keyring restored, but relaunch skipped: {e}"
                ));
                None
            }
        }
    } else {
        None
    };

    Ok(RestoreBackupReport {
        backup_filename: chosen.filename.clone(),
        email,
        files_synced,
        launch,
        logs,
    })
}
