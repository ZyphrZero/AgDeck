use crate::discovery::{find_antigravity_app_exe, find_antigravity_ide_exe};
use crate::error::{Result, RuntimeError};
use crate::launcher::{
    LaunchOptions, LaunchReport, LaunchTarget, launch_gui_target, verify_fail_closed_gate,
};
use crate::process::{
    find_app_gui_pids, find_app_language_server_pids, find_ide_pids, force_kill_matching,
    is_antigravity_app_gui_running, is_antigravity_app_running_at, is_antigravity_ide_running_at,
    stop_antigravity_graceful_at, stop_antigravity_ide_graceful_at,
    wait_for_language_server_respawn_excluding,
};
use account_core::{
    KEYRING_TARGET, KEYRING_USER, RefreshTokenError, WriteCredentialsOptions,
    apply_account_credentials_with_roots, backup_current_keyring, decode_credential_bytes,
    ensure_account_device_profile, ensure_fresh_token_via_proxy, extract_action_url,
    fetch_account_quota_via_proxy, list_keyring_backups, load_vault, parse_keyring_account,
    read_keyring_backup_raw, resolve_project_and_tier_via_proxy, save_vault, write_gemini_files,
    write_windows_credential_raw,
};
use app_core::{
    AccountQuotaSnapshot, AppConfig, AppPaths, ExitProfile, KeyModelQuotas, ProxyMode,
    QuotaAccountStatus, QuotaCacheFile, SecretStore, acquire_process_lock,
};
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
    /// Synchronize all existing APP & IDE `state.vscdb` databases (unified state sync + onboarding).
    pub write_vscdb: bool,
    /// Bind and synchronize per-account isolated device fingerprint (`storage.json` + `app_storage.json`).
    pub write_device: bool,
    /// Skip pre-switch online token refresh (explicit offline fallback).
    pub offline: bool,
    /// Hot-switch: keep main GUI alive, write credentials -> kill `language_server` -> re-assert -> wait 15s (auto-degrade to full restart).
    pub hot_kill_ls_only: bool,
    /// Write credentials without launching Antigravity afterward.
    pub no_launch: bool,
    /// Launch in live monitor console window instead of detached background.
    pub monitor_window: bool,
    pub target: LaunchTarget,
}

impl Default for SwitchOptions {
    fn default() -> Self {
        Self {
            write_keyring: true,
            write_files: true,
            write_vscdb: true,
            write_device: true,
            offline: false,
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
    pub token_refreshed: bool,
    pub hot_switched: bool,
    pub vscdb_synced: usize,
    pub storage_synced: usize,
    pub device_profile_generated: bool,
    pub quota_summary: Option<String>,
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

/// Explicitly verify a bound exit is live and matches the proxy client's active Fail-Closed config.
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

fn record_account_auth_failure_in_cache(paths: &AppPaths, email: &str, status: QuotaAccountStatus) {
    let now_ms = chrono::Utc::now().timestamp_millis();
    let mut cache = QuotaCacheFile::load_or_default(paths);
    let snap = if let Some(prev) = cache.get(email) {
        let mut s = prev.clone();
        if !prev.is_hard_banned() {
            s.status = status;
        }
        s.last_attempt_ms = now_ms;
        s
    } else {
        AccountQuotaSnapshot {
            email: email.to_string(),
            subscription_tier: None,
            raw_tier: None,
            project_id: None,
            groups: Vec::new(),
            key_models: KeyModelQuotas::default(),
            models: Vec::new(),
            status,
            last_success_ms: None,
            last_attempt_ms: now_ms,
        }
    };
    cache.upsert(snap);
    let _ = cache.save(paths);
}

fn verify_local_account(target: &str, active: Option<&str>) -> Result<()> {
    if active.is_some_and(|email| email.trim().eq_ignore_ascii_case(target.trim())) {
        return Ok(());
    }
    Err(account_core::AccountError::Account(
        "Local account switch could not be confirmed. Check the signed-in account in Antigravity."
            .into(),
    )
    .into())
}

/// Complete Fail-Closed account switch workflow:
/// 0. Acquire cross-process lock, reload fresh config/secrets, and validate ALL inputs & gates upfront
/// 1. Activate / verify the target account's bound exit FIRST (guarantees zero cross-IP refresh)
/// 2. Refresh expiring `access_token` + resolve `project_id` via active Fail-Closed proxy (unless `--offline`)
/// 3. Ensure per-account isolated `DeviceProfile` (auto-snapshots `device_original.json` baseline first)
/// 4. Unified all-client sync (Keyring + 5x `~/.gemini/*` + APP/IDE `state.vscdb` + `storage.json` + `app_storage.json`):
///    - Hot-switch: write -> kill `language_server` -> re-assert -> wait 15s (auto-degrade to full restart)
///    - Full restart: stop APP & IDE -> write -> TUN-free proxy launch
/// 5. Refresh target account quota snapshot into shared `quota-cache.json`
pub fn switch_account_fail_closed(
    paths: &AppPaths,
    config: &mut AppConfig,
    secrets: &SecretStore,
    query: &str,
    opts: &SwitchOptions,
) -> Result<SwitchReport> {
    let _lock = acquire_process_lock(paths)?;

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
    if !opts.write_keyring && !opts.write_files && !opts.write_vscdb {
        return Err(account_core::AccountError::Account(
            "All credential targets (keyring, ~/.gemini, state.vscdb) are disabled".into(),
        )
        .into());
    }

    let mut store = load_vault(paths)?;
    let mut target_acc = store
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

    let is_direct_local = config.proxy.mode == ProxyMode::DirectLocal;
    let bound_exit_profile = if is_direct_local {
        None
    } else if let Some(ref bound_id) = target_acc.bound_exit_id {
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

    let app_exe = find_antigravity_app_exe(&config.targets.antigravity_app_exe);
    let ide_exe = find_antigravity_ide_exe(&config.targets.antigravity_ide_exe);
    let target_exe = resolve_target_exe(opts.target, config);
    if !opts.no_launch && target_exe.is_none() {
        return Err(RuntimeError::NotFound(format!(
            "{} executable not found (pass --no-launch to switch credentials only)",
            opts.target.as_str()
        )));
    }

    // For unbound accounts, verify Fail-Closed gate upfront if launching or refreshing online.
    if bound_exit_profile.is_none() && (!opts.no_launch || !opts.offline) {
        let _ = verify_fail_closed_gate(paths, config)?;
    }

    let mut logs = Vec::new();
    if is_direct_local && let Some(ref bound_id) = target_acc.bound_exit_id {
        logs.push(format!(
            "Direct local proxy mode active: using local mixed port (ignoring bound Fail-Closed exit '{bound_id}')"
        ));
    }
    let mut exit_switched_to = None;
    let mut direct_exit_ip = None;
    let mut clients_already_stopped = false;

    let gate_already_ok = match bound_exit_profile.as_ref() {
        Some(bound) => is_bound_exit_live_and_healthy(paths, config, bound),
        None => true,
    };

    // 1. Activate bound exit FIRST if needed (closing clients beforehand so they never transmit over wrong exit).
    if let Some(ref bound_exit) = bound_exit_profile {
        if !gate_already_ok {
            stop_all_shared_clients(config, &mut logs)?;
            clients_already_stopped = true;
            let report =
                proxy_core::enable_exit_flow(paths, config, &fresh_secrets, Some(bound_exit))?;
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
                "Bound exit '{}' is already active and Fail-Closed healthy",
                bound_exit.name
            ));
        }
    }

    // 2. Online pre-switch token refresh & project_id sync via verified local proxy.
    let mut token_refreshed = false;
    let active_proxy_url = if !opts.offline {
        let ctx = resolve_client_context(&config.proxy);
        if is_direct_local {
            if win_tcp::is_local_port_open(ctx.mixed_port, 400) {
                Some(format!("http://127.0.0.1:{}", ctx.mixed_port))
            } else {
                return Err(RuntimeError::Proxy(proxy_core::ProxyError::ExitConfig(
                    format!(
                        "Local proxy 127.0.0.1:{} is not listening for pre-switch token refresh. Start your proxy client or retry with --offline.",
                        ctx.mixed_port
                    ),
                )));
            }
        } else if ctx.route_state == RouteState::On
            && ctx.is_running
            && win_tcp::is_local_port_open(ctx.mixed_port, 400)
        {
            Some(format!("http://127.0.0.1:{}", ctx.mixed_port))
        } else {
            return Err(RuntimeError::Proxy(proxy_core::ProxyError::ExitConfig(
                format!(
                    "Fail-Closed proxy 127.0.0.1:{} is unavailable for pre-switch token refresh. Connect your exit first or retry with --offline.",
                    ctx.mixed_port
                ),
            )));
        }
    } else {
        logs.push("Offline mode (--offline): skipped pre-switch token refresh".into());
        None
    };

    if let Some(ref proxy_url) = active_proxy_url {
        let mut effective_secrets = fresh_secrets.clone();
        let auto_oauth = crate::oauth_discovery::ensure_oauth_clients_available(
            paths,
            config,
            &mut effective_secrets,
            Some(target_acc.client_kind),
        );
        if !auto_oauth.is_empty() {
            logs.push(
                "Auto-discovered OAuth client credentials from local Antigravity installation"
                    .into(),
            );
        }
        match ensure_fresh_token_via_proxy(&mut target_acc, &effective_secrets, proxy_url) {
            Ok(true) => {
                token_refreshed = true;
                logs.push("Pre-switch token refreshed via Fail-Closed proxy".into());
            }
            Ok(false) => {
                logs.push("Access token still fresh (>15m remaining)".into());
            }
            Err(RefreshTokenError::InvalidGrant(msg)) => {
                record_account_auth_failure_in_cache(
                    paths,
                    &target_acc.email,
                    QuotaAccountStatus::TokenInvalid {
                        reason: msg.clone(),
                    },
                );
                return Err(account_core::AccountError::OAuth(format!(
                    "Token refresh failed (revoked / invalid_grant): please re-login for {}. Detail: {msg}",
                    target_acc.email
                ))
                .into());
            }
            Err(RefreshTokenError::ValidationBlocked(msg)) => {
                let now_ts = chrono::Utc::now().timestamp();
                let url = extract_action_url(&msg);
                record_account_auth_failure_in_cache(
                    paths,
                    &target_acc.email,
                    QuotaAccountStatus::ValidationBlocked {
                        reason: msg.chars().take(360).collect(),
                        url,
                        until_ts: now_ts + 600,
                    },
                );
                return Err(account_core::AccountError::OAuth(format!(
                    "Account {} requires Google verification before switching. Complete verification and retry. Detail: {msg}",
                    target_acc.email
                ))
                .into());
            }
            Err(err) => {
                return Err(account_core::AccountError::OAuth(format!(
                    "Pre-switch token refresh failed ({err}). Verify your exclusive exit or retry with --offline to switch using cached credentials."
                ))
                .into());
            }
        }

        if target_acc
            .project_id
            .as_deref()
            .is_none_or(|p| p.trim().is_empty())
        {
            let (pid, _, _) = resolve_project_and_tier_via_proxy(
                &target_acc.access_token,
                proxy_url,
                &config.quota.hub_user_agent_override,
            );
            if let Some(p) = pid {
                logs.push(format!("Resolved Cloud Code project_id: {p}"));
                target_acc.project_id = Some(p);
            }
        }
    }

    // 3. Ensure isolated per-account DeviceProfile (automatically backs up original machine baseline first).
    let mut device_profile_generated = false;
    if opts.write_device {
        let (profile, newly_gen) = ensure_account_device_profile(
            paths,
            &mut target_acc,
            app_exe.as_deref(),
            ide_exe.as_deref(),
        );
        device_profile_generated = newly_gen;
        if newly_gen {
            let prefix: String = profile.dev_device_id.chars().take(8).collect();
            logs.push(format!(
                "Generated isolated device profile for {} (dev={prefix}...)",
                target_acc.email
            ));
        }
    }

    // Persist refreshed token, project_id and device_profile in DPAPI vault.
    if let Some(rec) = store
        .accounts
        .iter_mut()
        .find(|a| a.index == target_acc.index)
    {
        *rec = target_acc.clone();
    }
    save_vault(paths, &store)?;

    let cred_opts = WriteCredentialsOptions {
        write_keyring: opts.write_keyring,
        write_files: opts.write_files,
        write_vscdb: opts.write_vscdb,
        write_device: opts.write_device,
    };

    // 4. Determine hot-switch eligibility vs full restart.
    let ide_running = is_antigravity_ide_running_at(ide_exe.as_deref());
    let app_gui_was_running =
        !clients_already_stopped && is_antigravity_app_gui_running(app_exe.as_deref());
    let pre_ls_pids = if app_gui_was_running {
        find_app_language_server_pids(app_exe.as_deref())
    } else {
        Vec::new()
    };
    let try_hot_switch = opts.hot_kill_ls_only
        && gate_already_ok
        && opts.target == LaunchTarget::App
        && !ide_running
        && app_gui_was_running
        && !pre_ls_pids.is_empty();

    let mut hot_switched = false;
    let mut final_cred_report = None;

    if try_hot_switch {
        // Hot-switch (Antigravity-Manager race-free order):
        // 4a. Write full credentials BEFORE killing language_server.
        let pre_rep = apply_account_credentials_with_roots(
            paths,
            &target_acc,
            &cred_opts,
            app_exe.as_deref(),
            ide_exe.as_deref(),
        )?;
        final_cred_report = Some(pre_rep);

        // 4b. Kill language_server subprocesses only.
        if force_kill_matching(|| find_app_language_server_pids(app_exe.as_deref()), 10) {
            logs.push(format!(
                "Hot-switch: terminated {} language_server subprocess(es)",
                pre_ls_pids.len()
            ));
            // 4c. Best-effort re-assert credentials immediately to defeat exit-hook stale writeback.
            let _ = apply_account_credentials_with_roots(
                paths,
                &target_acc,
                &cred_opts,
                app_exe.as_deref(),
                ide_exe.as_deref(),
            );
            // 4d. Wait up to 15s for supervisor to respawn a fresh language_server PID.
            if wait_for_language_server_respawn_excluding(app_exe.as_deref(), 15, &pre_ls_pids) {
                hot_switched = true;
                logs.push("Hot-switch: language_server respawned".into());
            } else {
                logs.push(
                    "[WARN] Hot-switch degraded: language_server did not respawn within 15s; falling back to full restart."
                        .into(),
                );
            }
        } else {
            logs.push(
                "[WARN] Hot-switch unable to terminate language_server cleanly; falling back to full restart."
                    .into(),
            );
        }
    }

    if !hot_switched {
        if !clients_already_stopped {
            stop_all_shared_clients(config, &mut logs)?;
        }
        let rep = apply_account_credentials_with_roots(
            paths,
            &target_acc,
            &cred_opts,
            app_exe.as_deref(),
            ide_exe.as_deref(),
        )?;
        final_cred_report = Some(rep);
    }

    let cred_report = final_cred_report.expect("credential sync report must exist");
    if cfg!(target_os = "macos") && opts.write_keyring && !cred_report.keyring_written {
        return Err(account_core::AccountError::Account(
            "System account update failed. Local files may have changed. Check the signed-in account in Antigravity.".into(),
        ).into());
    }
    if let Some(ref b) = cred_report.backup_file {
        logs.push(format!("Backed up previous Keyring -> {}", b.display()));
    }
    if cred_report.baseline_captured {
        logs.push("Captured original machine device baseline (device_original.json)".into());
    }
    for w in &cred_report.warnings {
        logs.push(format!("[WARN] {w}"));
    }
    if cred_report.keyring_written {
        let keyring_name = if cfg!(windows) {
            "Windows Credential Manager"
        } else if cfg!(target_os = "macos") {
            "macOS Keychain"
        } else {
            "Linux Secret Service"
        };
        logs.push(format!("Updated {keyring_name} (gemini:antigravity)"));
    }
    if !cred_report.files_written.is_empty() {
        logs.push(format!(
            "Updated {} ~/.gemini credential file(s)",
            cred_report.files_written.len()
        ));
    }
    if !cred_report.vscdb_written.is_empty() {
        logs.push(format!(
            "Synchronized {} state.vscdb database(s) (APP / IDE)",
            cred_report.vscdb_written.len()
        ));
    }
    if !cred_report.storage_written.is_empty() {
        logs.push(format!(
            "Applied device fingerprint to {} storage.json file(s)",
            cred_report.storage_written.len()
        ));
    }

    // 5. Launch via unified TUN-free proxy launcher unless `--no-launch` or hot-switch succeeded.
    let launch = if opts.no_launch || hot_switched {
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

    if cred_report.keyring_written || (opts.write_keyring && opts.write_files) {
        verify_local_account(
            &target_acc.email,
            account_core::read_active_email().as_deref(),
        )?;
    }
    store
        .set_current_account_id(target_acc.index)
        .map_err(account_core::AccountError::Account)?;
    if let Some(record) = store
        .accounts
        .iter_mut()
        .find(|record| record.index == target_acc.index)
    {
        record.last_used_at = Some(chrono::Utc::now().to_rfc3339());
    }
    save_vault(paths, &store)?;

    // 6. Best-effort quota snapshot refresh for the switched account into shared `quota-cache.json`.
    let mut quota_summary = None;
    if let Some(ref proxy_url) = active_proxy_url {
        let mut cache = QuotaCacheFile::load_or_default(paths);
        let prev = cache.get(&target_acc.email).cloned();
        let (snap, mutated) = fetch_account_quota_via_proxy(
            &mut target_acc,
            &fresh_secrets,
            proxy_url,
            &config.quota.hub_user_agent_override,
            prev.as_ref(),
        );
        if mutated {
            if let Some(rec) = store
                .accounts
                .iter_mut()
                .find(|a| a.index == target_acc.index)
            {
                rec.access_token = target_acc.access_token.clone();
                rec.expires_at_ms = target_acc.expires_at_ms;
                if target_acc.project_id.is_some() {
                    rec.project_id = target_acc.project_id.clone();
                }
            }
            let _ = save_vault(paths, &store);
        }
        let summary = snap.dual_window_summary(false, chrono::Utc::now().timestamp());
        cache.upsert(snap);
        match cache.save(paths) {
            Ok(()) => logs.push(format!("Updated quota cache -> {summary}")),
            Err(error) => logs.push(format!("[WARN] Could not save quota cache: {error}")),
        }
        quota_summary = Some(summary);
    }

    Ok(SwitchReport {
        account_index: target_acc.index,
        email: target_acc.email,
        exit_switched_to,
        direct_exit_ip,
        backup_path: cred_report.backup_file.map(|p| p.display().to_string()),
        token_refreshed,
        hot_switched,
        vscdb_synced: cred_report.vscdb_written.len(),
        storage_synced: cred_report.storage_written.len(),
        device_profile_generated,
        quota_summary,
        launch,
        logs,
    })
}

/// Safely restore a DPAPI Keyring backup (0-based index, 0 = latest):
/// 1. Read chosen backup bytes upfront, then snapshot currently active Keyring so nothing is lost
/// 2. Stop all shared Antigravity clients cleanly to prevent stale-token writeback
/// 3. Write exact lossless bytes back to Windows Credential Manager
/// 4. Sync `~/.gemini/*` and `state.vscdb` if the backup decodes as a valid account JSON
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
        let app_exe = find_antigravity_app_exe(&config.targets.antigravity_app_exe);
        let ide_exe = find_antigravity_ide_exe(&config.targets.antigravity_ide_exe);
        let (dbs, warns) =
            account_core::sync_all_existing_vscdb(&rec, app_exe.as_deref(), ide_exe.as_deref());
        if !dbs.is_empty() {
            logs.push(format!(
                "Synchronized {} state.vscdb database(s)",
                dbs.len()
            ));
        }
        for w in warns {
            logs.push(format!("[WARN] {w}"));
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_switch_rejects_a_stale_or_missing_active_account() {
        let target = "new@example.com";
        assert!(verify_local_account(target, Some("old@example.com")).is_err());
        assert!(verify_local_account(target, None).is_err());
        assert!(verify_local_account(target, Some("NEW@example.com")).is_ok());
    }
}
