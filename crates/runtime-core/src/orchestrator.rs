use crate::discovery::{find_agy_cli_exe, find_antigravity_app_exe, find_antigravity_ide_exe};
use crate::error::{Result, RuntimeError};
use crate::launcher::{
    LaunchOptions, LaunchReport, LaunchTarget, launch_gui_target, verify_fail_closed_gate,
};
use crate::process::{
    cleanup_suspended_agy_in_parent_shell, find_app_gui_pids, find_app_language_server_pids,
    find_ide_pids, find_standalone_agy_cli_pids, find_target_language_server_pids,
    force_kill_matching, force_kill_matching_subprocesses, is_antigravity_app_gui_running,
    is_antigravity_app_running_at, is_antigravity_ide_running_at, stop_antigravity_graceful_at,
    stop_antigravity_ide_graceful_at, wait_for_target_language_server_respawn_excluding,
};
use crate::wsl_sync::sync_account_to_wsl_bounded;
use account_core::{
    CredentialTargetScope, KEYRING_TARGET, KEYRING_USER, RefreshTokenError,
    WriteCredentialsOptions, apply_account_credentials_with_roots, backup_current_keyring,
    decode_credential_bytes, discover_local_oauth_states, ensure_account_device_profile,
    ensure_fresh_token_via_proxy, ensure_gemini_files_flushed, extract_action_url,
    fetch_account_quota_via_proxy, hydrate_imported_oauth_state_via_proxy, list_keyring_backups,
    load_vault, oauth_state_to_account_record, parse_keyring_account, read_active_email_for_scope,
    read_keyring_backup_raw, resolve_project_and_tier_via_proxy, save_vault, write_gemini_files,
    write_windows_credential_raw,
};
use app_core::{
    AccountQuotaSnapshot, AccountRecord, AccountStore, AppConfig, AppPaths, ExitProfile,
    KeyModelQuotas, ProxyMode, QuotaAccountStatus, QuotaCacheFile, SecretStore,
    acquire_process_lock,
};
use proxy_core::{
    ExitLinkState, RouteState, live_config_matches_exit_and_pins, quick_exit_state,
    resolve_client_context, win_tcp,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct SwitchOptions {
    pub write_keyring: bool,
    pub write_files: bool,
    /// Synchronize target `state.vscdb` databases (unified state sync + onboarding).
    pub write_vscdb: bool,
    /// Bind and synchronize per-account isolated device fingerprint (`storage.json` + `app_storage.json`).
    pub write_device: bool,
    /// Skip pre-switch online token refresh (explicit offline fallback).
    pub offline: bool,
    /// Hot-switch: keep main GUI alive, write credentials -> kill descendant `language_server`/`agy` -> re-assert -> wait 15s (auto-degrade to full restart).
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
            hot_kill_ls_only: true,
            no_launch: false,
            monitor_window: false,
            target: LaunchTarget::App,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalImportReport {
    pub imported: Vec<AccountRecord>,
    pub hydrated_online: usize,
    pub logs: Vec<String>,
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

fn target_to_scope(target: LaunchTarget) -> CredentialTargetScope {
    match target {
        LaunchTarget::App => CredentialTargetScope::App,
        LaunchTarget::Ide => CredentialTargetScope::Ide,
        LaunchTarget::Cli => CredentialTargetScope::Cli,
    }
}

/// Automatically select the active or installed Antigravity client target when `--target` is omitted or `"auto"`.
pub fn resolve_smart_switch_target(
    explicit: Option<LaunchTarget>,
    config: &AppConfig,
) -> LaunchTarget {
    if let Some(target) = explicit {
        return target;
    }
    let app_exe = find_antigravity_app_exe(&config.targets.antigravity_app_exe);
    let ide_exe = find_antigravity_ide_exe(&config.targets.antigravity_ide_exe);
    let app_running = is_antigravity_app_gui_running(app_exe.as_deref());
    let ide_running = is_antigravity_ide_running_at(ide_exe.as_deref());

    if ide_running && !app_running {
        return LaunchTarget::Ide;
    }
    if app_running {
        return LaunchTarget::App;
    }
    if app_exe.is_some() {
        return LaunchTarget::App;
    }
    if ide_exe.is_some() {
        return LaunchTarget::Ide;
    }
    if find_agy_cli_exe(&config.targets.agy_exe).is_some() {
        return LaunchTarget::Cli;
    }
    LaunchTarget::App
}

fn is_account_blocked_for_rotation(snap: Option<&AccountQuotaSnapshot>) -> bool {
    let Some(s) = snap else {
        return false;
    };
    if s.is_hard_banned() {
        return true;
    }
    matches!(
        s.status,
        QuotaAccountStatus::Banned { .. }
            | QuotaAccountStatus::TokenInvalid { .. }
            | QuotaAccountStatus::ValidationBlocked { .. }
            | QuotaAccountStatus::Forbidden { .. }
    )
}

fn is_account_depleted_in_cache(snap: Option<&AccountQuotaSnapshot>) -> bool {
    let Some(s) = snap else {
        return false;
    };
    let now_ts = chrono::Utc::now().timestamp();
    if !s.groups.is_empty() {
        let mut any_measured = false;
        let mut any_positive = false;
        for g in &s.groups {
            if let Some(pct) = g.effective_percentage(now_ts) {
                any_measured = true;
                if pct > 0 {
                    any_positive = true;
                }
            }
        }
        if any_measured {
            return !any_positive;
        }
    }
    if !s.models.is_empty() {
        return s.models.iter().all(|m| m.percentage <= 0);
    }
    false
}

/// Round-robin select the next healthy account in `store` for `target` (`Antigravity-Manager` `cli_handler.rs` parity):
/// - Skips accounts without `refresh_token`, banned, token-invalid, validation-blocked, or 403-forbidden
/// - Prefers accounts whose cached quota is non-depleted (`> 0%` or not yet fetched), falling back to
///   non-blocked depleted accounts if all accounts are currently at `0%`.
pub fn select_next_switchable_account<'a>(
    store: &'a AccountStore,
    cache: &QuotaCacheFile,
    target: LaunchTarget,
    app_exe: Option<&Path>,
    ide_exe: Option<&Path>,
) -> Result<&'a AccountRecord> {
    if store.accounts.is_empty() {
        return Err(account_core::AccountError::Account(
            "No accounts saved in vault; run `agdeck account login` or `agdeck account capture` first"
                .into(),
        )
        .into());
    }

    let scope = target_to_scope(target);
    let current_idx = store
        .current_account_for_target(target.as_str())
        .map(|a| a.index)
        .or_else(|| {
            let active_em = read_active_email_for_scope(scope, app_exe, ide_exe)?;
            store
                .accounts
                .iter()
                .find(|a| a.email.eq_ignore_ascii_case(&active_em))
                .map(|a| a.index)
        });

    let start_pos = current_idx
        .and_then(|idx| store.accounts.iter().position(|a| a.index == idx))
        .map_or(0, |pos| (pos + 1) % store.accounts.len());

    let ordered: Vec<&AccountRecord> = (0..store.accounts.len())
        .map(|offset| &store.accounts[(start_pos + offset) % store.accounts.len()])
        .filter(|acc| {
            acc.refresh_token
                .as_deref()
                .is_some_and(|rt| !rt.trim().is_empty())
                && !is_account_blocked_for_rotation(cache.get(&acc.email))
        })
        .collect();

    if ordered.is_empty() {
        return Err(account_core::AccountError::Account(
            "No healthy switchable accounts available (all saved accounts are banned, revoked, or verification-blocked)"
                .into(),
        )
        .into());
    }

    // Prefer a different account from `current_idx` with non-depleted quota first.
    if let Some(best) = ordered.iter().copied().find(|acc| {
        Some(acc.index) != current_idx && !is_account_depleted_in_cache(cache.get(&acc.email))
    }) {
        return Ok(best);
    }
    if let Some(next_other) = ordered
        .iter()
        .copied()
        .find(|acc| Some(acc.index) != current_idx)
    {
        return Ok(next_other);
    }
    Ok(ordered[0])
}

fn try_resolve_active_local_proxy_url(paths: &AppPaths, config: &AppConfig) -> Option<String> {
    let ctx = resolve_client_context(&config.proxy);
    if config.proxy.mode == ProxyMode::DirectLocal {
        return win_tcp::is_local_port_open(ctx.mixed_port, 350)
            .then(|| format!("http://127.0.0.1:{}", ctx.mixed_port));
    }
    verify_fail_closed_gate(paths, config)
        .ok()
        .map(|port| format!("http://127.0.0.1:{port}"))
}

/// Discover and import all signed-in local Antigravity accounts across OS Keyring/Keychain,
/// `~/.gemini/*` (including `.bak` and ACP plugin), and APP/IDE `state.vscdb` databases.
/// When `!offline` and the local proxy gate is live, hydrates tokens/emails/project_ids online;
/// otherwise falls back cleanly to offline metadata capture.
pub fn capture_or_import_local_accounts(
    paths: &AppPaths,
    config: &AppConfig,
    secrets: &SecretStore,
    bound_exit_id: Option<&str>,
    alias: Option<&str>,
    offline: bool,
) -> Result<LocalImportReport> {
    let _lock = acquire_process_lock(paths)?;
    let app_exe = find_antigravity_app_exe(&config.targets.antigravity_app_exe);
    let ide_exe = find_antigravity_ide_exe(&config.targets.antigravity_ide_exe);

    let states = discover_local_oauth_states(
        CredentialTargetScope::All,
        app_exe.as_deref(),
        ide_exe.as_deref(),
    );
    if states.is_empty() {
        return Err(account_core::AccountError::Account(
            "No signed-in Antigravity credentials found in OS Keyring, ~/.gemini/*, or APP/IDE state.vscdb"
                .into(),
        )
        .into());
    }

    let proxy_url = if offline {
        None
    } else {
        try_resolve_active_local_proxy_url(paths, config)
    };

    let mut effective_secrets = if paths.secrets_file().exists() {
        SecretStore::load_or_default(paths)?
    } else {
        secrets.clone()
    };
    if proxy_url.is_some() {
        let _ = crate::oauth_discovery::ensure_oauth_clients_available(
            paths,
            config,
            &mut effective_secrets,
            None,
        );
    }

    let mut store = load_vault(paths)?;
    let mut imported = Vec::new();
    let mut hydrated_online = 0usize;
    let mut logs = Vec::new();
    let mut last_err: Option<String> = None;

    for (idx, st) in states.iter().enumerate() {
        let rec_opt = if let Some(ref purl) = proxy_url {
            match hydrate_imported_oauth_state_via_proxy(
                st,
                &effective_secrets,
                purl,
                &config.quota.hub_user_agent_override,
            ) {
                Ok(rec) => {
                    hydrated_online += 1;
                    logs.push(format!("Hydrated {} online from {}", rec.email, st.source));
                    Some(rec)
                }
                Err(err) => {
                    last_err = Some(err.to_string());
                    let fallback = oauth_state_to_account_record(st);
                    if let Some(ref r) = fallback {
                        logs.push(format!(
                            "[WARN] Online refresh skipped for {} ({}): imported cached state ({err})",
                            r.email, st.source
                        ));
                    }
                    fallback
                }
            }
        } else {
            let fallback = oauth_state_to_account_record(st);
            if let Some(ref r) = fallback {
                logs.push(format!("Captured {} offline from {}", r.email, st.source));
            } else {
                last_err = Some(format!(
                    "Found refresh_token in {}, but email metadata is absent offline (enable proxy to hydrate online)",
                    st.source
                ));
            }
            fallback
        };

        if let Some(mut rec) = rec_opt {
            if let Some(exit_id) = bound_exit_id.map(str::trim).filter(|s| !s.is_empty()) {
                rec.bound_exit_id = Some(exit_id.to_string());
            }
            if idx == 0
                && let Some(al) = alias.map(str::trim).filter(|s| !s.is_empty())
            {
                rec.alias = Some(al.to_string());
            }
            let saved = store.upsert_and_get(rec).clone();
            imported.push(saved);
        }
    }

    if imported.is_empty() {
        return Err(account_core::AccountError::Account(
            last_err.unwrap_or_else(|| "Unable to import local Antigravity account".into()),
        )
        .into());
    }

    save_vault(paths, &store)?;
    Ok(LocalImportReport {
        imported,
        hydrated_online,
        logs,
    })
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
                let ok_ls = force_kill_matching(
                    || find_target_language_server_pids(LaunchTarget::Ide, target_exe),
                    8,
                );
                if !ok_ide || !ok_ls {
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
    let is_cli_target = opts.target == LaunchTarget::Cli;
    let target_scope = target_to_scope(opts.target);
    if is_cli_target && !opts.write_keyring && !opts.write_files {
        return Err(account_core::AccountError::Account(
            "Switching target 'cli' (agy) requires keyring and/or ~/.gemini/antigravity-cli credentials enabled"
                .into(),
        )
        .into());
    }
    if !opts.write_keyring && !opts.write_files && !opts.write_vscdb {
        return Err(account_core::AccountError::Account(
            "All credential targets (keyring, ~/.gemini, state.vscdb) are disabled".into(),
        )
        .into());
    }

    let app_exe = find_antigravity_app_exe(&config.targets.antigravity_app_exe);
    let ide_exe = find_antigravity_ide_exe(&config.targets.antigravity_ide_exe);

    let mut logs = Vec::new();
    let mut store = load_vault(paths)?;
    let trimmed_query = query.trim();
    let mut target_acc = if trimmed_query.is_empty() {
        let cache = QuotaCacheFile::load_or_default(paths);
        let auto_picked = select_next_switchable_account(
            &store,
            &cache,
            opts.target,
            app_exe.as_deref(),
            ide_exe.as_deref(),
        )?
        .clone();
        logs.push(format!(
            "Auto-selected next healthy account #{} ({}) for target '{}'",
            auto_picked.index,
            auto_picked.email,
            opts.target.as_str()
        ));
        auto_picked
    } else {
        store
            .find(trimmed_query)
            .map_err(account_core::AccountError::Account)?
            .cloned()
            .ok_or_else(|| {
                account_core::AccountError::Account(format!("Account not found: {trimmed_query}"))
            })?
    };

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

    let target_exe = resolve_target_exe(opts.target, config);
    if !is_cli_target && !opts.no_launch && target_exe.is_none() {
        return Err(RuntimeError::NotFound(format!(
            "{} executable not found (pass --no-launch to switch credentials only)",
            opts.target.as_str()
        )));
    }

    // For unbound accounts, verify Fail-Closed gate upfront if GUI-launching or refreshing online.
    let will_gui_launch = !is_cli_target && !opts.no_launch;
    if bound_exit_profile.is_none() && (will_gui_launch || !opts.offline) {
        let _ = verify_fail_closed_gate(paths, config)?;
    }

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
            None,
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
    if opts.write_device && !is_cli_target {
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
        write_vscdb: opts.write_vscdb && !is_cli_target,
        write_device: opts.write_device && !is_cli_target,
        disable_telemetry: config.targets.disable_telemetry,
        turbo_auto_confirm: Some(config.targets.turbo_auto_confirm),
        target_scope,
    };

    // 4. Target-isolated commit:
    // - `Cli` (`agy`): isolated Keyring + `~/.gemini/antigravity-cli/antigravity-oauth-token` + suspended `Ctrl+Z` cleanup (never touches APP/IDE processes or Classic files).
    // - `App` / `Ide`: race-free hot-switch via descendant `language_server`/`agy --hub` kill + respawn check, auto-degrading to clean stop + post-stop re-assertion + relaunch.
    let mut hot_switched = false;
    let final_cred_report = if is_cli_target {
        let cleaned_stopped = cleanup_suspended_agy_in_parent_shell();
        if !cleaned_stopped.is_empty() {
            logs.push(format!(
                "Terminated {} suspended (Ctrl+Z) agy process(es) in current shell so stale sessions cannot resume",
                cleaned_stopped.len()
            ));
        }
        let rep = apply_account_credentials_with_roots(
            paths,
            &target_acc,
            &cred_opts,
            app_exe.as_deref(),
            ide_exe.as_deref(),
        )?;
        let wsl_synced =
            sync_account_to_wsl_bounded(&target_acc, target_scope, Duration::from_secs(2));
        if wsl_synced > 0 {
            logs.push(format!(
                "Synced agy CLI credentials to {wsl_synced} running WSL home(s)"
            ));
        }
        let running_agy = find_standalone_agy_cli_pids();
        if !running_agy.is_empty() {
            logs.push(format!(
                "[WARN] Detected {} running standalone agy CLI session(s); restart active agy terminals to pick up {}",
                running_agy.len(),
                target_acc.email
            ));
        }
        Some(rep)
    } else {
        let target_gui_was_running = !clients_already_stopped
            && match opts.target {
                LaunchTarget::App => is_antigravity_app_gui_running(target_exe.as_deref()),
                LaunchTarget::Ide => is_antigravity_ide_running_at(target_exe.as_deref()),
                LaunchTarget::Cli => false,
            };
        let pre_ls_pids = if target_gui_was_running {
            find_target_language_server_pids(opts.target, target_exe.as_deref())
        } else {
            Vec::new()
        };
        let try_hot_switch = opts.hot_kill_ls_only
            && gate_already_ok
            && target_gui_was_running
            && !pre_ls_pids.is_empty();

        let mut cred_rep_holder = None;
        if try_hot_switch {
            // 4a. Write full target-scoped credentials BEFORE killing language_server.
            let pre_rep = apply_account_credentials_with_roots(
                paths,
                &target_acc,
                &cred_opts,
                app_exe.as_deref(),
                ide_exe.as_deref(),
            )?;
            if opts.write_files {
                let _ = ensure_gemini_files_flushed(&target_acc, target_scope, None);
            }
            cred_rep_holder = Some(pre_rep);

            // 4b. Kill ONLY the target client's descendant language_server / agy subprocesses.
            if force_kill_matching_subprocesses(
                || find_target_language_server_pids(opts.target, target_exe.as_deref()),
                10,
            ) {
                logs.push(format!(
                    "Hot-switch ({}): terminated {} language_server subprocess(es)",
                    opts.target.as_str(),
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
                let wsl_synced =
                    sync_account_to_wsl_bounded(&target_acc, target_scope, Duration::from_secs(2));
                if wsl_synced > 0 {
                    logs.push(format!(
                        "Synced credentials to {wsl_synced} running WSL home(s)"
                    ));
                }
                // 4d. Fast 100ms poll up to 15s for supervisor to respawn a fresh language_server PID.
                if wait_for_target_language_server_respawn_excluding(
                    opts.target,
                    target_exe.as_deref(),
                    15,
                    &pre_ls_pids,
                ) {
                    hot_switched = true;
                    logs.push(format!(
                        "Hot-switch ({}): language_server respawned cleanly",
                        opts.target.as_str()
                    ));
                } else {
                    logs.push(format!(
                        "[WARN] Hot-switch ({}) degraded: language_server did not respawn within 15s; falling back to clean restart.",
                        opts.target.as_str()
                    ));
                }
            } else {
                logs.push(format!(
                    "[WARN] Hot-switch ({}) unable to terminate language_server cleanly; falling back to clean restart.",
                    opts.target.as_str()
                ));
            }
        }

        if !hot_switched {
            if !clients_already_stopped {
                stop_target_cleanly(opts.target, target_exe.as_deref(), &mut logs)?;
            }
            // Re-apply credentials AFTER client exit so shutdown hooks cannot write stale tokens back.
            let rep = apply_account_credentials_with_roots(
                paths,
                &target_acc,
                &cred_opts,
                app_exe.as_deref(),
                ide_exe.as_deref(),
            )?;
            let wsl_synced =
                sync_account_to_wsl_bounded(&target_acc, target_scope, Duration::from_secs(3));
            if wsl_synced > 0 {
                logs.push(format!(
                    "Synced credentials to {wsl_synced} running WSL home(s)"
                ));
            }
            cred_rep_holder = Some(rep);
        }
        cred_rep_holder
    };

    let cred_report = final_cred_report.expect("credential sync report must exist");
    if cfg!(target_os = "macos")
        && opts.write_keyring
        && !cred_report.keyring_written
        && cred_report.vscdb_written.is_empty()
        && cred_report.files_written.is_empty()
    {
        return Err(account_core::AccountError::Account(
            "System account update failed on macOS Keychain and local fallback stores.".into(),
        )
        .into());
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
            "Windows Credential Manager (gemini:antigravity)"
        } else if cfg!(target_os = "macos") {
            "macOS Keychain (gemini / antigravity)"
        } else {
            "Linux Secret Service (gemini / antigravity)"
        };
        logs.push(format!("Updated {keyring_name}"));
    }
    if !cred_report.files_written.is_empty() {
        logs.push(format!(
            "Updated {} ~/.gemini credential file(s) (scope: {})",
            cred_report.files_written.len(),
            opts.target.as_str()
        ));
    }
    if !cred_report.vscdb_written.is_empty() {
        logs.push(format!(
            "Synchronized {} state.vscdb database(s) ({})",
            cred_report.vscdb_written.len(),
            opts.target.as_str()
        ));
    }
    if !cred_report.storage_written.is_empty() {
        logs.push(format!(
            "Applied device fingerprint to {} storage.json file(s)",
            cred_report.storage_written.len()
        ));
    }

    // 5. Launch via unified TUN-free proxy launcher unless `--no-launch`, CLI target, or hot-switch succeeded.
    let launch = if is_cli_target || opts.no_launch || hot_switched {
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

    if cred_report.keyring_written
        || (opts.write_keyring && opts.write_files)
        || !cred_report.vscdb_written.is_empty()
    {
        verify_local_account(
            &target_acc.email,
            read_active_email_for_scope(target_scope, app_exe.as_deref(), ide_exe.as_deref())
                .as_deref(),
        )?;
    }
    store
        .set_current_account_for_target(target_acc.index, opts.target.as_str())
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
    use app_core::{OAuthClientKind, QuotaBucket, QuotaGroup};

    #[test]
    fn local_switch_rejects_a_stale_or_missing_active_account() {
        let target = "new@example.com";
        assert!(verify_local_account(target, Some("old@example.com")).is_err());
        assert!(verify_local_account(target, None).is_err());
        assert!(verify_local_account(target, Some("NEW@example.com")).is_ok());
    }

    #[test]
    fn round_robin_selector_skips_blocked_and_depleted_accounts_per_target() {
        let make_acc = |email: &str| AccountRecord {
            index: 0,
            email: email.into(),
            alias: None,
            bound_exit_id: None,
            refresh_token: Some(format!("1//rt_{email}")),
            access_token: "ya29.tok".into(),
            expires_at_ms: 1_900_000_000_000,
            id_token: None,
            client_kind: OAuthClientKind::Personal,
            oauth_client_key: None,
            is_gcp_tos: false,
            project_id: None,
            device_profile: None,
            device_history: Vec::new(),
            created_at: "2026-12-05T00:00:00Z".into(),
            last_used_at: None,
        };

        let mut store = AccountStore::default();
        let i1 = store.upsert(make_acc("a1@example.com"));
        let _i2 = store.upsert(make_acc("a2_banned@example.com"));
        let _i3 = store.upsert(make_acc("a3_depleted@example.com"));
        let i4 = store.upsert(make_acc("a4_healthy@example.com"));
        store.set_current_account_for_target(i1, "app").unwrap();

        let mut cache = QuotaCacheFile::default();
        cache.upsert(AccountQuotaSnapshot {
            email: "a2_banned@example.com".into(),
            subscription_tier: None,
            raw_tier: None,
            project_id: None,
            groups: Vec::new(),
            key_models: KeyModelQuotas::default(),
            models: Vec::new(),
            status: QuotaAccountStatus::Banned {
                code: "ACCOUNT_SUSPENDED".into(),
                message: "suspended".into(),
                appeal_url: None,
            },
            last_success_ms: None,
            last_attempt_ms: 1,
        });
        cache.upsert(AccountQuotaSnapshot {
            email: "a3_depleted@example.com".into(),
            subscription_tier: Some("PRO".into()),
            raw_tier: None,
            project_id: None,
            groups: vec![QuotaGroup {
                display_name: "Claude / GPT".into(),
                description: None,
                buckets: vec![QuotaBucket {
                    bucket_id: "3p-5h".into(),
                    window: "5h".into(),
                    remaining_fraction: 0.0,
                    reset_time: String::new(),
                    observed_at_ms: None,
                    display_name: None,
                    description: None,
                }],
            }],
            key_models: KeyModelQuotas::default(),
            models: Vec::new(),
            status: QuotaAccountStatus::Healthy,
            last_success_ms: Some(1),
            last_attempt_ms: 1,
        });

        // Starting from #1 (app), skips #2 (banned) and #3 (0% depleted), picking #4 (healthy)!
        let picked =
            select_next_switchable_account(&store, &cache, LaunchTarget::App, None, None).unwrap();
        assert_eq!(picked.index, i4);
        assert_eq!(picked.email, "a4_healthy@example.com");

        // Rotating again from #4 wraps around to #1!
        store.set_current_account_for_target(i4, "app").unwrap();
        let picked2 =
            select_next_switchable_account(&store, &cache, LaunchTarget::App, None, None).unwrap();
        assert_eq!(picked2.index, i1);
    }
}
