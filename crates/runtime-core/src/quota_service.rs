use crate::error::{Result, RuntimeError};
use account_core::{
    BanProbeOutcome, fetch_account_quota_via_proxy, load_vault, probe_account_ban_via_proxy,
    save_vault,
};
use app_core::crypto::exit_socks_pass_key;
use app_core::{
    AccountQuotaSnapshot, AccountRecord, AppConfig, AppPaths, ExitMode, ExitProfile,
    KeyModelQuotas, ProxyMode, QuotaAccountStatus, QuotaCacheFile, SecretStore,
    acquire_process_lock,
};
use proxy_core::{ExitLinkState, RouteState, quick_exit_state, resolve_client_context, win_tcp};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;
use url::Url;

/// Per-account proxy resolution result enforcing strict exit isolation (zero cross-IP, zero direct fallback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountProxyRoute {
    Proxy { url: String, via_label: String },
    SkippedInactiveSshExit { exit_id: String, exit_name: String },
    Unavailable(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchQuotaRefreshReport {
    pub refreshed: usize,
    pub skipped_inactive_exit: usize,
    pub failed: usize,
    pub skipped_by_dedup: bool,
    pub logs: Vec<String>,
    pub cache: QuotaCacheFile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanProbeReport {
    pub email: String,
    pub outcome: String,
    pub detail: String,
    pub appeal_url: Option<String>,
    pub snapshot: AccountQuotaSnapshot,
}

/// Build a safe SOCKS5 proxy URL (`socks5://...`) with properly percent-encoded user/password.
pub fn build_socks5_proxy_url(exit: &ExitProfile, socks_pass: Option<&str>) -> Option<String> {
    let host = match exit.mode {
        ExitMode::Ssh => "127.0.0.1".to_string(),
        ExitMode::Socks5 => exit.normalized_host(),
    };
    let port = match exit.mode {
        ExitMode::Ssh => exit.local_port,
        ExitMode::Socks5 => exit.port,
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    let host_part = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let mut url = Url::parse(&format!("socks5://{host_part}:{port}")).ok()?;
    if exit.mode == ExitMode::Socks5 {
        let user = exit.user.trim();
        let pass = socks_pass.unwrap_or("");
        if !user.is_empty() || !pass.is_empty() {
            url.set_username(user).ok()?;
            if !pass.is_empty() {
                url.set_password(Some(pass)).ok()?;
            }
        }
    }
    Some(url.to_string())
}

/// Resolve the strict Fail-Closed proxy route for a single account:
/// - Unbound or bound to current active exit -> local `http://127.0.0.1:<mixed_port>` (requires Fail-Closed lock + live exit)
/// - Bound to another SOCKS5 exit -> direct `socks5://` to that exit (no global route switch, zero cross-IP)
/// - Bound to another inactive SSH exit -> `SkippedInactiveSshExit` (never routes through a different exit!)
pub fn resolve_account_proxy_route(
    paths: &AppPaths,
    config: &AppConfig,
    secrets: &SecretStore,
    acc: &AccountRecord,
) -> AccountProxyRoute {
    // Direct Local Proxy (TUN-free) mode: route through `http://127.0.0.1:<mixed_port>` without
    // requiring SSH/SOCKS5 exclusive exits or Clash routing script locks.
    if config.proxy.mode == ProxyMode::DirectLocal {
        let ctx = resolve_client_context(&config.proxy);
        if !win_tcp::is_local_port_open(ctx.mixed_port, 350) {
            return AccountProxyRoute::Unavailable(format!(
                "Local proxy port 127.0.0.1:{} is not listening (Direct Local Proxy mode)",
                ctx.mixed_port
            ));
        }
        return AccountProxyRoute::Proxy {
            url: format!("http://127.0.0.1:{}", ctx.mixed_port),
            via_label: format!("local:{}", ctx.mixed_port),
        };
    }

    let active_exit_id = config.proxy.active_exit_id.as_deref();
    let is_bound_other = acc.bound_exit_id.as_deref().is_some_and(|bid| {
        !bid.trim().is_empty()
            && !active_exit_id.is_some_and(|aid| aid.eq_ignore_ascii_case(bid.trim()))
    });

    if is_bound_other && let Some(bound_id) = acc.bound_exit_id.as_deref() {
        let Some(exit) = config.find_exit(bound_id) else {
            return AccountProxyRoute::Unavailable(format!(
                "Bound exit '{}' for {} no longer exists",
                bound_id, acc.email
            ));
        };
        return match exit.mode {
            ExitMode::Socks5 => {
                if !exit.is_configured() {
                    return AccountProxyRoute::Unavailable(format!(
                        "Bound SOCKS5 exit '{}' is not configured",
                        exit.name
                    ));
                }
                let pass = secrets.get(&exit_socks_pass_key(&exit.id));
                match build_socks5_proxy_url(exit, pass) {
                    Some(url) => AccountProxyRoute::Proxy {
                        url,
                        via_label: format!("socks5:{}", exit.name),
                    },
                    None => AccountProxyRoute::Unavailable(format!(
                        "Invalid SOCKS5 endpoint for exit '{}'",
                        exit.name
                    )),
                }
            }
            ExitMode::Ssh => {
                let state = quick_exit_state(paths, exit);
                if matches!(state, ExitLinkState::Listening | ExitLinkState::Connected) {
                    match build_socks5_proxy_url(exit, None) {
                        Some(url) => AccountProxyRoute::Proxy {
                            url,
                            via_label: format!("ssh:{}", exit.name),
                        },
                        None => AccountProxyRoute::SkippedInactiveSshExit {
                            exit_id: exit.id.clone(),
                            exit_name: exit.name.clone(),
                        },
                    }
                } else {
                    AccountProxyRoute::SkippedInactiveSshExit {
                        exit_id: exit.id.clone(),
                        exit_name: exit.name.clone(),
                    }
                }
            }
        };
    }

    // Active / global exit path: strictly enforce Fail-Closed lock + live mixed port + active exit link.
    let ctx = resolve_client_context(&config.proxy);
    if ctx.route_state != RouteState::On {
        return AccountProxyRoute::Unavailable(
            "Fail-Closed routing rules are not locked; enable your exclusive exit first".into(),
        );
    }
    if !ctx.is_running || !win_tcp::is_local_port_open(ctx.mixed_port, 350) {
        return AccountProxyRoute::Unavailable(format!(
            "Local proxy mixed port 127.0.0.1:{} is not listening",
            ctx.mixed_port
        ));
    }
    let Some(active_exit) = config.active_exit() else {
        return AccountProxyRoute::Unavailable("No active exit profile configured".into());
    };
    match quick_exit_state(paths, active_exit) {
        ExitLinkState::Listening | ExitLinkState::Connected => {}
        ExitLinkState::PortOccupied => {
            return AccountProxyRoute::Unavailable(format!(
                "Local SSH port {} for '{}' is occupied by an unmanaged external process (e.g. external ssh.exe); click 'Take Over SSH' in Exits [1] or run `agdeck exit enable --takeover-ssh`",
                active_exit.local_port, active_exit.name
            ));
        }
        ExitLinkState::Unconfigured => {
            return AccountProxyRoute::Unavailable(format!(
                "Active exit '{}' is not configured",
                active_exit.name
            ));
        }
        ExitLinkState::Disconnected | ExitLinkState::ProbeFailed => {
            return AccountProxyRoute::Unavailable(format!(
                "Active exit '{}' is not connected",
                active_exit.name
            ));
        }
    }
    AccountProxyRoute::Proxy {
        url: format!("http://127.0.0.1:{}", ctx.mixed_port),
        via_label: format!("proxy:{}", active_exit.name),
    }
}

fn make_skipped_snapshot(
    email: &str,
    existing: Option<&AccountQuotaSnapshot>,
    exit_id: String,
    exit_name: String,
    now_ms: i64,
) -> AccountQuotaSnapshot {
    let status = QuotaAccountStatus::SkippedInactiveExit { exit_id, exit_name };
    if let Some(prev) = existing {
        let mut s = prev.clone();
        if !prev.is_hard_banned() {
            s.status = status;
        }
        s.last_attempt_ms = now_ms;
        return s;
    }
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
}

fn merge_account_token_updates(paths: &AppPaths, updates: &[(String, AccountRecord)]) {
    if updates.is_empty() {
        return;
    }
    let Ok(_lock) = acquire_process_lock(paths) else {
        return;
    };
    let Ok(mut store) = load_vault(paths) else {
        return;
    };
    let mut dirty = false;
    for (email, updated) in updates {
        if let Some(rec) = store
            .accounts
            .iter_mut()
            .find(|a| a.email.eq_ignore_ascii_case(email))
        {
            if rec.access_token != updated.access_token
                || rec.expires_at_ms != updated.expires_at_ms
            {
                rec.access_token = updated.access_token.clone();
                rec.expires_at_ms = updated.expires_at_ms;
                dirty = true;
            }
            if updated.id_token.is_some() && rec.id_token != updated.id_token {
                rec.id_token = updated.id_token.clone();
                dirty = true;
            }
            if updated.oauth_client_key.is_some()
                && rec.oauth_client_key != updated.oauth_client_key
            {
                rec.oauth_client_key = updated.oauth_client_key.clone();
                rec.client_kind = updated.client_kind;
                dirty = true;
            }
            if updated.project_id.is_some() && rec.project_id != updated.project_id {
                rec.project_id = updated.project_id.clone();
                dirty = true;
            }
        }
    }
    if dirty {
        let _ = save_vault(paths, &store);
    }
}

/// Refresh quota for a single account (by index, email, alias, or substring) via its strict proxy route.
pub fn refresh_single_account_quota(
    paths: &AppPaths,
    config: &AppConfig,
    secrets: &SecretStore,
    query: &str,
) -> Result<AccountQuotaSnapshot> {
    let store = load_vault(paths)?;
    let mut acc = store
        .find(query)
        .map_err(account_core::AccountError::Account)?
        .cloned()
        .ok_or_else(|| {
            account_core::AccountError::Account(format!("Account not found: {query}"))
        })?;

    let mut cache = QuotaCacheFile::load_or_default(paths);
    let existing = cache.get(&acc.email).cloned();
    let now_ms = chrono::Utc::now().timestamp_millis();

    let mut effective_secrets = secrets.clone();
    crate::oauth_discovery::ensure_oauth_clients_available(
        paths,
        config,
        &mut effective_secrets,
        Some(acc.client_kind),
    );

    let (snap, mutated) = match resolve_account_proxy_route(paths, config, &effective_secrets, &acc)
    {
        AccountProxyRoute::Proxy { url, .. } => fetch_account_quota_via_proxy(
            &mut acc,
            &effective_secrets,
            &url,
            &config.quota.hub_user_agent_override,
            existing.as_ref(),
        ),
        AccountProxyRoute::SkippedInactiveSshExit { exit_id, exit_name } => (
            make_skipped_snapshot(&acc.email, existing.as_ref(), exit_id, exit_name, now_ms),
            false,
        ),
        AccountProxyRoute::Unavailable(reason) => {
            return Err(RuntimeError::Proxy(proxy_core::ProxyError::ExitConfig(
                reason,
            )));
        }
    };

    if mutated {
        merge_account_token_updates(paths, &[(acc.email.clone(), acc)]);
    }

    let _lock = acquire_process_lock(paths)?;
    cache = QuotaCacheFile::load_or_default(paths);
    cache.upsert(snap.clone());
    cache.save(paths)?;
    Ok(snap)
}

/// Refresh quotas for all accounts in the vault with strict per-account exit isolation,
/// bounded concurrency (<= 3 threads), and cross-process deduplication via `quota-cache.json`.
pub fn refresh_all_accounts_quota(
    paths: &AppPaths,
    config: &AppConfig,
    secrets: &SecretStore,
    force: bool,
) -> Result<BatchQuotaRefreshReport> {
    let now_ms = chrono::Utc::now().timestamp_millis();
    let existing_cache = QuotaCacheFile::load_or_default(paths);

    if !force && existing_cache.is_batch_fresh(config.quota.auto_refresh_interval_mins, now_ms) {
        return Ok(BatchQuotaRefreshReport {
            refreshed: 0,
            skipped_inactive_exit: 0,
            failed: 0,
            skipped_by_dedup: true,
            logs: vec!["Quota cache is still fresh; skipped duplicate batch refresh.".into()],
            cache: existing_cache,
        });
    }

    let store = load_vault(paths)?;
    if store.accounts.is_empty() {
        return Ok(BatchQuotaRefreshReport {
            refreshed: 0,
            skipped_inactive_exit: 0,
            failed: 0,
            skipped_by_dedup: false,
            logs: vec!["Account vault is empty; nothing to refresh.".into()],
            cache: existing_cache,
        });
    }

    let existing_map: HashMap<String, AccountQuotaSnapshot> = existing_cache
        .entries
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let mut effective_secrets = secrets.clone();
    crate::oauth_discovery::ensure_oauth_clients_available(
        paths,
        config,
        &mut effective_secrets,
        None,
    );
    let effective_secrets_ref = &effective_secrets;

    let jobs: Vec<(usize, AccountRecord, AccountProxyRoute)> = store
        .accounts
        .iter()
        .enumerate()
        .map(|(idx, acc)| {
            let route = resolve_account_proxy_route(paths, config, effective_secrets_ref, acc);
            (idx, acc.clone(), route)
        })
        .collect();

    // If every single account is Unavailable (e.g. Fail-Closed off and no independent SOCKS5 exit),
    // report cleanly without clobbering `last_batch_refresh_ms`.
    if jobs
        .iter()
        .all(|(_, _, r)| matches!(r, AccountProxyRoute::Unavailable(_)))
    {
        let reason = jobs
            .first()
            .and_then(|(_, _, r)| match r {
                AccountProxyRoute::Unavailable(m) => Some(m.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "Exclusive exit is not active".into());
        return Ok(BatchQuotaRefreshReport {
            refreshed: 0,
            skipped_inactive_exit: 0,
            failed: jobs.len(),
            skipped_by_dedup: false,
            logs: vec![format!(
                "[WARN] Quota refresh skipped (Fail-Closed): {reason}"
            )],
            cache: existing_cache,
        });
    }

    type WorkerOutcome = (
        AccountQuotaSnapshot,
        Option<(String, AccountRecord)>,
        String,
        u8,
    );
    let results: Mutex<Vec<WorkerOutcome>> = Mutex::new(Vec::with_capacity(jobs.len()));
    let queue = Mutex::new(jobs.into_iter());
    let worker_count = store.accounts.len().clamp(1, 3);
    let ua_override = config.quota.hub_user_agent_override.as_str();

    std::thread::scope(|s| {
        for worker_idx in 0..worker_count {
            let q = &queue;
            let res_out = &results;
            let ex_map = &existing_map;
            s.spawn(move || {
                if worker_idx > 0 {
                    std::thread::sleep(Duration::from_millis((worker_idx as u64) * 150));
                }
                loop {
                    let next_job = {
                        let mut guard = q.lock().unwrap_or_else(|e| e.into_inner());
                        guard.next()
                    };
                    let Some((_, mut acc, route)) = next_job else {
                        break;
                    };
                    let prev = ex_map.get(&acc.email.to_ascii_lowercase());
                    let t_now = chrono::Utc::now().timestamp_millis();

                    let (snap, mutated, log_line, kind_code) = match route {
                        AccountProxyRoute::Proxy { url, via_label } => {
                            let (snap, m) = fetch_account_quota_via_proxy(
                                &mut acc,
                                effective_secrets_ref,
                                &url,
                                ua_override,
                                prev,
                            );
                            let summary = snap.dual_window_summary(false, t_now / 1000);
                            let code = if matches!(
                                snap.status,
                                QuotaAccountStatus::TransientError { .. }
                                    | QuotaAccountStatus::TokenInvalid { .. }
                            ) {
                                2u8
                            } else {
                                0u8
                            };
                            (
                                snap,
                                m,
                                format!("{} via {} -> {}", acc.email, via_label, summary),
                                code,
                            )
                        }
                        AccountProxyRoute::SkippedInactiveSshExit { exit_id, exit_name } => {
                            let snap = make_skipped_snapshot(
                                &acc.email,
                                prev,
                                exit_id,
                                exit_name.clone(),
                                t_now,
                            );
                            (
                                snap,
                                false,
                                format!(
                                    "{} skipped (bound SSH exit '{}' inactive; preserved cache)",
                                    acc.email, exit_name
                                ),
                                1u8,
                            )
                        }
                        AccountProxyRoute::Unavailable(reason) => {
                            let snap = if let Some(p) = prev {
                                let mut c = p.clone();
                                if !p.is_hard_banned() {
                                    c.status = QuotaAccountStatus::TransientError {
                                        message: reason.clone(),
                                    };
                                }
                                c.last_attempt_ms = t_now;
                                c
                            } else {
                                AccountQuotaSnapshot {
                                    email: acc.email.clone(),
                                    subscription_tier: None,
                                    raw_tier: None,
                                    project_id: None,
                                    groups: Vec::new(),
                                    key_models: KeyModelQuotas::default(),
                                    models: Vec::new(),
                                    status: QuotaAccountStatus::TransientError {
                                        message: reason.clone(),
                                    },
                                    last_success_ms: None,
                                    last_attempt_ms: t_now,
                                }
                            };
                            (
                                snap,
                                false,
                                format!("{} unavailable: {}", acc.email, reason),
                                2u8,
                            )
                        }
                    };

                    let mut_pair = mutated.then(|| (acc.email.clone(), acc));
                    res_out
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push((snap, mut_pair, log_line, kind_code));
                }
            });
        }
    });

    let done = results.into_inner().unwrap_or_else(|e| e.into_inner());
    let mut refreshed = 0usize;
    let mut skipped_inactive_exit = 0usize;
    let mut failed = 0usize;
    let mut logs = Vec::with_capacity(done.len());
    let mut token_updates = Vec::new();
    let mut snaps = Vec::with_capacity(done.len());

    for (snap, mut_pair, line, code) in done {
        match code {
            0 => refreshed += 1,
            1 => skipped_inactive_exit += 1,
            _ => failed += 1,
        }
        if let Some(pair) = mut_pair {
            token_updates.push(pair);
        }
        logs.push(line);
        snaps.push(snap);
    }

    merge_account_token_updates(paths, &token_updates);

    let _lock = acquire_process_lock(paths)?;
    let mut cache = QuotaCacheFile::load_or_default(paths);
    for snap in snaps {
        cache.upsert(snap);
    }
    cache.last_batch_refresh_ms = Some(chrono::Utc::now().timestamp_millis());
    cache.save(paths)?;

    Ok(BatchQuotaRefreshReport {
        refreshed,
        skipped_inactive_exit,
        failed,
        skipped_by_dedup: false,
        logs,
        cache,
    })
}

/// Run a manual data-plane TOS ban probe (`v1internal:generateContent`) for one account strictly via its proxy route.
pub fn probe_single_account_ban(
    paths: &AppPaths,
    config: &AppConfig,
    secrets: &SecretStore,
    query: &str,
) -> Result<BanProbeReport> {
    let store = load_vault(paths)?;
    let mut acc = store
        .find(query)
        .map_err(account_core::AccountError::Account)?
        .cloned()
        .ok_or_else(|| {
            account_core::AccountError::Account(format!("Account not found: {query}"))
        })?;

    let proxy_url = match resolve_account_proxy_route(paths, config, secrets, &acc) {
        AccountProxyRoute::Proxy { url, .. } => url,
        AccountProxyRoute::SkippedInactiveSshExit { exit_name, .. } => {
            return Err(RuntimeError::Proxy(proxy_core::ProxyError::ExitConfig(
                format!(
                    "Account {} is bound to inactive SSH exit '{}'; activate that exit first before probing.",
                    acc.email, exit_name
                ),
            )));
        }
        AccountProxyRoute::Unavailable(msg) => {
            return Err(RuntimeError::Proxy(proxy_core::ProxyError::ExitConfig(msg)));
        }
    };

    let mut effective_secrets = secrets.clone();
    crate::oauth_discovery::ensure_oauth_clients_available(
        paths,
        config,
        &mut effective_secrets,
        Some(acc.client_kind),
    );

    let (outcome, mutated) = probe_account_ban_via_proxy(
        &mut acc,
        &effective_secrets,
        &proxy_url,
        &config.quota.hub_user_agent_override,
    )?;

    if mutated {
        merge_account_token_updates(paths, &[(acc.email.clone(), acc.clone())]);
    }

    let now_ms = chrono::Utc::now().timestamp_millis();
    let _lock = acquire_process_lock(paths)?;
    let mut cache = QuotaCacheFile::load_or_default(paths);
    let mut snap = cache
        .get(&acc.email)
        .cloned()
        .unwrap_or_else(|| AccountQuotaSnapshot {
            email: acc.email.clone(),
            subscription_tier: None,
            raw_tier: None,
            project_id: acc.project_id.clone(),
            groups: Vec::new(),
            key_models: KeyModelQuotas::default(),
            models: Vec::new(),
            status: QuotaAccountStatus::Healthy,
            last_success_ms: None,
            last_attempt_ms: now_ms,
        });
    snap.last_attempt_ms = now_ms;

    let (outcome_str, detail, appeal_url) = match outcome {
        BanProbeOutcome::NotBanned => {
            snap.status = QuotaAccountStatus::Healthy;
            (
                "not_banned".to_string(),
                "Data-plane probe returned 2xx with candidates: account is NOT TOS-banned."
                    .to_string(),
                None,
            )
        }
        BanProbeOutcome::Banned {
            code,
            message,
            appeal_url,
        } => {
            snap.status = QuotaAccountStatus::Banned {
                code: code.clone(),
                message: message.clone(),
                appeal_url: appeal_url.clone(),
            };
            (
                "banned".to_string(),
                format!("{code}: {message}"),
                appeal_url,
            )
        }
        BanProbeOutcome::Unknown(msg) => {
            // Unknown outcome MUST preserve existing ban status!
            (
                "unknown".to_string(),
                msg,
                snap.action_url().map(str::to_string),
            )
        }
    };

    cache.upsert(snap.clone());
    cache.save(paths)?;

    Ok(BanProbeReport {
        email: acc.email,
        outcome: outcome_str,
        detail,
        appeal_url,
        snapshot: snap,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use app_core::OAuthClientKind;
    use tempfile::TempDir;

    #[test]
    fn socks5_proxy_url_encodes_credentials_and_ureq_accepts_it() {
        let mut exit = ExitProfile::default_socks5("s1", "JP Home");
        exit.host = "203.0.113.5".into();
        exit.port = 10808;
        exit.user = "alice".into();
        exit.has_secret = true;

        let url = build_socks5_proxy_url(&exit, Some("p@ss:w/rd")).unwrap();
        assert_eq!(url, "socks5://alice:p%40ss%3Aw%2Frd@203.0.113.5:10808");
        assert!(account_core::build_proxy_agent(&url, 5).is_ok());
    }

    #[test]
    fn route_resolver_isolates_bound_socks5_and_skips_inactive_ssh_exit() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::from_root(tmp.path().join("data"));
        let mut cfg = AppConfig::default();

        let mut ssh_active = ExitProfile::default_ssh("vps-1", "LA VPS");
        ssh_active.host = "203.0.113.1".into();
        ssh_active.local_port = 17891;

        let mut ssh_other = ExitProfile::default_ssh("vps-2", "UK VPS");
        ssh_other.host = "203.0.113.2".into();
        ssh_other.local_port = 59997;

        let mut socks_other = ExitProfile::default_socks5("home-jp", "JP SOCKS");
        socks_other.host = "198.51.100.9".into();
        socks_other.port = 1080;

        cfg.upsert_exit(ssh_active);
        cfg.upsert_exit(ssh_other);
        cfg.upsert_exit(socks_other);
        cfg.proxy.active_exit_id = Some("vps-1".into());

        let secrets = SecretStore::default();

        let mk_acc = |email: &str, bound: Option<&str>| AccountRecord {
            index: 1,
            email: email.into(),
            alias: None,
            bound_exit_id: bound.map(str::to_string),
            refresh_token: Some("1//ref".into()),
            access_token: "ya29".into(),
            expires_at_ms: 0,
            id_token: None,
            client_kind: OAuthClientKind::Personal,
            oauth_client_key: None,
            is_gcp_tos: false,
            project_id: None,
            device_profile: None,
            device_history: Vec::new(),
            created_at: String::new(),
            last_used_at: None,
        };

        let r_socks = resolve_account_proxy_route(
            &paths,
            &cfg,
            &secrets,
            &mk_acc("a@x.com", Some("home-jp")),
        );
        assert_eq!(
            r_socks,
            AccountProxyRoute::Proxy {
                url: "socks5://198.51.100.9:1080".into(),
                via_label: "socks5:JP SOCKS".into(),
            }
        );

        let r_ssh =
            resolve_account_proxy_route(&paths, &cfg, &secrets, &mk_acc("b@x.com", Some("vps-2")));
        assert_eq!(
            r_ssh,
            AccountProxyRoute::SkippedInactiveSshExit {
                exit_id: "vps-2".into(),
                exit_name: "UK VPS".into(),
            }
        );
    }
}
