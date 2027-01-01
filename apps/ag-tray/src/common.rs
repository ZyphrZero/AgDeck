use app_core::{
    AccountQuotaSnapshot, AccountStore, AppConfig, AppPaths, I18n, ProxyMode, QuotaAccountStatus,
    QuotaCacheFile, SecretStore,
};
use proxy_core::{ExitLinkState, ProxyLiveSnapshot, RouteState};
use runtime_core::{
    CURRENT_VERSION, SwitchOptions, UpdateCheckCache, check_github_release_update,
    open_release_page, refresh_all_accounts_quota, switch_account_fail_closed,
};
use std::path::{Path, PathBuf};

pub const REFRESH_INTERVAL_MS: u32 = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayHealth {
    Green,
    Yellow,
    Gray,
}

impl TrayHealth {
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    pub fn index(self) -> usize {
        match self {
            Self::Green => 0,
            Self::Yellow => 1,
            Self::Gray => 2,
        }
    }
}

#[derive(Clone)]
pub struct TraySnapshot {
    pub cfg: AppConfig,
    pub accounts: AccountStore,
    pub quotas: QuotaCacheFile,
    pub proxy: ProxyLiveSnapshot,
    pub active_email: String,
    pub health: TrayHealth,
    pub update_info: Option<UpdateCheckCache>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuotaRowSummary {
    pub label: String,
    pub percentage: i32,
    pub reset_text: String,
    pub tripped: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayAction {
    OpenTui,
    ExitEnable,
    ExitDisable,
    ExitTakeover,
    ToggleAutoReconnect,
    ToggleProxyMode,
    RefreshQuotas,
    LaunchApp,
    LaunchIde,
    UpdateApply,
    UpdateOpen,
    UpdateCheck,
    SelectExit(usize),
    SelectAccount(usize),
    Quit,
}

impl TrayAction {
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn to_menu_id(self) -> String {
        match self {
            Self::OpenTui => "open_tui".into(),
            Self::ExitEnable => "exit_enable".into(),
            Self::ExitDisable => "exit_disable".into(),
            Self::ExitTakeover => "exit_takeover".into(),
            Self::ToggleAutoReconnect => "toggle_auto_reconnect".into(),
            Self::ToggleProxyMode => "toggle_mode".into(),
            Self::RefreshQuotas => "refresh_quotas".into(),
            Self::LaunchApp => "launch_app".into(),
            Self::LaunchIde => "launch_ide".into(),
            Self::UpdateApply => "update_apply".into(),
            Self::UpdateOpen => "update_open".into(),
            Self::UpdateCheck => "update_check".into(),
            Self::SelectExit(i) => format!("exit:{i}"),
            Self::SelectAccount(i) => format!("acc:{i}"),
            Self::Quit => "quit".into(),
        }
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub fn from_menu_id(id: &str) -> Option<Self> {
        match id {
            "open_tui" => Some(Self::OpenTui),
            "exit_enable" => Some(Self::ExitEnable),
            "exit_disable" => Some(Self::ExitDisable),
            "exit_takeover" => Some(Self::ExitTakeover),
            "toggle_auto_reconnect" => Some(Self::ToggleAutoReconnect),
            "toggle_mode" => Some(Self::ToggleProxyMode),
            "refresh_quotas" => Some(Self::RefreshQuotas),
            "launch_app" => Some(Self::LaunchApp),
            "launch_ide" => Some(Self::LaunchIde),
            "update_apply" => Some(Self::UpdateApply),
            "update_open" => Some(Self::UpdateOpen),
            "update_check" => Some(Self::UpdateCheck),
            "quit" => Some(Self::Quit),
            _ => {
                if let Some(rest) = id.strip_prefix("exit:") {
                    rest.parse::<usize>().ok().map(Self::SelectExit)
                } else if let Some(rest) = id.strip_prefix("acc:") {
                    rest.parse::<usize>().ok().map(Self::SelectAccount)
                } else {
                    None
                }
            }
        }
    }
}

pub enum TrayOutcome {
    None,
    Info(String, String),
    Error(String, String),
    AskOpenUrl(String, String, String),
    AskApplyUpdate {
        title: String,
        message: String,
    },
    SelfUpdated {
        title: String,
        message: String,
        tray_exe: PathBuf,
        custom_data_dir: Option<PathBuf>,
    },
}

pub enum PostOutcomeAction {
    None,
    TriggerUpdateApply,
    RestartAndQuit {
        tray_exe: PathBuf,
        custom_data_dir: Option<PathBuf>,
    },
}

pub fn format_tray_update_confirm_prompt(snap: &TraySnapshot, is_zh: bool) -> String {
    let tag = snap
        .update_info
        .as_ref()
        .filter(|u| u.has_available_update())
        .and_then(|u| u.display_latest_label())
        .unwrap_or_else(|| "latest".into());
    if is_zh {
        format!(
            "确认从 GitHub Release 自动拉取 {tag}，校验 SHA-256 并替换当前 AgDeck 程序（当前 v{CURRENT_VERSION}）？\n\n更新完成后系统托盘将自动重启。"
        )
    } else {
        format!(
            "Download {tag} from GitHub Releases, verify SHA-256, and replace local AgDeck binaries (current v{CURRENT_VERSION})?\n\nThe system tray will automatically restart when finished."
        )
    }
}

pub struct TrayRecordCleanup(pub AppPaths);

impl Drop for TrayRecordCleanup {
    fn drop(&mut self) {
        runtime_core::clear_current_tray_instance_record(&self.0);
    }
}

pub fn load_i18n_for(config: Option<&AppConfig>) -> I18n {
    let lang = config.and_then(|c| c.ui.language.as_deref());
    I18n::load(lang).unwrap_or_else(|_| I18n::load(Some("zh-CN")).expect("builtin zh-CN locale"))
}

pub fn compute_health(proxy: &ProxyLiveSnapshot) -> TrayHealth {
    if proxy.proxy_mode == ProxyMode::DirectLocal {
        return if proxy.mixed_port_open {
            TrayHealth::Green
        } else {
            TrayHealth::Gray
        };
    }
    if proxy.client.route_state != RouteState::On {
        return TrayHealth::Gray;
    }
    let exit_ok = matches!(
        proxy.exit_state,
        ExitLinkState::Connected | ExitLinkState::Listening
    );
    if proxy.mixed_port_open && exit_ok {
        TrayHealth::Green
    } else {
        TrayHealth::Yellow
    }
}

pub fn sample_tray_snapshot(paths: &AppPaths) -> TraySnapshot {
    let cfg = AppConfig::load_or_default(paths).unwrap_or_default();
    let sec = SecretStore::load_or_default(paths).unwrap_or_default();
    let accounts = account_core::load_vault(paths).unwrap_or_default();
    let quotas = QuotaCacheFile::load_or_default(paths);
    let proxy = proxy_core::sample_live_status(paths, &cfg, &sec, false);
    let active_email = accounts
        .current_account()
        .map(|account| account.email.clone())
        .or_else(account_core::read_active_email)
        .unwrap_or_else(|| "-".into());
    let health = compute_health(&proxy);
    let update_info = UpdateCheckCache::load_cached(paths);
    TraySnapshot {
        cfg,
        accounts,
        quotas,
        proxy,
        active_email,
        health,
        update_info,
    }
}

/// Folded A above a status-colored deck, sampled at 4× for small menu-bar sizes.
pub fn render_status_icon_rgba(health: TrayHealth) -> (Vec<u8>, u32, u32) {
    const SIZE: u32 = 32;
    const SAMPLES: u32 = 4;
    const AREA: u32 = SAMPLES * SAMPLES;
    let deck = match health {
        TrayHealth::Green => [48, 224, 160],
        TrayHealth::Yellow => [255, 184, 51],
        TrayHealth::Gray => [151, 166, 190],
    };
    let sample = |px: f32, py: f32| -> Option<[u32; 3]> {
        let offset = (px - 16.0).abs();
        let corner_x = (offset - 7.0).max(0.0);
        let corner_y = ((py - 16.0).abs() - 7.0).max(0.0);
        if corner_x * corner_x + corner_y * corner_y > 64.0 {
            return None;
        }
        if py >= 24.0 || (py >= 17.0 && offset <= (py - 17.0) * 0.6) {
            Some(deck)
        } else if (5.0..22.0).contains(&py)
            && offset <= 2.0 + (py - 5.0) * 0.55
            && offset >= (py - 12.0) * 0.55
        {
            Some([248, 252, 255])
        } else {
            let light = (24.0 - py) as u32;
            Some([12 + light, 19 + light, 38 + light])
        }
    };

    let mut pixels = Vec::with_capacity((SIZE * SIZE * 4) as usize);
    for row in 0..SIZE {
        for col in 0..SIZE {
            let mut rgb = [0; 3];
            let mut covered = 0;
            for sy in 0..SAMPLES {
                for sx in 0..SAMPLES {
                    let px = col as f32 + (sx as f32 + 0.5) / SAMPLES as f32;
                    let py = row as f32 + (sy as f32 + 0.5) / SAMPLES as f32;
                    if let Some(color) = sample(px, py) {
                        for (sum, channel) in rgb.iter_mut().zip(color) {
                            *sum += channel;
                        }
                        covered += 1;
                    }
                }
            }
            pixels.extend(rgb.map(|sum| (sum / covered.max(1)) as u8));
            pixels.push(((covered * 255 + AREA / 2) / AREA) as u8);
        }
    }

    (pixels, SIZE, SIZE)
}

pub fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let take = max_chars.saturating_sub(1);
    let mut out: String = s.chars().take(take).collect();
    out.push('…');
    out
}

fn append_tooltip_update_notice(mut text: String, snap: &TraySnapshot, is_zh: bool) -> String {
    if let Some(tag) = snap
        .update_info
        .as_ref()
        .filter(|u| u.has_available_update())
        .and_then(|u| u.display_latest_label())
    {
        if is_zh {
            text.push_str(&format!("\n★ 发现新版本 {tag}"));
        } else {
            text.push_str(&format!("\n★ Update {tag}"));
        }
    }
    text
}

pub fn build_tooltip_text(snap: &TraySnapshot) -> String {
    let i18n = load_i18n_for(Some(&snap.cfg));
    let is_zh = i18n.locale().starts_with("zh");
    let lock_label: String = if snap.cfg.proxy.mode == ProxyMode::DirectLocal {
        let mp = snap.proxy.client.mixed_port;
        if snap.proxy.mixed_port_open {
            if is_zh {
                format!("直连:{mp}")
            } else {
                format!("Local:{mp}")
            }
        } else if is_zh {
            format!("端口未开:{mp}")
        } else {
            format!("Port Off:{mp}")
        }
    } else if snap.proxy.client.route_state == RouteState::On {
        i18n.text("common.locked").to_string()
    } else {
        i18n.text("common.unlocked").to_string()
    };

    if snap.active_email == "-" || snap.active_email.trim().is_empty() {
        let base = if snap.cfg.proxy.mode == ProxyMode::DirectLocal {
            format!("AgDeck | {lock_label}")
        } else {
            let exit_name = snap
                .proxy
                .active_exit
                .as_ref()
                .map(|e| e.name.as_str())
                .unwrap_or_else(|| i18n.text("common.none"));
            format!(
                "AgDeck | {} | {}",
                truncate_chars(exit_name, 16),
                lock_label
            )
        };
        return append_tooltip_update_notice(base, snap, is_zh);
    }

    let now_ts = chrono::Utc::now().timestamp();
    let email_short = truncate_chars(&snap.active_email, 26);
    let q_opt = snap.quotas.get(&snap.active_email);
    let tier_str = q_opt
        .and_then(|q| q.tier_badge())
        .map(|t| format!(" [{t}]"))
        .unwrap_or_default();
    let line1 = format!("AgDeck | {lock_label} | {email_short}{tier_str}");

    let Some(q) = q_opt else {
        return append_tooltip_update_notice(line1, snap, is_zh);
    };
    if q.is_abnormal() {
        return append_tooltip_update_notice(
            format!("{line1}\n{}", q.compact_summary(is_zh, now_ts)),
            snap,
            is_zh,
        );
    }

    let mut lines = vec![line1];
    let pools = q.pool_window_summaries(now_ts, is_zh);
    if pools.is_empty() {
        lines.push(q.compact_summary(is_zh, now_ts));
    }
    for pool in pools.into_iter().take(2) {
        let win = match (pool.pct_5h, pool.pct_weekly) {
            (Some(h), Some(w)) => {
                if is_zh {
                    format!("5小时 {h}% / 周 {w}%")
                } else {
                    format!("5-Hour {h}% / Weekly {w}%")
                }
            }
            (Some(h), None) => {
                if is_zh {
                    format!("5小时 {h}%")
                } else {
                    format!("5-Hour {h}%")
                }
            }
            (None, Some(w)) => {
                if is_zh {
                    format!("周 {w}%")
                } else {
                    format!("Weekly {w}%")
                }
            }
            (None, None) => continue,
        };
        lines.push(format!("{} {win}", pool.pool_name));
    }
    append_tooltip_update_notice(lines.join("\n"), snap, is_zh)
}

pub fn build_quota_rows(
    snap: &AccountQuotaSnapshot,
    is_zh: bool,
    now_ts: i64,
) -> Vec<QuotaRowSummary> {
    let mut rows = Vec::new();
    for pool in snap.pool_window_summaries(now_ts, is_zh) {
        if let Some(pct) = pool.pct_5h {
            rows.push(QuotaRowSummary {
                label: format!("{}  ·  5h", pool.pool_name),
                percentage: pct,
                reset_text: pool.reset_5h.unwrap_or_default(),
                tripped: false,
            });
        }
        if let Some(pct) = pool.pct_weekly {
            rows.push(QuotaRowSummary {
                label: format!("{}  ·  7d", pool.pool_name),
                percentage: pct,
                reset_text: if pool.weekly_tripped {
                    if is_zh {
                        "周熔断".into()
                    } else {
                        "CAP".into()
                    }
                } else {
                    pool.reset_weekly.unwrap_or_default()
                },
                tripped: pool.weekly_tripped,
            });
        }
    }
    if rows.is_empty() && !snap.is_abnormal() {
        let (gemini, claude) = snap.effective_headline(now_ts);
        for (label, percentage) in [("Gemini", gemini), ("Claude/ChatGPT", claude)] {
            if let Some(percentage) = percentage {
                rows.push(QuotaRowSummary {
                    label: label.into(),
                    percentage,
                    reset_text: String::new(),
                    tripped: false,
                });
            }
        }
    }
    rows
}

pub fn format_quota_status_line(snap: &AccountQuotaSnapshot, is_zh: bool) -> Option<String> {
    match &snap.status {
        QuotaAccountStatus::Healthy => None,
        QuotaAccountStatus::TransientError { .. } => Some(
            if is_zh {
                "额度刷新失败"
            } else {
                "Quota refresh failed"
            }
            .into(),
        ),
        QuotaAccountStatus::Banned { code, .. } => Some(format!(
            "{} ({code})",
            if is_zh {
                "账号已封禁"
            } else {
                "Account Banned"
            }
        )),
        QuotaAccountStatus::ValidationBlocked { .. } => Some(
            if is_zh {
                "需完成 Google 验证"
            } else {
                "Verification Required"
            }
            .into(),
        ),
        QuotaAccountStatus::Forbidden { .. } => Some(
            if is_zh {
                "账号无权限 (403)"
            } else {
                "Forbidden (403)"
            }
            .into(),
        ),
        QuotaAccountStatus::TokenInvalid { .. } => Some(
            if is_zh {
                "登录已失效，请重新登录"
            } else {
                "Token revoked — re-login"
            }
            .into(),
        ),
        QuotaAccountStatus::SkippedInactiveExit { exit_name, .. } => Some(if is_zh {
            format!("绑定 SSH 出口「{exit_name}」未连接（历史缓存）")
        } else {
            format!("Bound SSH exit '{exit_name}' inactive (cached)")
        }),
    }
}

#[cfg(any(not(windows), test))]
pub fn format_quota_text(row: &QuotaRowSummary) -> String {
    let pct = row.percentage.clamp(0, 100);
    let mut text = format!("{}   {pct}%", row.label);
    if !row.reset_text.is_empty() {
        text.push_str(&format!("  ·  {}", row.reset_text));
    }
    text
}

pub fn should_run_auto_quota_refresh(snap: &TraySnapshot) -> bool {
    let interval = snap.cfg.quota.auto_refresh_interval_mins;
    if interval == 0 || snap.accounts.accounts.is_empty() {
        return false;
    }
    let proxy_ready = if snap.cfg.proxy.mode == ProxyMode::DirectLocal {
        snap.proxy.mixed_port_open
    } else {
        snap.proxy.client.route_state == RouteState::On && snap.proxy.mixed_port_open
    };
    if !proxy_ready {
        return false;
    }
    let now_ms = chrono::Utc::now().timestamp_millis();
    !snap.quotas.is_batch_fresh(interval, now_ms)
}

pub fn should_run_auto_exit_reconnect(paths: &AppPaths, snap: &TraySnapshot) -> bool {
    let now_ms = chrono::Utc::now().timestamp_millis();
    proxy_core::should_attempt_auto_reconnect(paths, &snap.cfg, &snap.proxy, now_ms)
}

pub fn should_run_auto_update_check(snap: &TraySnapshot) -> bool {
    if !snap.cfg.ui.auto_check_updates {
        return false;
    }
    let now_ts = chrono::Utc::now().timestamp();
    !snap
        .update_info
        .as_ref()
        .is_some_and(|u| u.is_fresh(now_ts))
}

pub fn run_background_update_check_once(paths: &AppPaths) -> Option<UpdateCheckCache> {
    let cfg = AppConfig::load_or_default(paths).unwrap_or_default();
    match check_github_release_update(paths, &cfg, false) {
        Ok(info) => {
            if info.has_available_update() {
                app_core::append_runtime_log(
                    paths,
                    &format!(
                        "INFO tray detected new GitHub Release: {} (current v{})",
                        info.display_latest_label().unwrap_or_default(),
                        CURRENT_VERSION
                    ),
                );
            }
            Some(info)
        }
        Err(e) => {
            app_core::append_runtime_log(
                paths,
                &format!("WARN tray background update check failed: {e}"),
            );
            UpdateCheckCache::load_cached(paths)
        }
    }
}

pub fn execute_background_action(
    action: TrayAction,
    paths: AppPaths,
    custom_data_dir: Option<PathBuf>,
    snap: TraySnapshot,
    is_zh: bool,
) -> TrayOutcome {
    match action {
        TrayAction::UpdateCheck => {
            let cfg = AppConfig::load_or_default(&paths).unwrap_or_default();
            match check_github_release_update(&paths, &cfg, true) {
                Ok(info) => {
                    if info.has_available_update() {
                        let ver = info
                            .display_latest_label()
                            .unwrap_or_else(|| "latest".into());
                        let mut details = if is_zh {
                            format!(
                                "发现 GitHub 新版本：{ver}\n当前版本：v{}\n发布页：{}",
                                info.current_version, info.release_url
                            )
                        } else {
                            format!(
                                "New GitHub Release available: {ver}\nCurrent: v{}\nURL: {}",
                                info.current_version, info.release_url
                            )
                        };
                        if let Some(excerpt) = info.body_excerpt.as_deref() {
                            let preview: String = excerpt.chars().take(260).collect();
                            details.push_str("\n\n");
                            details.push_str(&preview);
                        }
                        details.push_str(if is_zh {
                            "\n\n是否立即自动拉取 Release 校验并替换更新（完成后自动重启托盘）？"
                        } else {
                            "\n\nAutomatically download, verify SHA-256, and install this update now (tray will restart automatically)?"
                        });
                        let title = if is_zh {
                            format!("AgDeck — 发现新版本 {ver}")
                        } else {
                            format!("AgDeck — New Release {ver}")
                        };
                        TrayOutcome::AskApplyUpdate {
                            title,
                            message: details,
                        }
                    } else if info.no_release_yet {
                        let msg = if is_zh {
                            format!(
                                "当前版本：v{}\nGitHub 仓库（{}）尚未发布正式 Release。",
                                info.current_version,
                                runtime_core::GITHUB_REPO
                            )
                        } else {
                            format!(
                                "Current: v{}\nRepository ({}) has no published stable Release yet.",
                                info.current_version,
                                runtime_core::GITHUB_REPO
                            )
                        };
                        TrayOutcome::Info("AgDeck".into(), msg)
                    } else {
                        let ver = info
                            .display_latest_label()
                            .unwrap_or_else(|| format!("v{}", info.current_version));
                        let msg = if is_zh {
                            format!(
                                "当前已是最新版本：v{}（GitHub 最新 Release：{ver}）",
                                info.current_version
                            )
                        } else {
                            format!(
                                "You are already on the latest version: v{} (GitHub latest: {ver})",
                                info.current_version
                            )
                        };
                        TrayOutcome::Info("AgDeck".into(), msg)
                    }
                }
                Err(e) => TrayOutcome::Error(
                    if is_zh {
                        "AgDeck — 检查更新失败".into()
                    } else {
                        "AgDeck — Update Check Failed".into()
                    },
                    e.to_string(),
                ),
            }
        }
        TrayAction::UpdateApply => {
            let cfg = AppConfig::load_or_default(&paths).unwrap_or_default();
            let opts = runtime_core::UpdateApplyOptions {
                force_reinstall: false,
                allow_cargo_dir: false,
                // Tray handles its own clean shutdown + `--wait-for-restart` respawn via `SelfUpdated`.
                restart_tray: false,
                custom_data_dir: custom_data_dir.clone(),
                override_current_exe: None,
            };
            match runtime_core::apply_github_release_update(&paths, &cfg, &opts) {
                Ok(rep) if rep.updated => {
                    let tui_open = runtime_core::is_tui_running(&paths);
                    let title = if is_zh {
                        format!("AgDeck — 已更新至 {}", rep.target_tag)
                    } else {
                        format!("AgDeck — Updated to {}", rep.target_tag)
                    };
                    let mut msg = if is_zh {
                        format!(
                            "已自动拉取并替换更新：v{} -> {}{}\n\n点击「确定」后将自动重启系统托盘。",
                            rep.previous_version,
                            rep.target_tag,
                            if rep.sha256_verified {
                                "（SHA-256 校验通过）"
                            } else {
                                ""
                            }
                        )
                    } else {
                        format!(
                            "Successfully updated AgDeck: v{} -> {}{}\n\nClick OK to restart the system tray into the new build.",
                            rep.previous_version,
                            rep.target_tag,
                            if rep.sha256_verified {
                                " (SHA-256 verified)"
                            } else {
                                ""
                            }
                        )
                    };
                    if tui_open {
                        msg.push_str(if is_zh {
                            "\n（已打开的控制台窗口重开后即可使用新版本。）"
                        } else {
                            "\n(Reopen any running console window to use the new version.)"
                        });
                    }
                    TrayOutcome::SelfUpdated {
                        title,
                        message: msg,
                        tray_exe: rep.tray_exe,
                        custom_data_dir,
                    }
                }
                Ok(rep) => {
                    let msg = if is_zh {
                        format!(
                            "当前已是最新版本：v{}（GitHub 最新 Release：{}）",
                            rep.previous_version, rep.target_tag
                        )
                    } else {
                        format!(
                            "You are already on the latest version: v{} (GitHub latest: {})",
                            rep.previous_version, rep.target_tag
                        )
                    };
                    TrayOutcome::Info("AgDeck".into(), msg)
                }
                Err(e) => {
                    let fallback_url = snap
                        .update_info
                        .as_ref()
                        .map(|u| u.release_url.clone())
                        .unwrap_or_else(|| runtime_core::RELEASES_PAGE_URL.to_string());
                    let title = if is_zh {
                        "AgDeck — 自动更新未完成".into()
                    } else {
                        "AgDeck — Auto-Update Failed".into()
                    };
                    let msg = if is_zh {
                        format!("{e}\n\n是否在浏览器打开 GitHub Release 下载页手动更新？")
                    } else {
                        format!(
                            "{e}\n\nOpen the GitHub Release page in your browser to download manually?"
                        )
                    };
                    TrayOutcome::AskOpenUrl(title, msg, fallback_url)
                }
            }
        }
        TrayAction::ExitTakeover => {
            let _lock = match app_core::acquire_process_lock(&paths) {
                Ok(l) => l,
                Err(e) => return TrayOutcome::Error("AgDeck".into(), e.to_string()),
            };
            let cfg = match AppConfig::load_or_default(&paths) {
                Ok(c) => c,
                Err(e) => {
                    return TrayOutcome::Error(
                        "AgDeck".into(),
                        format!("Failed to load config: {e}"),
                    );
                }
            };
            let sec = match SecretStore::load_or_default(&paths) {
                Ok(s) => s,
                Err(e) => {
                    return TrayOutcome::Error(
                        "AgDeck".into(),
                        format!("Failed to load secrets: {e}"),
                    );
                }
            };
            match proxy_core::takeover_external_ssh_and_enable_exit_flow(&paths, &cfg, &sec, None) {
                Ok(r) => {
                    let ip = r.direct_ip.unwrap_or_else(|| "-".into());
                    let msg = if is_zh {
                        format!("已接管外部 SSH 并开启专属出口 -> {ip}")
                    } else {
                        format!("Took over external SSH and enabled exit -> {ip}")
                    };
                    TrayOutcome::Info("AgDeck".into(), msg)
                }
                Err(e) => TrayOutcome::Error("AgDeck".into(), e.to_string()),
            }
        }
        TrayAction::ExitEnable => {
            let _lock = match app_core::acquire_process_lock(&paths) {
                Ok(l) => l,
                Err(e) => return TrayOutcome::Error("AgDeck".into(), e.to_string()),
            };
            let cfg = match AppConfig::load_or_default(&paths) {
                Ok(c) => c,
                Err(e) => {
                    return TrayOutcome::Error(
                        "AgDeck".into(),
                        format!("Failed to load config: {e}"),
                    );
                }
            };
            let sec = match SecretStore::load_or_default(&paths) {
                Ok(s) => s,
                Err(e) => {
                    return TrayOutcome::Error(
                        "AgDeck".into(),
                        format!("Failed to load secrets: {e}"),
                    );
                }
            };
            match proxy_core::enable_exit_flow(&paths, &cfg, &sec, None) {
                Ok(r) => {
                    let ip = r.direct_ip.unwrap_or_else(|| "-".into());
                    let msg = if is_zh {
                        format!("专属出口已开启 -> {ip}")
                    } else {
                        format!("Exclusive exit enabled -> {ip}")
                    };
                    TrayOutcome::Info("AgDeck".into(), msg)
                }
                Err(e) => TrayOutcome::Error("AgDeck".into(), e.to_string()),
            }
        }
        TrayAction::ToggleAutoReconnect => {
            let _lock = match app_core::acquire_process_lock(&paths) {
                Ok(l) => l,
                Err(e) => return TrayOutcome::Error("AgDeck".into(), e.to_string()),
            };
            let mut cfg = match AppConfig::load_or_default(&paths) {
                Ok(c) => c,
                Err(e) => {
                    return TrayOutcome::Error(
                        "AgDeck".into(),
                        format!("Failed to load config: {e}"),
                    );
                }
            };
            let next = !cfg.proxy.auto_reconnect_exit;
            cfg.proxy.auto_reconnect_exit = next;
            if let Err(e) = cfg.save(&paths) {
                return TrayOutcome::Error("AgDeck".into(), format!("Save config: {e}"));
            }
            if next {
                proxy_core::reset_auto_reconnect_backoff(&paths);
            }
            app_core::append_runtime_log(
                &paths,
                &format!("INFO tray toggled auto_reconnect_exit -> {next}"),
            );
            TrayOutcome::None
        }
        TrayAction::ToggleProxyMode => {
            let _lock = match app_core::acquire_process_lock(&paths) {
                Ok(l) => l,
                Err(e) => return TrayOutcome::Error("AgDeck".into(), e.to_string()),
            };
            let mut cfg = match AppConfig::load_or_default(&paths) {
                Ok(c) => c,
                Err(e) => {
                    return TrayOutcome::Error(
                        "AgDeck".into(),
                        format!("Failed to load config: {e}"),
                    );
                }
            };
            let next = cfg.proxy.mode.toggle();
            cfg.proxy.mode = next;
            if let Err(e) = cfg.save(&paths) {
                return TrayOutcome::Error("AgDeck".into(), format!("Save config: {e}"));
            }
            let ctx = proxy_core::resolve_client_context(&cfg.proxy);
            let msg = match next {
                ProxyMode::DirectLocal => {
                    if is_zh {
                        format!(
                            "已切换为免 TUN 本地代理直连模式（http://127.0.0.1:{}，无需 SSH / 无需开 TUN）。",
                            ctx.mixed_port
                        )
                    } else {
                        format!(
                            "Switched to Direct Local Proxy mode (http://127.0.0.1:{}, no SSH/TUN required).",
                            ctx.mixed_port
                        )
                    }
                }
                ProxyMode::FailClosed => {
                    if is_zh {
                        "已切换为专属出口防漏模式（SSH / SOCKS5）。".into()
                    } else {
                        "Switched to Fail-Closed Exclusive Exit mode (SSH / SOCKS5).".into()
                    }
                }
            };
            TrayOutcome::Info("AgDeck".into(), msg)
        }
        TrayAction::ExitDisable => {
            let _lock = match app_core::acquire_process_lock(&paths) {
                Ok(l) => l,
                Err(e) => return TrayOutcome::Error("AgDeck".into(), e.to_string()),
            };
            let cfg = match AppConfig::load_or_default(&paths) {
                Ok(c) => c,
                Err(e) => {
                    return TrayOutcome::Error(
                        "AgDeck".into(),
                        format!("Failed to load config: {e}"),
                    );
                }
            };
            match proxy_core::disable_exit_flow(&paths, &cfg) {
                Ok(_) => {
                    let msg = if is_zh {
                        "已断开专属出口（Fail-Closed 防漏规则继续保持锁死）。"
                    } else {
                        "Exit disconnected (Fail-Closed rules kept locked)."
                    };
                    TrayOutcome::Info("AgDeck".into(), msg.into())
                }
                Err(e) => TrayOutcome::Error("AgDeck".into(), e.to_string()),
            }
        }
        TrayAction::RefreshQuotas => {
            let cfg = match AppConfig::load_or_default(&paths) {
                Ok(c) => c,
                Err(e) => {
                    return TrayOutcome::Error(
                        "AgDeck".into(),
                        format!("Failed to load config: {e}"),
                    );
                }
            };
            let sec = match SecretStore::load_or_default(&paths) {
                Ok(s) => s,
                Err(e) => {
                    return TrayOutcome::Error(
                        "AgDeck".into(),
                        format!("Failed to load secrets: {e}"),
                    );
                }
            };
            match refresh_all_accounts_quota(&paths, &cfg, &sec, true) {
                Ok(r) => {
                    let msg = if is_zh {
                        format!(
                            "额度刷新完成：成功 {} 个，跳过 {} 个（绑定未连出口），失败 {} 个。",
                            r.refreshed, r.skipped_inactive_exit, r.failed
                        )
                    } else {
                        format!(
                            "Quota refresh complete: {} updated, {} skipped (inactive exit), {} failed.",
                            r.refreshed, r.skipped_inactive_exit, r.failed
                        )
                    };
                    TrayOutcome::Info("AgDeck".into(), msg)
                }
                Err(e) => TrayOutcome::Error("AgDeck".into(), e.to_string()),
            }
        }
        TrayAction::LaunchApp => {
            run_direct_launch(&paths, custom_data_dir.as_deref(), "app", true);
            TrayOutcome::None
        }
        TrayAction::LaunchIde => {
            run_direct_launch(&paths, custom_data_dir.as_deref(), "ide", true);
            TrayOutcome::None
        }
        TrayAction::SelectExit(idx) => {
            let Some(exit) = snap.cfg.exits.get(idx).cloned() else {
                return TrayOutcome::None;
            };
            let exit_id = exit.id;
            let _lock = match app_core::acquire_process_lock(&paths) {
                Ok(l) => l,
                Err(e) => return TrayOutcome::Error("AgDeck".into(), e.to_string()),
            };
            let mut cfg = match AppConfig::load_or_default(&paths) {
                Ok(c) => c,
                Err(e) => {
                    return TrayOutcome::Error(
                        "AgDeck".into(),
                        format!("Failed to load config: {e}"),
                    );
                }
            };
            let sec = match SecretStore::load_or_default(&paths) {
                Ok(s) => s,
                Err(e) => {
                    return TrayOutcome::Error(
                        "AgDeck".into(),
                        format!("Failed to load secrets: {e}"),
                    );
                }
            };
            let Some(fresh_exit) = cfg.find_exit(&exit_id).cloned() else {
                return TrayOutcome::Error(
                    "AgDeck".into(),
                    format!("Exit profile '{exit_id}' no longer exists."),
                );
            };
            match proxy_core::enable_exit_flow(&paths, &cfg, &sec, Some(&fresh_exit)) {
                Ok(r) => {
                    if let Err(e) = cfg
                        .set_active_exit(&fresh_exit.id)
                        .and_then(|_| cfg.save(&paths))
                    {
                        return TrayOutcome::Error(
                            "AgDeck".into(),
                            format!("Exit enabled, but failed to persist active exit: {e}"),
                        );
                    }
                    let ip = r.direct_ip.unwrap_or_else(|| "-".into());
                    let msg = if is_zh {
                        format!("已切换出口到 '{}' -> {ip}", fresh_exit.name)
                    } else {
                        format!("Switched exit to '{}' -> {ip}", fresh_exit.name)
                    };
                    TrayOutcome::Info("AgDeck".into(), msg)
                }
                Err(e) => TrayOutcome::Error("AgDeck".into(), e.to_string()),
            }
        }
        TrayAction::SelectAccount(idx) => {
            let Some(acc) = snap.accounts.accounts.get(idx).cloned() else {
                return TrayOutcome::None;
            };
            let acc_email = acc.email;
            let title = if is_zh {
                "AgDeck — 切号失败"
            } else {
                "AgDeck — Switch Failed"
            };
            let _lock = match app_core::acquire_process_lock(&paths) {
                Ok(l) => l,
                Err(e) => return TrayOutcome::Error(title.into(), e.to_string()),
            };
            let mut cfg = match AppConfig::load_or_default(&paths) {
                Ok(c) => c,
                Err(e) => {
                    return TrayOutcome::Error(title.into(), format!("Failed to load config: {e}"));
                }
            };
            let sec = match SecretStore::load_or_default(&paths) {
                Ok(s) => s,
                Err(e) => {
                    return TrayOutcome::Error(
                        title.into(),
                        format!("Failed to load secrets: {e}"),
                    );
                }
            };
            let target = runtime_core::resolve_smart_switch_target(None, &cfg);
            let opts = SwitchOptions {
                hot_kill_ls_only: cfg.targets.hot_switch_kill_ls_only,
                target,
                ..Default::default()
            };
            match switch_account_fail_closed(&paths, &mut cfg, &sec, &acc_email, &opts) {
                Ok(r) => {
                    let fresh_cache = QuotaCacheFile::load_or_default(&paths);
                    let now_ts = chrono::Utc::now().timestamp();
                    let q_tail = fresh_cache
                        .get(&r.email)
                        .map(|q| format!("\n\n{}", q.detailed_text_summary(is_zh, now_ts)))
                        .or_else(|| r.quota_summary.as_deref().map(|s| format!("\n\n{s}")))
                        .unwrap_or_default();
                    let mode_note = if target == runtime_core::LaunchTarget::Cli {
                        if is_zh { "（agy CLI）" } else { " (agy CLI)" }
                    } else if r.hot_switched {
                        if is_zh {
                            "（无感热切）"
                        } else {
                            " (hot-switch)"
                        }
                    } else {
                        ""
                    };
                    let msg = if is_zh {
                        format!("已切换到账号 {}{mode_note}{q_tail}", r.email)
                    } else {
                        format!("Switched account to {}{mode_note}{q_tail}", r.email)
                    };
                    TrayOutcome::Info("AgDeck".into(), msg)
                }
                Err(e) => TrayOutcome::Error(title.into(), e.to_string()),
            }
        }
        TrayAction::OpenTui | TrayAction::UpdateOpen | TrayAction::Quit => TrayOutcome::None,
    }
}

pub fn present_outcome(outcome: TrayOutcome) -> PostOutcomeAction {
    match outcome {
        TrayOutcome::None => PostOutcomeAction::None,
        TrayOutcome::Info(title, msg) => {
            show_info(&title, &msg);
            PostOutcomeAction::None
        }
        TrayOutcome::Error(title, msg) => {
            show_error(&title, &msg);
            PostOutcomeAction::None
        }
        TrayOutcome::AskOpenUrl(title, msg, url) => {
            if ask_yes_no(&title, &msg)
                && let Err(e) = open_release_page(Some(&url))
            {
                show_error("AgDeck", &e.to_string());
            }
            PostOutcomeAction::None
        }
        TrayOutcome::AskApplyUpdate { title, message } => {
            if ask_yes_no(&title, &message) {
                PostOutcomeAction::TriggerUpdateApply
            } else {
                PostOutcomeAction::None
            }
        }
        TrayOutcome::SelfUpdated {
            title,
            message,
            tray_exe,
            custom_data_dir,
        } => {
            show_info(&title, &message);
            PostOutcomeAction::RestartAndQuit {
                tray_exe,
                custom_data_dir,
            }
        }
    }
}

pub fn handle_launch_warnings(
    rep: &runtime_core::LaunchReport,
    custom_data_dir: Option<&Path>,
    is_zh: bool,
) {
    let mut parts = Vec::new();
    if let Some(ref w) = rep.probe_warning {
        parts.push(w.clone());
    }
    if let Some(ref w) = rep.patch_warning {
        parts.push(w.clone());
    }
    if parts.is_empty() {
        return;
    }

    if rep.patch_warning.is_some() {
        let prompt = if is_zh {
            format!(
                "{}\n\n是否打开 AgDeck 控制台查看或应用补丁？",
                parts.join("\n\n")
            )
        } else {
            format!(
                "{}\n\nOpen AgDeck console to inspect or apply patches?",
                parts.join("\n\n")
            )
        };
        let title = if is_zh {
            "AgDeck — 启动提示"
        } else {
            "AgDeck — Launch Notice"
        };
        if ask_yes_no(title, &prompt) {
            open_console_tui(custom_data_dir);
        }
    } else {
        let title = if is_zh {
            "AgDeck — 探测提示"
        } else {
            "AgDeck — Probe Notice"
        };
        show_info(title, &parts.join("\n\n"));
    }
}

pub fn run_direct_launch(
    paths: &AppPaths,
    custom_data_dir: Option<&Path>,
    target_raw: &str,
    gui_notify: bool,
) -> bool {
    let config = match AppConfig::load_or_default(paths) {
        Ok(c) => c,
        Err(e) => {
            if gui_notify {
                show_error("AgDeck", &format!("Failed to load AgDeck config: {e}"));
            }
            return false;
        }
    };
    let i18n = load_i18n_for(Some(&config));
    let is_zh = i18n.locale().starts_with("zh");

    let target = match runtime_core::LaunchTarget::parse(target_raw) {
        Some(t) if t != runtime_core::LaunchTarget::Cli => t,
        _ => {
            if gui_notify {
                let msg = if is_zh {
                    format!("无效的 GUI 启动目标：{target_raw}（仅支持 app 或 ide）")
                } else {
                    format!("Invalid GUI launch target: {target_raw} (expected app or ide)")
                };
                show_error("AgDeck", &msg);
            }
            return false;
        }
    };

    let opts = runtime_core::LaunchOptions {
        monitor_window: false,
        restart_if_running: false,
        skip_probe: false,
    };
    match runtime_core::launch_gui_target(paths, &config, target, &opts) {
        Ok(rep) => {
            app_core::append_runtime_log(
                paths,
                &format!("INFO tray launch {} via {}", target.as_str(), rep.proxy_url),
            );
            if gui_notify {
                handle_launch_warnings(&rep, custom_data_dir, is_zh);
            }
            true
        }
        Err(runtime_core::RuntimeError::ProcessRunning(msg)) => {
            let title = if is_zh {
                "AgDeck — Antigravity 正在运行"
            } else {
                "AgDeck — Antigravity Running"
            };
            let prompt = if is_zh {
                format!("{msg}\n\n是否优雅关闭现有实例并以 TUN-Free 代理模式重新启动？")
            } else {
                format!(
                    "{msg}\n\nGracefully close the existing instance and relaunch with TUN-free proxy?"
                )
            };
            if gui_notify && ask_yes_no(title, &prompt) {
                let retry_opts = runtime_core::LaunchOptions {
                    monitor_window: false,
                    restart_if_running: true,
                    skip_probe: false,
                };
                match runtime_core::launch_gui_target(paths, &config, target, &retry_opts) {
                    Ok(rep) => {
                        app_core::append_runtime_log(
                            paths,
                            &format!(
                                "INFO tray relaunch {} via {}",
                                target.as_str(),
                                rep.proxy_url
                            ),
                        );
                        handle_launch_warnings(&rep, custom_data_dir, is_zh);
                        true
                    }
                    Err(e2) => {
                        let err_title = if is_zh {
                            "AgDeck — 启动失败"
                        } else {
                            "AgDeck — Launch Failed"
                        };
                        show_error(err_title, &e2.to_string());
                        false
                    }
                }
            } else {
                false
            }
        }
        Err(e) => {
            app_core::append_runtime_log(
                paths,
                &format!("WARN tray launch {} blocked: {e}", target.as_str()),
            );
            if gui_notify {
                let title = if is_zh {
                    "AgDeck — Fail-Closed 已拦截启动"
                } else {
                    "AgDeck — Launch Blocked (Fail-Closed)"
                };
                let prompt = if is_zh {
                    format!("{e}\n\n是否立即打开 AgDeck 终端控制台？")
                } else {
                    format!("{e}\n\nOpen AgDeck terminal console now?")
                };
                if ask_yes_no(title, &prompt) {
                    open_console_tui(custom_data_dir);
                }
            }
            false
        }
    }
}

pub fn open_console_tui(custom_data_dir: Option<&Path>) {
    if let Ok(paths) = AppPaths::resolve(custom_data_dir)
        && runtime_core::is_tui_running(&paths)
    {
        if !runtime_core::focus_existing_tui_window(&paths) {
            let cfg = AppConfig::load_or_default(&paths).ok();
            let i18n = load_i18n_for(cfg.as_ref());
            show_info("AgDeck", i18n.text("tray.tui_already_running"));
        }
        return;
    }
    let fallback = if cfg!(windows) {
        "agdeck.exe"
    } else {
        "agdeck"
    };
    let cli_exe = runtime_core::find_cli_exe().unwrap_or_else(|| PathBuf::from(fallback));
    let mut args = Vec::new();
    if let Some(dir) = custom_data_dir {
        args.push("--data-dir".to_string());
        args.push(dir.to_string_lossy().into_owned());
    }
    let work_dir = cli_exe.parent();
    if let Err(e) = runtime_core::spawn_console_process(&cli_exe, &args, work_dir) {
        show_error("AgDeck", &e.to_string());
    }
}

#[cfg(windows)]
pub fn to_wide(s: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
pub fn show_error(title: &str, msg: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MB_ICONERROR, MB_OK, MB_TOPMOST, MessageBoxW,
    };
    let t = to_wide(title);
    let m = to_wide(msg);
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            m.as_ptr(),
            t.as_ptr(),
            MB_OK | MB_ICONERROR | MB_TOPMOST,
        );
    }
}

#[cfg(windows)]
pub fn show_info(title: &str, msg: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MB_ICONINFORMATION, MB_OK, MB_TOPMOST, MessageBoxW,
    };
    let t = to_wide(title);
    let m = to_wide(msg);
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            m.as_ptr(),
            t.as_ptr(),
            MB_OK | MB_ICONINFORMATION | MB_TOPMOST,
        );
    }
}

#[cfg(windows)]
pub fn ask_yes_no(title: &str, msg: &str) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        IDYES, MB_ICONWARNING, MB_TOPMOST, MB_YESNO, MessageBoxW,
    };
    let t = to_wide(title);
    let m = to_wide(msg);
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            m.as_ptr(),
            t.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_TOPMOST,
        ) == IDYES
    }
}

#[cfg(target_os = "macos")]
pub fn show_error(title: &str, msg: &str) {
    use std::process::{Command, Stdio};
    let _ = Command::new("/usr/bin/osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            "display dialog (item 2 of argv) with title (item 1 of argv) buttons {\"OK\"} default button 1 with icon stop",
            "-e",
            "end run",
            "--",
            title,
            msg,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(target_os = "macos")]
pub fn show_info(title: &str, msg: &str) {
    use std::process::{Command, Stdio};
    let _ = Command::new("/usr/bin/osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            "display dialog (item 2 of argv) with title (item 1 of argv) buttons {\"OK\"} default button 1 with icon note",
            "-e",
            "end run",
            "--",
            title,
            msg,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(target_os = "macos")]
pub fn ask_yes_no(title: &str, msg: &str) -> bool {
    use std::process::{Command, Stdio};
    Command::new("/usr/bin/osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            "set res to display dialog (item 2 of argv) with title (item 1 of argv) buttons {\"Cancel\", \"OK\"} default button \"OK\" with icon caution",
            "-e",
            "return button returned of res",
            "-e",
            "end run",
            "--",
            title,
            msg,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .is_some_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "OK")
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_has_bin(name: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|d| d.join(name).is_file())
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn show_error(title: &str, msg: &str) {
    use std::process::{Command, Stdio};
    if linux_has_bin("zenity") {
        let _ = Command::new("zenity")
            .args(["--error", "--no-markup", "--title", title, "--text", msg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    } else if linux_has_bin("kdialog") {
        let _ = Command::new("kdialog")
            .args(["--title", title, "--error", msg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    } else if linux_has_bin("notify-send") {
        let _ = Command::new("notify-send")
            .args(["-u", "critical", title, msg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    } else {
        eprintln!("[{title}] ERROR: {msg}");
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn show_info(title: &str, msg: &str) {
    use std::process::{Command, Stdio};
    if linux_has_bin("zenity") {
        let _ = Command::new("zenity")
            .args(["--info", "--no-markup", "--title", title, "--text", msg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    } else if linux_has_bin("kdialog") {
        let _ = Command::new("kdialog")
            .args(["--title", title, "--msgbox", msg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    } else if linux_has_bin("notify-send") {
        let _ = Command::new("notify-send")
            .args([title, msg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    } else {
        println!("[{title}] {msg}");
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn ask_yes_no(title: &str, msg: &str) -> bool {
    use std::process::{Command, Stdio};
    if linux_has_bin("zenity") {
        Command::new("zenity")
            .args(["--question", "--no-markup", "--title", title, "--text", msg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    } else if linux_has_bin("kdialog") {
        Command::new("kdialog")
            .args(["--title", title, "--yesno", msg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    } else {
        false
    }
}

#[cfg(unix)]
pub mod unix_signals {
    use std::sync::atomic::{AtomicBool, Ordering};

    static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_term_signal(_sig: libc::c_int) {
        SHUTDOWN_REQUESTED.store(true, Ordering::Release);
    }

    pub fn install_shutdown_handlers() {
        SHUTDOWN_REQUESTED.store(false, Ordering::Release);
        unsafe {
            let handler = handle_term_signal as *const () as libc::sighandler_t;
            libc::signal(libc::SIGTERM, handler);
            libc::signal(libc::SIGINT, handler);
        }
    }

    pub fn is_shutdown_requested() -> bool {
        SHUTDOWN_REQUESTED.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_icon_rgba_renders_32x32_non_empty_pixels_for_all_health_states() {
        let mut decks = Vec::new();
        for health in [TrayHealth::Green, TrayHealth::Yellow, TrayHealth::Gray] {
            let (rgba, w, h) = render_status_icon_rgba(health);
            assert_eq!((w, h), (32, 32));
            assert_eq!(rgba.len(), 32 * 32 * 4);
            assert_eq!(rgba[3], 0);
            let pixels = rgba.as_chunks::<4>().0;
            assert!(pixels.iter().any(|pixel| (1..255).contains(&pixel[3])));
            assert_eq!(pixels[8 * 32 + 16], [248, 252, 255, 255]);
            let deck = pixels[26 * 32 + 16];
            assert_eq!(deck[3], 255);
            assert!(!decks.contains(&deck));
            decks.push(deck);
        }
    }

    #[test]
    fn tray_action_menu_id_roundtrips_cleanly() {
        let actions = [
            TrayAction::OpenTui,
            TrayAction::ExitEnable,
            TrayAction::ExitDisable,
            TrayAction::ExitTakeover,
            TrayAction::ToggleAutoReconnect,
            TrayAction::ToggleProxyMode,
            TrayAction::RefreshQuotas,
            TrayAction::LaunchApp,
            TrayAction::LaunchIde,
            TrayAction::UpdateApply,
            TrayAction::UpdateOpen,
            TrayAction::UpdateCheck,
            TrayAction::SelectExit(3),
            TrayAction::SelectAccount(12),
            TrayAction::Quit,
        ];
        for action in actions {
            let id = action.to_menu_id();
            assert_eq!(TrayAction::from_menu_id(&id), Some(action));
        }
        assert_eq!(TrayAction::from_menu_id("unknown"), None);
    }

    #[test]
    fn quota_text_handles_normal_and_tripped_rows() {
        let ok_row = QuotaRowSummary {
            label: "Gemini  ·  5h".into(),
            percentage: 75,
            reset_text: "2h10m".into(),
            tripped: false,
        };
        let ok_line = format_quota_text(&ok_row);
        assert!(ok_line.contains("75%"));
        assert!(ok_line.contains("2h10m"));

        let tripped_row = QuotaRowSummary {
            label: "Claude  ·  7d".into(),
            percentage: 0,
            reset_text: "CAP".into(),
            tripped: true,
        };
        let tripped_line = format_quota_text(&tripped_row);
        assert!(tripped_line.contains("0%"));
        assert!(tripped_line.contains("CAP"));
    }

    #[test]
    fn compute_health_reflects_only_exit_connection() {
        let mut proxy = ProxyLiveSnapshot {
            proxy_mode: ProxyMode::FailClosed,
            client: proxy_core::ClientContext {
                kind: proxy_core::ActiveClientKind::FlClash,
                exe_path: None,
                data_dir: Default::default(),
                live_config_path: Default::default(),
                mixed_port: 7890,
                mixed_port_auto: false,
                both_running: false,
                is_running: true,
                route_state: RouteState::On,
            },
            active_exit: None,
            exit_state: ExitLinkState::Listening,
            port_occupiers: Vec::new(),
            mixed_port_open: true,
            route_matches_active_exit: true,
            guard_badge: "GCP".into(),
            direct_ip: None,
        };
        assert_eq!(compute_health(&proxy), TrayHealth::Green);

        proxy.exit_state = ExitLinkState::Connected;
        assert_eq!(compute_health(&proxy), TrayHealth::Green);

        for broken in [
            ExitLinkState::Disconnected,
            ExitLinkState::ProbeFailed,
            ExitLinkState::PortOccupied,
            ExitLinkState::Unconfigured,
        ] {
            proxy.exit_state = broken;
            assert_eq!(compute_health(&proxy), TrayHealth::Yellow);
        }

        proxy.exit_state = ExitLinkState::Connected;
        proxy.mixed_port_open = false;
        assert_eq!(compute_health(&proxy), TrayHealth::Yellow);

        proxy.mixed_port_open = true;
        proxy.client.route_state = RouteState::Off;
        assert_eq!(compute_health(&proxy), TrayHealth::Gray);

        proxy.proxy_mode = ProxyMode::DirectLocal;
        proxy.mixed_port_open = true;
        assert_eq!(compute_health(&proxy), TrayHealth::Green);
        proxy.mixed_port_open = false;
        assert_eq!(compute_health(&proxy), TrayHealth::Gray);
    }
}
