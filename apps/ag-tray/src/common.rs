use app_core::{
    AccountQuotaSnapshot, AccountRecord, AccountStore, AppConfig, AppPaths, I18n, ProxyMode,
    QuotaAccountStatus, QuotaCacheFile, SecretStore,
};
use patcher_core::{PatchCache, TargetKind};
use proxy_core::{ExitLinkState, ProxyLiveSnapshot, RouteState};
use runtime_core::{
    CURRENT_VERSION, SwitchOptions, UpdateCheckCache, check_github_release_update,
    open_release_page, refresh_all_accounts_quota, switch_account_fail_closed,
};
use std::path::{Path, PathBuf};

pub const REFRESH_INTERVAL_MS: u32 = 5_000;
pub const MAX_MENU_ITEMS: usize = 32;
pub const INLINE_ACCOUNT_LIMIT: usize = 8;
pub const INLINE_BARS_ACCOUNT_LIMIT: usize = 4;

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
    pub patch_alerts: usize,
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
    ToggleProxyMode,
    RefreshQuotas,
    LaunchApp,
    LaunchIde,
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
            Self::ToggleProxyMode => "toggle_mode".into(),
            Self::RefreshQuotas => "refresh_quotas".into(),
            Self::LaunchApp => "launch_app".into(),
            Self::LaunchIde => "launch_ide".into(),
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
            "toggle_mode" => Some(Self::ToggleProxyMode),
            "refresh_quotas" => Some(Self::RefreshQuotas),
            "launch_app" => Some(Self::LaunchApp),
            "launch_ide" => Some(Self::LaunchIde),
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

fn non_empty(s: &str) -> Option<&str> {
    let t = s.trim();
    (!t.is_empty()).then_some(t)
}

fn target_patch_overrides(cfg: &AppConfig) -> [(TargetKind, Option<&str>); 4] {
    [
        (TargetKind::App, non_empty(&cfg.targets.antigravity_app_exe)),
        (TargetKind::Ide, non_empty(&cfg.targets.antigravity_ide_exe)),
        (TargetKind::Cli, non_empty(&cfg.targets.agy_exe)),
        (
            TargetKind::VsCode,
            non_empty(&cfg.targets.vscode_extension_js),
        ),
    ]
}

pub fn compute_health(proxy: &ProxyLiveSnapshot, patch_alerts: usize) -> TrayHealth {
    if proxy.proxy_mode == ProxyMode::DirectLocal {
        return if !proxy.mixed_port_open {
            TrayHealth::Gray
        } else if patch_alerts == 0 {
            TrayHealth::Green
        } else {
            TrayHealth::Yellow
        };
    }
    if proxy.client.route_state != RouteState::On {
        return TrayHealth::Gray;
    }
    let exit_ok = matches!(
        proxy.exit_state,
        ExitLinkState::Connected | ExitLinkState::Listening
    );
    if proxy.mixed_port_open && exit_ok && patch_alerts == 0 {
        TrayHealth::Green
    } else {
        TrayHealth::Yellow
    }
}

pub fn sample_tray_snapshot(paths: &AppPaths, include_patches: bool) -> TraySnapshot {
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
    let patch_alerts = if include_patches {
        let cache_file = paths.patch_cache_file();
        let mut cache = PatchCache::load_or_default(&cache_file);
        let list = cache.inspect_all(&target_patch_overrides(&cfg), false);
        cache.save(&cache_file);
        list.iter().filter(|t| t.needs_eligibility_patch()).count()
    } else {
        0
    };
    let health = compute_health(&proxy, patch_alerts);
    let update_info = UpdateCheckCache::load_cached(paths);
    TraySnapshot {
        cfg,
        accounts,
        quotas,
        proxy,
        active_email,
        patch_alerts,
        health,
        update_info,
    }
}

/// Render AgDeck's crisp 32x32 RGBA status badge (colored status ring + dark badge core + white "A").
pub fn render_status_icon_rgba(health: TrayHealth) -> (Vec<u8>, u32, u32) {
    type Rgb = (u8, u8, u8);
    let (ring_rgb, core_rgb, glyph_rgb): (Rgb, Rgb, Rgb) = match health {
        TrayHealth::Green => ((0x22, 0xC5, 0x5E), (0x0F, 0x17, 0x2A), (0xF8, 0xFA, 0xFC)),
        TrayHealth::Yellow => ((0xF5, 0x9E, 0x0B), (0x1C, 0x19, 0x17), (0xFF, 0xFB, 0xEB)),
        TrayHealth::Gray => ((0x94, 0xA3, 0xB8), (0x1E, 0x29, 0x3B), (0xE2, 0xE8, 0xF0)),
    };

    const SIZE: u32 = 32;
    let mut pixels = vec![0u8; (SIZE * SIZE * 4) as usize];
    let cx = 15.5f32;
    let cy = 15.5f32;

    let seg_dist = |px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32| -> f32 {
        let vx = bx - ax;
        let vy = by - ay;
        let len_sq = vx * vx + vy * vy;
        let t = if len_sq > 0.0 {
            (((px - ax) * vx + (py - ay) * vy) / len_sq).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let proj_x = ax + t * vx;
        let proj_y = ay + t * vy;
        ((px - proj_x).powi(2) + (py - proj_y).powi(2)).sqrt()
    };

    for y in 0..SIZE {
        for x in 0..SIZE {
            let fx = x as f32;
            let fy = y as f32;
            let dx = fx - cx;
            let dy = fy - cy;
            let dist = (dx * dx + dy * dy).sqrt();

            let d_left = seg_dist(fx, fy, 15.5, 7.5, 9.5, 23.0);
            let d_right = seg_dist(fx, fy, 15.5, 7.5, 21.5, 23.0);
            let d_bar = seg_dist(fx, fy, 11.6, 18.0, 19.4, 18.0);
            let in_letter = d_left.min(d_right).min(d_bar) <= 1.65;

            let (r, g, b, a) = if dist > 15.2 {
                (0, 0, 0, 0)
            } else if dist >= 11.4 {
                (ring_rgb.0, ring_rgb.1, ring_rgb.2, 255u8)
            } else if in_letter {
                (glyph_rgb.0, glyph_rgb.1, glyph_rgb.2, 255u8)
            } else {
                (core_rgb.0, core_rgb.1, core_rgb.2, 255u8)
            };

            let idx = ((y * SIZE + x) * 4) as usize;
            pixels[idx] = r;
            pixels[idx + 1] = g;
            pixels[idx + 2] = b;
            pixels[idx + 3] = a;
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

pub fn build_status_header(snap: &TraySnapshot, i18n: &I18n, busy: bool) -> String {
    let is_zh = i18n.locale().starts_with("zh");
    let busy_suffix = if busy {
        format!(" [{}]", i18n.text("common.loading"))
    } else {
        String::new()
    };
    if snap.cfg.proxy.mode == ProxyMode::DirectLocal {
        let mp = snap.proxy.client.mixed_port;
        let state_lbl = if snap.proxy.mixed_port_open {
            if is_zh { "监听中" } else { "Online" }
        } else if is_zh {
            "未监听"
        } else {
            "Offline"
        };
        format!(
            "AgDeck | {}:{} ({}) | {}{}",
            if is_zh { "本地直连" } else { "Direct" },
            mp,
            state_lbl,
            snap.active_email,
            busy_suffix
        )
    } else {
        let exit_name = snap
            .proxy
            .active_exit
            .as_ref()
            .map(|e| e.name.as_str())
            .unwrap_or_else(|| i18n.text("common.none"));
        let route_text = if snap.proxy.client.route_state == RouteState::On {
            i18n.text("common.locked")
        } else {
            i18n.text("common.unlocked")
        };
        format!(
            "AgDeck | {} | {} | {}{}",
            exit_name, route_text, snap.active_email, busy_suffix
        )
    }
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
                label: format!(
                    "{} · {}",
                    pool.pool_name,
                    if is_zh {
                        "5小时剩余额度"
                    } else {
                        "5-Hour Remaining"
                    }
                ),
                percentage: pct,
                reset_text: pool.reset_5h.unwrap_or_default(),
                tripped: false,
            });
        }
        if let Some(pct) = pool.pct_weekly {
            rows.push(QuotaRowSummary {
                label: format!(
                    "{} · {}",
                    pool.pool_name,
                    if is_zh {
                        "周剩余额度"
                    } else {
                        "Weekly Remaining"
                    }
                ),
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
                "    ⚠ 额度刷新失败"
            } else {
                "    ⚠ Quota refresh failed"
            }
            .into(),
        ),
        QuotaAccountStatus::Banned { code, .. } => Some(format!(
            "    🚫 {} ({code})",
            if is_zh {
                "账号已封禁"
            } else {
                "Account Banned"
            }
        )),
        QuotaAccountStatus::ValidationBlocked { .. } => Some(format!(
            "    ⚠ {}",
            if is_zh {
                "需完成 Google 验证"
            } else {
                "Verification Required"
            }
        )),
        QuotaAccountStatus::Forbidden { .. } => Some(format!(
            "    🚫 {}",
            if is_zh {
                "账号无权限 (403)"
            } else {
                "Forbidden (403)"
            }
        )),
        QuotaAccountStatus::TokenInvalid { .. } => Some(format!(
            "    ✖ {}",
            if is_zh {
                "登录已失效，请重新登录"
            } else {
                "Token revoked — re-login"
            }
        )),
        QuotaAccountStatus::SkippedInactiveExit { exit_name, .. } => Some(format!(
            "    ⏸ {}",
            if is_zh {
                format!("绑定 SSH 出口「{exit_name}」未连接（历史缓存）")
            } else {
                format!("Bound SSH exit '{exit_name}' inactive (cached)")
            }
        )),
    }
}

/// Format a crisp Unicode progress-bar line for macOS / Linux native menus.
#[cfg_attr(windows, allow(dead_code))]
pub fn format_quota_text_bar_row(row: &QuotaRowSummary) -> String {
    let pct = row.percentage.clamp(0, 100);
    let filled = ((pct + 6) / 12).clamp(0, 8) as usize;
    let empty = 8usize.saturating_sub(filled);
    let bar = format!("{}{}", "█".repeat(filled), "░".repeat(empty));
    let dot = if row.tripped || pct < 15 {
        "🔴"
    } else if pct < 50 {
        "🟡"
    } else {
        "🟢"
    };
    if row.reset_text.is_empty() {
        format!("    {dot} {}  [{bar}] {:>3}%", row.label, pct)
    } else {
        format!(
            "    {dot} {}  [{bar}] {:>3}%  ({})",
            row.label, pct, row.reset_text
        )
    }
}

pub fn format_account_header_label_raw(
    a: &AccountRecord,
    is_cur: bool,
    quotas: &QuotaCacheFile,
) -> String {
    let email_part = truncate_chars(&a.email, 28);
    let tier_part = quotas
        .get(&a.email)
        .and_then(|q| q.tier_badge())
        .map(|t| format!("  [{t}]"))
        .unwrap_or_default();
    format!(
        "{}#{} {}{}",
        if is_cur { "★ " } else { "   " },
        a.index,
        email_part,
        tier_part
    )
}

pub fn format_account_menu_label_raw(
    a: &AccountRecord,
    is_cur: bool,
    quotas: &QuotaCacheFile,
    is_zh: bool,
    now_ts: i64,
) -> String {
    let email_part = truncate_chars(&a.email, 26);
    let q_part = match quotas.get(&a.email) {
        Some(q) => q.dual_window_summary(is_zh, now_ts),
        None => {
            if is_zh {
                "[未拉取额度]".into()
            } else {
                "[No Quota]".into()
            }
        }
    };
    format!(
        "{}#{} {}  {}",
        if is_cur { "★ " } else { "   " },
        a.index,
        email_part,
        q_part
    )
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
                            "\n\n是否立即在浏览器打开 GitHub Release 下载页？"
                        } else {
                            "\n\nOpen the GitHub Release download page in your browser now?"
                        });
                        let title = if is_zh {
                            format!("AgDeck — 发现新版本 {ver}")
                        } else {
                            format!("AgDeck — New Release {ver}")
                        };
                        TrayOutcome::AskOpenUrl(title, details, info.release_url)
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
            let opts = SwitchOptions {
                hot_kill_ls_only: cfg.targets.hot_switch_kill_ls_only,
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
                    let mode_note = if r.hot_switched {
                        if is_zh {
                            "（无感热切）"
                        } else {
                            " (hot-switch)"
                        }
                    } else {
                        ""
                    };
                    let msg = if cfg!(target_os = "macos") && is_zh {
                        format!(
                            "本地账号已更新为 {}。请在 Antigravity 确认登录账号。{q_tail}",
                            r.email
                        )
                    } else if cfg!(target_os = "macos") {
                        format!(
                            "Local account updated to {}. Check the signed-in account in Antigravity.{q_tail}",
                            r.email
                        )
                    } else if is_zh {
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

pub fn present_outcome(outcome: TrayOutcome) {
    match outcome {
        TrayOutcome::None => {}
        TrayOutcome::Info(title, msg) => show_info(&title, &msg),
        TrayOutcome::Error(title, msg) => show_error(&title, &msg),
        TrayOutcome::AskOpenUrl(title, msg, url) => {
            if ask_yes_no(&title, &msg)
                && let Err(e) = open_release_page(Some(&url))
            {
                show_error("AgDeck", &e.to_string());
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
        for health in [TrayHealth::Green, TrayHealth::Yellow, TrayHealth::Gray] {
            let (rgba, w, h) = render_status_icon_rgba(health);
            assert_eq!((w, h), (32, 32));
            assert_eq!(rgba.len(), 32 * 32 * 4);
            // Corner pixel must be transparent, center ring/glyph must be opaque.
            assert_eq!(rgba[3], 0);
            let center_idx = ((16 * 32 + 16) * 4) as usize;
            assert_eq!(rgba[center_idx + 3], 255);
        }
    }

    #[test]
    fn tray_action_menu_id_roundtrips_cleanly() {
        let actions = [
            TrayAction::OpenTui,
            TrayAction::ExitEnable,
            TrayAction::ExitDisable,
            TrayAction::ExitTakeover,
            TrayAction::ToggleProxyMode,
            TrayAction::RefreshQuotas,
            TrayAction::LaunchApp,
            TrayAction::LaunchIde,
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
    fn quota_text_bar_formatting_handles_normal_and_tripped_rows() {
        let ok_row = QuotaRowSummary {
            label: "Gemini · 5小时剩余额度".into(),
            percentage: 75,
            reset_text: "2h10m".into(),
            tripped: false,
        };
        let ok_line = format_quota_text_bar_row(&ok_row);
        assert!(ok_line.contains("75%"));
        assert!(ok_line.contains("2h10m"));

        let tripped_row = QuotaRowSummary {
            label: "Claude · Weekly Remaining".into(),
            percentage: 0,
            reset_text: "CAP".into(),
            tripped: true,
        };
        let tripped_line = format_quota_text_bar_row(&tripped_row);
        assert!(tripped_line.contains("0%"));
        assert!(tripped_line.contains("CAP"));
    }
}
