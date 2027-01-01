use crate::common::{
    QuotaRowSummary, TrayAction, TraySnapshot, build_quota_rows, format_quota_status_line,
    load_i18n_for, truncate_chars,
};
use app_core::{I18n, ProxyMode};
use proxy_core::{ExitLinkState, RouteState};
use runtime_core::CURRENT_VERSION;

const MAX_MENU_ITEMS: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub enum MenuRow {
    Header(String),
    Note(String),
    Quota(QuotaRowSummary),
    Separator,
    Action(TrayAction, String),
    Submenu(Selector, String, Vec<MenuRow>),
    Choice(TrayAction, String, bool),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Selector {
    Account,
    Exit,
}

fn status_header(snap: &TraySnapshot, i18n: &I18n, busy: bool) -> String {
    let proxy = &snap.proxy;
    let mut title = if snap.cfg.proxy.mode == ProxyMode::DirectLocal {
        let state = if proxy.mixed_port_open {
            "tray.listening"
        } else {
            "tray.not_listening"
        };
        format!(
            "AgDeck  ·  {} {}  ·  {}",
            i18n.text("tray.direct"),
            proxy.client.mixed_port,
            i18n.text(state)
        )
    } else {
        let lock = if proxy.client.route_state == RouteState::On {
            "tray.locked"
        } else {
            "tray.unlocked"
        };
        let state = match proxy.exit_state {
            ExitLinkState::PortOccupied => "common.port_occupied",
            ExitLinkState::Unconfigured => "tray.no_exit",
            _ if !proxy.mixed_port_open => "common.offline",
            ExitLinkState::Connected => "common.connected",
            ExitLinkState::Listening => "common.listening",
            ExitLinkState::ProbeFailed => "common.probe_failed",
            ExitLinkState::Disconnected => "common.disconnected",
        };
        format!("AgDeck  ·  {}  ·  {}", i18n.text(lock), i18n.text(state))
    };
    if busy {
        title.push_str("  ·  ");
        title.push_str(i18n.text("common.loading"));
    }
    title
}

fn choices(count: usize, i18n: &I18n, choice: impl Fn(usize) -> MenuRow) -> Vec<MenuRow> {
    let mut rows: Vec<_> = (0..count.min(MAX_MENU_ITEMS)).map(choice).collect();
    if count > MAX_MENU_ITEMS {
        rows.push(MenuRow::Note(i18n.format(
            "tray.more",
            &[("count", &(count - MAX_MENU_ITEMS).to_string())],
        )));
    }
    rows
}

fn account_rows(rows: &mut Vec<MenuRow>, snap: &TraySnapshot, i18n: &I18n, now: i64) {
    let email = snap.active_email.trim();
    let accounts = &snap.accounts.accounts;
    let is_zh = i18n.is_zh();
    if email.is_empty() || email == "-" {
        rows.push(MenuRow::Header(i18n.text("tray.no_account").into()));
    } else {
        let cached = snap.quotas.get(email);
        let mut title = truncate_chars(email, 32);
        if let Some(tier) = cached.and_then(|quota| quota.tier_badge()) {
            title.push_str(&format!("  ·  {tier}"));
        }
        if cached.is_some_and(|quota| !quota.is_abnormal()) {
            title.push_str("  ·  ");
            title.push_str(i18n.text("tray.remaining"));
        }
        rows.push(MenuRow::Header(title));
        if let Some(quota) = cached {
            if let Some(status) = format_quota_status_line(quota, is_zh) {
                rows.push(MenuRow::Note(status));
            }
            if !quota.is_abnormal() {
                let bars = build_quota_rows(quota, is_zh, now);
                if bars.is_empty() {
                    rows.push(MenuRow::Note(i18n.text("tray.no_quota").into()));
                } else {
                    rows.extend(bars.into_iter().map(MenuRow::Quota));
                }
            }
        } else {
            rows.push(MenuRow::Note(i18n.text("tray.no_quota").into()));
        }
    }
    let items = choices(accounts.len(), i18n, |index| {
        let account = &accounts[index];
        let summary = snap
            .quotas
            .get(&account.email)
            .map(|quota| quota.compact_summary(is_zh, now))
            .unwrap_or_else(|| i18n.text("tray.no_quota").into());
        MenuRow::Choice(
            TrayAction::SelectAccount(index),
            format!(
                "#{}  {}  ·  {summary}",
                account.index,
                truncate_chars(&account.email, 28)
            ),
            email.eq_ignore_ascii_case(&account.email),
        )
    });
    rows.push(MenuRow::Submenu(
        Selector::Account,
        i18n.text("tray.switch_account").into(),
        items,
    ));
    rows.push(MenuRow::Action(
        TrayAction::RefreshQuotas,
        i18n.text("tray.refresh_quotas").into(),
    ));
}

fn connection_rows(rows: &mut Vec<MenuRow>, snap: &TraySnapshot, i18n: &I18n) {
    if snap.cfg.proxy.mode == ProxyMode::DirectLocal {
        rows.push(MenuRow::Action(
            TrayAction::ToggleProxyMode,
            i18n.text("tray.switch_to_fail_closed").into(),
        ));
        return;
    }
    let exits = &snap.cfg.exits;
    let mut label = i18n.text("tray.switch_exit").to_owned();
    if let Some(active) = &snap.proxy.active_exit {
        label.push_str(&format!("  ·  {}", truncate_chars(&active.name, 22)));
    }
    let items = choices(exits.len(), i18n, |index| {
        let exit = &exits[index];
        MenuRow::Choice(
            TrayAction::SelectExit(index),
            format!(
                "{}  ·  {}",
                exit.name,
                exit.mode.as_str().to_ascii_uppercase()
            ),
            snap.cfg.proxy.active_exit_id.as_deref() == Some(&exit.id),
        )
    });
    rows.push(MenuRow::Submenu(Selector::Exit, label, items));
    rows.push(if snap.proxy.is_external_ssh_only_occupier() {
        MenuRow::Action(TrayAction::ExitTakeover, i18n.text("tray.takeover").into())
    } else {
        MenuRow::Action(TrayAction::ExitEnable, i18n.text("tray.exit_enable").into())
    });
    rows.push(MenuRow::Action(
        TrayAction::ExitDisable,
        i18n.text("tray.exit_disable").into(),
    ));
    rows.push(MenuRow::Choice(
        TrayAction::ToggleAutoReconnect,
        i18n.text("tray.auto_reconnect").into(),
        snap.cfg.proxy.auto_reconnect_exit,
    ));
    rows.push(MenuRow::Action(
        TrayAction::ToggleProxyMode,
        i18n.text("tray.switch_to_direct").into(),
    ));
}

pub fn build_menu(snap: &TraySnapshot, busy: bool, now: i64) -> Vec<MenuRow> {
    let i18n = load_i18n_for(Some(&snap.cfg));
    let mut rows = vec![MenuRow::Header(status_header(snap, &i18n, busy))];
    rows.extend([
        MenuRow::Action(TrayAction::OpenTui, i18n.text("tray.open_tui").into()),
        MenuRow::Action(TrayAction::LaunchApp, i18n.text("tray.launch_app").into()),
        MenuRow::Action(TrayAction::LaunchIde, i18n.text("tray.launch_ide").into()),
        MenuRow::Separator,
    ]);
    account_rows(&mut rows, snap, &i18n, now);
    rows.push(MenuRow::Separator);
    connection_rows(&mut rows, snap, &i18n);
    rows.push(MenuRow::Separator);
    if let Some(tag) = snap
        .update_info
        .as_ref()
        .filter(|info| info.has_available_update())
        .and_then(|info| info.display_latest_label())
    {
        rows.push(MenuRow::Action(
            TrayAction::UpdateApply,
            i18n.format("tray.update_apply", &[("tag", &tag)]),
        ));
        rows.push(MenuRow::Action(
            TrayAction::UpdateOpen,
            i18n.format("tray.release", &[("tag", &tag)]),
        ));
    }
    rows.push(MenuRow::Action(
        TrayAction::UpdateCheck,
        format!("{}  ·  v{CURRENT_VERSION}", i18n.text("tray.check_updates")),
    ));
    rows.push(MenuRow::Action(
        TrayAction::Quit,
        i18n.text("tray.quit").into(),
    ));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::TrayHealth;
    use app_core::{
        AccountQuotaSnapshot, AppConfig, ExitProfile, KeyModelQuotas, QuotaAccountStatus,
    };
    use proxy_core::{ActiveClientKind, ClientContext, ProxyLiveSnapshot};

    fn snapshot() -> TraySnapshot {
        let mut cfg = AppConfig::default();
        cfg.ui.language = Some("zh-CN".into());
        TraySnapshot {
            cfg,
            accounts: Default::default(),
            quotas: Default::default(),
            proxy: ProxyLiveSnapshot {
                proxy_mode: ProxyMode::FailClosed,
                client: ClientContext {
                    kind: ActiveClientKind::FlClash,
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
                exit_state: ExitLinkState::Unconfigured,
                port_occupiers: vec![],
                mixed_port_open: true,
                route_matches_active_exit: false,
                guard_badge: String::new(),
                direct_ip: None,
            },
            active_email: "-".into(),
            health: TrayHealth::Yellow,
            update_info: None,
        }
    }

    #[test]
    fn direct_mode_keeps_launchers_but_hides_exit_controls() {
        let mut snap = snapshot();
        snap.cfg.ui.language = Some("en-US".into());
        snap.cfg.proxy.mode = ProxyMode::DirectLocal;
        snap.proxy.proxy_mode = ProxyMode::DirectLocal;
        let rows = build_menu(&snap, true, 0);
        assert!(
            matches!(&rows[0], MenuRow::Header(text) if text.contains("7890") && text.contains("RUNNING"))
        );
        let actions: Vec<_> = rows
            .iter()
            .filter_map(|row| match row {
                MenuRow::Action(action, _) => Some(*action),
                _ => None,
            })
            .collect();
        assert_eq!(
            actions,
            [
                TrayAction::OpenTui,
                TrayAction::LaunchApp,
                TrayAction::LaunchIde,
                TrayAction::RefreshQuotas,
                TrayAction::ToggleProxyMode,
                TrayAction::UpdateCheck,
                TrayAction::Quit
            ]
        );
        assert!(
            !rows
                .iter()
                .any(|row| matches!(row, MenuRow::Submenu(Selector::Exit, ..)))
        );
    }

    #[test]
    fn exit_selector_preserves_indices_selection_and_overflow() {
        let mut snap = snapshot();
        snap.cfg.exits = (0..=MAX_MENU_ITEMS)
            .map(|index| ExitProfile::default_ssh(index.to_string(), format!("Exit {index}")))
            .collect();
        snap.cfg.proxy.active_exit_id = Some("2".into());
        snap.proxy.active_exit = snap.cfg.active_exit().cloned();
        let rows = build_menu(&snap, false, 0);
        let items = rows
            .iter()
            .find_map(|row| match row {
                MenuRow::Submenu(Selector::Exit, label, items) if label.contains("Exit 2") => {
                    Some(items)
                }
                _ => None,
            })
            .unwrap();
        for (index, item) in items.iter().take(MAX_MENU_ITEMS).enumerate() {
            assert!(
                matches!(item, MenuRow::Choice(TrayAction::SelectExit(id), _, selected) if *id == index && *selected == (index == 2))
            );
        }
        assert!(
            matches!(&items[MAX_MENU_ITEMS], MenuRow::Note(text) if text.contains("另有 1 项"))
        );
    }

    #[test]
    fn active_quota_is_visible_outside_vault_and_hidden_on_account_error() {
        let mut snap = snapshot();
        snap.active_email = "active@example.com".into();
        let mut quota = AccountQuotaSnapshot {
            email: snap.active_email.clone(),
            subscription_tier: Some("PRO".into()),
            raw_tier: None,
            project_id: None,
            groups: vec![],
            key_models: KeyModelQuotas {
                gemini_pro: Some(62),
                ..Default::default()
            },
            models: vec![],
            status: QuotaAccountStatus::Healthy,
            last_success_ms: None,
            last_attempt_ms: 0,
        };
        snap.quotas.upsert(quota.clone());
        let rows = build_menu(&snap, false, 0);
        assert!(matches!(&rows[0], MenuRow::Header(text) if !text.contains('@')));
        assert!(
            rows.iter()
                .any(|row| matches!(row, MenuRow::Quota(bar) if bar.percentage == 62))
        );
        quota.status = QuotaAccountStatus::Forbidden {
            reason: String::new(),
        };
        snap.quotas.upsert(quota);
        let rows = build_menu(&snap, false, 0);
        assert!(
            rows.iter()
                .any(|row| matches!(row, MenuRow::Note(text) if text.contains("403")))
        );
        assert!(!rows.iter().any(|row| matches!(row, MenuRow::Quota(_))));
    }

    #[test]
    fn available_update_exposes_auto_apply_and_release_page_actions() {
        let mut snap = snapshot();
        snap.update_info = Some(runtime_core::UpdateCheckCache {
            current_version: runtime_core::CURRENT_VERSION.into(),
            latest_version: Some("9.9.9".into()),
            latest_tag: Some("v9.9.9".into()),
            release_name: None,
            release_url: "https://github.com/ZyphrZero/AgDeck/releases/tag/v9.9.9".into(),
            published_at: None,
            body_excerpt: None,
            assets: Vec::new(),
            has_update: true,
            no_release_yet: false,
            checked_at_ts: 1_700_000_000,
            last_error: None,
            via_proxy: None,
        });
        let rows = build_menu(&snap, false, 0);
        assert!(rows.iter().any(|r| matches!(
            r,
            MenuRow::Action(TrayAction::UpdateApply, lbl) if lbl.contains("v9.9.9")
        )));
        assert!(rows.iter().any(|r| matches!(
            r,
            MenuRow::Action(TrayAction::UpdateOpen, lbl) if lbl.contains("v9.9.9")
        )));
    }

    #[test]
    fn auto_reconnect_toggle_appears_only_in_fail_closed_and_menu_omits_patch_notes() {
        let mut snap = snapshot();
        snap.cfg.proxy.auto_reconnect_exit = true;
        let rows_on = build_menu(&snap, false, 0);
        assert!(
            rows_on
                .iter()
                .any(|r| matches!(r, MenuRow::Choice(TrayAction::ToggleAutoReconnect, _, true)))
        );
        assert!(
            !rows_on
                .iter()
                .any(|r| matches!(r, MenuRow::Note(text) if text.contains("解锁登录资格")))
        );

        snap.cfg.proxy.auto_reconnect_exit = false;
        let rows_off = build_menu(&snap, false, 0);
        assert!(rows_off.iter().any(|r| matches!(
            r,
            MenuRow::Choice(TrayAction::ToggleAutoReconnect, _, false)
        )));

        snap.cfg.proxy.mode = ProxyMode::DirectLocal;
        snap.proxy.proxy_mode = ProxyMode::DirectLocal;
        let rows_direct = build_menu(&snap, false, 0);
        assert!(
            !rows_direct
                .iter()
                .any(|r| matches!(r, MenuRow::Choice(TrayAction::ToggleAutoReconnect, ..)))
        );
    }
}
