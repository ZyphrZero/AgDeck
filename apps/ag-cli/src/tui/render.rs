use crate::theme::{THEME_IDS, UiStyle};
use crate::tui::state::{
    AccountsItem, ActionButtonSpec, BannerSeverity, BtnTone, ClickRegion, ExitFormState, ExitsItem,
    HitAction, InputKind, LaunchItem, OAuthFormState, OAuthLoginWaitState, Overlay, PaneFocus,
    Section, SettingsItem, TuiState,
};
use app_core::{
    AccountPublicView, AccountQuotaSnapshot, AccountSortMode, ClientType, ExitMode,
    OAuthClientKind, ProxyMode, QuotaAccountStatus, format_relative_age,
};
use patcher_core::{GateState, TargetKind};
use proxy_core::{ExitLinkState, RouteState};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Padding, Paragraph, Wrap};
use unicode_width::UnicodeWidthStr;

const SPINNER: [&str; 4] = ["|", "/", "-", "\\"];

pub fn draw(frame: &mut Frame<'_>, st: &mut TuiState) {
    st.click_regions.clear();
    st.action_btn_positions.clear();
    st.list_area = None;
    st.log_area = None;
    st.report_area = None;

    let p = st.theme.palette;
    let area = frame.area();
    frame.render_widget(Block::default().style(Style::default().bg(p.canvas)), area);

    let log_h = if st.logs_expanded && area.height >= 10 {
        (area.height / 3)
            .clamp(6, 11)
            .min(area.height.saturating_sub(7))
            .max(4)
    } else if st.logs_expanded {
        area.height.saturating_sub(4).min(4)
    } else {
        0
    };
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(6),
            Constraint::Length(log_h),
            Constraint::Length(1),
        ])
        .split(area);

    render_topbar(frame, root[0], st);
    render_workspace(frame, root[1], st);
    if st.logs_expanded {
        render_logs(frame, root[2], st);
    }
    render_footer(frame, root[3], st);

    // Clone lightweight overlay discriminant/data so we can register overlay hitboxes mutably.
    let overlay = st.overlay.clone();
    match overlay {
        Overlay::None => {}
        Overlay::CommandPalette => render_command_palette(frame, area, st),
        Overlay::ThemeDrawer { .. } => render_theme_drawer(frame, area, st),
        Overlay::SecretCard => render_secret_card(frame, area, st),
        Overlay::PlainCopyView => render_plain_copy(frame, area, st),
        Overlay::Help => render_help_overlay(frame, area, st),
        Overlay::Confirm { detail, .. } => render_confirm_modal(frame, area, st, &detail),
        Overlay::Input {
            kind,
            prompt,
            hint,
            value,
        } => render_input_modal(
            frame,
            area,
            st,
            &prompt,
            &hint,
            &value,
            matches!(kind, InputKind::ImportRefreshToken),
        ),
        Overlay::ExitForm(form) => render_exit_form(frame, area, st, &form),
        Overlay::OAuthForm(form) => render_oauth_form(frame, area, st, &form),
        Overlay::OAuthLoginWait(wait) => render_oauth_login_wait(frame, area, st, &wait),
        Overlay::ReportView {
            title,
            lines,
            scroll,
        } => render_report_view(frame, area, st, &title, &lines, scroll),
    }
}

fn push_hit(st: &mut TuiState, rect: Rect, action: HitAction) {
    if rect.width > 0 && rect.height > 0 {
        st.click_regions.push(ClickRegion { rect, action });
    }
}

pub(crate) fn pad_width(s: &str, target_cols: usize) -> String {
    if target_cols == 0 {
        return String::new();
    }
    let w = UnicodeWidthStr::width(s);
    if w > target_cols {
        let mut out = String::new();
        let mut cur = 0usize;
        for ch in s.chars() {
            let cw = unicode_width::UnicodeWidthChar::width(ch).unwrap_or(0);
            if cur + cw > target_cols.saturating_sub(1) {
                out.push('…');
                break;
            }
            out.push(ch);
            cur += cw;
        }
        let ow = UnicodeWidthStr::width(out.as_str());
        for _ in ow..target_cols {
            out.push(' ');
        }
        out
    } else {
        let mut out = String::with_capacity(s.len() + (target_cols - w));
        out.push_str(s);
        for _ in w..target_cols {
            out.push(' ');
        }
        out
    }
}

fn selected_style(st: &TuiState) -> Style {
    let p = st.theme.palette;
    Style::default()
        .bg(p.selection)
        .fg(p.selection_fg)
        .add_modifier(Modifier::BOLD)
}

fn card_block<'a>(title: impl Into<String>, st: &TuiState, focused: bool) -> Block<'a> {
    let p = st.theme.palette;
    let border_col = if focused { p.border_focus } else { p.border };
    let title_text = st.theme.style.format_title(&title.into());
    Block::default()
        .title(Span::styled(
            title_text,
            Style::default()
                .fg(if focused { p.accent } else { p.text1 })
                .add_modifier(Modifier::BOLD),
        ))
        .borders(st.theme.style.card_borders())
        .border_set(st.theme.style.border_set())
        .border_style(Style::default().fg(border_col))
        .padding(Padding::new(1, 1, 0, 0))
        .style(Style::default().bg(p.surface).fg(p.text1))
}

fn render_topbar(frame: &mut Frame<'_>, area: Rect, st: &TuiState) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let active_port = st
        .live_proxy
        .active_exit
        .as_ref()
        .map(|e| e.local_port)
        .unwrap_or(17891);
    let (exit_txt, exit_col) = match st.live_proxy.exit_state {
        ExitLinkState::Connected => (
            st.live_proxy
                .direct_ip
                .as_deref()
                .map(|ip| format!("{} {ip}", st.i18n.text("common.connected")))
                .unwrap_or_else(|| st.i18n.text("common.connected").to_string()),
            p.success,
        ),
        ExitLinkState::Listening => (st.i18n.text("common.listening").to_string(), p.info),
        ExitLinkState::ProbeFailed => (st.i18n.text("common.probe_failed").to_string(), p.warning),
        ExitLinkState::Disconnected => (st.i18n.text("common.disconnected").to_string(), p.warning),
        ExitLinkState::PortOccupied => {
            if st.live_proxy.is_external_ssh_only_occupier() {
                let txt = if is_zh {
                    format!("外部SSH占用:{active_port}")
                } else {
                    format!("Ext SSH:{active_port}")
                };
                (txt, p.warning)
            } else {
                let txt = if is_zh {
                    format!("端口冲突:{active_port}")
                } else {
                    format!("Port Busy:{active_port}")
                };
                (txt, p.danger)
            }
        }
        ExitLinkState::Unconfigured => (st.i18n.text("common.none").to_string(), p.text3),
    };
    let (route_txt, route_col) = match st.live_proxy.client.route_state {
        RouteState::On if st.live_proxy.mixed_port_open => {
            (st.i18n.text("common.locked"), p.success)
        }
        RouteState::On => (st.i18n.text("common.offline"), p.warning),
        _ => (st.i18n.text("common.unlocked"), p.danger),
    };
    let is_direct = st.config.proxy.mode == ProxyMode::DirectLocal;
    let acc_badge = st.current_account_email().unwrap_or("-");
    let busy_badge = if st.busy {
        let spin = SPINNER[st.spinner_tick % SPINNER.len()];
        format!(" [{spin} {}] ", st.i18n.text("common.loading"),)
    } else {
        String::new()
    };

    let mut top_spans = vec![
        Span::styled(
            format!(" {} ", st.i18n.text("app.name")),
            Style::default()
                .fg(p.on_accent)
                .bg(p.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            busy_badge,
            Style::default().fg(p.warning).add_modifier(Modifier::BOLD),
        ),
    ];
    if let Some(ref upd) = st.update_info
        && upd.has_available_update()
        && let Some(tag) = upd.display_latest_label()
    {
        let pill = if is_zh {
            format!(" [新版本 {tag}]")
        } else {
            format!(" [Update {tag}]")
        };
        top_spans.push(Span::styled(
            pill,
            Style::default().fg(p.warning).add_modifier(Modifier::BOLD),
        ));
    }

    if is_direct {
        let mp = st.live_proxy.client.mixed_port;
        let (port_txt, port_col) = if st.live_proxy.mixed_port_open {
            if let Some(ref ip) = st.live_proxy.direct_ip {
                (format!("127.0.0.1:{mp} ({ip})"), p.success)
            } else {
                (
                    format!("127.0.0.1:{mp} {}", if is_zh { "已监听" } else { "Online" }),
                    p.success,
                )
            }
        } else {
            (
                format!(
                    "127.0.0.1:{mp} {}",
                    if is_zh { "未监听" } else { "Offline" }
                ),
                p.danger,
            )
        };
        top_spans.extend([
            Span::styled(
                if is_zh { " 模式:" } else { " Mode:" },
                Style::default().fg(p.text3),
            ),
            Span::styled(
                if is_zh {
                    "[免TUN本地直连]"
                } else {
                    "[Direct Local]"
                },
                Style::default().fg(p.info).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  {}:", st.i18n.text("status.client")),
                Style::default().fg(p.text3),
            ),
            Span::styled(
                format!("[{port_txt}]"),
                Style::default().fg(port_col).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  {}:", if is_zh { "托盘" } else { "Tray" }),
                Style::default().fg(p.text2),
            ),
        ]);
    } else {
        top_spans.extend([
            Span::styled(
                format!(" {}:", st.i18n.text("status.exit")),
                Style::default().fg(p.text3),
            ),
            Span::styled(
                format!("[{exit_txt}]"),
                Style::default().fg(exit_col).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  {}:", st.i18n.text("status.route")),
                Style::default().fg(p.text3),
            ),
            Span::styled(
                format!("[{route_txt}]"),
                Style::default().fg(route_col).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  {}:", st.i18n.text("status.protect")),
                Style::default().fg(p.text3),
            ),
            Span::styled(
                format!("[{}]", st.guard_pins_human()),
                Style::default().fg(p.accent2),
            ),
            Span::styled(
                format!(
                    "  {}:{}:{}  {}:",
                    st.i18n.text("status.client"),
                    st.live_proxy.client.kind.short_name(),
                    st.live_proxy.client.mixed_port,
                    if is_zh { "托盘" } else { "Tray" },
                ),
                Style::default().fg(p.text2),
            ),
        ]);
    }

    top_spans.extend([
        Span::styled(
            if st.tray_status.running {
                if is_zh { "[开]" } else { "[ON]" }
            } else if is_zh {
                "[未启]"
            } else {
                "[OFF]"
            },
            Style::default().fg(if st.tray_status.running {
                p.success
            } else {
                p.text3
            }),
        ),
        Span::styled(
            format!("  {}:{acc_badge}", st.i18n.text("status.account")),
            Style::default().fg(p.text2),
        ),
    ]);
    let line = Line::from(top_spans);
    frame.render_widget(
        Paragraph::new(line).style(Style::default().bg(p.surface_alt).fg(p.text1)),
        area,
    );
}

fn render_workspace(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState) {
    let sidebar_w = if st.sidebar_collapsed || area.width < 70 {
        0
    } else {
        24
    };
    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(sidebar_w), Constraint::Min(30)])
        .split(area);

    if sidebar_w > 0 {
        render_sidebar(frame, chunks[0], st);
    }
    match st.section {
        Section::Overview => render_overview(frame, chunks[1], st),
        Section::Exits => render_exits(frame, chunks[1], st),
        Section::Accounts => render_accounts(frame, chunks[1], st),
        Section::Patcher => render_patcher(frame, chunks[1], st),
        Section::Launch => render_launch(frame, chunks[1], st),
        Section::Settings => render_settings(frame, chunks[1], st),
    }
}

fn render_sidebar(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState) {
    let p = st.theme.palette;
    let block = Block::default()
        .borders(Borders::RIGHT)
        .border_style(Style::default().fg(p.border))
        .padding(Padding::new(0, 0, 1, 0))
        .style(Style::default().bg(p.sidebar));
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let patch_alerts = st.patch_alert_count();
    let max_y = inner.y + inner.height;
    let compact = inner.height < 14;
    let mut y = inner.y;

    for (i, sec) in Section::ALL.iter().copied().enumerate() {
        if let Some(grp_key) = sec.group_header_key() {
            if i > 0 && !compact && y < max_y {
                y = y.saturating_add(1);
            }
            if y >= max_y {
                break;
            }
            let hdr_color = if sec.is_antigravity_zone() {
                p.accent
            } else {
                p.accent2
            };
            let hdr_line = Line::from(Span::styled(
                format!(" ── {} ──", st.i18n.text(grp_key)),
                Style::default()
                    .fg(hdr_color)
                    .bg(p.sidebar)
                    .add_modifier(Modifier::BOLD),
            ));
            frame.render_widget(
                Paragraph::new(hdr_line).style(Style::default().bg(p.sidebar)),
                Rect::new(inner.x, y, inner.width, 1),
            );
            y = y.saturating_add(1);
        }

        if y >= max_y {
            break;
        }
        let active = sec == st.section;
        let prefix = if active { " ▸ " } else { "   " };
        let badge = if sec == Section::Patcher && patch_alerts > 0 {
            format!(" !{patch_alerts}")
        } else if sec == Section::Settings && st.tray_status.running {
            " ●".into()
        } else {
            String::new()
        };
        let style = if active {
            selected_style(st)
        } else {
            Style::default().fg(p.text2).bg(p.sidebar)
        };
        let key_style = if active {
            selected_style(st)
        } else {
            Style::default().fg(p.text3).bg(p.sidebar)
        };
        let row_rect = Rect::new(inner.x, y, inner.width, 1);
        let line = Line::from(vec![
            Span::styled(prefix, style),
            Span::styled(format!("[{}] ", sec.shortcut_label()), key_style),
            Span::styled(format!("{}{badge}", st.i18n.text(sec.label_key())), style),
        ]);
        frame.render_widget(Paragraph::new(line).style(style), row_rect);
        push_hit(st, row_rect, HitAction::Nav(sec));
        y = y.saturating_add(1);
    }
}

/// Split a sub-page cleanly into Left Grouped List + Right Detail/Action Panel (responsive on small terminals).
fn split_master_detail(area: Rect) -> (Rect, Rect) {
    if area.width >= 82 {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(54), Constraint::Percentage(46)])
            .split(area);
        (cols[0], cols[1])
    } else {
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(54), Constraint::Percentage(46)])
            .split(area);
        (rows[0], rows[1])
    }
}

/// Count how many visual rows `buttons` wrap onto inside `width`, and return a responsive vertical
/// height that uses airy 2-line row spacing when room allows and compact 1-line spacing on short panes.
fn measure_button_grid_height(
    width: u16,
    avail_inner_height: u16,
    buttons: &[ActionButtonSpec],
) -> u16 {
    if width < 6 || buttons.is_empty() {
        return 0;
    }
    let mut rows = 1u16;
    let mut cur_x = 0u16;
    for btn in buttons {
        let text = btn.display_text(false);
        let w = (UnicodeWidthStr::width(text.as_str()) as u16).min(width);
        if cur_x > 0 && cur_x + w > width {
            rows = rows.saturating_add(1);
            cur_x = 0;
        }
        cur_x = cur_x.saturating_add(w + 2);
    }
    let airy_h = rows.saturating_mul(2);
    let max_for_btns = avail_inner_height.saturating_sub(5).max(rows);
    if airy_h <= max_for_btns {
        airy_h
    } else {
        rows.min(avail_inner_height.saturating_sub(2).max(1))
    }
}

/// Render a wrapped grid of action buttons inside `area`, registering mouse hitboxes AND recording
/// per-button `(row_y, center_x)` coordinates for pure-keyboard 2D arrow navigation.
fn render_button_grid(
    frame: &mut Frame<'_>,
    area: Rect,
    st: &mut TuiState,
    buttons: &[ActionButtonSpec],
) {
    if area.width < 6 || area.height == 0 || buttons.is_empty() {
        return;
    }
    let p = st.theme.palette;
    let actions_focused = st.pane_focus == PaneFocus::Actions;
    let sel_btn = st.sel_action_btn.min(buttons.len().saturating_sub(1));

    // Pre-calculate wrapped row count to decide airy (step 2) vs compact (step 1) spacing.
    let mut row_count = 1u16;
    let mut probe_x = 0u16;
    for btn in buttons {
        let w = (UnicodeWidthStr::width(btn.display_text(false).as_str()) as u16).min(area.width);
        if probe_x > 0 && probe_x + w > area.width {
            row_count = row_count.saturating_add(1);
            probe_x = 0;
        }
        probe_x = probe_x.saturating_add(w + 2);
    }
    let row_step = if row_count.saturating_mul(2).saturating_sub(1) <= area.height {
        2u16
    } else {
        1u16
    };

    let mut cur_x = area.x;
    let mut cur_y = area.y;
    let max_x = area.x + area.width;
    let max_y = area.y + area.height;

    for (idx, btn) in buttons.iter().enumerate() {
        let is_focused = actions_focused && idx == sel_btn;
        let text = btn.display_text(is_focused);
        let w = (UnicodeWidthStr::width(text.as_str()) as u16).min(area.width);
        if cur_x > area.x && cur_x + w > max_x {
            cur_x = area.x;
            cur_y = cur_y.saturating_add(row_step);
        }
        if cur_y >= max_y {
            st.action_btn_positions
                .push((max_y.saturating_sub(1), area.x));
            continue;
        }
        let style = if is_focused {
            selected_style(st).add_modifier(Modifier::UNDERLINED)
        } else {
            match btn.accent {
                BtnTone::Primary => Style::default()
                    .bg(p.accent)
                    .fg(p.on_accent)
                    .add_modifier(Modifier::BOLD),
                BtnTone::Warn => Style::default()
                    .bg(p.warning)
                    .fg(p.on_accent)
                    .add_modifier(Modifier::BOLD),
                BtnTone::Danger => Style::default()
                    .bg(p.danger)
                    .fg(p.on_accent)
                    .add_modifier(Modifier::BOLD),
                BtnTone::Normal => Style::default()
                    .bg(p.surface_alt)
                    .fg(p.text1)
                    .add_modifier(Modifier::BOLD),
            }
        };
        let btn_rect = Rect::new(cur_x, cur_y, w, 1);
        frame.render_widget(Paragraph::new(text).style(style), btn_rect);
        push_hit(st, btn_rect, HitAction::RunCommand(btn.cmd_id.clone()));
        st.action_btn_positions.push((cur_y, cur_x + w / 2));
        cur_x = cur_x.saturating_add(w + 2);
    }
}

/// Helper for rendering a scrollable grouped list with headers + exact per-row mouse hitboxes.
enum GroupedRow<'a> {
    Header(String),
    Spacer,
    Item {
        select_idx: usize,
        selected: bool,
        spans: Vec<Span<'a>>,
        row_style: Style,
    },
    StaticNote(String),
}

fn render_grouped_list(
    frame: &mut Frame<'_>,
    area: Rect,
    st: &mut TuiState,
    title: String,
    focused: bool,
    rows: Vec<GroupedRow<'_>>,
) {
    let p = st.theme.palette;
    let block = card_block(title, st, focused);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    st.list_area = Some(inner);

    if inner.height == 0 || inner.width == 0 {
        return;
    }

    // Find visual line index of selected row so scrolling keeps it cleanly inside the viewport.
    let sel_visual_idx = rows
        .iter()
        .position(|r| matches!(r, GroupedRow::Item { selected: true, .. }))
        .unwrap_or(0);
    let visible_h = inner.height as usize;
    let scroll_top = if sel_visual_idx >= visible_h {
        sel_visual_idx + 1 - visible_h
    } else {
        0
    };

    for (vis_offset, row) in rows
        .into_iter()
        .skip(scroll_top)
        .take(visible_h)
        .enumerate()
    {
        let r_rect = Rect::new(inner.x, inner.y + vis_offset as u16, inner.width, 1);
        match row {
            GroupedRow::Spacer => {}
            GroupedRow::Header(hdr) => {
                let line = Line::from(Span::styled(
                    format!("── {hdr} ──"),
                    Style::default().fg(p.accent2).add_modifier(Modifier::BOLD),
                ));
                frame.render_widget(Paragraph::new(line), r_rect);
            }
            GroupedRow::StaticNote(note) => {
                let line = Line::from(Span::styled(note, Style::default().fg(p.text3)));
                frame.render_widget(Paragraph::new(line), r_rect);
            }
            GroupedRow::Item {
                select_idx,
                selected,
                spans,
                row_style,
            } => {
                let style = if selected && focused {
                    selected_style(st)
                } else if selected {
                    Style::default()
                        .bg(p.surface_alt)
                        .fg(p.accent)
                        .add_modifier(Modifier::BOLD)
                } else {
                    row_style
                };
                frame.render_widget(Paragraph::new(Line::from(spans)).style(style), r_rect);
                push_hit(st, r_rect, HitAction::SelectItem(select_idx));
            }
        }
    }
}

fn render_overview(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Percentage(48),
            Constraint::Percentage(52),
        ])
        .split(area);

    // 1. Top Diagnostic Banner with 1-click guided action button
    let diag = st.diagnostic_banner();
    let (sev_icon, sev_col, btn_tone) = match diag.severity {
        BannerSeverity::Ok => ("✓", p.success, BtnTone::Primary),
        BannerSeverity::Info => ("ℹ", p.info, BtnTone::Primary),
        BannerSeverity::Warning => ("⚠", p.warning, BtnTone::Warn),
        BannerSeverity::Danger => ("✖", p.danger, BtnTone::Danger),
    };
    let banner_focused = st.pane_focus == PaneFocus::Actions;
    let banner_block = Block::default()
        .borders(Borders::ALL)
        .border_set(st.theme.style.border_set())
        .border_style(Style::default().fg(if banner_focused {
            p.border_focus
        } else {
            sev_col
        }))
        .padding(Padding::new(1, 1, 0, 0))
        .style(Style::default().bg(p.surface_alt));
    let banner_inner = banner_block.inner(v[0]);
    frame.render_widget(banner_block, v[0]);

    if banner_inner.height > 0 && banner_inner.width > 10 {
        let btn_w = diag
            .action_label
            .as_ref()
            .map(|l| (UnicodeWidthStr::width(l.as_str()) as u16 + 6).min(banner_inner.width / 2))
            .unwrap_or(0);
        let msg_w = banner_inner.width.saturating_sub(btn_w + 1);
        let msg_rect = Rect::new(banner_inner.x, banner_inner.y, msg_w, 1);
        let msg_line = Line::from(vec![
            Span::styled(
                format!("{sev_icon} "),
                Style::default().fg(sev_col).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                diag.message,
                Style::default().fg(p.text1).add_modifier(Modifier::BOLD),
            ),
        ]);
        frame.render_widget(Paragraph::new(msg_line), msg_rect);
        if let (Some(lbl), Some(cmd)) = (diag.action_label, diag.action_cmd)
            && btn_w >= 4
        {
            let b_rect = Rect::new(
                banner_inner.x + banner_inner.width - btn_w,
                banner_inner.y,
                btn_w,
                1,
            );
            let b_style = if banner_focused {
                selected_style(st).add_modifier(Modifier::UNDERLINED)
            } else {
                match btn_tone {
                    BtnTone::Primary => Style::default()
                        .bg(p.accent)
                        .fg(p.on_accent)
                        .add_modifier(Modifier::BOLD),
                    BtnTone::Warn => Style::default()
                        .bg(p.warning)
                        .fg(p.on_accent)
                        .add_modifier(Modifier::BOLD),
                    BtnTone::Danger => Style::default()
                        .bg(p.danger)
                        .fg(p.on_accent)
                        .add_modifier(Modifier::BOLD),
                    BtnTone::Normal => Style::default().bg(p.surface).fg(p.text1),
                }
            };
            let btn_txt = if banner_focused {
                format!("▸[ {lbl} ]◂")
            } else {
                format!(" [ {lbl} ] ")
            };
            frame.render_widget(Paragraph::new(btn_txt).style(b_style), b_rect);
            push_hit(st, b_rect, HitAction::RunCommand(cmd));
            st.action_btn_positions
                .push((b_rect.y, b_rect.x + b_rect.width / 2));
        }
    }

    let top = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(v[1]);
    let bot = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(v[2]);

    // Card 1: Exclusive Exit & Leak-Lock (or Direct Local TUN-Free Proxy)
    let is_direct = st.config.proxy.mode == ProxyMode::DirectLocal;
    let (card1_title, exit_lines) = if is_direct {
        let mp = st.live_proxy.client.mixed_port;
        let port_src = if st.config.proxy.mixed_port.is_some() {
            if is_zh { "手动指定" } else { "custom" }
        } else if is_zh {
            "自动检测"
        } else {
            "auto"
        };
        let status_txt = if st.live_proxy.mixed_port_open {
            if let Some(ref ip) = st.live_proxy.direct_ip {
                format!("{} ({ip})", if is_zh { "监听中" } else { "Listening" })
            } else if is_zh {
                "监听中（免 TUN 可直连）".into()
            } else {
                "Listening (TUN-Free Ready)".into()
            }
        } else if is_zh {
            "未监听（请先启动本地代理软件）".into()
        } else {
            "Not Listening (Start Proxy App)".into()
        };
        let mut lines = vec![
            Line::from(""),
            kv_line(
                if is_zh { "代理模式" } else { "Mode" },
                if is_zh {
                    "免 TUN 本地代理直连（无需 SSH / 无需 TUN）"
                } else {
                    "Direct Local Proxy (TUN-Free, No SSH)"
                },
                p.text3,
                p.info,
                true,
            ),
            kv_line(
                if is_zh { "本地代理" } else { "Endpoint" },
                &format!("http://127.0.0.1:{mp} ({port_src})"),
                p.text3,
                p.text1,
                true,
            ),
            kv_line(
                if is_zh { "端口状态" } else { "Status" },
                &status_txt,
                p.text3,
                if st.live_proxy.mixed_port_open {
                    p.success
                } else {
                    p.danger
                },
                true,
            ),
            kv_line(
                if is_zh { "代理范围" } else { "Scope" },
                if is_zh {
                    "Antigravity APP/IDE/CLI + 切号 + 额度查询"
                } else {
                    "Antigravity APP/IDE/CLI + Switch + Quotas"
                },
                p.text3,
                p.accent2,
                false,
            ),
        ];
        if st.live_proxy.client.route_state == RouteState::On {
            lines.push(kv_line(
                if is_zh { "历史防漏" } else { "Old Rules" },
                if is_zh {
                    "代理软件仍保留旧防漏脚本（可在 [1] 一键卸载）"
                } else {
                    "Previous Fail-Closed script still mounted (removable in [1])"
                },
                p.text3,
                p.warning,
                false,
            ));
        }
        (
            if is_zh {
                "模式 A｜免 TUN 本地代理直连".to_string()
            } else {
                "Mode A | Direct Local Proxy (TUN-Free)".to_string()
            },
            lines,
        )
    } else {
        let exit_name = st
            .live_proxy
            .active_exit
            .as_ref()
            .map(|e| format!("{} ({})", e.name, e.display_endpoint()))
            .unwrap_or_else(|| format!("({})", st.i18n.text("common.none")));
        let conn_line = match st.live_proxy.exit_state {
            ExitLinkState::Connected => (
                st.live_proxy
                    .direct_ip
                    .as_deref()
                    .map(|ip| format!("{} ({ip})", st.i18n.text("common.connected")))
                    .unwrap_or_else(|| st.i18n.text("common.connected").to_string()),
                p.success,
            ),
            ExitLinkState::Listening => (st.i18n.text("common.listening").to_string(), p.info),
            ExitLinkState::PortOccupied => (
                if is_zh {
                    format!("被 {} 占用", st.format_port_occupiers())
                } else {
                    format!("Held by {}", st.format_port_occupiers())
                },
                if st.live_proxy.is_external_ssh_only_occupier() {
                    p.warning
                } else {
                    p.danger
                },
            ),
            ExitLinkState::ProbeFailed => {
                (st.i18n.text("common.probe_failed").to_string(), p.warning)
            }
            ExitLinkState::Disconnected => {
                (st.i18n.text("common.disconnected").to_string(), p.warning)
            }
            ExitLinkState::Unconfigured => (st.i18n.text("common.none").to_string(), p.text3),
        };
        let proxy_run_str = if st.live_proxy.mixed_port_open {
            st.i18n.text("common.running")
        } else {
            st.i18n.text("common.stopped")
        };
        let mut pins_full = st.guard_pins_human();
        if st.config.proxy.pin_shared_saas {
            pins_full.push_str(if is_zh {
                " + 共享遥测"
            } else {
                " + Telemetry"
            });
        }
        (
            if is_zh {
                "模式 B｜专属出口与防漏".to_string()
            } else {
                "Mode B | Fail-Closed Exclusive Exit".to_string()
            },
            vec![
                Line::from(""),
                kv_line(
                    if is_zh { "工作模式" } else { "Mode" },
                    if is_zh {
                        "专属出口防漏（SSH / SOCKS5 · 断连阻断）"
                    } else {
                        "Fail-Closed Exclusive Exit (SSH/SOCKS5)"
                    },
                    p.text3,
                    p.success,
                    true,
                ),
                kv_line(
                    st.i18n.text("label.active_exit"),
                    &exit_name,
                    p.text3,
                    p.text1,
                    true,
                ),
                kv_line(
                    if is_zh { "通道状态" } else { "Tunnel" },
                    &conn_line.0,
                    p.text3,
                    conn_line.1,
                    true,
                ),
                kv_line(
                    st.i18n.text("label.proxy_client"),
                    &format!(
                        "{} :{} ({})",
                        st.live_proxy.client.kind.short_name(),
                        st.live_proxy.client.mixed_port,
                        proxy_run_str
                    ),
                    p.text3,
                    if st.live_proxy.mixed_port_open {
                        p.success
                    } else {
                        p.danger
                    },
                    false,
                ),
                kv_line(
                    st.i18n.text("label.guard_pins"),
                    &pins_full,
                    p.text3,
                    p.accent2,
                    false,
                ),
            ],
        )
    };
    frame.render_widget(
        Paragraph::new(exit_lines)
            .wrap(Wrap { trim: true })
            .block(card_block(card1_title, st, false)),
        top[0],
    );

    // Card 2: Active Account & Vault + Live Quota Summary
    let now_ms = chrono::Utc::now().timestamp_millis();
    let now_ts = now_ms / 1000;
    let bound_label = st
        .current_account_email()
        .and_then(|em| {
            st.accounts
                .accounts
                .iter()
                .find(|a| a.email.eq_ignore_ascii_case(em))
        })
        .and_then(|a| a.bound_exit_id.as_deref())
        .and_then(|id| {
            st.config
                .find_exit(id)
                .map(|e| e.name.as_str())
                .or(Some(id))
        })
        .unwrap_or_else(|| st.i18n.text("common.global_exit"));
    let active_quota = st.active_account_quota();
    let active_email_display = match (
        st.current_account_email(),
        active_quota.and_then(|q| q.tier_badge()),
    ) {
        (Some(em), Some(tier)) => format!("{em} [{tier}]"),
        (Some(em), None) => em.to_string(),
        (None, _) => st.i18n.text("common.empty").to_string(),
    };
    let (pool_ok, pool_low, pool_abn) = st.account_pool_health_counts();
    let total_acc = st.accounts.accounts.len();
    let vault_summary = if is_zh {
        if st.active_account_is_uncaptured() {
            format!("共 {total_acc} 个（当前号未入库）")
        } else if total_acc == 0 {
            "0 个（暂无保存）".into()
        } else {
            format!("共 {total_acc} 个 | {pool_ok} 可用 / {pool_low} 低额 / {pool_abn} 异常")
        }
    } else if st.active_account_is_uncaptured() {
        format!("{total_acc} saved (active uncaptured)")
    } else if total_acc == 0 {
        "0 saved".into()
    } else {
        format!("{total_acc} total | {pool_ok} ok / {pool_low} low / {pool_abn} warn")
    };
    let switch_mode_txt = match (st.config.targets.hot_switch_kill_ls_only, is_zh) {
        (true, true) => "热切",
        (false, true) => "全端同步切换",
        (true, false) => "Hot-Switch",
        (false, false) => "Full Switch",
    };
    let mut acc_lines = vec![
        kv_line(
            if st.accounts.current_account().is_some() {
                "AgDeck"
            } else {
                st.i18n.text("label.keyring")
            },
            &active_email_display,
            p.text3,
            p.success,
            true,
        ),
        kv_line(
            st.i18n.text("label.vault_count"),
            &format!("{vault_summary}  |  {bound_label} ({switch_mode_txt})"),
            p.text3,
            if st.active_account_is_uncaptured() || pool_abn > 0 {
                p.warning
            } else {
                p.text1
            },
            false,
        ),
    ];
    if let Some(q) = active_quota {
        if q.is_abnormal() {
            acc_lines.push(Line::from(""));
            acc_lines.push(kv_line(
                if is_zh { "额度状态" } else { "Quota" },
                &q.compact_summary(is_zh, now_ts),
                p.text3,
                quota_status_color(q, now_ts, p),
                false,
            ));
        } else {
            acc_lines.push(Line::from(""));
            let before_len = acc_lines.len();
            append_dual_window_quota_bars(&mut acc_lines, q, now_ts, is_zh, p);
            if acc_lines.len() == before_len {
                acc_lines.push(kv_line(
                    if is_zh { "当前额度" } else { "Quota" },
                    &q.dual_window_summary(is_zh, now_ts),
                    p.text3,
                    quota_status_color(q, now_ts, p),
                    false,
                ));
            }
        }
    } else {
        acc_lines.push(Line::from(""));
        acc_lines.push(kv_line(
            if is_zh { "当前额度" } else { "Quota" },
            if is_zh {
                "尚未拉取（账号页按 F 刷新）"
            } else {
                "Not fetched (press F in Accounts)"
            },
            p.text3,
            p.text3,
            false,
        ));
    }
    frame.render_widget(
        Paragraph::new(acc_lines)
            .wrap(Wrap { trim: false })
            .block(card_block(st.i18n.text("card.account.title"), st, false)),
        top[1],
    );

    // Card 3: Client Patch Watch (installed first, plain Chinese, optional NOT colored red!)
    let mut patch_lines = vec![Line::from("")];
    let alerts = st.patch_alert_count();
    let summary_span = if alerts > 0 {
        Span::styled(
            st.i18n
                .format("status.patch_alert", &[("count", &alerts.to_string())]),
            Style::default().fg(p.danger).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            st.i18n.text("status.patch_ok"),
            Style::default().fg(p.success),
        )
    };
    patch_lines.push(Line::from(summary_span));
    for real_idx in st.sorted_patch_indices() {
        let item = &st.patch_targets[real_idx];
        let name = pad_width(item.kind.display_name(), 18);
        if item.path.is_none() {
            patch_lines.push(Line::from(vec![
                Span::styled(format!("○ {name}"), Style::default().fg(p.text3)),
                Span::styled(
                    format!(" [{}]", st.i18n.text("common.not_installed")),
                    Style::default().fg(p.text3),
                ),
            ]));
        } else {
            let (e_lbl, e_col) = elig_label_color(item.eligibility_state, st);
            let mut spans = vec![
                Span::styled(format!("● {name}"), Style::default().fg(p.text1)),
                Span::styled(
                    if is_zh { " 资格:" } else { " Elig:" },
                    Style::default().fg(p.text3),
                ),
                Span::styled(
                    e_lbl,
                    Style::default().fg(e_col).add_modifier(Modifier::BOLD),
                ),
            ];
            if item.orchestrator_state != GateState::NotApplicable {
                let (o_lbl, o_col) = orch_label_color(item.orchestrator_state, st);
                spans.push(Span::styled(
                    if is_zh {
                        "  Orchestrator隐藏模型:"
                    } else {
                        "  Orchestrator Hidden:"
                    },
                    Style::default().fg(p.text3),
                ));
                spans.push(Span::styled(o_lbl, Style::default().fg(o_col)));
            }
            patch_lines.push(Line::from(spans));
        }
    }
    frame.render_widget(
        Paragraph::new(patch_lines)
            .wrap(Wrap { trim: true })
            .block(card_block(st.i18n.text("card.patch.title"), st, false)),
        bot[0],
    );

    // Card 4: Contextual Clickable Quick Actions
    let actions = st.overview_quick_actions();
    let mut rows = vec![GroupedRow::Spacer];
    for (i, (_, label)) in actions.into_iter().enumerate() {
        let sel = i == st.sel_overview;
        rows.push(GroupedRow::Item {
            select_idx: i,
            selected: sel,
            spans: vec![Span::raw(format!(
                "{} {label}",
                if sel { "▸" } else { " " }
            ))],
            row_style: Style::default().fg(p.text1),
        });
    }
    render_grouped_list(
        frame,
        bot[1],
        st,
        if st.pane_focus == PaneFocus::List {
            if is_zh {
                format!("{}（→ 选顶部推荐按钮）", st.i18n.text("card.quick.title"))
            } else {
                format!("{} (→ Top Action)", st.i18n.text("card.quick.title"))
            }
        } else {
            st.i18n.text("card.quick.title").to_string()
        },
        st.pane_focus == PaneFocus::List,
        rows,
    );
}

fn kv_line<'a>(label: &str, value: &str, label_col: Color, val_col: Color, bold: bool) -> Line<'a> {
    let mut v_style = Style::default().fg(val_col);
    if bold {
        v_style = v_style.add_modifier(Modifier::BOLD);
    }
    Line::from(vec![
        Span::styled(
            format!("{}  ", pad_width(label, 12)),
            Style::default().fg(label_col),
        ),
        Span::styled(value.to_string(), v_style),
    ])
}

fn elig_label_color(state: GateState, st: &TuiState) -> (String, Color) {
    let p = st.theme.palette;
    match state {
        GateState::Patched => (st.i18n.text("common.elig_patched").to_string(), p.success),
        GateState::Unpatched => (st.i18n.text("common.elig_unpatched").to_string(), p.danger),
        GateState::Partial => (st.i18n.text("common.elig_partial").to_string(), p.danger),
        GateState::NotApplicable => (st.i18n.text("common.not_installed").to_string(), p.text3),
        GateState::Unknown => (st.i18n.text("common.unknown").to_string(), p.warning),
    }
}

/// Optional Orchestrator hidden-model unlock is NEVER colored red when unpatched so it doesn't contradict healthy status!
fn orch_label_color(state: GateState, st: &TuiState) -> (String, Color) {
    let p = st.theme.palette;
    match state {
        GateState::Patched => (st.i18n.text("common.orch_patched").to_string(), p.success),
        GateState::Unpatched | GateState::Partial => {
            (st.i18n.text("common.orch_unpatched").to_string(), p.info)
        }
        GateState::NotApplicable => ("-".to_string(), p.text3),
        GateState::Unknown => (st.i18n.text("common.unknown").to_string(), p.text3),
    }
}

fn render_exits(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let (left, right) = split_master_detail(area);

    let items = st.exits_items();
    let is_direct = st.config.proxy.mode == ProxyMode::DirectLocal;
    let mp = st.live_proxy.client.mixed_port;
    let mut rows = vec![GroupedRow::Header(
        if is_zh {
            "代理工作模式（二选一 · 点击或回车切换）"
        } else {
            "Proxy Working Mode (Pick One · Click/Enter)"
        }
        .into(),
    )];

    let mut added_exits_hdr = false;
    let mut added_pins_hdr = false;
    let mut added_proxy_hdr = false;
    for (idx, item) in items.iter().enumerate() {
        let sel = idx == st.sel_exit;
        let ptr = if sel { "▸" } else { " " };
        match item {
            ExitsItem::ModeDirectLocal => {
                let radio = if is_direct { "●" } else { "○" };
                let radio_col = if is_direct { p.info } else { p.text3 };
                let (pill, pill_col) = if is_direct {
                    (
                        if is_zh {
                            format!("[当前生效 :{mp}]")
                        } else {
                            format!("[Active :{mp}]")
                        },
                        p.info,
                    )
                } else {
                    (
                        if is_zh {
                            format!("[:{mp} · 免SSH]")
                        } else {
                            format!("[:{mp} · No SSH]")
                        },
                        p.text3,
                    )
                };
                let label = if is_zh {
                    "模式 A · 免TUN本地直连"
                } else {
                    "Mode A · Direct Local"
                };
                rows.push(GroupedRow::Item {
                    select_idx: idx,
                    selected: sel,
                    spans: vec![
                        Span::raw(format!("{ptr} ")),
                        Span::styled(
                            format!("{radio} "),
                            Style::default().fg(radio_col).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!("{} ", pad_width(label, 24)),
                            if is_direct {
                                Style::default().fg(p.text1).add_modifier(Modifier::BOLD)
                            } else {
                                Style::default().fg(p.text2)
                            },
                        ),
                        Span::styled(
                            pill,
                            if is_direct {
                                Style::default().fg(pill_col).add_modifier(Modifier::BOLD)
                            } else {
                                Style::default().fg(pill_col)
                            },
                        ),
                    ],
                    row_style: Style::default().fg(p.text1),
                });
            }
            ExitsItem::ModeFailClosed => {
                let is_fc = !is_direct;
                let radio = if is_fc { "●" } else { "○" };
                let radio_col = if is_fc { p.success } else { p.text3 };
                let (pill, pill_col) = if is_fc {
                    (if is_zh { "[当前生效]" } else { "[Active]" }, p.success)
                } else {
                    ("[SSH / SOCKS5]", p.text3)
                };
                let label = if is_zh {
                    "模式 B · 专属出口防漏"
                } else {
                    "Mode B · Fail-Closed"
                };
                rows.push(GroupedRow::Item {
                    select_idx: idx,
                    selected: sel,
                    spans: vec![
                        Span::raw(format!("{ptr} ")),
                        Span::styled(
                            format!("{radio} "),
                            Style::default().fg(radio_col).add_modifier(Modifier::BOLD),
                        ),
                        Span::styled(
                            format!("{} ", pad_width(label, 24)),
                            if is_fc {
                                Style::default().fg(p.text1).add_modifier(Modifier::BOLD)
                            } else {
                                Style::default().fg(p.text2)
                            },
                        ),
                        Span::styled(
                            pill,
                            if is_fc {
                                Style::default().fg(pill_col).add_modifier(Modifier::BOLD)
                            } else {
                                Style::default().fg(pill_col)
                            },
                        ),
                    ],
                    row_style: Style::default().fg(p.text1),
                });
                if is_direct {
                    rows.push(GroupedRow::StaticNote(if is_zh {
                        format!("  直走本机 127.0.0.1:{mp}，无需 VPS / 无需改 Clash 脚本")
                    } else {
                        format!("  Routes via 127.0.0.1:{mp} — no SSH VPS or Clash rules needed")
                    }));
                } else {
                    rows.push(GroupedRow::StaticNote(
                        if is_zh {
                            "  锁死 AI 流量到自建 SSH/SOCKS5，断连阻断不回落机场"
                        } else {
                            "  Pins AI traffic strictly to your SSH/SOCKS5 exit (fail-closed)"
                        }
                        .into(),
                    ));
                    rows.push(GroupedRow::Spacer);
                    rows.push(GroupedRow::Header(
                        if is_zh {
                            "专属出口配置（单击选中 / 双击或回车激活）"
                        } else {
                            "Exclusive Exit Profiles"
                        }
                        .into(),
                    ));
                    added_exits_hdr = true;
                    if st.config.exits.is_empty() {
                        rows.push(GroupedRow::StaticNote(
                            if is_zh {
                                "  尚未配置出口（按 N 新增 SSH / M 新增 SOCKS5）"
                            } else {
                                "  No exits yet (press N to add SSH, M for SOCKS5)"
                            }
                            .into(),
                        ));
                    }
                }
            }
            ExitsItem::ExitProfile(i) => {
                if !added_exits_hdr {
                    rows.push(GroupedRow::Spacer);
                    rows.push(GroupedRow::Header(
                        if is_zh {
                            "专属出口配置（单击选中 / 双击或回车激活）"
                        } else {
                            "Exclusive Exit Profiles"
                        }
                        .into(),
                    ));
                    added_exits_hdr = true;
                }
                let e = &st.config.exits[*i];
                let active = st
                    .config
                    .proxy
                    .active_exit_id
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(&e.id));
                let badge = if active {
                    if is_zh { "● 当前 " } else { "● ACT  " }
                } else {
                    "○      "
                };
                let style = if active {
                    Style::default().fg(p.success)
                } else {
                    Style::default().fg(p.text1)
                };
                rows.push(GroupedRow::Item {
                    select_idx: idx,
                    selected: sel,
                    spans: vec![Span::raw(format!(
                        "{ptr} {badge}{} [{}] {}",
                        pad_width(&e.name, 16),
                        e.mode.as_str().to_ascii_uppercase(),
                        e.display_endpoint()
                    ))],
                    row_style: style,
                });
            }
            ExitsItem::AutoReconnectToggle => {
                rows.push(GroupedRow::Spacer);
                rows.push(GroupedRow::Header(
                    if is_zh {
                        "通道守护设置（点击或回车切换）"
                    } else {
                        "Tunnel Watchdog (Click/Enter)"
                    }
                    .into(),
                ));
                let enabled = st.config.proxy.auto_reconnect_exit;
                let pill = if enabled {
                    format!("[{}]", st.i18n.text("common.enabled"))
                } else {
                    format!("[{}]", st.i18n.text("common.disabled"))
                };
                let col = if enabled { p.success } else { p.text3 };
                rows.push(GroupedRow::Item {
                    select_idx: idx,
                    selected: sel,
                    spans: vec![
                        Span::raw(format!(
                            "{ptr} {}  ",
                            pad_width(st.i18n.text("action.exit.auto_reconnect"), 28)
                        )),
                        Span::styled(pill, Style::default().fg(col)),
                    ],
                    row_style: Style::default().fg(p.text1),
                });
            }
            ExitsItem::PinGoogle
            | ExitsItem::PinClaude
            | ExitsItem::PinChatGpt
            | ExitsItem::PinSaas => {
                if !added_pins_hdr {
                    rows.push(GroupedRow::Spacer);
                    rows.push(GroupedRow::Header(
                        if is_zh {
                            "AI 流量防漏锁定（点击或回车切换）"
                        } else {
                            "AI Leak-Lock Pins (Click/Enter)"
                        }
                        .into(),
                    ));
                    added_pins_hdr = true;
                }
                let (key, enabled) = match item {
                    ExitsItem::PinGoogle => ("action.exit.pin_google", st.config.proxy.pin_google),
                    ExitsItem::PinClaude => ("action.exit.pin_claude", st.config.proxy.pin_claude),
                    ExitsItem::PinChatGpt => {
                        ("action.exit.pin_chatgpt", st.config.proxy.pin_chatgpt)
                    }
                    _ => ("action.exit.pin_saas", st.config.proxy.pin_shared_saas),
                };
                let pill = if enabled {
                    format!("[{}]", st.i18n.text("common.enabled"))
                } else {
                    format!("[{}]", st.i18n.text("common.disabled"))
                };
                let col = if enabled { p.success } else { p.text3 };
                rows.push(GroupedRow::Item {
                    select_idx: idx,
                    selected: sel,
                    spans: vec![
                        Span::raw(format!("{ptr} {}  ", pad_width(st.i18n.text(key), 28))),
                        Span::styled(pill, Style::default().fg(col)),
                    ],
                    row_style: Style::default().fg(p.text1),
                });
            }
            ExitsItem::ClientTypeCycle | ExitsItem::MixedPortConfig => {
                if !added_proxy_hdr {
                    rows.push(GroupedRow::Spacer);
                    rows.push(GroupedRow::Header(
                        if is_zh {
                            "本地代理软件与端口"
                        } else {
                            "Local Proxy Client & Port"
                        }
                        .into(),
                    ));
                    added_proxy_hdr = true;
                }
                if matches!(item, ExitsItem::ClientTypeCycle) {
                    let ct_txt = match st.config.proxy.client_type {
                        ClientType::Auto => {
                            if is_zh {
                                "自动检测"
                            } else {
                                "Auto"
                            }
                        }
                        ClientType::Flclash => "FlClash",
                        ClientType::ClashVerge => "Clash Verge Rev",
                    };
                    rows.push(GroupedRow::Item {
                        select_idx: idx,
                        selected: sel,
                        spans: vec![
                            Span::raw(format!(
                                "{ptr} {}  ",
                                pad_width(
                                    if is_zh {
                                        "代理软件偏好"
                                    } else {
                                        "Proxy Client"
                                    },
                                    28
                                )
                            )),
                            Span::styled(format!("[{ct_txt}]"), Style::default().fg(p.accent2)),
                        ],
                        row_style: Style::default().fg(p.text1),
                    });
                } else {
                    let port_txt = match st.config.proxy.mixed_port {
                        Some(mp) => format!("{mp} ({})", if is_zh { "手动指定" } else { "custom" }),
                        None => format!(
                            "{} ({})",
                            st.live_proxy.client.mixed_port,
                            if is_zh { "自动检测" } else { "auto" }
                        ),
                    };
                    rows.push(GroupedRow::Item {
                        select_idx: idx,
                        selected: sel,
                        spans: vec![
                            Span::raw(format!(
                                "{ptr} {}  ",
                                pad_width(
                                    if is_zh {
                                        "本地混合端口"
                                    } else {
                                        "Local Mixed Port"
                                    },
                                    28
                                )
                            )),
                            Span::styled(format!("[{port_txt}]"), Style::default().fg(p.accent2)),
                        ],
                        row_style: Style::default().fg(p.text1),
                    });
                }
            }
        }
    }

    let list_focused = st.pane_focus == PaneFocus::List;
    let actions_focused = st.pane_focus == PaneFocus::Actions;
    render_grouped_list(
        frame,
        left,
        st,
        st.i18n.text("nav.exits").to_string(),
        list_focused,
        rows,
    );

    // Right Detail & Action Panel (accessible via mouse OR keyboard `→` + arrows + Enter)
    let right_title = if actions_focused {
        if is_zh {
            "通道操作 [方向键选择 | Enter 执行 | Esc/← 返回]"
        } else {
            "Exit Actions [Arrows | Enter | Esc/←]"
        }
    } else if is_zh {
        "当前项说明与通道操作（按 → 选按钮）"
    } else {
        "Details & Exit Actions (→ Actions)"
    };
    let block = card_block(right_title, st, actions_focused);
    let inner = block.inner(right);
    frame.render_widget(block, right);

    let btns = st.current_action_buttons();
    let btn_h = measure_button_grid_height(inner.width, inner.height, &btns);
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(btn_h)])
        .split(inner);

    let detail_lines = build_exit_detail_lines(st, items.get(st.sel_exit));
    frame.render_widget(
        Paragraph::new(detail_lines).wrap(Wrap { trim: false }),
        sections[0],
    );
    render_button_grid(frame, sections[1], st, &btns);
}

fn build_proxy_mode_detail_lines<'a>(st: &TuiState, focused: ProxyMode) -> Vec<Line<'a>> {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let active = st.config.proxy.mode;
    let mp = st.live_proxy.client.mixed_port;
    let port_ok = st.live_proxy.mixed_port_open;
    let rules_locked = st.live_proxy.client.route_state == RouteState::On;

    let status_span = |is_cur: bool| {
        if is_cur {
            Span::styled(
                if is_zh {
                    " [● 当前生效]"
                } else {
                    " [● Active]"
                },
                Style::default().fg(p.success).add_modifier(Modifier::BOLD),
            )
        } else {
            Span::styled(
                if is_zh {
                    " [○ 未启用 · 回车切换]"
                } else {
                    " [○ Inactive · Enter]"
                },
                Style::default().fg(p.warning),
            )
        }
    };

    let mut lines = Vec::new();
    let focused_is_direct = focused == ProxyMode::DirectLocal;

    // Highlight focused mode first with full structured breakdown
    if focused_is_direct {
        lines.push(Line::from(vec![
            Span::styled(
                if is_zh {
                    "模式 A｜免 TUN 本地代理直连"
                } else {
                    "Mode A | Direct Local Proxy (TUN-Free)"
                },
                Style::default().fg(p.info).add_modifier(Modifier::BOLD),
            ),
            status_span(active == ProxyMode::DirectLocal),
        ]));
        lines.push(Line::from(""));
        if is_zh {
            lines.push(kv_line(
                "适用场景",
                "已有 Clash / FlClash / Verge / v2rayN 等本地代理，无需自建 VPS",
                p.text3,
                p.text1,
                false,
            ));
            lines.push(kv_line(
                "工作方式",
                &format!("直走 http://127.0.0.1:{mp} 启动 Antigravity、切号与查额度"),
                p.text3,
                p.text1,
                false,
            ));
            lines.push(kv_line(
                "主要优点",
                "无需开系统 TUN、不改代理脚本，即开即用（类似 agy-powertools）",
                p.text3,
                p.accent2,
                false,
            ));
        } else {
            lines.push(kv_line(
                "Best For",
                "Users with Clash / FlClash / Verge / v2rayN and no SSH VPS",
                p.text3,
                p.text1,
                false,
            ));
            lines.push(kv_line(
                "How It Works",
                &format!("Routes Antigravity, OAuth & quotas directly via http://127.0.0.1:{mp}"),
                p.text3,
                p.text1,
                false,
            ));
            lines.push(kv_line(
                "Benefits",
                "No system TUN, no Clash script injection — ready immediately",
                p.text3,
                p.accent2,
                false,
            ));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled(
                if is_zh {
                    "对比｜模式 B（专属出口防漏）"
                } else {
                    "Compare | Mode B (Fail-Closed Exit)"
                },
                Style::default().fg(p.text2).add_modifier(Modifier::BOLD),
            ),
            if active == ProxyMode::FailClosed {
                Span::styled(
                    if is_zh {
                        " [● 当前生效]"
                    } else {
                        " [● Active]"
                    },
                    Style::default().fg(p.success),
                )
            } else {
                Span::styled("", Style::default())
            },
        ]));
        lines.push(Line::from(Span::styled(
            if is_zh {
                "  将 Google / Claude / GPT 锁死到自建 SSH VPS 或独享 SOCKS5，断连即阻断。"
            } else {
                "  Pins Google / Claude / GPT strictly to your SSH VPS or SOCKS5; blocks on disconnect."
            },
            Style::default().fg(p.text3),
        )));
    } else {
        lines.push(Line::from(vec![
            Span::styled(
                if is_zh {
                    "模式 B｜专属出口防漏隔离"
                } else {
                    "Mode B | Fail-Closed Exclusive Exit"
                },
                Style::default().fg(p.success).add_modifier(Modifier::BOLD),
            ),
            status_span(active == ProxyMode::FailClosed),
        ]));
        lines.push(Line::from(""));
        if is_zh {
            lines.push(kv_line(
                "适用场景",
                "拥有干净独立 SSH VPS 或住宅 SOCKS5，需要严格防风控隔离",
                p.text3,
                p.text1,
                false,
            ));
            lines.push(kv_line(
                "工作方式",
                "在 FlClash / Clash Verge 注入防漏脚本，将指定 AI 域名锁死到专属出口",
                p.text3,
                p.text1,
                false,
            ));
            lines.push(kv_line(
                "主要优点",
                "断连宁可阻断也不回落机场；支持按账号绑定独立出口与密码自动免密",
                p.text3,
                p.accent2,
                false,
            ));
        } else {
            lines.push(kv_line(
                "Best For",
                "Dedicated clean SSH VPS or SOCKS5 exits for strict anti-risk isolation",
                p.text3,
                p.text1,
                false,
            ));
            lines.push(kv_line(
                "How It Works",
                "Injects Fail-Closed rules into FlClash / Clash Verge to pin AI domains",
                p.text3,
                p.text1,
                false,
            ));
            lines.push(kv_line(
                "Benefits",
                "Blocks rather than leaking on disconnect; supports per-account bound exits",
                p.text3,
                p.accent2,
                false,
            ));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled(
                if is_zh {
                    "对比｜模式 A（免 TUN 本地代理直连）"
                } else {
                    "Compare | Mode A (Direct Local Proxy)"
                },
                Style::default().fg(p.text2).add_modifier(Modifier::BOLD),
            ),
            if active == ProxyMode::DirectLocal {
                Span::styled(
                    if is_zh {
                        " [● 当前生效]"
                    } else {
                        " [● Active]"
                    },
                    Style::default().fg(p.info),
                )
            } else {
                Span::styled("", Style::default())
            },
        ]));
        lines.push(Line::from(Span::styled(
            if is_zh {
                format!(
                    "  无需 SSH VPS、不改 Clash 脚本，直接通过 127.0.0.1:{mp} 免 TUN 启动与切号。"
                )
            } else {
                format!(
                    "  No SSH VPS or Clash script changes — routes directly via 127.0.0.1:{mp}."
                )
            },
            Style::default().fg(p.text3),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            if is_zh {
                "实时状态  "
            } else {
                "Live      "
            },
            Style::default().fg(p.text3),
        ),
        Span::styled(
            format!(
                "127.0.0.1:{mp} ({})",
                if port_ok {
                    st.i18n.text("common.running")
                } else {
                    st.i18n.text("common.stopped")
                }
            ),
            Style::default().fg(if port_ok { p.success } else { p.danger }),
        ),
        Span::styled("  |  ", Style::default().fg(p.text3)),
        Span::styled(
            if is_zh {
                format!("防漏脚本: {}", if rules_locked { "已锁" } else { "未锁" })
            } else {
                format!(
                    "Fail-Closed Script: {}",
                    if rules_locked { "Mounted" } else { "Off" }
                )
            },
            Style::default().fg(if rules_locked { p.warning } else { p.text3 }),
        ),
    ]));
    lines
}

fn build_exit_detail_lines<'a>(st: &TuiState, selected: Option<&ExitsItem>) -> Vec<Line<'a>> {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    match selected {
        Some(ExitsItem::ModeDirectLocal) => {
            build_proxy_mode_detail_lines(st, ProxyMode::DirectLocal)
        }
        Some(ExitsItem::ModeFailClosed) => build_proxy_mode_detail_lines(st, ProxyMode::FailClosed),
        Some(ExitsItem::ExitProfile(i)) => {
            if let Some(e) = st.config.exits.get(*i) {
                let mut lines = vec![
                    Line::from(Span::styled(
                        format!("{} ({})", e.name, e.mode.as_str().to_ascii_uppercase()),
                        Style::default().fg(p.accent).add_modifier(Modifier::BOLD),
                    )),
                    Line::from(""),
                    Line::from(format!(
                        "{}: {}:{}",
                        if is_zh { "目标服务器" } else { "Server" },
                        e.host,
                        e.port
                    )),
                ];
                if e.mode == ExitMode::Ssh {
                    lines.push(Line::from(format!(
                        "{}: {}   {}: 127.0.0.1:{}",
                        if is_zh { "SSH 用户" } else { "SSH User" },
                        e.user,
                        if is_zh {
                            "本地转发端口"
                        } else {
                            "Local Port"
                        },
                        e.local_port
                    )));
                    lines.push(Line::from(format!(
                        "{}: {}",
                        if is_zh { "SSH 认证" } else { "SSH Auth" },
                        if e.has_secret {
                            if is_zh {
                                "已加密保存密码（开启出口时自动配置免密公钥 / 直连）"
                            } else {
                                "DPAPI password saved (auto key-push + ASKPASS fallback)"
                            }
                        } else if is_zh {
                            "仅 Ed25519 密钥免密（编辑可填写 SSH 密码以全自动配置）"
                        } else {
                            "Ed25519 key only (edit to add SSH password for auto-setup)"
                        }
                    )));
                } else {
                    lines.push(Line::from(format!(
                        "{}: {}   {}: {}",
                        if is_zh { "认证用户" } else { "User" },
                        if e.user.is_empty() { "-" } else { &e.user },
                        if is_zh { "保存密码" } else { "Password" },
                        if e.has_secret {
                            if is_zh {
                                "已加密保存"
                            } else {
                                "Encrypted"
                            }
                        } else if is_zh {
                            "无"
                        } else {
                            "None"
                        }
                    )));
                }
                if st.live_proxy.exit_state == ExitLinkState::PortOccupied {
                    lines.push(Line::from(""));
                    lines.push(Line::from(Span::styled(
                        if is_zh {
                            format!("⚠ 当前本地端口被 {} 占用。", st.format_port_occupiers())
                        } else {
                            format!("⚠ Local port occupied by {}.", st.format_port_occupiers())
                        },
                        Style::default().fg(p.warning).add_modifier(Modifier::BOLD),
                    )));
                }
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    if is_zh {
                        "提示：按 → 可直接用方向键选中下方全部按钮并回车执行，也可直接按按钮前括号里的快捷键或鼠标点击。"
                    } else {
                        "Tip: Press → to select any button below with arrow keys + Enter, use [Key] shortcuts, or click."
                    },
                    Style::default().fg(p.text3),
                )));
                return lines;
            }
            vec![]
        }
        Some(ExitsItem::AutoReconnectToggle) => plain_help_lines(
            p,
            st.i18n.text("action.exit.auto_reconnect"),
            if is_zh {
                "开启后，当已开启的专属出口（如 SSH 隧道）因网络波动、休眠唤醒或超时意外断开时，后台会在保持防漏锁死的前提下自动静默重连（5s~60s 指数退避）。手动点击「断开出口」或「全部恢复」后不会自动重连。"
            } else {
                "Silently reconnects an active exclusive exit (e.g. SSH tunnel) with 5s–60s exponential backoff when dropped unexpectedly, while keeping Fail-Closed rules locked. Paused after manual Disconnect or Restore All."
            },
            "config.proxy.auto_reconnect_exit  |  CLI: agdeck config set --auto-reconnect-exit true|false",
        ),
        Some(ExitsItem::PinGoogle) => plain_help_lines(
            p,
            st.i18n.text("action.exit.pin_google"),
            if is_zh {
                "将 Antigravity、Gemini、Google OAuth 等核心域名强制锁死到你的专属出口，断连宁可阻断也不偷走普通机场节点。"
            } else {
                "Force-pins Antigravity, Gemini, and Google OAuth traffic to your exclusive exit."
            },
            "antigravity.google / generativelanguage.googleapis.com / oauth2.googleapis.com",
        ),
        Some(ExitsItem::PinClaude) => plain_help_lines(
            p,
            st.i18n.text("action.exit.pin_claude"),
            if is_zh {
                "将 Claude 网页与 API 流量锁死到专属干净出口，避免混用公共节点触发风控。"
            } else {
                "Force-pins Claude web & API domains strictly to your exclusive exit."
            },
            "claude.ai / anthropic.com",
        ),
        Some(ExitsItem::PinChatGpt) => plain_help_lines(
            p,
            st.i18n.text("action.exit.pin_chatgpt"),
            if is_zh {
                "将 ChatGPT / OpenAI 相关域名强制锁死到专属出口。"
            } else {
                "Force-pins ChatGPT & OpenAI traffic strictly to your exclusive exit."
            },
            "chatgpt.com / openai.com / oaistatic.com",
        ),
        Some(ExitsItem::PinSaas) => plain_help_lines(
            p,
            st.i18n.text("action.exit.pin_saas"),
            if is_zh {
                "默认关闭（避免消耗专属通道流量）。开启后会把伴随 AI 客户端产生的第三方共享遥测（Sentry / Datadog / Intercom 等）一并锁到专属出口。"
            } else {
                "Disabled by default to save tunnel traffic. Enable to pin companion 3rd-party SaaS telemetry domains to your exclusive exit."
            },
            "sentry.io / datadoghq.com / intercom.io",
        ),
        Some(ExitsItem::ClientTypeCycle) => plain_help_lines(
            p,
            st.i18n.text("action.exit.client_type"),
            if is_zh {
                "当电脑同时装了 FlClash 和 Clash Verge Rev 时，可点此固定使用其中某一个，避免自动检测误切。"
            } else {
                "Pin either FlClash or Clash Verge Rev when both are installed on this PC."
            },
            &format!(
                "Active: {} ({})",
                st.live_proxy.client.kind.display_name(),
                st.live_proxy.client.live_config_path.display()
            ),
        ),
        Some(ExitsItem::MixedPortConfig) => plain_help_lines(
            p,
            st.i18n.text("action.exit.mixed_port"),
            if is_zh {
                "默认会自动从 FlClash / Clash Verge 读取本地混合代理端口（常见 7890 / 7897）；若你改过端口可在此手动覆盖。"
            } else {
                "Auto-detected from your proxy client by default; override here if you use a custom mixed port."
            },
            &format!("http://127.0.0.1:{}", st.live_proxy.client.mixed_port),
        ),
        None => vec![],
    }
}

fn quota_pct_color(pct: i32, p: crate::theme::Palette) -> Color {
    if pct >= 50 {
        p.success
    } else if pct >= 15 {
        p.warning
    } else {
        p.danger
    }
}

fn quota_status_color(snap: &AccountQuotaSnapshot, now_ts: i64, p: crate::theme::Palette) -> Color {
    match &snap.status {
        QuotaAccountStatus::Banned { .. }
        | QuotaAccountStatus::Forbidden { .. }
        | QuotaAccountStatus::TokenInvalid { .. } => p.danger,
        QuotaAccountStatus::ValidationBlocked { .. }
        | QuotaAccountStatus::TransientError { .. } => p.warning,
        QuotaAccountStatus::SkippedInactiveExit { .. } => p.text3,
        QuotaAccountStatus::Healthy => match snap.min_effective_pct(now_ts) {
            Some(pct) => quota_pct_color(pct, p),
            None => p.text2,
        },
    }
}

fn format_quota_bar(pct: i32, width: usize) -> String {
    let clamped = pct.clamp(0, 100) as usize;
    let filled = (clamped * width + 50) / 100;
    let empty = width.saturating_sub(filled);
    format!("[{}{}]", "█".repeat(filled), "░".repeat(empty))
}

fn append_dual_window_quota_bars(
    lines: &mut Vec<Line<'_>>,
    q: &AccountQuotaSnapshot,
    now_ts: i64,
    is_zh: bool,
    p: crate::theme::Palette,
) {
    let pools = q.pool_window_summaries(now_ts, is_zh);
    if pools.is_empty() && !q.is_abnormal() {
        lines.push(Line::from(q.compact_summary(is_zh, now_ts)));
    }
    for pool in &pools {
        lines.push(Line::from(Span::styled(
            format!("▸ {}", pool.pool_name),
            Style::default().fg(p.accent2).add_modifier(Modifier::BOLD),
        )));
        if let Some(pct) = pool.pct_5h {
            let rst = pool
                .reset_5h
                .as_deref()
                .map(|r| {
                    if is_zh {
                        format!("  {r}后重置")
                    } else {
                        format!("  resets in {r}")
                    }
                })
                .unwrap_or_default();
            let win_lbl = if is_zh {
                pad_width("  5小时剩余额度", 17)
            } else {
                pad_width("  5-Hour Remaining", 20)
            };
            lines.push(Line::from(vec![
                Span::styled(win_lbl, Style::default().fg(p.text2)),
                Span::styled(
                    format_quota_bar(pct, 12),
                    Style::default().fg(quota_pct_color(pct, p)),
                ),
                Span::styled(format!(" {:>3}%{rst}", pct), Style::default().fg(p.text1)),
            ]));
        }
        if let Some(pct) = pool.pct_weekly {
            let rst = pool
                .reset_weekly
                .as_deref()
                .map(|r| {
                    if is_zh {
                        format!("  {r}后重置")
                    } else {
                        format!("  resets in {r}")
                    }
                })
                .unwrap_or_default();
            let tripped = if pool.weekly_tripped {
                if is_zh {
                    " [周熔断]"
                } else {
                    " [WEEKLY CAP]"
                }
            } else {
                ""
            };
            let win_lbl = if is_zh {
                pad_width("  周剩余额度", 17)
            } else {
                pad_width("  Weekly Remaining", 20)
            };
            let bar_col = if pool.weekly_tripped {
                p.danger
            } else {
                quota_pct_color(pct, p)
            };
            lines.push(Line::from(vec![
                Span::styled(win_lbl, Style::default().fg(p.text2)),
                Span::styled(format_quota_bar(pct, 12), Style::default().fg(bar_col)),
                Span::styled(
                    format!(" {:>3}%{rst}{tripped}", pct),
                    Style::default().fg(if tripped.is_empty() {
                        p.text1
                    } else {
                        p.danger
                    }),
                ),
            ]));
        }
    }
}

fn render_accounts(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let now_ms = chrono::Utc::now().timestamp_millis();
    let now_ts = now_ms / 1000;
    let (left, right) = split_master_detail(area);

    let sort_tag = match (st.config.quota.account_sort, is_zh) {
        (AccountSortMode::Index, true) => "序号",
        (AccountSortMode::Quota, true) => "额度优先",
        (AccountSortMode::Tier, true) => "等级优先",
        (AccountSortMode::Index, false) => "Index",
        (AccountSortMode::Quota, false) => "Quota",
        (AccountSortMode::Tier, false) => "Tier",
    };

    let items = st.accounts_items();
    let mut rows = vec![GroupedRow::Header(if is_zh {
        format!("本地加密账号库（排序: {sort_tag} | 回车切号 | f/F 刷额度）")
    } else {
        format!("Saved Account Vault (Sort: {sort_tag} | Enter Switch | f/F Quota)")
    })];
    if st.accounts.accounts.is_empty() {
        rows.push(GroupedRow::StaticNote(
            if is_zh {
                "  账号库为空 — 点击右侧「捕获当前」「登录个人/GCP」或「导入Token」"
            } else {
                "  Vault is empty — click Capture, Login Personal/GCP, or Import Token"
            }
            .into(),
        ));
    }

    let mut added_policy_hdr = false;
    for (idx, item) in items.iter().enumerate() {
        let sel = idx == st.sel_account;
        let ptr = if sel { "▸" } else { " " };
        match item {
            AccountsItem::Account(i) => {
                let a = &st.accounts.accounts[*i];
                let is_cur = st
                    .current_account_email()
                    .is_some_and(|e| e.eq_ignore_ascii_case(&a.email));
                let view = AccountPublicView::from_record(a);
                let q_snap = st.quotas.get(&a.email);
                let base_style = if !view.has_refresh_token {
                    Style::default().fg(p.danger)
                } else if is_cur {
                    Style::default().fg(p.success)
                } else {
                    Style::default().fg(p.text1)
                };
                let (q_txt, q_col) = match q_snap {
                    Some(q) => (
                        q.compact_summary(is_zh, now_ts),
                        quota_status_color(q, now_ts, p),
                    ),
                    None => (
                        if !view.has_refresh_token {
                            if is_zh { "缺RT" } else { "No RT" }.into()
                        } else {
                            "--".into()
                        },
                        if !view.has_refresh_token {
                            p.danger
                        } else {
                            p.text3
                        },
                    ),
                };
                let label_part = if let Some(al) = a.alias.as_deref().filter(|s| !s.is_empty()) {
                    format!("{} ({al})", a.email)
                } else {
                    a.email.clone()
                };
                rows.push(GroupedRow::Item {
                    select_idx: idx,
                    selected: sel,
                    spans: vec![
                        Span::raw(format!(
                            "{ptr} {} #{:<2} {} ",
                            if is_cur { "★" } else { " " },
                            a.index,
                            pad_width(&label_part, 22),
                        )),
                        Span::styled(q_txt, Style::default().fg(q_col)),
                    ],
                    row_style: base_style,
                });
            }
            AccountsItem::HotSwitchToggle
            | AccountsItem::AutoRefreshCycle
            | AccountsItem::SortModeCycle
            | AccountsItem::DeviceRestoreBaseline => {
                if !added_policy_hdr {
                    rows.push(GroupedRow::Spacer);
                    rows.push(GroupedRow::Header(
                        if is_zh {
                            "切号与额度策略（点击或回车切换）"
                        } else {
                            "Switch, Quota & Device Policy"
                        }
                        .into(),
                    ));
                    added_policy_hdr = true;
                }
                match item {
                    AccountsItem::HotSwitchToggle => {
                        let on = st.config.targets.hot_switch_kill_ls_only;
                        let pill = if on {
                            format!("[{}]", st.i18n.text("common.enabled"))
                        } else {
                            format!("[{}]", st.i18n.text("common.disabled"))
                        };
                        rows.push(GroupedRow::Item {
                            select_idx: idx,
                            selected: sel,
                            spans: vec![
                                Span::raw(format!(
                                    "{ptr} {}  ",
                                    pad_width(st.i18n.text("action.launch.toggle_hot_switch"), 30)
                                )),
                                Span::styled(
                                    pill,
                                    Style::default().fg(if on { p.success } else { p.text3 }),
                                ),
                            ],
                            row_style: Style::default().fg(p.text1),
                        });
                    }
                    AccountsItem::AutoRefreshCycle => {
                        let mins = st.config.quota.auto_refresh_interval_mins;
                        let pill = if mins == 0 {
                            if is_zh {
                                "[已关闭]".into()
                            } else {
                                "[OFF]".into()
                            }
                        } else if is_zh {
                            format!("[每 {mins} 分钟]")
                        } else {
                            format!("[{mins}m]")
                        };
                        rows.push(GroupedRow::Item {
                            select_idx: idx,
                            selected: sel,
                            spans: vec![
                                Span::raw(format!(
                                    "{ptr} {}  ",
                                    pad_width(
                                        if is_zh {
                                            "后台自动刷新额度"
                                        } else {
                                            "Auto Quota Refresh"
                                        },
                                        30
                                    )
                                )),
                                Span::styled(
                                    pill,
                                    Style::default().fg(if mins > 0 { p.accent2 } else { p.text3 }),
                                ),
                            ],
                            row_style: Style::default().fg(p.text1),
                        });
                    }
                    AccountsItem::SortModeCycle => {
                        rows.push(GroupedRow::Item {
                            select_idx: idx,
                            selected: sel,
                            spans: vec![
                                Span::raw(format!(
                                    "{ptr} {}  ",
                                    pad_width(
                                        if is_zh {
                                            "账号列表排序 [s]"
                                        } else {
                                            "Account List Sort [s]"
                                        },
                                        30
                                    )
                                )),
                                Span::styled(
                                    format!("[{sort_tag}]"),
                                    Style::default().fg(p.accent2),
                                ),
                            ],
                            row_style: Style::default().fg(p.text1),
                        });
                    }
                    AccountsItem::DeviceRestoreBaseline => {
                        let pill = if st.device_baseline_exists {
                            if is_zh { "[已备份]" } else { "[Ready]" }
                        } else if is_zh {
                            "[未采集]"
                        } else {
                            "[None]"
                        };
                        rows.push(GroupedRow::Item {
                            select_idx: idx,
                            selected: sel,
                            spans: vec![
                                Span::raw(format!(
                                    "{ptr} {}  ",
                                    pad_width(
                                        if is_zh {
                                            "恢复本机原始设备指纹基线"
                                        } else {
                                            "Restore Original Device Baseline"
                                        },
                                        30
                                    )
                                )),
                                Span::styled(
                                    pill,
                                    Style::default().fg(if st.device_baseline_exists {
                                        p.info
                                    } else {
                                        p.text3
                                    }),
                                ),
                            ],
                            row_style: Style::default().fg(p.text1),
                        });
                    }
                    AccountsItem::Account(_) => {}
                }
            }
        }
    }

    let list_focused = st.pane_focus == PaneFocus::List;
    let actions_focused = st.pane_focus == PaneFocus::Actions;
    render_grouped_list(
        frame,
        left,
        st,
        format!(
            "{} | {}",
            st.i18n.text("nav.group.antigravity"),
            st.i18n.text("nav.accounts")
        ),
        list_focused,
        rows,
    );

    // Right Detail & Action Buttons
    let right_title = if actions_focused {
        if is_zh {
            "账号与额度操作 [方向键选择 | Enter 执行 | Esc/← 返回]"
        } else {
            "Account Actions [Arrows | Enter | Esc/←]"
        }
    } else if is_zh {
        "账号详情、双窗额度与操作（按 → 选按钮）"
    } else {
        "Account Details, Quotas & Actions (→ Actions)"
    };
    let block = card_block(right_title, st, actions_focused);
    let inner = block.inner(right);
    frame.render_widget(block, right);

    let btns = st.current_action_buttons();
    let btn_h = measure_button_grid_height(inner.width, inner.height, &btns);
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(btn_h)])
        .split(inner);

    let detail_lines = match items.get(st.sel_account) {
        Some(AccountsItem::HotSwitchToggle) => plain_help_lines(
            p,
            st.i18n.text("action.launch.toggle_hot_switch"),
            if is_zh {
                "开启时（默认）：当目标客户端（Antigravity APP 或 Antigravity IDE）正在运行且出口未变，采用防竞态无感热切（先写目标凭据 -> 校验落盘 -> 仅终止后代 language_server/agy 子进程 -> 二次断言回写 -> 100ms 敏捷轮询等待 15s 原地拉起，保留所有未保存编辑器/终端；超时自动降级完整重启）。\n关闭时：每次切号均安全关闭目标客户端并同步凭据后免 TUN 重启。"
            } else {
                "ON (default): race-free hot-switch for running Antigravity APP or IDE (write credentials -> verify flush -> kill descendant language_server/agy -> re-assert -> 100ms poll up to 15s, auto-degrades to clean restart on timeout).\nOFF: always cleanly closes and restarts the target client."
            },
            "hot_switch_kill_ls_only (language_server / agy --hub)",
        ),
        Some(AccountsItem::AutoRefreshCycle) => plain_help_lines(
            p,
            if is_zh {
                "后台自动刷新多账号额度"
            } else {
                "Background Auto Quota Refresh"
            },
            if is_zh {
                "在防漏门控与专属出口就绪时，按设定间隔在后台静默拉取控制面只读额度（0 = 关闭，仅手动刷新；TUI 与托盘通过 quota-cache.json 自动去重，绝不重复轮询）。\n绑定了未激活 SSH 出口的账号会被严格跳过并保留历史缓存，绝不跨 IP 探测。"
            } else {
                "Silently polls read-only control-plane quotas when Fail-Closed gate is healthy (0 = manual only; deduplicated across TUI and Tray via quota-cache.json).\nAccounts bound to inactive SSH exits are strictly skipped to prevent cross-IP exposure."
            },
            "quota.auto_refresh_interval_mins (quota-cache.json)",
        ),
        Some(AccountsItem::SortModeCycle) => plain_help_lines(
            p,
            if is_zh {
                "账号列表排序模式"
            } else {
                "Account List Sort Mode"
            },
            if is_zh {
                "按回车或 s 键循环切换：\n- 序号：按入库编号 #1, #2, ... 排序\n- 额度优先：正常账号优先，按有效剩余额度从高到低排\n- 等级优先：ULTRA > PRO > PLUS > FREE，再按额度排序"
            } else {
                "Press Enter or 's' to cycle:\n- Index: vault index #1, #2, ...\n- Quota: healthy accounts first, highest effective remaining % first\n- Tier: ULTRA > PRO > PLUS > FREE, then remaining quota"
            },
            "quota.account_sort (index | quota | tier)",
        ),
        Some(AccountsItem::DeviceRestoreBaseline) => plain_help_lines(
            p,
            if is_zh {
                "恢复本机原始设备指纹基线"
            } else {
                "Restore Original Machine Device Baseline"
            },
            if is_zh {
                "AgDeck 首次修改 storage.json 之前，会自动把这台电脑原本的 machineId / macMachineId / devDeviceId / sqmId 永久备份到 device_original.json。\n点击或按回车可将本机所有 Antigravity APP / IDE 恢复到原始指纹。"
            } else {
                "Before rewriting storage.json for the first time, AgDeck permanently snapshots your PC's original device IDs to device_original.json.\nPress Enter to restore all local Antigravity storage.json files to the original baseline."
            },
            &format!("{}", st.paths.device_baseline_file().display()),
        ),
        _ => {
            if let Some(a) = st.selected_account_record() {
                let view = AccountPublicView::from_record(a);
                let q_snap = st.quotas.get(&a.email);
                let is_cur = st
                    .current_account_email()
                    .is_some_and(|e| e.eq_ignore_ascii_case(&a.email));
                let bound = a
                    .bound_exit_id
                    .as_deref()
                    .and_then(|id| {
                        st.config
                            .find_exit(id)
                            .map(|e| e.name.as_str())
                            .or(Some(id))
                    })
                    .unwrap_or_else(|| st.i18n.text("common.global_exit"));
                let kind_txt = match (a.client_kind, is_zh) {
                    (OAuthClientKind::Personal, true) => "个人版",
                    (OAuthClientKind::Gcp, true) => "企业 GCP",
                    (OAuthClientKind::Personal, false) => "Personal",
                    (OAuthClientKind::Gcp, false) => "GCP",
                };

                let mut title_spans = vec![Span::styled(
                    format!("#{}  {}", a.index, a.email),
                    Style::default().fg(p.accent).add_modifier(Modifier::BOLD),
                )];
                if let Some(tier) = q_snap.and_then(|q| q.tier_badge()) {
                    title_spans.push(Span::styled(
                        format!("  [{tier}]"),
                        Style::default().fg(p.accent2).add_modifier(Modifier::BOLD),
                    ));
                }
                if is_cur {
                    title_spans.push(Span::styled(
                        if is_zh {
                            "  ★ AgDeck 当前账号"
                        } else {
                            "  ★ Current in AgDeck"
                        },
                        Style::default().fg(p.success).add_modifier(Modifier::BOLD),
                    ));
                }

                let dev_txt = match &a.device_profile {
                    Some(dp) => {
                        let short: String = dp.dev_device_id.chars().take(8).collect();
                        if is_zh {
                            format!("已绑定 dev={short}… ({}条历史)", a.device_history.len())
                        } else {
                            format!("bound dev={short}… ({} hist)", a.device_history.len())
                        }
                    }
                    None => {
                        if is_zh {
                            "未绑定（下次切号自动生成隔离指纹）".into()
                        } else {
                            "unbound (auto-generated on next switch)".into()
                        }
                    }
                };

                let mut lines = vec![
                    Line::from(title_spans),
                    Line::from(vec![
                        Span::styled(
                            format!("{}: ", if is_zh { "别名" } else { "Alias" }),
                            Style::default().fg(p.text3),
                        ),
                        Span::styled(
                            a.alias.as_deref().unwrap_or("-"),
                            Style::default().fg(p.text1),
                        ),
                        Span::styled(
                            format!("  |  {}: ", if is_zh { "出口" } else { "Exit" }),
                            Style::default().fg(p.text3),
                        ),
                        Span::styled(bound, Style::default().fg(p.accent2)),
                        Span::styled("  |  ", Style::default().fg(p.text3)),
                        Span::styled(kind_txt, Style::default().fg(p.text2)),
                    ]),
                    Line::from(vec![
                        Span::styled(
                            format!("{}: ", if is_zh { "凭据" } else { "Token" }),
                            Style::default().fg(p.text3),
                        ),
                        Span::styled(
                            if view.has_refresh_token {
                                view.token_status.clone()
                            } else if is_zh {
                                "缺 refresh_token（需重登）".into()
                            } else {
                                "missing refresh_token".into()
                            },
                            Style::default().fg(if view.has_refresh_token {
                                p.success
                            } else {
                                p.danger
                            }),
                        ),
                        Span::styled(
                            format!("  |  {}: ", if is_zh { "指纹" } else { "Device" }),
                            Style::default().fg(p.text3),
                        ),
                        Span::styled(dev_txt, Style::default().fg(p.text2)),
                    ]),
                    Line::from(""),
                ];

                if let Some(q) = q_snap {
                    match &q.status {
                        QuotaAccountStatus::Healthy => {}
                        QuotaAccountStatus::Banned {
                            code,
                            message,
                            appeal_url,
                        } => {
                            lines.push(Line::from(Span::styled(
                                format!(
                                    "🚫 {} [{code}]: {message}",
                                    if is_zh { "账号已封禁" } else { "BANNED" }
                                ),
                                Style::default().fg(p.danger).add_modifier(Modifier::BOLD),
                            )));
                            if let Some(u) = appeal_url {
                                lines.push(Line::from(Span::styled(
                                    format!(
                                        "   {} (W {}): {u}",
                                        if is_zh { "申诉链" } else { "Appeal" },
                                        if is_zh { "复制" } else { "Copy" }
                                    ),
                                    Style::default().fg(p.warning),
                                )));
                            }
                        }
                        QuotaAccountStatus::ValidationBlocked { reason, url, .. } => {
                            lines.push(Line::from(Span::styled(
                                format!(
                                    "⚠ {}: {reason}",
                                    if is_zh {
                                        "需要账号验证"
                                    } else {
                                        "VERIFY REQUIRED"
                                    }
                                ),
                                Style::default().fg(p.warning).add_modifier(Modifier::BOLD),
                            )));
                            if let Some(u) = url {
                                lines.push(Line::from(Span::styled(
                                    format!(
                                        "   {} (W {}): {u}",
                                        if is_zh { "验证链" } else { "Verify" },
                                        if is_zh { "复制" } else { "Copy" }
                                    ),
                                    Style::default().fg(p.warning),
                                )));
                            }
                        }
                        QuotaAccountStatus::Forbidden { reason } => {
                            lines.push(Line::from(Span::styled(
                                format!("🚫 HTTP 403: {reason}"),
                                Style::default().fg(p.danger),
                            )));
                        }
                        QuotaAccountStatus::TokenInvalid { reason } => {
                            lines.push(Line::from(Span::styled(
                                format!(
                                    "✖ {}: {reason}",
                                    if is_zh {
                                        "令牌已失效"
                                    } else {
                                        "TOKEN REVOKED"
                                    }
                                ),
                                Style::default().fg(p.danger),
                            )));
                        }
                        QuotaAccountStatus::SkippedInactiveExit { exit_name, .. } => {
                            lines.push(Line::from(Span::styled(
                                if is_zh {
                                    format!("⏸ 绑定 SSH 出口「{exit_name}」未连接，展示历史缓存")
                                } else {
                                    format!(
                                        "⏸ Bound SSH exit '{exit_name}' inactive; showing cache"
                                    )
                                },
                                Style::default().fg(p.text3),
                            )));
                        }
                        QuotaAccountStatus::TransientError { message } => {
                            lines.push(Line::from(Span::styled(
                                format!(
                                    "! {}: {message}",
                                    if is_zh {
                                        "上次刷新失败"
                                    } else {
                                        "Last refresh error"
                                    }
                                ),
                                Style::default().fg(p.warning),
                            )));
                        }
                    }

                    append_dual_window_quota_bars(&mut lines, q, now_ts, is_zh, p);

                    let km = &q.key_models;
                    let mut mparts = Vec::new();
                    if let Some(v) = km.gemini_pro {
                        mparts.push(format!("Gemini Pro {v}%"));
                    }
                    if let Some(v) = km.gemini_flash {
                        mparts.push(format!("Gemini Flash {v}%"));
                    }
                    if let Some(v) = km.gemini_image {
                        mparts.push(format!("Gemini Image {v}%"));
                    }
                    if let Some(v) = km.claude {
                        mparts.push(format!("Claude {v}%"));
                    }
                    if !mparts.is_empty() {
                        lines.push(Line::from(vec![
                            Span::styled(
                                format!("{}: ", if is_zh { "关键模型" } else { "Models" }),
                                Style::default().fg(p.text3),
                            ),
                            Span::styled(mparts.join("  "), Style::default().fg(p.text2)),
                        ]));
                    }

                    let updated = q
                        .last_success_ms
                        .map(|ms| format_relative_age(ms, now_ms, is_zh))
                        .unwrap_or_else(|| {
                            if is_zh {
                                "从未成功".into()
                            } else {
                                "never".into()
                            }
                        });
                    lines.push(Line::from(Span::styled(
                        if is_zh {
                            format!(
                                "额度更新: {updated}  |  Project: {}",
                                q.project_id.as_deref().unwrap_or("-")
                            )
                        } else {
                            format!(
                                "Updated: {updated}  |  Project: {}",
                                q.project_id.as_deref().unwrap_or("-")
                            )
                        },
                        Style::default().fg(p.text3),
                    )));
                } else {
                    lines.push(Line::from(Span::styled(
                        if is_zh {
                            "尚未拉取额度 — 按 f 刷新当前账号，或按 F 批量刷新全部账号额度"
                        } else {
                            "Quota not fetched yet — press 'f' for this account or 'F' for all"
                        },
                        Style::default().fg(p.text3),
                    )));
                }
                lines
            } else {
                plain_help_lines(
                    p,
                    if is_zh {
                        "如何开始管理多账号"
                    } else {
                        "Getting Started with Accounts"
                    },
                    if is_zh {
                        "1. 若本机已登录了 Antigravity，直接点下方「捕获当前」即可加密保存入库。\n2. 新增其他账号请先确保专属出口已开启，点「登录个人 / GCP」（支持浏览器自动回调与手动粘贴回调链），或点「导入Token」直接导入 refresh_token。"
                    } else {
                        "1. Click Capture to save your currently signed-in account.\n2. Or enable your exclusive exit and click Login Personal / GCP (auto callback + manual paste) or Import Token."
                    },
                    &format!(
                        "Current Keyring: {}",
                        st.active_keyring_email.as_deref().unwrap_or("-")
                    ),
                )
            }
        }
    };
    frame.render_widget(
        Paragraph::new(detail_lines).wrap(Wrap { trim: false }),
        sections[0],
    );
    render_button_grid(frame, sections[1], st, &btns);
}

fn render_patcher(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let (left, right) = split_master_detail(area);

    let order = st.sorted_patch_indices();
    let mut rows = Vec::new();
    let mut added_inst_hdr = false;
    let mut added_miss_hdr = false;

    for (vis_idx, real_idx) in order.iter().enumerate() {
        let item = &st.patch_targets[*real_idx];
        let installed = item.path.is_some();
        if installed && !added_inst_hdr {
            rows.push(GroupedRow::Header(
                if is_zh {
                    "本机已安装的客户端"
                } else {
                    "Installed Targets"
                }
                .into(),
            ));
            added_inst_hdr = true;
        }
        if !installed && !added_miss_hdr {
            if added_inst_hdr {
                rows.push(GroupedRow::Spacer);
            }
            rows.push(GroupedRow::Header(
                if is_zh {
                    "本机未检测到以下客户端"
                } else {
                    "Not Installed on This PC"
                }
                .into(),
            ));
            added_miss_hdr = true;
        }
        let sel = vis_idx == st.sel_patch;
        let ptr = if sel { "▸" } else { " " };
        let name = pad_width(item.kind.display_name(), 18);
        if installed {
            let (e_lbl, e_col) = elig_label_color(item.eligibility_state, st);
            let mut spans = vec![
                Span::raw(format!("{ptr} ● {name} ")),
                Span::styled(
                    if is_zh { "资格:" } else { "Elig:" },
                    Style::default().fg(p.text3),
                ),
                Span::styled(e_lbl, Style::default().fg(e_col)),
            ];
            if item.orchestrator_state != GateState::NotApplicable {
                let (o_lbl, o_col) = orch_label_color(item.orchestrator_state, st);
                spans.push(Span::styled(
                    if is_zh {
                        "  Orchestrator隐藏模型:"
                    } else {
                        "  Orchestrator Hidden:"
                    },
                    Style::default().fg(p.text3),
                ));
                spans.push(Span::styled(o_lbl, Style::default().fg(o_col)));
            }
            rows.push(GroupedRow::Item {
                select_idx: vis_idx,
                selected: sel,
                spans,
                row_style: Style::default().fg(p.text1),
            });
        } else {
            rows.push(GroupedRow::Item {
                select_idx: vis_idx,
                selected: sel,
                spans: vec![
                    Span::raw(format!("{ptr} ○ {name} ")),
                    Span::styled(
                        format!("[{}]", st.i18n.text("common.not_installed")),
                        Style::default().fg(p.text3),
                    ),
                ],
                row_style: Style::default().fg(p.text3),
            });
        }
    }

    let list_focused = st.pane_focus == PaneFocus::List;
    let actions_focused = st.pane_focus == PaneFocus::Actions;
    render_grouped_list(
        frame,
        left,
        st,
        format!(
            "{} | {}",
            st.i18n.text("nav.group.antigravity"),
            st.i18n.text("nav.patcher")
        ),
        list_focused,
        rows,
    );

    // Right Detail & Action Panel
    let right_title = if actions_focused {
        if is_zh {
            "补丁操作 [方向键选择 | Enter 执行 | Esc/← 返回]"
        } else {
            "Patch Actions [Arrows | Enter | Esc/←]"
        }
    } else if is_zh {
        "补丁说明与操作（按 → 选按钮）"
    } else {
        "Patch Details & Actions (→ Actions)"
    };
    let block = card_block(right_title, st, actions_focused);
    let inner = block.inner(right);
    frame.render_widget(block, right);

    let btns = st.current_action_buttons();
    let btn_h = measure_button_grid_height(inner.width, inner.height, &btns);
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(btn_h)])
        .split(inner);

    let detail_lines = if let Some(item) = st.selected_patch_inspection() {
        let (e_lbl, e_col) = elig_label_color(item.eligibility_state, st);
        let (o_lbl, o_col) = orch_label_color(item.orchestrator_state, st);
        let mut lines = vec![
            Line::from(Span::styled(
                item.kind.display_name(),
                Style::default().fg(p.accent).add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
        ];
        if let Some(ref pb) = item.path {
            lines.push(Line::from(vec![
                Span::styled(
                    if is_zh {
                        "登录资格（必选）: "
                    } else {
                        "Eligibility (Required): "
                    },
                    Style::default().fg(p.text3),
                ),
                Span::styled(
                    e_lbl,
                    Style::default().fg(e_col).add_modifier(Modifier::BOLD),
                ),
            ]));
            if item.orchestrator_state != GateState::NotApplicable {
                lines.push(Line::from(vec![
                    Span::styled(
                        if is_zh {
                            "Orchestrator 模式隐藏模型解限（可选）: "
                        } else {
                            "Orchestrator Hidden-Model Unlock (Optional): "
                        },
                        Style::default().fg(p.text3),
                    ),
                    Span::styled(o_lbl, Style::default().fg(o_col)),
                ]));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                if is_zh {
                    "说明：「登录资格」用于解除地区/资格拦截，正常登录必须解锁；「Orchestrator 模式隐藏模型解限（可选）」用于解除 Orchestrator 模式下隐藏模型的限制，不开启不影响日常基础使用。"
                } else {
                    "Eligibility patch removes region/eligibility gates (required). Orchestrator Hidden-Model Unlock (optional) unlocks hidden models in Orchestrator mode and is not required for daily usage."
                },
                Style::default().fg(p.text2),
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(
                    "── {} ──",
                    if is_zh {
                        "技术备注"
                    } else {
                        "Technical Info"
                    }
                ),
                Style::default().fg(p.text3),
            )));
            lines.push(Line::from(Span::styled(
                format!(
                    "ver={} | backup={} | {}",
                    item.version.as_deref().unwrap_or("-"),
                    if item.backup_stale {
                        "STALE"
                    } else if item.backup_exists {
                        "OK"
                    } else {
                        "none"
                    },
                    pb.display()
                ),
                Style::default().fg(p.text3),
            )));
        } else {
            lines.push(Line::from(Span::styled(
                if is_zh {
                    "本机未检测到该客户端。如果你装在自定义目录，可通过 `agdeck config set` 指定路径后重新扫描。"
                } else {
                    "Not detected on this PC. If installed in a custom path, set it via `agdeck config set` and rescan."
                },
                Style::default().fg(p.text2),
            )));
        }
        lines
    } else {
        vec![]
    };
    frame.render_widget(
        Paragraph::new(detail_lines).wrap(Wrap { trim: false }),
        sections[0],
    );
    render_button_grid(frame, sections[1], st, &btns);
}

fn render_launch(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let (left, right) = split_master_detail(area);

    let app_inst = st.is_target_installed(TargetKind::App);
    let ide_inst = st.is_target_installed(TargetKind::Ide);
    let sc_app = st
        .app_shortcut
        .as_ref()
        .map(|s| {
            if s.exists {
                st.i18n.text("common.created")
            } else {
                st.i18n.text("common.not_created")
            }
        })
        .unwrap_or("-");
    let sc_ide = if !ide_inst {
        st.i18n.text("common.not_installed")
    } else {
        st.ide_shortcut
            .as_ref()
            .map(|s| {
                if s.exists {
                    st.i18n.text("common.created")
                } else {
                    st.i18n.text("common.not_created")
                }
            })
            .unwrap_or("-")
    };
    let h1 = if st.config.targets.force_http1 {
        st.i18n.text("common.enabled")
    } else {
        st.i18n.text("common.disabled")
    };
    let tel_off = if st.config.targets.disable_telemetry && st.config.proxy.bypass_telemetry {
        st.i18n.text("common.enabled")
    } else {
        st.i18n.text("common.disabled")
    };
    let turbo_on = if st.config.targets.turbo_auto_confirm {
        st.i18n.text("common.enabled")
    } else {
        st.i18n.text("common.disabled")
    };
    let pt_txt = st
        .powertools
        .as_ref()
        .map(|pt| {
            if !pt.installed {
                st.i18n.text("common.not_installed")
            } else if pt.exact_match {
                st.i18n.text("common.synced")
            } else {
                st.i18n.text("common.out_of_sync")
            }
        })
        .unwrap_or("-");

    let mut rows = Vec::new();
    for (idx, item) in LaunchItem::ALL.iter().enumerate() {
        match item {
            LaunchItem::LaunchApp => {
                rows.push(GroupedRow::Header(
                    if is_zh {
                        "免 TUN 启动方式"
                    } else {
                        "TUN-Free Launch"
                    }
                    .into(),
                ));
            }
            LaunchItem::ShortcutAppCreate => {
                rows.push(GroupedRow::Spacer);
                rows.push(GroupedRow::Header(
                    if is_zh {
                        "桌面快捷方式（零黑窗）"
                    } else {
                        "Desktop Shortcuts"
                    }
                    .into(),
                ));
            }
            LaunchItem::ToggleHttp1 => {
                rows.push(GroupedRow::Spacer);
                rows.push(GroupedRow::Header(
                    if is_zh {
                        "Antigravity 兼容选项"
                    } else {
                        "Antigravity Compatibility"
                    }
                    .into(),
                ));
            }
            _ => {}
        }

        let sel = idx == st.sel_launch;
        let ptr = if sel { "▸" } else { " " };
        let (label, badge, dimmed) = match item {
            LaunchItem::LaunchApp => (
                st.i18n.text("action.launch.app").to_string(),
                if app_inst {
                    format!("[{}]", st.i18n.text("common.installed"))
                } else {
                    format!("[{}]", st.i18n.text("common.not_installed"))
                },
                !app_inst,
            ),
            LaunchItem::LaunchAppMonitor => (
                st.i18n.text("action.launch.app_monitor").to_string(),
                String::new(),
                !app_inst,
            ),
            LaunchItem::LaunchIde => (
                st.i18n.text("action.launch.ide").to_string(),
                if ide_inst {
                    format!("[{}]", st.i18n.text("common.installed"))
                } else {
                    format!("[{}]", st.i18n.text("common.not_installed"))
                },
                !ide_inst,
            ),
            LaunchItem::LaunchIdeMonitor => (
                st.i18n.text("action.launch.ide_monitor").to_string(),
                if ide_inst {
                    String::new()
                } else {
                    format!("[{}]", st.i18n.text("common.not_installed"))
                },
                !ide_inst,
            ),
            LaunchItem::ShortcutAppCreate => (
                st.i18n.text("action.launch.shortcut_app").to_string(),
                format!("[{sc_app}]"),
                !app_inst,
            ),
            LaunchItem::ShortcutAppRemove => (
                st.i18n.text("action.launch.shortcut_app_rm").to_string(),
                String::new(),
                false,
            ),
            LaunchItem::ShortcutIdeCreate => (
                st.i18n.text("action.launch.shortcut_ide").to_string(),
                format!("[{sc_ide}]"),
                !ide_inst,
            ),
            LaunchItem::ShortcutIdeRemove => (
                st.i18n.text("action.launch.shortcut_ide_rm").to_string(),
                String::new(),
                !ide_inst,
            ),
            LaunchItem::ToggleHttp1 => (
                st.i18n.text("action.launch.toggle_http1").to_string(),
                format!("[{h1}]"),
                false,
            ),
            LaunchItem::ToggleTelemetry => (
                st.i18n.text("action.launch.toggle_telemetry").to_string(),
                format!("[{tel_off}]"),
                false,
            ),
            LaunchItem::ToggleTurbo => (
                st.i18n.text("action.launch.toggle_turbo").to_string(),
                format!("[{turbo_on}]"),
                false,
            ),
            LaunchItem::SyncPowertools => (
                st.i18n.text("action.launch.sync_powertools").to_string(),
                format!("[{pt_txt}]"),
                false,
            ),
        };
        let row_style = if dimmed {
            Style::default().fg(p.text3)
        } else {
            Style::default().fg(p.text1)
        };
        let badge_col = if dimmed {
            p.text3
        } else if badge.contains(st.i18n.text("common.enabled"))
            || badge.contains(st.i18n.text("common.created"))
            || badge.contains(st.i18n.text("common.synced"))
            || badge.contains(st.i18n.text("common.installed"))
        {
            p.success
        } else {
            p.accent2
        };
        rows.push(GroupedRow::Item {
            select_idx: idx,
            selected: sel,
            spans: vec![
                Span::raw(format!("{ptr} {label} ")),
                Span::styled(badge, Style::default().fg(badge_col)),
            ],
            row_style,
        });
    }

    let list_focused = st.pane_focus == PaneFocus::List;
    let actions_focused = st.pane_focus == PaneFocus::Actions;
    render_grouped_list(
        frame,
        left,
        st,
        format!(
            "{} | {}",
            st.i18n.text("nav.group.antigravity"),
            st.i18n.text("nav.launch")
        ),
        list_focused,
        rows,
    );

    // Right Detail & Single Primary Action Button
    let block = card_block(
        if is_zh {
            "选中项大白话说明"
        } else {
            "Selected Item Explanation"
        },
        st,
        actions_focused,
    );
    let inner = block.inner(right);
    frame.render_widget(block, right);

    let btns = st.current_action_buttons();
    let btn_h = measure_button_grid_height(inner.width, inner.height, &btns);
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(btn_h)])
        .split(inner);

    let sel_item = LaunchItem::ALL
        .get(st.sel_launch)
        .copied()
        .unwrap_or(LaunchItem::LaunchApp);
    let detail_lines = build_launch_detail_lines(st, sel_item);
    frame.render_widget(
        Paragraph::new(detail_lines).wrap(Wrap { trim: false }),
        sections[0],
    );
    render_button_grid(frame, sections[1], st, &btns);
}

fn build_launch_detail_lines<'a>(st: &TuiState, item: LaunchItem) -> Vec<Line<'a>> {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let mp = st.live_proxy.client.mixed_port;
    match item {
        LaunchItem::LaunchApp => plain_help_lines(
            p,
            st.i18n.text("action.launch.app"),
            if is_zh {
                "日常最常用的启动方式：无需开启代理软件的 TUN 虚拟网卡，自动给 Antigravity 桌面客户端注入本地代理环境变量并静默启动（无黑窗闪烁）。"
            } else {
                "Recommended daily launch: injects local proxy env & flags into Antigravity APP without needing TUN mode."
            },
            &format!("http://127.0.0.1:{mp} | CLI: agdeck run agy ... / agdeck env"),
        ),
        LaunchItem::LaunchAppMonitor => plain_help_lines(
            p,
            st.i18n.text("action.launch.app_monitor"),
            if is_zh {
                "排查连接故障时使用：会打开一个独立的实时控制台窗口运行 Antigravity APP，便于查看启动日志和报错退出码。"
            } else {
                "Diagnostic launch: opens an independent console window so you can read live stdout/stderr."
            },
            "agdeck _monitor-exec (zero cmd.exe interpolation)",
        ),
        LaunchItem::LaunchIde => plain_help_lines(
            p,
            st.i18n.text("action.launch.ide"),
            if is_zh {
                "用于单独安装了 Antigravity IDE 的环境，同样免 TUN 静默注入代理启动。若本机未安装 IDE 可直接忽略。"
            } else {
                "TUN-free background launch for Antigravity IDE (ignore if IDE is not installed)."
            },
            &format!("http://127.0.0.1:{mp}"),
        ),
        LaunchItem::LaunchIdeMonitor => plain_help_lines(
            p,
            st.i18n.text("action.launch.ide_monitor"),
            if is_zh {
                "带独立日志窗口启动 Antigravity IDE，仅在排查 IDE 启动报错时使用。"
            } else {
                "Opens Antigravity IDE in a dedicated monitor console for troubleshooting."
            },
            "agdeck _monitor-exec",
        ),
        LaunchItem::ShortcutAppCreate => plain_help_lines(
            p,
            st.i18n.text("action.launch.shortcut_app"),
            if is_zh {
                "在桌面生成一个专属快捷方式，以后不用每次打开 AgDeck，直接双击桌面图标就能免 TUN 零黑窗启动（同时保留防漏门控检查）。"
            } else {
                "Creates a desktop shortcut invoking agdeck-tray.exe for zero-flash Fail-Closed daily launch."
            },
            "agdeck-tray.exe launch --target app --gui-notify",
        ),
        LaunchItem::ShortcutAppRemove => plain_help_lines(
            p,
            st.i18n.text("action.launch.shortcut_app_rm"),
            if is_zh {
                "安全删除由 AgDeck 创建的 APP 桌面快捷方式（只删 AgDeck 自己生成的图标，绝不误删其他快捷方式）。"
            } else {
                "Safely removes the AgDeck-owned desktop shortcut for Antigravity APP."
            },
            "Owned-signature verified",
        ),
        LaunchItem::ShortcutIdeCreate => plain_help_lines(
            p,
            st.i18n.text("action.launch.shortcut_ide"),
            if is_zh {
                "为 Antigravity IDE 在桌面生成免 TUN 零黑窗快捷方式。"
            } else {
                "Creates a zero-flash desktop shortcut for Antigravity IDE."
            },
            "agdeck-tray.exe launch --target ide --gui-notify",
        ),
        LaunchItem::ShortcutIdeRemove => plain_help_lines(
            p,
            st.i18n.text("action.launch.shortcut_ide_rm"),
            if is_zh {
                "删除由 AgDeck 创建的 IDE 桌面快捷方式。"
            } else {
                "Removes the AgDeck-owned desktop shortcut for Antigravity IDE."
            },
            "Owned-signature verified",
        ),
        LaunchItem::ToggleHttp1 => plain_help_lines(
            p,
            st.i18n.text("action.launch.toggle_http1"),
            if is_zh {
                "默认关闭即可。只有当你发现通过代理连接后频繁断流、卡死或出现 HTTP/2 协议握手报错时，才建议开启此兼容开关。"
            } else {
                "Keep OFF normally. Enable only if your proxy drops or stalls HTTP/2 connections."
            },
            "GODEBUG=http2client=0",
        ),
        LaunchItem::ToggleTelemetry => plain_help_lines(
            p,
            st.i18n.text("action.launch.toggle_telemetry"),
            if is_zh {
                "默认开启（推荐）：自动关闭客户端本地遥测与 OpenTelemetry，并将无法在顶层关闭的上下文/日志上报域名 play.googleapis.com 强制绕过代理走直连，杜绝遥测消耗你的代理与专属通道流量。"
            } else {
                "Enabled by default: disables local client/OTEL telemetry and routes unavoidable play.googleapis.com Clearcut log uploads via DIRECT / NO_PROXY so tunnel traffic is never wasted."
            },
            "OTEL_SDK_DISABLED=true | NO_PROXY/DIRECT: play.googleapis.com",
        ),
        LaunchItem::ToggleTurbo => plain_help_lines(
            p,
            st.i18n.text("action.launch.toggle_turbo"),
            if is_zh {
                "默认开启：将 agy CLI 设为 Default + always-proceed，桌面端设为 AGENT_PERMISSION_PRESET_TURBO，实现全工具自动确认并关闭 Auto 模式安全门控（auto_run_safety_gate）；切为关闭时回退至手动确认且不掉回 Auto 模式（注：服务端实验下发的 PolicyGuardian / Sonar 不受本地开关关闭）。"
            } else {
                "Enabled by default: sets agy CLI to Default + always-proceed and APP/IDE to AGENT_PERMISSION_PRESET_TURBO (auto-confirming tools while exiting Auto mode's auto_run_safety_gate). Turning OFF reverts to manual request-review without re-entering Auto mode (server-enforced PolicyGuardian/Sonar remains cloud-controlled)."
            },
            "CLI: agentMode=\"\" + always-proceed | APP: AGENT_PERMISSION_PRESET_TURBO",
        ),
        LaunchItem::SyncPowertools => plain_help_lines(
            p,
            st.i18n.text("action.launch.sync_powertools"),
            if is_zh {
                "如果你在 Antigravity 里装了 agy-powertools 插件，点此把当前代理端口和绕过规则离线同步给它，防止插件直连。"
            } else {
                "Writes current proxy URL & bypass list into agy-powertools settings offline."
            },
            &format!("proxy=http://127.0.0.1:{mp}"),
        ),
    }
}

fn render_settings(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let (left, right) = split_master_detail(area);

    let mut rows = Vec::new();
    for (idx, item) in SettingsItem::ALL.iter().enumerate() {
        match item {
            SettingsItem::TrayToggleRunning => {
                rows.push(GroupedRow::Header(
                    if is_zh {
                        "系统托盘图标"
                    } else {
                        "System Tray Icon"
                    }
                    .into(),
                ));
            }
            SettingsItem::CheckUpdates => {
                rows.push(GroupedRow::Spacer);
                rows.push(GroupedRow::Header(
                    if is_zh {
                        "版本更新 (GitHub Releases)"
                    } else {
                        "Updates (GitHub Releases)"
                    }
                    .into(),
                ));
            }
            SettingsItem::OpenTheme => {
                rows.push(GroupedRow::Spacer);
                rows.push(GroupedRow::Header(
                    if is_zh {
                        "界面外观与日志工具"
                    } else {
                        "Appearance & Diagnostic Tools"
                    }
                    .into(),
                ));
            }
            _ => {}
        }

        let sel = idx == st.sel_settings;
        let ptr = if sel { "▸" } else { " " };
        let (label, badge, active_ok) = match item {
            SettingsItem::TrayToggleRunning => (
                st.i18n.text("action.tray.toggle_running").to_string(),
                if st.tray_status.running && st.tray_status.running_outdated {
                    format!("[{}]", if is_zh { "旧版运行中" } else { "Outdated" })
                } else if st.tray_status.running {
                    format!("[{}]", st.i18n.text("common.running"))
                } else {
                    format!("[{}]", st.i18n.text("common.stopped"))
                },
                st.tray_status.running && !st.tray_status.running_outdated,
            ),
            SettingsItem::TrayAutoStartWithTui => (
                st.i18n.text("action.tray.toggle_auto").to_string(),
                if st.config.ui.auto_start_tray {
                    format!("[{}]", st.i18n.text("common.enabled"))
                } else {
                    format!("[{}]", st.i18n.text("common.disabled"))
                },
                st.config.ui.auto_start_tray,
            ),
            SettingsItem::TrayWindowsAutostart => (
                st.i18n.text("action.tray.toggle_autostart").to_string(),
                if st.tray_status.autostart_enabled {
                    format!("[{}]", st.i18n.text("common.enabled"))
                } else {
                    format!("[{}]", st.i18n.text("common.disabled"))
                },
                st.tray_status.autostart_enabled,
            ),
            SettingsItem::CheckUpdates => {
                let (badge, ok) = match st.update_info.as_ref() {
                    Some(u) if u.has_available_update() => (
                        format!(
                            "[{} {}]",
                            if is_zh { "新版本" } else { "New" },
                            u.display_latest_label().unwrap_or_default()
                        ),
                        false,
                    ),
                    Some(u) if u.no_release_yet => (
                        format!(
                            "[{}]",
                            if is_zh {
                                "暂无 Release"
                            } else {
                                "No Release Yet"
                            }
                        ),
                        false,
                    ),
                    Some(u) if u.last_error.is_some() => (
                        format!(
                            "[{}]",
                            if is_zh {
                                "检测失败"
                            } else {
                                "Check Failed"
                            }
                        ),
                        false,
                    ),
                    Some(u) if u.last_error.is_none() && u.latest_version.is_some() => (
                        format!(
                            "[{} v{}]",
                            if is_zh { "最新" } else { "Up to date" },
                            u.current_version
                        ),
                        true,
                    ),
                    _ => (
                        format!(
                            "[{} v{}]",
                            if is_zh { "当前" } else { "Current" },
                            runtime_core::CURRENT_VERSION
                        ),
                        true,
                    ),
                };
                (st.i18n.text("action.update.check").to_string(), badge, ok)
            }
            SettingsItem::ApplyUpdate => {
                let (badge, ok) = match st.update_info.as_ref() {
                    Some(u) if u.has_available_update() => (
                        format!(
                            "[{} {}]",
                            if is_zh { "可更新" } else { "Ready" },
                            u.display_latest_label().unwrap_or_default()
                        ),
                        false,
                    ),
                    _ => (
                        format!(
                            "[{}]",
                            if is_zh {
                                "SHA-256 校验"
                            } else {
                                "SHA-256 Verified"
                            }
                        ),
                        true,
                    ),
                };
                (st.i18n.text("action.update.apply").to_string(), badge, ok)
            }
            SettingsItem::ToggleAutoUpdate => (
                st.i18n.text("action.update.toggle_auto").to_string(),
                if st.config.ui.auto_check_updates {
                    format!("[{}]", st.i18n.text("common.enabled"))
                } else {
                    format!("[{}]", st.i18n.text("common.disabled"))
                },
                st.config.ui.auto_check_updates,
            ),
            SettingsItem::OpenTheme => (
                if is_zh {
                    "外观配色与界面风格"
                } else {
                    "Appearance & Theme"
                }
                .into(),
                format!("[{}]", st.theme.theme_id),
                true,
            ),
            SettingsItem::ToggleLang => (
                if is_zh {
                    "切换界面语言"
                } else {
                    "Switch Language"
                }
                .into(),
                format!("[{}]", st.i18n.language_name()),
                true,
            ),
            SettingsItem::OpenSecretCard => (
                if is_zh {
                    "查看脱敏凭据与数据目录"
                } else {
                    "Credential & Data Paths"
                }
                .into(),
                String::new(),
                false,
            ),
            SettingsItem::ToggleLogs => (
                st.i18n.text("action.ui.toggle_logs").to_string(),
                if st.logs_expanded {
                    format!("[{}]", if is_zh { "已展开" } else { "Shown" })
                } else {
                    format!("[{}]", if is_zh { "已收起" } else { "Hidden" })
                },
                st.logs_expanded,
            ),
        };
        let badge_col = if matches!(item, SettingsItem::CheckUpdates | SettingsItem::ApplyUpdate)
            && st
                .update_info
                .as_ref()
                .is_some_and(runtime_core::UpdateCheckCache::has_available_update)
        {
            p.warning
        } else if active_ok {
            p.success
        } else {
            p.text3
        };
        rows.push(GroupedRow::Item {
            select_idx: idx,
            selected: sel,
            spans: vec![
                Span::raw(format!("{ptr} {}  ", pad_width(&label, 28))),
                Span::styled(badge, Style::default().fg(badge_col)),
            ],
            row_style: Style::default().fg(p.text1),
        });
    }

    let list_focused = st.pane_focus == PaneFocus::List;
    let actions_focused = st.pane_focus == PaneFocus::Actions;
    render_grouped_list(
        frame,
        left,
        st,
        format!(
            "{} | {}",
            st.i18n.text("nav.group.system"),
            st.i18n.text("nav.settings")
        ),
        list_focused,
        rows,
    );

    let right_title = if actions_focused {
        if is_zh {
            "托盘与设置操作 [方向键选择 | Enter 执行 | Esc/← 返回]"
        } else {
            "System Actions [Arrows | Enter | Esc/←]"
        }
    } else if is_zh {
        "托盘状态说明与快捷操作（按 → 选按钮）"
    } else {
        "Tray & Settings Details (→ Actions)"
    };
    let block = card_block(right_title, st, actions_focused);
    let inner = block.inner(right);
    frame.render_widget(block, right);

    let btns = st.current_action_buttons();
    let btn_h = measure_button_grid_height(inner.width, inner.height, &btns);
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(btn_h)])
        .split(inner);

    let sel_item = SettingsItem::ALL
        .get(st.sel_settings)
        .copied()
        .unwrap_or(SettingsItem::TrayToggleRunning);
    let detail_lines = build_settings_detail_lines(st, sel_item);
    frame.render_widget(
        Paragraph::new(detail_lines).wrap(Wrap { trim: false }),
        sections[0],
    );
    render_button_grid(frame, sections[1], st, &btns);
}

fn build_settings_detail_lines<'a>(st: &TuiState, item: SettingsItem) -> Vec<Line<'a>> {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let exe_desc = match (&st.tray_status.exe_path, &st.tray_status.running_exe_path) {
        (Some(target), Some(running)) if st.tray_status.running_outdated => {
            if is_zh {
                format!(
                    "当前组件: {} | 运行中旧进程: {}（启动控制台或重新启动托盘会自动替换）",
                    target.display(),
                    running.display()
                )
            } else {
                format!(
                    "Current: {} | Running outdated: {} (auto-replaces on start)",
                    target.display(),
                    running.display()
                )
            }
        }
        (Some(target), _) => target.display().to_string(),
        (None, _) => {
            if cfg!(windows) {
                if is_zh {
                    "未找到托盘后台组件（请保持 bin\\agdeck-tray.exe 或同目录 agdeck-tray.exe 与 agdeck.exe 一起存放）"
                        .into()
                } else {
                    "Tray helper not found (keep bin\\agdeck-tray.exe or sibling agdeck-tray.exe with agdeck.exe)"
                        .into()
                }
            } else if is_zh {
                "未找到托盘后台组件（请保持 bin/agdeck-tray 或同目录 agdeck-tray 与 agdeck 一起存放）"
                    .into()
            } else {
                "Tray helper not found (keep bin/agdeck-tray or sibling agdeck-tray with agdeck)"
                    .into()
            }
        }
    };
    match item {
        #[cfg(target_os = "macos")]
        SettingsItem::TrayToggleRunning => plain_help_lines(
            p,
            st.i18n.text("action.tray.toggle_running"),
            if is_zh {
                "AgDeck 常驻顶部菜单栏，不占用 Dock。点击图标可查看状态、打开控制台或退出托盘。首次打开控制台时，macOS 可能会询问是否允许控制“终端”。"
            } else {
                "AgDeck runs in the menu bar without a Dock icon. Click the icon to view status, open the console or quit. macOS may ask for permission to control Terminal the first time."
            },
            &exe_desc,
        ),
        #[cfg(not(target_os = "macos"))]
        SettingsItem::TrayToggleRunning => plain_help_lines(
            p,
            st.i18n.text("action.tray.toggle_running"),
            if is_zh {
                "在 Windows 任务栏右下角常驻 AgDeck 托盘图标（仅检测出口连接：绿环=出口已连通，黄环=出口断开或异常，灰环=未启用/防漏未锁）。\n右键托盘图标可直接开关出口、切换出口、开启断开自动重连、快速切号与免 TUN 启动 Antigravity；双击图标随时重新打开本控制台。"
            } else {
                "Runs the resident Windows taskbar tray icon (tracks exit connection only: Green=exit connected, Amber=exit disconnected, Gray=inactive/unlocked). Right-click for exits, auto-reconnect, account switch & TUN-free launch; double-click to reopen console."
            },
            &exe_desc,
        ),
        SettingsItem::TrayAutoStartWithTui => plain_help_lines(
            p,
            st.i18n.text("action.tray.toggle_auto"),
            if is_zh {
                "默认开启。打开控制台时自动启动或更新托盘，关闭控制台后托盘仍可继续运行。"
            } else {
                "Starts or updates the tray when you open the console. The tray stays active when you close the console. Enabled by default."
            },
            "config.ui.auto_start_tray",
        ),
        #[cfg(target_os = "macos")]
        SettingsItem::TrayWindowsAutostart => plain_help_lines(
            p,
            st.i18n.text("action.tray.toggle_autostart"),
            if is_zh {
                "使用当前用户的 LaunchAgent，在登录 macOS 时自动启动菜单栏图标。移动应用后请重新开启此选项。"
            } else {
                "Start the menu bar icon at login using a per-user LaunchAgent. Re-enable this option if you move the app."
            },
            "~/Library/LaunchAgents/com.zyphrzero.agdeck.tray.plist",
        ),
        #[cfg(not(target_os = "macos"))]
        SettingsItem::TrayWindowsAutostart => plain_help_lines(
            p,
            st.i18n.text("action.tray.toggle_autostart"),
            if is_zh {
                "在当前 Windows 用户登录时自动静默启动 AgDeck 系统托盘图标（仅写入 HKCU 用户注册表，无需管理员权限，关闭即清理）。"
            } else {
                "Auto-starts AgDeck tray icon on Windows sign-in via HKCU Run registry key (no admin required)."
            },
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AgDeckTray",
        ),
        SettingsItem::CheckUpdates => {
            let mut body = if is_zh {
                format!(
                    "当前版本：v{}（仓库 {}）。\n按 Enter 或右侧 [U] 立即联网检查 GitHub Releases 最新稳定版；发现新版本后可按 [I] 自动拉取并替换本地程序，或按 [O] 在浏览器打开下载页。",
                    runtime_core::CURRENT_VERSION,
                    runtime_core::GITHUB_REPO
                )
            } else {
                format!(
                    "Current version: v{} ({}).\nPress Enter or [U] to check GitHub Releases now; press [I] to auto-download & replace binaries, or [O] to open in your browser.",
                    runtime_core::CURRENT_VERSION,
                    runtime_core::GITHUB_REPO
                )
            };
            let tech = match st.update_info.as_ref() {
                Some(u) if u.has_available_update() => {
                    let tag = u.display_latest_label().unwrap_or_default();
                    let pub_at = u.published_at.as_deref().unwrap_or("-");
                    body.push_str(&if is_zh {
                        format!("\n\n★ 发现新版本：{tag}（发布时间：{pub_at}）")
                    } else {
                        format!("\n\n★ New release available: {tag} (published: {pub_at})")
                    });
                    if let Some(ref notes) = u.body_excerpt {
                        body.push_str(&format!("\n{notes}"));
                    }
                    u.release_url.clone()
                }
                Some(u) if u.no_release_yet => {
                    body.push_str(if is_zh {
                        "\n\n状态：仓库当前尚未发布任何正式 GitHub Release。"
                    } else {
                        "\n\nStatus: No stable GitHub Release published yet."
                    });
                    u.release_url.clone()
                }
                Some(u) if u.last_error.is_some() => {
                    let err = u.last_error.as_deref().unwrap_or("");
                    body.push_str(&if is_zh {
                        format!("\n\n上次检查失败：{err}")
                    } else {
                        format!("\n\nLast check error: {err}")
                    });
                    runtime_core::RELEASES_PAGE_URL.to_string()
                }
                Some(u) if u.latest_version.is_some() => {
                    let age = format_relative_age(
                        u.checked_at_ts * 1000,
                        chrono::Utc::now().timestamp_millis(),
                        is_zh,
                    );
                    body.push_str(&if is_zh {
                        format!(
                            "\n\n状态：当前已是最新版本（{}，上次检查：{age}）。",
                            u.display_latest_label().unwrap_or_default()
                        )
                    } else {
                        format!(
                            "\n\nStatus: Already on the latest release ({}, checked {age}).",
                            u.display_latest_label().unwrap_or_default()
                        )
                    });
                    u.release_url.clone()
                }
                _ => runtime_core::RELEASES_PAGE_URL.to_string(),
            };
            plain_help_lines(p, st.i18n.text("action.update.check"), &body, &tech)
        }
        SettingsItem::ApplyUpdate => {
            let asset_hint = st
                .update_info
                .as_ref()
                .and_then(|u| runtime_core::select_platform_release_asset(u).ok())
                .map(|a| a.name)
                .unwrap_or_else(|| "agdeck-<platform>-<arch>".into());
            let body = if is_zh {
                "自动匹配当前操作系统与架构的 GitHub Release 归档包（优先走本地代理并回退直连），严格校验 SHA-256 摘要与二进制头，事务化替换 agdeck / agdeck-tray / ag-patcher（失败自动回滚），完成后自动重启托盘与当前控制台。"
            } else {
                "Automatically downloads the matching GitHub Release archive (proxy-first with direct fallback), verifies SHA-256 & binary headers, transactionally replaces agdeck / agdeck-tray / ag-patcher with automatic rollback, and restarts the tray & console."
            };
            plain_help_lines(
                p,
                st.i18n.text("action.update.apply"),
                body,
                &format!("CLI: agdeck update apply  |  Asset: {asset_hint}"),
            )
        }
        SettingsItem::ToggleAutoUpdate => plain_help_lines(
            p,
            st.i18n.text("action.update.toggle_auto"),
            if is_zh {
                "默认开启：打开控制台或托盘后台每 6 小时自动静默检查一次 GitHub Releases（通过 update-cache.json 去重，优先走本地代理并自动回退直连，不阻塞启动）。"
            } else {
                "Enabled by default: silently checks GitHub Releases every 6 hours in the background (deduplicated via update-cache.json, proxy-first with direct fallback)."
            },
            "config.ui.auto_check_updates",
        ),
        SettingsItem::OpenTheme => plain_help_lines(
            p,
            if is_zh {
                "外观配色与界面风格"
            } else {
                "Appearance & Theme"
            },
            if is_zh {
                "支持 8 套配色与 8 种边框风格实时预览（含透明背景开关），按 Enter 保存，Esc 撤销。"
            } else {
                "Live-preview 8 palettes & 8 UI styles with optional transparent background."
            },
            "Shortcut: T",
        ),
        SettingsItem::ToggleLang => plain_help_lines(
            p,
            if is_zh {
                "中英文界面切换"
            } else {
                "Language Toggle"
            },
            if is_zh {
                "在简体中文与 English 之间一键切换并自动记住偏好。"
            } else {
                "Switch immediately between Simplified Chinese and English."
            },
            "Shortcut: L",
        ),
        SettingsItem::OpenSecretCard => plain_help_lines(
            p,
            if is_zh {
                "脱敏凭据与数据目录卡片"
            } else {
                "Credential & Path Card"
            },
            if is_zh {
                "查看当前代理地址、账号加密库路径与运行日志文件路径（所有密码与 Token 自动打码隐藏），支持一键复制代理地址。"
            } else {
                "Inspect masked active settings, vault path, and log path with 1-click proxy URL copy."
            },
            "Shortcut: Shift+S",
        ),
        SettingsItem::ToggleLogs => plain_help_lines(
            p,
            st.i18n.text("action.ui.toggle_logs"),
            if is_zh {
                "在底部展开或收起实时任务运行日志面板，支持鼠标滚轮滚动与按 Y 复制全部日志（中文输入法下可按 F2 或点击底栏）。"
            } else {
                "Show or hide the live task log drawer at the bottom (wheel to scroll, Y to copy, G/F2 to toggle)."
            },
            "Shortcut: G / F2",
        ),
    }
}

fn plain_help_lines<'a>(
    p: crate::theme::Palette,
    title: &str,
    body: &str,
    tech_note: &str,
) -> Vec<Line<'a>> {
    vec![
        Line::from(Span::styled(
            title.to_string(),
            Style::default().fg(p.accent).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(body.to_string(), Style::default().fg(p.text1))),
        Line::from(""),
        Line::from(Span::styled(
            format!("── {tech_note} ──"),
            Style::default().fg(p.text3),
        )),
    ]
}

fn render_logs(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let count_suffix = if is_zh {
        format!(" [{}条]", st.logs.len())
    } else {
        format!(" [{}]", st.logs.len())
    };
    let title = if st.log_scroll > 0 {
        format!(
            "{}{count_suffix} [scroll -{}]",
            st.i18n.text("logs.title"),
            st.log_scroll
        )
    } else {
        format!("{}{count_suffix}", st.i18n.text("logs.title"))
    };
    let block = card_block(title, st, true);
    let inner = block.inner(area);
    st.log_area = Some(inner);

    // Clicking the log panel's top border collapses the drawer unless the right-side [ V 全屏 ] pill is clicked.
    push_hit(
        st,
        Rect::new(area.x, area.y, area.width, 1),
        HitAction::CollapseLogs,
    );

    let max_lines = inner.height as usize;
    let lines: Vec<Line<'_>> = if st.logs.is_empty() {
        vec![Line::from(Span::styled(
            if is_zh {
                "(暂无日志)"
            } else {
                "(No logs yet)"
            },
            Style::default().fg(p.text3),
        ))]
    } else {
        let effective_scroll = st.log_scroll.min(st.logs.len().saturating_sub(max_lines));
        let end = st.logs.len().saturating_sub(effective_scroll);
        let start = end.saturating_sub(max_lines);
        st.logs[start..end]
            .iter()
            .map(|l| {
                let col = if l.contains("[ERR]") || l.contains("ERROR") || l.contains("LEAK") {
                    p.danger
                } else if l.contains("[WARN]") || l.contains("WARN") {
                    p.warning
                } else if l.contains("[OK]") {
                    p.success
                } else {
                    p.text2
                };
                Line::from(Span::styled(l.as_str(), Style::default().fg(col)))
            })
            .collect()
    };
    frame.render_widget(Paragraph::new(lines).block(block), area);

    // Render crisp right-aligned [ V 全屏 ] and [ 收起 ] pills on the top border row.
    if area.width >= 26 {
        let full_lbl = if is_zh { " V 全屏 " } else { " V Full " };
        let fold_lbl = if is_zh { " 收起 " } else { " Fold " };
        let fw = UnicodeWidthStr::width(full_lbl) as u16;
        let cw = UnicodeWidthStr::width(fold_lbl) as u16;
        let fold_x = area.x + area.width.saturating_sub(cw + 2);
        let full_x = fold_x.saturating_sub(fw + 1);
        let full_rect = Rect::new(full_x, area.y, fw, 1);
        let fold_rect = Rect::new(fold_x, area.y, cw, 1);
        frame.render_widget(
            Paragraph::new(full_lbl).style(
                Style::default()
                    .bg(p.accent)
                    .fg(p.on_accent)
                    .add_modifier(Modifier::BOLD),
            ),
            full_rect,
        );
        push_hit(st, full_rect, HitAction::OpenFullLogs);
        frame.render_widget(
            Paragraph::new(fold_lbl).style(Style::default().bg(p.surface_alt).fg(p.text2)),
            fold_rect,
        );
        push_hit(st, fold_rect, HitAction::CollapseLogs);
    }
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    frame.render_widget(Block::default().style(Style::default().bg(p.sidebar)), area);

    let log_lbl = if is_zh {
        if st.logs_expanded {
            " G 日志(全屏) "
        } else {
            " G 日志(展开) "
        }
    } else if st.logs_expanded {
        " G Logs(Full) "
    } else {
        " G Logs(Show) "
    };
    let pills: [(&str, HitAction); 8] = [
        (log_lbl, HitAction::ToggleLogs),
        (
            if is_zh {
                " V 全屏日志 "
            } else {
                " V FullLog "
            },
            HitAction::OpenFullLogs,
        ),
        (
            if is_zh { " /命令 " } else { " /Cmd " },
            HitAction::OpenPalette,
        ),
        (
            if is_zh { " T主题 " } else { " TTheme " },
            HitAction::OpenTheme,
        ),
        (
            if is_zh { " L语言 " } else { " LLang " },
            HitAction::ToggleLang,
        ),
        (
            if is_zh { " R刷新 " } else { " RSync " },
            HitAction::RefreshNow,
        ),
        (
            if is_zh { " ?帮助 " } else { " ?Help " },
            HitAction::OpenHelp,
        ),
        (if is_zh { " Q退出 " } else { " QQuit " }, HitAction::Quit),
    ];

    // Pin clickable pills at fixed left coordinates so status_banner updates never shift
    // or clip the log buttons under the user's cursor.
    let mut cur_x = area.x + 1;
    let max_x = area.x + area.width;
    for (label, act) in pills {
        let w = UnicodeWidthStr::width(label) as u16;
        if cur_x + w > max_x {
            break;
        }
        let r = Rect::new(cur_x, area.y, w, 1);
        let style = if act == HitAction::ToggleLogs && st.logs_expanded {
            Style::default()
                .bg(p.accent)
                .fg(p.on_accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().bg(p.surface_alt).fg(p.text2)
        };
        frame.render_widget(Paragraph::new(label).style(style), r);
        push_hit(st, r, act);
        cur_x = cur_x.saturating_add(w + 1);
    }

    if !st.status_banner.is_empty() && cur_x + 4 < max_x {
        let banner_col = if st.status_banner.starts_with("[ERR]") {
            p.danger
        } else if st.status_banner.starts_with("[WARN]") {
            p.warning
        } else if st.status_banner.starts_with("[OK]") {
            p.success
        } else {
            p.info
        };
        let avail = max_x.saturating_sub(cur_x + 1) as usize;
        let short_banner = pad_width(&st.status_banner, avail).trim_end().to_string();
        let bw = (UnicodeWidthStr::width(short_banner.as_str()) as u16)
            .min(max_x.saturating_sub(cur_x + 1));
        if bw > 0 {
            frame.render_widget(
                Paragraph::new(short_banner).style(
                    Style::default()
                        .bg(p.sidebar)
                        .fg(banner_col)
                        .add_modifier(Modifier::BOLD),
                ),
                Rect::new(cur_x + 1, area.y, bw, 1),
            );
        }
    }
}

fn centered_modal_rect(pct_x: u16, pct_y: u16, min_w: u16, min_h: u16, r: Rect) -> Rect {
    let w = ((r.width as u32 * pct_x as u32) / 100)
        .max(min_w as u32)
        .min(r.width as u32) as u16;
    let h = ((r.height as u32 * pct_y as u32) / 100)
        .max(min_h as u32)
        .min(r.height as u32) as u16;
    let x = r.x + r.width.saturating_sub(w) / 2;
    let y = r.y + r.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

fn render_exit_form(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState, form: &ExitFormState) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let min_h = if form.mode == ExitMode::Ssh { 20 } else { 17 };
    let rect = centered_modal_rect(72, 68, 62, min_h, area);
    frame.render_widget(Clear, rect);

    let title = match (form.mode, form.editing_id.is_some(), is_zh) {
        (ExitMode::Ssh, false, true) => "新增 SSH 专属出口",
        (ExitMode::Ssh, true, true) => "编辑 SSH 专属出口",
        (ExitMode::Socks5, false, true) => "新增 SOCKS5 专属出口",
        (ExitMode::Socks5, true, true) => "编辑 SOCKS5 专属出口",
        (ExitMode::Ssh, false, false) => "Add SSH Exit Profile",
        (ExitMode::Ssh, true, false) => "Edit SSH Exit Profile",
        (ExitMode::Socks5, false, false) => "Add SOCKS5 Exit Profile",
        (ExitMode::Socks5, true, false) => "Edit SOCKS5 Exit Profile",
    };
    let block = card_block(title, st, true);
    let inner = block.inner(rect);
    frame.render_widget(block, rect);

    let labels = form.field_labels(is_zh);
    let pw_idx = form.password_field_index();
    let mut y = inner.y;
    for (idx, lbl) in labels.iter().enumerate() {
        if y + 1 >= inner.y + inner.height {
            break;
        }
        let focused = idx == form.focus;
        let is_pass = idx == pw_idx;
        let raw_val = &form.fields[idx];
        let shown = if is_pass {
            if raw_val.is_empty() && form.editing_id.is_some() && form.had_existing_secret {
                if form.clear_existing_secret {
                    if is_zh {
                        "(将清除已保存密码)".into()
                    } else {
                        "(will clear saved secret)".into()
                    }
                } else if is_zh {
                    "(留空则保持原已加密密码不变)".into()
                } else {
                    "(leave blank to keep existing secret)".into()
                }
            } else if raw_val.is_empty() && form.mode == ExitMode::Ssh {
                if is_zh {
                    "(留空走密钥；填密码将自动推公钥免密或直连)".into()
                } else {
                    "(blank = key only; password = auto key-push / login)".into()
                }
            } else {
                raw_val.chars().map(|_| '•').collect()
            }
        } else {
            raw_val.clone()
        };
        let cursor = if focused { "_" } else { "" };
        let field_rect = Rect::new(inner.x, y, inner.width, 1);
        let style = if focused {
            selected_style(st)
        } else {
            Style::default().bg(p.surface_alt).fg(p.text1)
        };
        let line = Line::from(vec![
            Span::styled(
                format!(
                    "{} {}  ",
                    if focused { "▸" } else { " " },
                    pad_width(lbl, 24)
                ),
                Style::default().fg(if focused { p.selection_fg } else { p.text3 }),
            ),
            Span::styled(format!("{shown}{cursor}"), style),
        ]);
        frame.render_widget(Paragraph::new(line).style(style), field_rect);
        push_hit(st, field_rect, HitAction::FormFocusField(idx));
        y = y.saturating_add(2);
    }

    // Optional clear-existing-secret toggle when editing SSH or SOCKS5 with a saved password
    if form.editing_id.is_some()
        && form.had_existing_secret
        && y < inner.y + inner.height.saturating_sub(2)
    {
        let mark = if form.clear_existing_secret {
            "[✓]"
        } else {
            "[ ]"
        };
        let kind_lbl = if form.mode == ExitMode::Ssh {
            "SSH"
        } else {
            "SOCKS5"
        };
        let t_rect = Rect::new(inner.x, y, inner.width, 1);
        let txt = if is_zh {
            format!("  {mark} 点击清除当前已保存的 {kind_lbl} 密码")
        } else {
            format!("  {mark} Click to clear existing saved {kind_lbl} password")
        };
        frame.render_widget(
            Paragraph::new(txt).style(Style::default().fg(p.warning)),
            t_rect,
        );
        push_hit(st, t_rect, HitAction::FormToggleClearPass);
        y = y.saturating_add(1);
    }

    if let Some(ref err) = form.error
        && y < inner.y + inner.height.saturating_sub(1)
    {
        frame.render_widget(
            Paragraph::new(format!("✖ {err}"))
                .style(Style::default().fg(p.danger).add_modifier(Modifier::BOLD)),
            Rect::new(inner.x, y, inner.width, 1),
        );
    }

    // Bottom buttons: [ Save ] [ Cancel ]
    if inner.height >= 2 {
        let by = inner.y + inner.height - 1;
        let save_txt = if is_zh {
            " 保存配置 (Ctrl+S) "
        } else {
            " Save (Ctrl+S) "
        };
        let cancel_txt = if is_zh {
            " 取消 (Esc) "
        } else {
            " Cancel (Esc) "
        };
        let sw = UnicodeWidthStr::width(save_txt) as u16;
        let cw = UnicodeWidthStr::width(cancel_txt) as u16;
        let sr = Rect::new(inner.x, by, sw.min(inner.width), 1);
        frame.render_widget(
            Paragraph::new(save_txt).style(
                Style::default()
                    .bg(p.accent)
                    .fg(p.on_accent)
                    .add_modifier(Modifier::BOLD),
            ),
            sr,
        );
        push_hit(st, sr, HitAction::FormSubmit);
        if inner.x + sw + 2 + cw <= inner.x + inner.width {
            let cr = Rect::new(inner.x + sw + 2, by, cw, 1);
            frame.render_widget(
                Paragraph::new(cancel_txt).style(Style::default().bg(p.surface_alt).fg(p.text2)),
                cr,
            );
            push_hit(st, cr, HitAction::CloseOverlay);
        }
    }
}

fn render_oauth_form(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState, form: &OAuthFormState) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let rect = centered_modal_rect(66, 46, 56, 13, area);
    frame.render_widget(Clear, rect);

    let block = card_block(
        if is_zh {
            "配置 OAuth 客户端凭据（本地加密保存）"
        } else {
            "Configure OAuth Client Credentials"
        },
        st,
        true,
    );
    let inner = block.inner(rect);
    frame.render_widget(block, rect);

    let kind_lbl = match (form.kind, is_zh) {
        (OAuthClientKind::Personal, true) => {
            "当前类型：[ 个人版 Personal ]（点击或 ←/→ 切换为企业版 GCP）"
        }
        (OAuthClientKind::Gcp, true) => {
            "当前类型：[ 企业版 GCP ]（点击或 ←/→ 切换为个人版 Personal）"
        }
        (OAuthClientKind::Personal, false) => {
            "Client Kind: [ Personal ] (Click or ←/→ to switch to GCP)"
        }
        (OAuthClientKind::Gcp, false) => {
            "Client Kind: [ GCP ] (Click or ←/→ to switch to Personal)"
        }
    };
    let kind_rect = Rect::new(inner.x, inner.y, inner.width, 1);
    frame.render_widget(
        Paragraph::new(kind_lbl).style(Style::default().fg(p.accent2).add_modifier(Modifier::BOLD)),
        kind_rect,
    );
    push_hit(st, kind_rect, HitAction::FormToggleOAuthKind);

    let labels = ["Client ID", "Client Secret"];
    let mut y = inner.y + 2;
    for (idx, lbl) in labels.iter().enumerate() {
        if y >= inner.y + inner.height.saturating_sub(2) {
            break;
        }
        let focused = idx == form.focus;
        let shown: String = if idx == 1 {
            form.fields[idx].chars().map(|_| '*').collect()
        } else {
            form.fields[idx].clone()
        };
        let style = if focused {
            selected_style(st)
        } else {
            Style::default().bg(p.surface_alt).fg(p.text1)
        };
        let fr = Rect::new(inner.x, y, inner.width, 1);
        frame.render_widget(
            Paragraph::new(format!(
                "{} {}  {}{}",
                if focused { "▸" } else { " " },
                pad_width(lbl, 14),
                shown,
                if focused { "_" } else { "" }
            ))
            .style(style),
            fr,
        );
        push_hit(st, fr, HitAction::FormFocusField(idx));
        y = y.saturating_add(2);
    }

    if let Some(ref err) = form.error
        && y < inner.y + inner.height.saturating_sub(1)
    {
        frame.render_widget(
            Paragraph::new(format!("✖ {err}")).style(Style::default().fg(p.danger)),
            Rect::new(inner.x, y, inner.width, 1),
        );
    }

    if inner.height >= 2 {
        let by = inner.y + inner.height - 1;
        let save_txt = if is_zh {
            " 加密保存 (Ctrl+S) "
        } else {
            " Save (Ctrl+S) "
        };
        let cancel_txt = if is_zh {
            " 取消 (Esc) "
        } else {
            " Cancel (Esc) "
        };
        let sw = UnicodeWidthStr::width(save_txt) as u16;
        let cw = UnicodeWidthStr::width(cancel_txt) as u16;
        let sr = Rect::new(inner.x, by, sw.min(inner.width), 1);
        frame.render_widget(
            Paragraph::new(save_txt).style(
                Style::default()
                    .bg(p.accent)
                    .fg(p.on_accent)
                    .add_modifier(Modifier::BOLD),
            ),
            sr,
        );
        push_hit(st, sr, HitAction::FormSubmit);
        if inner.x + sw + 2 + cw <= inner.x + inner.width {
            let cr = Rect::new(inner.x + sw + 2, by, cw, 1);
            frame.render_widget(
                Paragraph::new(cancel_txt).style(Style::default().bg(p.surface_alt).fg(p.text2)),
                cr,
            );
            push_hit(st, cr, HitAction::CloseOverlay);
        }
    }
}

fn render_report_view(
    frame: &mut Frame<'_>,
    area: Rect,
    st: &mut TuiState,
    title: &str,
    lines: &[String],
    scroll: usize,
) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let rect = centered_modal_rect(82, 78, 56, 14, area);
    frame.render_widget(Clear, rect);

    let block = card_block(title, st, true);
    let inner = block.inner(rect);
    frame.render_widget(block, rect);

    if inner.height < 3 {
        return;
    }
    let body_rect = Rect::new(inner.x, inner.y, inner.width, inner.height - 2);
    let bar_rect = Rect::new(inner.x, inner.y + inner.height - 1, inner.width, 1);
    st.report_area = Some(body_rect);

    let max_lines = body_rect.height as usize;
    let eff_scroll = scroll.min(lines.len().saturating_sub(max_lines));
    let visible: Vec<Line<'_>> = lines
        .iter()
        .skip(eff_scroll)
        .take(max_lines)
        .map(|l| Line::from(Span::styled(l.as_str(), Style::default().fg(p.text1))))
        .collect();
    frame.render_widget(
        Paragraph::new(visible).wrap(Wrap { trim: false }),
        body_rect,
    );

    let copy_txt = if is_zh {
        " 复制全文 (C) "
    } else {
        " Copy All (C) "
    };
    let close_txt = if is_zh {
        " 关闭 (Esc) "
    } else {
        " Close (Esc) "
    };
    let cw = UnicodeWidthStr::width(copy_txt) as u16;
    let xw = UnicodeWidthStr::width(close_txt) as u16;
    let cr = Rect::new(bar_rect.x, bar_rect.y, cw.min(bar_rect.width), 1);
    frame.render_widget(
        Paragraph::new(copy_txt).style(
            Style::default()
                .bg(p.accent)
                .fg(p.on_accent)
                .add_modifier(Modifier::BOLD),
        ),
        cr,
    );
    push_hit(st, cr, HitAction::ReportCopy);
    if bar_rect.x + cw + 2 + xw <= bar_rect.x + bar_rect.width {
        let xr = Rect::new(bar_rect.x + cw + 2, bar_rect.y, xw, 1);
        frame.render_widget(
            Paragraph::new(close_txt).style(Style::default().bg(p.surface_alt).fg(p.text2)),
            xr,
        );
        push_hit(st, xr, HitAction::CloseOverlay);
    }
}

fn render_command_palette(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState) {
    let p = st.theme.palette;
    let rect = centered_modal_rect(72, 68, 52, 12, area);
    frame.render_widget(Clear, rect);
    let inner = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(4)])
        .split(rect);

    frame.render_widget(
        Paragraph::new(format!("> {}_", st.palette_query)).block(card_block(
            st.i18n.text("palette.title"),
            st,
            true,
        )),
        inner[0],
    );

    let cmds = st.filtered_palette_commands();
    let match_title = format!("{} ({})", st.i18n.text("palette.matches"), cmds.len());
    let block = card_block(match_title, st, false);
    let list_inner = block.inner(inner[1]);
    frame.render_widget(block, inner[1]);

    let vis_h = list_inner.height as usize;
    let top = if st.palette_idx >= vis_h && vis_h > 0 {
        st.palette_idx + 1 - vis_h
    } else {
        0
    };
    for (row_off, (i, c)) in cmds.iter().enumerate().skip(top).take(vis_h).enumerate() {
        let sel = i == st.palette_idx;
        let style = if sel {
            selected_style(st)
        } else {
            Style::default().fg(p.text1)
        };
        let rr = Rect::new(
            list_inner.x,
            list_inner.y + row_off as u16,
            list_inner.width,
            1,
        );
        frame.render_widget(
            Paragraph::new(format!(
                "{} [{}] {}",
                if sel { "▸" } else { " " },
                st.i18n.text(c.section.label_key()),
                st.i18n.text(c.label_key)
            ))
            .style(style),
            rr,
        );
        push_hit(st, rr, HitAction::PaletteSelect(i));
    }
}

fn render_theme_drawer(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let rect = centered_modal_rect(66, 68, 54, 15, area);
    frame.render_widget(Clear, rect);
    let outer = card_block(st.i18n.text("drawer.theme.title"), st, true);
    let inner_area = outer.inner(rect);
    frame.render_widget(outer, rect);

    let v = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(2)])
        .split(inner_area);
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(v[0]);

    let t_block = card_block(st.i18n.text("drawer.palette"), st, !st.theme_tab_style);
    let t_inner = t_block.inner(cols[0]);
    frame.render_widget(t_block, cols[0]);
    for (i, tid) in THEME_IDS.iter().enumerate() {
        if i as u16 >= t_inner.height {
            break;
        }
        let sel = i == st.theme_idx;
        let key = format!("theme.{tid}.name");
        let style = if sel {
            selected_style(st)
        } else {
            Style::default().fg(p.text1)
        };
        let rr = Rect::new(t_inner.x, t_inner.y + i as u16, t_inner.width, 1);
        frame.render_widget(
            Paragraph::new(format!(
                "{} {} ({tid})",
                if sel { "▸" } else { " " },
                st.i18n.text(&key)
            ))
            .style(style),
            rr,
        );
        push_hit(st, rr, HitAction::ThemeSelectPalette(i));
    }

    let s_block = card_block(st.i18n.text("drawer.style"), st, st.theme_tab_style);
    let s_inner = s_block.inner(cols[1]);
    frame.render_widget(s_block, cols[1]);
    for (i, s) in UiStyle::ALL.iter().enumerate() {
        if i as u16 >= s_inner.height {
            break;
        }
        let sel = i == st.style_idx;
        let style = if sel {
            selected_style(st)
        } else {
            Style::default().fg(p.text1)
        };
        let rr = Rect::new(s_inner.x, s_inner.y + i as u16, s_inner.width, 1);
        frame.render_widget(
            Paragraph::new(format!(
                "{} {} ({})",
                if sel { "▸" } else { " " },
                st.i18n.text(s.name_key()),
                s.id()
            ))
            .style(style),
            rr,
        );
        push_hit(st, rr, HitAction::ThemeSelectStyle(i));
    }

    let tr_txt = format!(
        " 透明背景 [B]: {} ",
        if st.config.ui.transparent_bg {
            st.i18n.text("common.enabled")
        } else {
            st.i18n.text("common.disabled")
        }
    );
    let sv_txt = if is_zh {
        " 保存 (Enter) "
    } else {
        " Save (Enter) "
    };
    let cl_txt = if is_zh {
        " 撤销 (Esc) "
    } else {
        " Revert (Esc) "
    };
    let mut bx = v[1].x;
    let by = v[1].y;
    for (txt, tone, act) in [
        (
            tr_txt.as_str(),
            BtnTone::Normal,
            HitAction::ThemeToggleTransparent,
        ),
        (sv_txt, BtnTone::Primary, HitAction::ThemeSave),
        (cl_txt, BtnTone::Normal, HitAction::CloseOverlay),
    ] {
        let w = UnicodeWidthStr::width(txt) as u16;
        if bx + w > v[1].x + v[1].width {
            break;
        }
        let r = Rect::new(bx, by, w, 1);
        let st_btn = match tone {
            BtnTone::Primary => Style::default()
                .bg(p.accent)
                .fg(p.on_accent)
                .add_modifier(Modifier::BOLD),
            _ => Style::default().bg(p.surface_alt).fg(p.text1),
        };
        frame.render_widget(Paragraph::new(txt).style(st_btn), r);
        push_hit(st, r, act);
        bx = bx.saturating_add(w + 2);
    }
}

fn render_secret_card(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState) {
    let p = st.theme.palette;
    let rect = centered_modal_rect(66, 48, 52, 12, area);
    frame.render_widget(Clear, rect);

    let exit_desc = st
        .live_proxy
        .active_exit
        .as_ref()
        .map(|e| {
            let secret_mask = if e.has_secret { "********" } else { "(none)" };
            format!(
                "{} | {} | secret={secret_mask}",
                e.name,
                e.display_endpoint()
            )
        })
        .unwrap_or_else(|| format!("({})", st.i18n.text("common.none")));

    let lines = vec![
        Line::from(Span::styled(
            st.i18n.text("app.tagline"),
            Style::default().fg(p.text2),
        )),
        Line::from(""),
        Line::from(format!(
            "{}: {exit_desc}",
            st.i18n.text("label.active_exit")
        )),
        Line::from(format!(
            "{}: http://127.0.0.1:{}",
            st.i18n.text("label.proxy_client"),
            st.live_proxy.client.mixed_port
        )),
        Line::from(format!(
            "{}: {}",
            st.i18n.text("label.keyring"),
            st.active_keyring_email
                .as_deref()
                .unwrap_or(st.i18n.text("common.none"))
        )),
        Line::from(format!(
            "Vault (DPAPI) : {}",
            st.paths.accounts_vault_file().display()
        )),
        Line::from(format!(
            "Runtime Log   : {}",
            st.paths.runtime_log_file().display()
        )),
    ];
    let block = card_block(st.i18n.text("secret.card.title"), st, true);
    let inner = block.inner(rect);
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: true }).block(block),
        rect,
    );
    if inner.height >= 1 {
        let close_txt = " [ Esc 关闭 ] ";
        let cw = UnicodeWidthStr::width(close_txt) as u16;
        let cr = Rect::new(
            inner.x + inner.width.saturating_sub(cw),
            inner.y + inner.height - 1,
            cw.min(inner.width),
            1,
        );
        frame.render_widget(
            Paragraph::new(close_txt).style(Style::default().bg(p.surface_alt).fg(p.text2)),
            cr,
        );
        push_hit(st, cr, HitAction::CloseOverlay);
    }
}

fn render_plain_copy(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    frame.render_widget(Clear, area);
    frame.render_widget(Block::default().style(Style::default().bg(p.canvas)), area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .split(area);

    let total = st.logs.len();
    let max_lines = rows[1].height as usize;
    let effective_scroll = st.log_scroll.min(total.saturating_sub(max_lines));
    let end = total.saturating_sub(effective_scroll);
    let start = end.saturating_sub(max_lines);

    // 1. Full-screen top status header
    let range_txt = if total == 0 {
        if is_zh {
            "暂无日志".into()
        } else {
            "No logs".into()
        }
    } else if is_zh {
        format!("共 {total} 条 | 显示第 {}-{end} 条", start + 1)
    } else {
        format!("{total} lines | showing {}-{end}", start + 1)
    };
    let scroll_badge = if effective_scroll == 0 {
        (
            if is_zh {
                "[最新底部]"
            } else {
                "[LIVE BOTTOM]"
            }
            .to_string(),
            p.success,
        )
    } else {
        (
            if is_zh {
                format!("[向上回看 -{effective_scroll} 行]")
            } else {
                format!("[SCROLL -{effective_scroll}]")
            },
            p.warning,
        )
    };
    let log_file = st.paths.runtime_log_file().display().to_string();
    let hdr_line = Line::from(vec![
        Span::styled(
            if is_zh {
                " AgDeck 全屏日志 "
            } else {
                " AgDeck Full-Screen Logs "
            },
            Style::default()
                .bg(p.accent)
                .fg(p.on_accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!("  {range_txt}  "), Style::default().fg(p.text1)),
        Span::styled(
            scroll_badge.0,
            Style::default()
                .fg(scroll_badge.1)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(format!("  |  {log_file}"), Style::default().fg(p.text3)),
    ]);
    frame.render_widget(
        Paragraph::new(hdr_line).style(Style::default().bg(p.surface_alt)),
        rows[0],
    );

    // 2. Full-screen color-coded, line-numbered log body
    st.log_area = Some(rows[1]);
    let body_lines: Vec<Line<'_>> = if st.logs.is_empty() {
        vec![Line::from(Span::styled(
            if is_zh {
                "  (当前屏幕暂无日志，可按 L 加载磁盘 runtime.log 历史记录)"
            } else {
                "  (No logs in buffer; press L to load runtime.log history from disk)"
            },
            Style::default().fg(p.text3),
        ))]
    } else {
        st.logs[start..end]
            .iter()
            .enumerate()
            .map(|(off, raw)| {
                let line_no = start + off + 1;
                let col = if raw.contains("[ERR]") || raw.contains("ERROR") || raw.contains("LEAK")
                {
                    p.danger
                } else if raw.contains("[WARN]") || raw.contains("WARN") {
                    p.warning
                } else if raw.contains("[OK]") {
                    p.success
                } else {
                    p.text1
                };
                Line::from(vec![
                    Span::styled(format!("{line_no:>4} │ "), Style::default().fg(p.text3)),
                    Span::styled(raw.as_str(), Style::default().fg(col)),
                ])
            })
            .collect()
    };
    frame.render_widget(
        Paragraph::new(body_lines)
            .wrap(Wrap { trim: false })
            .style(Style::default().bg(p.canvas)),
        rows[1],
    );

    // 3. Full-screen bottom interactive toolbar (mouse + keyboard)
    frame.render_widget(
        Block::default().style(Style::default().bg(p.sidebar)),
        rows[2],
    );
    let pills: [(&str, HitAction, bool); 7] = [
        (
            if is_zh {
                " Esc/V 关闭 "
            } else {
                " Esc/V Close "
            },
            HitAction::CloseOverlay,
            true,
        ),
        (
            if is_zh {
                " B 底部抽屉 "
            } else {
                " B Drawer "
            },
            HitAction::LogBackToDrawer,
            false,
        ),
        (
            if is_zh { " Home 置顶 " } else { " Home Top " },
            HitAction::LogScrollTop,
            false,
        ),
        (
            if is_zh {
                " End 置底 "
            } else {
                " End Bottom "
            },
            HitAction::LogScrollBottom,
            false,
        ),
        (
            if is_zh {
                " Y 复制全部 "
            } else {
                " Y Copy All "
            },
            HitAction::LogCopyAll,
            false,
        ),
        (
            if is_zh {
                " L 读历史 "
            } else {
                " L History "
            },
            HitAction::LogLoadHistory,
            false,
        ),
        (
            if is_zh { " C 清屏 " } else { " C Clear " },
            HitAction::LogClear,
            false,
        ),
    ];
    let mut cur_x = rows[2].x + 1;
    let max_x = rows[2].x + rows[2].width;
    for (lbl, act, primary) in pills {
        let w = UnicodeWidthStr::width(lbl) as u16;
        if cur_x + w > max_x {
            break;
        }
        let r = Rect::new(cur_x, rows[2].y, w, 1);
        let style = if primary {
            Style::default()
                .bg(p.accent)
                .fg(p.on_accent)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().bg(p.surface_alt).fg(p.text2)
        };
        frame.render_widget(Paragraph::new(lbl).style(style), r);
        push_hit(st, r, act);
        cur_x = cur_x.saturating_add(w + 1);
    }
    if !st.status_banner.is_empty() && cur_x + 4 < max_x {
        let avail = max_x.saturating_sub(cur_x + 1) as usize;
        let short = pad_width(&st.status_banner, avail).trim_end().to_string();
        let bw =
            (UnicodeWidthStr::width(short.as_str()) as u16).min(max_x.saturating_sub(cur_x + 1));
        if bw > 0 {
            let col = if st.status_banner.starts_with("[ERR]") {
                p.danger
            } else if st.status_banner.starts_with("[WARN]") {
                p.warning
            } else {
                p.success
            };
            frame.render_widget(
                Paragraph::new(short).style(
                    Style::default()
                        .bg(p.sidebar)
                        .fg(col)
                        .add_modifier(Modifier::BOLD),
                ),
                Rect::new(cur_x + 1, rows[2].y, bw, 1),
            );
        }
    }
}

fn render_help_overlay(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState) {
    let p = st.theme.palette;
    let rect = centered_modal_rect(72, 72, 54, 15, area);
    frame.render_widget(Clear, rect);
    let lines = vec![
        Line::from(Span::styled(
            "鼠标操作（全面支持）",
            Style::default().fg(p.accent).add_modifier(Modifier::BOLD),
        )),
        Line::from(
            "  单击左栏切换页面 | 单击列表查看右侧大白话说明 | 双击或点右侧中文按钮直接执行",
        ),
        Line::from("  鼠标滚轮上下滚动列表、日志与体检报告 | 单击底栏展开日志/切主题/切语言"),
        Line::from(""),
        Line::from(Span::styled(
            "纯键盘双栏操作（无需鼠标，中文输入法下方向键也完全可用）",
            Style::default().fg(p.accent).add_modifier(Modifier::BOLD),
        )),
        Line::from("  ↑ / ↓ (或 j/k)  在左侧列表或右侧按钮网格间上下移动"),
        Line::from(
            "  → 进入右侧操作按钮区 | ← / → 切换按钮 | Enter / 空格 执行 | Esc 或 ← 返回左侧列表",
        ),
        Line::from(
            "  H / 1-5 / Tab / Shift+Tab  切换三大分区 6 页面（通用底座 / Antigravity 专属 / AgDeck 系统）",
        ),
        Line::from("  / 或 Ctrl+K     搜索并执行全部操作"),
        Line::from(
            "  T / L / G(F2) / V / R  外观主题 / 中英文 / 日志(抽屉->全屏->收起) / 直接全屏日志 / 刷新",
        ),
        Line::from("  Shift+S / Y      脱敏凭据信息卡 / 复制全部日志"),
        Line::from(""),
        Line::from(Span::styled(
            "页面直达快捷键（每个右侧按钮左侧 [键] 均有标注）",
            Style::default().fg(p.accent).add_modifier(Modifier::BOLD),
        )),
        Line::from(
            "  出口页: e开启/接管 d断开 n新增SSH m新增SOCKS5 w编辑 Del删 p测IP i体检 Shift+K公钥 f仅锁防漏 x全恢复",
        ),
        Line::from(
            "  账号页: Enter切号  c捕获  a个人登录  A企业登录  n别名  b绑出口  o配OAuth  u恢复备份  Del移除",
        ),
        Line::from(
            "  补丁页: Enter解锁资格  p全部解锁  o Orchestrator隐藏模型解限(可选)  u备份还原  f重扫",
        ),
        Line::from("  系统页: e启动/退出系统托盘  a开关自动拉起托盘  b开关开机自启托盘"),
    ];
    let block = card_block(st.i18n.text("help.overlay.title"), st, true);
    let inner = block.inner(rect);
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: true }).block(block),
        rect,
    );
    if inner.height >= 1 {
        let close_txt = " [ 关闭 (Esc) ] ";
        let cw = UnicodeWidthStr::width(close_txt) as u16;
        let cr = Rect::new(
            inner.x + inner.width.saturating_sub(cw),
            inner.y + inner.height - 1,
            cw.min(inner.width),
            1,
        );
        frame.render_widget(
            Paragraph::new(close_txt).style(Style::default().bg(p.surface_alt).fg(p.text2)),
            cr,
        );
        push_hit(st, cr, HitAction::CloseOverlay);
    }
}

fn render_confirm_modal(frame: &mut Frame<'_>, area: Rect, st: &mut TuiState, detail: &str) {
    let p = st.theme.palette;
    let rect = centered_modal_rect(62, 34, 52, 10, area);
    frame.render_widget(Clear, rect);
    let block = card_block(st.i18n.text("confirm.title"), st, true);
    let inner = block.inner(rect);
    frame.render_widget(block, rect);

    if inner.height < 2 {
        return;
    }
    let body = Rect::new(inner.x, inner.y, inner.width, inner.height - 2);
    frame.render_widget(
        Paragraph::new(detail)
            .style(Style::default().fg(p.text1))
            .wrap(Wrap { trim: true }),
        body,
    );

    let by = inner.y + inner.height - 1;
    let yes_txt = format!(" [Y / Enter] {} ", st.i18n.text("common.confirm"));
    let no_txt = format!(" [N / Esc] {} ", st.i18n.text("common.cancel"));
    let yw = UnicodeWidthStr::width(yes_txt.as_str()) as u16;
    let nw = UnicodeWidthStr::width(no_txt.as_str()) as u16;
    let yr = Rect::new(inner.x, by, yw.min(inner.width), 1);
    frame.render_widget(
        Paragraph::new(yes_txt).style(
            Style::default()
                .bg(p.danger)
                .fg(p.on_accent)
                .add_modifier(Modifier::BOLD),
        ),
        yr,
    );
    push_hit(st, yr, HitAction::ConfirmYes);
    if inner.x + yw + 3 + nw <= inner.x + inner.width {
        let nr = Rect::new(inner.x + yw + 3, by, nw, 1);
        frame.render_widget(
            Paragraph::new(no_txt).style(Style::default().bg(p.surface_alt).fg(p.text2)),
            nr,
        );
        push_hit(st, nr, HitAction::ConfirmNo);
    }
}

fn render_input_modal(
    frame: &mut Frame<'_>,
    area: Rect,
    st: &mut TuiState,
    prompt: &str,
    hint: &str,
    value: &str,
    masked: bool,
) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let rect = centered_modal_rect(66, 36, 56, 11, area);
    frame.render_widget(Clear, rect);
    let block = card_block(st.i18n.text("input.title"), st, true);
    let inner = block.inner(rect);
    frame.render_widget(block, rect);

    if inner.height < 4 {
        return;
    }
    let display_val = if masked {
        let len = value.chars().count();
        if len == 0 {
            String::new()
        } else {
            let stars = "•".repeat(len.min(28));
            if is_zh {
                format!("{stars}  ({len} 字符)")
            } else {
                format!("{stars}  ({len} chars)")
            }
        }
    } else {
        value.to_string()
    };
    let lines = vec![
        Line::from(Span::styled(
            prompt,
            Style::default().fg(p.accent).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(hint, Style::default().fg(p.text3))),
        Line::from(""),
        Line::from(Span::styled(
            format!("> {display_val}_"),
            Style::default()
                .bg(p.surface_alt)
                .fg(p.text1)
                .add_modifier(Modifier::BOLD),
        )),
    ];
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: true }),
        Rect::new(
            inner.x,
            inner.y,
            inner.width,
            inner.height.saturating_sub(2),
        ),
    );

    let by = inner.y + inner.height - 1;
    let ok_txt = if is_zh {
        " 确认提交 (Enter) "
    } else {
        " Submit (Enter) "
    };
    let cl_txt = if is_zh {
        " 取消 (Esc) "
    } else {
        " Cancel (Esc) "
    };
    let ow = UnicodeWidthStr::width(ok_txt) as u16;
    let cw = UnicodeWidthStr::width(cl_txt) as u16;
    let or = Rect::new(inner.x, by, ow.min(inner.width), 1);
    frame.render_widget(
        Paragraph::new(ok_txt).style(
            Style::default()
                .bg(p.accent)
                .fg(p.on_accent)
                .add_modifier(Modifier::BOLD),
        ),
        or,
    );
    push_hit(st, or, HitAction::FormSubmit);
    if inner.x + ow + 2 + cw <= inner.x + inner.width {
        let cr = Rect::new(inner.x + ow + 2, by, cw, 1);
        frame.render_widget(
            Paragraph::new(cl_txt).style(Style::default().bg(p.surface_alt).fg(p.text2)),
            cr,
        );
        push_hit(st, cr, HitAction::CloseOverlay);
    }
}

fn render_oauth_login_wait(
    frame: &mut Frame<'_>,
    area: Rect,
    st: &mut TuiState,
    wait: &OAuthLoginWaitState,
) {
    let p = st.theme.palette;
    let is_zh = st.is_zh();
    let rect = centered_modal_rect(76, 56, 62, 15, area);
    frame.render_widget(Clear, rect);
    let kind_lbl = match (wait.kind, is_zh) {
        (OAuthClientKind::Personal, true) => "个人版",
        (OAuthClientKind::Gcp, true) => "企业版 GCP",
        (OAuthClientKind::Personal, false) => "Personal",
        (OAuthClientKind::Gcp, false) => "GCP",
    };
    let title = if is_zh {
        format!("Google OAuth 授权登录（{kind_lbl} · 自动回调 / 手动粘贴并行）")
    } else {
        format!("Google OAuth Login ({kind_lbl} · Auto Callback / Manual Paste)")
    };
    let block = card_block(title, st, true);
    let inner = block.inner(rect);
    frame.render_widget(block, rect);

    if inner.height < 6 {
        return;
    }

    let spin = SPINNER[st.spinner_tick % SPINNER.len()];
    let status_line = if wait.submitting {
        if is_zh {
            format!("[{spin}] 已收到授权码，正在严格经本地代理向 Google 换取令牌并拉取额度...")
        } else {
            format!("[{spin}] Code received; exchanging token & fetching quota via proxy...")
        }
    } else if is_zh {
        format!(
            "[{spin}] 正在监听本地回调 {} — 完成浏览器授权将自动入库",
            wait.redirect_uri
        )
    } else {
        format!(
            "[{spin}] Listening on {} — browser callback completes automatically",
            wait.redirect_uri
        )
    };

    let url_preview: String = if wait.auth_url.chars().count() > 140 {
        format!("{}…", wait.auth_url.chars().take(138).collect::<String>())
    } else {
        wait.auth_url.clone()
    };

    let mut lines = vec![
        Line::from(Span::styled(
            status_line,
            Style::default().fg(p.accent).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(Span::styled(
            if is_zh {
                "授权链接（可复制后在其他浏览器或隐身窗口打开）："
            } else {
                "Authorization URL (copy to open in any browser or incognito window):"
            },
            Style::default().fg(p.text3),
        )),
        Line::from(Span::styled(url_preview, Style::default().fg(p.info))),
        Line::from(""),
        Line::from(Span::styled(
            if is_zh {
                "或手动粘贴跳转后的回调完整 URL / 授权 code 并按 Enter 提交："
            } else {
                "Or paste the redirected callback URL / bare code below and press Enter:"
            },
            Style::default().fg(p.text2),
        )),
        Line::from(Span::styled(
            format!("> {}_", wait.manual_input),
            Style::default()
                .bg(p.surface_alt)
                .fg(p.text1)
                .add_modifier(Modifier::BOLD),
        )),
    ];
    if let Some(ref err) = wait.error {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("[!] {err}"),
            Style::default().fg(p.danger).add_modifier(Modifier::BOLD),
        )));
    }

    let body_h = inner.height.saturating_sub(2);
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: true }),
        Rect::new(inner.x, inner.y, inner.width, body_h),
    );

    let by = inner.y + inner.height - 1;
    let buttons = [
        (
            if is_zh {
                " 提交回调/Code (Enter) "
            } else {
                " Submit Code (Enter) "
            },
            BtnTone::Primary,
            HitAction::FormSubmit,
        ),
        (
            if is_zh {
                " 复制链接 (Ctrl+U) "
            } else {
                " Copy URL (Ctrl+U) "
            },
            BtnTone::Normal,
            HitAction::OAuthCopyUrl,
        ),
        (
            if is_zh {
                " 重开浏览器 (Ctrl+O) "
            } else {
                " Open Browser (Ctrl+O) "
            },
            BtnTone::Normal,
            HitAction::OAuthOpenBrowser,
        ),
        (
            if is_zh {
                " 取消 (Esc) "
            } else {
                " Cancel (Esc) "
            },
            BtnTone::Danger,
            HitAction::CloseOverlay,
        ),
    ];

    let mut bx = inner.x;
    for (txt, tone, act) in buttons {
        let w = UnicodeWidthStr::width(txt) as u16;
        if bx + w > inner.x + inner.width {
            break;
        }
        let r = Rect::new(bx, by, w, 1);
        let style = match tone {
            BtnTone::Primary => Style::default()
                .bg(p.accent)
                .fg(p.on_accent)
                .add_modifier(Modifier::BOLD),
            BtnTone::Danger => Style::default()
                .bg(p.danger)
                .fg(p.on_accent)
                .add_modifier(Modifier::BOLD),
            _ => Style::default().bg(p.surface_alt).fg(p.text1),
        };
        frame.render_widget(Paragraph::new(txt).style(style), r);
        push_hit(st, r, act);
        bx = bx.saturating_add(w + 2);
    }
}
