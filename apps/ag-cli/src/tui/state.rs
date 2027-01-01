use crate::target_patch_overrides;
use crate::theme::{ResolvedTheme, THEME_IDS, UiStyle};
use anyhow::Result;
use app_core::{
    AccountQuotaSnapshot, AccountSortMode, AccountStore, AppConfig, AppPaths, ExitMode,
    ExitProfile, I18n, OAuthClientKind, ProxyMode, QuotaCacheFile, SecretStore,
};
use patcher_core::{PatchCache, TargetInspection, TargetKind};
use proxy_core::{ExitLinkState, ProxyLiveSnapshot, RouteState, sample_live_status};
use ratatui::layout::Rect;
use runtime_core::{PowertoolsStatus, ShortcutStatus, TrayStatus, UpdateCheckCache};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Sender;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Overview,
    Exits,
    Accounts,
    Patcher,
    Launch,
    Settings,
}

impl Section {
    pub const ALL: [Self; 6] = [
        Self::Overview,
        Self::Exits,
        Self::Accounts,
        Self::Patcher,
        Self::Launch,
        Self::Settings,
    ];

    pub fn label_key(self) -> &'static str {
        match self {
            Self::Overview => "nav.overview",
            Self::Exits => "nav.exits",
            Self::Accounts => "nav.accounts",
            Self::Patcher => "nav.patcher",
            Self::Launch => "nav.launch",
            Self::Settings => "nav.settings",
        }
    }

    pub fn group_header_key(self) -> Option<&'static str> {
        match self {
            Self::Overview => Some("nav.group.core"),
            Self::Accounts => Some("nav.group.antigravity"),
            Self::Settings => Some("nav.group.system"),
            _ => None,
        }
    }

    pub fn is_antigravity_zone(self) -> bool {
        matches!(self, Self::Accounts | Self::Patcher | Self::Launch)
    }

    pub fn shortcut_label(self) -> &'static str {
        match self {
            Self::Overview => "H",
            Self::Exits => "1",
            Self::Accounts => "2",
            Self::Patcher => "3",
            Self::Launch => "4",
            Self::Settings => "5",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputKind {
    RenameAccount { email: String },
    BindAccountExit { email: String },
    ImportRefreshToken,
    SetMixedPort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthLoginWaitState {
    pub kind: OAuthClientKind,
    pub auth_url: String,
    pub redirect_uri: String,
    pub expected_state: String,
    pub manual_input: String,
    pub submitting: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitFormState {
    pub mode: ExitMode,
    /// `Some(id)` when editing an existing exit profile; `None` when adding a new profile.
    pub editing_id: Option<String>,
    pub had_existing_secret: bool,
    pub clear_existing_secret: bool,
    /// Fields:
    /// - SSH (6):    [name, host, port, user, local_port, ssh_pass]
    /// - SOCKS5 (5): [name, host, port, user, pass]
    pub fields: Vec<String>,
    pub focus: usize,
    pub error: Option<String>,
}

impl ExitFormState {
    pub fn new_ssh() -> Self {
        Self {
            mode: ExitMode::Ssh,
            editing_id: None,
            had_existing_secret: false,
            clear_existing_secret: false,
            fields: vec![
                String::new(),
                String::new(),
                "22".into(),
                "root".into(),
                "17891".into(),
                String::new(),
            ],
            focus: 0,
            error: None,
        }
    }

    pub fn new_socks5() -> Self {
        Self {
            mode: ExitMode::Socks5,
            editing_id: None,
            had_existing_secret: false,
            clear_existing_secret: false,
            fields: vec![
                String::new(),
                String::new(),
                "1080".into(),
                String::new(),
                String::new(),
            ],
            focus: 0,
            error: None,
        }
    }

    pub fn from_existing(profile: &ExitProfile) -> Self {
        let fields = match profile.mode {
            ExitMode::Ssh => vec![
                profile.name.clone(),
                profile.host.clone(),
                profile.port.to_string(),
                profile.user.clone(),
                profile.local_port.to_string(),
                String::new(),
            ],
            ExitMode::Socks5 => vec![
                profile.name.clone(),
                profile.host.clone(),
                profile.port.to_string(),
                profile.user.clone(),
                String::new(),
            ],
        };
        Self {
            mode: profile.mode,
            editing_id: Some(profile.id.clone()),
            had_existing_secret: profile.has_secret,
            clear_existing_secret: false,
            fields,
            focus: 1, // Focus directly on Host/IP when editing!
            error: None,
        }
    }

    pub fn field_count(&self) -> usize {
        self.fields.len()
    }

    pub fn password_field_index(&self) -> usize {
        match self.mode {
            ExitMode::Ssh => 5,
            ExitMode::Socks5 => 4,
        }
    }

    pub fn field_labels(&self, is_zh: bool) -> &'static [&'static str] {
        match (self.mode, is_zh) {
            (ExitMode::Ssh, true) => &[
                "出口名称",
                "VPS 地址 / IP",
                "SSH 端口",
                "SSH 用户名",
                "本地转发端口",
                "SSH 密码（可选，自动免密）",
            ],
            (ExitMode::Ssh, false) => &[
                "Profile Name",
                "VPS Host / IP",
                "SSH Port",
                "SSH User",
                "Local SOCKS Port",
                "SSH Password (optional)",
            ],
            (ExitMode::Socks5, true) => &[
                "出口名称",
                "服务器地址 / IP",
                "SOCKS5 端口",
                "用户名（可选）",
                "密码（可选，自动遮罩）",
            ],
            (ExitMode::Socks5, false) => &[
                "Profile Name",
                "Server Host / IP",
                "SOCKS5 Port",
                "Username (optional)",
                "Password (optional, masked)",
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthFormState {
    pub kind: OAuthClientKind,
    /// [client_id, client_secret]
    pub fields: [String; 2],
    pub focus: usize,
    pub error: Option<String>,
}

impl OAuthFormState {
    pub fn new(kind: OAuthClientKind, existing_id: String) -> Self {
        Self {
            kind,
            fields: [existing_id, String::new()],
            focus: 0,
            error: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Overlay {
    None,
    CommandPalette,
    ThemeDrawer {
        prev_theme: String,
        prev_style: String,
        prev_transparent: bool,
    },
    SecretCard,
    PlainCopyView,
    Help,
    Confirm {
        detail: String,
        cmd_id: String,
    },
    Input {
        kind: InputKind,
        prompt: String,
        hint: String,
        value: String,
    },
    ExitForm(ExitFormState),
    OAuthForm(OAuthFormState),
    OAuthLoginWait(OAuthLoginWaitState),
    ReportView {
        title: String,
        lines: Vec<String>,
        scroll: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HitAction {
    Nav(Section),
    SelectItem(usize),
    RunCommand(String),
    ToggleLogs,
    OpenFullLogs,
    CollapseLogs,
    LogBackToDrawer,
    LogScrollTop,
    LogScrollBottom,
    LogCopyAll,
    LogLoadHistory,
    LogClear,
    OpenPalette,
    OpenTheme,
    ToggleLang,
    RefreshNow,
    OpenHelp,
    Quit,
    CloseOverlay,
    ConfirmYes,
    ConfirmNo,
    FormFocusField(usize),
    FormToggleClearPass,
    FormToggleOAuthKind,
    FormSubmit,
    OAuthCopyUrl,
    OAuthOpenBrowser,
    ReportCopy,
    PaletteSelect(usize),
    ThemeSelectPalette(usize),
    ThemeSelectStyle(usize),
    ThemeToggleTransparent,
    ThemeSave,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaneFocus {
    List,
    Actions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BtnTone {
    Primary,
    Normal,
    Warn,
    Danger,
}

#[derive(Debug, Clone)]
pub struct ActionButtonSpec {
    pub shortcut: Option<&'static str>,
    pub label: String,
    pub cmd_id: String,
    pub accent: BtnTone,
}

impl ActionButtonSpec {
    /// Equal display width whether focused (`▸...◂`) or unfocused (` ... `) so arrow-key focus
    /// movement never causes button wrapping/reflow jitter.
    pub fn display_text(&self, focused: bool) -> String {
        let base = match self.shortcut {
            Some(k) => format!("[{k}] {}", self.label),
            None => self.label.clone(),
        };
        if focused {
            format!("▸{base}◂")
        } else {
            format!(" {base} ")
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClickRegion {
    pub rect: Rect,
    pub action: HitAction,
}

/// Selectable rows inside `[1] 出口与防漏`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitsItem {
    ModeDirectLocal,
    ModeFailClosed,
    ExitProfile(usize),
    AutoReconnectToggle,
    PinGoogle,
    PinClaude,
    PinChatGpt,
    PinSaas,
    ClientTypeCycle,
    MixedPortConfig,
}

/// Selectable rows inside `[2] 账号与切号`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountsItem {
    Account(usize),
    HotSwitchToggle,
    AutoRefreshCycle,
    SortModeCycle,
    DeviceRestoreBaseline,
}

/// Selectable rows inside Antigravity-exclusive `[4] 免 TUN 启动`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchItem {
    LaunchApp,
    LaunchAppMonitor,
    LaunchIde,
    LaunchIdeMonitor,
    ShortcutAppCreate,
    ShortcutAppRemove,
    ShortcutIdeCreate,
    ShortcutIdeRemove,
    ToggleHttp1,
    ToggleTelemetry,
    ToggleTurbo,
    SyncPowertools,
}

impl LaunchItem {
    pub const ALL: [Self; 12] = [
        Self::LaunchApp,
        Self::LaunchAppMonitor,
        Self::LaunchIde,
        Self::LaunchIdeMonitor,
        Self::ShortcutAppCreate,
        Self::ShortcutAppRemove,
        Self::ShortcutIdeCreate,
        Self::ShortcutIdeRemove,
        Self::ToggleHttp1,
        Self::ToggleTelemetry,
        Self::ToggleTurbo,
        Self::SyncPowertools,
    ];

    pub fn cmd_id(self) -> &'static str {
        match self {
            Self::LaunchApp => "launch.app",
            Self::LaunchAppMonitor => "launch.app.monitor",
            Self::LaunchIde => "launch.ide",
            Self::LaunchIdeMonitor => "launch.ide.monitor",
            Self::ShortcutAppCreate => "launch.shortcut.app",
            Self::ShortcutAppRemove => "launch.shortcut.app_rm",
            Self::ShortcutIdeCreate => "launch.shortcut.ide",
            Self::ShortcutIdeRemove => "launch.shortcut.ide_rm",
            Self::ToggleHttp1 => "launch.http1",
            Self::ToggleTelemetry => "launch.telemetry",
            Self::ToggleTurbo => "launch.turbo",
            Self::SyncPowertools => "launch.powertools",
        }
    }
}

/// Selectable rows inside AgDeck System `[5] 托盘与设置`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsItem {
    TrayToggleRunning,
    TrayAutoStartWithTui,
    TrayWindowsAutostart,
    CheckUpdates,
    ApplyUpdate,
    ToggleAutoUpdate,
    OpenTheme,
    ToggleLang,
    OpenSecretCard,
    ToggleLogs,
}

impl SettingsItem {
    pub const ALL: [Self; 10] = [
        Self::TrayToggleRunning,
        Self::TrayAutoStartWithTui,
        Self::TrayWindowsAutostart,
        Self::CheckUpdates,
        Self::ApplyUpdate,
        Self::ToggleAutoUpdate,
        Self::OpenTheme,
        Self::ToggleLang,
        Self::OpenSecretCard,
        Self::ToggleLogs,
    ];

    pub fn cmd_id(self) -> &'static str {
        match self {
            Self::TrayToggleRunning => "tray.toggle_running",
            Self::TrayAutoStartWithTui => "tray.toggle_auto",
            Self::TrayWindowsAutostart => "tray.toggle_autostart",
            Self::CheckUpdates => "update.check",
            Self::ApplyUpdate => "update.apply",
            Self::ToggleAutoUpdate => "update.toggle_auto",
            Self::OpenTheme => "ui.theme",
            Self::ToggleLang => "ui.lang",
            Self::OpenSecretCard => "ui.secret_card",
            Self::ToggleLogs => "ui.toggle_logs",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuiRelaunchRequest {
    pub cli_exe: PathBuf,
    pub banner: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerSeverity {
    Ok,
    Info,
    Warning,
    Danger,
}

#[derive(Debug, Clone)]
pub struct DiagnosticBanner {
    pub severity: BannerSeverity,
    pub message: String,
    pub action_label: Option<String>,
    pub action_cmd: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PaletteCommand {
    pub id: &'static str,
    pub label_key: &'static str,
    pub section: Section,
}

pub fn builtin_commands() -> Vec<PaletteCommand> {
    vec![
        PaletteCommand {
            id: "exit.enable",
            label_key: "action.exit.enable",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.takeover",
            label_key: "action.exit.takeover",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.disable",
            label_key: "action.exit.disable",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.auto_reconnect",
            label_key: "action.exit.auto_reconnect",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.rules",
            label_key: "action.exit.rules_only",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.probe",
            label_key: "action.exit.probe",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.aicheck",
            label_key: "action.exit.ai_check",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.add_ssh",
            label_key: "action.exit.add",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.add_socks5",
            label_key: "action.exit.add_socks5",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.edit",
            label_key: "action.exit.edit",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.delete",
            label_key: "action.exit.delete",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.init_ssh_key",
            label_key: "action.exit.init_ssh_key",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.proxy_mode",
            label_key: "action.exit.proxy_mode",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.client_type",
            label_key: "action.exit.client_type",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.mixed_port",
            label_key: "action.exit.mixed_port",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.pin.google",
            label_key: "action.exit.pin_google",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.pin.claude",
            label_key: "action.exit.pin_claude",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.pin.chatgpt",
            label_key: "action.exit.pin_chatgpt",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.pin.saas",
            label_key: "action.exit.pin_saas",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "exit.restore",
            label_key: "action.exit.restore_all",
            section: Section::Exits,
        },
        PaletteCommand {
            id: "account.switch",
            label_key: "action.account.switch",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.switch_offline",
            label_key: "action.account.switch_offline",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.refresh_quota",
            label_key: "action.account.refresh_quota",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.refresh_all_quota",
            label_key: "action.account.refresh_all_quota",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.probe_ban",
            label_key: "action.account.probe_ban",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.capture",
            label_key: "action.account.capture",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.login.personal",
            label_key: "action.account.login_personal",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.login.gcp",
            label_key: "action.account.login_gcp",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.import_token",
            label_key: "action.account.import_token",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.device.regen",
            label_key: "action.account.device_regen",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.device.capture",
            label_key: "action.account.device_capture",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.device.restore",
            label_key: "action.account.device_restore",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.copy_action_url",
            label_key: "action.account.copy_action_url",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.rename",
            label_key: "action.account.rename",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.bind_exit",
            label_key: "action.account.bind_exit",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.oauth_set",
            label_key: "action.account.oauth_set",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.delete",
            label_key: "action.account.delete",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "account.restore",
            label_key: "action.account.restore",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "launch.hot_switch",
            label_key: "action.launch.toggle_hot_switch",
            section: Section::Accounts,
        },
        PaletteCommand {
            id: "patch.refresh",
            label_key: "action.patch.refresh",
            section: Section::Patcher,
        },
        PaletteCommand {
            id: "patch.apply",
            label_key: "action.patch.apply",
            section: Section::Patcher,
        },
        PaletteCommand {
            id: "patch.apply_all",
            label_key: "action.patch.apply_all",
            section: Section::Patcher,
        },
        PaletteCommand {
            id: "patch.orch",
            label_key: "action.patch.orchestrator",
            section: Section::Patcher,
        },
        PaletteCommand {
            id: "patch.restore",
            label_key: "action.patch.restore",
            section: Section::Patcher,
        },
        PaletteCommand {
            id: "launch.app",
            label_key: "action.launch.app",
            section: Section::Launch,
        },
        PaletteCommand {
            id: "launch.app.monitor",
            label_key: "action.launch.app_monitor",
            section: Section::Launch,
        },
        PaletteCommand {
            id: "launch.ide",
            label_key: "action.launch.ide",
            section: Section::Launch,
        },
        PaletteCommand {
            id: "launch.ide.monitor",
            label_key: "action.launch.ide_monitor",
            section: Section::Launch,
        },
        PaletteCommand {
            id: "launch.shortcut.app",
            label_key: "action.launch.shortcut_app",
            section: Section::Launch,
        },
        PaletteCommand {
            id: "launch.shortcut.app_rm",
            label_key: "action.launch.shortcut_app_rm",
            section: Section::Launch,
        },
        PaletteCommand {
            id: "launch.shortcut.ide",
            label_key: "action.launch.shortcut_ide",
            section: Section::Launch,
        },
        PaletteCommand {
            id: "launch.shortcut.ide_rm",
            label_key: "action.launch.shortcut_ide_rm",
            section: Section::Launch,
        },
        PaletteCommand {
            id: "launch.http1",
            label_key: "action.launch.toggle_http1",
            section: Section::Launch,
        },
        PaletteCommand {
            id: "launch.telemetry",
            label_key: "action.launch.toggle_telemetry",
            section: Section::Launch,
        },
        PaletteCommand {
            id: "launch.turbo",
            label_key: "action.launch.toggle_turbo",
            section: Section::Launch,
        },
        PaletteCommand {
            id: "launch.powertools",
            label_key: "action.launch.sync_powertools",
            section: Section::Launch,
        },
        PaletteCommand {
            id: "tray.toggle_running",
            label_key: "action.tray.toggle_running",
            section: Section::Settings,
        },
        PaletteCommand {
            id: "tray.toggle_auto",
            label_key: "action.tray.toggle_auto",
            section: Section::Settings,
        },
        PaletteCommand {
            id: "tray.toggle_autostart",
            label_key: "action.tray.toggle_autostart",
            section: Section::Settings,
        },
        PaletteCommand {
            id: "update.check",
            label_key: "action.update.check",
            section: Section::Settings,
        },
        PaletteCommand {
            id: "update.apply",
            label_key: "action.update.apply",
            section: Section::Settings,
        },
        PaletteCommand {
            id: "update.open",
            label_key: "action.update.open",
            section: Section::Settings,
        },
        PaletteCommand {
            id: "update.toggle_auto",
            label_key: "action.update.toggle_auto",
            section: Section::Settings,
        },
        PaletteCommand {
            id: "ui.toggle_logs",
            label_key: "action.ui.toggle_logs",
            section: Section::Settings,
        },
        PaletteCommand {
            id: "ui.full_logs",
            label_key: "action.ui.full_logs",
            section: Section::Settings,
        },
    ]
}

pub const OVERVIEW_QUICK_COUNT: usize = 5;

pub struct TuiState {
    pub paths: AppPaths,
    pub custom_data_dir: Option<PathBuf>,
    pub config: AppConfig,
    pub secrets: SecretStore,
    pub accounts: AccountStore,
    pub quotas: QuotaCacheFile,
    pub device_baseline_exists: bool,
    pub oauth_manual_tx: Option<Sender<String>>,
    pub oauth_cancel: Option<Arc<AtomicBool>>,
    pub i18n: I18n,
    pub theme: ResolvedTheme,
    pub section: Section,
    pub overlay: Overlay,
    pub sidebar_collapsed: bool,
    pub logs_expanded: bool,
    pub busy: bool,
    pub busy_label: String,
    pub spinner_tick: usize,
    pub status_banner: String,
    pub poll_gen: u64,
    pub pending_refresh: Option<bool>,

    pub live_proxy: ProxyLiveSnapshot,
    pub active_keyring_email: Option<String>,
    pub patch_targets: Vec<TargetInspection>,
    pub app_shortcut: Option<ShortcutStatus>,
    pub ide_shortcut: Option<ShortcutStatus>,
    pub powertools: Option<PowertoolsStatus>,
    pub tray_status: TrayStatus,
    pub update_info: Option<UpdateCheckCache>,

    pub sel_overview: usize,
    pub sel_exit: usize,
    pub sel_account: usize,
    pub sel_launch: usize,
    pub sel_patch: usize,
    pub sel_settings: usize,
    /// Active keyboard focus pane (`List` on left vs `Actions` button grid on right / top banner).
    pub pane_focus: PaneFocus,
    /// Highlighted button index when `pane_focus == PaneFocus::Actions`.
    pub sel_action_btn: usize,
    /// Per-frame `(row_y, center_x)` of rendered action buttons for intuitive 2D Up/Down arrow navigation.
    pub action_btn_positions: Vec<(u16, u16)>,
    /// Remembered last selected exit profile index so right-pane Edit/Delete still target it even when cursor moves to pins.
    pub focused_exit_profile: usize,
    /// Remembered last selected account index so right-pane actions still target it when cursor is on hot-switch toggle.
    pub focused_account_idx: usize,
    pub log_scroll: usize,

    pub palette_query: String,
    pub palette_idx: usize,
    pub theme_tab_style: bool,
    pub theme_idx: usize,
    pub style_idx: usize,
    pub logs: Vec<String>,
    pub should_quit: bool,
    pub relaunch_request: Option<TuiRelaunchRequest>,

    /// Per-frame registered clickable hitboxes & scroll areas for full mouse interaction.
    pub click_regions: Vec<ClickRegion>,
    pub list_area: Option<Rect>,
    pub log_area: Option<Rect>,
    pub report_area: Option<Rect>,
}

impl TuiState {
    pub fn load(
        paths: AppPaths,
        custom_data_dir: Option<PathBuf>,
        config: AppConfig,
        secrets: SecretStore,
        i18n: I18n,
        theme_override: Option<&str>,
        style_override: Option<&str>,
    ) -> Self {
        let accounts = account_core::load_vault(&paths).unwrap_or_default();
        let quotas = QuotaCacheFile::load_or_default(&paths);
        let device_baseline_exists = account_core::load_device_baseline(&paths).is_some();
        let theme_id = theme_override.unwrap_or(&config.ui.theme);
        let style_id = style_override.unwrap_or(&config.ui.style);
        let theme = ResolvedTheme::resolve(theme_id, style_id, config.ui.transparent_bg);
        let live_proxy = sample_live_status(&paths, &config, &secrets, false);
        let active_keyring_email = account_core::read_active_email();

        let mut pcache = PatchCache::load_or_default(&paths.patch_cache_file());
        let overrides = target_patch_overrides(&config);
        let patch_targets = pcache.inspect_all(&overrides, false);
        pcache.save(&paths.patch_cache_file());

        let app_shortcut = runtime_core::inspect_shortcut(runtime_core::LaunchTarget::App).ok();
        let ide_shortcut = runtime_core::inspect_shortcut(runtime_core::LaunchTarget::Ide).ok();
        let proxy_url = format!("http://127.0.0.1:{}", live_proxy.client.mixed_port);
        let powertools = Some(runtime_core::inspect_powertools_proxy(
            &proxy_url,
            runtime_core::effective_bypass_csv(config.proxy.bypass_telemetry),
            config.targets.force_http1,
        ));
        let tray_status = runtime_core::inspect_tray_status(&paths);
        let update_info = UpdateCheckCache::load_cached(&paths);

        let theme_idx = THEME_IDS
            .iter()
            .position(|&t| t == theme.theme_id)
            .unwrap_or(1);
        let style_idx = UiStyle::ALL
            .iter()
            .position(|&s| s == theme.style)
            .unwrap_or(0);

        let sidebar_collapsed = config.ui.sidebar_collapsed;
        let data_root_str = paths.root().display().to_string();

        let mut state = Self {
            paths,
            custom_data_dir,
            config,
            secrets,
            accounts,
            quotas,
            device_baseline_exists,
            oauth_manual_tx: None,
            oauth_cancel: None,
            i18n,
            theme,
            section: Section::Overview,
            overlay: Overlay::None,
            sidebar_collapsed,
            // Collapse logs by default so primary cards own the viewport (expands on error or G/click).
            logs_expanded: false,
            busy: false,
            busy_label: String::new(),
            spinner_tick: 0,
            status_banner: String::new(),
            poll_gen: 0,
            pending_refresh: None,
            live_proxy,
            active_keyring_email,
            patch_targets,
            app_shortcut,
            ide_shortcut,
            powertools,
            tray_status,
            update_info,
            sel_overview: 0,
            sel_exit: 0,
            sel_account: 0,
            sel_launch: 0,
            sel_patch: 0,
            sel_settings: 0,
            pane_focus: PaneFocus::List,
            sel_action_btn: 0,
            action_btn_positions: Vec::new(),
            focused_exit_profile: 0,
            focused_account_idx: 0,
            log_scroll: 0,
            palette_query: String::new(),
            palette_idx: 0,
            theme_tab_style: false,
            theme_idx,
            style_idx,
            logs: vec![format!(
                "[{}] AgDeck initialized | data={data_root_str}",
                chrono::Local::now().format("%H:%M:%S"),
            )],
            should_quit: false,
            relaunch_request: None,
            click_regions: Vec::new(),
            list_area: None,
            log_area: None,
            report_area: None,
        };
        if let Some(email) = state.current_account_email().map(str::to_owned) {
            state.select_account_email(&email);
        }
        state
    }

    fn select_account_email(&mut self, email: &str) {
        if let Some((row, index)) =
            self.sorted_account_indices()
                .into_iter()
                .enumerate()
                .find(|(_, index)| {
                    self.accounts.accounts[*index]
                        .email
                        .eq_ignore_ascii_case(email)
                })
        {
            self.sel_account = row;
            self.focused_account_idx = index;
        }
    }

    pub fn current_account_email(&self) -> Option<&str> {
        self.accounts
            .current_account()
            .map(|account| account.email.as_str())
            .or(self.active_keyring_email.as_deref())
    }

    pub fn update_account_status(
        &mut self,
        accounts: Option<AccountStore>,
        email: Option<String>,
        quotas: QuotaCacheFile,
    ) {
        let previous = self.current_account_email().map(str::to_owned);
        let selected = if self.sel_account < self.accounts.accounts.len() {
            self.selected_account_record()
                .map(|account| account.email.clone())
        } else {
            None
        };
        if let Some(store) = accounts {
            self.accounts = store;
        }
        self.active_keyring_email = email;
        self.quotas = quotas;
        let current = self.current_account_email();
        if current != previous.as_deref()
            && let Some(next) = current.map(str::to_owned)
        {
            self.select_account_email(&next);
        } else if let Some(selected) = selected {
            self.select_account_email(&selected);
        }
        self.clamp_selections();
    }

    pub fn is_zh(&self) -> bool {
        self.i18n.is_zh()
    }

    pub fn set_section(&mut self, sec: Section) {
        self.section = sec;
        self.pane_focus = PaneFocus::List;
        self.sel_action_btn = 0;
        self.action_btn_positions.clear();
        self.clamp_selections();
    }

    /// Single source of truth for right-pane (and Overview top-banner) action buttons shared by
    /// rendering, mouse hit-testing, and pure-keyboard arrow navigation.
    pub fn current_action_buttons(&self) -> Vec<ActionButtonSpec> {
        let is_zh = self.is_zh();
        match self.section {
            Section::Overview => {
                let diag = self.diagnostic_banner();
                if let (Some(lbl), Some(cmd)) = (diag.action_label, diag.action_cmd) {
                    let accent = match diag.severity {
                        BannerSeverity::Ok | BannerSeverity::Info => BtnTone::Primary,
                        BannerSeverity::Warning => BtnTone::Warn,
                        BannerSeverity::Danger => BtnTone::Danger,
                    };
                    vec![ActionButtonSpec {
                        shortcut: None,
                        label: lbl,
                        cmd_id: cmd,
                        accent,
                    }]
                } else {
                    Vec::new()
                }
            }
            Section::Exits => {
                if self.config.proxy.mode == ProxyMode::DirectLocal {
                    let mut btns = vec![
                        ActionButtonSpec {
                            shortcut: Some("E"),
                            label: if is_zh {
                                "切到模式 B：专属防漏"
                            } else {
                                "Switch to Mode B (Fail-Closed)"
                            }
                            .into(),
                            cmd_id: "exit.mode.fail_closed".into(),
                            accent: BtnTone::Normal,
                        },
                        ActionButtonSpec {
                            shortcut: Some("O"),
                            label: if is_zh {
                                "修改代理端口"
                            } else {
                                "Set Local Port"
                            }
                            .into(),
                            cmd_id: "exit.mixed_port".into(),
                            accent: BtnTone::Primary,
                        },
                        ActionButtonSpec {
                            shortcut: Some("P"),
                            label: if is_zh {
                                "本地代理连通探测"
                            } else {
                                "Probe Local Proxy"
                            }
                            .into(),
                            cmd_id: "exit.probe".into(),
                            accent: BtnTone::Normal,
                        },
                        ActionButtonSpec {
                            shortcut: Some("I"),
                            label: if is_zh {
                                "AI 纯净度体检"
                            } else {
                                "AI Purity Audit"
                            }
                            .into(),
                            cmd_id: "exit.aicheck".into(),
                            accent: BtnTone::Primary,
                        },
                    ];
                    if self.live_proxy.client.route_state == RouteState::On {
                        btns.push(ActionButtonSpec {
                            shortcut: Some("X"),
                            label: if is_zh {
                                "卸载旧防漏脚本"
                            } else {
                                "Remove Old Rules"
                            }
                            .into(),
                            cmd_id: "exit.restore".into(),
                            accent: BtnTone::Warn,
                        });
                    }
                    btns
                } else {
                    let ext_ssh = self.live_proxy.is_external_ssh_only_occupier();
                    vec![
                        if ext_ssh {
                            ActionButtonSpec {
                                shortcut: Some("E"),
                                label: if is_zh {
                                    "接管外部SSH并开启"
                                } else {
                                    "Take Over SSH"
                                }
                                .into(),
                                cmd_id: "exit.takeover".into(),
                                accent: BtnTone::Warn,
                            }
                        } else {
                            ActionButtonSpec {
                                shortcut: Some("E"),
                                label: if is_zh {
                                    "开启专属出口"
                                } else {
                                    "Enable Exit"
                                }
                                .into(),
                                cmd_id: "exit.enable".into(),
                                accent: BtnTone::Primary,
                            }
                        },
                        ActionButtonSpec {
                            shortcut: Some("D"),
                            label: if is_zh {
                                "断开(保防漏)"
                            } else {
                                "Disconnect"
                            }
                            .into(),
                            cmd_id: "exit.disable".into(),
                            accent: BtnTone::Normal,
                        },
                        ActionButtonSpec {
                            shortcut: None,
                            label: if is_zh {
                                format!(
                                    "切到模式 A：免TUN直连(:{})",
                                    self.live_proxy.client.mixed_port
                                )
                            } else {
                                format!("Mode A: Direct (:{})", self.live_proxy.client.mixed_port)
                            },
                            cmd_id: "exit.mode.direct".into(),
                            accent: BtnTone::Normal,
                        },
                        ActionButtonSpec {
                            shortcut: Some("N"),
                            label: if is_zh {
                                "新增 SSH 出口"
                            } else {
                                "Add SSH"
                            }
                            .into(),
                            cmd_id: "exit.add_ssh".into(),
                            accent: BtnTone::Normal,
                        },
                        ActionButtonSpec {
                            shortcut: Some("M"),
                            label: if is_zh {
                                "新增 SOCKS5 出口"
                            } else {
                                "Add SOCKS5"
                            }
                            .into(),
                            cmd_id: "exit.add_socks5".into(),
                            accent: BtnTone::Normal,
                        },
                        ActionButtonSpec {
                            shortcut: Some("W"),
                            label: if is_zh {
                                "编辑选中出口"
                            } else {
                                "Edit Exit"
                            }
                            .into(),
                            cmd_id: "exit.edit".into(),
                            accent: BtnTone::Normal,
                        },
                        ActionButtonSpec {
                            shortcut: Some("Del"),
                            label: if is_zh { "删除出口" } else { "Delete" }.into(),
                            cmd_id: "exit.delete".into(),
                            accent: BtnTone::Danger,
                        },
                        ActionButtonSpec {
                            shortcut: Some("P"),
                            label: if is_zh {
                                "双端 IP 探测"
                            } else {
                                "IP Probe"
                            }
                            .into(),
                            cmd_id: "exit.probe".into(),
                            accent: BtnTone::Normal,
                        },
                        ActionButtonSpec {
                            shortcut: Some("I"),
                            label: if is_zh {
                                "AI 纯净度体检"
                            } else {
                                "AI Purity Audit"
                            }
                            .into(),
                            cmd_id: "exit.aicheck".into(),
                            accent: BtnTone::Primary,
                        },
                        ActionButtonSpec {
                            shortcut: Some("Shift+K"),
                            label: if is_zh { "SSH 公钥" } else { "SSH PubKey" }.into(),
                            cmd_id: "exit.init_ssh_key".into(),
                            accent: BtnTone::Normal,
                        },
                        ActionButtonSpec {
                            shortcut: Some("F"),
                            label: if is_zh {
                                "仅锁防漏规则"
                            } else {
                                "Rules Only"
                            }
                            .into(),
                            cmd_id: "exit.rules".into(),
                            accent: BtnTone::Normal,
                        },
                        ActionButtonSpec {
                            shortcut: Some("X"),
                            label: if is_zh {
                                "全部恢复(卸脚本)"
                            } else {
                                "Restore All"
                            }
                            .into(),
                            cmd_id: "exit.restore".into(),
                            accent: BtnTone::Danger,
                        },
                    ]
                }
            }
            Section::Accounts => {
                let mut btns = vec![
                    ActionButtonSpec {
                        shortcut: Some("Enter"),
                        label: if is_zh { "切换账号" } else { "Switch" }.into(),
                        cmd_id: "account.switch".into(),
                        accent: BtnTone::Primary,
                    },
                    ActionButtonSpec {
                        shortcut: Some("f"),
                        label: if is_zh {
                            "刷新额度"
                        } else {
                            "Refresh Quota"
                        }
                        .into(),
                        cmd_id: "account.refresh_quota".into(),
                        accent: BtnTone::Normal,
                    },
                    ActionButtonSpec {
                        shortcut: Some("F"),
                        label: if is_zh { "全部额度" } else { "Refresh All" }.into(),
                        cmd_id: "account.refresh_all_quota".into(),
                        accent: BtnTone::Normal,
                    },
                    ActionButtonSpec {
                        shortcut: Some("P"),
                        label: if is_zh { "封禁检测" } else { "Probe Ban" }.into(),
                        cmd_id: "account.probe_ban".into(),
                        accent: BtnTone::Normal,
                    },
                ];
                if self
                    .selected_account_quota()
                    .and_then(|q| q.action_url())
                    .is_some()
                {
                    btns.push(ActionButtonSpec {
                        shortcut: Some("W"),
                        label: if is_zh {
                            "复制验证/申诉链"
                        } else {
                            "Copy Action URL"
                        }
                        .into(),
                        cmd_id: "account.copy_action_url".into(),
                        accent: BtnTone::Warn,
                    });
                }
                btns.extend([
                    ActionButtonSpec {
                        shortcut: Some("C"),
                        label: if is_zh { "捕获当前" } else { "Capture" }.into(),
                        cmd_id: "account.capture".into(),
                        accent: if self.active_account_is_uncaptured() {
                            BtnTone::Warn
                        } else {
                            BtnTone::Normal
                        },
                    },
                    ActionButtonSpec {
                        shortcut: Some("a"),
                        label: if is_zh {
                            "登录个人"
                        } else {
                            "Login Personal"
                        }
                        .into(),
                        cmd_id: "account.login.personal".into(),
                        accent: BtnTone::Normal,
                    },
                    ActionButtonSpec {
                        shortcut: Some("A"),
                        label: if is_zh { "登录GCP" } else { "Login GCP" }.into(),
                        cmd_id: "account.login.gcp".into(),
                        accent: BtnTone::Normal,
                    },
                    ActionButtonSpec {
                        shortcut: Some("i"),
                        label: if is_zh { "导入Token" } else { "Import Token" }.into(),
                        cmd_id: "account.import_token".into(),
                        accent: BtnTone::Normal,
                    },
                    ActionButtonSpec {
                        shortcut: Some("d"),
                        label: if is_zh {
                            "重生指纹"
                        } else {
                            "Regen Device"
                        }
                        .into(),
                        cmd_id: "account.device.regen".into(),
                        accent: BtnTone::Normal,
                    },
                    ActionButtonSpec {
                        shortcut: Some("D"),
                        label: if is_zh {
                            "捕获指纹"
                        } else {
                            "Capture Device"
                        }
                        .into(),
                        cmd_id: "account.device.capture".into(),
                        accent: BtnTone::Normal,
                    },
                    ActionButtonSpec {
                        shortcut: Some("N"),
                        label: if is_zh { "别名" } else { "Rename" }.into(),
                        cmd_id: "account.rename".into(),
                        accent: BtnTone::Normal,
                    },
                    ActionButtonSpec {
                        shortcut: Some("B"),
                        label: if is_zh { "绑定出口" } else { "Bind Exit" }.into(),
                        cmd_id: "account.bind_exit".into(),
                        accent: BtnTone::Normal,
                    },
                    ActionButtonSpec {
                        shortcut: Some("Y"),
                        label: if is_zh { "切换agy" } else { "Switch agy" }.into(),
                        cmd_id: "account.switch_cli".into(),
                        accent: BtnTone::Normal,
                    },
                    ActionButtonSpec {
                        shortcut: Some("X"),
                        label: if is_zh {
                            "离线切号"
                        } else {
                            "Offline Switch"
                        }
                        .into(),
                        cmd_id: "account.switch_offline".into(),
                        accent: BtnTone::Warn,
                    },
                    ActionButtonSpec {
                        shortcut: Some("O"),
                        label: if is_zh { "OAuth配置" } else { "OAuth Creds" }.into(),
                        cmd_id: "account.oauth_set".into(),
                        accent: BtnTone::Normal,
                    },
                    ActionButtonSpec {
                        shortcut: Some("U"),
                        label: if is_zh {
                            "恢复备份"
                        } else {
                            "Restore Backup"
                        }
                        .into(),
                        cmd_id: "account.restore".into(),
                        accent: BtnTone::Normal,
                    },
                    ActionButtonSpec {
                        shortcut: Some("Del"),
                        label: if is_zh { "移除" } else { "Remove" }.into(),
                        cmd_id: "account.delete".into(),
                        accent: BtnTone::Danger,
                    },
                ]);
                btns
            }
            Section::Patcher => vec![
                ActionButtonSpec {
                    shortcut: Some("Enter"),
                    label: if is_zh {
                        "解锁登录资格"
                    } else {
                        "Unlock Eligibility"
                    }
                    .into(),
                    cmd_id: "patch.apply".into(),
                    accent: BtnTone::Primary,
                },
                ActionButtonSpec {
                    shortcut: Some("P"),
                    label: if is_zh {
                        "一键解锁全部已装"
                    } else {
                        "Patch All Installed"
                    }
                    .into(),
                    cmd_id: "patch.apply_all".into(),
                    accent: BtnTone::Normal,
                },
                ActionButtonSpec {
                    shortcut: Some("O"),
                    label: if is_zh {
                        "Orchestrator隐藏模型解限(可选)"
                    } else {
                        "Orchestrator Hidden Models (Opt)"
                    }
                    .into(),
                    cmd_id: "patch.orch".into(),
                    accent: BtnTone::Normal,
                },
                ActionButtonSpec {
                    shortcut: Some("U"),
                    label: if is_zh {
                        "备份还原"
                    } else {
                        "Restore Backup"
                    }
                    .into(),
                    cmd_id: "patch.restore".into(),
                    accent: BtnTone::Danger,
                },
                ActionButtonSpec {
                    shortcut: Some("F"),
                    label: if is_zh { "重新扫描" } else { "Rescan" }.into(),
                    cmd_id: "patch.refresh".into(),
                    accent: BtnTone::Normal,
                },
            ],
            Section::Launch => {
                let sel_item = LaunchItem::ALL
                    .get(self.sel_launch)
                    .copied()
                    .unwrap_or(LaunchItem::LaunchApp);
                vec![ActionButtonSpec {
                    shortcut: Some("Enter"),
                    label: if is_zh {
                        "立即执行选中项"
                    } else {
                        "Run Selected"
                    }
                    .into(),
                    cmd_id: sel_item.cmd_id().into(),
                    accent: BtnTone::Primary,
                }]
            }
            Section::Settings => vec![
                if self.tray_status.running && self.tray_status.running_outdated {
                    ActionButtonSpec {
                        shortcut: Some("E"),
                        label: if is_zh {
                            "更新重启托盘"
                        } else {
                            "Update & Restart Tray"
                        }
                        .into(),
                        cmd_id: "tray.start".into(),
                        accent: BtnTone::Primary,
                    }
                } else if self.tray_status.running {
                    ActionButtonSpec {
                        shortcut: Some("E"),
                        label: if is_zh {
                            "退出系统托盘"
                        } else {
                            "Stop Tray Icon"
                        }
                        .into(),
                        cmd_id: "tray.stop".into(),
                        accent: BtnTone::Warn,
                    }
                } else {
                    ActionButtonSpec {
                        shortcut: Some("E"),
                        label: if is_zh {
                            "启动系统托盘"
                        } else {
                            "Start Tray Icon"
                        }
                        .into(),
                        cmd_id: "tray.start".into(),
                        accent: BtnTone::Primary,
                    }
                },
                ActionButtonSpec {
                    shortcut: Some("A"),
                    label: if is_zh {
                        "自动拉起托盘"
                    } else {
                        "Auto-Start Tray"
                    }
                    .into(),
                    cmd_id: "tray.toggle_auto".into(),
                    accent: BtnTone::Normal,
                },
                ActionButtonSpec {
                    shortcut: Some("B"),
                    label: if is_zh {
                        "开机自启托盘"
                    } else {
                        "Boot Autostart"
                    }
                    .into(),
                    cmd_id: "tray.toggle_autostart".into(),
                    accent: BtnTone::Normal,
                },
                ActionButtonSpec {
                    shortcut: Some("U"),
                    label: if is_zh {
                        "检查 GitHub 更新"
                    } else {
                        "Check Updates"
                    }
                    .into(),
                    cmd_id: "update.check".into(),
                    accent: if self
                        .update_info
                        .as_ref()
                        .is_some_and(UpdateCheckCache::has_available_update)
                    {
                        BtnTone::Normal
                    } else {
                        BtnTone::Primary
                    },
                },
                ActionButtonSpec {
                    shortcut: Some("I"),
                    label: if is_zh {
                        "一键自动更新"
                    } else {
                        "Auto Update"
                    }
                    .into(),
                    cmd_id: "update.apply".into(),
                    accent: if self
                        .update_info
                        .as_ref()
                        .is_some_and(UpdateCheckCache::has_available_update)
                    {
                        BtnTone::Primary
                    } else {
                        BtnTone::Normal
                    },
                },
                ActionButtonSpec {
                    shortcut: Some("O"),
                    label: if is_zh {
                        "打开 Release 页"
                    } else {
                        "Open Release"
                    }
                    .into(),
                    cmd_id: "update.open".into(),
                    accent: if self
                        .update_info
                        .as_ref()
                        .is_some_and(UpdateCheckCache::has_available_update)
                    {
                        BtnTone::Warn
                    } else {
                        BtnTone::Normal
                    },
                },
                ActionButtonSpec {
                    shortcut: Some("T"),
                    label: if is_zh { "外观主题" } else { "Theme" }.into(),
                    cmd_id: "ui.theme".into(),
                    accent: BtnTone::Normal,
                },
                ActionButtonSpec {
                    shortcut: Some("L"),
                    label: if is_zh { "切换语言" } else { "Language" }.into(),
                    cmd_id: "ui.lang".into(),
                    accent: BtnTone::Normal,
                },
                ActionButtonSpec {
                    shortcut: Some("G"),
                    label: if is_zh {
                        "底部/全屏日志"
                    } else {
                        "Cycle Logs"
                    }
                    .into(),
                    cmd_id: "ui.toggle_logs".into(),
                    accent: BtnTone::Normal,
                },
                ActionButtonSpec {
                    shortcut: Some("V"),
                    label: if is_zh {
                        "全屏查看日志"
                    } else {
                        "Full-Screen Logs"
                    }
                    .into(),
                    cmd_id: "ui.full_logs".into(),
                    accent: BtnTone::Primary,
                },
            ],
        }
    }

    pub fn move_action_horizontal(&mut self, delta: isize) {
        let n = self.current_action_buttons().len();
        if n == 0 {
            self.pane_focus = PaneFocus::List;
            return;
        }
        if delta < 0 && self.sel_action_btn == 0 {
            self.pane_focus = PaneFocus::List;
            return;
        }
        self.sel_action_btn =
            (self.sel_action_btn as isize + delta).rem_euclid(n as isize) as usize;
    }

    pub fn move_action_vertical(&mut self, delta: isize) {
        let n = self.current_action_buttons().len();
        if n == 0 {
            self.pane_focus = PaneFocus::List;
            return;
        }
        let cur = self.sel_action_btn.min(n - 1);
        if self.action_btn_positions.len() == n {
            let (cur_y, cur_x) = self.action_btn_positions[cur];
            let target_row = if delta > 0 {
                self.action_btn_positions
                    .iter()
                    .map(|&(y, _)| y)
                    .filter(|&y| y > cur_y)
                    .min()
                    .or_else(|| {
                        self.action_btn_positions
                            .iter()
                            .map(|&(y, _)| y)
                            .filter(|&y| y != cur_y)
                            .min()
                    })
            } else {
                self.action_btn_positions
                    .iter()
                    .map(|&(y, _)| y)
                    .filter(|&y| y < cur_y)
                    .max()
                    .or_else(|| {
                        self.action_btn_positions
                            .iter()
                            .map(|&(y, _)| y)
                            .filter(|&y| y != cur_y)
                            .max()
                    })
            };
            if let Some(ty) = target_row
                && let Some((best_idx, _)) = self
                    .action_btn_positions
                    .iter()
                    .enumerate()
                    .filter(|&(_, &(y, _))| y == ty)
                    .min_by_key(|&(_, &(_, x))| x.abs_diff(cur_x))
            {
                self.sel_action_btn = best_idx;
                return;
            }
        }
        self.sel_action_btn = (cur as isize + delta).rem_euclid(n as isize) as usize;
    }

    pub fn is_target_installed(&self, kind: TargetKind) -> bool {
        self.patch_targets
            .iter()
            .any(|t| t.kind == kind && t.path.is_some())
    }

    /// Indices into `self.patch_targets` ordered with installed targets first and uninstalled dimmed below.
    pub fn sorted_patch_indices(&self) -> Vec<usize> {
        let mut installed = Vec::new();
        let mut missing = Vec::new();
        for (i, t) in self.patch_targets.iter().enumerate() {
            if t.path.is_some() {
                installed.push(i);
            } else {
                missing.push(i);
            }
        }
        installed.extend(missing);
        installed
    }

    pub fn selected_patch_inspection(&self) -> Option<&TargetInspection> {
        let order = self.sorted_patch_indices();
        let real_idx = *order.get(self.sel_patch)?;
        self.patch_targets.get(real_idx)
    }

    pub fn exits_items(&self) -> Vec<ExitsItem> {
        let mut items = vec![ExitsItem::ModeDirectLocal, ExitsItem::ModeFailClosed];
        if self.config.proxy.mode == ProxyMode::DirectLocal {
            items.push(ExitsItem::MixedPortConfig);
            items.push(ExitsItem::ClientTypeCycle);
            return items;
        }
        for i in 0..self.config.exits.len() {
            items.push(ExitsItem::ExitProfile(i));
        }
        items.push(ExitsItem::AutoReconnectToggle);
        items.push(ExitsItem::PinGoogle);
        items.push(ExitsItem::PinClaude);
        items.push(ExitsItem::PinChatGpt);
        items.push(ExitsItem::PinSaas);
        items.push(ExitsItem::ClientTypeCycle);
        items.push(ExitsItem::MixedPortConfig);
        items
    }

    pub fn selected_exit_profile(&self) -> Option<&ExitProfile> {
        let items = self.exits_items();
        if let Some(ExitsItem::ExitProfile(i)) = items.get(self.sel_exit) {
            return self.config.exits.get(*i);
        }
        self.config
            .exits
            .get(self.focused_exit_profile)
            .or_else(|| self.config.active_exit())
            .or_else(|| self.config.exits.first())
    }

    /// Indices into `self.accounts.accounts` sorted by the user's configured `AccountSortMode`.
    pub fn sorted_account_indices(&self) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.accounts.accounts.len()).collect();
        let now_ts = chrono::Utc::now().timestamp();
        match self.config.quota.account_sort {
            AccountSortMode::Index => {
                order.sort_by_key(|&i| self.accounts.accounts[i].index);
            }
            AccountSortMode::Quota => {
                order.sort_by(|&a, &b| {
                    let ra = &self.accounts.accounts[a];
                    let rb = &self.accounts.accounts[b];
                    let qa = self.quotas.get(&ra.email);
                    let qb = self.quotas.get(&rb.email);
                    let ab_a = qa.is_some_and(AccountQuotaSnapshot::is_abnormal)
                        || ra.refresh_token.is_none();
                    let ab_b = qb.is_some_and(AccountQuotaSnapshot::is_abnormal)
                        || rb.refresh_token.is_none();
                    let pct_a = qa.and_then(|q| q.min_effective_pct(now_ts)).unwrap_or(-1);
                    let pct_b = qb.and_then(|q| q.min_effective_pct(now_ts)).unwrap_or(-1);
                    ab_a.cmp(&ab_b)
                        .then_with(|| pct_b.cmp(&pct_a))
                        .then_with(|| ra.index.cmp(&rb.index))
                });
            }
            AccountSortMode::Tier => {
                order.sort_by(|&a, &b| {
                    let ra = &self.accounts.accounts[a];
                    let rb = &self.accounts.accounts[b];
                    let qa = self.quotas.get(&ra.email);
                    let qb = self.quotas.get(&rb.email);
                    let tier_a = qa.map(AccountQuotaSnapshot::tier_rank).unwrap_or(4);
                    let tier_b = qb.map(AccountQuotaSnapshot::tier_rank).unwrap_or(4);
                    let pct_a = qa.and_then(|q| q.min_effective_pct(now_ts)).unwrap_or(-1);
                    let pct_b = qb.and_then(|q| q.min_effective_pct(now_ts)).unwrap_or(-1);
                    tier_a
                        .cmp(&tier_b)
                        .then_with(|| pct_b.cmp(&pct_a))
                        .then_with(|| ra.index.cmp(&rb.index))
                });
            }
        }
        order
    }

    pub fn accounts_items(&self) -> Vec<AccountsItem> {
        let mut items = Vec::new();
        for i in self.sorted_account_indices() {
            items.push(AccountsItem::Account(i));
        }
        items.push(AccountsItem::HotSwitchToggle);
        items.push(AccountsItem::AutoRefreshCycle);
        items.push(AccountsItem::SortModeCycle);
        items.push(AccountsItem::DeviceRestoreBaseline);
        items
    }

    pub fn selected_account_record(&self) -> Option<&app_core::AccountRecord> {
        let items = self.accounts_items();
        if let Some(AccountsItem::Account(i)) = items.get(self.sel_account) {
            return self.accounts.accounts.get(*i);
        }
        self.accounts
            .accounts
            .get(self.focused_account_idx)
            .or_else(|| self.accounts.accounts.first())
    }

    pub fn selected_account_quota(&self) -> Option<&AccountQuotaSnapshot> {
        self.selected_account_record()
            .and_then(|a| self.quotas.get(&a.email))
    }

    pub fn active_account_quota(&self) -> Option<&AccountQuotaSnapshot> {
        self.current_account_email()
            .and_then(|em| self.quotas.get(em))
    }

    /// Summary health counts `(ok, low_quota, abnormal)` across all accounts in the vault.
    pub fn account_pool_health_counts(&self) -> (usize, usize, usize) {
        let now_ts = chrono::Utc::now().timestamp();
        let mut ok = 0usize;
        let mut low = 0usize;
        let mut abnormal = 0usize;
        for acc in &self.accounts.accounts {
            let has_rt = acc
                .refresh_token
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty());
            if !has_rt {
                abnormal += 1;
                continue;
            }
            if let Some(q) = self.quotas.get(&acc.email) {
                if q.is_abnormal() {
                    abnormal += 1;
                } else if q.min_effective_pct(now_ts).is_some_and(|p| p < 20) {
                    low += 1;
                } else {
                    ok += 1;
                }
            } else {
                ok += 1;
            }
        }
        (ok, low, abnormal)
    }

    pub fn active_account_is_uncaptured(&self) -> bool {
        let Some(ref em) = self.active_keyring_email else {
            return false;
        };
        !self
            .accounts
            .accounts
            .iter()
            .any(|a| a.email.eq_ignore_ascii_case(em))
    }

    pub fn overview_quick_actions(&self) -> Vec<(&'static str, String)> {
        let is_zh = self.is_zh();
        let mp = self.live_proxy.client.mixed_port;
        let mut out = Vec::with_capacity(OVERVIEW_QUICK_COUNT);
        if self.config.proxy.mode == ProxyMode::DirectLocal {
            out.push((
                "launch.app",
                if is_zh {
                    format!("免 TUN 后台启动 Antigravity APP (直连端口 {mp})")
                } else {
                    format!("Launch Antigravity APP (Direct Local :{mp})")
                },
            ));
            if self.active_account_is_uncaptured() {
                out.push((
                    "account.capture",
                    self.i18n.text("action.account.capture").to_string(),
                ));
            } else {
                out.push((
                    "account.refresh_all_quota",
                    self.i18n
                        .text("action.account.refresh_all_quota")
                        .to_string(),
                ));
            }
            out.push((
                "exit.probe",
                if is_zh {
                    format!("本地代理 (:{mp}) 与 AI 服务连通探测")
                } else {
                    format!("Probe Local Proxy (:{mp}) & AI Services")
                },
            ));
            out.push((
                "exit.aicheck",
                self.i18n.text("action.exit.ai_check").to_string(),
            ));
            out.push((
                "exit.proxy_mode",
                if is_zh {
                    "切换为专属出口防漏模式（SSH / SOCKS5）".into()
                } else {
                    "Switch to Fail-Closed Exclusive Exit (SSH/SOCKS5)".into()
                },
            ));
            return out;
        }
        if self.live_proxy.is_external_ssh_only_occupier() {
            out.push((
                "exit.takeover",
                self.i18n.text("action.exit.takeover").to_string(),
            ));
        } else {
            out.push((
                "exit.enable",
                self.i18n.text("action.exit.enable").to_string(),
            ));
        }
        if self.config.exits.is_empty() {
            out.push((
                "exit.proxy_mode",
                if is_zh {
                    format!("切换免 TUN 本地代理直连（无需 SSH，直走端口 {mp}）")
                } else {
                    format!("Switch to Direct Local Proxy (No SSH, port {mp})")
                },
            ));
        } else {
            out.push((
                "exit.disable",
                self.i18n.text("action.exit.disable").to_string(),
            ));
        }
        out.push((
            "launch.app",
            if is_zh {
                format!("免 TUN 后台启动 Antigravity APP (端口 {mp})")
            } else {
                format!("Launch Antigravity APP (TUN-Free, port {mp})")
            },
        ));
        if self.active_account_is_uncaptured() {
            out.push((
                "account.capture",
                self.i18n.text("action.account.capture").to_string(),
            ));
        } else if self.is_target_installed(TargetKind::Ide) {
            out.push((
                "launch.ide",
                self.i18n.text("action.launch.ide").to_string(),
            ));
        } else {
            out.push((
                "exit.probe",
                self.i18n.text("action.exit.probe").to_string(),
            ));
        }
        out.push((
            "exit.aicheck",
            self.i18n.text("action.exit.ai_check").to_string(),
        ));
        out
    }

    pub fn guard_pins_human(&self) -> String {
        let mut names = Vec::new();
        if self.config.proxy.pin_google {
            names.push("Google");
        }
        if self.config.proxy.pin_claude {
            names.push("Claude");
        }
        if self.config.proxy.pin_chatgpt {
            names.push("GPT");
        }
        if names.is_empty() {
            if self.is_zh() { "无" } else { "None" }.into()
        } else {
            names.join("/")
        }
    }

    pub fn format_port_occupiers(&self) -> String {
        if self.live_proxy.port_occupiers.is_empty() {
            return if self.is_zh() {
                "未知进程".into()
            } else {
                "unknown process".into()
            };
        }
        self.live_proxy
            .port_occupiers
            .iter()
            .map(|o| format!("{} (PID {})", o.process_name, o.pid))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Top Overview diagnostic banner prioritizing the most urgent issue with a 1-click guided action.
    pub fn diagnostic_banner(&self) -> DiagnosticBanner {
        let is_zh = self.is_zh();
        let mp = self.live_proxy.client.mixed_port;

        if self.config.proxy.mode == ProxyMode::DirectLocal {
            if !self.live_proxy.mixed_port_open {
                return DiagnosticBanner {
                    severity: BannerSeverity::Warning,
                    message: if is_zh {
                        format!(
                            "免 TUN 本地代理端口 127.0.0.1:{mp} 未监听，请先启动代理软件（如 Clash / FlClash / v2rayN）或修改端口"
                        )
                    } else {
                        format!(
                            "Direct local proxy 127.0.0.1:{mp} is not listening; start your proxy app or change port"
                        )
                    },
                    action_label: Some(if is_zh {
                        "修改代理端口".into()
                    } else {
                        "Set Proxy Port".into()
                    }),
                    action_cmd: Some("exit.mixed_port".into()),
                };
            }
            let alerts = self.patch_alert_count();
            if alerts > 0 {
                return DiagnosticBanner {
                    severity: BannerSeverity::Warning,
                    message: if is_zh {
                        format!("有 {alerts} 个已安装的 Antigravity 客户端尚未解锁登录资格")
                    } else {
                        format!("{alerts} installed Antigravity target(s) need eligibility patch")
                    },
                    action_label: Some(if is_zh {
                        "一键解锁全部".into()
                    } else {
                        "Patch All Installed".into()
                    }),
                    action_cmd: Some("patch.apply_all".into()),
                };
            }
            if self.active_account_is_uncaptured()
                && let Some(ref em) = self.active_keyring_email
            {
                return DiagnosticBanner {
                    severity: BannerSeverity::Info,
                    message: if is_zh {
                        format!("本机当前已登录 {em}，但尚未保存到本地账号库（无法一键切回）")
                    } else {
                        format!("Signed in as {em}, not yet saved in your local account vault")
                    },
                    action_label: Some(if is_zh {
                        "一键捕获入库".into()
                    } else {
                        "Capture to Vault".into()
                    }),
                    action_cmd: Some("account.capture".into()),
                };
            }
            return DiagnosticBanner {
                severity: BannerSeverity::Ok,
                message: if is_zh {
                    format!(
                        "一切就绪：免 TUN 本地代理 127.0.0.1:{mp} 已在线（无需 SSH/TUN），已安装客户端补丁正常，可直接启动"
                    )
                } else {
                    format!(
                        "All clear: Direct Local Proxy 127.0.0.1:{mp} is online (no SSH/TUN needed) and targets are ready"
                    )
                },
                action_label: Some(if is_zh {
                    "免 TUN 启动 APP".into()
                } else {
                    "Launch APP".into()
                }),
                action_cmd: Some("launch.app".into()),
            };
        }

        let active_port = self
            .live_proxy
            .active_exit
            .as_ref()
            .map(|e| e.local_port)
            .unwrap_or(17891);

        if self.live_proxy.is_external_ssh_only_occupier() {
            let who = self.format_port_occupiers();
            return DiagnosticBanner {
                severity: BannerSeverity::Warning,
                message: if is_zh {
                    format!("端口 {active_port} 正被外部 {who} 占用（非 AgDeck 托管的 SSH 隧道）")
                } else {
                    format!("Port {active_port} is held by an unmanaged external {who} tunnel")
                },
                action_label: Some(if is_zh {
                    "一键接管并重建隧道".into()
                } else {
                    "Take Over & Rebuild".into()
                }),
                action_cmd: Some("exit.takeover".into()),
            };
        }

        if self.live_proxy.exit_state == ExitLinkState::PortOccupied {
            let who = self.format_port_occupiers();
            return DiagnosticBanner {
                severity: BannerSeverity::Danger,
                message: if is_zh {
                    format!(
                        "端口 {active_port} 被非 SSH 程序 {who} 占用，请修改出口本地端口或关闭该程序"
                    )
                } else {
                    format!(
                        "Port {active_port} is occupied by non-SSH {who}; change local port or stop it"
                    )
                },
                action_label: Some(if is_zh {
                    "编辑当前出口端口".into()
                } else {
                    "Edit Exit Port".into()
                }),
                action_cmd: Some("exit.edit".into()),
            };
        }

        if self.live_proxy.client.both_running
            && self.config.proxy.client_type == app_core::ClientType::Auto
        {
            return DiagnosticBanner {
                severity: BannerSeverity::Danger,
                message: if is_zh {
                    "检测到 FlClash 与 Clash Verge 同时在运行，请固定一个代理软件防止规则错位"
                } else {
                    "Both FlClash and Clash Verge are running; pin one proxy client to avoid leaks"
                }
                .into(),
                action_label: Some(if is_zh {
                    "切换指定代理软件".into()
                } else {
                    "Pin Proxy Client".into()
                }),
                action_cmd: Some("exit.client_type".into()),
            };
        }

        if !self.live_proxy.mixed_port_open {
            let mp = self.live_proxy.client.mixed_port;
            let cname = self.live_proxy.client.kind.short_name();
            return DiagnosticBanner {
                severity: BannerSeverity::Warning,
                message: if is_zh {
                    format!("代理软件 {cname} 尚未监听本地端口 {mp}，请先启动代理客户端")
                } else {
                    format!("{cname} is not listening on 127.0.0.1:{mp}; start your proxy client")
                },
                action_label: Some(if is_zh {
                    "重新检测".into()
                } else {
                    "Refresh".into()
                }),
                action_cmd: Some("ui.refresh".into()),
            };
        }

        if self.live_proxy.client.route_state != RouteState::On {
            if self.config.exits.is_empty() {
                return DiagnosticBanner {
                    severity: BannerSeverity::Info,
                    message: if is_zh {
                        format!(
                            "未配置专属 SSH/SOCKS5 出口；如无需专属 VPS，可一键切换为「免 TUN 本地代理直连 (127.0.0.1:{mp})」"
                        )
                    } else {
                        format!(
                            "No SSH/SOCKS5 exit configured; switch to Direct Local Proxy (127.0.0.1:{mp}) if you don't need an exclusive VPS"
                        )
                    },
                    action_label: Some(if is_zh {
                        "切换免TUN直连".into()
                    } else {
                        "Use Direct Local".into()
                    }),
                    action_cmd: Some("exit.proxy_mode".into()),
                };
            }
            return DiagnosticBanner {
                severity: BannerSeverity::Warning,
                message: if is_zh {
                    "防漏规则尚未锁定，此时启动 AI 客户端可能走普通机场节点导致封号风险"
                } else {
                    "Leak-lock rules are OFF; AI traffic may route through default proxy nodes"
                }
                .into(),
                action_label: Some(if is_zh {
                    "立即锁定并开启出口".into()
                } else {
                    "Lock & Enable Exit".into()
                }),
                action_cmd: Some("exit.enable".into()),
            };
        }

        let alerts = self.patch_alert_count();
        if alerts > 0 {
            return DiagnosticBanner {
                severity: BannerSeverity::Warning,
                message: if is_zh {
                    format!("有 {alerts} 个已安装的 Antigravity 客户端尚未解锁登录资格")
                } else {
                    format!("{alerts} installed Antigravity target(s) need eligibility patch")
                },
                action_label: Some(if is_zh {
                    "一键解锁全部".into()
                } else {
                    "Patch All Installed".into()
                }),
                action_cmd: Some("patch.apply_all".into()),
            };
        }

        if self.live_proxy.exit_state == ExitLinkState::Unconfigured {
            return DiagnosticBanner {
                severity: BannerSeverity::Info,
                message: if is_zh {
                    "还没有配置专属出口（SSH VPS 或 SOCKS5），请先新增一个出口"
                } else {
                    "No exclusive exit configured yet; add an SSH VPS or SOCKS5 exit first"
                }
                .into(),
                action_label: Some(if is_zh {
                    "新增 SSH 出口".into()
                } else {
                    "Add SSH Exit".into()
                }),
                action_cmd: Some("exit.add_ssh".into()),
            };
        }

        if matches!(
            self.live_proxy.exit_state,
            ExitLinkState::Disconnected | ExitLinkState::ProbeFailed
        ) {
            return DiagnosticBanner {
                severity: BannerSeverity::Warning,
                message: if is_zh {
                    "防漏已锁死，但专属出口隧道未连通（AI 请求当前会被安全拦截）"
                } else {
                    "Leak-lock is active, but the exclusive exit tunnel is disconnected"
                }
                .into(),
                action_label: Some(if is_zh {
                    "立即连接专属出口".into()
                } else {
                    "Enable Exit Now".into()
                }),
                action_cmd: Some("exit.enable".into()),
            };
        }

        if self.active_account_is_uncaptured()
            && let Some(ref em) = self.active_keyring_email
        {
            return DiagnosticBanner {
                severity: BannerSeverity::Info,
                message: if is_zh {
                    format!("本机当前已登录 {em}，但尚未保存到本地账号库（无法一键切回）")
                } else {
                    format!("Signed in as {em}, not yet saved in your local account vault")
                },
                action_label: Some(if is_zh {
                    "一键捕获入库".into()
                } else {
                    "Capture to Vault".into()
                }),
                action_cmd: Some("account.capture".into()),
            };
        }

        DiagnosticBanner {
            severity: BannerSeverity::Ok,
            message: if is_zh {
                "一切就绪：防漏规则已锁、专属出口在线、已安装客户端补丁正常，可直接安全启动"
            } else {
                "All clear: leak-lock active, exclusive exit online, and installed targets patched"
            }
            .into(),
            action_label: Some(if is_zh {
                "免 TUN 启动 APP".into()
            } else {
                "Launch APP".into()
            }),
            action_cmd: Some("launch.app".into()),
        }
    }

    pub fn push_log(&mut self, msg: impl Into<String>) {
        let raw = msg.into();
        let ts = chrono::Local::now().format("%H:%M:%S");
        self.logs.push(format!("[{ts}] {raw}"));
        app_core::append_runtime_log(&self.paths, &raw);
        if self.logs.len() > 1000 {
            let drop_n = self.logs.len() - 1000;
            self.logs.drain(0..drop_n);
        }
        self.log_scroll = 0;
    }

    pub fn patch_alert_count(&self) -> usize {
        self.patch_targets
            .iter()
            .filter(|t| t.needs_eligibility_patch())
            .count()
    }

    pub fn current_list_len(&self) -> usize {
        match self.section {
            Section::Overview => OVERVIEW_QUICK_COUNT,
            Section::Exits => self.exits_items().len(),
            Section::Accounts => self.accounts_items().len(),
            Section::Patcher => self.patch_targets.len().max(TargetKind::ALL.len()),
            Section::Launch => LaunchItem::ALL.len(),
            Section::Settings => SettingsItem::ALL.len(),
        }
    }

    pub fn clamp_selections(&mut self) {
        self.sel_overview = self
            .sel_overview
            .min(OVERVIEW_QUICK_COUNT.saturating_sub(1));
        self.sel_exit = self
            .sel_exit
            .min(self.exits_items().len().saturating_sub(1));
        self.sel_account = self
            .sel_account
            .min(self.accounts_items().len().saturating_sub(1));
        self.sel_launch = self.sel_launch.min(LaunchItem::ALL.len().saturating_sub(1));
        self.sel_patch = self
            .sel_patch
            .min(self.patch_targets.len().saturating_sub(1));
        self.sel_settings = self
            .sel_settings
            .min(SettingsItem::ALL.len().saturating_sub(1));
        self.focused_exit_profile = self
            .focused_exit_profile
            .min(self.config.exits.len().saturating_sub(1));
        self.focused_account_idx = self
            .focused_account_idx
            .min(self.accounts.accounts.len().saturating_sub(1));
        let btn_len = self.current_action_buttons().len();
        if btn_len == 0 {
            self.pane_focus = PaneFocus::List;
            self.sel_action_btn = 0;
        } else {
            self.sel_action_btn = self.sel_action_btn.min(btn_len - 1);
        }
        let max_scroll = self.logs.len().saturating_sub(1);
        self.log_scroll = self.log_scroll.min(max_scroll);
        self.sync_focused_entities();
    }

    pub fn sync_focused_entities(&mut self) {
        if let Some(ExitsItem::ExitProfile(i)) = self.exits_items().get(self.sel_exit) {
            self.focused_exit_profile = *i;
        }
        if let Some(AccountsItem::Account(i)) = self.accounts_items().get(self.sel_account) {
            self.focused_account_idx = *i;
        }
    }

    pub fn set_current_selection(&mut self, idx: usize) {
        let len = self.current_list_len();
        if len == 0 {
            return;
        }
        let clamped = idx.min(len - 1);
        match self.section {
            Section::Overview => self.sel_overview = clamped,
            Section::Exits => self.sel_exit = clamped,
            Section::Accounts => self.sel_account = clamped,
            Section::Patcher => self.sel_patch = clamped,
            Section::Launch => self.sel_launch = clamped,
            Section::Settings => self.sel_settings = clamped,
        }
        self.sync_focused_entities();
    }

    pub fn move_selection(&mut self, delta: isize) {
        let len = self.current_list_len();
        if len == 0 {
            return;
        }
        let slot = match self.section {
            Section::Overview => &mut self.sel_overview,
            Section::Exits => &mut self.sel_exit,
            Section::Accounts => &mut self.sel_account,
            Section::Patcher => &mut self.sel_patch,
            Section::Launch => &mut self.sel_launch,
            Section::Settings => &mut self.sel_settings,
        };
        let next = (*slot as isize + delta).rem_euclid(len as isize);
        *slot = next as usize;
        self.sync_focused_entities();
    }

    pub fn filtered_palette_commands(&self) -> Vec<PaletteCommand> {
        let q = self.palette_query.trim().to_ascii_lowercase();
        builtin_commands()
            .into_iter()
            .filter(|cmd| {
                if q.is_empty() {
                    return true;
                }
                let label = self.i18n.text(cmd.label_key).to_ascii_lowercase();
                label.contains(&q) || cmd.id.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn preview_selected_theme(&mut self) {
        let tid = THEME_IDS[self.theme_idx % THEME_IDS.len()];
        let sid = UiStyle::ALL[self.style_idx % UiStyle::ALL.len()].id();
        self.theme = ResolvedTheme::resolve(tid, sid, self.config.ui.transparent_bg);
    }

    pub fn commit_selected_theme(&mut self) -> Result<()> {
        let tid = THEME_IDS[self.theme_idx % THEME_IDS.len()];
        let sid = UiStyle::ALL[self.style_idx % UiStyle::ALL.len()].id();
        let transparent = self.config.ui.transparent_bg;
        let _lock = app_core::acquire_process_lock(&self.paths)?;
        let mut fresh = AppConfig::load_or_default(&self.paths)?;
        fresh.ui.theme = tid.to_string();
        fresh.ui.style = sid.to_string();
        fresh.ui.transparent_bg = transparent;
        fresh.save(&self.paths)?;
        self.config = fresh;
        self.theme = ResolvedTheme::resolve(tid, sid, transparent);
        Ok(())
    }

    pub fn revert_theme(&mut self, prev_theme: &str, prev_style: &str, prev_transparent: bool) {
        self.config.ui.theme = prev_theme.to_string();
        self.config.ui.style = prev_style.to_string();
        self.config.ui.transparent_bg = prev_transparent;
        self.theme = ResolvedTheme::resolve(prev_theme, prev_style, prev_transparent);
        self.theme_idx = THEME_IDS
            .iter()
            .position(|&t| t == self.theme.theme_id)
            .unwrap_or(1);
        self.style_idx = UiStyle::ALL
            .iter()
            .position(|&s| s == self.theme.style)
            .unwrap_or(0);
    }
}
