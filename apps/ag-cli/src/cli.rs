use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "agdeck",
    version,
    about = "AgDeck — Unified Antigravity Workbench (Fail-Closed AI Exits | TUN-Free Launch | Offline Switch | Patcher)"
)]
pub struct Cli {
    /// UI / CLI language (zh-CN | en-US)
    #[arg(long, global = true)]
    pub lang: Option<String>,
    /// Override theme (auto | obsidian | daylight | tokyo-night | catppuccin | rose-pine | high-contrast | plain)
    #[arg(long, global = true)]
    pub theme: Option<String>,
    /// Override UI style (auto | rounded | bento | editorial | hud | studio | atelier | heavy | ascii)
    #[arg(long, global = true)]
    pub style: Option<String>,
    /// Override the platform's local AgDeck data directory
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,
    /// Output structured JSON for automation/scripts
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Show live unified status snapshot (exit, route, active account, all patcher targets)
    Status {
        /// Also perform live remote exit IP probe
        #[arg(long)]
        remote: bool,
        /// Bypass patch inspection cache and re-scan binaries
        #[arg(long)]
        refresh_patch: bool,
    },
    /// Manage Fail-Closed exclusive exits & FlClash / Clash Verge Rev routing
    Exit {
        #[command(subcommand)]
        action: ExitCmd,
    },
    /// Manage offline Antigravity accounts, Keyring backups & proxy-routed OAuth login
    Account {
        #[command(subcommand)]
        action: AccountCmd,
    },
    /// Launch Antigravity APP / IDE in TUN-free proxy mode & manage zero-flash shortcuts
    Launch {
        /// Target client: app | ide
        #[arg(long, default_value = "app")]
        target: String,
        /// Open an independent live log console window
        #[arg(long)]
        monitor: bool,
        /// Gracefully close running instance before relaunching with proxy
        #[arg(long)]
        restart: bool,
        /// Skip pre-launch 4s Google reachability probe
        #[arg(long)]
        skip_probe: bool,
    },
    /// Manage desktop shortcuts (zero-flash via agdeck-tray.exe) & agy-powertools sync
    Shortcut {
        #[command(subcommand)]
        action: ShortcutCmd,
    },
    /// Manage the system tray or macOS menu bar (start, stop, status, autostart)
    Tray {
        #[command(subcommand)]
        action: TrayCmd,
    },
    /// Check, auto-download & install GitHub Release updates, or open the latest release page
    Update {
        #[command(subcommand)]
        action: UpdateCmd,
    },
    /// Run `agy` CLI under the Fail-Closed proxy environment
    Run {
        /// Target CLI tool (currently: agy)
        tool: String,
        /// Arguments forwarded directly to the tool
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Emit shell export statements for manual `agy` CLI proxy sessions
    Env {
        /// Shell dialect: pwsh | bash | cmd
        #[arg(long, default_value = "pwsh")]
        shell: String,
    },
    /// Inspect, apply, or restore Antigravity eligibility & Orchestrator patches (on-demand UAC)
    Patch {
        #[command(subcommand)]
        action: PatchCmd,
    },
    /// Inspect or update AgDeck settings (proxy client, mixed port, target paths, launch flags)
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// Export or import password-encrypted cross-PC migration bundles (.agbundle)
    Vault {
        #[command(subcommand)]
        action: VaultCmd,
    },
    /// Internal elevated worker invoked via ShellExecuteExW("runas")
    #[command(name = "_uac-worker", hide = true)]
    UacWorker {
        #[arg(long)]
        op: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        result_file: PathBuf,
        #[arg(long)]
        user_home: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
    /// Internal monitor console runner invoked by runtime-core (no cmd.exe interpolation)
    #[command(name = "_monitor-exec", hide = true)]
    MonitorExec {
        #[arg(long)]
        target: String,
        #[arg(long)]
        proxy: String,
        #[arg(long)]
        work_dir: Option<PathBuf>,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum ConfigCmd {
    /// Print current non-secret configuration
    Show,
    /// Update proxy client, port, target paths, or launch behavior
    Set(Box<ConfigSetArgs>),
}

#[derive(clap::Args, Debug)]
pub struct ConfigSetArgs {
    /// Proxy working mode: fail-closed (SSH/SOCKS5 exclusive exit) | direct-local (TUN-free local port like 7890)
    #[arg(long)]
    pub proxy_mode: Option<String>,
    /// Proxy client selection: auto | flclash | clash-verge
    #[arg(long)]
    pub client_type: Option<String>,
    /// Override local proxy mixed port (pass 0 to restore auto-detection)
    #[arg(long)]
    pub mixed_port: Option<u16>,
    /// Automatically reconnect active exclusive exit when tunnel drops unexpectedly
    #[arg(long)]
    pub auto_reconnect_exit: Option<bool>,
    /// Force HTTP/1.1 (GODEBUG=http2client=0) on launch
    #[arg(long)]
    pub force_http1: Option<bool>,
    /// Disable Antigravity telemetry locally and bypass proxy for play.googleapis.com (also updates --bypass-telemetry unless specified separately)
    #[arg(long)]
    pub disable_telemetry: Option<bool>,
    /// Route unavoidable play.googleapis.com Clearcut telemetry via DIRECT / NO_PROXY so logs do not consume tunnel traffic
    #[arg(long)]
    pub bypass_telemetry: Option<bool>,
    /// Official Turbo auto-confirmation preset (`always-proceed` + non-Auto Default mode for agy CLI; `AGENT_PERMISSION_PRESET_TURBO` for APP/IDE)
    #[arg(long)]
    pub turbo_auto_confirm: Option<bool>,
    /// Hot-switch mode: kill language_server.exe only when exit is unchanged
    #[arg(long)]
    pub hot_switch: Option<bool>,
    /// Automatically check GitHub Releases for updates in the background
    #[arg(long)]
    pub auto_check_updates: Option<bool>,
    /// Periodic quota auto-refresh interval in minutes (0 disables background refresh)
    #[arg(long)]
    pub quota_refresh_mins: Option<u32>,
    /// Account list sort order: index | quota | tier
    #[arg(long)]
    pub account_sort: Option<String>,
    /// Custom FlClash.exe path (empty string clears override)
    #[arg(long)]
    pub flclash_exe: Option<String>,
    /// Custom clash-verge.exe path (empty string clears override)
    #[arg(long)]
    pub clash_verge_exe: Option<String>,
    /// Custom Clash Verge Rev data directory (empty string clears override)
    #[arg(long)]
    pub clash_verge_home: Option<String>,
    /// Custom Antigravity.exe path (empty string clears override)
    #[arg(long)]
    pub app_exe: Option<String>,
    /// Custom Antigravity IDE executable/dir path (empty string clears override)
    #[arg(long)]
    pub ide_exe: Option<String>,
    /// Custom agy CLI executable path (empty string clears override)
    #[arg(long)]
    pub agy_exe: Option<String>,
    /// Custom VS Code Antigravity extension.js path (empty string clears override)
    #[arg(long)]
    pub vscode_js: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum UpdateCmd {
    /// Check GitHub Releases (uses 6h local cache unless --force is passed)
    Check {
        /// Bypass local 6h cache and query GitHub Releases API immediately
        #[arg(long)]
        force: bool,
    },
    /// Automatically download, verify SHA-256, and replace local AgDeck binaries from the latest GitHub Release
    #[command(visible_alias = "install", alias = "self")]
    Apply {
        /// Reinstall the latest GitHub Release even if already up to date (also allows updating a Cargo build directory)
        #[arg(long)]
        force: bool,
        /// Do not automatically restart the system tray helper after updating
        #[arg(long)]
        no_restart_tray: bool,
    },
    /// Open the latest GitHub Release page in the default browser
    Open,
}

#[derive(Subcommand, Debug)]
pub enum ExitCmd {
    /// Lock Fail-Closed rules first, then establish & verify the active exit
    Enable {
        #[arg(long)]
        id: Option<String>,
        /// Safely terminate an unmanaged external ssh.exe occupying the local SSH port before connecting
        #[arg(long)]
        takeover_ssh: bool,
    },
    /// Disconnect exit tunnel while keeping Fail-Closed rules locked
    Disable,
    /// Install Fail-Closed rules offline without starting tunnel
    RulesOnly,
    /// Stop tunnel and uninstall Fail-Closed rules (restore original subscriptions)
    RestoreAll,
    /// List configured exit profiles
    List,
    /// Switch active exit profile
    Use { id_or_name: String },
    /// Add or update an SSH VPS exit profile (optional password stored encrypted via DPAPI for automated key-push & login)
    AddSsh {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 22)]
        port: u16,
        #[arg(long, default_value = "root")]
        user: String,
        #[arg(long, default_value_t = 17891)]
        local_port: u16,
        /// Prompt without echo for an optional SSH password (or pass via AGDECK_SSH_PASS env var)
        #[arg(long)]
        with_password: bool,
        /// Explicitly clear any saved SSH password for this profile
        #[arg(long)]
        clear_pass: bool,
    },
    /// Add or update a SOCKS5 exit profile (password stored encrypted via DPAPI; omit --pass to prompt or clear with --clear-pass)
    AddSocks5 {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 1080)]
        port: u16,
        #[arg(long, default_value = "")]
        user: String,
        /// Optional password (or set AGDECK_SOCKS_PASS; pass empty string or --clear-pass to remove saved password)
        #[arg(long)]
        pass: Option<String>,
        /// Explicitly clear any saved password for this SOCKS5 profile
        #[arg(long)]
        clear_pass: bool,
    },
    /// Delete an exit profile
    Remove { id: String },
    /// Update service pinning toggles (auto-reloads rules if Fail-Closed lock is active)
    Pin {
        #[arg(long)]
        google: Option<bool>,
        #[arg(long)]
        claude: Option<bool>,
        #[arg(long)]
        chatgpt: Option<bool>,
        #[arg(long)]
        shared_saas: Option<bool>,
    },
    /// Run concurrent dual-end IP consistency & service reachability probes
    Probe,
    /// Run ipforai.cc/sh AI exit purity check (via Git Bash if installed)
    AiCheck {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Generate Ed25519 SSH tunnel key if missing (and optionally push public key to active SSH VPS)
    InitSshKey {
        /// Test passwordless login and push ~/.ssh/id_ed25519_la.pub to the active SSH exit
        #[arg(long)]
        push: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum AccountCmd {
    /// List accounts stored in the local DPAPI vault (tokens redacted in --json)
    List,
    /// Show currently active Windows Credential Manager summary (read-only)
    Show,
    /// Capture signed-in local Antigravity account(s) (OS Keyring/Keychain, ~/.gemini/*, APP/IDE state.vscdb) into encrypted vault
    Capture {
        #[arg(long)]
        alias: Option<String>,
        /// Offline capture only (skip online token hydration via proxy)
        #[arg(long)]
        offline: bool,
    },
    /// Fail-Closed account switch (omit query to round-robin next healthy account; supports --target auto|app|ide|cli)
    Switch {
        /// Account index, email, or alias (omit to auto-select next healthy account in vault)
        query: Option<String>,
        #[arg(long)]
        no_keyring: bool,
        #[arg(long)]
        no_files: bool,
        /// Skip synchronizing APP & IDE state.vscdb databases
        #[arg(long)]
        no_vscdb: bool,
        /// Skip synchronizing per-account isolated device fingerprint (storage.json / app_storage.json)
        #[arg(long)]
        no_device: bool,
        /// Offline fallback: skip pre-switch online token refresh and project resolution
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        kill: bool,
        #[arg(long)]
        no_launch: bool,
        #[arg(long)]
        monitor: bool,
        /// Target client: auto | app | ide | cli (agy)
        #[arg(long, default_value = "auto")]
        target: String,
    },
    /// Browser OAuth login with token exchange strictly routed via local proxy mixed port
    Login {
        #[arg(long, default_value = "personal")]
        client: String,
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        /// Manual mode: print authorization URL without auto-opening browser and accept pasted callback URL or code on stdin
        #[arg(long)]
        manual: bool,
    },
    /// Import an account directly from a Google OAuth refresh_token (read via stdin, AGDECK_REFRESH_TOKEN, or masked prompt; strictly routed via proxy)
    ImportToken {
        #[arg(long, default_value = "personal")]
        client: String,
        #[arg(long)]
        alias: Option<String>,
        /// Read raw refresh_token from standard input (pipe-friendly)
        #[arg(long)]
        stdin: bool,
    },
    /// View or refresh dual-window (5h + 7d) account quotas via strict per-account exit isolation
    Quota {
        /// Account index, email, or alias (omit or pass --all for all accounts)
        query: Option<String>,
        /// Show or refresh all accounts in the vault
        #[arg(long)]
        all: bool,
        /// Force live quota refresh via proxy instead of reading local cache
        #[arg(long)]
        refresh: bool,
    },
    /// Manually run a single data-plane generateContent probe to detect TOS ban / appeal URL
    ProbeBan {
        /// Account index, email, or alias
        query: String,
    },
    /// Inspect, generate, capture, or restore per-account isolated device fingerprints
    Device {
        #[command(subcommand)]
        action: DeviceCmd,
    },
    /// Bind or unbind an account to a dedicated exit profile
    BindExit {
        account: String,
        #[arg(long)]
        exit: Option<String>,
        #[arg(long)]
        clear: bool,
    },
    /// Set or clear an account alias
    Rename {
        account: String,
        #[arg(default_value = "")]
        alias: String,
    },
    /// Delete an account from the vault (does not alter running client)
    Delete { account: String },
    /// List DPAPI-encrypted Keyring backups
    Backups,
    /// Safely stop client, restore a DPAPI Keyring backup (0 = latest), sync ~/.gemini/*, and relaunch
    RestoreBackup {
        /// 0-based index from `agdeck account backups` (0 = latest)
        #[arg(long, default_value_t = 0)]
        index: usize,
        /// Do not relaunch client after restoring backup
        #[arg(long)]
        no_launch: bool,
        /// Client target to stop & relaunch (app | ide)
        #[arg(long, default_value = "app")]
        target: String,
    },
    /// Save OAuth client ID & secret into local DPAPI vault (omit --client-secret to prompt masked)
    OauthSet {
        #[arg(long, default_value = "personal")]
        client: String,
        #[arg(long)]
        client_id: String,
        #[arg(long)]
        client_secret: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum DeviceCmd {
    /// Show saved original machine baseline and bound device fingerprint(s)
    Show {
        /// Optional account index, email, or alias (omit to list all accounts)
        account: Option<String>,
    },
    /// Generate and bind a new isolated device fingerprint for an account
    Generate { account: String },
    /// Capture current local storage.json device fingerprint and bind it to an account
    Capture { account: String },
    /// Restore the original machine baseline (device_original.json) to all local storage.json files
    RestoreBaseline,
}

#[derive(Subcommand, Debug)]
pub enum ShortcutCmd {
    Status,
    Create {
        #[arg(long, default_value = "app")]
        target: String,
    },
    Remove {
        #[arg(long, default_value = "app")]
        target: String,
    },
    SyncPowertools,
}

#[derive(Subcommand, Debug)]
pub enum TrayCmd {
    /// Show running state, helper path, and sign-in autostart status
    Status,
    /// Start the tray icon (quiet if already running)
    Start,
    /// Gracefully stop the running system tray icon (preserves Fail-Closed rules & exits)
    Stop,
    /// Enable or disable tray autostart at sign-in
    Autostart {
        /// "on" or "off"
        state: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum PatchCmd {
    Status {
        #[arg(long)]
        refresh: bool,
    },
    Apply {
        #[arg(long)]
        target: String,
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        force: bool,
    },
    Orchestrator {
        #[arg(long)]
        target: String,
        #[arg(long)]
        path: Option<String>,
    },
    Restore {
        #[arg(long)]
        target: String,
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum VaultCmd {
    Export {
        file: PathBuf,
        /// Optional passphrase (omit to use AGDECK_BUNDLE_PASSPHRASE or masked prompt)
        #[arg(long)]
        passphrase: Option<String>,
    },
    Import {
        file: PathBuf,
        /// Optional passphrase (omit to use AGDECK_BUNDLE_PASSPHRASE or masked prompt)
        #[arg(long)]
        passphrase: Option<String>,
    },
}
