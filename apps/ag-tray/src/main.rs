#![cfg_attr(windows, windows_subsystem = "windows")]

use app_core::{AppConfig, AppPaths, I18n};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};

#[derive(Parser, Debug)]
#[command(
    name = "agdeck-tray",
    version,
    about = "AgDeck windowless Windows system tray & zero-flash TUN-free launcher helper"
)]
struct TrayCli {
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<TrayCmd>,
}

#[derive(Subcommand, Debug)]
enum TrayCmd {
    /// Run resident system tray icon (default when invoked without arguments)
    Tray {
        /// Exit quietly without a popup if another tray instance for this data dir is already running
        #[arg(long)]
        quiet_if_running: bool,
    },
    /// Zero-flash direct TUN-free launch invoked by desktop .lnk shortcuts
    Launch {
        #[arg(long, default_value = "app")]
        target: String,
        #[arg(long)]
        gui_notify: bool,
    },
    /// Internal zero-flash windowless trampoline for spawning Electron GUI apps without a console
    #[command(name = "_spawn-detached", hide = true)]
    SpawnDetached {
        #[arg(long)]
        work_dir: Option<PathBuf>,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
}

fn load_i18n_for(config: Option<&AppConfig>) -> I18n {
    let lang = config.and_then(|c| c.ui.language.as_deref());
    I18n::load(lang).unwrap_or_else(|_| I18n::load(Some("zh-CN")).expect("builtin zh-CN locale"))
}

fn main() {
    if let Some(code) = proxy_core::try_run_ssh_askpass_helper() {
        std::process::exit(code);
    }

    let is_internal_trampoline = std::env::args_os()
        .nth(1)
        .is_some_and(|a| a == "_spawn-detached");

    let cli = match TrayCli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            if is_internal_trampoline {
                std::process::exit(2);
            }
            use clap::error::ErrorKind;
            match e.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    show_info("AgDeck Tray", &e.to_string());
                }
                _ => {
                    show_error("AgDeck Tray", &e.to_string());
                    std::process::exit(2);
                }
            }
            return;
        }
    };

    // Fast path: internal windowless trampoline (never touches data_dir or shows MessageBoxW).
    if let Some(TrayCmd::SpawnDetached { work_dir, cmd }) = cli.command {
        if !run_spawn_detached(work_dir.as_deref(), &cmd) {
            std::process::exit(1);
        }
        return;
    }

    let paths = match AppPaths::resolve(cli.data_dir.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            show_error("AgDeck", &e.to_string());
            std::process::exit(1);
        }
    };
    let _ = paths.ensure_dirs();

    match cli.command.unwrap_or(TrayCmd::Tray {
        quiet_if_running: false,
    }) {
        TrayCmd::Launch { target, gui_notify } => {
            if !run_direct_launch(&paths, cli.data_dir.as_deref(), &target, gui_notify) {
                std::process::exit(1);
            }
        }
        TrayCmd::Tray { quiet_if_running } => {
            #[cfg(windows)]
            win_tray::run_tray_loop(paths, cli.data_dir, quiet_if_running);
            #[cfg(not(windows))]
            let _ = quiet_if_running;
        }
        TrayCmd::SpawnDetached { .. } => unreachable!(),
    }
}

fn run_spawn_detached(work_dir: Option<&Path>, cmd: &[String]) -> bool {
    let Some((exe, args)) = cmd.split_first() else {
        return false;
    };
    let mut proc = std::process::Command::new(exe);
    proc.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    if let Some(dir) = work_dir {
        proc.current_dir(dir);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        proc.creation_flags(CREATE_NEW_PROCESS_GROUP);
    }
    proc.spawn().is_ok()
}

fn handle_launch_warnings(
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

fn run_direct_launch(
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

fn open_console_tui(custom_data_dir: Option<&Path>) {
    #[cfg(windows)]
    {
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
        let cli_exe = runtime_core::find_cli_exe().unwrap_or_else(|| PathBuf::from("agdeck.exe"));
        let mut args = Vec::new();
        if let Some(dir) = custom_data_dir {
            args.push("--data-dir".to_string());
            args.push(dir.to_string_lossy().into_owned());
        }
        let work_dir = cli_exe.parent();
        let _ = runtime_core::spawn_console_process(&cli_exe, &args, work_dir);
    }
    #[cfg(not(windows))]
    {
        let _ = custom_data_dir;
    }
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn show_error(title: &str, msg: &str) {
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
fn show_info(title: &str, msg: &str) {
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
fn ask_yes_no(title: &str, msg: &str) -> bool {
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

#[cfg(not(windows))]
fn show_error(_title: &str, _msg: &str) {}
#[cfg(not(windows))]
fn show_info(_title: &str, _msg: &str) {}
#[cfg(not(windows))]
fn ask_yes_no(_title: &str, _msg: &str) -> bool {
    false
}

#[cfg(windows)]
mod win_tray {
    use super::{ask_yes_no, load_i18n_for, open_console_tui, show_error, show_info, to_wide};
    use app_core::{
        AccountQuotaSnapshot, AccountStore, AppConfig, AppPaths, ProxyMode, QuotaAccountStatus,
        QuotaCacheFile, SecretStore,
    };
    use patcher_core::{PatchCache, TargetKind};
    use proxy_core::{ExitLinkState, ProxyLiveSnapshot, RouteState};
    use runtime_core::{
        CURRENT_VERSION, SwitchOptions, TRAY_WINDOW_CLASS, UpdateCheckCache,
        check_github_release_update, open_release_page, refresh_all_accounts_quota,
        switch_account_fail_closed, tray_mutex_name, tray_window_title,
    };
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM, LRESULT, POINT,
        RECT, WPARAM,
    };
    use windows_sys::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, COLOR_GRAYTEXT, COLOR_MENU, COLOR_MENUTEXT,
        CreateBitmap, CreateDIBSection, CreateFontIndirectW, CreatePen, CreateSolidBrush,
        DIB_RGB_COLORS, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_RIGHT, DT_SINGLELINE, DT_VCENTER,
        DeleteObject, DrawTextW, FillRect, GetDC, GetDeviceCaps, GetSysColor, LOGPIXELSY, PS_SOLID,
        ReleaseDC, RoundRect, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::Controls::{DRAWITEMSTRUCT, MEASUREITEMSTRUCT, ODT_MENU};
    use windows_sys::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
        Shell_NotifyIconW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW,
        HICON, HMENU, ICONINFO, IDI_APPLICATION, InsertMenuItemW, KillTimer, LoadIconW,
        MENUITEMINFOW, MF_GRAYED, MF_POPUP, MF_SEPARATOR, MF_STRING, MFS_DISABLED, MFT_OWNERDRAW,
        MIIM_DATA, MIIM_FTYPE, MIIM_ID, MIIM_STATE, MSG, NONCLIENTMETRICSW, PostMessageW,
        PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SPI_GETNONCLIENTMETRICS,
        SetForegroundWindow, SetTimer, SystemParametersInfoW, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
        TPM_RETURNCMD, TrackPopupMenu, TranslateMessage, WM_APP, WM_CLOSE, WM_DESTROY, WM_DRAWITEM,
        WM_LBUTTONDBLCLK, WM_MEASUREITEM, WM_NULL, WM_RBUTTONUP, WM_TIMER, WNDCLASSW,
    };

    const WM_TRAY_ICON: u32 = WM_APP + 1;
    const WM_TRAY_REFRESH: u32 = WM_APP + 2;
    const TRAY_ID: u32 = 1;
    const TIMER_REFRESH_ID: usize = 1;
    const REFRESH_INTERVAL_MS: u32 = 5_000;
    const MAX_MENU_ITEMS: usize = 32;
    const INLINE_ACCOUNT_LIMIT: usize = 8;
    const INLINE_BARS_ACCOUNT_LIMIT: usize = 4;

    #[derive(Clone)]
    struct OwnerDrawQuotaRow {
        label: String,
        percentage: i32,
        reset_text: String,
        tripped: bool,
    }

    thread_local! {
        static MENU_QUOTA_ROWS: RefCell<Vec<OwnerDrawQuotaRow>> = const { RefCell::new(Vec::new()) };
    }

    const fn gdi_rgb(r: u8, g: u8, b: u8) -> u32 {
        (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
    }

    fn scale_px(px: i32, dpi: i32) -> i32 {
        (px * dpi + 48) / 96
    }

    unsafe fn window_dpi(hwnd: HWND) -> i32 {
        let hdc = unsafe { GetDC(hwnd) };
        if hdc.is_null() {
            return 96;
        }
        let dpi = unsafe { GetDeviceCaps(hdc, LOGPIXELSY as i32) };
        unsafe { ReleaseDC(hwnd, hdc) };
        if dpi > 0 { dpi } else { 96 }
    }

    unsafe fn measure_quota_row(hwnd: HWND, mis: &mut MEASUREITEMSTRUCT) {
        let dpi = unsafe { window_dpi(hwnd) };
        mis.itemWidth = scale_px(476, dpi) as u32;
        mis.itemHeight = scale_px(24, dpi) as u32;
    }

    unsafe fn draw_quota_row(dis: &DRAWITEMSTRUCT, row: &OwnerDrawQuotaRow) {
        let hdc = dis.hDC;
        if hdc.is_null() {
            return;
        }
        let dpi = {
            let d = unsafe { GetDeviceCaps(hdc, LOGPIXELSY as i32) };
            if d > 0 { d } else { 96 }
        };
        let rc = dis.rcItem;

        // Paint native menu background so the progress bar row blends seamlessly into the popup.
        let bg_brush = unsafe { CreateSolidBrush(GetSysColor(COLOR_MENU)) };
        if !bg_brush.is_null() {
            unsafe {
                FillRect(hdc, &rc, bg_brush);
                DeleteObject(bg_brush);
            }
        }

        // Load exact Windows system menu font (same face & DPI size as adjacent native items).
        let mut ncm: NONCLIENTMETRICSW = unsafe { std::mem::zeroed() };
        ncm.cbSize = std::mem::size_of::<NONCLIENTMETRICSW>() as u32;
        let menu_font = if unsafe {
            SystemParametersInfoW(
                SPI_GETNONCLIENTMETRICS,
                ncm.cbSize,
                (&mut ncm as *mut NONCLIENTMETRICSW).cast(),
                0,
            )
        } != 0
        {
            unsafe { CreateFontIndirectW(&ncm.lfMenuFont) }
        } else {
            null_mut()
        };
        let old_font = if !menu_font.is_null() {
            unsafe { SelectObject(hdc, menu_font) }
        } else {
            null_mut()
        };

        let old_bk = unsafe { SetBkMode(hdc, TRANSPARENT as i32) };

        // Right-anchored layout so all bars, percentages, and reset times align vertically.
        let pad_left = scale_px(22, dpi);
        let pad_right = scale_px(12, dpi);
        let reset_w = scale_px(76, dpi);
        let pct_w = scale_px(42, dpi);
        let bar_w = scale_px(96, dpi);
        let gap = scale_px(8, dpi);

        let reset_right = (rc.right - pad_right).max(rc.left + pad_left);
        let reset_left = (reset_right - reset_w).max(rc.left + pad_left);
        let pct_right = (reset_left - gap).max(rc.left + pad_left);
        let pct_left = (pct_right - pct_w).max(rc.left + pad_left);
        let bar_right = (pct_left - gap).max(rc.left + pad_left);
        let bar_left = (bar_right - bar_w).max(rc.left + pad_left);
        let label_right = (bar_left - gap).max(rc.left + pad_left);

        // 1. Pool + window label (e.g. "Gemini · 5小时剩余额度")
        let mut label_rc = RECT {
            left: rc.left + pad_left,
            top: rc.top,
            right: label_right,
            bottom: rc.bottom,
        };
        unsafe {
            SetTextColor(hdc, GetSysColor(COLOR_MENUTEXT));
            let wide = to_wide(&row.label);
            DrawTextW(
                hdc,
                wide.as_ptr(),
                (wide.len().saturating_sub(1)) as i32,
                &mut label_rc,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
            );
        }

        // 2. Smooth rounded GDI progress bar track + colored fill
        if bar_right > bar_left + scale_px(12, dpi) {
            let bar_h = scale_px(10, dpi).max(6);
            let bar_top = rc.top + ((rc.bottom - rc.top) - bar_h) / 2;
            let bar_bottom = bar_top + bar_h;
            let radius = bar_h;

            let track_pen = unsafe { CreatePen(PS_SOLID, 1, gdi_rgb(203, 210, 219)) };
            let track_brush = unsafe { CreateSolidBrush(gdi_rgb(226, 232, 240)) };
            let old_pen = unsafe { SelectObject(hdc, track_pen) };
            let old_brush = unsafe { SelectObject(hdc, track_brush) };
            unsafe {
                RoundRect(
                    hdc, bar_left, bar_top, bar_right, bar_bottom, radius, radius,
                );
                SelectObject(hdc, old_brush);
                SelectObject(hdc, old_pen);
                DeleteObject(track_brush);
                DeleteObject(track_pen);
            }

            let pct = row.percentage.clamp(0, 100);
            let (fill_col, pct_text_col) = if row.tripped || pct < 15 {
                (gdi_rgb(220, 38, 38), gdi_rgb(185, 28, 28))
            } else if pct < 50 {
                (gdi_rgb(217, 119, 6), gdi_rgb(180, 83, 9))
            } else {
                (gdi_rgb(34, 160, 86), gdi_rgb(21, 128, 61))
            };

            if pct > 0 {
                let total_w = bar_right - bar_left;
                let fill_w = ((total_w * pct + 50) / 100)
                    .max(scale_px(5, dpi))
                    .min(total_w);
                let fill_pen = unsafe { CreatePen(PS_SOLID, 1, fill_col) };
                let fill_brush = unsafe { CreateSolidBrush(fill_col) };
                let old_pen = unsafe { SelectObject(hdc, fill_pen) };
                let old_brush = unsafe { SelectObject(hdc, fill_brush) };
                unsafe {
                    RoundRect(
                        hdc,
                        bar_left,
                        bar_top,
                        bar_left + fill_w,
                        bar_bottom,
                        radius,
                        radius,
                    );
                    SelectObject(hdc, old_brush);
                    SelectObject(hdc, old_pen);
                    DeleteObject(fill_brush);
                    DeleteObject(fill_pen);
                }
            }

            // 3. Percentage text
            let mut pct_rc = RECT {
                left: pct_left,
                top: rc.top,
                right: pct_right,
                bottom: rc.bottom,
            };
            unsafe {
                SetTextColor(hdc, pct_text_col);
                let pct_wide = to_wide(&format!("{pct}%"));
                DrawTextW(
                    hdc,
                    pct_wide.as_ptr(),
                    (pct_wide.len().saturating_sub(1)) as i32,
                    &mut pct_rc,
                    DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                );
            }
        }

        // 4. Reset countdown (or weekly circuit-breaker badge)
        if !row.reset_text.is_empty() && reset_right > reset_left {
            let mut reset_rc = RECT {
                left: reset_left,
                top: rc.top,
                right: reset_right,
                bottom: rc.bottom,
            };
            let reset_col = if row.tripped {
                gdi_rgb(185, 28, 28)
            } else {
                unsafe { GetSysColor(COLOR_GRAYTEXT) }
            };
            unsafe {
                SetTextColor(hdc, reset_col);
                let rst_wide = to_wide(&row.reset_text);
                DrawTextW(
                    hdc,
                    rst_wide.as_ptr(),
                    (rst_wide.len().saturating_sub(1)) as i32,
                    &mut reset_rc,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
                );
            }
        }

        unsafe {
            SetBkMode(hdc, old_bk);
            if !old_font.is_null() {
                SelectObject(hdc, old_font);
            }
            if !menu_font.is_null() {
                DeleteObject(menu_font);
            }
        }
    }

    const CMD_OPEN_TUI: usize = 1001;
    const CMD_EXIT_ENABLE: usize = 1002;
    const CMD_EXIT_DISABLE: usize = 1003;
    const CMD_LAUNCH_APP: usize = 1004;
    const CMD_LAUNCH_IDE: usize = 1005;
    const CMD_EXIT_TAKEOVER: usize = 1006;
    const CMD_REFRESH_QUOTAS: usize = 1007;
    const CMD_TOGGLE_PROXY_MODE: usize = 1008;
    const CMD_UPDATE_OPEN: usize = 1009;
    const CMD_UPDATE_CHECK: usize = 1010;
    const CMD_QUIT: usize = 1099;
    const CMD_EXIT_BASE: usize = 2000;
    const CMD_ACCOUNT_BASE: usize = 3000;
    const CMD_QUOTA_ROW_BASE: usize = 4000;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TrayHealth {
        Green,
        Yellow,
        Gray,
    }

    impl TrayHealth {
        fn index(self) -> usize {
            match self {
                Self::Green => 0,
                Self::Yellow => 1,
                Self::Gray => 2,
            }
        }
    }

    #[derive(Clone)]
    struct TraySnapshot {
        cfg: AppConfig,
        accounts: AccountStore,
        quotas: QuotaCacheFile,
        proxy: ProxyLiveSnapshot,
        active_email: String,
        patch_alerts: usize,
        health: TrayHealth,
        update_info: Option<UpdateCheckCache>,
    }

    /// Pre-created immutable status icons kept alive for the entire tray lifetime (zero UAF risk).
    struct StatusIconTable {
        entries: Mutex<[(HICON, bool); 3]>,
    }

    unsafe impl Send for StatusIconTable {}
    unsafe impl Sync for StatusIconTable {}

    impl StatusIconTable {
        fn create_all() -> Self {
            Self {
                entries: Mutex::new([
                    create_status_icon(TrayHealth::Green),
                    create_status_icon(TrayHealth::Yellow),
                    create_status_icon(TrayHealth::Gray),
                ]),
            }
        }

        fn get(&self, health: TrayHealth) -> HICON {
            let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            guard[health.index()].0
        }

        fn destroy_all(&self) {
            let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            for (hicon, owned) in guard.iter_mut() {
                if *owned && !hicon.is_null() {
                    unsafe {
                        DestroyIcon(*hicon);
                    }
                    *hicon = null_mut();
                    *owned = false;
                }
            }
        }
    }

    struct TrayRuntime {
        paths: AppPaths,
        custom_data_dir: Option<PathBuf>,
        snapshot: Mutex<TraySnapshot>,
        icons: StatusIconTable,
        hwnd: AtomicUsize,
        refresh_in_flight: AtomicBool,
        quota_refresh_in_flight: AtomicBool,
        update_check_in_flight: AtomicBool,
        action_busy: AtomicBool,
        active_workers: AtomicUsize,
        shutting_down: AtomicBool,
        wm_taskbar_created: AtomicU32,
    }

    static TRAY_RT: OnceLock<Arc<TrayRuntime>> = OnceLock::new();

    struct SingleInstanceMutex(HANDLE);

    impl Drop for SingleInstanceMutex {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    /// Acquire a per-data-dir Windows named mutex keyed on the normalized canonical data root.
    /// Returns `Ok(None)` if another instance is already running, or `Err` on Win32 failure.
    fn acquire_single_instance(paths: &AppPaths) -> std::io::Result<Option<SingleInstanceMutex>> {
        let name = tray_mutex_name(paths);
        let wide = to_wide(&name);
        unsafe {
            let handle = CreateMutexW(null(), 0, wide.as_ptr());
            if handle.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(handle);
                return Ok(None);
            }
            Ok(Some(SingleInstanceMutex(handle)))
        }
    }

    fn escape_menu_label(s: &str) -> String {
        s.replace('&', "&&")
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

    fn compute_health(proxy: &ProxyLiveSnapshot, patch_alerts: usize) -> TrayHealth {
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

    fn sample_tray_snapshot(paths: &AppPaths, include_patches: bool) -> TraySnapshot {
        let cfg = AppConfig::load_or_default(paths).unwrap_or_default();
        let sec = SecretStore::load_or_default(paths).unwrap_or_default();
        let accounts = account_core::load_vault(paths).unwrap_or_default();
        let quotas = QuotaCacheFile::load_or_default(paths);
        let proxy = proxy_core::sample_live_status(paths, &cfg, &sec, false);
        let active_email = account_core::read_active_email().unwrap_or_else(|| "-".into());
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

    fn create_status_icon(health: TrayHealth) -> (HICON, bool) {
        type Rgb = (u8, u8, u8);
        let (ring_rgb, core_rgb, glyph_rgb): (Rgb, Rgb, Rgb) = match health {
            TrayHealth::Green => ((0x22, 0xC5, 0x5E), (0x0F, 0x17, 0x2A), (0xF8, 0xFA, 0xFC)),
            TrayHealth::Yellow => ((0xF5, 0x9E, 0x0B), (0x1C, 0x19, 0x17), (0xFF, 0xFB, 0xEB)),
            TrayHealth::Gray => ((0x94, 0xA3, 0xB8), (0x1E, 0x29, 0x3B), (0xE2, 0xE8, 0xF0)),
        };

        // 32x32 32-bit ARGB icon scales crisply across 100%..200% Windows HiDPI taskbars.
        const SIZE: i32 = 32;
        let mut pixels = [0u8; (SIZE * SIZE * 4) as usize];
        let cx = 15.5f32;
        let cy = 15.5f32;

        // Point-to-segment distance helper for crisp vector "A" monogram strokes.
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

                // Crisp white "A" monogram centered inside the dark badge core.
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
                // BGRA for 32-bit Windows icon DIB
                pixels[idx] = b;
                pixels[idx + 1] = g;
                pixels[idx + 2] = r;
                pixels[idx + 3] = a;
            }
        }

        // Zero-initialized 1-bpp AND mask (4 bytes per 32px row * 32 rows = 128 bytes; 0 = use alpha channel).
        let mask_bits = [0u8; (SIZE * SIZE / 8) as usize];

        unsafe {
            let mut bmi: BITMAPINFO = std::mem::zeroed();
            bmi.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: SIZE,
                biHeight: -SIZE, // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            };

            let mut bits: *mut core::ffi::c_void = null_mut();
            let hbm_color =
                CreateDIBSection(null_mut(), &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
            if hbm_color.is_null() || bits.is_null() {
                if !hbm_color.is_null() {
                    DeleteObject(hbm_color);
                }
                return (LoadIconW(null_mut(), IDI_APPLICATION), false);
            }
            std::ptr::copy_nonoverlapping(pixels.as_ptr(), bits as *mut u8, pixels.len());

            let hbm_mask = CreateBitmap(SIZE, SIZE, 1, 1, mask_bits.as_ptr().cast());
            if hbm_mask.is_null() {
                DeleteObject(hbm_color);
                return (LoadIconW(null_mut(), IDI_APPLICATION), false);
            }

            let ii = ICONINFO {
                fIcon: 1,
                xHotspot: 0,
                yHotspot: 0,
                hbmMask: hbm_mask,
                hbmColor: hbm_color,
            };
            let hicon = CreateIconIndirect(&ii);
            DeleteObject(hbm_color);
            DeleteObject(hbm_mask);

            if hicon.is_null() {
                (LoadIconW(null_mut(), IDI_APPLICATION), false)
            } else {
                (hicon, true)
            }
        }
    }

    fn truncate_chars(s: &str, max_chars: usize) -> String {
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

    fn build_tooltip_text(snap: &TraySnapshot) -> String {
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
        for pool in q.pool_window_summaries(now_ts, is_zh).into_iter().take(2) {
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
        // Fits comfortably within Windows NOTIFYICONDATAW.szTip 127 UTF-16 char limit.
        append_tooltip_update_notice(lines.join("\n"), snap, is_zh)
    }

    fn build_owner_draw_quota_rows(
        snap: &AccountQuotaSnapshot,
        is_zh: bool,
        now_ts: i64,
    ) -> Vec<OwnerDrawQuotaRow> {
        let mut rows = Vec::new();
        for pool in snap.pool_window_summaries(now_ts, is_zh) {
            if let Some(pct) = pool.pct_5h {
                rows.push(OwnerDrawQuotaRow {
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
                rows.push(OwnerDrawQuotaRow {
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
        rows
    }

    unsafe fn append_quota_bars_for_snapshot(
        menu: HMENU,
        snap: &AccountQuotaSnapshot,
        is_zh: bool,
        now_ts: i64,
    ) {
        let status_line = match &snap.status {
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
            _ => None,
        };
        if let Some(line) = status_line {
            unsafe {
                AppendMenuW(
                    menu,
                    MF_STRING | MF_GRAYED,
                    0,
                    to_wide(&escape_menu_label(&line)).as_ptr(),
                );
            }
            if snap.is_abnormal() {
                return;
            }
        }

        let rows = build_owner_draw_quota_rows(snap, is_zh, now_ts);
        if rows.is_empty() {
            let empty_msg = if is_zh {
                "    暂无双窗额度缓存"
            } else {
                "    No dual-window quota cached"
            };
            unsafe {
                AppendMenuW(
                    menu,
                    MF_STRING | MF_GRAYED,
                    0,
                    to_wide(&escape_menu_label(empty_msg)).as_ptr(),
                );
            }
            return;
        }
        for row in rows {
            let idx = MENU_QUOTA_ROWS.with(|slot| {
                let mut vec = slot.borrow_mut();
                let id = vec.len();
                vec.push(row);
                id
            });
            unsafe {
                let mut mii: MENUITEMINFOW = std::mem::zeroed();
                mii.cbSize = std::mem::size_of::<MENUITEMINFOW>() as u32;
                mii.fMask = MIIM_FTYPE | MIIM_STATE | MIIM_ID | MIIM_DATA;
                mii.fType = MFT_OWNERDRAW;
                mii.fState = MFS_DISABLED;
                mii.wID = (CMD_QUOTA_ROW_BASE + idx) as u32;
                mii.dwItemData = idx;
                InsertMenuItemW(menu, u32::MAX, 1, &mii);
            }
        }
    }

    fn format_account_header_label(
        a: &app_core::AccountRecord,
        is_cur: bool,
        quotas: &QuotaCacheFile,
    ) -> String {
        let email_part = truncate_chars(&a.email, 28);
        let tier_part = quotas
            .get(&a.email)
            .and_then(|q| q.tier_badge())
            .map(|t| format!("  [{t}]"))
            .unwrap_or_default();
        escape_menu_label(&format!(
            "{}#{} {}{}",
            if is_cur { "★ " } else { "   " },
            a.index,
            email_part,
            tier_part
        ))
    }

    fn format_account_menu_label(
        a: &app_core::AccountRecord,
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
        escape_menu_label(&format!(
            "{}#{} {}  {}",
            if is_cur { "★ " } else { "   " },
            a.index,
            email_part,
            q_part
        ))
    }

    unsafe fn fill_nid(hwnd: HWND, hicon: HICON, tip_text: &str) -> NOTIFYICONDATAW {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ID;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY_ICON;
        nid.hIcon = hicon;
        let tip = to_wide(tip_text);
        let max_chars = nid.szTip.len().saturating_sub(1);
        let copy_len = tip.len().saturating_sub(1).min(max_chars);
        nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);
        nid.szTip[copy_len] = 0;
        nid
    }

    fn sync_tray_icon(hwnd: HWND, rt: &TrayRuntime, add: bool) {
        let snap = rt
            .snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let hicon = rt.icons.get(snap.health);
        let tip = build_tooltip_text(&snap);
        unsafe {
            let nid = fill_nid(hwnd, hicon, &tip);
            Shell_NotifyIconW(if add { NIM_ADD } else { NIM_MODIFY }, &nid);
        }
    }

    /// RAII worker guard ensuring busy/refresh flags and active worker counts ALWAYS unwind cleanly.
    struct WorkerGuard {
        rt: Arc<TrayRuntime>,
        clear_action_busy: bool,
        clear_refresh: bool,
        clear_quota_refresh: bool,
        clear_update_check: bool,
    }

    impl Drop for WorkerGuard {
        fn drop(&mut self) {
            if self.clear_action_busy {
                self.rt.action_busy.store(false, Ordering::Release);
            }
            if self.clear_refresh {
                self.rt.refresh_in_flight.store(false, Ordering::Release);
            }
            if self.clear_quota_refresh {
                self.rt
                    .quota_refresh_in_flight
                    .store(false, Ordering::Release);
            }
            if self.clear_update_check {
                self.rt
                    .update_check_in_flight
                    .store(false, Ordering::Release);
            }
            self.rt.active_workers.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn trigger_background_refresh() {
        let Some(rt) = TRAY_RT.get().cloned() else {
            return;
        };
        if rt.shutting_down.load(Ordering::Acquire) || rt.hwnd.load(Ordering::Acquire) == 0 {
            return;
        }
        if rt
            .refresh_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        rt.active_workers.fetch_add(1, Ordering::AcqRel);
        std::thread::spawn(move || {
            let _guard = WorkerGuard {
                rt: Arc::clone(&rt),
                clear_action_busy: false,
                clear_refresh: true,
                clear_quota_refresh: false,
                clear_update_check: false,
            };
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let fresh = sample_tray_snapshot(&rt.paths, true);
                let mut guard = rt.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                *guard = fresh;
            }));
            if res.is_err() {
                app_core::append_runtime_log(&rt.paths, "ERROR tray background refresh panicked");
                return;
            }
            if !rt.shutting_down.load(Ordering::Acquire) {
                let hwnd_raw = rt.hwnd.load(Ordering::Acquire);
                if hwnd_raw != 0 {
                    unsafe {
                        PostMessageW(hwnd_raw as HWND, WM_TRAY_REFRESH, 0, 0);
                    }
                }
            }
        });
    }

    fn maybe_trigger_background_quota_refresh() {
        let Some(rt) = TRAY_RT.get().cloned() else {
            return;
        };
        if rt.shutting_down.load(Ordering::Acquire)
            || rt.action_busy.load(Ordering::Acquire)
            || rt.hwnd.load(Ordering::Acquire) == 0
        {
            return;
        }
        let snap = rt
            .snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let interval = snap.cfg.quota.auto_refresh_interval_mins;
        if interval == 0 || snap.accounts.accounts.is_empty() {
            return;
        }
        let proxy_ready = if snap.cfg.proxy.mode == ProxyMode::DirectLocal {
            snap.proxy.mixed_port_open
        } else {
            snap.proxy.client.route_state == RouteState::On && snap.proxy.mixed_port_open
        };
        if !proxy_ready {
            return;
        }
        let now_ms = chrono::Utc::now().timestamp_millis();
        if snap.quotas.is_batch_fresh(interval, now_ms) {
            return;
        }
        if rt
            .quota_refresh_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        rt.active_workers.fetch_add(1, Ordering::AcqRel);
        std::thread::spawn(move || {
            let _guard = WorkerGuard {
                rt: Arc::clone(&rt),
                clear_action_busy: false,
                clear_refresh: false,
                clear_quota_refresh: true,
                clear_update_check: false,
            };
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let cfg = AppConfig::load_or_default(&rt.paths).unwrap_or_default();
                let sec = SecretStore::load_or_default(&rt.paths).unwrap_or_default();
                if let Ok(rep) = refresh_all_accounts_quota(&rt.paths, &cfg, &sec, false)
                    && !rep.skipped_by_dedup
                {
                    app_core::append_runtime_log(
                        &rt.paths,
                        &format!(
                            "INFO tray auto quota refresh: refreshed={} skipped={} failed={}",
                            rep.refreshed, rep.skipped_inactive_exit, rep.failed
                        ),
                    );
                }
            }));
            if !rt.shutting_down.load(Ordering::Acquire) {
                trigger_background_refresh();
            }
        });
    }

    fn maybe_trigger_background_update_check() {
        let Some(rt) = TRAY_RT.get().cloned() else {
            return;
        };
        if rt.shutting_down.load(Ordering::Acquire)
            || rt.action_busy.load(Ordering::Acquire)
            || rt.hwnd.load(Ordering::Acquire) == 0
        {
            return;
        }
        let snap = rt
            .snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !snap.cfg.ui.auto_check_updates {
            return;
        }
        let now_ts = chrono::Utc::now().timestamp();
        if snap
            .update_info
            .as_ref()
            .is_some_and(|u| u.is_fresh(now_ts))
        {
            return;
        }
        if rt
            .update_check_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        rt.active_workers.fetch_add(1, Ordering::AcqRel);
        std::thread::spawn(move || {
            let _guard = WorkerGuard {
                rt: Arc::clone(&rt),
                clear_action_busy: false,
                clear_refresh: false,
                clear_quota_refresh: false,
                clear_update_check: true,
            };
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let cfg = AppConfig::load_or_default(&rt.paths).unwrap_or_default();
                match check_github_release_update(&rt.paths, &cfg, false) {
                    Ok(info) => {
                        if info.has_available_update() {
                            app_core::append_runtime_log(
                                &rt.paths,
                                &format!(
                                    "INFO tray detected new GitHub Release: {} (current v{})",
                                    info.display_latest_label().unwrap_or_default(),
                                    CURRENT_VERSION
                                ),
                            );
                        }
                        let mut guard = rt.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                        guard.update_info = Some(info);
                    }
                    Err(e) => {
                        app_core::append_runtime_log(
                            &rt.paths,
                            &format!("WARN tray background update check failed: {e}"),
                        );
                        if let Some(cached) = UpdateCheckCache::load_cached(&rt.paths) {
                            let mut guard = rt.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                            guard.update_info = Some(cached);
                        }
                    }
                }
            }));
            if !rt.shutting_down.load(Ordering::Acquire) {
                let hwnd_raw = rt.hwnd.load(Ordering::Acquire);
                if hwnd_raw != 0 {
                    unsafe {
                        PostMessageW(hwnd_raw as HWND, WM_TRAY_REFRESH, 0, 0);
                    }
                }
            }
        });
    }

    pub fn run_tray_loop(
        paths: AppPaths,
        custom_data_dir: Option<PathBuf>,
        quiet_if_running: bool,
    ) {
        let _single_guard = match acquire_single_instance(&paths) {
            Ok(Some(g)) => g,
            Ok(None) => {
                if !quiet_if_running {
                    let cfg = AppConfig::load_or_default(&paths).ok();
                    let i18n = load_i18n_for(cfg.as_ref());
                    show_info("AgDeck", i18n.text("tray.already_running"));
                }
                return;
            }
            Err(e) => {
                show_error(
                    "AgDeck",
                    &format!("Failed to initialize single-instance tray mutex: {e}"),
                );
                return;
            }
        };
        runtime_core::write_current_tray_instance_record(&paths);
        struct TrayRecordCleanup(AppPaths);
        impl Drop for TrayRecordCleanup {
            fn drop(&mut self) {
                runtime_core::clear_current_tray_instance_record(&self.0);
            }
        }
        let _record_cleanup = TrayRecordCleanup(paths.clone());

        // Fast initial snapshot (skips heavy patcher scan; full refresh runs immediately in background)
        let initial_snap = sample_tray_snapshot(&paths, false);
        let wm_taskbar_created =
            unsafe { RegisterWindowMessageW(to_wide("TaskbarCreated").as_ptr()) };
        let win_title = tray_window_title(&paths);

        let rt = Arc::new(TrayRuntime {
            paths,
            custom_data_dir,
            snapshot: Mutex::new(initial_snap),
            icons: StatusIconTable::create_all(),
            hwnd: AtomicUsize::new(0),
            refresh_in_flight: AtomicBool::new(false),
            quota_refresh_in_flight: AtomicBool::new(false),
            update_check_in_flight: AtomicBool::new(false),
            action_busy: AtomicBool::new(false),
            active_workers: AtomicUsize::new(0),
            shutting_down: AtomicBool::new(false),
            wm_taskbar_created: AtomicU32::new(wm_taskbar_created),
        });
        let _ = TRAY_RT.set(Arc::clone(&rt));

        unsafe {
            let hinst = GetModuleHandleW(null());
            let class_name = to_wide(TRAY_WINDOW_CLASS);
            // Keep WNDCLASSW.hIcon null so the window class never references a destroyed HICON.
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: null_mut(),
                hCursor: null_mut(),
                hbrBackground: null_mut(),
                lpszMenuName: null(),
                lpszClassName: class_name.as_ptr(),
            };
            RegisterClassW(&wc);

            let title = to_wide(&win_title);
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                hinst,
                null(),
            );
            if hwnd.is_null() {
                rt.icons.destroy_all();
                return;
            }

            rt.hwnd.store(hwnd as usize, Ordering::Release);
            sync_tray_icon(hwnd, &rt, true);
            SetTimer(hwnd, TIMER_REFRESH_ID, REFRESH_INTERVAL_MS, None);
            trigger_background_refresh();
            maybe_trigger_background_update_check();

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            rt.shutting_down.store(true, Ordering::Release);
            rt.hwnd.store(0, Ordering::Release);

            // Allow any in-flight file/DB mutation worker to finish cleanly before process exit
            for _ in 0..50 {
                if rt.active_workers.load(Ordering::Acquire) == 0 {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            // Destroy icons ONLY after NIM_DELETE (in WM_DESTROY) and window destruction.
            rt.icons.destroy_all();
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if let Some(rt) = TRAY_RT.get() {
            let taskbar_msg = rt.wm_taskbar_created.load(Ordering::Acquire);
            if taskbar_msg != 0 && msg == taskbar_msg {
                sync_tray_icon(hwnd, rt, true);
                return 0;
            }
        }

        match msg {
            WM_TRAY_ICON => {
                let ev = (lparam & 0xFFFF) as u32;
                if ev == WM_LBUTTONDBLCLK {
                    let data_dir = TRAY_RT.get().and_then(|rt| rt.custom_data_dir.clone());
                    open_console_tui(data_dir.as_deref());
                } else if ev == WM_RBUTTONUP {
                    show_context_menu(hwnd);
                }
                0
            }
            WM_TRAY_REFRESH => {
                if let Some(rt) = TRAY_RT.get()
                    && !rt.shutting_down.load(Ordering::Acquire)
                {
                    sync_tray_icon(hwnd, rt, false);
                }
                0
            }
            WM_MEASUREITEM => {
                if lparam != 0 {
                    let mis = unsafe { &mut *(lparam as *mut MEASUREITEMSTRUCT) };
                    if mis.CtlType == ODT_MENU {
                        unsafe { measure_quota_row(hwnd, mis) };
                        return 1;
                    }
                }
                0
            }
            WM_DRAWITEM => {
                if lparam != 0 {
                    let dis = unsafe { &*(lparam as *const DRAWITEMSTRUCT) };
                    if dis.CtlType == ODT_MENU {
                        let row =
                            MENU_QUOTA_ROWS.with(|slot| slot.borrow().get(dis.itemData).cloned());
                        if let Some(r) = row {
                            unsafe { draw_quota_row(dis, &r) };
                            return 1;
                        }
                    }
                }
                0
            }
            WM_TIMER => {
                if wparam == TIMER_REFRESH_ID {
                    trigger_background_refresh();
                    maybe_trigger_background_quota_refresh();
                    maybe_trigger_background_update_check();
                }
                0
            }
            WM_CLOSE => {
                if let Some(rt) = TRAY_RT.get() {
                    rt.shutting_down.store(true, Ordering::Release);
                    rt.hwnd.store(0, Ordering::Release);
                }
                unsafe {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_DESTROY => {
                if let Some(rt) = TRAY_RT.get() {
                    rt.shutting_down.store(true, Ordering::Release);
                    rt.hwnd.store(0, Ordering::Release);
                }
                unsafe {
                    KillTimer(hwnd, TIMER_REFRESH_ID);
                    let mut del_nid: NOTIFYICONDATAW = std::mem::zeroed();
                    del_nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                    del_nid.hWnd = hwnd;
                    del_nid.uID = TRAY_ID;
                    Shell_NotifyIconW(NIM_DELETE, &del_nid);
                    PostQuitMessage(0);
                }
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    fn show_context_menu(hwnd: HWND) {
        let Some(rt) = TRAY_RT.get().cloned() else {
            return;
        };
        let snap = rt
            .snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let i18n = load_i18n_for(Some(&snap.cfg));
        let is_zh = i18n.locale().starts_with("zh");
        let busy = rt.action_busy.load(Ordering::Acquire);
        let empty_label = escape_menu_label(&format!("({})", i18n.text("common.empty")));

        unsafe {
            MENU_QUOTA_ROWS.with(|slot| slot.borrow_mut().clear());
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }

            let is_direct = snap.cfg.proxy.mode == ProxyMode::DirectLocal;
            let busy_suffix = if busy {
                format!(" [{}]", i18n.text("common.loading"))
            } else {
                String::new()
            };
            let status_hdr = if is_direct {
                let mp = snap.proxy.client.mixed_port;
                let state_lbl = if snap.proxy.mixed_port_open {
                    if is_zh { "监听中" } else { "Online" }
                } else if is_zh {
                    "未监听"
                } else {
                    "Offline"
                };
                escape_menu_label(&format!(
                    "AgDeck | {}:{} ({}) | {}{}",
                    if is_zh { "本地直连" } else { "Direct" },
                    mp,
                    state_lbl,
                    snap.active_email,
                    busy_suffix
                ))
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
                escape_menu_label(&format!(
                    "AgDeck | {} | {} | {}{}",
                    exit_name, route_text, snap.active_email, busy_suffix
                ))
            };
            AppendMenuW(
                menu,
                MF_STRING | MF_GRAYED,
                0,
                to_wide(&status_hdr).as_ptr(),
            );
            if snap.patch_alerts > 0 {
                let alert_line = escape_menu_label(&i18n.format(
                    "status.patch_alert",
                    &[("count", &snap.patch_alerts.to_string())],
                ));
                AppendMenuW(
                    menu,
                    MF_STRING | MF_GRAYED,
                    0,
                    to_wide(&format!("! {alert_line}")).as_ptr(),
                );
            }
            AppendMenuW(menu, MF_SEPARATOR, 0, null());

            if is_direct {
                AppendMenuW(
                    menu,
                    MF_STRING,
                    CMD_TOGGLE_PROXY_MODE,
                    to_wide(&escape_menu_label(i18n.text("tray.switch_to_fail_closed"))).as_ptr(),
                );
            } else {
                if snap.proxy.is_external_ssh_only_occupier() {
                    AppendMenuW(
                        menu,
                        MF_STRING,
                        CMD_EXIT_TAKEOVER,
                        to_wide(&escape_menu_label(i18n.text("action.exit.takeover"))).as_ptr(),
                    );
                } else {
                    AppendMenuW(
                        menu,
                        MF_STRING,
                        CMD_EXIT_ENABLE,
                        to_wide(&escape_menu_label(i18n.text("tray.exit_enable"))).as_ptr(),
                    );
                }
                AppendMenuW(
                    menu,
                    MF_STRING,
                    CMD_EXIT_DISABLE,
                    to_wide(&escape_menu_label(i18n.text("tray.exit_disable"))).as_ptr(),
                );

                // Multi-exit submenu
                let exit_sub = CreatePopupMenu();
                if !exit_sub.is_null() {
                    if snap.cfg.exits.is_empty() {
                        AppendMenuW(
                            exit_sub,
                            MF_STRING | MF_GRAYED,
                            0,
                            to_wide(&empty_label).as_ptr(),
                        );
                    } else {
                        for (i, e) in snap.cfg.exits.iter().take(MAX_MENU_ITEMS).enumerate() {
                            let active =
                                snap.cfg.proxy.active_exit_id.as_deref() == Some(e.id.as_str());
                            let label = escape_menu_label(&format!(
                                "{}{} ({})",
                                if active { "● " } else { "   " },
                                e.name,
                                e.mode.as_str()
                            ));
                            AppendMenuW(
                                exit_sub,
                                MF_STRING,
                                CMD_EXIT_BASE + i,
                                to_wide(&label).as_ptr(),
                            );
                        }
                        if snap.cfg.exits.len() > MAX_MENU_ITEMS {
                            let extra = snap.cfg.exits.len() - MAX_MENU_ITEMS;
                            let more = if is_zh {
                                format!("（还有 {extra} 个出口 — 请打开控制台管理）")
                            } else {
                                format!("(+{extra} more — open Console)")
                            };
                            AppendMenuW(
                                exit_sub,
                                MF_STRING | MF_GRAYED,
                                0,
                                to_wide(&more).as_ptr(),
                            );
                        }
                    }
                    AppendMenuW(
                        menu,
                        MF_POPUP,
                        exit_sub as usize,
                        to_wide(&escape_menu_label(i18n.text("tray.switch_exit"))).as_ptr(),
                    );
                }
                AppendMenuW(
                    menu,
                    MF_STRING,
                    CMD_TOGGLE_PROXY_MODE,
                    to_wide(&escape_menu_label(i18n.text("tray.switch_to_direct"))).as_ptr(),
                );
            }

            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            let ag_hdr = escape_menu_label(if is_zh {
                "── Antigravity 专属 ──"
            } else {
                "── Antigravity Zone ──"
            });
            AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, to_wide(&ag_hdr).as_ptr());

            let now_ts = chrono::Utc::now().timestamp();
            let acc_count = snap.accounts.accounts.len();
            let active_in_vault = snap
                .accounts
                .accounts
                .iter()
                .any(|a| snap.active_email.eq_ignore_ascii_case(&a.email));

            // If active account is uncaptured (not in vault) or menu uses submenu (> 8 accounts),
            // render active account header + colored GDI progress bars right at top of Antigravity Zone.
            if (!active_in_vault || acc_count > INLINE_ACCOUNT_LIMIT)
                && snap.active_email != "-"
                && !snap.active_email.trim().is_empty()
            {
                let tier_str = snap
                    .quotas
                    .get(&snap.active_email)
                    .and_then(|q| q.tier_badge())
                    .map(|t| format!("  [{t}]"))
                    .unwrap_or_default();
                let hdr = escape_menu_label(&format!(
                    "★ {}{}",
                    truncate_chars(&snap.active_email, 28),
                    tier_str
                ));
                AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, to_wide(&hdr).as_ptr());
                if let Some(active_q) = snap.quotas.get(&snap.active_email) {
                    append_quota_bars_for_snapshot(menu, active_q, is_zh, now_ts);
                } else {
                    let no_q = if is_zh {
                        "    暂无额度缓存（点击下方刷新全部账号额度）"
                    } else {
                        "    No cached quota (click Refresh All below)"
                    };
                    AppendMenuW(
                        menu,
                        MF_STRING | MF_GRAYED,
                        0,
                        to_wide(&escape_menu_label(no_q)).as_ptr(),
                    );
                }
            }

            // Smart account list with real colored GDI progress bars:
            // - 1..=4 accounts: EVERY account shows its clickable header + 5-Hour & Weekly GDI progress bars
            // - 5..=8 accounts: active account shows full GDI progress bars; others show clickable full-text dual-window rows
            // - > 8 (or empty): active account bars stay pinned above; full list collapses into Quick Switch submenu
            if acc_count > 0 && acc_count <= INLINE_ACCOUNT_LIMIT {
                for (i, a) in snap.accounts.accounts.iter().enumerate() {
                    let is_cur = snap.active_email.eq_ignore_ascii_case(&a.email);
                    let show_bars = acc_count <= INLINE_BARS_ACCOUNT_LIMIT || is_cur;
                    if show_bars {
                        let label = format_account_header_label(a, is_cur, &snap.quotas);
                        AppendMenuW(
                            menu,
                            MF_STRING,
                            CMD_ACCOUNT_BASE + i,
                            to_wide(&label).as_ptr(),
                        );
                        if let Some(q) = snap.quotas.get(&a.email) {
                            append_quota_bars_for_snapshot(menu, q, is_zh, now_ts);
                        } else {
                            let no_q = if is_zh {
                                "    暂无额度缓存（点击下方刷新全部账号额度）"
                            } else {
                                "    No cached quota (click Refresh All below)"
                            };
                            AppendMenuW(
                                menu,
                                MF_STRING | MF_GRAYED,
                                0,
                                to_wide(&escape_menu_label(no_q)).as_ptr(),
                            );
                        }
                    } else {
                        let label =
                            format_account_menu_label(a, is_cur, &snap.quotas, is_zh, now_ts);
                        AppendMenuW(
                            menu,
                            MF_STRING,
                            CMD_ACCOUNT_BASE + i,
                            to_wide(&label).as_ptr(),
                        );
                    }
                }
            } else {
                let acc_sub = CreatePopupMenu();
                if !acc_sub.is_null() {
                    if snap.accounts.accounts.is_empty() {
                        AppendMenuW(
                            acc_sub,
                            MF_STRING | MF_GRAYED,
                            0,
                            to_wide(&empty_label).as_ptr(),
                        );
                    } else {
                        for (i, a) in snap
                            .accounts
                            .accounts
                            .iter()
                            .take(MAX_MENU_ITEMS)
                            .enumerate()
                        {
                            let is_cur = snap.active_email.eq_ignore_ascii_case(&a.email);
                            let label =
                                format_account_menu_label(a, is_cur, &snap.quotas, is_zh, now_ts);
                            AppendMenuW(
                                acc_sub,
                                MF_STRING,
                                CMD_ACCOUNT_BASE + i,
                                to_wide(&label).as_ptr(),
                            );
                        }
                        if snap.accounts.accounts.len() > MAX_MENU_ITEMS {
                            let extra = snap.accounts.accounts.len() - MAX_MENU_ITEMS;
                            let more = if is_zh {
                                format!("（还有 {extra} 个账号 — 请打开控制台管理）")
                            } else {
                                format!("(+{extra} more — open Console)")
                            };
                            AppendMenuW(acc_sub, MF_STRING | MF_GRAYED, 0, to_wide(&more).as_ptr());
                        }
                    }
                    AppendMenuW(
                        menu,
                        MF_POPUP,
                        acc_sub as usize,
                        to_wide(&escape_menu_label(i18n.text("tray.switch_account"))).as_ptr(),
                    );
                }
            }

            AppendMenuW(
                menu,
                MF_STRING,
                CMD_REFRESH_QUOTAS,
                to_wide(&escape_menu_label(i18n.text("tray.refresh_quotas"))).as_ptr(),
            );

            AppendMenuW(
                menu,
                MF_STRING,
                CMD_LAUNCH_APP,
                to_wide(&escape_menu_label(i18n.text("tray.launch_app"))).as_ptr(),
            );
            AppendMenuW(
                menu,
                MF_STRING,
                CMD_LAUNCH_IDE,
                to_wide(&escape_menu_label(i18n.text("tray.launch_ide"))).as_ptr(),
            );
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            if let Some(tag) = snap
                .update_info
                .as_ref()
                .filter(|u| u.has_available_update())
                .and_then(|u| u.display_latest_label())
            {
                let upd_lbl = if is_zh {
                    format!("★ 发现新版本 {tag}（打开下载页）")
                } else {
                    format!("★ New Release {tag} (Open Download Page)")
                };
                AppendMenuW(
                    menu,
                    MF_STRING,
                    CMD_UPDATE_OPEN,
                    to_wide(&escape_menu_label(&upd_lbl)).as_ptr(),
                );
            }
            let check_upd_lbl = format!("{} (v{CURRENT_VERSION})", i18n.text("tray.check_updates"));
            AppendMenuW(
                menu,
                MF_STRING,
                CMD_UPDATE_CHECK,
                to_wide(&escape_menu_label(&check_upd_lbl)).as_ptr(),
            );
            AppendMenuW(
                menu,
                MF_STRING,
                CMD_OPEN_TUI,
                to_wide(&escape_menu_label(i18n.text("tray.open_tui"))).as_ptr(),
            );
            AppendMenuW(
                menu,
                MF_STRING,
                CMD_QUIT,
                to_wide(&escape_menu_label(i18n.text("tray.quit"))).as_ptr(),
            );

            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            SetForegroundWindow(hwnd);
            let cmd = TrackPopupMenu(
                menu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD,
                pt.x,
                pt.y,
                0,
                hwnd,
                null(),
            ) as usize;
            // KB135788: post WM_NULL so next right-click dismisses properly
            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(menu);
            MENU_QUOTA_ROWS.with(|slot| slot.borrow_mut().clear());

            if cmd != 0 {
                handle_tray_command(hwnd, cmd, rt, snap);
            }
        }
    }

    enum TrayOutcome {
        None,
        Info(String, String),
        Error(String, String),
        AskOpenUrl(String, String, String),
    }

    fn spawn_guarded_action<F>(rt: Arc<TrayRuntime>, task: F)
    where
        F: FnOnce(AppPaths, Option<PathBuf>) -> TrayOutcome + Send + 'static,
    {
        if rt
            .action_busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            let snap = rt
                .snapshot
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let i18n = load_i18n_for(Some(&snap.cfg));
            show_info("AgDeck", i18n.text("tray.busy"));
            return;
        }
        rt.active_workers.fetch_add(1, Ordering::AcqRel);
        std::thread::spawn(move || {
            let outcome = {
                let _guard = WorkerGuard {
                    rt: Arc::clone(&rt),
                    clear_action_busy: true,
                    clear_refresh: false,
                    clear_quota_refresh: false,
                    clear_update_check: false,
                };
                let paths = rt.paths.clone();
                let data_dir = rt.custom_data_dir.clone();
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    task(paths, data_dir)
                })) {
                    Ok(out) => out,
                    Err(_) => {
                        app_core::append_runtime_log(
                            &rt.paths,
                            "ERROR tray action worker panicked",
                        );
                        TrayOutcome::Error(
                            "AgDeck".into(),
                            "Background tray action panicked unexpectedly.".into(),
                        )
                    }
                }
            };
            // Release action_busy & active_workers BEFORE showing blocking modal MessageBoxW!
            if !rt.shutting_down.load(Ordering::Acquire) {
                trigger_background_refresh();
            }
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
        });
    }

    fn handle_tray_command(hwnd: HWND, cmd: usize, rt: Arc<TrayRuntime>, snap: TraySnapshot) {
        let i18n = load_i18n_for(Some(&snap.cfg));
        let is_zh = i18n.locale().starts_with("zh");

        match cmd {
            CMD_OPEN_TUI => open_console_tui(rt.custom_data_dir.as_deref()),
            CMD_UPDATE_OPEN => {
                let url = snap.update_info.as_ref().map(|u| u.release_url.as_str());
                if let Err(e) = open_release_page(url) {
                    show_error("AgDeck", &e.to_string());
                }
            }
            CMD_UPDATE_CHECK => {
                spawn_guarded_action(rt, move |paths, _| {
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
                });
            }
            CMD_QUIT => {
                rt.shutting_down.store(true, Ordering::Release);
                rt.hwnd.store(0, Ordering::Release);
                unsafe {
                    DestroyWindow(hwnd);
                }
            }
            CMD_EXIT_TAKEOVER => {
                let prompt = if is_zh {
                    "确认终止占用当前本地端口的外部 ssh.exe 并由 AgDeck 接管重建专属出口隧道？"
                } else {
                    "Terminate the external ssh.exe occupying this port and rebuild the tunnel under AgDeck?"
                };
                if !ask_yes_no("AgDeck", prompt) {
                    return;
                }
                spawn_guarded_action(rt, move |paths, _| {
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
                    match proxy_core::takeover_external_ssh_and_enable_exit_flow(
                        &paths, &cfg, &sec, None,
                    ) {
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
                });
            }
            CMD_EXIT_ENABLE => {
                spawn_guarded_action(rt, move |paths, _| {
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
                });
            }
            CMD_TOGGLE_PROXY_MODE => {
                spawn_guarded_action(rt, move |paths, _| {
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
                });
            }
            CMD_EXIT_DISABLE => {
                spawn_guarded_action(rt, move |paths, _| {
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
                });
            }
            CMD_REFRESH_QUOTAS => {
                spawn_guarded_action(rt, move |paths, _| {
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
                });
            }
            CMD_LAUNCH_APP => {
                spawn_guarded_action(rt, move |paths, data_dir| {
                    super::run_direct_launch(&paths, data_dir.as_deref(), "app", true);
                    TrayOutcome::None
                });
            }
            CMD_LAUNCH_IDE => {
                spawn_guarded_action(rt, move |paths, data_dir| {
                    super::run_direct_launch(&paths, data_dir.as_deref(), "ide", true);
                    TrayOutcome::None
                });
            }
            c if (CMD_EXIT_BASE..CMD_ACCOUNT_BASE).contains(&c) => {
                let idx = c - CMD_EXIT_BASE;
                if let Some(exit) = snap.cfg.exits.get(idx).cloned() {
                    let exit_id = exit.id;
                    spawn_guarded_action(rt, move |paths, _| {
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
                                        format!(
                                            "Exit enabled, but failed to persist active exit: {e}"
                                        ),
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
                    });
                }
            }
            c if (CMD_ACCOUNT_BASE..CMD_QUOTA_ROW_BASE).contains(&c) => {
                let idx = c - CMD_ACCOUNT_BASE;
                if let Some(acc) = snap.accounts.accounts.get(idx).cloned() {
                    let acc_email = acc.email;
                    spawn_guarded_action(rt, move |paths, _| {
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
                                return TrayOutcome::Error(
                                    title.into(),
                                    format!("Failed to load config: {e}"),
                                );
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
                        match switch_account_fail_closed(&paths, &mut cfg, &sec, &acc_email, &opts)
                        {
                            Ok(r) => {
                                let fresh_cache = QuotaCacheFile::load_or_default(&paths);
                                let now_ts = chrono::Utc::now().timestamp();
                                let q_tail = fresh_cache
                                    .get(&r.email)
                                    .map(|q| {
                                        format!("\n\n{}", q.detailed_text_summary(is_zh, now_ts))
                                    })
                                    .or_else(|| {
                                        r.quota_summary.as_deref().map(|s| format!("\n\n{s}"))
                                    })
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
                                let msg = if is_zh {
                                    format!("已切换到账号 {}{mode_note}{q_tail}", r.email)
                                } else {
                                    format!("Switched account to {}{mode_note}{q_tail}", r.email)
                                };
                                TrayOutcome::Info("AgDeck".into(), msg)
                            }
                            Err(e) => TrayOutcome::Error(title.into(), e.to_string()),
                        }
                    });
                }
            }
            _ => {}
        }
    }
}
