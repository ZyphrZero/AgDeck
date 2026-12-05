use crate::common::{
    INLINE_ACCOUNT_LIMIT, INLINE_BARS_ACCOUNT_LIMIT, MAX_MENU_ITEMS, QuotaRowSummary,
    REFRESH_INTERVAL_MS, TrayAction, TrayHealth, TrayOutcome, TrayRecordCleanup, TraySnapshot,
    ask_yes_no, build_quota_rows, build_status_header, build_tooltip_text,
    execute_background_action, format_account_header_label_raw, format_account_menu_label_raw,
    format_quota_status_line, load_i18n_for, open_console_tui, present_outcome,
    render_status_icon_rgba, run_background_update_check_once, sample_tray_snapshot,
    should_run_auto_quota_refresh, should_run_auto_update_check, show_error, show_info, to_wide,
    truncate_chars,
};
use app_core::{AccountQuotaSnapshot, AppConfig, AppPaths, ProxyMode, SecretStore};
use runtime_core::{
    CURRENT_VERSION, TRAY_WINDOW_CLASS, acquire_tray_single_instance, open_release_page,
    refresh_all_accounts_quota, tray_window_title,
};
use std::cell::RefCell;
use std::path::PathBuf;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, COLOR_GRAYTEXT, COLOR_MENU, COLOR_MENUTEXT, CreateBitmap,
    CreateDIBSection, CreateFontIndirectW, CreatePen, CreateSolidBrush, DIB_RGB_COLORS,
    DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, DeleteObject,
    DrawTextW, FillRect, GetDC, GetDeviceCaps, GetSysColor, LOGPIXELSY, PS_SOLID, ReleaseDC,
    RoundRect, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::{DRAWITEMSTRUCT, MEASUREITEMSTRUCT, ODT_MENU};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, HICON, HMENU,
    ICONINFO, IDI_APPLICATION, InsertMenuItemW, KillTimer, LoadIconW, MENUITEMINFOW, MF_GRAYED,
    MF_POPUP, MF_SEPARATOR, MF_STRING, MFS_DISABLED, MFT_OWNERDRAW, MIIM_DATA, MIIM_FTYPE, MIIM_ID,
    MIIM_STATE, MSG, NONCLIENTMETRICSW, PostMessageW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SPI_GETNONCLIENTMETRICS, SetForegroundWindow, SetTimer,
    SystemParametersInfoW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD, TrackPopupMenu,
    TranslateMessage, WM_APP, WM_CLOSE, WM_DESTROY, WM_DRAWITEM, WM_LBUTTONDBLCLK, WM_MEASUREITEM,
    WM_NULL, WM_RBUTTONUP, WM_TIMER, WNDCLASSW,
};

const WM_TRAY_ICON: u32 = WM_APP + 1;
const WM_TRAY_REFRESH: u32 = WM_APP + 2;
const TRAY_ID: u32 = 1;
const TIMER_REFRESH_ID: usize = 1;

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

thread_local! {
    static MENU_QUOTA_ROWS: RefCell<Vec<QuotaRowSummary>> = const { RefCell::new(Vec::new()) };
}

const fn gdi_rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

fn scale_px(px: i32, dpi: i32) -> i32 {
    (px * dpi + 48) / 96
}

fn escape_menu_label(s: &str) -> String {
    s.replace('&', "&&")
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

unsafe fn draw_quota_row(dis: &DRAWITEMSTRUCT, row: &QuotaRowSummary) {
    let hdc = dis.hDC;
    if hdc.is_null() {
        return;
    }
    let dpi = {
        let d = unsafe { GetDeviceCaps(hdc, LOGPIXELSY as i32) };
        if d > 0 { d } else { 96 }
    };
    let rc = dis.rcItem;

    let bg_brush = unsafe { CreateSolidBrush(GetSysColor(COLOR_MENU)) };
    if !bg_brush.is_null() {
        unsafe {
            FillRect(hdc, &rc, bg_brush);
            DeleteObject(bg_brush);
        }
    }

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

fn create_status_icon(health: TrayHealth) -> (HICON, bool) {
    let (rgba, width, height) = render_status_icon_rgba(health);
    let size = width as i32;
    let mut bgra = Vec::with_capacity(rgba.len());
    for px in rgba.as_chunks::<4>().0 {
        bgra.push(px[2]);
        bgra.push(px[1]);
        bgra.push(px[0]);
        bgra.push(px[3]);
    }
    let mask_bits = vec![0u8; ((width * height) / 8) as usize];

    unsafe {
        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: size,
            biHeight: -size,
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
        std::ptr::copy_nonoverlapping(bgra.as_ptr(), bits as *mut u8, bgra.len());

        let hbm_mask = CreateBitmap(size, size, 1, 1, mask_bits.as_ptr().cast());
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

unsafe fn append_quota_bars_for_snapshot(
    menu: HMENU,
    snap: &AccountQuotaSnapshot,
    is_zh: bool,
    now_ts: i64,
) {
    if let Some(line) = format_quota_status_line(snap, is_zh) {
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

    let rows = build_quota_rows(snap, is_zh, now_ts);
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
    if !should_run_auto_quota_refresh(&snap) {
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
    if !should_run_auto_update_check(&snap) {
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
            if let Some(info) = run_background_update_check_once(&rt.paths) {
                let mut guard = rt.snapshot.lock().unwrap_or_else(|e| e.into_inner());
                guard.update_info = Some(info);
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

pub fn run_tray_loop(paths: AppPaths, custom_data_dir: Option<PathBuf>, quiet_if_running: bool) {
    let _single_guard = match acquire_tray_single_instance(&paths) {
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
    let _record_cleanup = TrayRecordCleanup(paths.clone());

    let initial_snap = sample_tray_snapshot(&paths, false);
    let wm_taskbar_created = unsafe { RegisterWindowMessageW(to_wide("TaskbarCreated").as_ptr()) };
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

        for _ in 0..50 {
            if rt.active_workers.load(Ordering::Acquire) == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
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
                    let row = MENU_QUOTA_ROWS.with(|slot| slot.borrow().get(dis.itemData).cloned());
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
        let status_hdr = escape_menu_label(&build_status_header(&snap, &i18n, busy));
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
                        AppendMenuW(exit_sub, MF_STRING | MF_GRAYED, 0, to_wide(&more).as_ptr());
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

        if acc_count > 0 && acc_count <= INLINE_ACCOUNT_LIMIT {
            for (i, a) in snap.accounts.accounts.iter().enumerate() {
                let is_cur = snap.active_email.eq_ignore_ascii_case(&a.email);
                let show_bars = acc_count <= INLINE_BARS_ACCOUNT_LIMIT || is_cur;
                if show_bars {
                    let label = escape_menu_label(&format_account_header_label_raw(
                        a,
                        is_cur,
                        &snap.quotas,
                    ));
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
                    let label = escape_menu_label(&format_account_menu_label_raw(
                        a,
                        is_cur,
                        &snap.quotas,
                        is_zh,
                        now_ts,
                    ));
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
                        let label = escape_menu_label(&format_account_menu_label_raw(
                            a,
                            is_cur,
                            &snap.quotas,
                            is_zh,
                            now_ts,
                        ));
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
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
        MENU_QUOTA_ROWS.with(|slot| slot.borrow_mut().clear());

        if let Some(action) = decode_win_cmd(cmd) {
            handle_tray_action(hwnd, action, rt, snap);
        }
    }
}

fn decode_win_cmd(cmd: usize) -> Option<TrayAction> {
    match cmd {
        0 => None,
        CMD_OPEN_TUI => Some(TrayAction::OpenTui),
        CMD_EXIT_ENABLE => Some(TrayAction::ExitEnable),
        CMD_EXIT_DISABLE => Some(TrayAction::ExitDisable),
        CMD_EXIT_TAKEOVER => Some(TrayAction::ExitTakeover),
        CMD_TOGGLE_PROXY_MODE => Some(TrayAction::ToggleProxyMode),
        CMD_REFRESH_QUOTAS => Some(TrayAction::RefreshQuotas),
        CMD_LAUNCH_APP => Some(TrayAction::LaunchApp),
        CMD_LAUNCH_IDE => Some(TrayAction::LaunchIde),
        CMD_UPDATE_OPEN => Some(TrayAction::UpdateOpen),
        CMD_UPDATE_CHECK => Some(TrayAction::UpdateCheck),
        CMD_QUIT => Some(TrayAction::Quit),
        c if (CMD_EXIT_BASE..CMD_ACCOUNT_BASE).contains(&c) => {
            Some(TrayAction::SelectExit(c - CMD_EXIT_BASE))
        }
        c if (CMD_ACCOUNT_BASE..CMD_QUOTA_ROW_BASE).contains(&c) => {
            Some(TrayAction::SelectAccount(c - CMD_ACCOUNT_BASE))
        }
        _ => None,
    }
}

fn spawn_guarded_action(rt: Arc<TrayRuntime>, action: TrayAction, snap: TraySnapshot, is_zh: bool) {
    if rt
        .action_busy
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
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
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                execute_background_action(action, paths, data_dir, snap, is_zh)
            })) {
                Ok(out) => out,
                Err(_) => {
                    app_core::append_runtime_log(&rt.paths, "ERROR tray action worker panicked");
                    TrayOutcome::Error(
                        "AgDeck".into(),
                        "Background tray action panicked unexpectedly.".into(),
                    )
                }
            }
        };
        if !rt.shutting_down.load(Ordering::Acquire) {
            trigger_background_refresh();
        }
        present_outcome(outcome);
    });
}

fn handle_tray_action(hwnd: HWND, action: TrayAction, rt: Arc<TrayRuntime>, snap: TraySnapshot) {
    let i18n = load_i18n_for(Some(&snap.cfg));
    let is_zh = i18n.locale().starts_with("zh");

    match action {
        TrayAction::OpenTui => open_console_tui(rt.custom_data_dir.as_deref()),
        TrayAction::UpdateOpen => {
            let url = snap.update_info.as_ref().map(|u| u.release_url.as_str());
            if let Err(e) = open_release_page(url) {
                show_error("AgDeck", &e.to_string());
            }
        }
        TrayAction::Quit => {
            rt.shutting_down.store(true, Ordering::Release);
            rt.hwnd.store(0, Ordering::Release);
            unsafe {
                DestroyWindow(hwnd);
            }
        }
        TrayAction::ExitTakeover => {
            let prompt = if is_zh {
                "确认终止占用当前本地端口的外部 ssh.exe 并由 AgDeck 接管重建专属出口隧道？"
            } else {
                "Terminate the external ssh.exe occupying this port and rebuild the tunnel under AgDeck?"
            };
            if !ask_yes_no("AgDeck", prompt) {
                return;
            }
            spawn_guarded_action(rt, action, snap, is_zh);
        }
        other => spawn_guarded_action(rt, other, snap, is_zh),
    }
}
