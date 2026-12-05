use crate::client::ClientContext;
use crate::error::{ProxyError, Result};
use crate::routing::{
    FLCLASH_SCRIPT_ID, FLCLASH_SCRIPT_LABEL, RouteState, detect_route_state_from_yaml,
    live_config_matches_exit_and_pins, render_routing_script,
};
use crate::win_tcp::is_local_port_open;
use app_core::{ExitProfile, ProxyConfig};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, backup::Backup, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlClashProfileStatus {
    pub id: String,
    pub label: String,
    pub extend_type: Option<String>,
    pub script_id: Option<i64>,
    pub protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SavedProfileBinding {
    extend_type: Option<String>,
    script_id: Option<i64>,
}

pub fn db_path(data_dir: &Path) -> PathBuf {
    data_dir.join("database.sqlite")
}

pub fn db_backup_path(data_dir: &Path) -> PathBuf {
    data_dir.join("database.sqlite.bak-la-console")
}

pub fn prev_profiles_backup_path(data_dir: &Path) -> PathBuf {
    data_dir.join("la-console-prev-profiles.json")
}

pub fn managed_script_path(data_dir: &Path) -> PathBuf {
    data_dir
        .join("scripts")
        .join(format!("{FLCLASH_SCRIPT_ID}.js"))
}

pub fn query_profiles_status(db_file: &Path) -> Result<Vec<FlClashProfileStatus>> {
    if !db_file.is_file() {
        return Ok(Vec::new());
    }
    let conn = Connection::open_with_flags(
        db_file,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(Duration::from_secs(5))?;
    let mut stmt = conn.prepare("SELECT id, label, extend_type, script_id FROM profiles")?;
    let rows = stmt.query_map([], |row| {
        let id: rusqlite::types::Value = row.get(0)?;
        let id_str = match id {
            rusqlite::types::Value::Integer(i) => i.to_string(),
            rusqlite::types::Value::Text(s) => s,
            _ => String::new(),
        };
        let label: Option<String> = row.get(1)?;
        let extend_type: Option<String> = row.get(2)?;
        let script_id: Option<i64> = row.get(3)?;
        let protected = script_id == Some(FLCLASH_SCRIPT_ID);
        Ok(FlClashProfileStatus {
            id: id_str,
            label: label.unwrap_or_default(),
            extend_type,
            script_id,
            protected,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn replace_file_atomic(tmp: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        let s: Vec<u16> = tmp
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let d: Vec<u16> = dst
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let ok = unsafe {
            MoveFileExW(
                s.as_ptr(),
                d.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(tmp, dst)
    }
}

pub fn backup_sqlite(src: &Path, dst: &Path) -> Result<()> {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp = dst.with_extension(format!("bak-tmp-{}-{stamp}", std::process::id()));
    let run = (|| -> Result<()> {
        let src_conn = Connection::open(src)?;
        src_conn.busy_timeout(Duration::from_secs(15))?;
        let mut dst_conn = Connection::open(&tmp)?;
        dst_conn.busy_timeout(Duration::from_secs(15))?;
        let bk = Backup::new(&src_conn, &mut dst_conn)?;
        bk.run_to_completion(100, Duration::from_millis(25), None)?;
        Ok(())
    })();
    if let Err(e) = run {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = replace_file_atomic(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

pub fn restore_sqlite(bak: &Path, dst: &Path) -> Result<()> {
    if !bak.is_file() {
        return Err(ProxyError::Client(format!(
            "SQLite backup not found: {}",
            bak.display()
        )));
    }
    let src_conn = Connection::open(bak)?;
    src_conn.busy_timeout(Duration::from_secs(15))?;
    let mut dst_conn = Connection::open(dst)?;
    dst_conn.busy_timeout(Duration::from_secs(15))?;
    let bk = Backup::new(&src_conn, &mut dst_conn)?;
    bk.run_to_completion(100, Duration::from_millis(25), None)?;
    Ok(())
}

/// Bind (`on = true`) or unbind (`on = false`) the Fail-Closed script across all FlClash profiles.
pub fn mutate_flclash_db(db_file: &Path, backup_json: &Path, on: bool) -> Result<usize> {
    let mut conn = Connection::open(db_file)?;
    conn.busy_timeout(Duration::from_secs(15))?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let mut rows = Vec::new();
    {
        let mut stmt = tx.prepare("SELECT id, extend_type, script_id FROM profiles")?;
        let mapped = stmt.query_map([], |row| {
            let id: rusqlite::types::Value = row.get(0)?;
            let ext: Option<String> = row.get(1)?;
            let sid: Option<i64> = row.get(2)?;
            Ok((id, ext, sid))
        })?;
        for r in mapped {
            rows.push(r?);
        }
    }

    if on && rows.is_empty() {
        return Err(ProxyError::Client(
            "No FlClash subscription profiles found in database.sqlite; import a profile first"
                .into(),
        ));
    }

    let mut saved: BTreeMap<String, SavedProfileBinding> = if backup_json.is_file() {
        let raw = fs::read_to_string(backup_json)?;
        serde_json::from_str(&raw).map_err(|e| {
            ProxyError::Client(format!(
                "Corrupted FlClash profile backup {}: {e}",
                backup_json.display()
            ))
        })?
    } else {
        BTreeMap::new()
    };

    let count = rows.len();
    let mut pending_backup_json: Option<String> = None;
    let mut remove_backup_after_commit = false;

    if on {
        let mut changed_bak = false;
        for (id_val, ext, sid) in &rows {
            let key = value_to_key(id_val);
            if *sid != Some(FLCLASH_SCRIPT_ID) {
                saved.insert(
                    key,
                    SavedProfileBinding {
                        extend_type: ext.clone(),
                        script_id: *sid,
                    },
                );
                changed_bak = true;
            } else if let std::collections::btree_map::Entry::Vacant(e) = saved.entry(key) {
                e.insert(SavedProfileBinding {
                    extend_type: None,
                    script_id: None,
                });
                changed_bak = true;
            }
        }
        if changed_bak || !backup_json.exists() {
            pending_backup_json = Some(
                serde_json::to_string_pretty(&saved)
                    .map_err(|e| ProxyError::Client(e.to_string()))?,
            );
        }

        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM scripts WHERE id = ?",
                params![FLCLASH_SCRIPT_ID],
                |r| r.get(0),
            )
            .ok();
        if exists.is_some() {
            tx.execute(
                "UPDATE scripts SET label = ?, last_update_time = ? WHERE id = ?",
                params![FLCLASH_SCRIPT_LABEL, now_ts, FLCLASH_SCRIPT_ID],
            )?;
        } else {
            tx.execute(
                r#"INSERT INTO scripts (id, label, last_update_time, url, "order") VALUES (?, ?, ?, NULL, NULL)"#,
                params![FLCLASH_SCRIPT_ID, FLCLASH_SCRIPT_LABEL, now_ts],
            )?;
        }
        tx.execute(
            "UPDATE profiles SET extend_type = ?, script_id = ?",
            params!["script", FLCLASH_SCRIPT_ID],
        )?;
    } else {
        for (id_val, _ext, sid) in &rows {
            if *sid == Some(FLCLASH_SCRIPT_ID) {
                let key = value_to_key(id_val);
                let prev = saved.get(&key);
                if let Some(p) = prev
                    && let Some(prev_sid) = p.script_id
                    && prev_sid != 0
                    && prev_sid != FLCLASH_SCRIPT_ID
                {
                    let prev_ext = p.extend_type.as_deref().unwrap_or("script");
                    tx.execute(
                        "UPDATE profiles SET extend_type = ?, script_id = ? WHERE id = ?",
                        params![prev_ext, prev_sid, id_val],
                    )?;
                } else {
                    let prev_ext = prev
                        .and_then(|p| p.extend_type.as_deref())
                        .filter(|e| !e.eq_ignore_ascii_case("script"));
                    tx.execute(
                        "UPDATE profiles SET extend_type = ?, script_id = NULL WHERE id = ?",
                        params![prev_ext, id_val],
                    )?;
                }
            }
        }
        let remain: i64 = tx.query_row(
            "SELECT COUNT(1) FROM profiles WHERE script_id = ?",
            params![FLCLASH_SCRIPT_ID],
            |r| r.get(0),
        )?;
        if remain == 0 {
            tx.execute(
                "DELETE FROM scripts WHERE id = ?",
                params![FLCLASH_SCRIPT_ID],
            )?;
        }
        remove_backup_after_commit = true;
    }

    if let Some(ref json) = pending_backup_json {
        app_core::paths::atomic_write_bytes(backup_json, json.as_bytes(), false)?;
    }
    tx.commit()?;
    if remove_backup_after_commit {
        let _ = fs::remove_file(backup_json);
    }
    Ok(count)
}

fn value_to_key(v: &rusqlite::types::Value) -> String {
    match v {
        rusqlite::types::Value::Integer(i) => i.to_string(),
        rusqlite::types::Value::Text(s) => s.clone(),
        _ => String::new(),
    }
}

/// Stop user-session FlClash GUI and core processes (excludes SYSTEM `FlClashHelperService` so
/// non-elevated runs never stall 9s trying to kill a privileged service).
pub fn stop_flclash() {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let user_images = ["FlClash", "FlClashCore"];
        let _ = Command::new("taskkill")
            .args(["/IM", "FlClash.exe", "/T"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status();
        let graceful_deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < graceful_deadline {
            if !crate::client::is_process_image_running(&user_images) {
                return;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        for name in ["FlClash.exe", "FlClashCore.exe"] {
            let _ = Command::new("taskkill")
                .args(["/IM", name, "/F", "/T"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
        let force_deadline = std::time::Instant::now() + Duration::from_secs(6);
        while std::time::Instant::now() < force_deadline {
            if !crate::client::is_process_image_running(&["FlClash"]) {
                return;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    #[cfg(unix)]
    {
        let user_images = ["FlClash", "flclash", "FlClashCore"];
        for (pid, _) in crate::win_tcp::find_running_processes(&user_images) {
            let _ = crate::win_tcp::kill_pid_graceful(pid);
        }
        let graceful_deadline = std::time::Instant::now() + Duration::from_secs(3);
        while std::time::Instant::now() < graceful_deadline {
            if !crate::client::is_process_image_running(&user_images) {
                return;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        for (pid, _) in crate::win_tcp::find_running_processes(&user_images) {
            let _ = crate::win_tcp::kill_pid(pid);
        }
        let force_deadline = std::time::Instant::now() + Duration::from_secs(4);
        while std::time::Instant::now() < force_deadline {
            if !crate::client::is_process_image_running(&["FlClash", "flclash"]) {
                return;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }
}

pub fn start_flclash(exe: &Path, mixed_port: u16) -> Result<()> {
    #[cfg(windows)]
    {
        use std::process::{Command, Stdio};
        let mut cmd = Command::new(exe);
        if let Some(dir) = exe.parent() {
            cmd.current_dir(dir);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        let mut cmd = Command::new(exe);
        if let Some(dir) = exe.parent() {
            cmd.current_dir(dir);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
    }
    for _ in 0..100 {
        let gui_up = crate::client::is_process_image_running(&["FlClash", "flclash"]);
        if gui_up && is_local_port_open(mixed_port, 200) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(ProxyError::Client(format!(
        "FlClash did not start and open mixed port 127.0.0.1:{mixed_port} within 20s"
    )))
}

fn wait_db_unlocked(db_file: &Path, timeout_secs: u64) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
    while std::time::Instant::now() < deadline {
        if db_file.is_file() {
            let mut opts = fs::OpenOptions::new();
            opts.read(true).write(true);
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                opts.share_mode(0);
            }
            if opts.open(db_file).is_ok() {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    false
}

/// Apply or remove Fail-Closed routing rules on FlClash with transactional rollback on verification failure.
pub fn set_route_flclash(
    ctx: &ClientContext,
    exit: &ExitProfile,
    socks_pass: Option<&str>,
    proxy_cfg: &ProxyConfig,
    on: bool,
) -> Result<Vec<String>> {
    let mut logs = Vec::new();
    let db_file = db_path(&ctx.data_dir);
    if !db_file.is_file() {
        return Err(ProxyError::Client(format!(
            "FlClash database.sqlite not found at {}; launch FlClash and import a subscription first",
            db_file.display()
        )));
    }
    let db_bak = db_backup_path(&ctx.data_dir);
    let prev_bak = prev_profiles_backup_path(&ctx.data_dir);
    let script_file = managed_script_path(&ctx.data_dir);
    let expected_js = render_routing_script(exit, socks_pass, proxy_cfg, None);

    // Tolerate read-lock errors before stopping FlClash (some WAL states lock RO handles).
    let profs = query_profiles_status(&db_file).ok();
    let all_protected = profs
        .as_ref()
        .is_some_and(|p| !p.is_empty() && p.iter().all(|x| x.protected));
    let none_protected = profs
        .as_ref()
        .is_some_and(|p| p.iter().all(|x| !x.protected));
    let live_raw = fs::read_to_string(&ctx.live_config_path).unwrap_or_default();
    let script_up_to_date =
        fs::read_to_string(&script_file).ok().as_deref() == Some(expected_js.as_str());
    let client_up = is_local_port_open(ctx.mixed_port, 300);

    if on
        && client_up
        && ctx.route_state == RouteState::On
        && all_protected
        && script_up_to_date
        && live_config_matches_exit_and_pins(&live_raw, exit, proxy_cfg)
    {
        logs.push("FlClash Fail-Closed rules already up to date; skipped restart.".into());
        return Ok(logs);
    }
    if !on && client_up && ctx.route_state == RouteState::Off && none_protected {
        logs.push("FlClash Fail-Closed rules already removed; skipped restart.".into());
        return Ok(logs);
    }

    let exe = ctx.exe_path.as_deref().ok_or_else(|| {
        ProxyError::Client("FlClash.exe not found; configure FLCLASH_EXE path".into())
    })?;
    let was_running = ctx.is_running;

    let prev_script_bytes = fs::read(&script_file).ok();
    let prev_prof_bytes = fs::read(&prev_bak).ok();
    let live_mtime_before = fs::metadata(&ctx.live_config_path)
        .and_then(|m| m.modified())
        .ok();

    let rollback = || {
        stop_flclash();
        let db_restored =
            wait_db_unlocked(&db_file, 10) && restore_sqlite(&db_bak, &db_file).is_ok();
        if db_restored {
            match &prev_script_bytes {
                Some(b) => {
                    let _ = app_core::paths::atomic_write_bytes(&script_file, b, false);
                }
                None => {
                    let _ = fs::remove_file(&script_file);
                }
            }
            match &prev_prof_bytes {
                Some(b) => {
                    let _ = app_core::paths::atomic_write_bytes(&prev_bak, b, false);
                }
                None => {
                    let _ = fs::remove_file(&prev_bak);
                }
            }
        }
        let _ = start_flclash(exe, ctx.mixed_port);
    };

    stop_flclash();
    if !wait_db_unlocked(&db_file, 15) {
        if was_running {
            let _ = start_flclash(exe, ctx.mixed_port);
        }
        return Err(ProxyError::Client(
            "FlClash database.sqlite is missing or exclusively locked".into(),
        ));
    }

    if let Err(err) = backup_sqlite(&db_file, &db_bak) {
        if was_running {
            let _ = start_flclash(exe, ctx.mixed_port);
        }
        return Err(err);
    }

    let apply_res = (|| -> Result<()> {
        if on {
            if let Some(parent) = script_file.parent() {
                fs::create_dir_all(parent)?;
            }
            let restrict = exit.mode == app_core::ExitMode::Socks5
                && socks_pass.is_some_and(|p| !p.is_empty());
            app_core::paths::atomic_write_bytes(&script_file, expected_js.as_bytes(), restrict)?;
            let n = mutate_flclash_db(&db_file, &prev_bak, true)?;
            logs.push(format!(
                "Mounted Fail-Closed script {FLCLASH_SCRIPT_LABEL} across {n} FlClash profile(s)"
            ));
        } else {
            let n = mutate_flclash_db(&db_file, &prev_bak, false)?;
            let _ = fs::remove_file(&script_file);
            logs.push(format!(
                "Removed Fail-Closed script and restored {n} FlClash profile(s)"
            ));
        }
        start_flclash(exe, ctx.mixed_port)?;
        Ok(())
    })();

    if let Err(err) = apply_res {
        rollback();
        return Err(err);
    }

    let want = if on { RouteState::On } else { RouteState::Off };
    let mut verified = false;
    for _ in 0..75 {
        let cur_raw = fs::read_to_string(&ctx.live_config_path).unwrap_or_default();
        let st = detect_route_state_from_yaml(&cur_raw);
        let cur_mtime = fs::metadata(&ctx.live_config_path)
            .and_then(|m| m.modified())
            .ok();
        let fresh = live_mtime_before.is_none() || cur_mtime > live_mtime_before;
        if st == want
            && fresh
            && (!on || live_config_matches_exit_and_pins(&cur_raw, exit, proxy_cfg))
        {
            verified = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    if !verified {
        rollback();
        return Err(ProxyError::RouteRollback(format!(
            "FlClash live config did not refresh to expected state '{}' with matching exit & pins",
            want.as_str()
        )));
    }

    logs.push(format!("Verified FlClash route state = {}", want.as_str()));
    Ok(logs)
}
