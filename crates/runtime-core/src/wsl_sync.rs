use account_core::CredentialTargetScope;
#[cfg(windows)]
use account_core::{inject_token_to_vscdb, write_gemini_files_scoped};
use app_core::AccountRecord;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;

/// Extract the WSL distro name from a UNC path (`\\wsl.localhost\<distro>\...` or `\\wsl$\<distro>\...`).
pub fn extract_wsl_distro(path: &str) -> Option<String> {
    let normalized = path.replace('/', "\\");
    let unc = normalized
        .strip_prefix(r"\\?\UNC\")
        .map_or_else(|| normalized.clone(), |rest| format!(r"\\{rest}"));

    for host in [r"\\wsl.localhost\", r"\\wsl$\"] {
        if let Some(rest) = unc.strip_prefix(host) {
            let distro = rest.split('\\').next().unwrap_or("");
            if !distro.is_empty() {
                return Some(distro.to_string());
            }
        }
    }
    None
}

/// Parse `wsl.exe --list --running --quiet` stdout (UTF-16LE or UTF-8) into running distro names.
pub fn extract_distro_names_from_output(stdout: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    if stdout.len() >= 2 && stdout.len().is_multiple_of(2) {
        let u16s: Vec<u16> = stdout
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&chunk| u16::from_le_bytes(chunk))
            .collect();
        if let Ok(text) = String::from_utf16(&u16s) {
            let clean = text.trim_start_matches('\u{feff}');
            for line in clean.lines() {
                let name = line.trim_matches(|c: char| c.is_whitespace() || c == '\0');
                if !name.is_empty() {
                    names.push(name.to_string());
                }
            }
            if !names.is_empty() {
                return names;
            }
        }
    }
    if let Ok(text) = std::str::from_utf8(stdout) {
        let clean = text.trim_start_matches('\u{feff}');
        for line in clean.lines() {
            let name = line.trim_matches(|c: char| c.is_whitespace() || c == '\0');
            if !name.is_empty() {
                names.push(name.to_string());
            }
        }
    }
    names
}

pub fn parse_running_wsl_output(stdout: &[u8], target_distro: &str) -> bool {
    if stdout.is_empty() || target_distro.is_empty() {
        return false;
    }
    extract_distro_names_from_output(stdout)
        .iter()
        .any(|d| d.eq_ignore_ascii_case(target_distro))
}

pub fn build_wsl_language_server_reload_args(distro: &str) -> Vec<String> {
    vec![
        "-d".to_string(),
        distro.to_string(),
        "--".to_string(),
        "sh".to_string(),
        "-c".to_string(),
        "pkill -TERM -f '([Aa]ntigravity|\\.[a]ntigravity-server|\\.[v]scode-server.*([Aa]ntigravity|[Gg]emini)).*(language_server|[/ ]agy($|[[:space:]]))' 2>/dev/null || true".to_string(),
    ]
}

pub fn build_wsl_agy_reload_args(distro: &str) -> Vec<String> {
    let script = "for p in /proc/[0-9]*/comm; do \
[ \"$(cat \"$p\" 2>/dev/null)\" = agy ] || continue; \
pid=${p%/comm}; kill -TERM \"${pid##*/}\" 2>/dev/null || true; done; true";
    vec![
        "-d".to_string(),
        distro.to_string(),
        "--".to_string(),
        "sh".to_string(),
        "-c".to_string(),
        script.to_string(),
    ]
}

/// Return distros where EVERY discovered user home succeeded in writing credentials (`Antigravity-Manager` #4240).
pub fn resolve_reload_signal_distros(homes: &[PathBuf], write_results: &[bool]) -> Vec<String> {
    let mut distro_written: HashMap<String, bool> = HashMap::new();
    let mut distro_display: Vec<(String, String)> = Vec::new();
    let mut seen_keys = HashSet::new();

    for (home, &ok) in homes.iter().zip(write_results.iter()) {
        let Some(distro) = extract_wsl_distro(&home.to_string_lossy()) else {
            continue;
        };
        let key = distro.to_ascii_lowercase();
        let entry = distro_written.entry(key.clone()).or_insert(true);
        *entry = *entry && ok;
        if seen_keys.insert(key.clone()) {
            distro_display.push((key, distro));
        }
    }

    distro_display
        .into_iter()
        .filter(|(key, _)| distro_written.get(key).copied().unwrap_or(false))
        .map(|(_, distro)| distro)
        .collect()
}

#[cfg(windows)]
fn run_wsl_cmd_with_timeout(args: &[&str], timeout: Duration) -> Option<std::process::Output> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let child = Command::new("wsl.exe")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .ok()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(out)) => Some(out),
        _ => None,
    }
}

#[cfg(windows)]
fn get_running_wsl_distros() -> Vec<String> {
    let Some(out) =
        run_wsl_cmd_with_timeout(&["--list", "--running", "--quiet"], Duration::from_secs(2))
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    extract_distro_names_from_output(&out.stdout)
}

#[cfg(windows)]
fn resolve_running_wsl_homes() -> Vec<PathBuf> {
    let mut homes = Vec::new();
    for distro in get_running_wsl_distros() {
        for prefix in [r"\\wsl.localhost", r"\\wsl$"] {
            let home_base = PathBuf::from(format!(r"{prefix}\{distro}\home"));
            let mut found_in_prefix = false;
            if let Ok(entries) = std::fs::read_dir(&home_base) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    let name = entry.file_name().to_string_lossy().to_string();
                    if p.is_dir() && !name.starts_with('.') && name != "lost+found" {
                        homes.push(p);
                        found_in_prefix = true;
                    }
                }
            }
            if found_in_prefix {
                break;
            }
        }
        for prefix in [r"\\wsl.localhost", r"\\wsl$"] {
            let root_home = PathBuf::from(format!(r"{prefix}\{distro}\root"));
            if root_home.is_dir() {
                homes.push(root_home);
                break;
            }
        }
    }
    homes.sort();
    homes.dedup();
    homes
}

#[cfg(windows)]
fn sync_account_to_wsl_inner(acc: &AccountRecord, scope: CredentialTargetScope) -> usize {
    let homes = resolve_running_wsl_homes();
    if homes.is_empty() {
        return 0;
    }
    let agy_only = scope.is_cli_only();
    let mut write_results = Vec::with_capacity(homes.len());
    let mut synced_homes = 0usize;

    for wsl_home in &homes {
        let ok = write_gemini_files_scoped(acc, scope, Some(wsl_home)).is_ok();
        if ok {
            synced_homes += 1;
        }
        write_results.push(ok);

        if ok && !agy_only {
            for rel_db in [
                ".vscode-server/data/User/globalStorage/state.vscdb",
                ".antigravity-server/data/User/globalStorage/state.vscdb",
                ".config/Antigravity/User/globalStorage/state.vscdb",
                ".config/Antigravity IDE/User/globalStorage/state.vscdb",
            ] {
                let db_path = wsl_home.join(rel_db);
                if db_path.is_file() {
                    let _ = inject_token_to_vscdb(&db_path, acc);
                }
            }
        }
    }

    for distro in resolve_reload_signal_distros(&homes, &write_results) {
        let owned_args = if agy_only {
            build_wsl_agy_reload_args(&distro)
        } else {
            build_wsl_language_server_reload_args(&distro)
        };
        let borrowed: Vec<&str> = owned_args.iter().map(String::as_str).collect();
        let _ = run_wsl_cmd_with_timeout(&borrowed, Duration::from_millis(1500));
    }
    synced_homes
}

/// Best-effort bounded WSL2 credential synchronization on Windows (no-op on macOS/Linux).
/// Respects `CredentialTargetScope::Cli` isolation (`#4240`) so `agy` switches only update WSL
/// `~/.gemini/antigravity-cli/antigravity-oauth-token` and reload `agy` processes.
pub fn sync_account_to_wsl_bounded(
    acc: &AccountRecord,
    scope: CredentialTargetScope,
    timeout: Duration,
) -> usize {
    #[cfg(windows)]
    {
        let acc_clone = acc.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let count = sync_account_to_wsl_inner(&acc_clone, scope);
            let _ = tx.send(count);
        });
        rx.recv_timeout(timeout).unwrap_or(0)
    }
    #[cfg(not(windows))]
    {
        let _ = (acc, scope, timeout);
        0
    }
}
