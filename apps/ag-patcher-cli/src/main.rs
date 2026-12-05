use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use patcher_core::{
    TargetKind, apply_eligibility_patch, apply_orchestrator_unlock, discover_target,
    inspect_target, restore_target_with_force,
};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "ag-patcher",
    version,
    about = "Cross-platform Antigravity eligibility & Orchestrator patcher CLI (Rust)"
)]
struct Cli {
    /// Emit structured JSON output
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect patch & Orchestrator status for all (or one) target
    Status {
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        path: Option<String>,
    },
    /// Apply eligibility patch to a target (app / ide / cli / vscode / all)
    Patch {
        #[arg(long)]
        target: String,
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        force: bool,
    },
    /// Apply standalone Orchestrator model role unlock (app / ide / cli / vscode / all)
    Orchestrator {
        #[arg(long)]
        target: String,
        #[arg(long)]
        path: Option<String>,
    },
    /// Restore a target from its pristine backup (app / ide / cli / vscode / all)
    Restore {
        #[arg(long)]
        target: String,
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        force: bool,
    },
}

struct BatchError {
    target: String,
    error: String,
}

fn parse_kinds(raw: &str) -> Result<Vec<TargetKind>> {
    if raw.trim().eq_ignore_ascii_case("all") {
        return Ok(TargetKind::ALL.to_vec());
    }
    let kind = TargetKind::parse(raw).with_context(|| {
        format!("Unknown target '{raw}'. Expected: app | ide | cli | vscode | all")
    })?;
    Ok(vec![kind])
}

fn resolve_path(kind: TargetKind, explicit: Option<&str>) -> Result<PathBuf> {
    discover_target(kind, explicit)
        .with_context(|| format!("{} installation not found", kind.display_name()))
}

fn resolve_orchestrator_path(kind: TargetKind, explicit: Option<&str>) -> Result<PathBuf> {
    if matches!(kind, TargetKind::Ide | TargetKind::VsCode)
        && let Some(raw) = explicit.filter(|s| !s.trim().is_empty())
    {
        let cand = PathBuf::from(raw.trim());
        let is_js = cand
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("js"));
        if !is_js && cand.is_file() {
            return Ok(cand);
        }
    }
    resolve_path(kind, explicit)
}

fn print_report(report: &patcher_core::PatchReport) {
    println!(
        "[OK] {} {} ({}) -> changed={}, applied={:?}",
        report.operation,
        report.kind.display_name(),
        report.path.display(),
        report.changed,
        report.applied_items
    );
    for w in &report.warnings {
        eprintln!("[!] {w}");
    }
}

fn finish_batch(
    is_all: bool,
    json: bool,
    reports: Vec<patcher_core::PatchReport>,
    errors: Vec<BatchError>,
) -> Result<()> {
    if is_all {
        if json {
            let err_vals: Vec<_> = errors
                .iter()
                .map(|e| serde_json::json!({ "target": e.target, "error": e.error }))
                .collect();
            let summary = serde_json::json!({
                "reports": reports,
                "errors": err_vals,
            });
            println!("{}", serde_json::to_string_pretty(&summary)?);
            if !errors.is_empty() {
                bail!("{} target(s) failed", errors.len());
            }
            if reports.is_empty() {
                bail!("No installed Antigravity targets were found");
            }
            return Ok(());
        }
        for r in &reports {
            print_report(r);
        }
        for err in &errors {
            eprintln!("[ERR] {}: {}", err.target, err.error);
        }
        if !errors.is_empty() {
            bail!("{} target(s) failed", errors.len());
        }
        if reports.is_empty() {
            bail!("No installed Antigravity targets were found");
        }
        return Ok(());
    }
    if json {
        if let Some(r) = reports.first() {
            println!("{}", serde_json::to_string_pretty(r)?);
        }
    } else {
        for r in &reports {
            print_report(r);
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Commands::Status { target, path } => {
            if path.is_some()
                && target
                    .as_deref()
                    .is_none_or(|t| t.trim().eq_ignore_ascii_case("all"))
            {
                bail!("--path requires a single --target (app | ide | cli | vscode)");
            }
            let list: Vec<patcher_core::TargetInspection> = if let Some(t) = target {
                let kinds = parse_kinds(&t)?;
                kinds
                    .into_iter()
                    .map(|k| inspect_target(k, path.as_deref()))
                    .collect()
            } else {
                TargetKind::ALL
                    .into_iter()
                    .map(|k| inspect_target(k, None))
                    .collect()
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                for item in list {
                    let p = item
                        .path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "(not found)".into());
                    let ver = item
                        .version
                        .as_deref()
                        .map(|v| format!(" v{v}"))
                        .unwrap_or_default();
                    let mut extra = Vec::new();
                    if let Some(ls) = item.bundled_loader_state {
                        extra.push(format!("loader={}", ls.as_str()));
                    }
                    if let Some(bs) = item.bundled_backend_state {
                        extra.push(format!("backend={}", bs.as_str()));
                    }
                    if item.backup_stale {
                        extra.push("backup=STALE".into());
                    }
                    if item.had_authenticode {
                        extra.push("authenticode=yes".into());
                    }
                    let extra_str = if extra.is_empty() {
                        String::new()
                    } else {
                        format!(" [{}]", extra.join(", "))
                    };
                    println!(
                        "{:<22} elig={:<14} orch={:<14} path={}{}{}",
                        item.kind.display_name(),
                        item.eligibility_state.as_str(),
                        item.orchestrator_state.as_str(),
                        p,
                        ver,
                        extra_str
                    );
                    for note in &item.notes {
                        println!("  note: {note}");
                    }
                }
            }
        }
        Commands::Patch {
            target,
            path,
            force,
        } => {
            let kinds = parse_kinds(&target)?;
            let is_all = kinds.len() > 1;
            if is_all && path.is_some() {
                bail!("--path cannot be combined with --target all");
            }
            let mut reports = Vec::new();
            let mut errors = Vec::new();
            for kind in kinds {
                let target_path = match resolve_path(kind, path.as_deref()) {
                    Ok(p) => p,
                    Err(_) if is_all => continue,
                    Err(e) => return Err(e),
                };
                match apply_eligibility_patch(kind, &target_path, force) {
                    Ok(r) => reports.push(r),
                    Err(e) if is_all => errors.push(BatchError {
                        target: kind.as_str().into(),
                        error: e.to_string(),
                    }),
                    Err(e) => return Err(e.into()),
                }
            }
            finish_batch(is_all, cli.json, reports, errors)?;
        }
        Commands::Orchestrator { target, path } => {
            let kinds = parse_kinds(&target)?;
            let is_all = kinds.len() > 1;
            if is_all && path.is_some() {
                bail!("--path cannot be combined with --target all");
            }
            let mut reports = Vec::new();
            let mut errors = Vec::new();
            for kind in kinds {
                let target_path = match resolve_orchestrator_path(kind, path.as_deref()) {
                    Ok(p) => p,
                    Err(_) if is_all => continue,
                    Err(e) => return Err(e),
                };
                match apply_orchestrator_unlock(kind, &target_path) {
                    Ok(r) => reports.push(r),
                    Err(e) if is_all => errors.push(BatchError {
                        target: kind.as_str().into(),
                        error: e.to_string(),
                    }),
                    Err(e) => return Err(e.into()),
                }
            }
            finish_batch(is_all, cli.json, reports, errors)?;
        }
        Commands::Restore {
            target,
            path,
            force,
        } => {
            let kinds = parse_kinds(&target)?;
            let is_all = kinds.len() > 1;
            if is_all && path.is_some() {
                bail!("--path cannot be combined with --target all");
            }
            let mut reports = Vec::new();
            let mut errors = Vec::new();
            for kind in kinds {
                let target_path = match resolve_path(kind, path.as_deref()) {
                    Ok(p) => p,
                    Err(_) if is_all => continue,
                    Err(e) => return Err(e),
                };
                match restore_target_with_force(kind, &target_path, force) {
                    Ok(report) => {
                        if !is_all && !report.changed && report.warnings.is_empty() {
                            bail!("Nothing restored for {}", target_path.display());
                        }
                        reports.push(report);
                    }
                    Err(e) if is_all => errors.push(BatchError {
                        target: kind.as_str().into(),
                        error: e.to_string(),
                    }),
                    Err(e) => return Err(e.into()),
                }
            }
            finish_batch(is_all, cli.json, reports, errors)?;
        }
    }
    Ok(())
}
