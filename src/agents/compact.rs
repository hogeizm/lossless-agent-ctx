use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::agents::write_bytes_atomic_with_mode;
use crate::config::{Config, ensure_private_dir, open_regular_nofollow};
use crate::core::citation::normalize_session_hash;
use crate::core::memory_provider::{recall_chunks, render_recalled_chunks};
use crate::core::redaction::contains_high_risk_secret;
use crate::core::work_ledger::{list_entries, render_snapshot};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PreCompactState {
    pub trigger: String, // "auto" | "manual" | "unknown"
    pub updated_unix: u64,
}

/// Separate state file for Antigravity `PreInvocation` hook so concurrent `Stop` invocations
/// can never overwrite or roll back restoration/milestone cursors.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AntigravityPreInvState {
    pub last_restored_checkpoint_step: Option<u64>,
    pub last_milestone_checkpoint_step: Option<u64>,
    #[serde(default)]
    pub preinv_transcript_ino: Option<u64>,
    #[serde(default)]
    pub preinv_transcript_offset: u64,
    #[serde(default)]
    pub preinv_skipping_oversized_line: bool,
    #[serde(default)]
    pub preinv_latest_ckpt: Option<u64>,
    #[serde(default)]
    pub preinv_latest_tokens: u64,
}

/// Separate state file for Antigravity `Stop` / `PostInvocation` hook so concurrent `PreInvocation`
/// invocations can never overwrite or roll back passive extraction cursors.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AntigravityStopState {
    pub last_extracted_step: Option<u64>,
    #[serde(default)]
    pub stop_transcript_ino: Option<u64>,
    #[serde(default)]
    pub stop_transcript_offset: u64,
    #[serde(default)]
    pub stop_skipping_oversized_line: bool,
}

/// Derive a collision-free workspace project key from a host working directory (`cwd`).
/// Always treats `cwd` as a filesystem path, resolving to the canonical git repository root
/// (if inside a git repo/worktree) or the canonical directory path so two checkouts with the
/// same basename (e.g. `/a/app` and `/b/app`) receive separate ledgers.
pub fn derive_project_key(cwd: Option<&str>) -> String {
    let Some(raw) = cwd.map(str::trim).filter(|s| !s.is_empty()) else {
        return "default".to_string();
    };
    resolve_workspace_path(Path::new(raw))
}

/// Resolve an explicit CLI `--project <ARG>` value independently of current directory contents:
/// - Only values with explicit path syntax (containing `/`, or `.` / `..`) are resolved as paths.
/// - Bare names like `--project myproj` ALWAYS stay logical name `"myproj"`, even if a `./myproj`
///   subdirectory happens to exist in the caller's current working directory.
pub fn resolve_explicit_project_arg(arg: &str) -> String {
    let raw = arg.trim();
    if raw.is_empty() {
        return "default".to_string();
    }
    if raw.contains('/') || raw == "." || raw == ".." {
        resolve_workspace_path(Path::new(raw))
    } else {
        raw.to_string()
    }
}

fn resolve_workspace_path(p: &Path) -> String {
    let canonical = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    // Walk ancestors for a `.git` directory or file (worktree) so subdirectories share one ledger.
    let mut cur: Option<&Path> = Some(canonical.as_path());
    while let Some(dir) = cur {
        if dir.join(".git").exists() {
            return dir.display().to_string();
        }
        cur = dir.parent();
    }
    canonical.display().to_string()
}

/// Human-friendly display label for a project key (basename for paths, verbatim for logical names).
pub fn project_display_name(project_key: &str) -> String {
    let p = Path::new(project_key);
    if project_key.contains('/')
        && let Some(name) = p.file_name().and_then(|s| s.to_str())
        && !name.is_empty()
    {
        return name.to_string();
    }
    project_key.to_string()
}

/// Build the combined post-compaction restoration block:
/// 1) Local Work Ledger snapshot (data-delimited, secret-screened)
/// 2) Optional external MemoryProvider recall chunks (fail-open, <= 1s, <= 16KB)
///
/// Queries for automatic external recall are derived strictly from secret-screened local ledger
/// titles—never from raw unscreened user prompts.
/// Returns `Err` when reading the local Work Ledger fails (distinguished from `Ok(None)` when empty)
/// so callers like Antigravity `PreInvocation` do not mark a checkpoint restored on transient DB errors.
pub fn build_restore_context(
    cfg: &Config,
    project: &str,
    host_note: Option<&str>,
) -> Result<Option<String>, String> {
    let state_dir = cfg.resolved_state_dir();
    let snapshot = render_snapshot(&state_dir, project, cfg.compact.snapshot_max_chars)?;

    // Build a concise query for external MemoryProvider strictly from screened ledger titles.
    let query = build_memory_query(&state_dir, project);
    let recalled = if !query.is_empty() {
        let chunks = recall_chunks(&cfg.memory_provider, project, &query, &[]);
        render_recalled_chunks(&chunks, 1_800)
    } else {
        None
    };

    if snapshot.is_none() && recalled.is_none() {
        return Ok(None);
    }

    let mut parts = Vec::new();
    if let Some(note) = host_note {
        parts.push(note.to_string());
    }
    if let Some(s) = snapshot {
        parts.push(s);
    }
    if let Some(r) = recalled {
        parts.push(r);
    }
    Ok(Some(parts.join("\n\n")))
}

fn build_memory_query(state_dir: &Path, project: &str) -> String {
    let mut tokens: Vec<String> = Vec::new();
    if let Ok(entries) = list_entries(state_dir, project, 5) {
        for e in entries {
            if !e.title.is_empty() && !contains_high_risk_secret(&e.title) {
                tokens.push(e.title.chars().take(80).collect());
            }
        }
    }
    tokens.join(" ").chars().take(240).collect()
}

pub fn save_pre_compact_state(state_dir: &Path, agent: &str, session_id: &str, trigger: &str) {
    let dir = state_dir.join("compact");
    if ensure_private_dir(&dir).is_err() {
        return;
    }
    let hash = normalize_session_hash(session_id);
    let path = dir.join(format!("{agent}_{hash}.json"));
    let st = PreCompactState {
        trigger: trigger.to_string(),
        updated_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    };
    if let Ok(text) = serde_json::to_string(&st) {
        let _ = write_bytes_atomic_with_mode(&path, text.as_bytes(), 0o600);
    }
}

pub fn take_pre_compact_state(
    state_dir: &Path,
    agent: &str,
    session_id: &str,
) -> Option<PreCompactState> {
    let hash = normalize_session_hash(session_id);
    let path = state_dir
        .join("compact")
        .join(format!("{agent}_{hash}.json"));
    let raw = fs::read_to_string(&path).ok()?;
    let _ = fs::remove_file(&path);
    serde_json::from_str(&raw).ok()
}

const MAX_STATE_FILE_BYTES: u64 = 64 * 1024;

fn read_private_state_json(path: &Path) -> Option<String> {
    let mut f = open_regular_nofollow(path, MAX_STATE_FILE_BYTES).ok()?;
    let mut buf = String::new();
    f.read_to_string(&mut buf).ok()?;
    Some(buf)
}

pub fn load_agy_preinv_state(path: &Path) -> AntigravityPreInvState {
    read_private_state_json(path)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_agy_preinv_state(path: &Path, state: &AntigravityPreInvState) {
    if let Some(parent) = path.parent() {
        let _ = ensure_private_dir(parent);
    }
    if let Ok(text) = serde_json::to_string(state) {
        let _ = write_bytes_atomic_with_mode(path, text.as_bytes(), 0o600);
    }
}

pub fn load_agy_stop_state(path: &Path) -> AntigravityStopState {
    read_private_state_json(path)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_agy_stop_state(path: &Path, state: &AntigravityStopState) {
    if let Some(parent) = path.parent() {
        let _ = ensure_private_dir(parent);
    }
    if let Ok(text) = serde_json::to_string(state) {
        let _ = write_bytes_atomic_with_mode(path, text.as_bytes(), 0o600);
    }
}

/// Always store Antigravity cursor state inside the user-private `state_dir/compact/`
/// directory (never in potentially shared `artifact_dir/scratch/`) to prevent symlink/cursor tampering.
pub fn agy_preinv_state_path(
    state_dir: &Path,
    _artifact_dir: Option<&str>,
    session_id: &str,
) -> PathBuf {
    let hash = normalize_session_hash(session_id);
    state_dir
        .join("compact")
        .join(format!("agy_{hash}_preinv.json"))
}

pub fn agy_stop_state_path(
    state_dir: &Path,
    _artifact_dir: Option<&str>,
    session_id: &str,
) -> PathBuf {
    let hash = normalize_session_hash(session_id);
    state_dir
        .join("compact")
        .join(format!("agy_{hash}_stop.json"))
}
