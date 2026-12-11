use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use regex::RegexBuilder;
use rusqlite::{Connection, OpenFlags, params};
use rustix::fs::{FlockOperation, OFlags, flock};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::agents::write_bytes_atomic_with_mode;
use crate::config::{ensure_private_dir, open_regular_nofollow};
use crate::core::citation::{hex_encode, normalize_session_hash};
use crate::core::redaction::{contains_high_risk_secret, is_sensitive_command_or_path};

const BUSY_TIMEOUT_MS: i64 = 3_000;
const REGEX_SIZE_LIMIT: usize = 1024 * 1024; // 1 MiB cap against pathological regexes
const ARCHIVE_LOCK_FILE: &str = ".archive.lock";
const SWEEP_CURSOR_FILE: &str = ".sweep_cursor";
const MAX_SWEEP_SCAN_ENTRIES: usize = 64;
const MAX_SWEEP_ENUM_ENTRIES: usize = 4_096;
const MAX_SWEEP_DURATION: Duration = Duration::from_millis(15);

struct ArchiveLockGuard(File);

impl Drop for ArchiveLockGuard {
    fn drop(&mut self) {
        let _ = flock(&self.0, FlockOperation::Unlock);
    }
}

/// Acquire a shared (for read/write) or non-blocking exclusive (for TTL sweep) flock on
/// `<archive_dir>/.archive.lock` so TTL deletion never races with concurrent observation reads/writes.
fn acquire_archive_lock(
    archive_dir: &Path,
    exclusive_nonblocking: bool,
) -> Result<Option<ArchiveLockGuard>, String> {
    ensure_private_dir(archive_dir)?;
    let lock_path = archive_dir.join(ARCHIVE_LOCK_FILE);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags((OFlags::NOFOLLOW | OFlags::CLOEXEC).bits() as i32)
        .open(&lock_path)
        .map_err(|e| format!("open archive lock failed: {e}"))?;
    let op = if exclusive_nonblocking {
        FlockOperation::NonBlockingLockExclusive
    } else {
        FlockOperation::LockShared
    };
    match flock(&file, op) {
        Ok(()) => Ok(Some(ArchiveLockGuard(file))),
        Err(e) if exclusive_nonblocking && e == rustix::io::Errno::WOULDBLOCK => Ok(None),
        Err(e) => Err(format!("flock archive lock failed: {e}")),
    }
}

#[derive(Debug, Clone)]
pub struct StoredObservation {
    pub obs_id: String,
    pub sequence: i64,
    pub sha256: String,
    pub char_count: usize,
    pub line_count: usize,
    pub byte_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionSummary {
    pub archive_path: String,
    pub session_hash: String,
    pub observations: i64,
    pub total_chars: i64,
    pub total_bytes: i64,
    pub modified_epoch_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecallOutput {
    pub text: String,
    pub truncated: bool,
    pub next_hint: Option<String>,
    pub matched_lines: usize,
    pub total_lines: usize,
}

#[derive(Debug, Clone)]
pub struct GrepOptions {
    pub pattern: String,
    pub fixed_strings: bool,
    pub ignore_case: bool,
    pub context_lines: usize,
    pub max_chars: usize,
}

#[derive(Debug, Clone)]
pub struct LinesOptions {
    pub start_line: usize, // 1-based inclusive
    pub end_line: usize,   // 1-based inclusive
    pub char_offset: usize,
    pub max_chars: usize,
}

pub fn archive_path_for(archive_dir: &Path, session_id: &str) -> (String, PathBuf) {
    let hash = normalize_session_hash(session_id);
    let path = archive_dir.join(format!("{hash}.sqlite3"));
    (hash, path)
}

fn open_writable(db_path: &Path) -> Result<Connection, String> {
    if let Some(parent) = db_path.parent() {
        ensure_private_dir(parent)?;
    }
    // Pre-create with 0600 (O_NOFOLLOW) if missing so the SQLite file is private before first open.
    if !db_path.exists() {
        let _ = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(db_path);
    } else {
        let meta = fs::symlink_metadata(db_path).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "archive path is not a regular file: {}",
                db_path.display()
            ));
        }
    }

    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("sqlite open failed: {e}"))?;

    conn.execute_batch(&format!(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         PRAGMA busy_timeout={BUSY_TIMEOUT_MS};
         PRAGMA temp_store=MEMORY;
         CREATE TABLE IF NOT EXISTS observations (
             seq INTEGER PRIMARY KEY AUTOINCREMENT,
             obs_id TEXT UNIQUE NOT NULL,
             agent TEXT NOT NULL,
             tool_name TEXT NOT NULL,
             command_sig TEXT NOT NULL,
             source_key TEXT UNIQUE,
             sha256 TEXT NOT NULL,
             char_count INTEGER NOT NULL,
             line_count INTEGER NOT NULL,
             byte_count INTEGER NOT NULL,
             created_unix INTEGER NOT NULL,
             body TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_obs_id ON observations(obs_id);"
    ))
    .map_err(|e| format!("sqlite schema init failed: {e}"))?;

    let _ = fs::set_permissions(db_path, fs::Permissions::from_mode(0o600));
    Ok(conn)
}

fn open_readonly(db_path: &Path) -> Result<Connection, String> {
    let meta = fs::symlink_metadata(db_path)
        .map_err(|e| format!("archive not found ({}): {e}", db_path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "archive path is not a regular file: {}",
            db_path.display()
        ));
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("sqlite readonly open failed: {e}"))?;
    conn.execute_batch(&format!(
        "PRAGMA busy_timeout={BUSY_TIMEOUT_MS};
         PRAGMA query_only=ON;"
    ))
    .map_err(|e| format!("sqlite readonly pragma failed: {e}"))?;
    Ok(conn)
}

pub fn record_observation(
    archive_dir: &Path,
    session_id: &str,
    agent: &str,
    tool_name: &str,
    command_sig: &str,
    source_key: Option<&str>,
    body: &str,
) -> Result<StoredObservation, String> {
    // Reject sensitive commands/paths or high-risk secrets in either command metadata or body
    // before opening/writing SQLite.
    if is_sensitive_command_or_path(command_sig)
        || contains_high_risk_secret(command_sig)
        || contains_high_risk_secret(body)
    {
        return Err("refusing to archive sensitive command metadata or body".to_string());
    }
    let _lock = acquire_archive_lock(archive_dir, false)?;
    let (_hash, db_path) = archive_path_for(archive_dir, session_id);
    let mut conn = open_writable(&db_path)?;

    let body_bytes = body.as_bytes();
    let mut hasher = Sha256::new();
    hasher.update(body_bytes);
    let sha256 = hex_encode(&hasher.finalize());
    let char_count = body.chars().count();
    let line_count = body.split('\n').count();
    let byte_count = body_bytes.len();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| format!("begin immediate failed: {e}"))?;

    // Idempotent retry by source_key if supplied.
    if let Some(sk) = source_key {
        let existing: Option<(i64, String, String, i64, i64, i64)> = tx
            .query_row(
                "SELECT seq, obs_id, sha256, char_count, line_count, byte_count FROM observations WHERE source_key = ?1",
                params![sk],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?)),
            )
            .ok();
        if let Some((seq, obs_id, ex_sha, ex_chars, ex_lines, ex_bytes)) = existing {
            if ex_sha == sha256 {
                tx.commit().map_err(|e| e.to_string())?;
                return Ok(StoredObservation {
                    obs_id,
                    sequence: seq,
                    sha256: ex_sha,
                    char_count: ex_chars as usize,
                    line_count: ex_lines as usize,
                    byte_count: ex_bytes as usize,
                });
            }
            return Err("source_key conflict with different content".to_string());
        }
    }

    let placeholder = format!("pending-{now_secs}-{}", &sha256[..8]);
    tx.execute(
        "INSERT INTO observations (obs_id, agent, tool_name, command_sig, source_key, sha256, char_count, line_count, byte_count, created_unix, body)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            placeholder,
            agent,
            tool_name,
            command_sig,
            source_key,
            sha256,
            char_count as i64,
            line_count as i64,
            byte_count as i64,
            now_secs,
            body,
        ],
    )
    .map_err(|e| format!("insert observation failed: {e}"))?;

    let seq = tx.last_insert_rowid();
    let obs_id = format!("{seq:08x}{}", &sha256[..8]);
    tx.execute(
        "UPDATE observations SET obs_id = ?1 WHERE seq = ?2",
        params![obs_id, seq],
    )
    .map_err(|e| format!("update obs_id failed: {e}"))?;
    tx.commit().map_err(|e| format!("commit failed: {e}"))?;

    Ok(StoredObservation {
        obs_id,
        sequence: seq,
        sha256,
        char_count,
        line_count,
        byte_count,
    })
}

fn load_verified_body(
    archive_dir: &Path,
    session_id: &str,
    obs_id: &str,
) -> Result<String, String> {
    let _lock = acquire_archive_lock(archive_dir, false)?;
    let clean_id = obs_id.trim().trim_start_matches('§');
    let (_hash, db_path) = archive_path_for(archive_dir, session_id);
    let conn = open_readonly(&db_path)?;
    let (expected_sha, body): (String, String) = conn
        .query_row(
            "SELECT sha256, body FROM observations WHERE obs_id = ?1",
            params![clean_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|_| format!("observation not found: {clean_id}"))?;

    let mut hasher = Sha256::new();
    hasher.update(body.as_bytes());
    let actual_sha = hex_encode(&hasher.finalize());
    if actual_sha != expected_sha {
        return Err(format!("integrity check failed for observation {clean_id}"));
    }
    Ok(body)
}

pub fn recall_grep(
    archive_dir: &Path,
    session_id: &str,
    obs_id: &str,
    opts: &GrepOptions,
) -> Result<RecallOutput, String> {
    let body = load_verified_body(archive_dir, session_id, obs_id)?;
    let lines: Vec<&str> = body.split('\n').collect();
    let total_lines = lines.len();

    let pat = if opts.fixed_strings {
        regex::escape(&opts.pattern)
    } else {
        opts.pattern.clone()
    };
    let re = RegexBuilder::new(&pat)
        .case_insensitive(opts.ignore_case)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| format!("invalid grep pattern: {e}"))?;

    let mut match_indices: Vec<usize> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if re.is_match(line) {
            match_indices.push(idx);
        }
    }
    if match_indices.is_empty() {
        return Ok(RecallOutput {
            text: format!(
                "[arc] No matches for '{}' in {} lines.",
                opts.pattern, total_lines
            ),
            truncated: false,
            next_hint: None,
            matched_lines: 0,
            total_lines,
        });
    }

    // Build ordered unique line set with context, marking direct hits vs context.
    let mut is_match = vec![false; total_lines];
    let mut include = vec![false; total_lines];
    for &idx in &match_indices {
        is_match[idx] = true;
        let lo = idx.saturating_sub(opts.context_lines);
        let hi = idx.saturating_add(opts.context_lines).min(total_lines - 1);
        for slot in include.iter_mut().take(hi + 1).skip(lo) {
            *slot = true;
        }
    }

    let mut out = String::new();
    let mut truncated = false;
    let mut oversized_line_hint: Option<(usize, usize)> = None;
    let mut last_printed: Option<usize> = None;
    let mut emitted_matches = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        if !include[idx] {
            continue;
        }
        let sep = if is_match[idx] { ':' } else { '-' };
        let gap = last_printed.is_some_and(|prev| idx > prev + 1);
        let prefix = if gap {
            format!("--\n{}{}", idx + 1, sep)
        } else {
            format!("{}{}", idx + 1, sep)
        };
        let row = format!("{prefix}{line}\n");
        let row_chars = row.chars().count();
        let cur_chars = out.chars().count();
        if cur_chars + row_chars > opts.max_chars {
            if out.is_empty() {
                // Enforce max_chars even on the very first matched line (e.g., minified JSON).
                let prefix_chars = prefix.chars().count();
                let take_body = opts.max_chars.saturating_sub(prefix_chars + 1).max(1);
                let piece: String = line.chars().take(take_body).collect();
                out.push_str(&format!("{prefix}{piece}\n"));
                oversized_line_hint = Some((idx + 1, take_body));
                if is_match[idx] {
                    emitted_matches += 1;
                }
            }
            truncated = true;
            break;
        }
        out.push_str(&row);
        last_printed = Some(idx);
        if is_match[idx] {
            emitted_matches += 1;
        }
    }

    let next_hint = if truncated {
        if let Some((line_no, next_off)) = oversized_line_hint {
            Some(format!(
                "[arc] Output capped at {} chars (line {line_no} truncated; continue with --lines={line_no}:{line_no} --offset={next_off}).",
                opts.max_chars
            ))
        } else {
            let remaining = match_indices.len().saturating_sub(emitted_matches);
            Some(format!(
                "[arc] Output capped at {} chars ({remaining} more matching lines omitted; narrow --grep or read specific --lines).",
                opts.max_chars
            ))
        }
    } else {
        None
    };

    Ok(RecallOutput {
        text: out,
        truncated,
        next_hint,
        matched_lines: match_indices.len(),
        total_lines,
    })
}

pub fn recall_lines(
    archive_dir: &Path,
    session_id: &str,
    obs_id: &str,
    opts: &LinesOptions,
) -> Result<RecallOutput, String> {
    let body = load_verified_body(archive_dir, session_id, obs_id)?;
    let lines: Vec<&str> = body.split('\n').collect();
    let total_lines = lines.len();
    if total_lines == 0 {
        return Ok(RecallOutput {
            text: String::new(),
            truncated: false,
            next_hint: None,
            matched_lines: 0,
            total_lines: 0,
        });
    }

    let start = opts.start_line.max(1);
    if start > total_lines {
        return Err(format!(
            "start line {start} is past end of observation (total lines: {total_lines})"
        ));
    }
    let end = opts.end_line.max(start).min(total_lines);

    let mut out = String::new();
    let mut used_chars = 0usize;
    let mut truncated = false;
    let mut next_hint = None;

    for line_no in start..=end {
        let raw = lines[line_no - 1];
        let slice_str: String = if line_no == start && opts.char_offset > 0 {
            raw.chars().skip(opts.char_offset).collect()
        } else {
            raw.to_string()
        };
        let row = format!("{line_no}:{slice_str}\n");
        let row_chars = row.chars().count();
        if used_chars > 0 && used_chars + row_chars > opts.max_chars {
            truncated = true;
            next_hint = Some(format!(
                "[arc] Truncated at {} chars. Continue with: --lines={line_no}:{end}",
                opts.max_chars
            ));
            break;
        }
        if used_chars == 0 && row_chars > opts.max_chars {
            // Single oversized line (e.g., minified JSON): emit bounded slice and provide --offset.
            let prefix_len = format!("{line_no}:").chars().count();
            let take_body = opts.max_chars.saturating_sub(prefix_len + 1).max(1);
            let piece: String = slice_str.chars().take(take_body).collect();
            out.push_str(&format!("{line_no}:{piece}\n"));
            let next_off = opts.char_offset + take_body;
            truncated = true;
            next_hint = Some(format!(
                "[arc] Single line {line_no} truncated at {} chars. Continue with: --lines={line_no}:{end} --offset={next_off}",
                opts.max_chars
            ));
            break;
        }
        out.push_str(&row);
        used_chars += row_chars;
    }

    Ok(RecallOutput {
        text: out,
        truncated,
        next_hint,
        matched_lines: end - start + 1,
        total_lines,
    })
}

pub fn list_session_archives(archive_dir: &Path) -> Result<Vec<SessionSummary>, String> {
    if !archive_dir.exists() {
        return Ok(Vec::new());
    }
    let _lock = acquire_archive_lock(archive_dir, false)?;
    let mut summaries = Vec::new();
    for entry in fs::read_dir(archive_dir).map_err(|e| e.to_string())? {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(stem) = parse_strict_archive_hash(fname) else {
            continue;
        };
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        if let Ok(conn) = open_readonly(&path)
            && let Ok((cnt, chars, bytes)) = conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(char_count),0), COALESCE(SUM(byte_count),0) FROM observations",
                [],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, row.get::<_, i64>(2)?)),
            )
        {
            summaries.push(SessionSummary {
                archive_path: path.display().to_string(),
                session_hash: stem.to_string(),
                observations: cnt,
                total_chars: chars,
                total_bytes: bytes,
                modified_epoch_secs: mtime,
            });
        }
    }
    summaries.sort_by_key(|a| std::cmp::Reverse(a.modified_epoch_secs));
    Ok(summaries)
}

/// Race-safe TTL cleanup: enumerates up to one bounded page outside the lock within
/// `MAX_SWEEP_DURATION`, then acquires a non-blocking exclusive flock on `.archive.lock`
/// only to inspect/unlink up to 64 `<64hex>.sqlite3` candidates and advance `.sweep_cursor`.
pub fn sweep_expired_archives(
    archive_dir: &Path,
    ttl_days: u64,
    active_session_hash: Option<&str>,
) -> usize {
    sweep_expired_archives_with_options(
        archive_dir,
        ttl_days,
        active_session_hash,
        MAX_SWEEP_SCAN_ENTRIES,
        None,
    )
}

/// Same as `sweep_expired_archives`, additionally recording diagnostic metrics
/// (`sweep_cursor_errors`, `sweep_enum_budget_exceeded`) under `state_dir`.
pub fn sweep_expired_archives_with_state(
    archive_dir: &Path,
    state_dir: &Path,
    ttl_days: u64,
    active_session_hash: Option<&str>,
) -> usize {
    sweep_expired_archives_with_options(
        archive_dir,
        ttl_days,
        active_session_hash,
        MAX_SWEEP_SCAN_ENTRIES,
        Some(state_dir),
    )
}

/// Bounded TTL sweep with a configurable per-invocation scan entry limit (used by
/// `sweep_expired_archives` with `MAX_SWEEP_SCAN_ENTRIES` and by regression tests).
pub fn sweep_expired_archives_with_limit(
    archive_dir: &Path,
    ttl_days: u64,
    active_session_hash: Option<&str>,
    max_scan_entries: usize,
) -> usize {
    sweep_expired_archives_with_options(
        archive_dir,
        ttl_days,
        active_session_hash,
        max_scan_entries,
        None,
    )
}

/// Configurable TTL sweep with optional diagnostic `state_dir`.
pub fn sweep_expired_archives_with_options(
    archive_dir: &Path,
    ttl_days: u64,
    active_session_hash: Option<&str>,
    max_scan_entries: usize,
    state_dir: Option<&Path>,
) -> usize {
    sweep_expired_archives_with_budget(
        archive_dir,
        ttl_days,
        active_session_hash,
        max_scan_entries,
        MAX_SWEEP_ENUM_ENTRIES,
        MAX_SWEEP_DURATION,
        state_dir,
    )
}

/// Fully parameterized TTL sweep (used by production entrypoints with default budgets
/// and by deterministic regression tests with explicit enumeration/time budgets).
pub fn sweep_expired_archives_with_budget(
    archive_dir: &Path,
    ttl_days: u64,
    active_session_hash: Option<&str>,
    max_scan_entries: usize,
    max_enum_entries: usize,
    max_duration: Duration,
    state_dir: Option<&Path>,
) -> usize {
    if ttl_days == 0 || max_scan_entries == 0 || max_enum_entries == 0 || !archive_dir.exists() {
        return 0;
    }
    let Some(ttl_secs) = ttl_days.checked_mul(86_400) else {
        return 0;
    };
    let cutoff = match SystemTime::now().checked_sub(Duration::from_secs(ttl_secs)) {
        Some(t) => t,
        None => return 0,
    };

    // Start the single wall-clock budget BEFORE directory enumeration so slow/huge directories
    // never stall hook latency or block concurrent readers/writers on `.archive.lock`.
    let sweep_deadline = Instant::now() + max_duration;
    let cursor_path = archive_dir.join(SWEEP_CURSOR_FILE);
    let initial_cursor = match read_sweep_cursor(&cursor_path) {
        CursorRead::Found(c) => Some(c),
        CursorRead::Missing => None,
        CursorRead::Error => {
            if let Some(sd) = state_dir {
                increment_metric(sd, "sweep_cursor_errors");
            }
            None
        }
    };

    let Ok(entries) = fs::read_dir(archive_dir) else {
        return 0;
    };

    // Bounded O(max_scan_entries) streaming selection OUTSIDE the exclusive lock:
    // - Normal case (`Cursor::Hash` or `None`): collect smallest `max_scan_entries + 1` hashes > cursor
    //   within `max_enum_entries` and `sweep_deadline`.
    // - Oversized directory case (`Cursor::EnumOffset(skip)` or enumeration budget exceeded):
    //   skip the first `skip` directory entries without string parsing/stat, inspect the next window
    //   of up to `max_enum_entries`, and persist `offset:<next_skip>` so later expired entries behind
    //   fresh leading entries are always reached across subsequent calls.
    let skip_offset = match initial_cursor {
        Some(SweepCursor::EnumOffset(n)) => n,
        _ => 0,
    };
    let hash_cursor = match &initial_cursor {
        Some(SweepCursor::Hash(h)) => Some(h.as_str()),
        _ => None,
    };

    let keep_cap = max_scan_entries.saturating_add(1);
    let mut after_cursor: BTreeSet<String> = BTreeSet::new();
    let mut from_start: BTreeSet<String> = BTreeSet::new();
    // Preserve raw directory order for the first `max_scan_entries` archives in this window so
    // offset-mode advancement never skips uninspected entries when `max_scan_entries < max_enum_entries`.
    let mut dir_order_window: Vec<(usize, String)> = Vec::new();
    let mut enum_truncated = false;
    let mut processed_in_window = 0usize;

    for (dir_idx, entry) in entries.flatten().enumerate() {
        if dir_idx < skip_offset {
            continue;
        }
        if processed_in_window >= max_enum_entries
            || (processed_in_window >= 128 && Instant::now() >= sweep_deadline)
        {
            enum_truncated = true;
            if let Some(sd) = state_dir {
                increment_metric(sd, "sweep_enum_budget_exceeded");
            }
            break;
        }
        processed_in_window += 1;
        let fname_os = entry.file_name();
        let Some(fname) = fname_os.to_str() else {
            continue;
        };
        let Some(hash) = parse_strict_archive_hash(fname) else {
            continue;
        };
        if dir_order_window.len() < max_scan_entries {
            dir_order_window.push((dir_idx + 1, hash.to_string()));
        }
        insert_bounded_smallest(&mut from_start, hash, keep_cap);
        if let Some(cur) = hash_cursor
            && hash > cur
        {
            insert_bounded_smallest(&mut after_cursor, hash, keep_cap);
        }
    }

    if from_start.is_empty() {
        if let Ok(Some(_excl_lock)) = acquire_archive_lock(archive_dir, true) {
            let locked_cursor = match read_sweep_cursor(&cursor_path) {
                CursorRead::Found(c) => Some(c),
                CursorRead::Missing | CursorRead::Error => None,
            };
            if locked_cursor == initial_cursor {
                if enum_truncated {
                    let next_off = skip_offset.saturating_add(processed_in_window.max(1));
                    let payload = format!("offset:{next_off}");
                    if write_bytes_atomic_with_mode(&cursor_path, payload.as_bytes(), 0o600)
                        .is_err()
                        && let Some(sd) = state_dir
                    {
                        increment_metric(sd, "sweep_cursor_errors");
                    }
                } else if !remove_sweep_cursor(&cursor_path)
                    && let Some(sd) = state_dir
                {
                    increment_metric(sd, "sweep_cursor_errors");
                }
            }
        }
        return 0;
    }

    let offset_mode = skip_offset > 0 || enum_truncated;
    let window_archives_seen = from_start.len();
    let has_more_in_hash_order: bool;
    let candidates: Vec<(usize, String)> = if offset_mode {
        has_more_in_hash_order = false;
        dir_order_window
    } else {
        let used_after_cursor = hash_cursor.is_some() && !after_cursor.is_empty();
        let selected_set = if used_after_cursor {
            after_cursor
        } else {
            from_start
        };
        has_more_in_hash_order = selected_set.len() > max_scan_entries;
        selected_set
            .into_iter()
            .take(max_scan_entries)
            .map(|h| (0usize, h))
            .collect()
    };

    // Acquire non-blocking exclusive lock ONLY for the bounded <= max_scan_entries stat/unlink pass.
    let Ok(Some(_excl_lock)) = acquire_archive_lock(archive_dir, true) else {
        return 0;
    };

    // Re-read `.sweep_cursor` under the exclusive lock: if a concurrent hook already advanced or
    // cleared the cursor while we were enumerating, discard this stale page instead of rolling it back.
    let locked_cursor = match read_sweep_cursor(&cursor_path) {
        CursorRead::Found(c) => Some(c),
        CursorRead::Missing | CursorRead::Error => None,
    };
    if locked_cursor != initial_cursor {
        return 0;
    }

    let mut removed = 0usize;
    let mut last_scanned_hash: Option<&str> = None;
    let mut last_dir_end: usize = skip_offset;
    let mut hit_time_budget = false;

    for (scanned, (dir_end, hash)) in candidates.iter().enumerate() {
        if scanned >= 4 && Instant::now() >= sweep_deadline {
            hit_time_budget = true;
            break;
        }
        last_scanned_hash = Some(hash.as_str());
        last_dir_end = *dir_end;

        if active_session_hash == Some(hash.as_str()) {
            continue;
        }
        let path = archive_dir.join(format!("{hash}.sqlite3"));
        let Ok(db_meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if db_meta.file_type().is_symlink() || !db_meta.file_type().is_file() {
            continue;
        }

        let wal_path = archive_dir.join(format!("{hash}.sqlite3-wal"));
        let shm_path = archive_dir.join(format!("{hash}.sqlite3-shm"));
        let Ok(db_mtime) = db_meta.modified() else {
            continue;
        };
        let wal_mtime = match fs::symlink_metadata(&wal_path) {
            Ok(wm) => match wm.modified() {
                Ok(t) => Some(t),
                Err(_) => continue, // Cannot verify WAL recency -> skip deletion safely.
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => continue, // Transient error inspecting WAL -> skip deletion safely.
        };
        let newest = match wal_mtime {
            Some(wm) if wm > db_mtime => wm,
            _ => db_mtime,
        };
        if newest >= cutoff {
            continue;
        }

        // Unlink primary DB file FIRST so a crash mid-cleanup can never leave an intact
        // primary DB whose committed WAL sidecar was already removed.
        if fs::remove_file(&path).is_ok() {
            removed += 1;
            for sidecar in [&wal_path, &shm_path] {
                if let Ok(m) = fs::symlink_metadata(sidecar)
                    && !m.file_type().is_symlink()
                    && m.file_type().is_file()
                {
                    let _ = fs::remove_file(sidecar);
                }
            }
        }
    }

    if offset_mode {
        let more_in_dir =
            enum_truncated || hit_time_budget || (window_archives_seen > candidates.len());
        if more_in_dir {
            // Advance strictly to the end of the entries actually inspected (adjusting for unlinks)
            // so no uninspected directory entry is skipped while guaranteeing forward progress.
            let next_off = last_dir_end
                .saturating_sub(removed)
                .max(skip_offset.saturating_add(1));
            let payload = format!("offset:{next_off}");
            if write_bytes_atomic_with_mode(&cursor_path, payload.as_bytes(), 0o600).is_err()
                && let Some(sd) = state_dir
            {
                increment_metric(sd, "sweep_cursor_errors");
            }
        } else if !remove_sweep_cursor(&cursor_path)
            && let Some(sd) = state_dir
        {
            increment_metric(sd, "sweep_cursor_errors");
        }
    } else if has_more_in_hash_order || hit_time_budget {
        if let Some(last_hash) = last_scanned_hash
            && write_bytes_atomic_with_mode(&cursor_path, last_hash.as_bytes(), 0o600).is_err()
            && let Some(sd) = state_dir
        {
            increment_metric(sd, "sweep_cursor_errors");
        }
    } else if !remove_sweep_cursor(&cursor_path)
        && let Some(sd) = state_dir
    {
        increment_metric(sd, "sweep_cursor_errors");
    }
    removed
}

fn insert_bounded_smallest(set: &mut BTreeSet<String>, hash: &str, cap: usize) {
    if set.len() < cap {
        set.insert(hash.to_string());
        return;
    }
    if let Some(max_val) = set.iter().next_back()
        && hash < max_val.as_str()
    {
        set.pop_last();
        set.insert(hash.to_string());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SweepCursor {
    Hash(String),
    EnumOffset(usize),
}

enum CursorRead {
    Found(SweepCursor),
    Missing,
    Error,
}

fn is_strict_64_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn read_sweep_cursor(cursor_path: &Path) -> CursorRead {
    match fs::symlink_metadata(cursor_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return CursorRead::Error;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return CursorRead::Missing,
        Err(_) => return CursorRead::Error,
    }
    let Ok(mut file) = open_regular_nofollow(cursor_path, 128) else {
        return CursorRead::Error;
    };
    let mut buf = String::new();
    if file.read_to_string(&mut buf).is_err() {
        return CursorRead::Error;
    }
    let trimmed = buf.trim();
    if is_strict_64_hex(trimmed) {
        CursorRead::Found(SweepCursor::Hash(trimmed.to_string()))
    } else if let Some(rest) = trimmed.strip_prefix("offset:")
        && let Ok(n) = rest.parse::<usize>()
        && n > 0
    {
        CursorRead::Found(SweepCursor::EnumOffset(n))
    } else {
        CursorRead::Error
    }
}

/// Remove `.sweep_cursor` if it is a regular file; returns `false` when the path exists
/// as a non-regular file (e.g., directory/symlink) or cannot be unlinked.
fn remove_sweep_cursor(cursor_path: &Path) -> bool {
    match fs::symlink_metadata(cursor_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return false;
            }
            fs::remove_file(cursor_path).is_ok()
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

/// Strictly match `<64 lowercase hex>.sqlite3` and return the 64-char hash stem.
fn parse_strict_archive_hash(filename: &str) -> Option<&str> {
    let stem = filename.strip_suffix(".sqlite3")?;
    if is_strict_64_hex(stem) {
        Some(stem)
    } else {
        None
    }
}

/// Best-effort diagnostic counter for Antigravity missing `output.txt` events.
pub fn increment_metric(state_dir: &Path, key: &str) {
    if ensure_private_dir(state_dir).is_err() {
        return;
    }
    let path = state_dir.join("metrics.json");
    let mut map: serde_json::Map<String, serde_json::Value> = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let cur = map.get(key).and_then(|v| v.as_u64()).unwrap_or(0);
    map.insert(key.to_string(), serde_json::Value::from(cur + 1));
    if let Ok(text) = serde_json::to_string_pretty(&map) {
        let _ = write_bytes_atomic_with_mode(&path, text.as_bytes(), 0o600);
    }
}
