use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::agents::compact::{
    build_restore_context, derive_project_key, save_pre_compact_state, take_pre_compact_state,
};
use crate::agents::{
    current_exe_str, resolve_binary_path_override, resolve_target_path, update_json_file_locked,
};
use crate::config::{APP_NAME, Config, home_dir};
use crate::core::archive::{
    increment_metric, record_observation, sweep_expired_archives_with_state,
};
use crate::core::citation::{
    CitationOptions, build_citation, is_already_cited, is_self_recall_command,
    normalize_session_hash, shell_quote_if_needed, split_preserved_header,
};
use crate::core::redaction::{contains_high_risk_secret, is_sensitive_command_or_path};
use crate::core::work_ledger::{
    CommandOutcome, list_entries, passive_extract_from_assistant_text, passive_extract_from_tool,
};

const NON_TEXT_BASH_KEYS: &[&str] = &["isImage", "persistedOutputPath", "structuredContent"];

/// Process one Claude Code `PostToolUse` payload.
/// Always fail-open: returns `{}` whenever input is below threshold, unsupported,
/// sensitive, or already handled by Claude's persisted output.
pub fn handle_post_tool_use(payload: &Value, cfg: &Config, recall_bin: &str) -> Value {
    let Some(obj) = payload.as_object() else {
        return json!({});
    };
    let Some(tool_name) = obj.get("tool_name").and_then(Value::as_str) else {
        return json!({});
    };
    // Fast-path #1: unsupported or disabled tool exits before any regex/SQLite work.
    let Some(threshold) = cfg.threshold_for_tool(tool_name) else {
        return json!({});
    };
    let Some(session_id) = obj.get("session_id").and_then(Value::as_str) else {
        return json!({});
    };
    if session_id.is_empty() {
        return json!({});
    }
    let Some(tool_response) = obj.get("tool_response") else {
        return json!({});
    };
    let tool_input = obj.get("tool_input");

    let cwd = obj.get("cwd").and_then(Value::as_str);

    // Extract text & preserve host outputSchema structure.
    let extracted = match extract_claude_target(tool_name, tool_input, tool_response, cwd, cfg) {
        Some(e) => e,
        None => return json!({}),
    };

    let raw_cmd_sig = raw_command_sig(tool_name, tool_input);
    let command_sig = build_command_sig(tool_name, tool_input);
    let outcome = detect_claude_outcome(tool_response);
    let project = derive_project_key(cwd);

    // Recursion & pre-truncation sensitivity check on raw command/path fields BEFORE formatting
    // (so e.g. `Grep` targeting relative `.env` is caught directly rather than as `Grep(.env)`).
    if is_self_recall_command(&raw_cmd_sig)
        || is_sensitive_command_or_path(&raw_cmd_sig)
        || contains_high_risk_secret(&raw_cmd_sig)
        || tool_input_has_sensitive_path(tool_input)
    {
        return json!({});
    }

    // Fast-path #2: below char threshold -> record lightweight passive events if relevant, else exit.
    if extracted.archivable_body.chars().count() <= threshold {
        passive_extract_from_tool(
            &cfg.resolved_state_dir(),
            &project,
            session_id,
            tool_name,
            &raw_cmd_sig,
            None,
            outcome,
            cwd,
        );
        return json!({});
    }

    if is_already_cited(&extracted.archivable_body)
        || contains_high_risk_secret(&extracted.archivable_body)
    {
        passive_extract_from_tool(
            &cfg.resolved_state_dir(),
            &project,
            session_id,
            tool_name,
            &raw_cmd_sig,
            None,
            outcome,
            cwd,
        );
        return json!({});
    }

    let source_key = obj
        .get("tool_use_id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|id| format!("claude:{session_id}:{id}"));

    let archive_dir = cfg.resolved_archive_dir();
    let stored_opt = record_observation(
        &archive_dir,
        session_id,
        "claude",
        tool_name,
        &command_sig,
        source_key.as_deref(),
        &extracted.archivable_body,
    )
    .ok();

    // Always record verified commit/test/failure outcomes once even if archive write fails,
    // passing the untruncated command for accurate compound-command classification.
    passive_extract_from_tool(
        &cfg.resolved_state_dir(),
        &project,
        session_id,
        tool_name,
        &raw_cmd_sig,
        stored_opt.as_ref().map(|s| s.obs_id.as_str()),
        outcome,
        cwd,
    );

    let Some(stored) = stored_opt else {
        return json!({});
    };

    // Lightweight TTL sweep excluding the active session (disabled on config load error).
    if !cfg.config_load_failed && cfg.archive_ttl_days > 0 {
        let active_hash = normalize_session_hash(session_id);
        let _ = sweep_expired_archives_with_state(
            &archive_dir,
            &cfg.resolved_state_dir(),
            cfg.archive_ttl_days,
            Some(&active_hash),
        );
    }

    let Some(citation) = build_citation(
        &extracted.archivable_body,
        &CitationOptions {
            session_id,
            obs_id: &stored.obs_id,
            head_chars: cfg.head_chars,
            tail_chars: cfg.tail_chars,
            recall_page_chars: cfg.recall_page_chars,
            recall_bin,
            leading_meta: extracted.preserved_prefix.as_deref(),
        },
    ) else {
        return json!({});
    };

    let Some(updated) = apply_claude_replacement(tool_response, extracted.kind, &citation) else {
        return json!({});
    };

    json!({
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "updatedToolOutput": updated
        }
    })
}

#[derive(Debug, Clone, Copy)]
enum ReplacementKind {
    BashObject,
    GrepContentObject,
    McpString,
    McpTextBlocks,
}

struct ExtractedTarget {
    kind: ReplacementKind,
    preserved_prefix: Option<String>,
    archivable_body: String,
}

fn extract_claude_target(
    tool_name: &str,
    tool_input: Option<&Value>,
    response: &Value,
    cwd: Option<&str>,
    cfg: &Config,
) -> Option<ExtractedTarget> {
    match tool_name {
        "Bash" => {
            let map = response.as_object()?;
            if NON_TEXT_BASH_KEYS.iter().any(|k| {
                map.get(*k).is_some_and(|v| {
                    !v.is_null() && v != &Value::Bool(false) && v != &Value::String(String::new())
                })
            }) {
                return None;
            }
            let stdout = map.get("stdout")?.as_str()?;
            let stderr = map.get("stderr").and_then(Value::as_str).unwrap_or("");
            let combined = if stderr.is_empty() {
                stdout.to_string()
            } else if stdout.is_empty() {
                stderr.to_string()
            } else if stdout.ends_with('\n') {
                format!("{stdout}{stderr}")
            } else {
                format!("{stdout}\n{stderr}")
            };
            Some(ExtractedTarget {
                kind: ReplacementKind::BashObject,
                preserved_prefix: None,
                archivable_body: combined,
            })
        }
        "Grep" => {
            let map = response.as_object()?;
            // Only replace Grep content when `mode` is explicitly "content" (per ADR-0004),
            // preserving all original metadata fields (`numFiles`, `filenames`, `numLines`, etc.).
            if map.get("mode").and_then(Value::as_str) != Some("content") {
                return None;
            }
            let content = map.get("content")?.as_str()?;
            // Verify every matched source file against sensitive path rules (supporting both
            // populated `filenames` and Claude Code's standard `mode: "content"` response where
            // `filenames: []` / `numFiles: 0`); if match sources cannot be verified, skip archiving.
            if !grep_sources_verified_safe(map, content, tool_input, cwd) {
                return None;
            }
            Some(ExtractedTarget {
                kind: ReplacementKind::GrepContentObject,
                preserved_prefix: None,
                archivable_body: content.to_string(),
            })
        }
        name if name.starts_with("mcp__") => {
            let (kind, full_text) = if let Some(s) = response.as_str() {
                (ReplacementKind::McpString, s.to_string())
            } else if let Some(arr) = response.as_array()
                && !arr.is_empty()
                && arr.iter().all(|b| {
                    b.as_object().is_some_and(|o| {
                        o.get("type").and_then(Value::as_str) == Some("text")
                            && o.get("text").and_then(Value::as_str).is_some()
                    })
                })
            {
                let joined = arr
                    .iter()
                    .filter_map(|b| b.get("text").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("\n");
                (ReplacementKind::McpTextBlocks, joined)
            } else {
                return None;
            };

            if let Some((hdr, body)) =
                split_preserved_header(&full_text, &cfg.mcp_policy.preserve_header_before)
            {
                let note = format!(
                    "{hdr}[arc] Note: body below is archived; do not pass this partial view to full-overwrite tools.\n"
                );
                Some(ExtractedTarget {
                    kind,
                    preserved_prefix: Some(note),
                    archivable_body: body.to_string(),
                })
            } else {
                Some(ExtractedTarget {
                    kind,
                    preserved_prefix: None,
                    archivable_body: full_text,
                })
            }
        }
        _ => None,
    }
}

fn apply_claude_replacement(
    response: &Value,
    kind: ReplacementKind,
    citation: &str,
) -> Option<Value> {
    match kind {
        ReplacementKind::BashObject => {
            let mut map = response.as_object()?.clone();
            map.insert("stdout".to_string(), Value::String(citation.to_string()));
            if map.get("stderr").and_then(Value::as_str).is_some() {
                map.insert("stderr".to_string(), Value::String(String::new()));
            }
            Some(Value::Object(map))
        }
        ReplacementKind::GrepContentObject => {
            let mut map = response.as_object()?.clone();
            // Replace ONLY `content`; preserve `numLines`, `numFiles`, `filenames`, etc. unchanged.
            map.insert("content".to_string(), Value::String(citation.to_string()));
            Some(Value::Object(map))
        }
        ReplacementKind::McpString => Some(Value::String(citation.to_string())),
        ReplacementKind::McpTextBlocks => Some(json!([{ "type": "text", "text": citation }])),
    }
}

/// Handle Claude Code `PreCompact` hook:
/// Records the trigger (`auto` | `manual`) and emits ONLY a fixed, static compaction instruction
/// (never concatenating untrusted ledger text into system-level compaction instructions).
/// Actual Work Ledger data is restored safely after compaction via `SessionStart(compact)`.
pub fn handle_pre_compact(payload: &Value, cfg: &Config) -> Option<String> {
    let obj = payload.as_object()?;
    let session_id = obj.get("session_id").and_then(Value::as_str).unwrap_or("");
    let trigger = obj
        .get("trigger")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let project = derive_project_key(obj.get("cwd").and_then(Value::as_str));
    let state_dir = cfg.resolved_state_dir();

    if !session_id.is_empty() {
        save_pre_compact_state(&state_dir, "claude", session_id, trigger);
    }

    let has_entries = list_entries(&state_dir, &project, 1)
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    if !has_entries {
        return None;
    }
    Some(
        "Preserve all exact ARC §obs_id handles, session IDs, open plan steps, decisions, blockers, and modified file paths verbatim in the compaction summary. Active Work Ledger details will be restored automatically on SessionStart."
            .to_string(),
    )
}

/// Handle Claude Code `SessionStart` (`matcher: "compact"`) hook:
/// Restores Work Ledger snapshot + optional MemoryProvider chunks via `additionalContext`.
/// Respects `restore_on_manual_compact` using the trigger captured in `PreCompact`.
pub fn handle_session_start(payload: &Value, cfg: &Config) -> Value {
    let Some(obj) = payload.as_object() else {
        return json!({});
    };
    let session_id = obj.get("session_id").and_then(Value::as_str).unwrap_or("");
    let state_dir = cfg.resolved_state_dir();
    if !session_id.is_empty()
        && let Some(prev) = take_pre_compact_state(&state_dir, "claude", session_id)
        && prev.trigger == "manual"
        && !cfg.compact.restore_on_manual_compact
    {
        return json!({});
    }
    let project = derive_project_key(obj.get("cwd").and_then(Value::as_str));
    let Ok(Some(ctx)) = build_restore_context(
        cfg,
        &project,
        Some("[lossless-agent-ctx] Post-compaction context restored from local Work Ledger:"),
    ) else {
        return json!({});
    };
    json!({
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": ctx
        }
    })
}

/// Handle Claude Code `Stop` hook: passively extracts `[work:...]` inline markers from assistant output.
pub fn handle_stop(payload: &Value, cfg: &Config) -> Value {
    if let Some(obj) = payload.as_object()
        && let Some(text) = obj
            .get("last_assistant_message")
            .or_else(|| obj.get("assistant_message"))
            .and_then(Value::as_str)
    {
        let session_id = obj
            .get("session_id")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let project = derive_project_key(obj.get("cwd").and_then(Value::as_str));
        let state_dir = cfg.resolved_state_dir();
        if passive_extract_from_assistant_text(&state_dir, &project, session_id, text).is_err() {
            increment_metric(&state_dir, "ledger_write_errors");
        }
    }
    json!({})
}

fn detect_claude_outcome(tool_response: &Value) -> CommandOutcome {
    let Some(map) = tool_response.as_object() else {
        return CommandOutcome::Unknown;
    };
    if map.get("interrupted").and_then(Value::as_bool) == Some(true)
        || map.get("is_error").and_then(Value::as_bool) == Some(true)
        || map.get("isError").and_then(Value::as_bool) == Some(true)
    {
        return CommandOutcome::Failed;
    }
    if let Some(code) = map
        .get("exit_code")
        .or_else(|| map.get("exitCode"))
        .and_then(Value::as_i64)
    {
        return if code == 0 {
            CommandOutcome::Succeeded
        } else {
            CommandOutcome::Failed
        };
    }
    if let Some(interp) = map.get("returnCodeInterpretation").and_then(Value::as_str) {
        let lower = interp.to_ascii_lowercase();
        if lower.contains("error") || lower.contains("fail") || lower.contains("non-zero") {
            return CommandOutcome::Failed;
        }
    }
    // Claude Bash objects include `interrupted: false` when execution completed normally.
    if map.get("interrupted").and_then(Value::as_bool) == Some(false) {
        return CommandOutcome::Succeeded;
    }
    CommandOutcome::Unknown
}

fn resolve_against_base(path_str: &str, base: Option<&Path>) -> PathBuf {
    let p = Path::new(path_str);
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(b) = base {
        b.join(p)
    } else {
        p.to_path_buf()
    }
}

fn path_or_resolved_is_sensitive(path_str: &str, base: Option<&Path>) -> bool {
    if path_str.is_empty()
        || is_sensitive_command_or_path(path_str)
        || contains_high_risk_secret(path_str)
    {
        return true;
    }
    let resolved = resolve_against_base(path_str, base);
    if let Some(res_str) = resolved.to_str()
        && (is_sensitive_command_or_path(res_str) || contains_high_risk_secret(res_str))
    {
        return true;
    }
    // Always canonicalize existing paths (not just terminal symlinks) so symlinked parent
    // directories pointing into `.ssh`, `keys`, `.aws`, etc. are resolved and inspected.
    match fs::canonicalize(&resolved) {
        Ok(canon) => {
            let Some(cs) = canon.to_str() else {
                return true;
            };
            if is_sensitive_command_or_path(cs) || contains_high_risk_secret(cs) {
                return true;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return true,
    }
    false
}

/// Resolve `cand` to a unique existing regular file under `cwd_path` and/or `search_base`.
/// Returns `Ok(Some(canon))` if it uniquely identifies one existing regular file,
/// `Ok(None)` if it does not exist as a regular file, or `Err(())` if ambiguous/unreadable.
fn resolve_existing_regular_file(
    cand: &str,
    search_base: Option<&Path>,
    cwd_path: Option<&Path>,
) -> Result<Option<PathBuf>, ()> {
    if cand.is_empty()
        || cand.len() > 4096
        || cand.contains('\0')
        || cand.contains('\n')
        || cand.split('/').any(|seg| seg.len() > 255)
    {
        return Ok(None);
    }
    let mut bases: Vec<Option<&Path>> = Vec::new();
    if Path::new(cand).is_absolute() {
        bases.push(None);
    } else {
        if let Some(c) = cwd_path {
            bases.push(Some(c));
        }
        if let Some(s) = search_base
            && cwd_path != Some(s)
        {
            bases.push(Some(s));
        }
        if bases.is_empty() {
            bases.push(None);
        }
    }

    let mut found: Option<PathBuf> = None;
    for base in bases {
        let resolved = resolve_against_base(cand, base);
        match fs::canonicalize(&resolved) {
            Ok(canon) => {
                let Ok(meta) = fs::metadata(&canon) else {
                    return Err(());
                };
                if !meta.is_file() {
                    continue;
                }
                if let Some(prev) = &found {
                    if prev != &canon {
                        return Err(()); // Ambiguous resolution across search bases
                    }
                } else {
                    found = Some(canon);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(()),
        }
    }
    Ok(found)
}

/// Find the unique ripgrep match path prefix (`<path>:<lineno>:<text>`) that resolves to an
/// existing regular file on disk. Returns `None` if zero or multiple candidate prefixes exist
/// on disk (ambiguous path/body boundary, e.g. filenames containing `:<digits>:`).
fn extract_unique_existing_rg_match_path<'a>(
    line: &'a str,
    search_base: Option<&Path>,
    cwd_path: Option<&Path>,
) -> Option<(&'a str, PathBuf)> {
    let bytes = line.as_bytes();
    let mut matched: Option<(&'a str, PathBuf)> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b':' && i > 0 {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 && j < bytes.len() && bytes[j] == b':' {
                let cand = &line[..i];
                match resolve_existing_regular_file(cand, search_base, cwd_path) {
                    Ok(Some(canon)) => {
                        if matched.is_some() {
                            return None; // Ambiguous: multiple existing regular-file prefixes
                        }
                        matched = Some((cand, canon));
                    }
                    Ok(None) => {}
                    Err(()) => return None,
                }
            }
        }
        i += 1;
    }
    matched
}

/// Returns true if `line` is a ripgrep context line `<path>-<lineno>-<text>` for `path`.
fn is_rg_context_line_for(line: &str, path: &str) -> bool {
    let Some(rest) = line.strip_prefix(path) else {
        return false;
    };
    let Some(after_dash) = rest.strip_prefix('-') else {
        return false;
    };
    let bytes = after_dash.as_bytes();
    let mut j = 0usize;
    while j < bytes.len() && bytes[j].is_ascii_digit() {
        j += 1;
    }
    j > 0 && j < bytes.len() && bytes[j] == b'-'
}

fn grep_sources_verified_safe(
    map: &Map<String, Value>,
    content: &str,
    tool_input: Option<&Value>,
    cwd: Option<&str>,
) -> bool {
    let Some(filenames) = map.get("filenames").and_then(Value::as_array) else {
        return false;
    };
    let Some(num_files) = map.get("numFiles").and_then(Value::as_u64) else {
        return false;
    };
    if num_files as usize != filenames.len() {
        return false;
    }

    let cwd_path = cwd.filter(|s| !s.is_empty()).map(Path::new);
    let input_path_str = tool_input
        .and_then(Value::as_object)
        .and_then(|o| o.get("path"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let search_base: Option<PathBuf> = match input_path_str {
        Some(p) => Some(resolve_against_base(p, cwd_path)),
        None => cwd_path.map(Path::to_path_buf),
    };

    // Case 1: Host populated `filenames` (and `numFiles == filenames.len()`).
    if !filenames.is_empty() {
        for item in filenames {
            let Some(path) = item.as_str() else {
                return false;
            };
            if path_or_resolved_is_sensitive(path, search_base.as_deref())
                || path_or_resolved_is_sensitive(path, cwd_path)
            {
                return false;
            }
        }
        return true;
    }

    // Case 2: Standard Claude Code `mode: "content"` response (`filenames: []`, `numFiles: 0`).
    // Path A: Verified single regular file in `tool_input.path` (canonicalized through all parent symlinks).
    if let Some(p) = input_path_str {
        let resolved = resolve_against_base(p, cwd_path);
        match fs::canonicalize(&resolved) {
            Ok(canon) => {
                if fs::metadata(&canon).map(|m| m.is_file()).unwrap_or(false) {
                    let Some(cs) = canon.to_str() else {
                        return false;
                    };
                    return !is_sensitive_command_or_path(cs)
                        && !contains_high_risk_secret(cs)
                        && !path_or_resolved_is_sensitive(p, cwd_path);
                }
            }
            Err(_) => return false,
        }
    }

    // Path B: Multi-file ripgrep content where every match line's `<path>:<lineno>:` prefix
    // uniquely resolves to an existing regular file on disk (resolving all parent symlinks),
    // and every other non-empty non-`--` line is a context line for one of those verified paths.
    let mut seen_paths: HashSet<&str> = HashSet::new();
    let mut verified_canons: HashSet<PathBuf> = HashSet::new();
    for line in content.lines() {
        if line.is_empty() || line == "--" {
            continue;
        }
        if let Some((p, canon)) =
            extract_unique_existing_rg_match_path(line, search_base.as_deref(), cwd_path)
        {
            seen_paths.insert(p);
            verified_canons.insert(canon);
            if seen_paths.len() > 256 {
                return false;
            }
        }
    }
    if seen_paths.is_empty() {
        return false;
    }
    for line in content.lines() {
        if line.is_empty() || line == "--" {
            continue;
        }
        if extract_unique_existing_rg_match_path(line, search_base.as_deref(), cwd_path).is_some() {
            continue;
        }
        if seen_paths.iter().any(|p| is_rg_context_line_for(line, p)) {
            continue;
        }
        return false;
    }
    for p in &seen_paths {
        if path_or_resolved_is_sensitive(p, search_base.as_deref())
            || path_or_resolved_is_sensitive(p, cwd_path)
        {
            return false;
        }
    }
    for canon in &verified_canons {
        let Some(cs) = canon.to_str() else {
            return false;
        };
        if is_sensitive_command_or_path(cs) || contains_high_risk_secret(cs) {
            return false;
        }
    }
    true
}

fn tool_input_has_sensitive_path(tool_input: Option<&Value>) -> bool {
    let Some(obj) = tool_input.and_then(Value::as_object) else {
        return false;
    };
    for key in ["file_path", "path", "glob", "pattern"] {
        if let Some(val) = obj.get(key).and_then(Value::as_str) {
            if key != "pattern" && is_sensitive_command_or_path(val) {
                return true;
            }
            if contains_high_risk_secret(val) {
                return true;
            }
        }
    }
    false
}

fn raw_command_sig(tool_name: &str, tool_input: Option<&Value>) -> String {
    if let Some(obj) = tool_input.and_then(Value::as_object) {
        if let Some(cmd) = obj.get("command").and_then(Value::as_str) {
            return cmd.to_string();
        }
        if let Some(fp) = obj
            .get("file_path")
            .or_else(|| obj.get("path"))
            .and_then(Value::as_str)
        {
            return format!("{tool_name}({fp})");
        }
    }
    tool_name.to_string()
}

fn build_command_sig(tool_name: &str, tool_input: Option<&Value>) -> String {
    raw_command_sig(tool_name, tool_input)
        .chars()
        .take(240)
        .collect()
}

pub fn claude_settings_path() -> PathBuf {
    if let Some(dir) = std::env::var_os("CLAUDE_CONFIG_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir).join("settings.json");
    }
    home_dir().join(".claude").join("settings.json")
}

pub fn install(dry_run: bool) -> Result<String, String> {
    install_to(&claude_settings_path(), dry_run)
}

pub fn install_to(target: &Path, dry_run: bool) -> Result<String, String> {
    install_to_with_binary(target, dry_run, None)
}

pub fn install_to_with_binary(
    target: &Path,
    dry_run: bool,
    binary_path: Option<&Path>,
) -> Result<String, String> {
    let path = resolve_target_path(target)?;
    let exe = match binary_path {
        Some(bin) => resolve_binary_path_override(bin, !dry_run)?,
        None => current_exe_str(),
    };
    let quoted_exe = shell_quote_if_needed(&exe);
    let hook_cmd = format!("{quoted_exe} hook --agent claude");
    let allow_rule = format!("Bash({quoted_exe} recall:*)");

    let ((cmd_out, allow_out), bak) = update_json_file_locked(&path, json!({}), dry_run, |root| {
        let hooks = root
            .as_object_mut()
            .ok_or("settings.json root is not an object")?
            .entry("hooks")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or("hooks is not an object")?;

        let post = hooks
            .entry("PostToolUse")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or("hooks.PostToolUse is not an array")?;

        strip_owned_hooks(post);
        post.push(json!({
            "matcher": "^(Bash|Grep|mcp__.*)$",
            "hooks": [{
                "type": "command",
                "command": hook_cmd,
                "timeout": 10
            }]
        }));

        for (event, matcher, flag) in [
            ("PreCompact", None, "pre-compact"),
            ("SessionStart", Some("compact"), "session-start"),
            ("Stop", None, "stop"),
        ] {
            let arr = hooks
                .entry(event)
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or_else(|| format!("hooks.{event} is not an array"))?;
            strip_owned_hooks(arr);
            let mut entry = json!({
                "hooks": [{
                    "type": "command",
                    "command": format!("{quoted_exe} hook --agent claude --event {flag}"),
                    "timeout": 10
                }]
            });
            if let Some(m) = matcher {
                entry["matcher"] = Value::String(m.to_string());
            }
            arr.push(entry);
        }

        let perms = root
            .as_object_mut()
            .unwrap()
            .entry("permissions")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .ok_or("permissions is not an object")?;
        let allow = perms
            .entry("allow")
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .ok_or("permissions.allow is not an array")?;
        if !allow
            .iter()
            .any(|v| v.as_str() == Some(allow_rule.as_str()))
        {
            allow.push(Value::String(allow_rule.clone()));
        }
        Ok(((hook_cmd.clone(), allow_rule.clone()), true))
    })?;

    if dry_run {
        return Ok(format!(
            "[dry-run] Would update {}\n  PostToolUse hook: {}\n  permissions.allow: {}",
            path.display(),
            cmd_out,
            allow_out
        ));
    }
    Ok(format!(
        "Installed Claude Code hook in {} (backup: {})",
        path.display(),
        bak.unwrap_or_else(|| "none".to_string())
    ))
}

pub fn uninstall(dry_run: bool) -> Result<String, String> {
    uninstall_from(&claude_settings_path(), dry_run)
}

pub fn uninstall_from(target: &Path, dry_run: bool) -> Result<String, String> {
    let path = resolve_target_path(target)?;
    if !path.exists() {
        return Ok(format!(
            "Nothing to uninstall ({} not found)",
            path.display()
        ));
    }
    let (changed, bak) = update_json_file_locked(&path, json!({}), dry_run, |root| {
        let mut changed = false;
        for event in ["PostToolUse", "PreCompact", "SessionStart", "Stop"] {
            if let Some(arr) = root
                .get_mut("hooks")
                .and_then(|h| h.get_mut(event))
                .and_then(Value::as_array_mut)
                && strip_owned_hooks(arr)
            {
                changed = true;
            }
        }
        if let Some(allow) = root
            .get_mut("permissions")
            .and_then(|p| p.get_mut("allow"))
            .and_then(Value::as_array_mut)
        {
            let before = allow.len();
            allow.retain(|v| {
                !v.as_str()
                    .is_some_and(|s| s.contains(APP_NAME) && s.contains("recall"))
            });
            if allow.len() != before {
                changed = true;
            }
        }
        Ok((changed, changed))
    })?;
    if !changed {
        return Ok(format!(
            "No owned Claude hook entries in {}",
            path.display()
        ));
    }
    if dry_run {
        return Ok(format!(
            "[dry-run] Would remove owned entries from {}",
            path.display()
        ));
    }
    Ok(format!(
        "Removed Claude Code hook from {} (backup: {})",
        path.display(),
        bak.unwrap_or_else(|| "none".to_string())
    ))
}

pub fn doctor() -> Map<String, Value> {
    doctor_for_target(&claude_settings_path())
}

pub fn doctor_for_target(path: &Path) -> Map<String, Value> {
    let mut info = Map::new();
    info.insert(
        "settings_path".into(),
        Value::String(path.display().to_string()),
    );
    info.insert("exists".into(), Value::Bool(path.exists()));
    let installed = fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| {
            v.get("hooks")?
                .get("PostToolUse")?
                .as_array()
                .map(|arr| arr.iter().any(group_is_owned))
        })
        .unwrap_or(false);
    info.insert("hook_installed".into(), Value::Bool(installed));
    info
}

fn hook_is_owned(h: &Value) -> bool {
    h.get("command")
        .and_then(Value::as_str)
        .is_some_and(|c| c.contains(APP_NAME) && c.contains("hook --agent claude"))
}

fn group_is_owned(group: &Value) -> bool {
    group
        .get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(hook_is_owned))
}

/// Remove only owned handlers from each matcher group, keeping user hooks in shared groups intact.
/// Drops a group only if its `hooks` list becomes empty after removing owned handlers.
fn strip_owned_hooks(groups: &mut Vec<Value>) -> bool {
    let mut removed_any = false;
    groups.retain_mut(|g| {
        let Some(arr) = g.get_mut("hooks").and_then(Value::as_array_mut) else {
            return true;
        };
        let before = arr.len();
        arr.retain(|h| !hook_is_owned(h));
        if arr.len() != before {
            removed_any = true;
            !arr.is_empty()
        } else {
            true
        }
    });
    removed_any
}
