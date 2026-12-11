use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::agents::compact::{build_restore_context, derive_project_key};
use crate::agents::{
    current_exe_str, resolve_binary_path_override, resolve_target_path, update_json_file_locked,
};
use crate::config::{APP_NAME, Config, home_dir};
use crate::core::archive::{
    increment_metric, record_observation, sweep_expired_archives_with_state,
};
use crate::core::citation::{
    CitationOptions, build_citation, is_already_cited, is_self_recall_command,
    normalize_session_hash, shell_quote_if_needed,
};
use crate::core::redaction::{
    contains_high_risk_secret, is_sensitive_command_or_path, is_sensitive_resolved_path,
};
use crate::core::work_ledger::{
    CommandOutcome, passive_extract_from_assistant_text, passive_extract_from_tool,
};

/// Process one Codex CLI `PostToolUse` payload (`^Bash$`).
/// Uses `{"decision": "block", "reason": "<citation>"}` to replace verbose shell output.
/// Always fail-open (`{}`) on short, sensitive, or unsupported payloads.
pub fn handle_post_tool_use(payload: &Value, cfg: &Config, recall_bin: &str) -> Value {
    let Some(obj) = payload.as_object() else {
        return json!({});
    };
    let Some(tool_name) = obj.get("tool_name").and_then(Value::as_str) else {
        return json!({});
    };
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

    let Some(content) = extract_codex_text(tool_response) else {
        return json!({});
    };

    let command_sig = obj
        .get("tool_input")
        .and_then(Value::as_object)
        .and_then(|i| i.get("command"))
        .and_then(Value::as_str)
        .unwrap_or(tool_name);

    // Recursion & pre-truncation sensitivity check on full command metadata and resolved execution dir.
    let session_cwd = obj.get("cwd").and_then(Value::as_str);
    let raw_workdir = obj
        .get("tool_input")
        .and_then(Value::as_object)
        .and_then(|i| i.get("workdir"))
        .and_then(Value::as_str);
    let effective_cwd = resolve_codex_command_cwd(obj.get("tool_input"), session_cwd);
    if is_self_recall_command(command_sig)
        || is_sensitive_command_or_path(command_sig)
        || contains_high_risk_secret(command_sig)
        || raw_workdir.is_some_and(is_sensitive_resolved_path)
        || effective_cwd
            .as_deref()
            .is_some_and(is_sensitive_resolved_path)
    {
        return json!({});
    }

    let outcome = detect_codex_outcome(tool_response);
    let project = derive_project_key(session_cwd);
    let effective_cwd_ref = effective_cwd.as_deref();

    // Fast-path: record commit/test/failure results passively without archiving short outputs.
    if content.chars().count() <= threshold {
        passive_extract_from_tool(
            &cfg.resolved_state_dir(),
            &project,
            session_id,
            tool_name,
            command_sig,
            None,
            outcome,
            effective_cwd_ref,
        );
        return json!({});
    }

    if is_already_cited(&content) || contains_high_risk_secret(&content) {
        passive_extract_from_tool(
            &cfg.resolved_state_dir(),
            &project,
            session_id,
            tool_name,
            command_sig,
            None,
            outcome,
            effective_cwd_ref,
        );
        return json!({});
    }

    let source_key = obj
        .get("tool_use_id")
        .or_else(|| obj.get("call_id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|id| format!("codex:{session_id}:{id}"));

    let archive_dir = cfg.resolved_archive_dir();
    let stored_opt = record_observation(
        &archive_dir,
        session_id,
        "codex",
        tool_name,
        command_sig,
        source_key.as_deref(),
        &content,
    )
    .ok();

    // Always record verified commit/test/failure outcomes once even if archive write fails,
    // attaching §obs_id whenever archival succeeded.
    passive_extract_from_tool(
        &cfg.resolved_state_dir(),
        &project,
        session_id,
        tool_name,
        command_sig,
        stored_opt.as_ref().map(|s| s.obs_id.as_str()),
        outcome,
        effective_cwd_ref,
    );

    let Some(stored) = stored_opt else {
        return json!({});
    };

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
        &content,
        &CitationOptions {
            session_id,
            obs_id: &stored.obs_id,
            head_chars: cfg.head_chars,
            tail_chars: cfg.tail_chars,
            recall_page_chars: cfg.recall_page_chars,
            recall_bin,
            leading_meta: None,
        },
    ) else {
        return json!({});
    };

    json!({
        "decision": "block",
        "reason": citation
    })
}

/// Handle Codex CLI `SessionStart` (`matcher: "compact"`) hook:
/// Codex `PreCompact`/`PostCompact` cannot emit `additionalContext`, so restoration
/// runs on `SessionStart(compact)` while keeping separation from Codex built-in `[memories]`.
pub fn handle_session_start(payload: &Value, cfg: &Config) -> Value {
    let Some(obj) = payload.as_object() else {
        return json!({});
    };
    let project = derive_project_key(obj.get("cwd").and_then(Value::as_str));
    let Ok(Some(ctx)) = build_restore_context(
        cfg,
        &project,
        Some(
            "[lossless-agent-ctx] Active task Work Ledger restored (distinct from cross-session Codex [memories]):",
        ),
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

/// Handle Codex CLI `Stop` hook: passively extracts `[work:...]` inline markers.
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

/// Determine command outcome strictly from structured host-provided status fields.
/// Never infers verified pass/fail from raw command output text (which command output could spoof);
/// returns `CommandOutcome::Unknown` when the host supplies only an unstructured string body.
fn detect_codex_outcome(response: &Value) -> CommandOutcome {
    let Some(map) = response.as_object() else {
        return CommandOutcome::Unknown;
    };
    if map.get("is_error").and_then(Value::as_bool) == Some(true)
        || map.get("interrupted").and_then(Value::as_bool) == Some(true)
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
    if map.get("is_error").and_then(Value::as_bool) == Some(false)
        || map.get("interrupted").and_then(Value::as_bool) == Some(false)
    {
        return CommandOutcome::Succeeded;
    }
    CommandOutcome::Unknown
}

fn extract_codex_text(response: &Value) -> Option<String> {
    if let Some(s) = response.as_str() {
        return Some(s.to_string());
    }
    if let Some(map) = response.as_object() {
        for key in ["stdout", "output"] {
            if let Some(body) = map.get(key).and_then(Value::as_str) {
                let stderr = if key == "stdout" {
                    map.get("stderr").and_then(Value::as_str).unwrap_or("")
                } else {
                    ""
                };
                if stderr.is_empty() {
                    return Some(body.to_string());
                }
                return Some(format!("{body}\n{stderr}"));
            }
        }
    }
    None
}

pub fn codex_home() -> PathBuf {
    if let Some(dir) = std::env::var_os("CODEX_HOME")
        && !dir.is_empty()
    {
        return PathBuf::from(dir);
    }
    home_dir().join(".codex")
}

pub fn codex_hooks_path() -> PathBuf {
    codex_home().join("hooks.json")
}

pub fn codex_config_path() -> PathBuf {
    codex_home().join("config.toml")
}

/// Append ONLY to the tail of `hooks.PostToolUse` so existing `[hooks.state]`
/// index-keyed SHA-256 trust hashes are never invalidated.
pub fn install(dry_run: bool) -> Result<String, String> {
    install_to(&codex_hooks_path(), dry_run)
}

pub fn install_to(target: &Path, dry_run: bool) -> Result<String, String> {
    install_to_with_binary(target, dry_run, None)
}

fn reject_codex_config_toml_target(path: &Path) -> Result<(), String> {
    if path
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("config.toml"))
    {
        return Err(format!(
            "refusing to use Codex TOML config file '{}' as JSON hooks target; target hooks.json instead",
            path.display()
        ));
    }
    Ok(())
}

pub fn install_to_with_binary(
    target: &Path,
    dry_run: bool,
    binary_path: Option<&Path>,
) -> Result<String, String> {
    let hooks_path = resolve_target_path(target)?;
    reject_codex_config_toml_target(&hooks_path)?;
    let exe = match binary_path {
        Some(bin) => resolve_binary_path_override(bin, !dry_run)?,
        None => current_exe_str(),
    };
    let quoted_exe = shell_quote_if_needed(&exe);
    let hook_cmd = format!("{quoted_exe} hook --agent codex");

    let (post_index, bak) =
        update_json_file_locked(&hooks_path, json!({"hooks": {}}), dry_run, |root| {
            let hooks_obj = root
                .as_object_mut()
                .ok_or("hooks.json root is not an object")?
                .entry("hooks")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or("hooks is not an object")?;

            let post = hooks_obj
                .entry("PostToolUse")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or("hooks.PostToolUse is not an array")?;

            let new_handler = json!({
                "type": "command",
                "command": hook_cmd,
                "timeout": 10
            });
            let post_index = upsert_codex_event_hook(post, Some("^Bash$"), new_handler);

            for (event, matcher, flag) in [
                ("SessionStart", Some("compact"), "session-start"),
                ("Stop", None, "stop"),
            ] {
                let arr = hooks_obj
                    .entry(event)
                    .or_insert_with(|| json!([]))
                    .as_array_mut()
                    .ok_or_else(|| format!("hooks.{event} is not an array"))?;
                let handler = json!({
                    "type": "command",
                    "command": format!("{quoted_exe} hook --agent codex --event {flag}"),
                    "timeout": 10
                });
                let _ = upsert_codex_event_hook(arr, matcher, handler);
            }
            Ok((post_index, true))
        })?;

    if dry_run {
        return Ok(format!(
            "[dry-run] Would append/update tail of {} (PostToolUse index {}, plus SessionStart(compact) & Stop)\n  PostToolUse(^Bash$): {}\n  Next step after real install: start `codex` and trust the new hooks in `/hooks`.",
            hooks_path.display(),
            post_index,
            hook_cmd
        ));
    }

    Ok(format!(
        "Installed Codex hook at tail of {} (backup: {}).\nIMPORTANT: Start `codex` and review/trust this hook in `/hooks` (Codex skips untrusted hooks).",
        hooks_path.display(),
        bak.unwrap_or_else(|| "none".to_string())
    ))
}

pub fn uninstall(dry_run: bool) -> Result<String, String> {
    uninstall_from(&codex_hooks_path(), dry_run)
}

pub fn uninstall_from(target: &Path, dry_run: bool) -> Result<String, String> {
    let hooks_path = resolve_target_path(target)?;
    reject_codex_config_toml_target(&hooks_path)?;
    if !hooks_path.exists() {
        return Ok(format!(
            "Nothing to uninstall ({} not found)",
            hooks_path.display()
        ));
    }
    let ((removed_any, shifted), bak) =
        update_json_file_locked(&hooks_path, json!({"hooks": {}}), dry_run, |root| {
            let mut removed_any = false;
            let mut shifted = false;
            for event in ["PostToolUse", "SessionStart", "Stop"] {
                if let Some(arr) = root
                    .get_mut("hooks")
                    .and_then(|h| h.get_mut(event))
                    .and_then(Value::as_array_mut)
                {
                    let (removed, did_shift) = remove_owned_codex_hooks(arr);
                    if removed {
                        removed_any = true;
                    }
                    if did_shift {
                        shifted = true;
                    }
                }
            }
            Ok(((removed_any, shifted), removed_any))
        })?;
    if !removed_any {
        return Ok(format!("No owned Codex hook in {}", hooks_path.display()));
    }

    let shift_warn = if shifted {
        "\nWARNING: Removing a non-tail entry shifted subsequent hook indices; re-verify remaining hooks in `/hooks`."
    } else {
        ""
    };
    if dry_run {
        return Ok(format!(
            "[dry-run] Would remove owned Codex hooks from {}{}",
            hooks_path.display(),
            shift_warn
        ));
    }
    Ok(format!(
        "Removed Codex hook from {} (backup: {}){}",
        hooks_path.display(),
        bak.unwrap_or_else(|| "none".to_string()),
        shift_warn
    ))
}

pub fn doctor() -> Map<String, Value> {
    doctor_for_target(&codex_hooks_path())
}

/// Resolve `path` following OS symlink semantics (matching `open`/`install`):
/// if `path` exists, uses `fs::canonicalize(path)`; otherwise walks up to the
/// deepest existing ancestor, canonicalizes it via `fs::canonicalize`, and
/// re-attaches the remaining non-existent components.
fn canonicalize_os_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = abs.as_path();
    while let Some(name) = cur.file_name() {
        if let Some(parent) = cur.parent()
            && !parent.as_os_str().is_empty()
        {
            if let Ok(canon_parent) = fs::canonicalize(parent) {
                let mut out = canon_parent;
                out.push(name);
                for comp in tail.iter().rev() {
                    out.push(comp);
                }
                return out;
            }
            tail.push(name.to_os_string());
            cur = parent;
        } else {
            break;
        }
    }
    abs
}

fn has_dotdot(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

fn strip_curdir(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        if !matches!(comp, std::path::Component::CurDir) {
            out.push(comp.as_os_str());
        }
    }
    out
}

/// Compute a logical absolute path for `hooks_path` ONLY when it contains no `..`
/// components (avoiding `#61166` lexical collapse across symlinks). For relative paths,
/// honors `$PWD` when it resolves to the same canonical directory as `current_dir()`,
/// otherwise falls back to `current_dir()`.
fn logical_abs_without_dotdot(hooks_path: &Path) -> Option<PathBuf> {
    if has_dotdot(hooks_path) {
        return None;
    }
    let cleaned = strip_curdir(hooks_path);
    if cleaned.is_absolute() {
        return Some(cleaned);
    }
    let cwd = std::env::current_dir().ok()?;
    let base = std::env::var_os("PWD")
        .map(PathBuf::from)
        .filter(|pwd| {
            pwd.is_absolute()
                && !has_dotdot(pwd)
                && fs::canonicalize(pwd).ok() == fs::canonicalize(&cwd).ok()
        })
        .unwrap_or(cwd);
    Some(strip_curdir(&base).join(cleaned))
}

fn sanitize_toml_parse_error(raw: &str, err: &toml::de::Error) -> String {
    if let Some(span) = err.span() {
        let mut offset = span.start.min(raw.len());
        while offset > 0 && !raw.is_char_boundary(offset) {
            offset -= 1;
        }
        let prefix = &raw[..offset];
        let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
        let col = match prefix.rfind('\n') {
            Some(pos) => prefix[pos + 1..].chars().count() + 1,
            None => prefix.chars().count() + 1,
        };
        format!("invalid TOML syntax at line {line}, column {col}")
    } else {
        "invalid TOML syntax".to_string()
    }
}

pub fn doctor_for_target(hooks_path: &Path) -> Map<String, Value> {
    let cfg_path = codex_config_path();
    // Open `hooks_path` directly so OS symlink-before-`..` semantics match `install_to`.
    let canonical_hooks_path = canonicalize_os_path(hooks_path);
    let logical_abs = logical_abs_without_dotdot(hooks_path);
    let display_hooks_path = if hooks_path.is_absolute() && !has_dotdot(hooks_path) {
        logical_abs.as_deref().unwrap_or(&canonical_hooks_path)
    } else {
        &canonical_hooks_path
    };

    let mut info = Map::new();
    info.insert(
        "hooks_path".into(),
        Value::String(display_hooks_path.display().to_string()),
    );
    info.insert(
        "config_path".into(),
        Value::String(cfg_path.display().to_string()),
    );

    let hooks_json = fs::read_to_string(hooks_path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let owned_entries = hooks_json
        .as_ref()
        .map(find_all_owned_codex_hooks)
        .unwrap_or_default();
    let post_entry = owned_entries
        .iter()
        .find(|e| e.event_key == "post_tool_use");
    info.insert("hook_installed".into(), Value::Bool(post_entry.is_some()));
    if let Some(pe) = post_entry {
        info.insert(
            "post_tool_use_index".into(),
            Value::from(pe.group_idx as u64),
        );
    }

    // Parse ~/.codex/config.toml via `toml` crate to inspect output token limit and
    // per-event `[hooks.state]` entries. Distinguish unset, valid positive integer,
    // invalid value (<= 0 or non-integer), and config read/parse errors explicitly
    // without echoing raw config file lines that might contain secrets.
    match fs::read_to_string(&cfg_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            info.insert("config_status".into(), Value::String("missing".to_string()));
            info.insert(
                "tool_output_token_limit_status".into(),
                Value::String("unset".to_string()),
            );
            info.insert(
                "tool_output_token_limit_warning".into(),
                Value::String(
                    "Not set; consider setting 50000-100000 (e.g. 80000) at top level of ~/.codex/config.toml so Codex hands full outputs to the hook"
                        .to_string(),
                ),
            );
        }
        Err(e) => {
            info.insert(
                "config_status".into(),
                Value::String("read_error".to_string()),
            );
            info.insert("config_error".into(), Value::String(e.to_string()));
            info.insert(
                "tool_output_token_limit_status".into(),
                Value::String("config_error".to_string()),
            );
            info.insert(
                "tool_output_token_limit_warning".into(),
                Value::String(format!("Failed to read {}: {e}", cfg_path.display())),
            );
        }
        Ok(raw) => match raw.parse::<toml::Table>() {
            Err(e) => {
                let sanitized = sanitize_toml_parse_error(&raw, &e);
                info.insert(
                    "config_status".into(),
                    Value::String("parse_error".to_string()),
                );
                info.insert("config_error".into(), Value::String(sanitized.clone()));
                info.insert(
                    "tool_output_token_limit_status".into(),
                    Value::String("config_error".to_string()),
                );
                info.insert(
                    "tool_output_token_limit_warning".into(),
                    Value::String(format!(
                        "Failed to parse {}: {sanitized}",
                        cfg_path.display()
                    )),
                );
            }
            Ok(parsed) => {
                info.insert("config_status".into(), Value::String("ok".to_string()));
                match parsed.get("tool_output_token_limit") {
                    None => {
                        info.insert(
                            "tool_output_token_limit_status".into(),
                            Value::String("unset".to_string()),
                        );
                        info.insert(
                            "tool_output_token_limit_warning".into(),
                            Value::String(
                                "Not set; consider setting 50000-100000 (e.g. 80000) at top level of ~/.codex/config.toml so Codex hands full outputs to the hook"
                                    .to_string(),
                            ),
                        );
                    }
                    Some(v) if v.as_integer().is_some_and(|n| n > 0) => {
                        let limit = v.as_integer().unwrap();
                        info.insert("tool_output_token_limit".into(), Value::from(limit));
                        info.insert(
                            "tool_output_token_limit_status".into(),
                            Value::String("set".to_string()),
                        );
                    }
                    Some(_) => {
                        info.insert(
                            "tool_output_token_limit_status".into(),
                            Value::String("invalid".to_string()),
                        );
                        info.insert(
                            "tool_output_token_limit_warning".into(),
                            Value::String(
                                "Invalid top-level tool_output_token_limit (must be a positive integer, e.g. 80000); replace the existing key in ~/.codex/config.toml"
                                    .to_string(),
                            ),
                        );
                    }
                }
                if !owned_entries.is_empty() {
                    let state_tbl = parsed
                        .get("hooks")
                        .and_then(|h| h.get("state"))
                        .and_then(|s| s.as_table());
                    let mut all_present = true;
                    let mut per_event = Vec::new();
                    for entry in &owned_entries {
                        let canonical_key = format!(
                            "{}:{}:{}:{}",
                            canonical_hooks_path.display(),
                            entry.event_key,
                            entry.group_idx,
                            entry.hook_idx
                        );
                        let logical_key = logical_abs.as_ref().map(|lp| {
                            format!(
                                "{}:{}:{}:{}",
                                lp.display(),
                                entry.event_key,
                                entry.group_idx,
                                entry.hook_idx
                            )
                        });
                        let hash_present = state_tbl.is_some_and(|st| {
                            st.get(&canonical_key)
                                .or_else(|| logical_key.as_deref().and_then(|k| st.get(k)))
                                .and_then(|v| v.get("trusted_hash"))
                                .and_then(|v| v.as_str())
                                .is_some()
                        });
                        if !hash_present {
                            all_present = false;
                        }
                        per_event.push(json!({
                            "event": entry.event_key,
                            "group_index": entry.group_idx,
                            "hook_index": entry.hook_idx,
                            "command": entry.command,
                            "hash_present": hash_present,
                            "trust_status": if hash_present { "unverified_opaque_hash" } else { "missing" },
                        }));
                    }
                    info.insert(
                        "hooks_state_hashes_present".into(),
                        Value::Bool(all_present),
                    );
                    info.insert(
                        "trust_verification".into(),
                        Value::String(if all_present {
                            "unverified_opaque_hash".to_string()
                        } else {
                            "missing".to_string()
                        }),
                    );
                    info.insert(
                        "trust_note".into(),
                        Value::String(
                            "Codex computes opaque trusted_hash internally; re-confirm in `/hooks` whenever the binary path or command changes."
                                .to_string(),
                        ),
                    );
                    info.insert("events".into(), Value::Array(per_event));
                }
            }
        },
    }
    info
}

struct OwnedCodexHook {
    event_key: &'static str,
    group_idx: usize,
    hook_idx: usize,
    command: String,
}

fn find_all_owned_codex_hooks(root: &Value) -> Vec<OwnedCodexHook> {
    let mut out = Vec::new();
    for (json_ev, state_ev) in [
        ("PostToolUse", "post_tool_use"),
        ("SessionStart", "session_start"),
        ("Stop", "stop"),
    ] {
        let Some(groups) = root
            .get("hooks")
            .and_then(|h| h.get(json_ev))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for (gidx, group) in groups.iter().enumerate() {
            let Some(handlers) = group.get("hooks").and_then(Value::as_array) else {
                continue;
            };
            for (hidx, h) in handlers.iter().enumerate() {
                if hook_is_owned(h)
                    && let Some(cmd) = h.get("command").and_then(Value::as_str)
                {
                    out.push(OwnedCodexHook {
                        event_key: state_ev,
                        group_idx: gidx,
                        hook_idx: hidx,
                        command: cmd.to_string(),
                    });
                }
            }
        }
    }
    out
}

fn hook_is_owned(h: &Value) -> bool {
    h.get("command")
        .and_then(Value::as_str)
        .is_some_and(|c| c.contains(APP_NAME) && c.contains("hook --agent codex"))
}

/// Update an existing owned handler in-place (preserving co-located user hooks in the same group),
/// or append a new group to the tail so prior `[hooks.state]` indices never shift.
fn upsert_codex_event_hook(
    groups: &mut Vec<Value>,
    matcher: Option<&str>,
    new_handler: Value,
) -> usize {
    for (gidx, group) in groups.iter_mut().enumerate() {
        if let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut)
            && let Some(hidx) = handlers.iter().position(hook_is_owned)
        {
            handlers[hidx] = new_handler;
            return gidx;
        }
    }
    let mut entry = json!({ "hooks": [new_handler] });
    if let Some(m) = matcher {
        entry["matcher"] = Value::String(m.to_string());
    }
    groups.push(entry);
    groups.len() - 1
}

/// Remove only owned handlers while preserving co-located user hooks; returns `(removed, shifted)`.
fn remove_owned_codex_hooks(groups: &mut Vec<Value>) -> (bool, bool) {
    let mut removed = false;
    let mut shifted = false;
    let mut gidx = 0usize;
    while gidx < groups.len() {
        let mut drop_group = false;
        if let Some(handlers) = groups[gidx].get_mut("hooks").and_then(Value::as_array_mut) {
            let mut hidx = 0usize;
            while hidx < handlers.len() {
                if hook_is_owned(&handlers[hidx]) {
                    if hidx + 1 < handlers.len() {
                        shifted = true;
                    }
                    handlers.remove(hidx);
                    removed = true;
                } else {
                    hidx += 1;
                }
            }
            if handlers.is_empty() && removed {
                drop_group = true;
            }
        }
        if drop_group {
            if gidx + 1 < groups.len() {
                shifted = true;
            }
            groups.remove(gidx);
        } else {
            gidx += 1;
        }
    }
    (removed, shifted)
}

/// Resolve the effective command execution directory for Codex `Bash` tool calls:
/// prefers `tool_input.workdir` (resolving relative paths against the session `cwd`)
/// and falls back to the session `cwd` when `workdir` is absent or empty.
fn resolve_codex_command_cwd(
    tool_input: Option<&Value>,
    session_cwd: Option<&str>,
) -> Option<String> {
    let workdir = tool_input
        .and_then(Value::as_object)
        .and_then(|i| i.get("workdir"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    match workdir {
        Some(wd) => {
            let p = Path::new(wd);
            if p.is_absolute() {
                Some(wd.to_string())
            } else if let Some(base) = session_cwd.filter(|s| !s.is_empty()) {
                Some(Path::new(base).join(p).to_string_lossy().into_owned())
            } else {
                Some(wd.to_string())
            }
        }
        None => session_cwd.filter(|s| !s.is_empty()).map(str::to_string),
    }
}
