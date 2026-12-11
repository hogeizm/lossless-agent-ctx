use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};

const STOP_TRANSCRIPT_TIME_BUDGET: Duration = Duration::from_millis(1_500);
const PREINV_TRANSCRIPT_TIME_BUDGET: Duration = Duration::from_millis(500);

use crate::agents::compact::{
    AntigravityPreInvState, agy_preinv_state_path, agy_stop_state_path, build_restore_context,
    derive_project_key, load_agy_preinv_state, load_agy_stop_state, save_agy_preinv_state,
    save_agy_stop_state,
};
use crate::agents::{
    current_exe_str, resolve_binary_path_override, resolve_target_path, update_json_file_locked,
};
use crate::config::{
    APP_NAME, Config, MAX_STEP_OUTPUT_BYTES, MAX_TRANSCRIPT_INCREMENT_BYTES,
    MAX_TRANSCRIPT_LINE_BYTES, home_dir, open_nested_regular_nofollow,
};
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

fn antigravity_cwd(obj: &Map<String, Value>) -> Option<&str> {
    obj.get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            obj.get("workspacePaths")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
        })
}

/// Process one Antigravity `PostToolUse` payload (camelCase protojson).
/// Reads `.system_generated/steps/<stepIdx>/output.txt` safely (O_NOFOLLOW, regular file,
/// 16 MiB cap, valid UTF-8, no NUL bytes) and returns `{"overwriteResult": "<citation>"}`.
/// Always fail-open (`{}`) and never leaves the conversation directory.
pub fn handle_post_tool_use(payload: &Value, cfg: &Config, recall_bin: &str) -> Value {
    let Some(obj) = payload.as_object() else {
        return json!({});
    };
    let Some(tool_call) = obj.get("toolCall").and_then(Value::as_object) else {
        return json!({});
    };
    let Some(tool_name) = tool_call.get("name").and_then(Value::as_str) else {
        return json!({});
    };
    // Fast-path #1: check tool threshold before any filesystem or regex work.
    let Some(threshold) = cfg.threshold_for_tool(tool_name) else {
        return json!({});
    };
    // If tool returned a top-level error field, step output.txt may not exist.
    let Some(session_id) = obj.get("conversationId").and_then(Value::as_str) else {
        return json!({});
    };
    if session_id.is_empty() {
        return json!({});
    }
    // Strict non-negative integer stepIdx (prevents path traversal).
    let Some(step_idx) = obj.get("stepIdx").and_then(Value::as_u64) else {
        return json!({});
    };

    let command_sig = tool_call
        .get("args")
        .and_then(Value::as_object)
        .and_then(|a| a.get("CommandLine").or_else(|| a.get("Path")))
        .and_then(Value::as_str)
        .unwrap_or(tool_name);

    // Recursion & pre-truncation sensitivity check on full command metadata before touching output.txt.
    if is_self_recall_command(command_sig)
        || is_sensitive_command_or_path(command_sig)
        || contains_high_risk_secret(command_sig)
    {
        return json!({});
    }

    // For `read_file`, verify both the input path and its canonicalized target (resolving all
    // symlinks) before archiving; if the target cannot be verified on disk, skip archiving.
    if tool_name == "read_file" {
        let Some(raw_path) = tool_call
            .get("args")
            .and_then(Value::as_object)
            .and_then(|a| a.get("Path"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            return json!({});
        };
        let p = Path::new(raw_path);
        let resolved = if p.is_absolute() {
            p.to_path_buf()
        } else if let Some(base) = obj
            .get("cwd")
            .and_then(Value::as_str)
            .or_else(|| {
                obj.get("workspacePaths")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .and_then(Value::as_str)
            })
            .filter(|s| !s.is_empty())
        {
            Path::new(base).join(p)
        } else {
            return json!({});
        };
        let Ok(canon) = fs::canonicalize(&resolved) else {
            return json!({});
        };
        if !fs::metadata(&canon).map(|m| m.is_file()).unwrap_or(false) {
            return json!({});
        }
        let Some(canon_str) = canon.to_str() else {
            return json!({});
        };
        if is_sensitive_command_or_path(canon_str) || contains_high_risk_secret(canon_str) {
            return json!({});
        }
    }

    let session_cwd = antigravity_cwd(obj);
    let raw_arg_cwd = tool_call
        .get("args")
        .and_then(Value::as_object)
        .and_then(|a| a.get("Cwd").or_else(|| a.get("cwd")))
        .and_then(Value::as_str);
    let effective_cwd = resolve_antigravity_command_cwd(tool_call, session_cwd);
    if raw_arg_cwd.is_some_and(is_sensitive_resolved_path)
        || effective_cwd
            .as_deref()
            .is_some_and(is_sensitive_resolved_path)
    {
        return json!({});
    }
    let project = derive_project_key(session_cwd);
    let effective_cwd_ref = effective_cwd.as_deref();
    let top_error_failed = obj
        .get("error")
        .and_then(Value::as_str)
        .is_some_and(|e| !e.is_empty());

    // Open `.system_generated/steps/<stepIdx>/output.txt` strictly within the host's
    // conversation root with O_NOFOLLOW on EVERY directory component and the target file.
    let Some(mut file) = open_step_output_confined(
        obj.get("transcriptPath").and_then(Value::as_str),
        obj.get("artifactDirectoryPath").and_then(Value::as_str),
        step_idx,
    ) else {
        increment_metric(&cfg.resolved_state_dir(), "antigravity_missing_output_txt");
        let missing_outcome = if top_error_failed {
            CommandOutcome::Failed
        } else {
            CommandOutcome::Unknown
        };
        passive_extract_from_tool(
            &cfg.resolved_state_dir(),
            &project,
            session_id,
            tool_name,
            command_sig,
            None,
            missing_outcome,
            effective_cwd_ref,
        );
        return json!({});
    };
    let mut raw_bytes = Vec::new();
    if file.read_to_end(&mut raw_bytes).is_err() {
        return json!({});
    }
    // Binary / non-UTF-8 guard: fail open without archiving binary streams.
    if raw_bytes.contains(&0) {
        return json!({});
    }
    let Ok(raw_text) = String::from_utf8(raw_bytes) else {
        return json!({});
    };

    // Preserve Antigravity run_command wrapper header (exit code / duration) if present.
    let (header_opt, body) = split_antigravity_wrapper_header(&raw_text);
    let outcome = detect_antigravity_outcome(top_error_failed, header_opt.as_deref());

    // Fast-path #2: below char threshold -> record commit/test/failure results passively without archiving.
    if raw_text.chars().count() <= threshold || body.chars().count() <= threshold {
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
    if is_already_cited(&raw_text) || contains_high_risk_secret(&raw_text) {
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

    let source_key = tool_call
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|id| format!("antigravity:{session_id}:{id}"));

    let archive_dir = cfg.resolved_archive_dir();
    let stored_opt = record_observation(
        &archive_dir,
        session_id,
        "antigravity",
        tool_name,
        command_sig,
        source_key.as_deref(),
        body,
    )
    .ok();

    // Always record verified commit/test/failure outcomes once even if archive write fails.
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
        body,
        &CitationOptions {
            session_id,
            obs_id: &stored.obs_id,
            head_chars: cfg.head_chars,
            tail_chars: cfg.tail_chars,
            recall_page_chars: cfg.recall_page_chars,
            recall_bin,
            leading_meta: header_opt.as_deref(),
        },
    ) else {
        return json!({});
    };

    json!({
        "overwriteResult": citation
    })
}

/// Handle Antigravity `PreInvocation` hook:
/// Detects new `type == "CHECKPOINT", source == "SYSTEM"` entries in `transcript.jsonl`
/// and injects the restored Work Ledger + optional MemoryProvider context EXACTLY ONCE
/// per checkpoint `step_index` (never injects mid-turn so Prompt Cache stays intact).
pub fn handle_pre_invocation(payload: &Value, cfg: &Config) -> Value {
    let Some(obj) = payload.as_object() else {
        return json!({});
    };
    let Some(session_id) = obj.get("conversationId").and_then(Value::as_str) else {
        return json!({});
    };
    let Some(tp) = obj.get("transcriptPath").and_then(Value::as_str) else {
        return json!({});
    };

    let state_file = agy_preinv_state_path(
        &cfg.resolved_state_dir(),
        obj.get("artifactDirectoryPath").and_then(Value::as_str),
        session_id,
    );
    let mut st = load_agy_preinv_state(&state_file);

    // Open transcript strictly within the host-pinned conversation root (no symlink escape, no FIFO block)
    // and incrementally stream only newly appended lines.
    let state_dirty = if let Some(file) = open_transcript_confined(
        Some(tp),
        obj.get("artifactDirectoryPath").and_then(Value::as_str),
    ) {
        inspect_antigravity_transcript_incremental(file, &mut st)
    } else {
        false
    };
    let latest_ckpt = st.preinv_latest_ckpt;
    let latest_tokens = st.preinv_latest_tokens;

    let cwd = antigravity_cwd(obj);
    let project = derive_project_key(cwd);

    let inv_num = obj
        .get("invocationNum")
        .and_then(Value::as_u64)
        .unwrap_or(1);

    // Priority 1: New compaction CHECKPOINT detected -> defer until next turn start (`invocationNum == 0`)
    // so we NEVER inject mid-turn or invalidate the Prompt Cache prefix, and restore ONCE per step_index
    // as a low-privilege `userMessage` step (never `systemMessage`).
    // Only mark `last_restored_checkpoint_step` after `build_restore_context` succeeds (Ok(Some) or Ok(None)),
    // preserving transcript cursor progress so transient SQLite errors retry cleanly on the next turn.
    if inv_num == 0
        && let Some(ckpt_step) = latest_ckpt
        && st.last_restored_checkpoint_step != Some(ckpt_step)
    {
        match build_restore_context(
            cfg,
            &project,
            Some(
                "[lossless-agent-ctx] Compaction CHECKPOINT detected; restored active Work Ledger:",
            ),
        ) {
            Ok(Some(ctx)) => {
                st.last_restored_checkpoint_step = Some(ckpt_step);
                save_agy_preinv_state(&state_file, &st);
                return json!({
                    "injectSteps": [{
                        "userMessage": ctx
                    }]
                });
            }
            Ok(None) => {
                st.last_restored_checkpoint_step = Some(ckpt_step);
                save_agy_preinv_state(&state_file, &st);
                return json!({});
            }
            Err(_) => {
                increment_metric(&cfg.resolved_state_dir(), "ledger_read_errors");
                if state_dirty {
                    save_agy_preinv_state(&state_file, &st);
                }
                return json!({});
            }
        }
    }

    // Priority 2: One-shot milestone reminder on turn start (`invocationNum == 0`) when context is high.
    let threshold = cfg.compact.antigravity_milestone_tokens;
    let cur_epoch = latest_ckpt.unwrap_or(0);
    if inv_num == 0
        && threshold > 0
        && latest_tokens >= threshold
        && st.last_milestone_checkpoint_step != Some(cur_epoch)
    {
        st.last_milestone_checkpoint_step = Some(cur_epoch);
        save_agy_preinv_state(&state_file, &st);
        let quoted_proj = shell_quote_if_needed(&project);
        let quoted_sid = shell_quote_if_needed(session_id);
        return json!({
            "injectSteps": [{
                "systemMessage": {
                    "systemMessage": format!(
                        "[lossless-agent-ctx] Context usage is ~{}k tokens (threshold {}k). At a clean boundary, record key decisions/next steps once via `lossless-agent-ctx work-mem checkpoint --project {quoted_proj} --session-id {quoted_sid}` (or inline `[work:decision]` markers).",
                        latest_tokens / 1000,
                        threshold / 1000,
                    )
                }
            }]
        });
    }

    if state_dirty {
        save_agy_preinv_state(&state_file, &st);
    }
    json!({})
}

/// Handle Antigravity `Stop` / `PostInvocation` hook: incrementally streams newly appended
/// `PLANNER_RESPONSE` rows in `transcript.jsonl` (strictly confined inside the conversation root)
/// and passively extracts `[work:...]` markers using its own isolated state file.
/// Stops advancing the cursor immediately if SQLite persistence fails so the failed row is retried.
pub fn handle_stop(payload: &Value, cfg: &Config) -> Value {
    let Some(obj) = payload.as_object() else {
        return json!({});
    };
    let Some(session_id) = obj.get("conversationId").and_then(Value::as_str) else {
        return json!({});
    };
    let Some(tp) = obj.get("transcriptPath").and_then(Value::as_str) else {
        return json!({});
    };
    let state_file = agy_stop_state_path(
        &cfg.resolved_state_dir(),
        obj.get("artifactDirectoryPath").and_then(Value::as_str),
        session_id,
    );
    let mut st = load_agy_stop_state(&state_file);
    let cwd = antigravity_cwd(obj);
    let project = derive_project_key(cwd);

    let Some(mut file) = open_transcript_confined(
        Some(tp),
        obj.get("artifactDirectoryPath").and_then(Value::as_str),
    ) else {
        return json!({});
    };
    let Ok(meta) = file.metadata() else {
        return json!({});
    };
    let ino = meta.ino();
    let len = meta.len();
    let mut offset = if st.stop_transcript_ino == Some(ino) && len >= st.stop_transcript_offset {
        st.stop_transcript_offset
    } else {
        st.last_extracted_step = None;
        st.stop_skipping_oversized_line = false;
        0
    };
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return json!({});
    }

    let mut reader = BufReader::new(file);
    let mut line_buf = Vec::new();
    let deadline = Instant::now() + STOP_TRANSCRIPT_TIME_BUDGET;
    let mut max_seen = st.last_extracted_step;
    let mut changed = st.stop_transcript_ino != Some(ino);

    // Drain to EOF within the time budget (retaining <= MAX_TRANSCRIPT_LINE_BYTES per line)
    // so a final Stop hook still reaches trailing PLANNER_RESPONSE markers even after >2 MiB
    // of intervening tool outputs.
    while Instant::now() < deadline {
        line_buf.clear();
        let Ok(lr) = read_bounded_line(
            &mut reader,
            &mut line_buf,
            if st.stop_skipping_oversized_line {
                0
            } else {
                MAX_TRANSCRIPT_LINE_BYTES
            },
            MAX_TRANSCRIPT_INCREMENT_BYTES,
        ) else {
            break;
        };
        if lr.bytes_consumed == 0 {
            break;
        }

        // If we are skipping the tail of an oversized line, always advance the offset up to the
        // budget/newline and clear the skip flag once the newline is reached.
        if st.stop_skipping_oversized_line || lr.truncated {
            offset += lr.bytes_consumed as u64;
            st.stop_skipping_oversized_line = !lr.found_nl;
            changed = true;
            continue;
        }

        let parsed = std::str::from_utf8(&line_buf)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(s).ok());
        // An incomplete trailing line without `\n` (not valid JSON yet) waits for the next append.
        if !lr.found_nl && parsed.is_none() {
            break;
        }
        let next_offset = offset + lr.bytes_consumed as u64;
        if let Some(v) = parsed
            && let Some(si) = v.get("step_index").and_then(Value::as_u64)
        {
            let already_processed = st.last_extracted_step.is_some_and(|prev| si <= prev);
            if !already_processed
                && v.get("type").and_then(Value::as_str) == Some("PLANNER_RESPONSE")
                && let Some(content) = v.get("content").and_then(Value::as_str)
            {
                // Propagate ledger write error: record metric and do NOT advance cursor past failed row.
                let state_dir = cfg.resolved_state_dir();
                if passive_extract_from_assistant_text(&state_dir, &project, session_id, content)
                    .is_err()
                {
                    increment_metric(&state_dir, "ledger_write_errors");
                    break;
                }
            }
            if max_seen.is_none_or(|m| si > m) {
                max_seen = Some(si);
            }
        }
        offset = next_offset;
        changed = true;
    }

    if changed || st.stop_transcript_offset != offset || st.last_extracted_step != max_seen {
        st.stop_transcript_ino = Some(ino);
        st.stop_transcript_offset = offset;
        st.last_extracted_step = max_seen;
        save_agy_stop_state(&state_file, &st);
    }
    json!({})
}

struct LineRead {
    bytes_consumed: usize,
    found_nl: bool,
    truncated: bool,
}

/// Read up to one `\n`-terminated line while strictly respecting both `max_line_bytes` (retained
/// in memory) and `max_consume_bytes` (per-invocation I/O budget). Reports `found_nl` and
/// `truncated` independently of `out` contents so oversized lines never stall the cursor.
fn read_bounded_line(
    reader: &mut BufReader<File>,
    out: &mut Vec<u8>,
    max_line_bytes: usize,
    max_consume_bytes: usize,
) -> std::io::Result<LineRead> {
    let mut total = 0usize;
    let mut truncated = false;
    while total < max_consume_bytes {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok(LineRead {
                bytes_consumed: total,
                found_nl: false,
                truncated,
            });
        }
        let budget_left = max_consume_bytes - total;
        let window = &buf[..buf.len().min(budget_left)];
        let (consume, found_nl) = match window.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (window.len(), false),
        };
        if out.len() < max_line_bytes {
            let room = max_line_bytes - out.len();
            let take = consume.min(room);
            out.extend_from_slice(&window[..take]);
            if take < consume {
                truncated = true;
            }
        } else if consume > 0 {
            truncated = true;
        }
        reader.consume(consume);
        total += consume;
        if found_nl {
            return Ok(LineRead {
                bytes_consumed: total,
                found_nl: true,
                truncated,
            });
        }
    }
    Ok(LineRead {
        bytes_consumed: total,
        found_nl: false,
        truncated: truncated || total >= max_line_bytes,
    })
}

fn inspect_antigravity_transcript_incremental(
    mut file: File,
    st: &mut AntigravityPreInvState,
) -> bool {
    let Ok(meta) = file.metadata() else {
        return false;
    };
    let ino = meta.ino();
    let len = meta.len();
    let reset = st.preinv_transcript_ino != Some(ino) || len < st.preinv_transcript_offset;
    let mut offset = if reset {
        st.preinv_latest_ckpt = None;
        st.preinv_latest_tokens = 0;
        st.preinv_skipping_oversized_line = false;
        0
    } else {
        st.preinv_transcript_offset
    };
    if len == offset && !reset {
        return false;
    }
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return false;
    }

    let mut reader = BufReader::new(file);
    let mut line_buf = Vec::new();
    let deadline = Instant::now() + PREINV_TRANSCRIPT_TIME_BUDGET;
    let mut changed = reset;
    while Instant::now() < deadline {
        line_buf.clear();
        let Ok(lr) = read_bounded_line(
            &mut reader,
            &mut line_buf,
            if st.preinv_skipping_oversized_line {
                0
            } else {
                MAX_TRANSCRIPT_LINE_BYTES
            },
            MAX_TRANSCRIPT_INCREMENT_BYTES,
        ) else {
            break;
        };
        if lr.bytes_consumed == 0 {
            break;
        }

        if st.preinv_skipping_oversized_line || lr.truncated {
            offset += lr.bytes_consumed as u64;
            st.preinv_skipping_oversized_line = !lr.found_nl;
            changed = true;
            continue;
        }

        let parsed = std::str::from_utf8(&line_buf)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(s).ok());
        if !lr.found_nl && parsed.is_none() {
            break;
        }
        if let Some(v) = parsed {
            let t = v.get("type").and_then(Value::as_str);
            if t == Some("CHECKPOINT") && v.get("source").and_then(Value::as_str) == Some("SYSTEM")
            {
                if let Some(si) = v.get("step_index").and_then(Value::as_u64) {
                    st.preinv_latest_ckpt = Some(si);
                }
            } else if t == Some("PLANNER_RESPONSE") {
                let inp = v.get("input_tokens").and_then(Value::as_u64).unwrap_or(0);
                let cache = v
                    .get("cache_read_tokens")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if inp + cache > 0 {
                    st.preinv_latest_tokens = inp + cache;
                }
            }
        }
        offset += lr.bytes_consumed as u64;
        changed = true;
    }
    st.preinv_transcript_ino = Some(ino);
    st.preinv_transcript_offset = offset;
    changed
}

/// Strictly open `<conv_root>/.system_generated/logs/(transcript.jsonl|transcript_full.jsonl)`
/// using component-wise `O_NOFOLLOW | O_NONBLOCK` inside the verified conversation root.
/// Does not impose a total file-size cap so long-running sessions (>64 MiB) still process appended lines;
/// per-call and per-line byte caps bound memory and latency instead.
pub fn open_transcript_confined(
    transcript_path: Option<&str>,
    artifact_dir: Option<&str>,
) -> Option<File> {
    let tp = transcript_path?;
    let fname = Path::new(tp).file_name().and_then(|s| s.to_str())?;
    if !matches!(fname, "transcript.jsonl" | "transcript_full.jsonl") {
        return None;
    }
    let conv_root = resolve_conversation_root(Some(tp), artifact_dir)?;
    open_nested_regular_nofollow(&conv_root, &[".system_generated", "logs"], fname, None).ok()
}

/// Derive the conversation root directory from `transcriptPath` and/or `artifactDirectoryPath`.
/// When both are supplied, verifies they resolve to the same conversation root so a mismatched
/// path cannot escape the active conversation directory.
fn resolve_conversation_root(
    transcript_path: Option<&str>,
    artifact_dir: Option<&str>,
) -> Option<PathBuf> {
    let tp_root = transcript_path.and_then(|tp| {
        let p = Path::new(tp);
        if !p.is_absolute() {
            return None;
        }
        let fname = p.file_name().and_then(|s| s.to_str());
        let parent_name = p
            .parent()
            .and_then(Path::file_name)
            .and_then(|s| s.to_str());
        let sys_gen = p.parent().and_then(Path::parent)?;
        let sys_gen_name = sys_gen.file_name().and_then(|s| s.to_str());
        if matches!(fname, Some("transcript.jsonl" | "transcript_full.jsonl"))
            && parent_name == Some("logs")
            && sys_gen_name == Some(".system_generated")
        {
            sys_gen.parent().map(Path::to_path_buf)
        } else {
            None
        }
    });

    let ad_root = artifact_dir.and_then(|ad| {
        let p = Path::new(ad);
        if p.is_absolute() {
            Some(p.to_path_buf())
        } else {
            None
        }
    });

    match (tp_root, ad_root) {
        (Some(tr), Some(ar)) => {
            let ctr = fs::canonicalize(&tr).ok()?;
            let car = fs::canonicalize(&ar).ok()?;
            if ctr == car { Some(car) } else { None }
        }
        (Some(tr), None) => fs::canonicalize(&tr).ok(),
        (None, Some(ar)) => fs::canonicalize(&ar).ok(),
        (None, None) => None,
    }
}

/// Strictly open `<conv_root>/.system_generated/steps/<stepIdx>/output.txt` using `openat`
/// with `O_NOFOLLOW` on every path component so no intermediate or leaf symlink can escape
/// the host-pinned conversation root.
pub fn open_step_output_confined(
    transcript_path: Option<&str>,
    artifact_dir: Option<&str>,
    step_idx: u64,
) -> Option<File> {
    let conv_root = resolve_conversation_root(transcript_path, artifact_dir)?;
    let step_str = step_idx.to_string();
    open_nested_regular_nofollow(
        &conv_root,
        &[".system_generated", "steps", &step_str],
        "output.txt",
        Some(MAX_STEP_OUTPUT_BYTES),
    )
    .ok()
}

/// Resolve the expected `.system_generated/steps/<stepIdx>/output.txt` path inside the verified
/// conversation root (retained for diagnostics and tests; actual reads use `open_step_output_confined`).
pub fn resolve_step_output_path(
    transcript_path: Option<&str>,
    artifact_dir: Option<&str>,
    step_idx: u64,
) -> Option<PathBuf> {
    let conv_root = resolve_conversation_root(transcript_path, artifact_dir)?;
    // Verify via strict component-wise O_NOFOLLOW open before returning the path.
    let _ = open_step_output_confined(transcript_path, artifact_dir, step_idx)?;
    Some(
        conv_root
            .join(".system_generated")
            .join("steps")
            .join(step_idx.to_string())
            .join("output.txt"),
    )
}

/// UTF-8 safe inspection of Antigravity host-generated wrapper headers ONLY (`Command exited with code N`
/// or `Command exited with code N.` above `Command output:`). Never trusts raw command stdout without a
/// verified wrapper header; returns `CommandOutcome::Unknown` when neither `error` nor a wrapper header exists.
fn detect_antigravity_outcome(top_error_failed: bool, header_opt: Option<&str>) -> CommandOutcome {
    if top_error_failed {
        return CommandOutcome::Failed;
    }
    let Some(header) = header_opt else {
        return CommandOutcome::Unknown;
    };
    for line in header.lines().take(5) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Command exited with code")
            && let Some(tok) = rest.split_whitespace().next()
            && let Ok(code) = tok
                .trim_end_matches(|c: char| !c.is_ascii_digit())
                .parse::<i64>()
        {
            return if code == 0 {
                CommandOutcome::Succeeded
            } else {
                CommandOutcome::Failed
            };
        }
    }
    CommandOutcome::Unknown
}

/// Preserve leading Antigravity `run_command` metadata lines (`Command exited with code N`,
/// `Duration:`, `Command output:`) so exit status is never lost when body is archived.
fn split_antigravity_wrapper_header(raw: &str) -> (Option<String>, &str) {
    let normalized = raw;
    if let Some(idx) = normalized.find("\nCommand output:\n") {
        let split_at = idx + "\nCommand output:\n".len();
        let header = normalized[..split_at].replace('\r', "");
        return (Some(header), &normalized[split_at..]);
    }
    if let Some(idx) = normalized.find("\r\nCommand output:\r\n") {
        let split_at = idx + "\r\nCommand output:\r\n".len();
        let header = normalized[..split_at].replace('\r', "");
        return (Some(header), &normalized[split_at..]);
    }
    (None, raw)
}

pub fn antigravity_hooks_path() -> PathBuf {
    home_dir().join(".gemini").join("config").join("hooks.json")
}

pub fn install(dry_run: bool) -> Result<String, String> {
    install_to(&antigravity_hooks_path(), dry_run)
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
    let hook_post = format!("{quoted_exe} hook --agent antigravity --event post-tool-use");
    let hook_preinv = format!("{quoted_exe} hook --agent antigravity --event pre-invocation");
    let hook_stop = format!("{quoted_exe} hook --agent antigravity --event stop");

    let (_, bak) = update_json_file_locked(&path, json!({}), dry_run, |root| {
        let map = root
            .as_object_mut()
            .ok_or("Antigravity hooks.json root is not an object")?;
        map.insert(
            APP_NAME.to_string(),
            json!({
                "PostToolUse": [{
                    "matcher": "run_command",
                    "hooks": [{
                        "type": "command",
                        "command": hook_post,
                        "timeout": 10
                    }]
                }],
                "PreInvocation": [{
                    "type": "command",
                    "command": hook_preinv,
                    "timeout": 10
                }],
                "Stop": [{
                    "type": "command",
                    "command": hook_stop,
                    "timeout": 10
                }]
            }),
        );
        Ok(((), true))
    })?;

    if dry_run {
        return Ok(format!(
            "[dry-run] Would register '{}' in {}\n  PostToolUse(run_command): {}\n  PreInvocation: {}\n  Stop: {}",
            APP_NAME,
            path.display(),
            hook_post,
            hook_preinv,
            hook_stop
        ));
    }
    Ok(format!(
        "Installed Antigravity hook in {} (backup: {})",
        path.display(),
        bak.unwrap_or_else(|| "none".to_string())
    ))
}

pub fn uninstall(dry_run: bool) -> Result<String, String> {
    uninstall_from(&antigravity_hooks_path(), dry_run)
}

pub fn uninstall_from(target: &Path, dry_run: bool) -> Result<String, String> {
    let path = resolve_target_path(target)?;
    if !path.exists() {
        return Ok(format!(
            "Nothing to uninstall ({} not found)",
            path.display()
        ));
    }
    let (removed, bak) = update_json_file_locked(&path, json!({}), dry_run, |root| {
        let Some(map) = root.as_object_mut() else {
            return Ok((false, false));
        };
        if !map.contains_key(APP_NAME) {
            return Ok((false, false));
        }
        map.remove(APP_NAME);
        Ok((true, true))
    })?;
    if !removed {
        return Ok(format!("No '{}' hook in {}", APP_NAME, path.display()));
    }
    if dry_run {
        return Ok(format!(
            "[dry-run] Would remove '{}' from {}",
            APP_NAME,
            path.display()
        ));
    }
    Ok(format!(
        "Removed Antigravity hook from {} (backup: {})",
        path.display(),
        bak.unwrap_or_else(|| "none".to_string())
    ))
}

pub fn doctor(cfg: &Config) -> Map<String, Value> {
    doctor_for_target(cfg, &antigravity_hooks_path())
}

pub fn doctor_for_target(cfg: &Config, path: &Path) -> Map<String, Value> {
    let mut info = Map::new();
    info.insert(
        "hooks_path".into(),
        Value::String(path.display().to_string()),
    );
    let installed = fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.as_object().map(|m| m.contains_key(APP_NAME)))
        .unwrap_or(false);
    info.insert("hook_installed".into(), Value::Bool(installed));

    let metrics_path = cfg.resolved_state_dir().join("metrics.json");
    if let Ok(raw) = fs::read_to_string(&metrics_path)
        && let Ok(v) = serde_json::from_str::<Value>(&raw)
        && let Some(cnt) = v
            .get("antigravity_missing_output_txt")
            .and_then(Value::as_u64)
    {
        info.insert("missing_output_txt_count".into(), Value::from(cnt));
    }
    info
}

/// Resolve the effective per-command execution directory for Antigravity `run_command` tool calls:
/// prefers `toolCall.args.Cwd` (or lowercase `cwd`), resolving relative paths against the hook's
/// session `cwd` / `workspacePaths[0]`, and falls back to the hook-level directory when absent.
fn resolve_antigravity_command_cwd(
    tool_call: &Map<String, Value>,
    session_cwd: Option<&str>,
) -> Option<String> {
    let arg_cwd = tool_call
        .get("args")
        .and_then(Value::as_object)
        .and_then(|a| a.get("Cwd").or_else(|| a.get("cwd")))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    match arg_cwd {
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
