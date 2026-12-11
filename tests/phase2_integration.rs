use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lossless_agent_ctx::agents::compact::derive_project_key;
use lossless_agent_ctx::agents::{antigravity, claude, codex};
use lossless_agent_ctx::config::{Config, MemoryProviderConfig};
use lossless_agent_ctx::core::memory_provider::{
    is_env_var_permitted, promote_entries, recall_chunks, run_sandboxed_command,
};
use lossless_agent_ctx::core::work_ledger::{
    NewLedgerEntry, list_entries, passive_extract_from_assistant_text, render_snapshot,
    search_entries, upsert_entry,
};
use serde_json::json;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "lossless_p2_test_{name}_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn work_ledger_cjk_trigram_and_short_fallback_and_secret_rejection() {
    let td = temp_dir("ledger_cjk");
    let state = td.join("state");

    upsert_entry(
        &state,
        &NewLedgerEntry {
            session_id: "s1",
            project: "myproj",
            kind: "decision",
            status: "done",
            title: "Rustシングルバイナリ採用",
            body: "Python起動遅延を避けるためRust+rusqlite(bundled)を採用した",
            obs_ids: vec!["00000001deadbeef".into()],
            files: vec!["Cargo.toml".into()],
            dedup_key: Some("dec:rust".into()),
        },
    )
    .unwrap();

    // Secret entry must be rejected (returns Ok(None))
    let secret_res = upsert_entry(
        &state,
        &NewLedgerEntry {
            session_id: "s1",
            project: "myproj",
            kind: "decision",
            status: "done",
            title: "Token note",
            body: "Authorization: Bearer super_secret_token_value_1234567890",
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: None,
        },
    )
    .unwrap();
    assert!(secret_res.is_none());

    // >= 3-char CJK query uses FTS5 trigram
    let hits3 = search_entries(&state, "myproj", "バイナリ", 10).unwrap();
    assert_eq!(hits3.len(), 1);
    assert_eq!(hits3[0].title, "Rustシングルバイナリ採用");

    // 2-char CJK query falls back to LIKE/contains safely
    let hits2 = search_entries(&state, "myproj", "遅延", 10).unwrap();
    assert_eq!(hits2.len(), 1);

    // Passive inline marker extraction from assistant text
    let extracted = passive_extract_from_assistant_text(
        &state,
        "myproj",
        "s1",
        "Here is my summary:\n- [work:step] Phase 2 テスト追加\n- [work:blocker] Codex /hooks 手動承認が必要 — 自動化不可\n",
    );
    assert_eq!(extracted, Ok(2));

    let snap = render_snapshot(&state, "myproj", 3000).unwrap().unwrap();
    assert!(snap.contains("<<<WORK_LEDGER_DATA"));
    assert!(snap.contains("§00000001deadbeef"));
    assert!(snap.contains("Phase 2 テスト追加"));
    assert!(snap.contains("<<<END_WORK_LEDGER_DATA>>>"));

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn memory_provider_env_sanitization_timeout_killpg_and_markdown_dir() {
    let td = temp_dir("mem_provider");

    // 1. Env allowlist blocks secrets even if explicitly listed
    assert!(!is_env_var_permitted(
        "OPENAI_API_KEY",
        &["OPENAI_API_KEY".into()]
    ));
    assert!(!is_env_var_permitted(
        "GITHUB_TOKEN",
        &["GITHUB_TOKEN".into()]
    ));
    assert!(!is_env_var_permitted("APP_SECRET", &["APP_SECRET".into()]));
    assert!(is_env_var_permitted("PATH", &[]));
    assert!(is_env_var_permitted(
        "CUSTOM_REGION",
        &["CUSTOM_REGION".into()]
    ));

    // 2. Timeout kills process group (including grandchild holding stdout) cleanly
    let t0 = std::time::Instant::now();
    let res = run_sandboxed_command(
        &["/bin/sh".into(), "-c".into(), "sleep 30 & sleep 30".into()],
        b"{}",
        Duration::from_millis(120),
        4096,
        &[],
    );
    assert!(res.is_err());
    assert!(t0.elapsed() < Duration::from_secs(2));

    // 3. Built-in markdown_dir sample provider (promote + recall)
    let kb_dir = td.join("kb");
    fs::create_dir_all(&kb_dir).unwrap();
    fs::write(
        kb_dir.join("architecture.md"),
        "# Hook Design\nClaude PostToolUse validates outputSchema strictly.\n",
    )
    .unwrap();

    let mp_cfg = MemoryProviderConfig {
        provider_type: "markdown_dir".into(),
        markdown_dir: Some(kb_dir.clone()),
        recall_limit: 5,
        ..MemoryProviderConfig::default()
    };
    let chunks = recall_chunks(&mp_cfg, "myproj", "outputSchema", &[]);
    assert_eq!(chunks.len(), 1);
    assert!(chunks[0].text.contains("outputSchema"));

    let state = td.join("state");
    upsert_entry(
        &state,
        &NewLedgerEntry {
            session_id: "s1",
            project: "myproj",
            kind: "decision",
            status: "done",
            title: "Use bundled sqlite",
            body: "Eliminates OS sqlite FTS5 differences",
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: None,
        },
    )
    .unwrap();
    let entries = list_entries(&state, "myproj", 10).unwrap();
    let promoted = promote_entries(&mp_cfg, "myproj", &entries).unwrap();
    assert_eq!(promoted.saved_paths.len(), 1);
    assert!(PathBuf::from(&promoted.saved_paths[0]).exists());

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn claude_codex_and_antigravity_compact_boundary_hooks() {
    let td = temp_dir("compact_hooks");
    let kb_dir = td.join("kb");
    fs::create_dir_all(&kb_dir).unwrap();
    fs::write(
        kb_dir.join("rules.md"),
        "# Compaction Rule\nAlways keep §obs_id handles.\n",
    )
    .unwrap();

    let cfg = Config {
        archive_dir: Some(td.join("arc")),
        state_dir: Some(td.join("state")),
        memory_provider: MemoryProviderConfig {
            provider_type: "markdown_dir".into(),
            markdown_dir: Some(kb_dir),
            recall_limit: 3,
            ..MemoryProviderConfig::default()
        },
        ..Config::default()
    };

    let project_dir = td.join("demo-repo");
    fs::create_dir_all(&project_dir).unwrap();
    let project_key = derive_project_key(Some(&project_dir.to_string_lossy()));
    upsert_entry(
        &cfg.resolved_state_dir(),
        &NewLedgerEntry {
            session_id: "s_all",
            project: &project_key,
            kind: "plan_step",
            status: "open",
            title: "Verify Compaction Rule handles",
            body: "Keep §00000001abcd1234 intact",
            obs_ids: vec!["00000001abcd1234".into()],
            files: Vec::new(),
            dedup_key: None,
        },
    )
    .unwrap();

    // 1. Claude PreCompact (auto) -> static fixed instruction only (never concatenates untrusted ledger text),
    //    SessionStart -> restores full Work Ledger + external memory safely via additionalContext.
    let pre = claude::handle_pre_compact(
        &json!({"session_id": "s_cl_auto", "trigger": "auto", "cwd": project_dir.to_string_lossy()}),
        &cfg,
    )
    .expect("PreCompact stdout");
    assert!(pre.contains("Preserve all exact ARC"));
    assert!(
        !pre.contains("Verify Compaction Rule handles"),
        "PreCompact custom instructions must not inline untrusted ledger body text"
    );
    let ss_auto = claude::handle_session_start(
        &json!({"session_id": "s_cl_auto", "cwd": project_dir.to_string_lossy()}),
        &cfg,
    );
    let ctx = ss_auto["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("Claude SessionStart additionalContext");
    assert!(ctx.contains("WORK_LEDGER_DATA"));
    assert!(ctx.contains("EXTERNAL_MEMORY_DATA"));

    // 1b. Claude PreCompact (manual) -> SessionStart skips when restore_on_manual_compact=false
    let _ = claude::handle_pre_compact(
        &json!({"session_id": "s_cl_man", "trigger": "manual", "cwd": project_dir.to_string_lossy()}),
        &cfg,
    );
    let ss_man = claude::handle_session_start(
        &json!({"session_id": "s_cl_man", "cwd": project_dir.to_string_lossy()}),
        &cfg,
    );
    assert_eq!(ss_man, json!({}));

    // 2. Codex SessionStart(compact) restores Work Ledger + external memory
    let cx_ss = codex::handle_session_start(
        &json!({"session_id": "s_cx", "cwd": project_dir.to_string_lossy()}),
        &cfg,
    );
    assert!(
        cx_ss["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap()
            .contains("WORK_LEDGER_DATA")
    );

    // 3. Antigravity PreInvocation detects CHECKPOINT exactly once per step_index (idempotent debounce)
    let logs_dir = td.join(".system_generated").join("logs");
    fs::create_dir_all(&logs_dir).unwrap();
    let transcript = logs_dir.join("transcript.jsonl");
    fs::write(
        &transcript,
        concat!(
            "{\"step_index\":10,\"type\":\"PLANNER_RESPONSE\",\"input_tokens\":100000,\"cache_read_tokens\":200000}\n",
            "{\"step_index\":11,\"source\":\"SYSTEM\",\"type\":\"CHECKPOINT\",\"content\":\"# Resuming from a compaction\"}\n"
        ),
    )
    .unwrap();
    let agy_payload = json!({
        "conversationId": "conv_agy_p2",
        "transcriptPath": transcript.to_string_lossy(),
        "artifactDirectoryPath": td.to_string_lossy(),
        "cwd": project_dir.to_string_lossy(),
        "invocationNum": 0,
        "lastUserInput": "Compaction Rule"
    });
    let first = antigravity::handle_pre_invocation(&agy_payload, &cfg);
    assert!(
        first["injectSteps"][0].get("systemMessage").is_none(),
        "restored untrusted ledger/memory data must not use systemMessage role"
    );
    let injected = first["injectSteps"][0]["userMessage"]
        .as_str()
        .expect("first PreInvocation should inject low-privilege userMessage after CHECKPOINT");
    assert!(injected.contains("WORK_LEDGER_DATA"));
    assert!(injected.contains("EXTERNAL_MEMORY_DATA"));

    // Second PreInvocation on same CHECKPOINT step_index -> {} (no duplicate injection / no cache break)
    let second = antigravity::handle_pre_invocation(&agy_payload, &cfg);
    assert_eq!(second, json!({}));

    let _ = fs::remove_dir_all(&td);
}
