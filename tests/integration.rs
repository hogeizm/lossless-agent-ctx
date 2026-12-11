use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use lossless_agent_ctx::agents::{antigravity, claude, codex};
use lossless_agent_ctx::config::Config;
use lossless_agent_ctx::core::archive::{
    GrepOptions, LinesOptions, recall_grep, recall_lines, record_observation,
    sweep_expired_archives,
};
use lossless_agent_ctx::core::citation::normalize_session_hash;
use serde_json::json;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "lossless_agent_ctx_test_{name}_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn test_config(base: &Path) -> Config {
    let mut cfg = Config {
        archive_dir: Some(base.join("arc")),
        state_dir: Some(base.join("state")),
        head_chars: 150,
        tail_chars: 150,
        ..Config::default()
    };
    cfg.thresholds.bash = 500;
    cfg.thresholds.grep = 500;
    cfg.thresholds.run_command = 500;
    cfg.thresholds.mcp = 500;
    cfg
}

fn big_log(marker: &str) -> String {
    (1..=120)
        .map(|i| {
            if i == 60 {
                format!("line {i:03}: FAILED assertion {marker} expected=42 actual=0")
            } else {
                format!("line {i:03}: verbose test diagnostic output line 0123456789abcdef")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn extract_obs_id(citation: &str) -> String {
    let needle = "--obs-id=";
    let pos = citation
        .find(needle)
        .expect("citation must include --obs-id=");
    citation[pos + needle.len()..]
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

#[test]
fn claude_bash_preserves_output_schema_and_recalls_losslessly() {
    let td = temp_dir("claude_bash");
    let cfg = test_config(&td);
    let body = big_log("CLAUDE_NEEDLE_77");

    let payload = json!({
        "session_id": "sess_claude_1",
        "tool_name": "Bash",
        "tool_use_id": "toolu_01",
        "tool_input": {"command": "pytest -vv"},
        "tool_response": {
            "stdout": body,
            "stderr": "warning: minor",
            "interrupted": false,
            "returnCodeInterpretation": "ok"
        }
    });

    let out = claude::handle_post_tool_use(&payload, &cfg, "lossless-agent-ctx");
    let updated = &out["hookSpecificOutput"]["updatedToolOutput"];
    assert_eq!(updated["interrupted"], json!(false));
    assert_eq!(updated["returnCodeInterpretation"], json!("ok"));
    assert_eq!(updated["stderr"], json!(""));
    let cited = updated["stdout"].as_str().expect("stdout citation");
    assert!(cited.starts_with("[arc] "));

    let obs_id = extract_obs_id(cited);
    let grep = recall_grep(
        &cfg.resolved_archive_dir(),
        "sess_claude_1",
        &obs_id,
        &GrepOptions {
            pattern: "CLAUDE_NEEDLE_77".into(),
            fixed_strings: true,
            ignore_case: false,
            context_lines: 1,
            max_chars: 8000,
        },
    )
    .unwrap();
    assert_eq!(grep.matched_lines, 1);
    assert!(
        grep.text
            .contains("60:line 060: FAILED assertion CLAUDE_NEEDLE_77")
    );
    assert!(grep.text.contains("59-line 059:"));

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn claude_persisted_and_read_and_secret_and_self_recall_pass_through() {
    let td = temp_dir("claude_passthrough");
    let cfg = test_config(&td);
    let body = big_log("SHOULD_SKIP");

    // 1. persistedOutputPath -> pass through
    let p1 = json!({
        "session_id": "s1", "tool_name": "Bash",
        "tool_input": {"command": "pytest"},
        "tool_response": {"stdout": body, "stderr": "", "interrupted": false, "persistedOutputPath": "/tmp/p.txt"}
    });
    assert_eq!(
        claude::handle_post_tool_use(&p1, &cfg, "lossless-agent-ctx"),
        json!({})
    );

    // 2. Read (threshold=0 default) -> pass through
    let p2 = json!({
        "session_id": "s1", "tool_name": "Read",
        "tool_input": {"file_path": "/app/main.rs"},
        "tool_response": {"type": "text", "file": {"content": body, "startLine": 1}}
    });
    assert_eq!(
        claude::handle_post_tool_use(&p2, &cfg, "lossless-agent-ctx"),
        json!({})
    );

    // 3. High-risk secret in stdout -> pass through (never persisted)
    let secret_body =
        format!("{body}\nAuthorization: Bearer super_secret_token_value_1234567890\n");
    let p3 = json!({
        "session_id": "s1", "tool_name": "Bash",
        "tool_input": {"command": "curl -v https://example.com"},
        "tool_response": {"stdout": secret_body, "stderr": "", "interrupted": false}
    });
    assert_eq!(
        claude::handle_post_tool_use(&p3, &cfg, "lossless-agent-ctx"),
        json!({})
    );

    // 4. Self recall command -> pass through
    let p4 = json!({
        "session_id": "s1", "tool_name": "Bash",
        "tool_input": {"command": "lossless-agent-ctx recall --session-id=s1 --obs-id=abc --lines=1:100"},
        "tool_response": {"stdout": body, "stderr": "", "interrupted": false}
    });
    assert_eq!(
        claude::handle_post_tool_use(&p4, &cfg, "lossless-agent-ctx"),
        json!({})
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn claude_mcp_denylist_protects_get_file_and_patch_preserves_etag_header() {
    let td = temp_dir("claude_mcp");
    let mut cfg = test_config(&td);
    cfg.mcp_policy.allowlist = vec!["mcp__docs__*".into()];
    let big = big_log("PATCH_BODY_99");

    // get_file is blocked by default denylist (*get_file*)
    let get_payload = json!({
        "session_id": "s_mcp", "tool_name": "mcp__docs__get_file",
        "tool_input": {"path": "projects/x/specs/00.md"},
        "tool_response": format!("ETag: \"deadbeef\"\n\n{big}")
    });
    assert_eq!(
        claude::handle_post_tool_use(&get_payload, &cfg, "lossless-agent-ctx"),
        json!({})
    );

    // patch is allowed and preserves ETag + header before "--- 更新後の全文 ---"
    let patch_payload = json!({
        "session_id": "s_mcp", "tool_name": "mcp__docs__patch",
        "tool_input": {"path": "projects/x/specs/00.md"},
        "tool_response": [{
            "type": "text",
            "text": format!("更新しました: projects/x/specs/00.md\nETag: \"cafebabe12345678\"\n--- 更新後の全文 ---\n{big}")
        }]
    });
    let out = claude::handle_post_tool_use(&patch_payload, &cfg, "lossless-agent-ctx");
    let text = out["hookSpecificOutput"]["updatedToolOutput"][0]["text"]
        .as_str()
        .expect("mcp text block citation");
    assert!(text.contains("ETag: \"cafebabe12345678\""));
    assert!(text.contains("--- 更新後の全文 ---"));
    assert!(text.contains("[arc] Output archived losslessly"));

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn codex_replaces_via_block_reason() {
    let td = temp_dir("codex_block");
    let cfg = test_config(&td);
    let body = big_log("CODEX_HIT_42");
    let payload = json!({
        "session_id": "sess_codex_1",
        "tool_name": "Bash",
        "tool_input": {"command": "cargo test"},
        "tool_response": body
    });
    let out = codex::handle_post_tool_use(&payload, &cfg, "lossless-agent-ctx");
    assert_eq!(out["decision"], json!("block"));
    let reason = out["reason"].as_str().unwrap();
    let obs_id = extract_obs_id(reason);
    let res = recall_grep(
        &cfg.resolved_archive_dir(),
        "sess_codex_1",
        &obs_id,
        &GrepOptions {
            pattern: "CODEX_HIT_42".into(),
            fixed_strings: true,
            ignore_case: false,
            context_lines: 0,
            max_chars: 8000,
        },
    )
    .unwrap();
    assert_eq!(res.matched_lines, 1);

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn antigravity_reads_step_output_preserves_exit_header_and_guards_binary_and_symlink() {
    let td = temp_dir("agy_post");
    let cfg = test_config(&td);

    let conv_dir = td.join("conv_1");
    let logs_dir = conv_dir.join(".system_generated").join("logs");
    let step7_dir = conv_dir.join(".system_generated").join("steps").join("7");
    fs::create_dir_all(&logs_dir).unwrap();
    fs::create_dir_all(&step7_dir).unwrap();
    let transcript = logs_dir.join("transcript.jsonl");
    fs::write(&transcript, "").unwrap();

    let body = big_log("AGY_NEEDLE_88");
    let wrapped = format!("Command exited with code 1.\n\nCommand output:\n{body}");
    fs::write(step7_dir.join("output.txt"), &wrapped).unwrap();

    let payload = json!({
        "conversationId": "conv_agy_1",
        "transcriptPath": transcript.to_string_lossy(),
        "artifactDirectoryPath": conv_dir.to_string_lossy(),
        "stepIdx": 7,
        "toolCall": {
            "id": "tc_07",
            "name": "run_command",
            "args": {"CommandLine": "cargo test --all"}
        }
    });
    let out = antigravity::handle_post_tool_use(&payload, &cfg, "lossless-agent-ctx");
    let replaced = out["overwriteResult"].as_str().expect("overwriteResult");
    assert!(replaced.starts_with("Command exited with code 1.\n"));
    let obs_id = extract_obs_id(replaced);
    let res = recall_grep(
        &cfg.resolved_archive_dir(),
        "conv_agy_1",
        &obs_id,
        &GrepOptions {
            pattern: "AGY_NEEDLE_88".into(),
            fixed_strings: true,
            ignore_case: false,
            context_lines: 0,
            max_chars: 8000,
        },
    )
    .unwrap();
    assert_eq!(res.matched_lines, 1);

    // Binary output (contains NUL byte) -> fail open
    let step8_dir = conv_dir.join(".system_generated").join("steps").join("8");
    fs::create_dir_all(&step8_dir).unwrap();
    let mut bin_data = vec![b'A'; 2000];
    bin_data.push(0);
    fs::write(step8_dir.join("output.txt"), &bin_data).unwrap();
    let p_bin = json!({
        "conversationId": "conv_agy_1",
        "transcriptPath": transcript.to_string_lossy(),
        "stepIdx": 8,
        "toolCall": {"id": "tc_08", "name": "run_command", "args": {"CommandLine": "cat img.bin"}}
    });
    assert_eq!(
        antigravity::handle_post_tool_use(&p_bin, &cfg, "lossless-agent-ctx"),
        json!({})
    );

    // Symlink output.txt -> rejected via O_NOFOLLOW (fail open)
    let step9_dir = conv_dir.join(".system_generated").join("steps").join("9");
    fs::create_dir_all(&step9_dir).unwrap();
    symlink(step7_dir.join("output.txt"), step9_dir.join("output.txt")).unwrap();
    let p_sym = json!({
        "conversationId": "conv_agy_1",
        "transcriptPath": transcript.to_string_lossy(),
        "stepIdx": 9,
        "toolCall": {"id": "tc_09", "name": "run_command", "args": {"CommandLine": "echo hi"}}
    });
    assert_eq!(
        antigravity::handle_post_tool_use(&p_sym, &cfg, "lossless-agent-ctx"),
        json!({})
    );

    // Missing output.txt -> fail open AND increments missing_output_txt metric
    let p_miss = json!({
        "conversationId": "conv_agy_1",
        "transcriptPath": transcript.to_string_lossy(),
        "stepIdx": 999,
        "toolCall": {"id": "tc_999", "name": "run_command", "args": {"CommandLine": "echo miss"}}
    });
    assert_eq!(
        antigravity::handle_post_tool_use(&p_miss, &cfg, "lossless-agent-ctx"),
        json!({})
    );
    let metrics: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(cfg.resolved_state_dir().join("metrics.json")).unwrap(),
    )
    .unwrap();
    assert!(metrics["antigravity_missing_output_txt"].as_u64().unwrap() >= 1);

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn recall_single_long_line_pagination_and_config_mode_enforcement() {
    let td = temp_dir("recall_and_cfg");
    let arc_dir = td.join("arc");
    let long_single = "0123456789".repeat(2000); // 20,000 chars on 1 line
    let stored = record_observation(
        &arc_dir,
        "sess_long",
        "claude",
        "Bash",
        "cat minified.json",
        None,
        &long_single,
    )
    .unwrap();

    let page1 = recall_lines(
        &arc_dir,
        "sess_long",
        &stored.obs_id,
        &LinesOptions {
            start_line: 1,
            end_line: 1,
            char_offset: 0,
            max_chars: 1000,
        },
    )
    .unwrap();
    assert!(page1.truncated);
    assert!(page1.next_hint.as_deref().unwrap().contains("--offset="));

    // Config permission enforcement: 0644 rejected, 0600 accepted
    let cfg_dir = td.join("cfg");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_file = cfg_dir.join("config.json");
    fs::write(&cfg_file, r#"{"schema_version":1}"#).unwrap();
    fs::set_permissions(&cfg_file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Config::load_from_secure_path(&cfg_file).is_err());

    fs::set_permissions(&cfg_file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(Config::load_from_secure_path(&cfg_file).unwrap().is_some());

    // TTL sweep: active session hash is never removed
    let active_hash = normalize_session_hash("sess_long");
    let removed = sweep_expired_archives(&arc_dir, 14, Some(&active_hash));
    assert_eq!(removed, 0);
    assert!(arc_dir.join(format!("{active_hash}.sqlite3")).exists());

    // Ensure Duration import used for future mtime check sanity
    assert_eq!(Duration::from_secs(1).as_secs(), 1);
    let _ = fs::remove_dir_all(&td);
}
