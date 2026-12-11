use std::fs::{self, FileTimes, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lossless_agent_ctx::agents::compact::{
    agy_preinv_state_path, agy_stop_state_path, derive_project_key,
};
use lossless_agent_ctx::agents::{antigravity, claude, codex, update_json_file_locked};
use lossless_agent_ctx::config::{Config, MemoryProviderConfig};
use lossless_agent_ctx::core::archive::{
    archive_path_for, list_session_archives, record_observation,
};
use lossless_agent_ctx::core::memory_provider::{external_project_id, promote_entries};
use lossless_agent_ctx::core::work_ledger::{LedgerEntry, list_entries};
use lossless_agent_ctx::providers::markdown_dir;
use serde_json::json;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "lac_r3_{name}_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_lossless-agent-ctx"))
}

fn backdate_file(path: &std::path::Path, days_ago: u64) {
    let target_time = SystemTime::now()
        .checked_sub(Duration::from_secs(days_ago * 86_400))
        .expect("valid target mtime");
    let f = OpenOptions::new().write(true).open(path).unwrap();
    f.set_times(FileTimes::new().set_modified(target_time))
        .unwrap();
}

#[test]
fn r3_p3_post_tool_use_preserves_expired_archives_when_config_inaccessible_or_broken() {
    let td = temp_dir("r3_p3_cfg");
    let arc_dir = td.join("arc");
    let state_dir = td.join("state");

    // Seed an expired archive (40 days old).
    record_observation(
        &arc_dir,
        "sess_old_keep",
        "claude",
        "Bash",
        "echo old",
        None,
        "old body",
    )
    .unwrap();
    let (_, old_db) = archive_path_for(&arc_dir, "sess_old_keep");
    backdate_file(&old_db, 40);

    // Case A: Config directory exists but is unreadable/unsearchable (`chmod 000`).
    let xdg_noaccess = td.join("xdg_noaccess");
    let cfg_dir = xdg_noaccess.join("lossless-agent-ctx");
    fs::create_dir_all(&cfg_dir).unwrap();
    let cfg_file = cfg_dir.join("config.json");
    fs::write(&cfg_file, "{\"archive_ttl_days\":0}\n").unwrap();
    fs::set_permissions(&cfg_file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o000)).unwrap();

    let big_out = (1..=350)
        .map(|i| format!("line {i:04}: fresh archive output payload 0123456789abcdef"))
        .collect::<Vec<_>>()
        .join("\n");
    let payload = json!({
        "session_id": "sess_new_noaccess",
        "cwd": td.to_string_lossy(),
        "tool_name": "Bash",
        "tool_input": {"command": "echo big"},
        "tool_response": {"stdout": big_out, "stderr": "", "interrupted": false}
    });

    let mut child = Command::new(bin_path())
        .args(["hook", "--agent", "claude"])
        .env("XDG_CONFIG_HOME", &xdg_noaccess)
        .env("LOSSLESS_AGENT_CTX_ARCHIVE_DIR", &arc_dir)
        .env("LOSSLESS_AGENT_CTX_STATE_DIR", &state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    // Restore permission before asserting so cleanup always succeeds.
    let _ = fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700));

    assert!(out.status.success());
    let stdout_str = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout_str.contains("[arc]"),
        "new archival must still succeed: {stdout_str}"
    );
    assert!(
        old_db.exists(),
        "expired archive MUST NOT be deleted when config directory is inaccessible"
    );

    // Case B: Corrupted config JSON also prevents deletion while allowing new archival.
    fs::write(&cfg_file, "{ corrupted ").unwrap();
    let payload2 = json!({
        "session_id": "sess_new_broken",
        "cwd": td.to_string_lossy(),
        "tool_name": "Bash",
        "tool_input": {"command": "echo big2"},
        "tool_response": {"stdout": big_out, "stderr": "", "interrupted": false}
    });
    let mut child2 = Command::new(bin_path())
        .args(["hook", "--agent", "claude"])
        .env("XDG_CONFIG_HOME", &xdg_noaccess)
        .env("LOSSLESS_AGENT_CTX_ARCHIVE_DIR", &arc_dir)
        .env("LOSSLESS_AGENT_CTX_STATE_DIR", &state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child2
        .stdin
        .take()
        .unwrap()
        .write_all(payload2.to_string().as_bytes())
        .unwrap();
    let out2 = child2.wait_with_output().unwrap();
    assert!(out2.status.success());
    assert!(String::from_utf8_lossy(&out2.stdout).contains("[arc]"));
    assert!(
        old_db.exists(),
        "expired archive MUST NOT be deleted when config JSON is broken"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn r3_p2_p4_p7_p9_external_project_id_claude_dotenv_grep_concurrent_guard_and_md_first_cap() {
    let td = temp_dir("r3_misc");

    // R3-P2: external_project_id strips local absolute paths from promote requests.
    let ext = external_project_id("/Users/alice/private/secret-org/myrepo");
    assert!(!ext.contains('/'));
    assert!(!ext.contains("alice"));
    assert!(ext.starts_with("myrepo#"));

    let captured = td.join("promote_req.json");
    let mp = MemoryProviderConfig {
        provider_type: "command".into(),
        promote_cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            format!(
                "cat > '{}'; printf '{{\"schema_version\":1,\"saved_paths\":[]}}'",
                captured.display()
            ),
        ],
        ..MemoryProviderConfig::default()
    };
    let entry = LedgerEntry {
        id: 1,
        session_id: "s1".into(),
        project: "/Users/alice/private/myrepo".into(),
        kind: "decision".into(),
        status: "done".into(),
        title: "Use Rust".into(),
        body: "Clean core".into(),
        obs_ids: Vec::new(),
        files: Vec::new(),
        created_unix: 0,
        updated_unix: 0,
    };
    promote_entries(&mp, "/Users/alice/private/myrepo", &[entry]).unwrap();
    let req_txt = fs::read_to_string(&captured).unwrap();
    assert!(
        !req_txt.contains("/Users/alice"),
        "promote JSON leaked local path: {req_txt}"
    );

    // R3-P4: Claude Grep targeting relative `.env` must NOT be archived even if output has no regex-matched tokens.
    let cfg = Config {
        archive_dir: Some(td.join("arc")),
        state_dir: Some(td.join("state")),
        ..Config::default()
    };
    let big_env = (1..=350)
        .map(|i| format!(".env:{i}: CUSTOM_VAR_{i}=opaque_non_pattern_value_0123456789"))
        .collect::<Vec<_>>()
        .join("\n");
    let grep_out = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_dotenv",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "CUSTOM_VAR", "path": ".env"},
            "tool_response": {"mode": "content", "content": big_env, "numLines": 350, "numFiles": 1}
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(grep_out, json!({}));
    assert!(
        list_session_archives(&cfg.resolved_archive_dir())
            .unwrap()
            .is_empty()
    );

    // R3-P7: update_json_file_locked aborts if external modification happens between read and write.
    let cfg_path = td.join("hooks.json");
    fs::write(&cfg_path, "{\"v\":1}\n").unwrap();
    let concurrent_err = update_json_file_locked(&cfg_path, json!({}), false, |root| {
        // Simulate an external writer mutating the file while mutate() runs.
        fs::write(&cfg_path, "{\"v\":999,\"external\":true}\n").unwrap();
        root["v"] = json!(2);
        Ok(((), true))
    });
    assert!(
        concurrent_err.is_err(),
        "concurrent external modification must abort replacement"
    );
    assert!(
        fs::read_to_string(&cfg_path)
            .unwrap()
            .contains("\"external\":true")
    );

    // R3-P9: markdown_dir::recall enforces max_response_bytes even on the very first huge section.
    let kb = td.join("kb");
    fs::create_dir_all(&kb).unwrap();
    let huge_md = format!("MATCH_KEY {}", "あ".repeat(12_000)); // >36 KiB single section!
    fs::write(kb.join("huge.md"), &huge_md).unwrap();
    let chunks = markdown_dir::recall(&kb, "MATCH_KEY", 5, Duration::from_secs(1), 4096);
    assert_eq!(chunks.len(), 1);
    let total_sz = chunks[0].source.len() + chunks[0].heading.len() + chunks[0].text.len();
    assert!(
        total_sz <= 4096,
        "first markdown chunk exceeded budget: {total_sz}"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn r3_p5_p8_p10_p11_checkpoint_retry_compound_cmds_private_cursors_and_untrusted_text_outcome() {
    let td = temp_dir("r3_agy_ledger");
    let conv = td.join("conv");
    let logs = conv.join(".system_generated").join("logs");
    let steps = conv.join(".system_generated").join("steps").join("1");
    fs::create_dir_all(&logs).unwrap();
    fs::create_dir_all(&steps).unwrap();
    let transcript = logs.join("transcript.jsonl");
    fs::write(
        &transcript,
        "{\"step_index\":7,\"source\":\"SYSTEM\",\"type\":\"CHECKPOINT\"}\n",
    )
    .unwrap();

    // R3-P10: Antigravity cursor paths MUST live under private state_dir, NEVER under artifact_dir/scratch.
    let state_dir = td.join("state");
    let pre_p = agy_preinv_state_path(&state_dir, Some(&conv.to_string_lossy()), "s_priv");
    let stop_p = agy_stop_state_path(&state_dir, Some(&conv.to_string_lossy()), "s_priv");
    assert!(pre_p.starts_with(&state_dir));
    assert!(stop_p.starts_with(&state_dir));
    assert!(!pre_p.starts_with(&conv));

    // R3-P5: if Work Ledger DB cannot be read on turn 0, CHECKPOINT is NOT marked restored and retries next turn.
    let proj = derive_project_key(Some(&td.to_string_lossy()));
    let cfg = Config {
        archive_dir: Some(td.join("arc")),
        state_dir: Some(state_dir.clone()),
        ..Config::default()
    };
    let (_, ledger_db) = lossless_agent_ctx::core::work_ledger::ledger_path_for(&state_dir, &proj);
    fs::create_dir_all(ledger_db.parent().unwrap()).unwrap();
    // Corrupt/replace DB file with a directory to force a read error on render_snapshot.
    fs::create_dir_all(&ledger_db).unwrap();

    let pre_payload = json!({
        "conversationId": "s_retry_ckpt",
        "transcriptPath": transcript.to_string_lossy(),
        "artifactDirectoryPath": conv.to_string_lossy(),
        "cwd": td.to_string_lossy(),
        "invocationNum": 0
    });
    let r1 = antigravity::handle_pre_invocation(&pre_payload, &cfg);
    assert_eq!(r1, json!({}));

    // Repair ledger DB and insert a real decision -> next turn MUST restore the same CHECKPOINT!
    fs::remove_dir(&ledger_db).unwrap();
    lossless_agent_ctx::core::work_ledger::upsert_entry(
        &state_dir,
        &lossless_agent_ctx::core::work_ledger::NewLedgerEntry {
            session_id: "s_retry_ckpt",
            project: &proj,
            kind: "decision",
            status: "done",
            title: "Recovered after DB error",
            body: "",
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: None,
        },
    )
    .unwrap();
    let r2 = antigravity::handle_pre_invocation(&pre_payload, &cfg);
    assert!(
        r2["injectSteps"][0]["userMessage"]
            .as_str()
            .unwrap()
            .contains("Recovered after DB error"),
        "CHECKPOINT must retry restoration after transient DB read error: {r2}"
    );

    // R3-P8: compound pipeline/chained commands must NOT record misleading Test passed / Test failure.
    let td_cmp = temp_dir("r3_compound");
    let cfg_cmp = Config {
        archive_dir: Some(td_cmp.join("arc")),
        state_dir: Some(td_cmp.join("state")),
        ..Config::default()
    };
    let cmp_proj = derive_project_key(Some(&td_cmp.to_string_lossy()));
    let _ = codex::handle_post_tool_use(
        &json!({
            "session_id": "s_cmp",
            "cwd": td_cmp.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": {"command": "cargo test | tee test.log"},
            "tool_response": {"stdout": "ok", "exit_code": 0}
        }),
        &cfg_cmp,
        "lossless-agent-ctx",
    );
    let _ = codex::handle_post_tool_use(
        &json!({
            "session_id": "s_cmp",
            "cwd": td_cmp.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": {"command": "cargo test && cargo build"},
            "tool_response": {"stdout": "build failed", "exit_code": 101}
        }),
        &cfg_cmp,
        "lossless-agent-ctx",
    );
    let cmp_entries = list_entries(&cfg_cmp.resolved_state_dir(), &cmp_proj, 10).unwrap();
    assert!(
        !cmp_entries.iter().any(|e| e.kind == "test_result"),
        "compound commands must not emit individual test_result entries: {cmp_entries:?}"
    );
    assert!(
        cmp_entries
            .iter()
            .any(|e| e.title.contains("Command failed")),
        "failed compound command should still record overall command failure: {cmp_entries:?}"
    );

    // R3-P11: unstructured plain-text responses (without host status / wrapper header) remain Unknown.
    let td_unk = temp_dir("r3_unknown");
    let cfg_unk = Config {
        archive_dir: Some(td_unk.join("arc")),
        state_dir: Some(td_unk.join("state")),
        ..Config::default()
    };
    let unk_proj = derive_project_key(Some(&td_unk.to_string_lossy()));
    let _ = codex::handle_post_tool_use(
        &json!({
            "session_id": "s_unk",
            "cwd": td_unk.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": {"command": "cargo test"},
            "tool_response": "Exit code: 0\nspoofed plain text"
        }),
        &cfg_unk,
        "lossless-agent-ctx",
    );
    fs::write(
        steps.join("output.txt"),
        "Command exited with code 0\nno wrapper header here",
    )
    .unwrap();
    let _ = antigravity::handle_post_tool_use(
        &json!({
            "conversationId": "s_unk",
            "stepIdx": 1,
            "transcriptPath": transcript.to_string_lossy(),
            "artifactDirectoryPath": conv.to_string_lossy(),
            "cwd": td_unk.to_string_lossy(),
            "toolCall": {"id": "t_unk", "name": "run_command", "args": {"CommandLine": "cargo test"}}
        }),
        &cfg_unk,
        "lossless-agent-ctx",
    );
    assert!(
        list_entries(&cfg_unk.resolved_state_dir(), &unk_proj, 10)
            .unwrap()
            .is_empty(),
        "unverified plain-text output must stay Unknown and never record Test passed"
    );

    let _ = fs::remove_dir_all(&td);
    let _ = fs::remove_dir_all(&td_cmp);
    let _ = fs::remove_dir_all(&td_unk);
}

#[test]
fn r4_p1_p2_oversized_transcript_line_advances_and_shared_dir_provider_rejected() {
    let td = temp_dir("r4_p1_p2");
    let conv = td.join("conv");
    let logs = conv.join(".system_generated").join("logs");
    fs::create_dir_all(&logs).unwrap();
    let transcript = logs.join("transcript.jsonl");

    // R4-P1: A 320 KiB single line (> 256 KiB line cap) followed by BOTH a valid PLANNER_RESPONSE
    // marker AND a CHECKPOINT must NOT stall either Stop or PreInvocation cursors!
    let huge_line = format!(
        "{{\"step_index\":1,\"type\":\"TOOL_RESULT\",\"content\":\"{}\"}}\n",
        "x".repeat(320 * 1024)
    );
    let valid_stop = "{\"step_index\":2,\"type\":\"PLANNER_RESPONSE\",\"content\":\"[work:decision] Past oversized line\"}\n";
    let valid_ckpt = "{\"step_index\":3,\"source\":\"SYSTEM\",\"type\":\"CHECKPOINT\"}\n";
    fs::write(&transcript, format!("{huge_line}{valid_stop}{valid_ckpt}")).unwrap();

    let cfg = Config {
        archive_dir: Some(td.join("arc")),
        state_dir: Some(td.join("state")),
        ..Config::default()
    };
    let proj = derive_project_key(Some(&td.to_string_lossy()));

    let stop_payload = json!({
        "conversationId": "s_oversized",
        "transcriptPath": transcript.to_string_lossy(),
        "artifactDirectoryPath": conv.to_string_lossy(),
        "cwd": td.to_string_lossy()
    });
    antigravity::handle_stop(&stop_payload, &cfg);
    let entries = list_entries(&cfg.resolved_state_dir(), &proj, 10).unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.title.contains("Past oversized line")),
        "Stop must advance past >256KiB line and extract subsequent marker: {entries:?}"
    );

    let pre_payload = json!({
        "conversationId": "s_oversized",
        "transcriptPath": transcript.to_string_lossy(),
        "artifactDirectoryPath": conv.to_string_lossy(),
        "cwd": td.to_string_lossy(),
        "invocationNum": 0
    });
    let restored = antigravity::handle_pre_invocation(&pre_payload, &cfg);
    assert!(
        restored["injectSteps"][0]["userMessage"]
            .as_str()
            .expect("PreInvocation must advance past >256KiB line and detect subsequent CHECKPOINT")
            .contains("Past oversized line")
    );

    // R4-P2: Provider executable inside a world-writable (0777) ancestor directory must be rejected.
    let shared_dir = td.join("shared_bin");
    fs::create_dir_all(&shared_dir).unwrap();
    let script = shared_dir.join("my_provider.sh");
    fs::write(&script, "#!/bin/sh\necho '{}'\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&shared_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let val_res =
        lossless_agent_ctx::config::validate_provider_executable(&script.to_string_lossy());
    let _ = fs::set_permissions(&shared_dir, fs::Permissions::from_mode(0o700));
    assert!(
        val_res.is_err(),
        "executable under 0777 shared dir must be rejected"
    );

    // Quoted relative `.env`, bare `.envrc`, redirect-adjacent `<.env`, direct sensitive dirs (`keys`,
    // `.ssh`), `*secret*` files, and env dump vs `env VAR=1 cmd` delegation must all behave accurately.
    assert!(lossless_agent_ctx::core::redaction::is_sensitive_command_or_path("cat \".env\""));
    assert!(lossless_agent_ctx::core::redaction::is_sensitive_command_or_path("cat '.env'"));
    assert!(lossless_agent_ctx::core::redaction::is_sensitive_command_or_path("cat .envrc"));
    assert!(lossless_agent_ctx::core::redaction::is_sensitive_command_or_path("cat<.env"));
    assert!(
        lossless_agent_ctx::core::redaction::is_sensitive_command_or_path("cat <\".env.local\"")
    );
    assert!(
        lossless_agent_ctx::core::redaction::is_sensitive_command_or_path(
            "cat cloud-credentials.txt"
        )
    );
    assert!(lossless_agent_ctx::core::redaction::is_sensitive_command_or_path("cat keys/signing"));
    assert!(lossless_agent_ctx::core::redaction::is_sensitive_command_or_path("keys"));
    assert!(lossless_agent_ctx::core::redaction::is_sensitive_command_or_path("secrets.toml"));
    assert!(lossless_agent_ctx::core::redaction::is_sensitive_command_or_path("cat id_custom"));
    assert!(
        lossless_agent_ctx::core::redaction::is_sensitive_command_or_path(
            "/usr/bin/printenv | sort"
        )
    );
    assert!(lossless_agent_ctx::core::redaction::is_sensitive_command_or_path("env -0"));
    assert!(
        !lossless_agent_ctx::core::redaction::is_sensitive_command_or_path(
            "env RUST_LOG=debug cargo test"
        ),
        "env wrapper delegating to normal command must not be falsely blocked"
    );

    // End-to-end hook check: Claude Grep targeting `keys` directory directly is skipped, while
    // `env RUST_LOG=info cargo test` IS archived normally.
    let big_body = (1..=350)
        .map(|i| format!("line {i:04}: normal output payload 0123456789abcdef"))
        .collect::<Vec<_>>()
        .join("\n");
    let grep_keys = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r7_keys",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "foo", "path": "keys"},
            "tool_response": {"mode": "content", "content": big_body, "numLines": 350, "numFiles": 1}
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(grep_keys, json!({}));

    let env_deleg = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r7_env_deleg",
            "cwd": td.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": {"command": "env RUST_LOG=info cargo test"},
            "tool_response": {"stdout": big_body, "stderr": "", "interrupted": false}
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert!(
        env_deleg["hookSpecificOutput"]["updatedToolOutput"]["stdout"]
            .as_str()
            .unwrap()
            .starts_with("[arc] "),
        "env VAR=val cargo test must archive normally"
    );

    // R5-P2: Final Stop must reach trailing marker even after >2 MiB (3 MiB) of oversized transcript output.
    let huge_3mb = format!(
        "{{\"step_index\":10,\"type\":\"TOOL_RESULT\",\"content\":\"{}\"}}\n{{\"step_index\":11,\"type\":\"PLANNER_RESPONSE\",\"content\":\"[work:decision] After 3MiB final Stop\"}}\n",
        "y".repeat(3 * 1024 * 1024)
    );
    let mut f = OpenOptions::new().append(true).open(&transcript).unwrap();
    f.write_all(huge_3mb.as_bytes()).unwrap();
    drop(f);
    antigravity::handle_stop(&stop_payload, &cfg);
    let entries_3mb = list_entries(&cfg.resolved_state_dir(), &proj, 10).unwrap();
    assert!(
        entries_3mb
            .iter()
            .any(|e| e.title.contains("After 3MiB final Stop")),
        "single final Stop must reach marker past 3 MiB of oversized output: {entries_3mb:?}"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn r8_redaction_grep_sources_and_atomic_hook_config_publish() {
    use lossless_agent_ctx::core::redaction::{
        contains_high_risk_secret, is_sensitive_command_or_path,
    };

    let td = temp_dir("r8_fixes");
    let cfg = Config {
        archive_dir: Some(td.join("archives")),
        state_dir: Some(td.join("state")),
        ..Config::default()
    };
    let big_body = (1..=350)
        .map(|i| format!("line {i}: opaque_non_pattern_payload_0123456789abcdef"))
        .collect::<Vec<_>>()
        .join("\n");

    // R8-#59922: Redirections on env/set/export must NOT disguise environment dumps as delegation.
    assert!(is_sensitive_command_or_path("env 2>/dev/null"));
    assert!(is_sensitive_command_or_path("env 2> /dev/null"));
    assert!(is_sensitive_command_or_path("env 2>&1 | sort"));
    assert!(is_sensitive_command_or_path("env &>/dev/null"));
    assert!(is_sensitive_command_or_path("2>/dev/null env"));
    assert!(is_sensitive_command_or_path("set 2>/dev/null"));
    assert!(is_sensitive_command_or_path("export 2>/dev/null"));
    assert!(is_sensitive_command_or_path("export -p 2>/dev/null"));
    assert!(!is_sensitive_command_or_path(
        "env RUST_LOG=debug cargo test 2>/dev/null"
    ));
    assert!(!is_sensitive_command_or_path("export FOO=1 2>/dev/null"));

    // R8-#59923: GNU env non-shell assignment operands (dots/hyphens) dump env if no command follows.
    assert!(is_sensitive_command_or_path("env foo.bar=1"));
    assert!(is_sensitive_command_or_path("env my-var=val"));
    assert!(is_sensitive_command_or_path("env -- foo.bar=1"));
    assert!(is_sensitive_command_or_path("env -S 'foo.bar=1'"));
    assert!(!is_sensitive_command_or_path("env foo.bar=1 cargo test"));

    for (sid, cmd) in [
        ("s_r8_redir", "env 2>/dev/null"),
        ("s_r8_gnu_env", "env foo.bar=1"),
        ("s_r8_set_redir", "set 2>/dev/null"),
    ] {
        let out = claude::handle_post_tool_use(
            &json!({
                "session_id": sid,
                "cwd": td.to_string_lossy(),
                "tool_name": "Bash",
                "tool_input": {"command": cmd},
                "tool_response": {"stdout": big_body, "stderr": "", "interrupted": false}
            }),
            &cfg,
            "lossless-agent-ctx",
        );
        assert_eq!(out, json!({}), "command {cmd} must not archive");
    }

    // R8-#59924: Quoted JSON auth headers & token fields must be caught before SQLite persistence.
    assert!(contains_high_risk_secret(
        r#"{"Authorization": "Bearer opaque_token_value_1234567890"}"#
    ));
    assert!(contains_high_risk_secret(
        r#"{"access_token": "opaque_secret_value_1234567890"}"#
    ));
    assert!(contains_high_risk_secret(
        r#"{"client_secret":"opaque_secret_value_1234567890"}"#
    ));
    let json_secret_body =
        format!("{big_body}\n{{\"access_token\": \"opaque_secret_value_1234567890\"}}\n");
    let json_secret_out = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r8_json_secret",
            "cwd": td.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": {"command": "curl -s https://example.test/auth"},
            "tool_response": {"stdout": json_secret_body, "stderr": "", "interrupted": false}
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(json_secret_out, json!({}));

    // R8-#59926: Relative `.claude/settings.json` (and `.claude/settings.local.json`) must be blocked.
    assert!(is_sensitive_command_or_path(".claude/settings.json"));
    assert!(is_sensitive_command_or_path("./.claude/settings.json"));
    assert!(is_sensitive_command_or_path(".claude/./settings.json"));
    assert!(is_sensitive_command_or_path(".claude/settings.local.json"));
    assert!(is_sensitive_command_or_path("cat .claude/settings.json"));
    assert!(!is_sensitive_command_or_path("src/settings.json"));
    assert!(!is_sensitive_command_or_path(".claude/CLAUDE.md"));

    // R8-#59925: Claude Grep must verify host-reported matched `filenames` and skip when sensitive or unverified.
    let grep_sensitive_match = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r8_grep_sens",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "opaque", "path": "."},
            "tool_response": {
                "mode": "content",
                "content": big_body,
                "numLines": 350,
                "numFiles": 2,
                "filenames": ["src/a.rs", "config/secrets.toml"]
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(grep_sensitive_match, json!({}));

    let grep_missing_filenames = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r8_grep_missing",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "opaque", "path": "."},
            "tool_response": {
                "mode": "content",
                "content": big_body,
                "numLines": 350,
                "numFiles": 1
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(grep_missing_filenames, json!({}));

    let grep_truncated_filenames = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r8_grep_trunc",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "opaque", "path": "."},
            "tool_response": {
                "mode": "content",
                "content": big_body,
                "numLines": 350,
                "numFiles": 2,
                "filenames": ["src/a.rs"]
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(grep_truncated_filenames, json!({}));

    // None of the blocked cases above may write any SQLite archive.
    assert!(
        list_session_archives(&cfg.resolved_archive_dir())
            .unwrap()
            .is_empty(),
        "sensitive/unverified calls must never persist to SQLite"
    );

    // Safe Grep with complete verified filenames archives normally.
    let grep_safe = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r8_grep_safe",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "opaque", "path": "."},
            "tool_response": {
                "mode": "content",
                "content": big_body,
                "numLines": 350,
                "numFiles": 1,
                "filenames": ["src/lib.rs"]
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert!(
        grep_safe["hookSpecificOutput"]["updatedToolOutput"]["content"]
            .as_str()
            .unwrap()
            .starts_with("[arc] ")
    );

    // R8-#59927: Initial creation uses non-overwriting hard_link; concurrent creation aborts & cleans tmp.
    let hooks_dir = td.join("hooks_atomic");
    fs::create_dir_all(&hooks_dir).unwrap();
    let new_cfg_path = hooks_dir.join("hooks.json");
    let create_race = update_json_file_locked(&new_cfg_path, json!({}), false, |root| {
        fs::write(&new_cfg_path, "{\"external_init\":true}\n").unwrap();
        root["ours"] = json!(true);
        Ok(((), true))
    });
    assert!(
        create_race.is_err(),
        "initial create must not clobber concurrently created file"
    );
    assert!(
        fs::read_to_string(&new_cfg_path)
            .unwrap()
            .contains("\"external_init\":true")
    );
    // Also verify existing-file concurrent edit aborts and leaves zero stray .tmp or .bak files.
    let update_race = update_json_file_locked(&new_cfg_path, json!({}), false, |root| {
        fs::write(&new_cfg_path, "{\"external_edit\":2}\n").unwrap();
        root["ours"] = json!(2);
        Ok(((), true))
    });
    assert!(update_race.is_err());
    assert!(
        fs::read_to_string(&new_cfg_path)
            .unwrap()
            .contains("\"external_edit\":2")
    );
    let stray: Vec<_> = fs::read_dir(&hooks_dir)
        .unwrap()
        .flatten()
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.ends_with(".tmp") || name.contains(".bak-")
        })
        .collect();
    assert!(
        stray.is_empty(),
        "aborted updates must leave no stray tmp/bak files: {stray:?}"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn r9_grep_standard_content_symlink_guard_and_shell_comments() {
    use lossless_agent_ctx::core::redaction::is_sensitive_command_or_path;
    use std::os::unix::fs::symlink;

    let td = temp_dir("r9_fixes");
    let cfg = Config {
        archive_dir: Some(td.join("archives")),
        state_dir: Some(td.join("state")),
        ..Config::default()
    };

    // Prepare real workspace files for single-file and symlink Grep verification.
    let src_dir = td.join("src");
    fs::create_dir_all(&src_dir).unwrap();
    let sample_rs = src_dir.join("sample.rs");
    fs::write(&sample_rs, "pub fn hello() {}\n").unwrap();
    let other_rs = src_dir.join("other.rs");
    fs::write(&other_rs, "pub fn other() {}\n").unwrap();
    let hidden_env = td.join(".env");
    fs::write(&hidden_env, "MY_VAR=opaque\n").unwrap();
    let alias_to_env = src_dir.join("alias.txt");
    symlink(&hidden_env, &alias_to_env).unwrap();

    let single_file_body = (1..=350)
        .map(|i| format!("{i}: pub fn item_{i}() {{ /* opaque_payload_0123456789 */ }}"))
        .collect::<Vec<_>>()
        .join("\n");

    // R9-#59938 (Case 2A): Standard Claude Code Grep (`filenames: []`, `numFiles: 0`) on a single safe file archives!
    let grep_single = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r9_grep_single",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "item_", "path": "src/sample.rs"},
            "tool_response": {
                "mode": "content",
                "content": single_file_body,
                "numLines": 350,
                "numFiles": 0,
                "filenames": []
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert!(
        grep_single["hookSpecificOutput"]["updatedToolOutput"]["content"]
            .as_str()
            .unwrap()
            .starts_with("[arc] "),
        "standard Claude Grep content on single regular file must archive"
    );

    // R9-#59938 (Case 2B): Multi-file ripgrep content (`filenames: []`, `numFiles: 0`) with explicit `<path>:<line>:` prefixes archives!
    let multi_safe_body = format!(
        "{}\nsrc/sample.rs-351-context line\n--\nsrc/other.rs:1:pub fn other() {{}}\n",
        (1..=350)
            .map(|i| format!(
                "src/sample.rs:{i}: pub fn item_{i}() {{ /* opaque_payload_0123456789 */ }}"
            ))
            .collect::<Vec<_>>()
            .join("\n")
    );
    let grep_multi_safe = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r9_grep_multi",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "item_", "path": "src"},
            "tool_response": {
                "mode": "content",
                "content": multi_safe_body,
                "numLines": 353,
                "numFiles": 0,
                "filenames": []
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert!(
        grep_multi_safe["hookSpecificOutput"]["updatedToolOutput"]["content"]
            .as_str()
            .unwrap()
            .starts_with("[arc] "),
        "standard Claude Grep multi-file content with verified paths must archive"
    );

    // Clear archives before checking all blocked cases write zero SQLite files.
    let _ = fs::remove_dir_all(cfg.resolved_archive_dir());

    // Blocked: single-file symlink resolving to `.env`
    let grep_symlink_env = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r9_grep_symlink",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "opaque", "path": "src/alias.txt"},
            "tool_response": {
                "mode": "content",
                "content": single_file_body,
                "numLines": 350,
                "numFiles": 0,
                "filenames": []
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(grep_symlink_env, json!({}));

    // Blocked: multi-file standard content containing a `secrets.toml` match
    let multi_sens_body = format!("{multi_safe_body}\nconfig/secrets.toml:4:TOKEN_A=opaque_val\n");
    let grep_multi_sens = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r9_grep_multi_sens",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "opaque", "path": "."},
            "tool_response": {
                "mode": "content",
                "content": multi_sens_body,
                "numLines": 354,
                "numFiles": 0,
                "filenames": []
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(grep_multi_sens, json!({}));

    // Blocked: directory search with unprefixed lines (match source cannot be verified)
    let grep_unprefixed_dir = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r9_grep_unprefixed",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "item_", "path": "src"},
            "tool_response": {
                "mode": "content",
                "content": single_file_body,
                "numLines": 350,
                "numFiles": 0,
                "filenames": []
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(grep_unprefixed_dir, json!({}));

    // Blocked: relative filename joined with search base `.claude` -> `.claude/settings.local.json`
    let grep_claude_rel = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r9_grep_claude_rel",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "opaque", "path": ".claude"},
            "tool_response": {
                "mode": "content",
                "content": single_file_body,
                "numLines": 350,
                "numFiles": 1,
                "filenames": ["settings.local.json"]
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(grep_claude_rel, json!({}));

    // R9-#59940: Shell comments and `export --` / `export -p --` must be recognized as env dumps.
    assert!(is_sensitive_command_or_path("env # inspect env"));
    assert!(is_sensitive_command_or_path(
        "env 2>/dev/null # inspect env"
    ));
    assert!(is_sensitive_command_or_path("env # inspect\necho done"));
    assert!(is_sensitive_command_or_path("set # dump"));
    assert!(is_sensitive_command_or_path("export # dump"));
    assert!(is_sensitive_command_or_path("export --"));
    assert!(is_sensitive_command_or_path("export -p --"));
    assert!(is_sensitive_command_or_path("export -p -- # dump"));
    assert!(!is_sensitive_command_or_path("export -- FOO=1"));
    assert!(!is_sensitive_command_or_path("env FOO=a#b cargo test"));
    assert!(!is_sensitive_command_or_path("env \"foo#bar\""));
    assert!(!is_sensitive_command_or_path("env \\#foo"));

    for (sid, cmd) in [
        ("s_r9_env_comment", "env # inspect env"),
        ("s_r9_export_dashdash", "export --"),
        ("s_r9_export_p_dashdash", "export -p --"),
    ] {
        let out = claude::handle_post_tool_use(
            &json!({
                "session_id": sid,
                "cwd": td.to_string_lossy(),
                "tool_name": "Bash",
                "tool_input": {"command": cmd},
                "tool_response": {"stdout": single_file_body, "stderr": "", "interrupted": false}
            }),
            &cfg,
            "lossless-agent-ctx",
        );
        assert_eq!(out, json!({}), "command {cmd} must not archive");
    }

    assert!(
        list_session_archives(&cfg.resolved_archive_dir())
            .unwrap()
            .is_empty(),
        "blocked R9 cases must not persist to SQLite"
    );

    // R9-#59939: Symlinked hook config must be refused, keeping symlink and target 0600 mode intact.
    let dotfiles = td.join("dotfiles");
    fs::create_dir_all(&dotfiles).unwrap();
    let real_cfg = dotfiles.join("settings.json");
    fs::write(&real_cfg, "{\"existing\":true}\n").unwrap();
    fs::set_permissions(&real_cfg, fs::Permissions::from_mode(0o600)).unwrap();
    let link_cfg = td.join("settings.json");
    symlink(&real_cfg, &link_cfg).unwrap();

    let sym_err = update_json_file_locked(&link_cfg, json!({}), false, |root| {
        root["added"] = json!(1);
        Ok(((), true))
    });
    assert!(sym_err.is_err(), "symlink hook config must be rejected");
    assert!(
        fs::symlink_metadata(&link_cfg)
            .unwrap()
            .file_type()
            .is_symlink(),
        "symlink must remain intact"
    );
    assert_eq!(
        fs::metadata(&real_cfg).unwrap().permissions().mode() & 0o777,
        0o600,
        "target permissions must remain 0600"
    );
    assert!(
        fs::read_to_string(&real_cfg)
            .unwrap()
            .contains("\"existing\":true")
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn r10_parent_symlink_canonicalize_grep_boundary_and_line_continuation() {
    use lossless_agent_ctx::core::redaction::is_sensitive_command_or_path;
    use std::os::unix::fs::symlink;

    let td = temp_dir("r10_fixes");
    let cfg = Config {
        archive_dir: Some(td.join("archives")),
        state_dir: Some(td.join("state")),
        ..Config::default()
    };

    // R10-#59950: Symlinked parent directory pointing into `keys/` containing a regular file.
    let keys_dir = td.join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    fs::write(keys_dir.join("plain.txt"), "opaque secret material\n").unwrap();
    let link_dir = td.join("public_dir");
    symlink(&keys_dir, &link_dir).unwrap();

    let big_single = (1..=350)
        .map(|i| format!("{i}: opaque_non_pattern_payload_0123456789abcdef"))
        .collect::<Vec<_>>()
        .join("\n");

    // Single-file Grep through symlinked parent directory -> MUST skip archiving.
    let single_parent_sym = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r10_parent_sym_single",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "opaque", "path": "public_dir/plain.txt"},
            "tool_response": {
                "mode": "content",
                "content": big_single,
                "numLines": 350,
                "numFiles": 0,
                "filenames": []
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(single_parent_sym, json!({}));

    // Multi-file Grep through symlinked parent directory -> MUST skip archiving.
    let multi_parent_sym_body = (1..=350)
        .map(|i| format!("public_dir/plain.txt:{i}: opaque_non_pattern_payload_0123456789abcdef"))
        .collect::<Vec<_>>()
        .join("\n");
    let multi_parent_sym = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r10_parent_sym_multi",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "opaque", "path": "public_dir"},
            "tool_response": {
                "mode": "content",
                "content": multi_parent_sym_body,
                "numLines": 350,
                "numFiles": 0,
                "filenames": []
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(multi_parent_sym, json!({}));

    // Populated `filenames` through symlinked parent directory -> MUST skip archiving.
    let populated_parent_sym = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r10_parent_sym_pop",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "opaque", "path": "."},
            "tool_response": {
                "mode": "content",
                "content": big_single,
                "numLines": 350,
                "numFiles": 1,
                "filenames": ["public_dir/plain.txt"]
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(populated_parent_sym, json!({}));

    // R10-#59951: Ambiguous or colon-containing filenames in standard multi-file content must skip.
    let ambig_dir = td.join("ambig");
    fs::create_dir_all(&ambig_dir).unwrap();
    fs::write(ambig_dir.join("foo"), "decoy\n").unwrap();
    // On Unix/APFS colons are allowed in filenames (`foo:1:secrets.toml`); if OS rejects `:`, skip that file.
    if fs::write(ambig_dir.join("foo:1:secrets.toml"), "secret\n").is_ok() {
        let colon_body = (1..=350)
            .map(|i| format!("ambig/foo:1:secrets.toml:{i}: opaque_non_pattern_payload_0123456789"))
            .collect::<Vec<_>>()
            .join("\n");
        let colon_out = claude::handle_post_tool_use(
            &json!({
                "session_id": "s_r10_colon_sens",
                "cwd": td.to_string_lossy(),
                "tool_name": "Grep",
                "tool_input": {"pattern": "opaque", "path": "ambig"},
                "tool_response": {
                    "mode": "content",
                    "content": colon_body,
                    "numLines": 350,
                    "numFiles": 0,
                    "filenames": []
                }
            }),
            &cfg,
            "lossless-agent-ctx",
        );
        assert_eq!(colon_out, json!({}));
    }
    // Non-existent prefix in standard multi-file response must not be trusted.
    let nonexistent_body = (1..=350)
        .map(|i| format!("ghost/file.rs:{i}: opaque_non_pattern_payload_0123456789abcdef"))
        .collect::<Vec<_>>()
        .join("\n");
    let nonexistent_out = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r10_ghost",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "opaque", "path": "."},
            "tool_response": {
                "mode": "content",
                "content": nonexistent_body,
                "numLines": 350,
                "numFiles": 0,
                "filenames": []
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(nonexistent_out, json!({}));

    // R10-#59952 & R11-#59966: POSIX/Bash line continuation removes ONLY `\<LF>`;
    // `\<CR><LF>` escapes `<CR>` and preserves `<LF>` as a command boundary.
    assert!(is_sensitive_command_or_path("env \\\n# dump env"));
    assert!(is_sensitive_command_or_path("echo ok \\\r\nenv"));
    assert!(is_sensitive_command_or_path("set \\\n# dump"));
    assert!(is_sensitive_command_or_path("export \\\n-- \\\n# dump"));
    assert!(is_sensitive_command_or_path("en\\\nv"));
    assert!(is_sensitive_command_or_path("cat .en\\\nv"));
    assert!(!is_sensitive_command_or_path(
        "env \\\nRUST_LOG=debug \\\ncargo test"
    ));
    assert!(!is_sensitive_command_or_path("env '\\\n'"));

    let line_cont_out = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r10_line_cont",
            "cwd": td.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": {"command": "env \\\n# dump env"},
            "tool_response": {"stdout": big_single, "stderr": "", "interrupted": false}
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(line_cont_out, json!({}));

    assert!(
        list_session_archives(&cfg.resolved_archive_dir())
            .unwrap()
            .is_empty(),
        "blocked R10 cases must never persist to SQLite"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn r11_shell_control_keywords_powershell_passthrough_and_step_colon_title() {
    use lossless_agent_ctx::core::redaction::is_sensitive_command_or_path;
    use lossless_agent_ctx::core::work_ledger::{
        NewLedgerEntry, passive_extract_from_assistant_text, step_dedup_key, upsert_entry,
    };

    let td = temp_dir("r11_fixes");
    let cfg = Config {
        archive_dir: Some(td.join("archives")),
        state_dir: Some(td.join("state")),
        ..Config::default()
    };
    let big_body = (1..=350)
        .map(|i| format!("line {i}: opaque_non_pattern_payload_0123456789abcdef"))
        .collect::<Vec<_>>()
        .join("\n");

    // R11-#59965: Shell control keywords, compound groups, backticks, eval, and subshells.
    assert!(is_sensitive_command_or_path("if true; then env; fi"));
    assert!(is_sensitive_command_or_path("if env; then echo ok; fi"));
    assert!(is_sensitive_command_or_path(
        "while false; do export -p; done"
    ));
    assert!(is_sensitive_command_or_path("{ env; }"));
    assert!(is_sensitive_command_or_path("! env"));
    assert!(is_sensitive_command_or_path("exec env"));
    assert!(is_sensitive_command_or_path("function dump { env; }"));
    assert!(is_sensitive_command_or_path(
        "bash -c 'if true; then env; fi'"
    ));
    assert!(is_sensitive_command_or_path("eval 'printenv'"));
    assert!(is_sensitive_command_or_path("echo `env`"));
    assert!(!is_sensitive_command_or_path(
        "if [ -f Cargo.toml ]; then cargo test; fi"
    ));
    assert!(!is_sensitive_command_or_path(
        "bash -c 'cargo test --offline'"
    ));

    let then_env_out = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r11_then_env",
            "cwd": td.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": {"command": "if true; then env; fi"},
            "tool_response": {"stdout": big_body, "stderr": "", "interrupted": false}
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(then_env_out, json!({}));

    // R11-#59967: PowerShell tool is currently unsupported and must pass through untouched.
    let ps_out = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r11_ps",
            "cwd": td.to_string_lossy(),
            "tool_name": "PowerShell",
            "tool_input": {"command": "Get-ChildItem Env:"},
            "tool_response": {"stdout": big_body, "stderr": "", "interrupted": false}
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(ps_out, json!({}));

    assert!(
        list_session_archives(&cfg.resolved_archive_dir())
            .unwrap()
            .is_empty(),
        "blocked R11 cases must never persist to SQLite"
    );

    // R11-#59970 (Medium): Long Grep line with `:123:` past >300 bytes in message body must not fail with ENAMETOOLONG.
    let src_dir = td.join("src");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("log.rs"), "pub fn log() {}\n").unwrap();
    let long_pad = "x".repeat(320);
    let long_grep_body = (1..=60)
        .map(|i| format!("src/log.rs:{i}: {long_pad} port:8080:ready"))
        .collect::<Vec<_>>()
        .join("\n");
    let grep_long_ok = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_r11_grep_long",
            "cwd": td.to_string_lossy(),
            "tool_name": "Grep",
            "tool_input": {"pattern": "ready", "path": "src"},
            "tool_response": {
                "mode": "content",
                "content": long_grep_body,
                "numLines": 60,
                "numFiles": 0,
                "filenames": []
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert!(
        grep_long_ok["hookSpecificOutput"]["updatedToolOutput"]["content"]
            .as_str()
            .unwrap()
            .starts_with("[arc] "),
        "long grep line with `:digits:` in body must archive cleanly"
    );

    // R11-#59968: Step title with `: ` started via CLI checkpoint is matched and completed by `[work:step:done]`.
    let state_dir = cfg.resolved_state_dir();
    let proj = "r11-colon-step";
    let step_title = "Phase 1: build and verify core";
    let dk = step_dedup_key(proj, step_title);
    upsert_entry(
        &state_dir,
        &NewLedgerEntry {
            session_id: "s1",
            project: proj,
            kind: "plan_step",
            status: "in_progress",
            title: step_title,
            body: "",
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: Some(dk),
        },
    )
    .unwrap();
    passive_extract_from_assistant_text(
        &state_dir,
        proj,
        "s1",
        &format!("[work:step:done] {step_title}\n"),
    )
    .unwrap();
    let entries = list_entries(&state_dir, proj, 10).unwrap();
    assert_eq!(
        entries.len(),
        1,
        "must update existing step row in place: {entries:?}"
    );
    assert_eq!(entries[0].status, "done");
    assert_eq!(entries[0].title, step_title);

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn r12_nested_shell_subst_antigravity_read_file_and_preserve_body() {
    use lossless_agent_ctx::core::redaction::is_sensitive_command_or_path;
    use lossless_agent_ctx::core::work_ledger::{
        NewLedgerEntry, marker_dedup_key, passive_extract_from_assistant_text, upsert_entry,
    };
    use std::os::unix::fs::symlink;

    let td = temp_dir("r12_fixes");
    let mut cfg = Config {
        archive_dir: Some(td.join("archives")),
        state_dir: Some(td.join("state")),
        ..Config::default()
    };
    cfg.thresholds.read = 1000;

    // R12-#59978: Double-quoted command substitutions, nested shell invocations, and depth cap.
    assert!(is_sensitive_command_or_path(r#"echo "x: $(env)""#));
    assert!(is_sensitive_command_or_path(r#"echo "x: `env`""#));
    assert!(is_sensitive_command_or_path(r#"echo "$(bash -c 'env')""#));
    assert!(is_sensitive_command_or_path(r#"echo "$(env"#)); // unclosed subst -> fail-closed
    assert!(is_sensitive_command_or_path(r#"bash -c "bash -c 'env'""#));
    assert!(is_sensitive_command_or_path(
        r#"bash -c "sh -c \"bash -c 'sh -c \\\"bash -c echo\\\"'\"""#
    )); // exceeds MAX_ENV_PARSE_DEPTH -> fail-closed
    assert!(!is_sensitive_command_or_path(r#"echo "today: $(date)""#));
    assert!(!is_sensitive_command_or_path(
        "Don't use global mutable state"
    ));

    // R12-#59979: Antigravity `read_file` verifies canonicalized target on disk.
    let conv_root = td.join("conv");
    let step_dir = conv_root.join(".system_generated").join("steps").join("5");
    fs::create_dir_all(&step_dir).unwrap();
    let big_read = (1..=200)
        .map(|i| format!("line {i}: opaque_non_pattern_payload_0123456789abcdef"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(step_dir.join("output.txt"), &big_read).unwrap();
    let transcript = conv_root
        .join(".system_generated")
        .join("logs")
        .join("transcript.jsonl");
    fs::create_dir_all(transcript.parent().unwrap()).unwrap();
    fs::write(&transcript, "").unwrap();

    let keys_dir = td.join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    fs::write(keys_dir.join("note.txt"), "opaque secret\n").unwrap();
    let sym_read = td.join("harmless.txt");
    symlink(keys_dir.join("note.txt"), &sym_read).unwrap();

    let read_sym_out = antigravity::handle_post_tool_use(
        &json!({
            "conversationId": "conv_r12_sym",
            "stepIdx": 5,
            "cwd": td.to_string_lossy(),
            "transcriptPath": transcript.to_string_lossy(),
            "toolCall": {
                "name": "read_file",
                "args": {"Path": sym_read.to_string_lossy()}
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(
        read_sym_out,
        json!({}),
        "read_file symlink into keys/ must not archive"
    );

    let read_missing_out = antigravity::handle_post_tool_use(
        &json!({
            "conversationId": "conv_r12_missing",
            "stepIdx": 5,
            "cwd": td.to_string_lossy(),
            "transcriptPath": transcript.to_string_lossy(),
            "toolCall": {
                "name": "read_file",
                "args": {"Path": td.join("does_not_exist.txt").to_string_lossy()}
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(
        read_missing_out,
        json!({}),
        "read_file on unverified missing path must not archive"
    );

    assert!(
        list_session_archives(&cfg.resolved_archive_dir())
            .unwrap()
            .is_empty(),
        "blocked read_file calls must not persist to SQLite"
    );

    let safe_read = td.join("safe_doc.txt");
    fs::write(&safe_read, "safe doc\n").unwrap();
    let read_safe_out = antigravity::handle_post_tool_use(
        &json!({
            "conversationId": "conv_r12_safe",
            "stepIdx": 5,
            "cwd": td.to_string_lossy(),
            "transcriptPath": transcript.to_string_lossy(),
            "toolCall": {
                "name": "read_file",
                "args": {"Path": safe_read.to_string_lossy()}
            }
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert!(
        read_safe_out["overwriteResult"]
            .as_str()
            .unwrap()
            .starts_with("[arc] "),
        "safe regular read_file must archive when enabled"
    );

    // R12-#59980: Title-only decision/blocker re-checkpoint preserves existing recorded rationale body.
    let state_dir = cfg.resolved_state_dir();
    let proj = "r12-preserve-body";
    passive_extract_from_assistant_text(
        &state_dir,
        proj,
        "s1",
        "[work:decision] Use SQLite — zero external dependencies\n[work:blocker] Wait on approval — manual step required\n",
    )
    .unwrap();
    let dec_dk = marker_dedup_key(proj, "decision", "Use SQLite");
    upsert_entry(
        &state_dir,
        &NewLedgerEntry {
            session_id: "s1",
            project: proj,
            kind: "decision",
            status: "open",
            title: "Use SQLite",
            body: "",
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: Some(dec_dk),
        },
    )
    .unwrap();
    let blk_dk = marker_dedup_key(proj, "blocker", "Wait on approval");
    upsert_entry(
        &state_dir,
        &NewLedgerEntry {
            session_id: "s1",
            project: proj,
            kind: "blocker",
            status: "open",
            title: "Wait on approval",
            body: "",
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: Some(blk_dk),
        },
    )
    .unwrap();
    let entries = list_entries(&state_dir, proj, 10).unwrap();
    let dec = entries.iter().find(|e| e.kind == "decision").unwrap();
    assert_eq!(dec.body, "zero external dependencies");
    let blk = entries.iter().find(|e| e.kind == "blocker").unwrap();
    assert_eq!(blk.body, "manual step required");

    // R13-#59998: Command substitutions inside redirection targets must be inspected.
    assert!(is_sensitive_command_or_path(r#"echo ok >"$(env >&2)""#));
    assert!(is_sensitive_command_or_path(r#"echo ok >"`env`""#));
    assert!(is_sensitive_command_or_path("echo ok >$(env)"));
    assert!(is_sensitive_command_or_path("echo ok >`env`"));
    assert!(is_sensitive_command_or_path(r#"echo ok >"$(env"#));
    assert!(!is_sensitive_command_or_path(
        r#"echo ok >"$(date +%s).log""#
    ));

    // R13-#59999: Re-running a previously archived failed test with a short passing output clears stale obs_ids.
    use lossless_agent_ctx::core::work_ledger::{CommandOutcome, passive_extract_from_tool};
    let proj_r13 = "r13-ledger-tests";
    passive_extract_from_tool(
        &state_dir,
        proj_r13,
        "s1",
        "Bash",
        "cargo test foo",
        Some("00000001deadbeef"),
        CommandOutcome::Failed,
        None,
    );
    passive_extract_from_tool(
        &state_dir,
        proj_r13,
        "s1",
        "Bash",
        "cargo test foo",
        None,
        CommandOutcome::Succeeded,
        None,
    );
    let r13_entries = list_entries(&state_dir, proj_r13, 10).unwrap();
    let test_row = r13_entries
        .iter()
        .find(|e| e.kind == "test_result" && e.body == "cargo test foo")
        .unwrap();
    assert_eq!(test_row.status, "done");
    assert!(
        test_row.obs_ids.is_empty(),
        "passing short re-run must clear stale failed obs_ids: {:?}",
        test_row.obs_ids
    );

    // R13-#60000: Quoted arguments differing only in internal whitespace produce distinct dedup keys.
    passive_extract_from_tool(
        &state_dir,
        proj_r13,
        "s1",
        "Bash",
        r#"pytest "a b.py""#,
        None,
        CommandOutcome::Succeeded,
        None,
    );
    passive_extract_from_tool(
        &state_dir,
        proj_r13,
        "s1",
        "Bash",
        r#"pytest "a  b.py""#,
        None,
        CommandOutcome::Failed,
        None,
    );
    let r13_after = list_entries(&state_dir, proj_r13, 10).unwrap();
    let pytest_rows: Vec<_> = r13_after
        .iter()
        .filter(|e| e.kind == "test_result" && e.body.starts_with("pytest"))
        .collect();
    assert_eq!(
        pytest_rows.len(),
        2,
        "commands differing in quoted internal whitespace must not overwrite each other: {pytest_rows:?}"
    );

    // R14-#60034 & R15-#60052: Unquoted heredoc (even with `\<LF>` line continuation inside
    // the delimiter word) with expansion (`$(...)`, `` `...` ``, `$VAR`) is blocked.
    assert!(is_sensitive_command_or_path("cat <<EOF\n'$(env)'\nEOF"));
    assert!(is_sensitive_command_or_path("cat <<-EOF\n'`env`'\nEOF"));
    assert!(is_sensitive_command_or_path("cat <<EO\\\nF\n'$(env)'\nEOF"));
    assert!(!is_sensitive_command_or_path("cat <<\\EOF\n'$(env)'\nEOF"));
    assert!(!is_sensitive_command_or_path("cat <<'EOF'\n'$(env)'\nEOF"));
    assert!(!is_sensitive_command_or_path(
        "cat <<EOF\nplain text only\nEOF"
    ));

    // R14-#60035: Trailing escaped space is preserved in both test_result and cmdfail dedup keys.
    passive_extract_from_tool(
        &state_dir,
        proj_r13,
        "s1",
        "Bash",
        r"pytest foo\ ",
        None,
        CommandOutcome::Failed,
        None,
    );
    passive_extract_from_tool(
        &state_dir,
        proj_r13,
        "s1",
        "Bash",
        r"pytest foo\",
        None,
        CommandOutcome::Succeeded,
        None,
    );
    let r14_tests: Vec<_> = list_entries(&state_dir, proj_r13, 20)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "test_result" && e.body.starts_with("pytest foo"))
        .collect();
    assert_eq!(
        r14_tests.len(),
        2,
        "trailing escaped space must stay distinct: {r14_tests:?}"
    );

    passive_extract_from_tool(
        &state_dir,
        proj_r13,
        "s1",
        "Bash",
        r"make target\ ",
        None,
        CommandOutcome::Failed,
        None,
    );
    passive_extract_from_tool(
        &state_dir,
        proj_r13,
        "s1",
        "Bash",
        r"make target\",
        None,
        CommandOutcome::Failed,
        None,
    );
    let r14_fails: Vec<_> = list_entries(&state_dir, proj_r13, 20)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "evidence" && e.title.contains("make target"))
        .collect();
    assert_eq!(
        r14_fails.len(),
        2,
        "cmdfail trailing escaped space must stay distinct: {r14_fails:?}"
    );

    let _ = fs::remove_dir_all(&td);
}
