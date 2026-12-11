use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lossless_agent_ctx::agents::compact::{
    agy_preinv_state_path, agy_stop_state_path, derive_project_key, resolve_explicit_project_arg,
};
use lossless_agent_ctx::agents::{antigravity, claude, codex, write_json_atomic_with_backup};
use lossless_agent_ctx::config::{Config, MemoryProviderConfig};
use lossless_agent_ctx::core::archive::{
    GrepOptions, recall_grep, record_observation, sweep_expired_archives,
};
use lossless_agent_ctx::core::memory_provider::{
    MemoryChunk, recall_chunks, render_recalled_chunks, run_sandboxed_command,
};
use lossless_agent_ctx::core::work_ledger::{
    NewLedgerEntry, list_entries, list_promotable_entries, passive_extract_from_assistant_text,
    prune_expired_ledgers, render_snapshot, step_dedup_key, upsert_entry,
};
use serde_json::json;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "lac_r2_{name}_{}_{}",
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

#[test]
fn r2_p2_p19_grep_context_saturating_and_ttl_overflow_safe() {
    let td = temp_dir("p2_p19");
    let arc = td.join("arc");
    let state = td.join("state");

    // R2-P2: usize::MAX context lines must not panic/overflow.
    let s = record_observation(
        &arc,
        "s_ctx",
        "claude",
        "Bash",
        "echo hi",
        None,
        "a\nMATCH\nc",
    )
    .unwrap();
    let res = recall_grep(
        &arc,
        "s_ctx",
        &s.obs_id,
        &GrepOptions {
            pattern: "MATCH".into(),
            fixed_strings: true,
            ignore_case: false,
            context_lines: usize::MAX,
            max_chars: 4000,
        },
    )
    .unwrap();
    assert!(res.text.contains("2:MATCH"));

    // R2-P19: huge ttl_days that overflows `ttl_days * 86_400` must NOT wrap and delete data.
    assert_eq!(sweep_expired_archives(&arc, u64::MAX / 2, None), 0);
    assert!(prune_expired_ledgers(&state, u64::MAX / 2).is_err());

    let out = Command::new(bin_path())
        .args([
            "work-mem",
            "prune",
            "--ttl-days",
            &(u64::MAX / 2).to_string(),
        ])
        .env("LOSSLESS_AGENT_CTX_STATE_DIR", &state)
        .env("LOSSLESS_AGENT_CTX_ARCHIVE_DIR", &arc)
        .env("XDG_CONFIG_HOME", td.join("xdg"))
        .output()
        .unwrap();
    assert!(!out.status.success());

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn r2_p3_p4_p5_p6_p7_p32_antigravity_confinement_utf8_outcome_turn_gate_and_no_prompt_leak() {
    let td = temp_dir("agy_r2");
    let conv = td.join("conv");
    let logs = conv.join(".system_generated").join("logs");
    let steps_dir = conv.join(".system_generated").join("steps");
    fs::create_dir_all(&logs).unwrap();
    fs::create_dir_all(steps_dir.join("1")).unwrap();
    fs::create_dir_all(steps_dir.join("2")).unwrap();

    let transcript = logs.join("transcript.jsonl");
    fs::write(
        &transcript,
        "{\"step_index\":5,\"source\":\"SYSTEM\",\"type\":\"CHECKPOINT\"}\n",
    )
    .unwrap();

    // R2-P3: transcript outside conversation root is refused.
    let outside_tp = td.join("outside_transcript.jsonl");
    fs::write(&outside_tp, "{}\n").unwrap();
    assert!(
        antigravity::open_transcript_confined(
            Some(&outside_tp.to_string_lossy()),
            Some(&conv.to_string_lossy())
        )
        .is_none()
    );

    // R2-P6: multibyte Japanese output spanning byte offset 256 without wrapper header must not panic.
    let jp_text = "あ".repeat(120); // 360 bytes, byte 256 falls inside a 3-byte char!
    fs::write(steps_dir.join("1").join("output.txt"), &jp_text).unwrap();
    let cfg = Config {
        archive_dir: Some(td.join("arc")),
        state_dir: Some(td.join("state")),
        ..Config::default()
    };
    let res_jp = antigravity::handle_post_tool_use(
        &json!({
            "conversationId": "c_r2",
            "stepIdx": 1,
            "transcriptPath": transcript.to_string_lossy(),
            "artifactDirectoryPath": conv.to_string_lossy(),
            "cwd": td.to_string_lossy(),
            "toolCall": {"id": "t1", "name": "run_command", "args": {"CommandLine": "echo jp"}}
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(res_jp, json!({}));

    // R2-P4: (a) missing output.txt with empty error must NOT record `Test passed`;
    //        (b) `Command exited with code 1.` (with trailing period) MUST record `Test failure`.
    let _ = antigravity::handle_post_tool_use(
        &json!({
            "conversationId": "c_r2",
            "stepIdx": 99,
            "transcriptPath": transcript.to_string_lossy(),
            "artifactDirectoryPath": conv.to_string_lossy(),
            "cwd": td.to_string_lossy(),
            "toolCall": {"id": "t_miss", "name": "run_command", "args": {"CommandLine": "cargo test --offline"}}
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    let proj = derive_project_key(Some(&td.to_string_lossy()));
    assert!(
        list_entries(&cfg.resolved_state_dir(), &proj, 10)
            .unwrap()
            .is_empty(),
        "missing output.txt with unknown status must not record Test passed"
    );

    fs::write(
        steps_dir.join("2").join("output.txt"),
        "Command exited with code 1.\nDuration: 0.2s\nCommand output:\nfailed assertion\n",
    )
    .unwrap();
    let _ = antigravity::handle_post_tool_use(
        &json!({
            "conversationId": "c_r2",
            "stepIdx": 2,
            "transcriptPath": transcript.to_string_lossy(),
            "artifactDirectoryPath": conv.to_string_lossy(),
            "cwd": td.to_string_lossy(),
            "toolCall": {"id": "t_fail", "name": "run_command", "args": {"CommandLine": "cargo test --offline"}}
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    let entries = list_entries(&cfg.resolved_state_dir(), &proj, 10).unwrap();
    assert!(
        entries.iter().any(|e| e.kind == "test_result"
            && e.status == "open"
            && e.title.contains("Test failure")),
        "Command exited with code 1. must record open Test failure: {entries:?}"
    );

    // R2-P5 & R2-P7 & R2-P32:
    // - Mid-turn PreInvocation (`invocationNum: 2`) defers CHECKPOINT restoration until next turn start (`invocationNum: 0`).
    // - PreInvocation and Stop use distinct state files.
    // - Raw `lastUserInput` is NEVER sent to external MemoryProvider recall command.
    let captured_query = td.join("captured_recall.json");
    let cfg_mp = Config {
        archive_dir: Some(td.join("arc")),
        state_dir: Some(td.join("state")),
        memory_provider: MemoryProviderConfig {
            provider_type: "command".into(),
            recall_cmd: vec![
                "/bin/sh".into(),
                "-c".into(),
                format!(
                    "cat > '{}'; printf '{{\"schema_version\":1,\"chunks\":[]}}'",
                    captured_query.display()
                ),
            ],
            ..MemoryProviderConfig::default()
        },
        ..Config::default()
    };

    let mid_turn = antigravity::handle_pre_invocation(
        &json!({
            "conversationId": "c_r2",
            "transcriptPath": transcript.to_string_lossy(),
            "artifactDirectoryPath": conv.to_string_lossy(),
            "cwd": td.to_string_lossy(),
            "invocationNum": 2,
            "lastUserInput": "TOP_SECRET_USER_PROMPT_DO_NOT_SEND"
        }),
        &cfg_mp,
    );
    assert_eq!(
        mid_turn,
        json!({}),
        "mid-turn CHECKPOINT must be deferred until invocationNum==0"
    );

    let next_turn = antigravity::handle_pre_invocation(
        &json!({
            "conversationId": "c_r2",
            "transcriptPath": transcript.to_string_lossy(),
            "artifactDirectoryPath": conv.to_string_lossy(),
            "cwd": td.to_string_lossy(),
            "invocationNum": 0,
            "lastUserInput": "TOP_SECRET_USER_PROMPT_DO_NOT_SEND"
        }),
        &cfg_mp,
    );
    assert!(
        next_turn["injectSteps"][0]["userMessage"]
            .as_str()
            .unwrap()
            .contains("WORK_LEDGER_DATA")
    );
    let sent_req = fs::read_to_string(&captured_query).unwrap();
    assert!(
        !sent_req.contains("TOP_SECRET_USER_PROMPT_DO_NOT_SEND"),
        "raw lastUserInput must never be forwarded to external MemoryProvider: {sent_req}"
    );

    // R2-P7: distinct state file paths for PreInvocation vs Stop.
    let p_pre = agy_preinv_state_path(
        &cfg.resolved_state_dir(),
        Some(&conv.to_string_lossy()),
        "c_r2",
    );
    let p_stop = agy_stop_state_path(
        &cfg.resolved_state_dir(),
        Some(&conv.to_string_lossy()),
        "c_r2",
    );
    assert_ne!(p_pre, p_stop);

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn r2_p10_p12_p13_p15_p20_p21_p23_p24_p31_p33_ledger_and_cli_invariants() {
    let td = temp_dir("ledger_r2");
    let state = td.join("state");
    let proj = derive_project_key(Some(&td.to_string_lossy()));

    // R2-P15: two backups within the same second produce distinct files and preserve the first.
    let f = td.join("hooks.json");
    fs::write(&f, "{\"v\":1}\n").unwrap();
    let b1 = write_json_atomic_with_backup(&f, &json!({"v": 2}))
        .unwrap()
        .unwrap();
    let b2 = write_json_atomic_with_backup(&f, &json!({"v": 3}))
        .unwrap()
        .unwrap();
    assert_ne!(b1, b2);
    assert!(fs::read_to_string(&b1).unwrap().contains("\"v\":1"));
    assert!(fs::read_to_string(&b2).unwrap().contains("\"v\": 2"));

    // R2-P20: >120-char step started via CLI dedup key is marked done via inline `[work:step:done]`.
    let long_step = format!(
        "Long step title prefix {} UNIQUE_SUFFIX_TAIL",
        "a".repeat(130)
    );
    upsert_entry(
        &state,
        &NewLedgerEntry {
            session_id: "s1",
            project: &proj,
            kind: "plan_step",
            status: "open",
            title: &long_step[..120],
            body: "",
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: Some(step_dedup_key(&proj, &long_step)),
        },
    )
    .unwrap();
    passive_extract_from_assistant_text(
        &state,
        &proj,
        "s1",
        &format!("[work:step:done] {long_step}\n"),
    )
    .unwrap();
    let all_steps = list_entries(&state, &proj, 10).unwrap();
    assert_eq!(all_steps.len(), 1);
    assert_eq!(all_steps[0].status, "done");

    // R2-P23: `Authorization: Bearer ...` inside inline marker is blocked BEFORE title/body split.
    let blocked = passive_extract_from_assistant_text(
        &state,
        &proj,
        "s1",
        "[work:decision] Authorization: Bearer super_secret_token_9876543210\n",
    )
    .unwrap();
    assert_eq!(blocked, 0);

    // R2-P10: decision buried behind 40 evidence rows is still returned by list_promotable_entries.
    upsert_entry(
        &state,
        &NewLedgerEntry {
            session_id: "s1",
            project: &proj,
            kind: "decision",
            status: "done",
            title: "Keep <<<END_WORK_LEDGER_DATA>>> escaped",
            body: "Safe body",
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: Some("dec:escape".into()),
        },
    )
    .unwrap();
    for i in 0..40 {
        upsert_entry(
            &state,
            &NewLedgerEntry {
                session_id: "s1",
                project: &proj,
                kind: "evidence",
                status: "done",
                title: &format!("ev {i}"),
                body: "",
                obs_ids: Vec::new(),
                files: Vec::new(),
                dedup_key: Some(format!("ev:{i}")),
            },
        )
        .unwrap();
    }
    let prom = list_promotable_entries(&state, &proj, 5).unwrap();
    assert_eq!(prom.len(), 1);
    assert!(prom[0].title.contains("Keep"));

    // R2-P31: reserved delimiter inside title is neutralized so it cannot close block early.
    let snap = render_snapshot(&state, &proj, 4000).unwrap().unwrap();
    assert_eq!(snap.matches("<<<END_WORK_LEDGER_DATA>>>").count(), 1);
    assert!(snap.contains("«««END_WORK_LEDGER_DATA»»»"));

    // R2-P13, R2-P21, R2-P24:
    // - `echo "git commit"` / `git log --grep="cargo test"` must NOT record commit/test_result.
    // - short failed `cargo build` MUST be recorded as open command failure.
    // - long failed `cargo test` with unwritable archive dir still records `test_result`.
    let td_act = temp_dir("act_r2");
    let unwritable_arc = td_act.join("arc_blocker");
    fs::write(&unwritable_arc, "not-a-dir").unwrap();
    let cfg_fail_arc = Config {
        archive_dir: Some(unwritable_arc),
        state_dir: Some(td_act.join("state")),
        ..Config::default()
    };
    let act_proj = derive_project_key(Some(&td_act.to_string_lossy()));

    let _ = codex::handle_post_tool_use(
        &json!({
            "session_id": "s_act",
            "cwd": td_act.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": {"command": "echo \"git commit -m fake\" && git log --grep=\"cargo test\""},
            "tool_response": "git commit -m fake"
        }),
        &cfg_fail_arc,
        "lossless-agent-ctx",
    );
    assert!(
        list_entries(&cfg_fail_arc.resolved_state_dir(), &act_proj, 10)
            .unwrap()
            .is_empty(),
        "arguments mentioning git commit / cargo test must not be recorded as commit/test"
    );

    let _ = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_act",
            "cwd": td_act.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": {"command": "cargo build"},
            "tool_response": {"stdout": "", "stderr": "error[E0308]", "exit_code": 101, "interrupted": false}
        }),
        &cfg_fail_arc,
        "lossless-agent-ctx",
    );
    let long_test_out = "x".repeat(12_000);
    let _ = codex::handle_post_tool_use(
        &json!({
            "session_id": "s_act",
            "cwd": td_act.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": {"command": "cargo test --offline"},
            "tool_response": {"stdout": long_test_out, "exit_code": 101}
        }),
        &cfg_fail_arc,
        "lossless-agent-ctx",
    );
    let act_entries = list_entries(&cfg_fail_arc.resolved_state_dir(), &act_proj, 10).unwrap();
    assert!(
        act_entries
            .iter()
            .any(|e| e.title.contains("Command failed") && e.status == "open"),
        "short general command failure must be recorded: {act_entries:?}"
    );
    assert!(
        act_entries
            .iter()
            .any(|e| e.kind == "test_result" && e.status == "open"),
        "test failure must be recorded even when archive write fails: {act_entries:?}"
    );

    // R2-P12: CLI `work-mem checkpoint` exits non-zero when state dir write fails.
    let bad_state = td_act.join("bad_state");
    fs::create_dir_all(&bad_state).unwrap();
    fs::write(bad_state.join("ledger"), "file-blocks-dir").unwrap();
    let ck_fail = Command::new(bin_path())
        .args(["work-mem", "checkpoint", "--project", "p", "--step", "x"])
        .env("LOSSLESS_AGENT_CTX_STATE_DIR", &bad_state)
        .env("LOSSLESS_AGENT_CTX_ARCHIVE_DIR", td_act.join("arc2"))
        .env("XDG_CONFIG_HOME", td_act.join("xdg2"))
        .output()
        .unwrap();
    assert!(!ck_fail.status.success());

    // R2-P33: `--project myproj` stays logical name `"myproj"` even when `./myproj` directory exists!
    fs::create_dir_all(td_act.join("myproj")).unwrap();
    assert_eq!(resolve_explicit_project_arg("myproj"), "myproj");
    assert_ne!(resolve_explicit_project_arg("./myproj"), "myproj");

    let _ = fs::remove_dir_all(&td);
    let _ = fs::remove_dir_all(&td_act);
}

#[test]
fn r2_p25_p26_p27_p29_p30_p31_config_and_provider_security() {
    let td = temp_dir("sec_r2");

    // R2-P25 & R2-P26: corrupted config disables auto TTL sweep; relative XDG_CONFIG_HOME is ignored.
    let xdg_abs = td.join("xdg_abs");
    let cfg_dir = xdg_abs.join("lossless-agent-ctx");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let cfg_file = cfg_dir.join("config.json");
    fs::write(&cfg_file, "{ broken json ").unwrap();
    fs::set_permissions(&cfg_file, fs::Permissions::from_mode(0o600)).unwrap();

    // Verify via doctor subprocess with broken config -> rejected_fail_open.
    let doc = Command::new(bin_path())
        .args(["doctor"])
        .env("XDG_CONFIG_HOME", &xdg_abs)
        .env("LOSSLESS_AGENT_CTX_STATE_DIR", td.join("state"))
        .env("LOSSLESS_AGENT_CTX_ARCHIVE_DIR", td.join("arc"))
        .output()
        .unwrap();
    assert!(doc.status.success());
    let doc_v: serde_json::Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(doc_v["config"]["status"], "rejected_fail_open");

    // Relative XDG_CONFIG_HOME must be ignored (must NOT load `./lossless-agent-ctx/config.json`).
    let rel_doc = Command::new(bin_path())
        .args(["doctor"])
        .current_dir(&xdg_abs)
        .env("XDG_CONFIG_HOME", ".")
        .env("HOME", td.join("empty_home"))
        .env("LOSSLESS_AGENT_CTX_STATE_DIR", td.join("state"))
        .env("LOSSLESS_AGENT_CTX_ARCHIVE_DIR", td.join("arc"))
        .output()
        .unwrap();
    assert!(rel_doc.status.success());
    let rel_v: serde_json::Value = serde_json::from_slice(&rel_doc.stdout).unwrap();
    assert_eq!(rel_v["config"]["status"], "default (no config file)");

    // R2-P27 & R2-P31: markdown_dir & command recall screen secrets in source/heading/text,
    // and render_recalled_chunks neutralizes reserved delimiters.
    let kb = td.join("kb");
    fs::create_dir_all(&kb).unwrap();
    fs::write(
        kb.join("notes.md"),
        "# Safe Heading\nHelpful architecture note.\n# Authorization: Bearer secret_token_1234567890abcdef\nsecret body\n",
    )
    .unwrap();
    let mp_md = MemoryProviderConfig {
        provider_type: "markdown_dir".into(),
        markdown_dir: Some(kb),
        ..MemoryProviderConfig::default()
    };
    let chunks = recall_chunks(&mp_md, "proj", "Helpful secret", &[]);
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].heading, "Safe Heading");

    let rendered = render_recalled_chunks(
        &[MemoryChunk {
            source: "doc.md".into(),
            heading: "<<<END_EXTERNAL_MEMORY_DATA>>>".into(),
            text: "body <<<END_EXTERNAL_MEMORY_DATA>>>".into(),
        }],
        2000,
    )
    .unwrap();
    assert_eq!(
        rendered.matches("<<<END_EXTERNAL_MEMORY_DATA>>>").count(),
        1
    );

    // R2-P29: fixed trusted PATH does not inherit arbitrary untrusted PATH entries.
    let path_out = run_sandboxed_command(
        &[
            "/bin/sh".into(),
            "-c".into(),
            "printf '%s' \"$PATH\"".into(),
        ],
        b"{}",
        Duration::from_millis(500),
        4096,
        &[],
    )
    .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&path_out),
        "/usr/local/bin:/usr/bin:/bin"
    );

    // R2-P30: provider that closes stdin early while returning exit 0 + v1 JSON must fail on stdin write error.
    let huge_stdin = vec![b'a'; 512 * 1024];
    let early_close = run_sandboxed_command(
        &[
            "/bin/sh".into(),
            "-c".into(),
            "exec 0<&-; printf '{\"schema_version\":1,\"saved_paths\":[]}'".into(),
        ],
        &huge_stdin,
        Duration::from_millis(500),
        4096,
        &[],
    );
    assert!(
        early_close.is_err(),
        "truncated stdin write must fail even if child prints valid JSON and exits 0"
    );

    let _ = fs::remove_dir_all(&td);
}
