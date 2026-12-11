use std::fs::{self, FileTimes, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lossless_agent_ctx::agents::compact::derive_project_key;
use lossless_agent_ctx::agents::{antigravity, claude, codex, write_json_atomic_with_backup};
use lossless_agent_ctx::config::{
    Config, MAX_MEMORY_PROMOTE_TIMEOUT_MS, MAX_MEMORY_RECALL_TIMEOUT_MS, MAX_MEMORY_RESPONSE_BYTES,
    MemoryProviderConfig,
};
use lossless_agent_ctx::core::archive::{
    GrepOptions, LinesOptions, archive_path_for, list_session_archives, recall_grep, recall_lines,
    record_observation, sweep_expired_archives,
};
use lossless_agent_ctx::core::citation::normalize_session_hash;
use lossless_agent_ctx::core::memory_provider::{
    promote_entries, recall_chunks, run_sandboxed_command,
};
use lossless_agent_ctx::core::work_ledger::{
    NewLedgerEntry, PruneOutcome, ledger_path_for, list_entries, prune_expired_ledgers,
    render_snapshot, search_entries, upsert_entry,
};
use lossless_agent_ctx::providers::markdown_dir;
use rustix::fs::{FlockOperation, OFlags, flock};
use serde_json::{Value, json};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "lac_r1_{name}_{}_{}",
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
    let f = OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open file for set_times");
    let times = FileTimes::new().set_modified(target_time);
    f.set_times(times).expect("set_times failed");
}

#[test]
fn p1_ttl_sweep_and_ledger_prune_respect_shared_lock_and_active_db() {
    let td = temp_dir("p1_ttl_lock");
    let arc_dir = td.join("arc");
    let state_dir = td.join("state");

    // Create two expired archive DBs: one active, one inactive.
    record_observation(
        &arc_dir,
        "sess_active",
        "claude",
        "Bash",
        "echo a",
        None,
        "body a",
    )
    .unwrap();
    record_observation(
        &arc_dir, "sess_old", "claude", "Bash", "echo b", None, "body b",
    )
    .unwrap();
    let (active_hash, active_db) = archive_path_for(&arc_dir, "sess_active");
    let (_old_hash, old_db) = archive_path_for(&arc_dir, "sess_old");
    backdate_file(&active_db, 40);
    backdate_file(&old_db, 40);

    // While a reader/writer holds a shared lock on `.archive.lock`, sweep must NOT delete anything.
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(OFlags::CLOEXEC.bits() as i32)
        .open(arc_dir.join(".archive.lock"))
        .unwrap();
    flock(&lock_file, FlockOperation::LockShared).unwrap();
    assert_eq!(sweep_expired_archives(&arc_dir, 14, Some(&active_hash)), 0);
    assert!(old_db.exists());
    assert!(active_db.exists());
    flock(&lock_file, FlockOperation::Unlock).unwrap();
    drop(lock_file);

    // Once released, inactive expired DB is removed while active expired DB is preserved.
    assert_eq!(sweep_expired_archives(&arc_dir, 14, Some(&active_hash)), 1);
    assert!(!old_db.exists());
    assert!(active_db.exists());

    // Same synchronization test for Work Ledger prune.
    upsert_entry(
        &state_dir,
        &NewLedgerEntry {
            session_id: "s1",
            project: "old_proj",
            kind: "decision",
            status: "done",
            title: "old decision",
            body: "",
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: None,
        },
    )
    .unwrap();
    let (_, old_ledger) = ledger_path_for(&state_dir, "old_proj");
    backdate_file(&old_ledger, 60);

    let llock = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(OFlags::CLOEXEC.bits() as i32)
        .open(state_dir.join("ledger").join(".ledger.lock"))
        .unwrap();
    flock(&llock, FlockOperation::LockShared).unwrap();
    assert_eq!(
        prune_expired_ledgers(&state_dir, 30),
        Ok(PruneOutcome::BusySkipped)
    );
    assert!(old_ledger.exists());
    flock(&llock, FlockOperation::Unlock).unwrap();
    drop(llock);

    assert_eq!(
        prune_expired_ledgers(&state_dir, 30),
        Ok(PruneOutcome::Completed { removed: 1 })
    );
    assert!(!old_ledger.exists());

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn p2_command_metadata_secrets_prevent_archival_and_ledger_storage() {
    let td = temp_dir("p2_cmd_secret");
    let cfg = Config {
        archive_dir: Some(td.join("arc")),
        state_dir: Some(td.join("state")),
        ..Config::default()
    };
    let benign_long = (1..=350)
        .map(|i| format!("line {i:04}: benign output without any credential text 0123456789abcdef"))
        .collect::<Vec<_>>()
        .join("\n");
    let secret_cmd = format!(
        "echo {} --token ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        "x".repeat(300) // token appears past 240-char truncation point!
    );

    // Claude
    let cl_out = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_sec_cl",
            "cwd": td.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": {"command": secret_cmd},
            "tool_response": {"stdout": benign_long, "stderr": "", "interrupted": false}
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(cl_out, json!({}));

    // Codex
    let cx_out = codex::handle_post_tool_use(
        &json!({
            "session_id": "s_sec_cx",
            "cwd": td.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": {"command": secret_cmd},
            "tool_response": benign_long
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(cx_out, json!({}));

    // Neither archive DB nor Work Ledger should contain any records.
    assert!(
        list_session_archives(&cfg.resolved_archive_dir())
            .unwrap()
            .is_empty()
    );
    let proj = derive_project_key(Some(&td.to_string_lossy()));
    assert!(
        list_entries(&cfg.resolved_state_dir(), &proj, 10)
            .unwrap()
            .is_empty()
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn p3_p4_recall_grep_caps_first_oversized_line_and_lines_rejects_past_eof() {
    let td = temp_dir("p3_p4_recall");
    let arc_dir = td.join("arc");
    let huge_json = format!("{{\"needle\":\"HIT\",\"blob\":\"{}\"}}", "z".repeat(25_000));
    let stored = record_observation(
        &arc_dir,
        "s_huge",
        "claude",
        "Bash",
        "cat big.json",
        None,
        &huge_json,
    )
    .unwrap();

    // P3: even the very first matched line must respect max_chars and suggest --lines/--offset.
    let g = recall_grep(
        &arc_dir,
        "s_huge",
        &stored.obs_id,
        &GrepOptions {
            pattern: "HIT".into(),
            fixed_strings: true,
            ignore_case: false,
            context_lines: 0,
            max_chars: 1000,
        },
    )
    .unwrap();
    assert!(g.truncated);
    assert!(g.text.chars().count() <= 1000);
    let hint = g.next_hint.expect("must emit truncation hint");
    assert!(hint.contains("--lines=1:1") && hint.contains("--offset="));

    // P4: start_line past EOF returns Err instead of clamping to last line.
    let multi = (1..=10)
        .map(|i| format!("row {i}"))
        .collect::<Vec<_>>()
        .join("\n");
    let s10 =
        record_observation(&arc_dir, "s_10", "claude", "Bash", "seq 10", None, &multi).unwrap();
    let oob = recall_lines(
        &arc_dir,
        "s_10",
        &s10.obs_id,
        &LinesOptions {
            start_line: 20,
            end_line: 30,
            char_offset: 0,
            max_chars: 4000,
        },
    );
    assert!(oob.is_err());

    // Valid start_line with end_line past EOF still clamps end_line cleanly.
    let ok_clamp = recall_lines(
        &arc_dir,
        "s_10",
        &s10.obs_id,
        &LinesOptions {
            start_line: 9,
            end_line: 30,
            char_offset: 0,
            max_chars: 4000,
        },
    )
    .unwrap();
    assert!(ok_clamp.text.contains("9:row 9"));
    assert!(ok_clamp.text.contains("10:row 10"));

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn p5_p6_cli_prune_rejects_invalid_ttl_and_checkpoint_updates_step_done() {
    let td = temp_dir("p5_p6_cli");
    let state_dir = td.join("state");

    // Seed a 45-day-old ledger.
    upsert_entry(
        &state_dir,
        &NewLedgerEntry {
            session_id: "s1",
            project: "keep_me",
            kind: "decision",
            status: "done",
            title: "45d old decision",
            body: "",
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: None,
        },
    )
    .unwrap();
    let (_, ledger_db) = ledger_path_for(&state_dir, "keep_me");
    backdate_file(&ledger_db, 45);

    // P5: `--ttl-days 90d` and missing value must exit non-zero and NOT delete 45d-old DB.
    let arc_dir = td.join("arc");
    let xdg_cfg = td.join("xdg_cfg");
    let bad1 = Command::new(bin_path())
        .args(["work-mem", "prune", "--ttl-days", "90d"])
        .env("LOSSLESS_AGENT_CTX_STATE_DIR", &state_dir)
        .env("LOSSLESS_AGENT_CTX_ARCHIVE_DIR", &arc_dir)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .output()
        .unwrap();
    assert!(!bad1.status.success());
    assert!(ledger_db.exists(), "invalid --ttl-days must not prune DB");

    let bad2 = Command::new(bin_path())
        .args(["work-mem", "prune", "--ttl-days"])
        .env("LOSSLESS_AGENT_CTX_STATE_DIR", &state_dir)
        .env("LOSSLESS_AGENT_CTX_ARCHIVE_DIR", &arc_dir)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .output()
        .unwrap();
    assert!(!bad2.status.success());
    assert!(
        ledger_db.exists(),
        "missing --ttl-days value must not prune DB"
    );

    // P6: `--step` followed by `--step-done` with same title updates single row to done.
    let st1 = Command::new(bin_path())
        .args([
            "work-mem",
            "checkpoint",
            "--project",
            "step_proj",
            "--session-id",
            "s1",
            "--step",
            "Deploy release",
        ])
        .env("LOSSLESS_AGENT_CTX_STATE_DIR", &state_dir)
        .env("LOSSLESS_AGENT_CTX_ARCHIVE_DIR", &arc_dir)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .status()
        .unwrap();
    assert!(st1.success());

    let st2 = Command::new(bin_path())
        .args([
            "work-mem",
            "checkpoint",
            "--project",
            "step_proj",
            "--session-id",
            "s1",
            "--step-done",
            "Deploy release",
        ])
        .env("LOSSLESS_AGENT_CTX_STATE_DIR", &state_dir)
        .env("LOSSLESS_AGENT_CTX_ARCHIVE_DIR", &arc_dir)
        .env("XDG_CONFIG_HOME", &xdg_cfg)
        .status()
        .unwrap();
    assert!(st2.success());

    let items = list_entries(&state_dir, "step_proj", 10).unwrap();
    assert_eq!(
        items.len(),
        1,
        "step and step-done must update the same row"
    );
    assert_eq!(items[0].status, "done");
    let snap = render_snapshot(&state_dir, "step_proj", 3000).unwrap();
    assert!(
        snap.is_none(),
        "completed step must not appear as open step in snapshot"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn p7_same_basename_projects_get_distinct_ledgers() {
    let td = temp_dir("p7_distinct_proj");
    let dir_a = td.join("client_a").join("app");
    let dir_b = td.join("client_b").join("app");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    let key_a = derive_project_key(Some(&dir_a.to_string_lossy()));
    let key_b = derive_project_key(Some(&dir_b.to_string_lossy()));
    assert_ne!(key_a, key_b);

    let state = td.join("state");
    upsert_entry(
        &state,
        &NewLedgerEntry {
            session_id: "s1",
            project: &key_a,
            kind: "decision",
            status: "done",
            title: "Client A exclusive decision",
            body: "",
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: None,
        },
    )
    .unwrap();
    assert!(list_entries(&state, &key_b, 10).unwrap().is_empty());

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn p8_p10_p11_antigravity_confined_open_incremental_cursor_and_retry() {
    let td = temp_dir("p8_p10_p11_agy");
    let conv_root = td.join("conv1");
    let outside = td.join("outside_secret");
    fs::create_dir_all(conv_root.join(".system_generated").join("logs")).unwrap();
    fs::create_dir_all(outside.join("5")).unwrap();
    fs::write(
        outside.join("5").join("output.txt"),
        "SENSITIVE_OUTSIDE_FILE",
    )
    .unwrap();

    // P8: intermediate symlink `.system_generated/steps -> outside_secret` must be rejected.
    symlink(&outside, conv_root.join(".system_generated").join("steps")).unwrap();
    let transcript = conv_root
        .join(".system_generated")
        .join("logs")
        .join("transcript.jsonl");
    fs::write(&transcript, "").unwrap();

    assert!(
        antigravity::open_step_output_confined(
            Some(&transcript.to_string_lossy()),
            Some(&conv_root.to_string_lossy()),
            5,
        )
        .is_none(),
        "intermediate symlink escaping conversation root must be refused"
    );

    // Mismatched transcriptPath vs artifactDirectoryPath must also be refused.
    let other_root = td.join("conv2");
    fs::create_dir_all(other_root.join(".system_generated").join("steps").join("5")).unwrap();
    fs::write(
        other_root
            .join(".system_generated")
            .join("steps")
            .join("5")
            .join("output.txt"),
        "ok",
    )
    .unwrap();
    assert!(
        antigravity::open_step_output_confined(
            Some(&transcript.to_string_lossy()),
            Some(&other_root.to_string_lossy()),
            5,
        )
        .is_none(),
        "mismatched conversation roots must be refused"
    );

    // P10 & P11: Stop cursor does NOT advance past a row whose SQLite write fails, and succeeds on retry.
    let state_dir = td.join("state");
    let ledger_blocker = state_dir.join("ledger");
    fs::create_dir_all(&state_dir).unwrap();
    // Place a regular file at `state/ledger` so `ensure_private_dir` fails deterministically!
    fs::write(&ledger_blocker, "not-a-dir").unwrap();

    fs::write(
        &transcript,
        "{\"step_index\":1,\"type\":\"PLANNER_RESPONSE\",\"content\":\"[work:decision] Retryable decision\"}\n",
    )
    .unwrap();

    let cfg = Config {
        archive_dir: Some(td.join("arc")),
        state_dir: Some(state_dir.clone()),
        ..Config::default()
    };
    let stop_payload = json!({
        "conversationId": "conv_retry",
        "transcriptPath": transcript.to_string_lossy(),
        "artifactDirectoryPath": conv_root.to_string_lossy(),
        "cwd": td.to_string_lossy()
    });
    antigravity::handle_stop(&stop_payload, &cfg);

    // Remove the obstruction and re-run Stop -> previously failed row must now be extracted!
    fs::remove_file(&ledger_blocker).unwrap();
    antigravity::handle_stop(&stop_payload, &cfg);

    let proj = derive_project_key(Some(&td.to_string_lossy()));
    let entries = list_entries(&state_dir, &proj, 10).unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.title.contains("Retryable decision")),
        "failed row must be retried on subsequent Stop: {entries:?}"
    );

    // Append a second line and verify incremental processing picks it up without duplicating step 1.
    let mut f = OpenOptions::new().append(true).open(&transcript).unwrap();
    use std::io::Write;
    writeln!(
        f,
        "{{\"step_index\":2,\"type\":\"PLANNER_RESPONSE\",\"content\":\"[work:decision] Appended decision\"}}"
    )
    .unwrap();
    antigravity::handle_stop(&stop_payload, &cfg);
    let entries2 = list_entries(&state_dir, &proj, 10).unwrap();
    assert_eq!(entries2.len(), 2);

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn p12_p13_p14_p17_private_mode_co_located_hooks_quoted_paths_and_codex_doctor() {
    let td = temp_dir("p12_p13_p14_p17");

    // P12: atomic JSON rewrite preserves 0600 mode (does not loosen to 0644).
    let priv_json = td.join("private_settings.json");
    fs::write(&priv_json, "{}\n").unwrap();
    fs::set_permissions(&priv_json, fs::Permissions::from_mode(0o600)).unwrap();
    let bak = write_json_atomic_with_backup(&priv_json, &json!({"ok": true}))
        .unwrap()
        .unwrap();
    assert_eq!(fs::metadata(&priv_json).unwrap().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(&bak).unwrap().mode() & 0o777, 0o600);

    // P13 & P14: copy shipped binary into a directory WITH SPACES, install/uninstall for all 3 CLIs,
    // verify quoted commands execute via `/bin/sh -c`, and verify co-located user hooks survive.
    let space_dir = td.join("my tools dir");
    fs::create_dir_all(&space_dir).unwrap();
    let spaced_bin = space_dir.join("lossless-agent-ctx");
    fs::copy(bin_path(), &spaced_bin).unwrap();
    fs::set_permissions(&spaced_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let fake_home = td.join("home");
    let claude_dir = fake_home.join(".claude");
    let codex_dir = fake_home.join(".codex");
    fs::create_dir_all(&claude_dir).unwrap();
    fs::create_dir_all(&codex_dir).unwrap();

    // Pre-populate Claude & Codex with a shared matcher group containing BOTH a user hook and an old owned hook.
    fs::write(
        claude_dir.join("settings.json"),
        serde_json::to_string_pretty(&json!({
            "hooks": {
                "PostToolUse": [{
                    "matcher": "Bash",
                    "hooks": [
                        {"type": "command", "command": "/usr/bin/true user-claude-hook"},
                        {"type": "command", "command": "/old/lossless-agent-ctx hook --agent claude"}
                    ]
                }]
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        codex_dir.join("hooks.json"),
        serde_json::to_string_pretty(&json!({
            "hooks": {
                "PostToolUse": [{
                    "matcher": "^Bash$",
                    "hooks": [
                        {"type": "command", "command": "/usr/bin/true user-codex-hook"},
                        {"type": "command", "command": "/old/lossless-agent-ctx hook --agent codex"},
                        {"type": "command", "command": "/usr/bin/true trailing-codex-hook"}
                    ]
                }]
            }
        }))
        .unwrap(),
    )
    .unwrap();
    // Codex config.toml with only post_tool_use trusted hash recorded (missing session_start/stop).
    let hooks_path_str = codex_dir.join("hooks.json").display().to_string();
    fs::write(
        codex_dir.join("config.toml"),
        format!(
            "tool_output_token_limit = 80000\n\n[hooks.state.\"{hooks_path_str}:post_tool_use:0:1\"]\ntrusted_hash = \"sha256:stale\"\n"
        ),
    )
    .unwrap();

    for agent in ["claude", "codex", "antigravity"] {
        let out = Command::new(&spaced_bin)
            .args(["install", "--agent", agent])
            .env("HOME", &fake_home)
            .env("CLAUDE_CONFIG_DIR", &claude_dir)
            .env("CODEX_HOME", &codex_dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "install {agent} failed: {:?}", out);
    }

    // Verify user hooks survived in Claude & Codex.
    let cl_json: Value =
        serde_json::from_str(&fs::read_to_string(claude_dir.join("settings.json")).unwrap())
            .unwrap();
    let cl_str = cl_json.to_string();
    assert!(
        cl_str.contains("user-claude-hook"),
        "Claude co-located user hook lost"
    );

    let cx_json: Value =
        serde_json::from_str(&fs::read_to_string(codex_dir.join("hooks.json")).unwrap()).unwrap();
    let cx_str = cx_json.to_string();
    assert!(
        cx_str.contains("user-codex-hook"),
        "Codex co-located user hook lost"
    );
    assert!(
        cx_str.contains("trailing-codex-hook"),
        "Codex trailing user hook lost"
    );

    // Verify the installed command with spaces actually runs through `/bin/sh -c`!
    let agy_json: Value = serde_json::from_str(
        &fs::read_to_string(fake_home.join(".gemini/config/hooks.json")).unwrap(),
    )
    .unwrap();
    let installed_cmd = agy_json["lossless-agent-ctx"]["PostToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert!(
        installed_cmd.contains("'"),
        "spaced exe path must be shell-quoted: {installed_cmd}"
    );
    let sh_res = Command::new("/bin/sh")
        .args(["-c", installed_cmd])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(
        sh_res.status.success(),
        "quoted command failed in /bin/sh: {installed_cmd}"
    );
    assert_eq!(String::from_utf8_lossy(&sh_res.stdout).trim(), "{}");

    // P17: doctor reports missing trust when session_start/stop lack hashes (and opaque hash when all present).
    let doc = Command::new(&spaced_bin)
        .args(["doctor"])
        .env("HOME", &fake_home)
        .env("CLAUDE_CONFIG_DIR", &claude_dir)
        .env("CODEX_HOME", &codex_dir)
        .output()
        .unwrap();
    assert!(doc.status.success());
    let doc_json: Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(doc_json["agents"]["codex"]["trust_verification"], "missing");

    // Uninstall Codex must keep both user hooks and emit shift warning (owned hook was before trailing user hook).
    let un = Command::new(&spaced_bin)
        .args(["uninstall", "--agent", "codex"])
        .env("HOME", &fake_home)
        .env("CODEX_HOME", &codex_dir)
        .output()
        .unwrap();
    assert!(un.status.success());
    let un_stdout = String::from_utf8_lossy(&un.stdout);
    assert!(
        un_stdout.contains("WARNING"),
        "must warn on index shift: {un_stdout}"
    );
    let cx_after: Value =
        serde_json::from_str(&fs::read_to_string(codex_dir.join("hooks.json")).unwrap()).unwrap();
    assert!(cx_after.to_string().contains("user-codex-hook"));
    assert!(cx_after.to_string().contains("trailing-codex-hook"));

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn p15_claude_grep_requires_explicit_content_mode_and_preserves_num_lines() {
    let td = temp_dir("p15_grep");
    let cfg = Config {
        archive_dir: Some(td.join("arc")),
        state_dir: Some(td.join("state")),
        ..Config::default()
    };
    let big_content = (1..=350)
        .map(|i| format!("src/a.rs:{i}: let x = \"padding_value_0123456789abcdef\";"))
        .collect::<Vec<_>>()
        .join("\n");

    // Missing `mode` must pass through untouched.
    let no_mode = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_grep",
            "tool_name": "Grep",
            "tool_input": {"pattern": "padding"},
            "tool_response": {"content": big_content, "numLines": 350, "numFiles": 1, "filenames": ["src/a.rs"]}
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(no_mode, json!({}));

    // Explicit `mode: "content"` replaces ONLY `content`, preserving original `numLines: 350`.
    let with_mode = claude::handle_post_tool_use(
        &json!({
            "session_id": "s_grep",
            "tool_name": "Grep",
            "tool_input": {"pattern": "padding"},
            "tool_response": {"mode": "content", "content": big_content, "numLines": 350, "numFiles": 1, "filenames": ["src/a.rs"]}
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    let upd = &with_mode["hookSpecificOutput"]["updatedToolOutput"];
    assert!(upd["content"].as_str().unwrap().starts_with("[arc] "));
    assert_eq!(upd["numLines"], 350);
    assert_eq!(upd["numFiles"], 1);
    assert_eq!(upd["mode"], "content");

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn p16_p18_p19_p20_p21_memory_provider_hardening() {
    let td = temp_dir("p16_to_p21");

    // P16: atomic markdown_dir promote leaves no temp files and is idempotent.
    let kb = td.join("kb");
    let entries = vec![lossless_agent_ctx::core::memory_provider::PromotableEntry {
        kind: "decision".into(),
        title: "Atomic write".into(),
        body: "Publish via hard_link".into(),
    }];
    let p1 = markdown_dir::promote(&kb, "proj", "abcdef1234567890", &entries).unwrap();
    let p2 = markdown_dir::promote(&kb, "proj", "abcdef1234567890", &entries).unwrap();
    assert_eq!(p1, p2);
    let tmp_leftovers: Vec<_> = fs::read_dir(&kb)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(tmp_leftovers.is_empty());

    // P21: spec ceilings enforced via MemoryProviderConfig helpers.
    let mut mp = MemoryProviderConfig {
        provider_type: "command".into(),
        recall_timeout_ms: 9_999,
        promote_timeout_ms: 15_000,
        max_response_bytes: 65_536,
        ..MemoryProviderConfig::default()
    };
    mp.normalize_bounds();
    assert_eq!(mp.recall_timeout_ms, MAX_MEMORY_RECALL_TIMEOUT_MS);
    assert_eq!(mp.promote_timeout_ms, MAX_MEMORY_PROMOTE_TIMEOUT_MS);
    assert_eq!(mp.max_response_bytes, MAX_MEMORY_RESPONSE_BYTES);

    // P19: relative executable path is rejected; cwd of spawned provider is `/`.
    let rel = run_sandboxed_command(
        &["sh".into(), "-c".into(), "echo ok".into()],
        b"{}",
        Duration::from_millis(500),
        4096,
        &[],
    );
    assert!(rel.is_err(), "bare relative command must be rejected");
    let cwd_out = run_sandboxed_command(
        &["/bin/sh".into(), "-c".into(), "cat >/dev/null; pwd".into()],
        b"{}",
        Duration::from_millis(500),
        4096,
        &[],
    )
    .unwrap();
    assert_eq!(String::from_utf8_lossy(&cwd_out).trim(), "/");

    // P18: schema_version missing or != 1 -> recall falls back to empty, promote returns Err.
    let mp_bad_ver = MemoryProviderConfig {
        provider_type: "command".into(),
        recall_cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            "cat >/dev/null; printf '{\"schema_version\":2,\"chunks\":[{\"source\":\"a\",\"text\":\"x\"}]}'"
                .into(),
        ],
        promote_cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            "cat >/dev/null; printf '{\"saved_paths\":[\"a.md\"]}'".into(), // missing schema_version
        ],
        ..MemoryProviderConfig::default()
    };
    assert!(recall_chunks(&mp_bad_ver, "proj", "q", &[]).is_empty());
    let sample_entry = lossless_agent_ctx::core::work_ledger::LedgerEntry {
        id: 1,
        session_id: "s1".into(),
        project: "proj".into(),
        kind: "decision".into(),
        status: "done".into(),
        title: "t".into(),
        body: "b".into(),
        obs_ids: Vec::new(),
        files: Vec::new(),
        created_unix: 0,
        updated_unix: 0,
    };
    assert!(promote_entries(&mp_bad_ver, "proj", &[sample_entry]).is_err());

    // P20: unified deadline kills descendant holding stdout open even after direct child exits.
    // Handshake: child spawns grandchild, writes its PID atomically, waits briefly so PID file exists
    // before exiting, while grandchild keeps stdout open and sleeps past the deadline.
    let pid_file = td.join("grandchild.pid");
    let script = format!(
        "(sleep 30) & gpid=$!; printf '%s\\n' \"$gpid\" > '{p}.tmp' && mv '{p}.tmp' '{p}'; exit 0",
        p = pid_file.display()
    );
    let t0 = std::time::Instant::now();
    let timed = run_sandboxed_command(
        &["/bin/sh".into(), "-c".into(), script],
        b"{}",
        Duration::from_millis(300),
        4096,
        &[],
    );
    let err_msg = timed.expect_err("descendant holding stdout past deadline must time out");
    assert!(
        err_msg.contains("timed out"),
        "expected timeout error, got: {err_msg}"
    );
    assert!(t0.elapsed() < Duration::from_secs(2));
    let pid_txt = fs::read_to_string(&pid_file).expect("grandchild handshake PID file must exist");
    let gpid = pid_txt.trim();
    assert!(!gpid.is_empty(), "grandchild PID must be recorded");
    // Poll boundedly until the grandchild is no longer a live (non-zombie) process.
    let check_deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut terminated = false;
    while std::time::Instant::now() < check_deadline {
        let ps = Command::new("/bin/ps")
            .args(["-o", "stat=", "-p", gpid])
            .output()
            .unwrap();
        let stat = String::from_utf8_lossy(&ps.stdout).trim().to_string();
        if !ps.status.success() || stat.is_empty() || stat.starts_with('Z') {
            terminated = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        terminated,
        "grandchild pid {gpid} must be terminated on timeout"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn p22_p23_p24_p25_work_ledger_priority_short_search_passive_results_and_session_handles() {
    let td = temp_dir("p22_to_p25");
    let cfg = Config {
        archive_dir: Some(td.join("arc")),
        state_dir: Some(td.join("state")),
        ..Config::default()
    };
    let state = cfg.resolved_state_dir();
    let proj = derive_project_key(Some(&td.to_string_lossy()));

    // P22 & P23: seed an old open blocker, open step, and short-term CJK decision, then bury under 550 evidence rows.
    upsert_entry(
        &state,
        &NewLedgerEntry {
            session_id: "sess_origin",
            project: &proj,
            kind: "blocker",
            status: "open",
            title: "Unresolved migration blocker",
            body: "Waiting for DBA",
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: Some("blk:1".into()),
        },
    )
    .unwrap();
    upsert_entry(
        &state,
        &NewLedgerEntry {
            session_id: "sess_origin",
            project: &proj,
            kind: "decision",
            status: "done",
            title: "古い鍵のローテーション方針",
            body: "PR 毎に検証",
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: Some("dec:old_key".into()),
        },
    )
    .unwrap();

    for i in 0..550 {
        upsert_entry(
            &state,
            &NewLedgerEntry {
                session_id: "sess_noise",
                project: &proj,
                kind: "evidence",
                status: "done",
                title: &format!("Noise evidence {i}"),
                body: "filler entry",
                obs_ids: Vec::new(),
                files: Vec::new(),
                dedup_key: Some(format!("noise:{i}")),
            },
        )
        .unwrap();
    }

    // P22: snapshot still contains the unresolved blocker despite 550 newer evidence rows!
    let snap = render_snapshot(&state, &proj, 3000).unwrap().unwrap();
    assert!(snap.contains("Unresolved migration blocker"));

    // P23: 1-char & 2-char search finds the decision buried > 500 rows deep!
    let hits_kanji = search_entries(&state, &proj, "鍵", 5).unwrap();
    assert_eq!(hits_kanji.len(), 1);
    assert!(hits_kanji[0].title.contains("ローテーション"));
    let hits_pr = search_entries(&state, &proj, "PR", 5).unwrap();
    assert_eq!(hits_pr.len(), 1);

    // P24 & P25: short `git commit` (uncompressed) and long failed `cargo test` (compressed) with structured
    // host exit codes are BOTH recorded, and snapshot includes original session_id alongside obs_id.
    let _ = codex::handle_post_tool_use(
        &json!({
            "session_id": "sess_commit",
            "cwd": td.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": {"command": "git commit -m 'fix bug'"},
            "tool_response": {"stdout": "[main 1234567] fix bug\n 1 file changed", "exit_code": 0}
        }),
        &cfg,
        "lossless-agent-ctx",
    );

    let big_fail = (1..=350)
        .map(|i| format!("test case {i:04}: FAILED assertion_padding_0123456789abcdef"))
        .collect::<Vec<_>>()
        .join("\n");
    let cx_fail = codex::handle_post_tool_use(
        &json!({
            "session_id": "sess_past_test",
            "cwd": td.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": {"command": "cargo test --offline"},
            "tool_response": {"stdout": big_fail, "exit_code": 101}
        }),
        &cfg,
        "lossless-agent-ctx",
    );
    assert_eq!(cx_fail["decision"], "block");

    let all_recent = list_entries(&state, &proj, 20).unwrap();
    assert!(
        all_recent
            .iter()
            .any(|e| e.kind == "commit" && e.status == "done"),
        "short uncompressed git commit must be recorded"
    );
    assert!(
        all_recent
            .iter()
            .any(|e| e.kind == "test_result" && e.status == "open"),
        "long failed cargo test must record open test_result in addition to ARC evidence"
    );
    let ev = all_recent
        .iter()
        .find(|e| e.kind == "evidence" && e.session_id == "sess_past_test")
        .expect("evidence row");
    assert_eq!(
        ev.status, "open",
        "failed command evidence should have open status"
    );

    let snap2 = render_snapshot(&state, &proj, 4000).unwrap().unwrap();
    let expected_oid = &ev.obs_ids[0];
    assert!(
        snap2.contains(&format!(
            "--session-id=sess_past_test --obs-id={expected_oid}"
        )),
        "snapshot must carry originating session_id with obs_id:\n{snap2}"
    );
    // Confirm recall actually works with the session_id and obs_id emitted in the snapshot.
    assert_eq!(normalize_session_hash("sess_past_test").len(), 64);
    let rec = recall_grep(
        &cfg.resolved_archive_dir(),
        "sess_past_test",
        expected_oid,
        &GrepOptions {
            pattern: "test case 0200".into(),
            fixed_strings: true,
            ignore_case: false,
            context_lines: 0,
            max_chars: 4000,
        },
    )
    .unwrap();
    assert!(rec.text.contains("test case 0200"));

    let _ = fs::remove_dir_all(&td);
}
