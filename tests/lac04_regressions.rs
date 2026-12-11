use std::fs::{self, FileTimes};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::json;

use lossless_agent_ctx::agents::compact::derive_project_key;
use lossless_agent_ctx::agents::{antigravity, claude, codex};
use lossless_agent_ctx::config::Config;
use lossless_agent_ctx::core::archive::sweep_expired_archives_with_limit;
use lossless_agent_ctx::core::work_ledger::{
    CommandOutcome, list_entries, normalize_shell_command_for_dedup, passive_extract_from_tool,
};

fn temp_dir(label: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    p.push(format!(
        "lossless_agent_ctx_lac04_{label}_{}_{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&p).unwrap();
    p
}

fn test_config(base: &Path) -> Config {
    let mut cfg = Config {
        archive_dir: Some(base.join("arc")),
        state_dir: Some(base.join("state")),
        ..Config::default()
    };
    cfg.thresholds.bash = 10_000;
    cfg.thresholds.run_command = 10_000;
    cfg
}

fn set_mtime_days_ago(path: &Path, days: u64) {
    let old = SystemTime::now() - Duration::from_secs(days * 86_400);
    let f = fs::OpenOptions::new().write(true).open(path).unwrap();
    f.set_times(FileTimes::new().set_modified(old)).unwrap();
}

#[test]
fn shell_command_dedup_normalization_preserves_quotes_escapes_and_line_continuations() {
    // Unquoted horizontal whitespace collapses and trims
    assert_eq!(
        normalize_shell_command_for_dedup("cargo   test --lib"),
        "cargo test --lib"
    );
    assert_eq!(
        normalize_shell_command_for_dedup("  cargo\ttest\t\t--lib  "),
        "cargo test --lib"
    );

    // Double-quoted and single-quoted internal whitespace is preserved verbatim
    assert_ne!(
        normalize_shell_command_for_dedup(r#"pytest -k "a  b""#),
        normalize_shell_command_for_dedup(r#"pytest -k "a b""#)
    );
    assert_ne!(
        normalize_shell_command_for_dedup("pytest -k 'a  b'"),
        normalize_shell_command_for_dedup("pytest -k 'a b'")
    );
    assert_eq!(
        normalize_shell_command_for_dedup("  pytest   -k   \"a  b\"  "),
        r#"pytest -k "a  b""#
    );

    // Backslash-escaped spaces and chars are preserved verbatim
    assert_eq!(
        normalize_shell_command_for_dedup(r"pytest foo\ "),
        r"pytest foo\ "
    );
    assert_eq!(
        normalize_shell_command_for_dedup(r"pytest foo\   "),
        r"pytest foo\ "
    );
    assert_ne!(
        normalize_shell_command_for_dedup(r"pytest foo\ "),
        normalize_shell_command_for_dedup("pytest foo")
    );
    assert_eq!(
        normalize_shell_command_for_dedup(r"foo\  bar"),
        r"foo\  bar"
    );
    assert_eq!(
        normalize_shell_command_for_dedup(r"foo\   bar"),
        r"foo\  bar"
    );
    assert_ne!(
        normalize_shell_command_for_dedup(r"foo\  bar"),
        normalize_shell_command_for_dedup(r"foo\ bar")
    );

    // POSIX `\<LF>` line continuation outside quotes and inside double quotes is removed
    assert_eq!(
        normalize_shell_command_for_dedup("cargo \\\ntest --lib"),
        "cargo test --lib"
    );
    assert_eq!(
        normalize_shell_command_for_dedup("car\\\ngo  \\\n  test"),
        "cargo test"
    );
    assert_eq!(
        normalize_shell_command_for_dedup("pytest -k \"a\\\nb\""),
        r#"pytest -k "ab""#
    );
    // Single quotes do NOT treat `\<LF>` as a line continuation
    assert_eq!(
        normalize_shell_command_for_dedup("pytest -k 'a\\\nb'"),
        "pytest -k 'a\\\nb'"
    );

    // `\<CR><LF>` is NOT a POSIX/Bash line continuation and must be preserved verbatim
    assert_eq!(
        normalize_shell_command_for_dedup("cargo \\\r\ntest"),
        "cargo \\\r\ntest"
    );
    assert_ne!(
        normalize_shell_command_for_dedup("cargo \\\r\ntest"),
        normalize_shell_command_for_dedup("cargo test")
    );
    assert_eq!(
        normalize_shell_command_for_dedup("pytest -k \"a\\\r\nb\""),
        "pytest -k \"a\\\r\nb\""
    );

    // Newlines are command separators and are never merged into horizontal spaces
    assert_ne!(
        normalize_shell_command_for_dedup("echo a\necho b"),
        normalize_shell_command_for_dedup("echo a echo b")
    );
    assert_eq!(
        normalize_shell_command_for_dedup("  echo   a\necho   b  "),
        "echo a\necho b"
    );
}

#[test]
fn monorepo_cwd_isolates_test_and_cmdfail_dedup_across_packages_and_adapters() {
    let td = temp_dir("monorepo_cwd");
    let repo = td.join("monorepo");
    let pkg_a = repo.join("pkg-a");
    let pkg_b = repo.join("pkg-b");
    let pkg_a_link = td.join("pkg-a-link");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(&pkg_a).unwrap();
    fs::create_dir_all(&pkg_b).unwrap();
    symlink(&pkg_a, &pkg_a_link).unwrap();

    let cfg = test_config(&td);
    let state_dir = cfg.resolved_state_dir();
    let project = derive_project_key(pkg_a.to_str());
    assert_eq!(project, derive_project_key(pkg_b.to_str()));

    // 1. Claude adapter: same `cargo test` fails in pkg-a and pkg-b -> 2 independent entries
    for cwd in [&pkg_a, &pkg_b] {
        let payload = json!({
            "session_id": "s_mono",
            "tool_name": "Bash",
            "cwd": cwd.to_string_lossy(),
            "tool_input": { "command": "cargo   test --lib" },
            "tool_response": { "stdout": "test result: FAILED", "stderr": "", "exit_code": 1 }
        });
        let _ = claude::handle_post_tool_use(&payload, &cfg, "lossless-agent-ctx");
    }
    let after_both_fail: Vec<_> = list_entries(&state_dir, &project, 20)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "test_result")
        .collect();
    assert_eq!(
        after_both_fail.len(),
        2,
        "different package cwds in same monorepo must track test_result independently: {after_both_fail:?}"
    );
    assert!(after_both_fail.iter().all(|e| e.status == "open"));

    // 2. Re-run in pkg-a via symlinked path with normalized whitespace -> updates ONLY pkg-a to done
    let rerun_pkg_a = json!({
        "session_id": "s_mono",
        "tool_name": "Bash",
        "cwd": pkg_a_link.to_string_lossy(),
        "tool_input": { "command": "  cargo\ttest --lib  " },
        "tool_response": { "stdout": "test result: ok", "stderr": "", "exit_code": 0 }
    });
    let _ = claude::handle_post_tool_use(&rerun_pkg_a, &cfg, "lossless-agent-ctx");

    let after_rerun: Vec<_> = list_entries(&state_dir, &project, 20)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "test_result")
        .collect();
    assert_eq!(
        after_rerun.len(),
        2,
        "canonicalized symlink cwd + normalized whitespace must overwrite existing pkg-a entry: {after_rerun:?}"
    );
    assert_eq!(after_rerun.iter().filter(|e| e.status == "done").count(), 1);
    assert_eq!(after_rerun.iter().filter(|e| e.status == "open").count(), 1);

    // 3. Codex adapter: same `cmdfail` in pkg-a vs pkg-b stays distinct
    for cwd in [&pkg_a, &pkg_b] {
        let payload = json!({
            "session_id": "s_codex",
            "tool_name": "Bash",
            "cwd": cwd.to_string_lossy(),
            "tool_input": { "command": "cargo build" },
            "tool_response": { "stdout": "error[E0425]", "exit_code": 101 }
        });
        let _ = codex::handle_post_tool_use(&payload, &cfg, "lossless-agent-ctx");
    }
    let codex_fails: Vec<_> = list_entries(&state_dir, &project, 20)
        .unwrap()
        .into_iter()
        .filter(|e| e.session_id == "s_codex" && e.kind == "evidence")
        .collect();
    assert_eq!(
        codex_fails.len(),
        2,
        "codex cmdfail entries must be isolated per cwd: {codex_fails:?}"
    );

    // 4. Antigravity adapter: falls back to workspacePaths[0] when cwd is absent/empty
    let conv_root = td.join("agy_conv");
    let step1_dir = conv_root.join(".system_generated/steps/1");
    let step2_dir = conv_root.join(".system_generated/steps/2");
    fs::create_dir_all(&step1_dir).unwrap();
    fs::create_dir_all(&step2_dir).unwrap();
    fs::write(
        step1_dir.join("output.txt"),
        "Command exited with code 1\nCommand output:\nfailed in pkg-a\n",
    )
    .unwrap();
    fs::write(
        step2_dir.join("output.txt"),
        "Command exited with code 1\nCommand output:\nfailed in pkg-b\n",
    )
    .unwrap();

    let agy_a = json!({
        "conversationId": "s_agy",
        "artifactDirectoryPath": conv_root.to_string_lossy(),
        "stepIdx": 1,
        "workspacePaths": [pkg_a.to_string_lossy()],
        "toolCall": { "name": "run_command", "args": { "CommandLine": "cargo test" } }
    });
    let agy_b = json!({
        "conversationId": "s_agy",
        "artifactDirectoryPath": conv_root.to_string_lossy(),
        "stepIdx": 2,
        "cwd": "",
        "workspacePaths": [pkg_b.to_string_lossy()],
        "toolCall": { "name": "run_command", "args": { "CommandLine": "cargo test" } }
    });
    let _ = antigravity::handle_post_tool_use(&agy_a, &cfg, "lossless-agent-ctx");
    let _ = antigravity::handle_post_tool_use(&agy_b, &cfg, "lossless-agent-ctx");

    let agy_tests: Vec<_> = list_entries(&state_dir, &project, 20)
        .unwrap()
        .into_iter()
        .filter(|e| e.session_id == "s_agy" && e.kind == "test_result")
        .collect();
    assert_eq!(
        agy_tests.len(),
        2,
        "antigravity workspacePaths[0] fallback must isolate per-package test_result: {agy_tests:?}"
    );

    // 5. Direct unit check: None / empty cwd normalize identically, and exact non-existent cwd dedups
    passive_extract_from_tool(
        &state_dir,
        &project,
        "s_norm",
        "Bash",
        "pytest -q",
        None,
        CommandOutcome::Failed,
        None,
    );
    passive_extract_from_tool(
        &state_dir,
        &project,
        "s_norm",
        "Bash",
        "pytest   -q",
        None,
        CommandOutcome::Succeeded,
        Some(""),
    );
    let norm_rows: Vec<_> = list_entries(&state_dir, &project, 20)
        .unwrap()
        .into_iter()
        .filter(|e| e.session_id == "s_norm" && e.kind == "test_result")
        .collect();
    assert_eq!(norm_rows.len(), 1);
    assert_eq!(norm_rows[0].status, "done");

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn sweep_expired_archives_cursor_wraps_and_clears_beyond_scan_limit() {
    let td = temp_dir("sweep_cursor_small");
    let arc_dir = td.join("arc");
    fs::create_dir_all(&arc_dir).unwrap();

    // Create 15 strict 64-hex archives:
    //   00..10: fresh (not expired)
    //   10..14: expired (non-active -> must be deleted)
    //   14:     expired AND active (must NOT be deleted)
    let mut hashes = Vec::new();
    for i in 0..15u32 {
        let h = format!("{i:064x}");
        let db = arc_dir.join(format!("{h}.sqlite3"));
        fs::write(&db, b"dummy").unwrap();
        if i >= 10 {
            let wal = arc_dir.join(format!("{h}.sqlite3-wal"));
            fs::write(&wal, b"wal").unwrap();
            set_mtime_days_ago(&db, 30);
            set_mtime_days_ago(&wal, 30);
        }
        hashes.push(h);
    }
    let active_hash = hashes[14].clone();
    let cursor_path = arc_dir.join(".sweep_cursor");

    // Call 1 (limit 4): scans 0..4 (all fresh) -> 0 removed, cursor saved at hash[3] with mode 0600
    assert_eq!(
        sweep_expired_archives_with_limit(&arc_dir, 14, Some(&active_hash), 4),
        0
    );
    assert_eq!(fs::read_to_string(&cursor_path).unwrap(), hashes[3]);
    let cursor_mode = fs::symlink_metadata(&cursor_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(cursor_mode, 0o600);

    // Call 2 (limit 4): scans 4..8 (all fresh) -> 0 removed, cursor advances to hash[7]
    assert_eq!(
        sweep_expired_archives_with_limit(&arc_dir, 14, Some(&active_hash), 4),
        0
    );
    assert_eq!(fs::read_to_string(&cursor_path).unwrap(), hashes[7]);

    // Call 3 (limit 4): scans 8..12 -> deletes 10 & 11 (2 removed), cursor advances to hash[11]
    assert_eq!(
        sweep_expired_archives_with_limit(&arc_dir, 14, Some(&active_hash), 4),
        2
    );
    assert_eq!(fs::read_to_string(&cursor_path).unwrap(), hashes[11]);

    // Call 4 (limit 4): scans 12..15 -> deletes 12 & 13 (2 removed), skips active 14, reaches EOF -> removes cursor
    assert_eq!(
        sweep_expired_archives_with_limit(&arc_dir, 14, Some(&active_hash), 4),
        2
    );
    assert!(
        !cursor_path.exists(),
        ".sweep_cursor must be removed once the sorted list is scanned to completion"
    );

    // Verify all 10 fresh archives and the active expired archive survive, while expired 10..14 are gone
    for (i, h) in hashes.iter().enumerate() {
        let db = arc_dir.join(format!("{h}.sqlite3"));
        let wal = arc_dir.join(format!("{h}.sqlite3-wal"));
        if (10..14).contains(&i) {
            assert!(!db.exists(), "expired archive {i} should be removed");
            assert!(!wal.exists(), "expired wal {i} should be removed");
        } else {
            assert!(db.exists(), "archive {i} should remain");
        }
    }

    // Invalid cursor content is ignored safely and cleaned up on full scan (explicit budget avoids CI flake)
    fs::write(&cursor_path, "not-a-valid-64-hex-cursor").unwrap();
    assert_eq!(
        lossless_agent_ctx::core::archive::sweep_expired_archives_with_budget(
            &arc_dir,
            14,
            Some(&active_hash),
            64,
            4096,
            std::time::Duration::from_secs(10),
            None,
        ),
        0
    );
    assert!(!cursor_path.exists());

    // Symlink `.sweep_cursor` pointing mid-list must NOT be followed by O_NOFOLLOW read:
    // make hash[0] expired and point the symlink at hash[7]; if symlink were followed,
    // hash[0] would be skipped and removed == 0, failing this assertion.
    let db0 = arc_dir.join(format!("{}.sqlite3", hashes[0]));
    set_mtime_days_ago(&db0, 30);
    let outside = td.join("outside_cursor");
    fs::write(&outside, &hashes[7]).unwrap();
    symlink(&outside, &cursor_path).unwrap();
    let state_dir = td.join("state");
    assert_eq!(
        lossless_agent_ctx::core::archive::sweep_expired_archives_with_options(
            &arc_dir,
            14,
            Some(&active_hash),
            64,
            Some(&state_dir),
        ),
        1,
        "symlink .sweep_cursor must be ignored so expired hash[0] before symlink target is removed"
    );
    assert!(!db0.exists());
    assert_eq!(fs::read_to_string(&outside).unwrap(), hashes[7]);
    let metrics: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(state_dir.join("metrics.json")).unwrap()).unwrap();
    assert!(
        metrics["sweep_cursor_errors"].as_u64().unwrap_or(0) >= 1,
        "symlink .sweep_cursor must increment sweep_cursor_errors metric: {metrics}"
    );

    // Directory named `.sweep_cursor` must also record sweep_cursor_errors (not silently look missing)
    let _ = fs::remove_file(&cursor_path);
    fs::create_dir(&cursor_path).unwrap();
    let prev_errs = metrics["sweep_cursor_errors"].as_u64().unwrap_or(0);
    let _ = lossless_agent_ctx::core::archive::sweep_expired_archives_with_options(
        &arc_dir,
        14,
        Some(&active_hash),
        4,
        Some(&state_dir),
    );
    let metrics2: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(state_dir.join("metrics.json")).unwrap()).unwrap();
    assert!(
        metrics2["sweep_cursor_errors"].as_u64().unwrap_or(0) > prev_errs,
        "directory .sweep_cursor stall must be observable via sweep_cursor_errors: {metrics2}"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn sweep_expired_archives_handles_over_64_files_across_two_calls() {
    let td = temp_dir("sweep_cursor_72");
    let arc_dir = td.join("arc");
    fs::create_dir_all(&arc_dir).unwrap();

    // 72 archives (> MAX_SWEEP_SCAN_ENTRIES=64):
    //   00..66: fresh
    //   66..71: expired non-active (5 files)
    //   71:     expired active (must survive)
    let mut hashes = Vec::new();
    for i in 0..72u32 {
        let h = format!("{i:064x}");
        let db = arc_dir.join(format!("{h}.sqlite3"));
        fs::write(&db, b"dummy").unwrap();
        if i >= 66 {
            set_mtime_days_ago(&db, 30);
        }
        hashes.push(h);
    }
    let active_hash = hashes[71].clone();
    let cursor_path = arc_dir.join(".sweep_cursor");

    // Deterministic pagination test decoupled from host wall-clock jitter:
    // Call 1 (budget 64 entries, generous 10s duration) scans 00..64 -> 0 removed, cursor = hashes[63]
    // Call 2 scans 64..72 -> removes 66..71 (5 files), skips active 71, clears cursor.
    let removed1 = lossless_agent_ctx::core::archive::sweep_expired_archives_with_budget(
        &arc_dir,
        14,
        Some(&active_hash),
        64,
        4096,
        std::time::Duration::from_secs(10),
        None,
    );
    assert_eq!(removed1, 0);
    assert!(
        cursor_path.exists(),
        "72 archives (>64 limit) must persist .sweep_cursor after page 1"
    );
    assert_eq!(fs::read_to_string(&cursor_path).unwrap(), hashes[63]);

    let removed2 = lossless_agent_ctx::core::archive::sweep_expired_archives_with_budget(
        &arc_dir,
        14,
        Some(&active_hash),
        64,
        4096,
        std::time::Duration::from_secs(10),
        None,
    );
    assert_eq!(removed2, 5);
    assert!(!cursor_path.exists());
    assert!(arc_dir.join(format!("{active_hash}.sqlite3")).exists());
    for h in &hashes[66..71] {
        assert!(!arc_dir.join(format!("{h}.sqlite3")).exists());
    }

    // Controlled time-budget expiry (0ns budget): still scans at least 4 entries and advances cursor
    let td_time = temp_dir("sweep_zero_budget");
    let arc_time = td_time.join("arc");
    let state_time = td_time.join("state");
    fs::create_dir_all(&arc_time).unwrap();
    for i in 0..10u32 {
        let h = format!("{i:064x}");
        let db = arc_time.join(format!("{h}.sqlite3"));
        fs::write(&db, b"dummy").unwrap();
        set_mtime_days_ago(&db, 30);
    }
    let removed_zero = lossless_agent_ctx::core::archive::sweep_expired_archives_with_budget(
        &arc_time,
        14,
        None,
        64,
        4096,
        std::time::Duration::from_nanos(0),
        Some(&state_time),
    );
    assert_eq!(
        removed_zero, 4,
        "0ns budget still makes bounded 4-entry progress"
    );
    assert!(arc_time.join(".sweep_cursor").exists());

    // Enumeration budget exceeded with persistent fresh leading files:
    // Create 18 fresh files (never deleted) + 12 expired files = 30 total files,
    // with `max_enum_entries = 10` (< 18 fresh files). Even when fresh entries fill
    // the first enumeration window, `offset:<n>` cursor advancement must reach and
    // delete all 12 expired archives while preserving all 18 fresh archives.
    let td_enum = temp_dir("sweep_enum_budget");
    let arc_enum = td_enum.join("arc");
    let state_enum = td_enum.join("state");
    fs::create_dir_all(&arc_enum).unwrap();
    let mut fresh_paths = Vec::new();
    let mut expired_paths = Vec::new();
    for i in 0..30u32 {
        let h = format!("{i:064x}");
        let db = arc_enum.join(format!("{h}.sqlite3"));
        fs::write(&db, b"dummy").unwrap();
        if i >= 18 {
            set_mtime_days_ago(&db, 30);
            expired_paths.push(db);
        } else {
            fresh_paths.push(db);
        }
    }
    let mut total_enum_removed = 0usize;
    for _ in 0..20 {
        total_enum_removed += lossless_agent_ctx::core::archive::sweep_expired_archives_with_budget(
            &arc_enum,
            14,
            None,
            8,
            10, // strictly smaller than the 18 persistent fresh files
            std::time::Duration::from_secs(10),
            Some(&state_enum),
        );
        if total_enum_removed == 12 {
            break;
        }
    }
    assert_eq!(
        total_enum_removed, 12,
        "expired archives past max_enum_entries fresh leading entries must all be deleted"
    );
    for fp in &fresh_paths {
        assert!(fp.exists(), "fresh archive must survive: {}", fp.display());
    }
    for ep in &expired_paths {
        assert!(
            !ep.exists(),
            "expired archive must be deleted: {}",
            ep.display()
        );
    }
    let enum_metrics: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(state_enum.join("metrics.json")).unwrap())
            .unwrap();
    assert!(
        enum_metrics["sweep_enum_budget_exceeded"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    let _ = fs::remove_dir_all(&td_time);
    let _ = fs::remove_dir_all(&td_enum);
    let _ = fs::remove_dir_all(&td);
}

#[test]
fn round2_nested_quotes_whitespace_cwd_and_legacy_upgrade_reconciliation() {
    use lossless_agent_ctx::core::work_ledger::{NewLedgerEntry, render_snapshot, upsert_entry};

    // 1) Fail-closed shell normalization preserves whitespace inside command substitutions,
    //    parameter expansions with nested quotes, ANSI-C quotes, heredocs, and comments.
    let sub1 = r#"pytest "$(printf "a  b")""#;
    let sub2 = r#"pytest "$(printf "a b")""#;
    assert_eq!(normalize_shell_command_for_dedup(sub1), sub1);
    assert_ne!(
        normalize_shell_command_for_dedup(sub1),
        normalize_shell_command_for_dedup(sub2)
    );
    let param1 = r#"pytest "${TARGET:-"a  b"}""#;
    let param2 = r#"pytest "${TARGET:-"a b"}""#;
    assert_eq!(normalize_shell_command_for_dedup(param1), param1);
    assert_ne!(
        normalize_shell_command_for_dedup(param1),
        normalize_shell_command_for_dedup(param2)
    );
    let cmt1 = "pytest # comment \\\necho hi";
    let cmt2 = "pytest # comment echo hi";
    assert_eq!(normalize_shell_command_for_dedup(cmt1), cmt1);
    assert_ne!(
        normalize_shell_command_for_dedup(cmt1),
        normalize_shell_command_for_dedup(cmt2)
    );
    let ansic1 = r#"pytest $'a\'  b'"#;
    let ansic2 = r#"pytest $'a\' b'"#;
    assert_eq!(normalize_shell_command_for_dedup(ansic1), ansic1);
    assert_ne!(
        normalize_shell_command_for_dedup(ansic1),
        normalize_shell_command_for_dedup(ansic2)
    );
    let hdoc1 = "cat <<EOF\na  b\nEOF";
    let hdoc2 = "cat <<EOF\na b\nEOF";
    assert_eq!(normalize_shell_command_for_dedup(hdoc1), hdoc1);
    assert_ne!(
        normalize_shell_command_for_dedup(hdoc1),
        normalize_shell_command_for_dedup(hdoc2)
    );
    // Split heredoc operator across POSIX line continuation (`<\<LF><`) must also stay verbatim
    let split_hdoc1 = "cat <\\\n<EOF\na  b\nEOF";
    let split_hdoc2 = "cat <\\\n<EOF\na b\nEOF";
    assert_eq!(normalize_shell_command_for_dedup(split_hdoc1), split_hdoc1);
    assert_ne!(
        normalize_shell_command_for_dedup(split_hdoc1),
        normalize_shell_command_for_dedup(split_hdoc2)
    );
    // Bash extglob / bracket patterns preserve inner spaces verbatim
    let ext1 = "pytest @(foo  bar|baz)";
    let ext2 = "pytest @(foo bar|baz)";
    assert_eq!(normalize_shell_command_for_dedup(ext1), ext1);
    assert_ne!(
        normalize_shell_command_for_dedup(ext1),
        normalize_shell_command_for_dedup(ext2)
    );
    let brk1 = "pytest [a  b]";
    let brk2 = "pytest [a b]";
    assert_eq!(normalize_shell_command_for_dedup(brk1), brk1);
    assert_ne!(
        normalize_shell_command_for_dedup(brk1),
        normalize_shell_command_for_dedup(brk2)
    );

    // 2) Working directory names with trailing/leading whitespace stay distinct, and restored
    //    snapshots include safe repo-relative package labels so each package result is identifiable.
    let td = temp_dir("round2_cwd_legacy");
    let state_dir = td.join("state");
    let repo = td.join("mono");
    let pkg_plain = repo.join("pkg");
    let pkg_space = repo.join("pkg ");
    let pkg_b = repo.join("packages").join("b");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(&pkg_plain).unwrap();
    fs::create_dir_all(&pkg_space).unwrap();
    fs::create_dir_all(&pkg_b).unwrap();
    let project = repo.to_string_lossy().to_string();

    passive_extract_from_tool(
        &state_dir,
        &project,
        "s-ws",
        "Bash",
        "cargo test",
        None,
        CommandOutcome::Failed,
        Some(pkg_plain.to_str().unwrap()),
    );
    passive_extract_from_tool(
        &state_dir,
        &project,
        "s-ws",
        "Bash",
        "cargo test",
        None,
        CommandOutcome::Failed,
        Some(pkg_space.to_str().unwrap()),
    );
    passive_extract_from_tool(
        &state_dir,
        &project,
        "s-ws",
        "Bash",
        "cargo test",
        None,
        CommandOutcome::Succeeded,
        Some(pkg_b.to_str().unwrap()),
    );
    let ws_entries: Vec<_> = list_entries(&state_dir, &project, 10)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "test_result")
        .collect();
    assert_eq!(
        ws_entries.len(),
        3,
        "`pkg`, `pkg `, and `packages/b` must not collide in dedup key"
    );
    let snap = render_snapshot(&state_dir, &project, 4000)
        .unwrap()
        .expect("snapshot present");
    assert!(
        snap.contains("Test failure [pkg]: cargo test"),
        "snapshot should identify failing package: {snap}"
    );
    assert!(
        snap.contains("Test passed [packages/b]: cargo test"),
        "snapshot should identify passing package: {snap}"
    );

    // 3) Pre-upgrade legacy row (no cwd in dedup hash) is NEVER overwritten even when re-run at
    //    repo root or with whitespace variations; it is preserved and distinguished as `legacy`.
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"cargo  test --workspace");
    let legacy_hash_ws: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();

    // Case A: repo root rerun with normalized single space still identifies and preserves legacy row
    let state_a = td.join("state_a");
    upsert_entry(
        &state_a,
        &NewLedgerEntry {
            session_id: "s-upg",
            project: &project,
            kind: "test_result",
            status: "open",
            title: "Test failure: cargo  test --workspace",
            body: "cargo  test --workspace",
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: Some(format!("test:s-upg:{legacy_hash_ws}")),
        },
    )
    .unwrap();
    passive_extract_from_tool(
        &state_a,
        &project,
        "s-upg",
        "Bash",
        "cargo test --workspace",
        None,
        CommandOutcome::Succeeded,
        Some(repo.to_str().unwrap()),
    );
    let rows_a: Vec<_> = list_entries(&state_a, &project, 10)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "test_result")
        .collect();
    assert_eq!(
        rows_a.len(),
        2,
        "legacy row with unknown cwd must not be overwritten by root rerun: {rows_a:?}"
    );
    assert!(rows_a.iter().any(|e| e.status == "done"));
    assert!(
        rows_a
            .iter()
            .any(|e| e.status == "legacy" && e.title.contains("(legacy: cwd unknown)"))
    );

    // Case B: cmdfail legacy row is likewise preserved as `legacy` when re-run in same session
    let mut hc = Sha256::new();
    hc.update(b"cargo  build");
    let legacy_cmdfail_hash: String = hc.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let state_b = td.join("state_b");
    upsert_entry(
        &state_b,
        &NewLedgerEntry {
            session_id: "s-upg2",
            project: &project,
            kind: "evidence",
            status: "open",
            title: "Command failed (Bash): cargo  build",
            body: "tool=Bash status=failed cmd=cargo  build",
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: Some(format!("cmdfail:s-upg2:{legacy_cmdfail_hash}")),
        },
    )
    .unwrap();
    passive_extract_from_tool(
        &state_b,
        &project,
        "s-upg2",
        "Bash",
        "cargo build",
        None,
        CommandOutcome::Failed,
        Some(pkg_plain.to_str().unwrap()),
    );
    let rows_b: Vec<_> = list_entries(&state_b, &project, 10)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "evidence")
        .collect();
    assert_eq!(rows_b.len(), 2);
    assert!(
        rows_b
            .iter()
            .any(|e| e.status == "open" && e.title.contains("[pkg]"))
    );
    assert!(
        rows_b
            .iter()
            .any(|e| e.status == "legacy" && e.title.contains("(legacy: cwd unknown)"))
    );

    // Case C: truncated legacy cmdfail body (>180 chars) is still matched via full raw command hash
    let long_cmd = format!("cargo build --features {}", "feat_".repeat(50));
    let mut hl = Sha256::new();
    hl.update(long_cmd.as_bytes());
    let legacy_long_hash: String = hl.finalize().iter().map(|b| format!("{b:02x}")).collect();
    let truncated_body = format!("tool=Bash status=failed cmd={}", &long_cmd[..180]);
    let state_c = td.join("state_c");
    upsert_entry(
        &state_c,
        &NewLedgerEntry {
            session_id: "s-upg3",
            project: &project,
            kind: "evidence",
            status: "open",
            title: "Command failed (Bash): cargo build --features ...",
            body: &truncated_body,
            obs_ids: Vec::new(),
            files: Vec::new(),
            dedup_key: Some(format!("cmdfail:s-upg3:{legacy_long_hash}")),
        },
    )
    .unwrap();
    passive_extract_from_tool(
        &state_c,
        &project,
        "s-upg3",
        "Bash",
        &long_cmd,
        None,
        CommandOutcome::Failed,
        Some(pkg_plain.to_str().unwrap()),
    );
    let rows_c: Vec<_> = list_entries(&state_c, &project, 10)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "evidence")
        .collect();
    assert_eq!(rows_c.len(), 2);
    assert!(
        rows_c
            .iter()
            .any(|e| e.status == "legacy" && e.title.contains("(legacy: cwd unknown)")),
        "truncated legacy cmdfail must be matched by full raw command hash: {rows_c:?}"
    );

    // Case D: length-prefixed cwd/cmd encoding prevents `\x1f` boundary collision
    let state_d = td.join("state_d");
    passive_extract_from_tool(
        &state_d,
        &project,
        "s-sep",
        "Bash",
        "b",
        None,
        CommandOutcome::Failed,
        Some("a\x1fc"),
    );
    passive_extract_from_tool(
        &state_d,
        &project,
        "s-sep",
        "Bash",
        "c\x1fb",
        None,
        CommandOutcome::Failed,
        Some("a"),
    );
    let rows_d: Vec<_> = list_entries(&state_d, &project, 10)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "evidence")
        .collect();
    assert_eq!(rows_d.len(), 2, "0x1f inside cwd/cmd must never collide");

    // Case E: Codex per-command `tool_input.workdir` (relative & absolute) isolates monorepo packages
    //         while still keying the ledger to the session's `cwd` project.
    let state_e = td.join("state_e");
    let cfg_e = Config {
        archive_dir: Some(td.join("arc_e")),
        state_dir: Some(state_e.clone()),
        ..Config::default()
    };
    let project_e = fs::canonicalize(&repo)
        .unwrap()
        .to_string_lossy()
        .to_string();
    let codex_fail_a = json!({
        "tool_name": "Bash",
        "session_id": "s-codex-wd",
        "cwd": repo.to_str().unwrap(),
        "tool_input": { "command": "cargo test", "workdir": "pkg" },
        "tool_response": { "exit_code": 1, "stdout": "FAILED" }
    });
    let codex_pass_b = json!({
        "tool_name": "Bash",
        "session_id": "s-codex-wd",
        "cwd": repo.to_str().unwrap(),
        "tool_input": { "command": "cargo test", "workdir": pkg_b.to_str().unwrap() },
        "tool_response": { "exit_code": 0, "stdout": "ok" }
    });
    let _ = codex::handle_post_tool_use(&codex_fail_a, &cfg_e, "lossless-agent-ctx");
    let _ = codex::handle_post_tool_use(&codex_pass_b, &cfg_e, "lossless-agent-ctx");
    let rows_e: Vec<_> = list_entries(&state_e, &project_e, 10)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "test_result")
        .collect();
    assert_eq!(
        rows_e.len(),
        2,
        "Codex tool_input.workdir must isolate per-package results: {rows_e:?}"
    );
    assert!(
        rows_e
            .iter()
            .any(|e| e.status == "open" && e.title.contains("[pkg]"))
    );
    assert!(
        rows_e
            .iter()
            .any(|e| e.status == "done" && e.title.contains("[packages/b]"))
    );

    // Case F: `packages/env` workdir is NOT misclassified as shell `env` dump, archived path also
    //         preserves per-package isolation, and intermediate `secrets` dirs omit package labels.
    let pkg_env = repo.join("packages").join("env");
    let pkg_mid_secret = repo.join("packages").join("secrets").join("app");
    fs::create_dir_all(&pkg_env).unwrap();
    fs::create_dir_all(&pkg_mid_secret).unwrap();
    let cfg_f = Config {
        archive_dir: Some(td.join("arc_f")),
        state_dir: Some(td.join("state_f")),
        thresholds: lossless_agent_ctx::config::Thresholds {
            bash: 50,
            ..Default::default()
        },
        ..Config::default()
    };
    let long_out = "test output line\n".repeat(300);
    let codex_env_archived = json!({
        "tool_name": "Bash",
        "session_id": "s-codex-env",
        "cwd": repo.to_str().unwrap(),
        "tool_input": { "command": "cargo test", "workdir": "packages/env" },
        "tool_response": { "exit_code": 1, "stdout": long_out }
    });
    let res_env = codex::handle_post_tool_use(&codex_env_archived, &cfg_f, "lossless-agent-ctx");
    assert_eq!(
        res_env["decision"], "block",
        "packages/env must not be misclassified as env dump command"
    );
    let rows_f: Vec<_> = list_entries(&td.join("state_f"), &project_e, 10)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "test_result")
        .collect();
    assert_eq!(rows_f.len(), 1);
    assert!(
        rows_f[0].title.contains("[packages/env]"),
        "packages/env label should be preserved: {:?}",
        rows_f[0]
    );
    // Intermediate `secrets` component must NOT appear in ledger title label
    passive_extract_from_tool(
        &td.join("state_f"),
        &project_e,
        "s-secret-mid",
        "Bash",
        "cargo test",
        None,
        CommandOutcome::Failed,
        Some(pkg_mid_secret.to_str().unwrap()),
    );
    let rows_sec: Vec<_> = list_entries(&td.join("state_f"), &project_e, 10)
        .unwrap()
        .into_iter()
        .filter(|e| e.session_id == "s-secret-mid")
        .collect();
    assert_eq!(rows_sec.len(), 1);
    assert!(
        !rows_sec[0].title.contains("secrets"),
        "intermediate sensitive dir name must be omitted from label: {:?}",
        rows_sec[0]
    );

    // Case G: Antigravity `toolCall.args.Cwd` isolates packages under same hook-level cwd
    let conv_g = td.join("agy_cwd_conv");
    let step10 = conv_g.join(".system_generated/steps/10");
    let step11 = conv_g.join(".system_generated/steps/11");
    fs::create_dir_all(&step10).unwrap();
    fs::create_dir_all(&step11).unwrap();
    fs::write(
        step10.join("output.txt"),
        "Command exited with code 1\nCommand output:\nfail\n",
    )
    .unwrap();
    fs::write(
        step11.join("output.txt"),
        "Command exited with code 0\nCommand output:\nok\n",
    )
    .unwrap();
    let agy_wd_a = json!({
        "conversationId": "s-agy-wd",
        "artifactDirectoryPath": conv_g.to_string_lossy(),
        "stepIdx": 10,
        "cwd": repo.to_str().unwrap(),
        "toolCall": { "name": "run_command", "args": { "CommandLine": "cargo test", "Cwd": "pkg" } }
    });
    let agy_wd_b = json!({
        "conversationId": "s-agy-wd",
        "artifactDirectoryPath": conv_g.to_string_lossy(),
        "stepIdx": 11,
        "cwd": repo.to_str().unwrap(),
        "toolCall": { "name": "run_command", "args": { "CommandLine": "cargo test", "Cwd": pkg_b.to_str().unwrap() } }
    });
    let _ = antigravity::handle_post_tool_use(&agy_wd_a, &cfg_e, "lossless-agent-ctx");
    let _ = antigravity::handle_post_tool_use(&agy_wd_b, &cfg_e, "lossless-agent-ctx");
    let rows_g: Vec<_> = list_entries(&state_e, &project_e, 10)
        .unwrap()
        .into_iter()
        .filter(|e| e.session_id == "s-agy-wd" && e.kind == "test_result")
        .collect();
    assert_eq!(
        rows_g.len(),
        2,
        "Antigravity toolCall.args.Cwd must isolate per-package results: {rows_g:?}"
    );
    assert!(
        rows_g
            .iter()
            .any(|e| e.status == "open" && e.title.contains("[pkg]"))
    );
    assert!(
        rows_g
            .iter()
            .any(|e| e.status == "done" && e.title.contains("[packages/b]"))
    );

    let _ = fs::remove_dir_all(&td);
}
