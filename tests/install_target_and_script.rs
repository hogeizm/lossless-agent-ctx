use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::SystemTime;

use serde_json::{Value, json};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "lossless_agent_ctx_install_test_{name}_{}_{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Stage the compiled test binary once inside a trusted `0755` directory under `temp_dir()`
/// so tests exercising `install.sh`'s ancestor-directory trust checks are independent of
/// host mount permissions on the repository checkout (e.g. `0775` mounted volumes).
fn bin_path() -> &'static str {
    static TRUSTED_BIN: OnceLock<String> = OnceLock::new();
    TRUSTED_BIN
        .get_or_init(|| {
            let dir = std::env::temp_dir().join(format!(
                "lossless_agent_ctx_trusted_bin_{}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
            let dst = dir.join("lossless-agent-ctx");
            fs::copy(env!("CARGO_BIN_EXE_lossless-agent-ctx"), &dst).unwrap();
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();
            dst.display().to_string()
        })
        .as_str()
}

fn install_script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("install.sh")
}

fn run_install_script(
    shell: &str,
    args: &[&str],
    home: &Path,
    path_env: &str,
    stdin_input: Option<&str>,
) -> std::process::Output {
    let mut cmd = Command::new(shell);
    cmd.arg(install_script_path())
        .args(args)
        .env("HOME", home)
        .env("PATH", path_env)
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_input.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn install.sh");
    if let Some(input) = stdin_input {
        let mut stdin = child.stdin.take().expect("stdin pipe");
        stdin.write_all(input.as_bytes()).expect("write stdin");
    }
    child.wait_with_output().expect("wait install.sh")
}

#[test]
fn target_flag_install_dry_run_and_uninstall_all_agents() {
    let td = temp_dir("target_all_agents");
    let fake_home = td.join("home");
    fs::create_dir_all(&fake_home).unwrap();

    let cases: [(&str, PathBuf, Value, &str); 3] = [
        (
            "claude",
            td.join("custom/claude/my-settings.json"),
            json!({
                "hooks": {
                    "PostToolUse": [{
                        "matcher": "^Bash$",
                        "hooks": [{"type": "command", "command": "/usr/bin/true user-claude"}]
                    }]
                },
                "theme": "dark"
            }),
            "user-claude",
        ),
        (
            "codex",
            td.join("custom/codex/my-hooks.json"),
            json!({
                "hooks": {
                    "PostToolUse": [{
                        "matcher": "^Bash$",
                        "hooks": [{"type": "command", "command": "/usr/bin/true user-codex"}]
                    }]
                }
            }),
            "user-codex",
        ),
        (
            "antigravity",
            td.join("custom/agy/my-hooks.json"),
            json!({
                "user-plugin": {
                    "PostToolUse": []
                }
            }),
            "user-plugin",
        ),
    ];

    for (agent, custom_path, initial, user_marker) in &cases {
        fs::create_dir_all(custom_path.parent().unwrap()).unwrap();
        let initial_str = serde_json::to_string_pretty(initial).unwrap() + "\n";
        fs::write(custom_path, &initial_str).unwrap();

        // 1. Dry-run install must not modify the target file or create defaults.
        let dry = Command::new(bin_path())
            .args([
                "install",
                "--agent",
                agent,
                "--target",
                custom_path.to_str().unwrap(),
                "--dry-run",
            ])
            .env("HOME", &fake_home)
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("CODEX_HOME")
            .output()
            .unwrap();
        assert!(
            dry.status.success(),
            "dry-run failed for {agent}: {:?}",
            dry
        );
        let dry_out = String::from_utf8_lossy(&dry.stdout);
        assert!(
            dry_out.contains("[dry-run]"),
            "missing [dry-run]: {dry_out}"
        );
        assert!(
            dry_out.contains(&custom_path.display().to_string()),
            "dry-run must mention custom path: {dry_out}"
        );
        assert_eq!(
            fs::read_to_string(custom_path).unwrap(),
            initial_str,
            "dry-run must not modify {agent} custom target"
        );

        // 2. Real install with --target must update custom file and preserve user entries.
        let inst = Command::new(bin_path())
            .args([
                "install",
                "--agent",
                agent,
                "--target",
                custom_path.to_str().unwrap(),
            ])
            .env("HOME", &fake_home)
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("CODEX_HOME")
            .output()
            .unwrap();
        assert!(
            inst.status.success(),
            "install failed for {agent}: {:?}",
            inst
        );
        let after_install = fs::read_to_string(custom_path).unwrap();
        assert!(
            after_install.contains("lossless-agent-ctx"),
            "installed hook missing for {agent}: {after_install}"
        );
        assert!(
            after_install.contains(user_marker),
            "existing user config lost for {agent}: {after_install}"
        );

        // 3. Dry-run uninstall must keep the file unchanged.
        let un_dry = Command::new(bin_path())
            .args([
                "uninstall",
                "--agent",
                agent,
                "--target",
                custom_path.to_str().unwrap(),
                "--dry-run",
            ])
            .env("HOME", &fake_home)
            .output()
            .unwrap();
        assert!(un_dry.status.success());
        assert!(String::from_utf8_lossy(&un_dry.stdout).contains("[dry-run]"));
        assert_eq!(fs::read_to_string(custom_path).unwrap(), after_install);

        // 4. Real uninstall must remove owned hooks while preserving user config.
        let un = Command::new(bin_path())
            .args([
                "uninstall",
                "--agent",
                agent,
                "--target",
                custom_path.to_str().unwrap(),
            ])
            .env("HOME", &fake_home)
            .output()
            .unwrap();
        assert!(
            un.status.success(),
            "uninstall failed for {agent}: {:?}",
            un
        );
        let after_uninstall = fs::read_to_string(custom_path).unwrap();
        assert!(
            !after_uninstall.contains("lossless-agent-ctx"),
            "owned hook still present after uninstall for {agent}: {after_uninstall}"
        );
        assert!(
            after_uninstall.contains(user_marker),
            "user config lost after uninstall for {agent}: {after_uninstall}"
        );
    }

    // Default paths under fake_home must never have been created.
    assert!(!fake_home.join(".claude/settings.json").exists());
    assert!(!fake_home.join(".codex/hooks.json").exists());
    assert!(!fake_home.join(".gemini/config/hooks.json").exists());

    // Verify `--target=~/...` tilde expansion and relative filename targets both work.
    let tilde_out = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "claude",
            "--target=~/alt/settings.json",
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        tilde_out.status.success(),
        "tilde target failed: {:?}",
        tilde_out
    );
    assert!(fake_home.join("alt/settings.json").is_file());

    let rel_dir = td.join("rel_work");
    fs::create_dir_all(&rel_dir).unwrap();
    let rel_out = Command::new(bin_path())
        .current_dir(&rel_dir)
        .args([
            "install",
            "--agent",
            "antigravity",
            "--target",
            "hooks.json",
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        rel_out.status.success(),
        "relative target failed: {:?}",
        rel_out
    );
    assert!(rel_dir.join("hooks.json").is_file());

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn target_flag_rejects_empty_directory_and_symlink_targets() {
    let td = temp_dir("target_guards");
    let fake_home = td.join("home");
    fs::create_dir_all(&fake_home).unwrap();

    // 1. Empty / missing --target value -> exit code 2.
    for bad_args in [
        vec!["install", "--agent", "claude", "--target"],
        vec!["install", "--agent", "claude", "--target", ""],
        vec!["install", "--agent", "claude", "--target="],
        vec!["install", "--agent", "claude", "--target", "--dry-run"],
    ] {
        let out = Command::new(bin_path())
            .args(&bad_args)
            .env("HOME", &fake_home)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {:?}, got {:?}",
            bad_args,
            out
        );
    }

    // 2. Directory target (existing dir and trailing slash) -> rejected.
    let existing_dir = td.join("a_dir");
    fs::create_dir_all(&existing_dir).unwrap();
    let dir_out = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "claude",
            "--target",
            existing_dir.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(!dir_out.status.success());
    assert!(
        String::from_utf8_lossy(&dir_out.stderr).contains("directory"),
        "expected directory rejection: {:?}",
        dir_out
    );

    let trailing_slash = format!("{}/", td.join("not_created_yet").display());
    let slash_out = Command::new(bin_path())
        .args(["install", "--agent", "codex", "--target", &trailing_slash])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(!slash_out.status.success());

    // 3. Live symlink target with 0600 file -> refused on install, dry-run, and uninstall.
    let real_file = td.join("real.json");
    let real_content = "{\"keep\":true}\n";
    fs::write(&real_file, real_content).unwrap();
    fs::set_permissions(&real_file, fs::Permissions::from_mode(0o600)).unwrap();
    let link_file = td.join("link.json");
    symlink(&real_file, &link_file).unwrap();

    for args in [
        vec![
            "install",
            "--agent",
            "claude",
            "--target",
            link_file.to_str().unwrap(),
        ],
        vec![
            "install",
            "--agent",
            "claude",
            "--target",
            link_file.to_str().unwrap(),
            "--dry-run",
        ],
        vec![
            "uninstall",
            "--agent",
            "claude",
            "--target",
            link_file.to_str().unwrap(),
        ],
    ] {
        let out = Command::new(bin_path())
            .args(&args)
            .env("HOME", &fake_home)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "symlink must be refused for {:?}",
            args
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("symlink"),
            "expected symlink error for {:?}: {:?}",
            args,
            out
        );
    }
    assert!(
        fs::symlink_metadata(&link_file)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read_to_string(&real_file).unwrap(), real_content);
    assert_eq!(
        fs::metadata(&real_file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 4. Broken symlink -> refused even on uninstall.
    let broken_link = td.join("broken.json");
    symlink(td.join("does_not_exist.json"), &broken_link).unwrap();
    let broken_out = Command::new(bin_path())
        .args([
            "uninstall",
            "--agent",
            "antigravity",
            "--target",
            broken_link.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(!broken_out.status.success());
    assert!(String::from_utf8_lossy(&broken_out.stderr).contains("symlink"));

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn install_script_interactive_enter_default_custom_target_and_skip() {
    let td = temp_dir("script_interactive");
    let fake_home = td.join("home");
    fs::create_dir_all(&fake_home).unwrap();

    // Stdin script:
    // 1. Binary path -> Enter (accept default ~/.local/bin/lossless-agent-ctx)
    // 2. Confirm binary install -> Enter (Yes)
    // 3. Claude target path -> Enter (accept default ~/.claude/settings.json)
    // 4. Claude write confirm -> Enter (Yes)
    // 5. Codex target path -> ~/custom-codex/my-hooks.json (custom --target with ~/)
    // 6. Codex write confirm -> y (Yes)
    // 7. Antigravity target path -> skip
    let stdin_data = "\n\n\n\n~/custom-codex/my-hooks.json\ny\nskip\n";
    let out = run_install_script(
        "/bin/bash",
        &["--binary", bin_path()],
        &fake_home,
        "/usr/bin:/bin",
        Some(stdin_data),
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "install.sh failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );

    // Binary installed at default ~/.local/bin/lossless-agent-ctx with 0755 mode.
    let installed_bin = fake_home.join(".local/bin/lossless-agent-ctx");
    assert!(
        installed_bin.is_file(),
        "binary not installed at default path"
    );
    let installed_bin_phys = installed_bin.canonicalize().unwrap();
    assert_eq!(
        fs::metadata(&installed_bin).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert!(
        stdout.contains("is not currently in your PATH"),
        "expected PATH warning when ~/.local/bin not in PATH:\n{stdout}"
    );

    // Claude installed at default path and references the installed physical binary path.
    let claude_path = fake_home.join(".claude/settings.json");
    assert!(
        claude_path.is_file(),
        "Claude default settings.json missing"
    );
    let claude_json: Value =
        serde_json::from_str(&fs::read_to_string(&claude_path).unwrap()).unwrap();
    assert!(
        claude_json
            .to_string()
            .contains(&installed_bin_phys.display().to_string()),
        "Claude hook should reference installed binary: {claude_json}"
    );

    // Codex installed at custom ~/custom-codex/my-hooks.json (NOT default ~/.codex/hooks.json).
    let custom_codex = fake_home.join("custom-codex/my-hooks.json");
    assert!(custom_codex.is_file(), "Codex custom target missing");
    assert!(
        !fake_home.join(".codex/hooks.json").exists(),
        "Codex default path should not have been created when custom target was given"
    );
    let codex_json: Value =
        serde_json::from_str(&fs::read_to_string(&custom_codex).unwrap()).unwrap();
    assert!(
        codex_json
            .to_string()
            .contains(&installed_bin_phys.display().to_string()),
        "Codex hook should reference installed binary: {codex_json}"
    );

    // Antigravity skipped cleanly.
    assert!(
        !fake_home.join(".gemini/config/hooks.json").exists(),
        "Antigravity must not be created when skipped"
    );

    // Step 3: Codex post-install checklist & doctor JSON output verifying custom Codex target!
    assert!(
        stdout.contains("tool_output_token_limit = 80000"),
        "missing Codex tool_output_token_limit guidance:\n{stdout}"
    );
    assert!(
        stdout.contains("/hooks"),
        "missing Codex /hooks guidance:\n{stdout}"
    );
    assert!(
        stdout.contains("\"agents\""),
        "missing doctor JSON output:\n{stdout}"
    );
    // Extract the JSON block printed by `doctor` and confirm it verified the custom Codex target.
    let doctor_json_start = stdout
        .find("\n{\n")
        .map(|i| i + 1)
        .expect("doctor JSON block start");
    let doctor_json_end = stdout
        .rfind("\n}\n")
        .map(|i| i + 2)
        .expect("doctor JSON block end");
    let doctor_val: Value = serde_json::from_str(&stdout[doctor_json_start..doctor_json_end])
        .expect("valid doctor JSON");
    assert_eq!(
        doctor_val["agents"]["codex"]["hooks_path"].as_str(),
        Some(custom_codex.to_str().unwrap()),
        "doctor must verify custom Codex target path: {doctor_val}"
    );
    assert_eq!(
        doctor_val["agents"]["codex"]["hook_installed"],
        json!(true),
        "doctor must report hook_installed=true for custom Codex target: {doctor_val}"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn install_script_zero_modification_on_decline_and_dry_run() {
    let td = temp_dir("script_no_modify");
    let fake_home = td.join("home");
    fs::create_dir_all(fake_home.join(".claude")).unwrap();
    let claude_path = fake_home.join(".claude/settings.json");
    let sentinel = "{\"sentinel\": \"untouched\"}\n";
    fs::write(&claude_path, sentinel).unwrap();

    // 1. --dry-run with Enter approvals must touch nothing.
    let dry_out = run_install_script(
        "/bin/bash",
        &["--dry-run", "--binary", bin_path()],
        &fake_home,
        "/usr/bin:/bin",
        Some("\n\n\n\n\n\n\n\n"),
    );
    let dry_stdout = String::from_utf8_lossy(&dry_out.stdout);
    let dry_stderr = String::from_utf8_lossy(&dry_out.stderr);
    assert!(
        dry_out.status.success(),
        "dry-run failed:\nSTDOUT:\n{dry_stdout}\nSTDERR:\n{dry_stderr}"
    );
    assert!(dry_stdout.contains("[dry-run]"));
    assert!(!fake_home.join(".local/bin/lossless-agent-ctx").exists());
    assert_eq!(fs::read_to_string(&claude_path).unwrap(), sentinel);
    assert!(!fake_home.join(".codex/hooks.json").exists());
    assert!(!fake_home.join(".gemini/config/hooks.json").exists());

    // 2. Answering 'n' to binary install and 'n' to every write prompt must touch nothing.
    // Stage a trusted local copy inside `td` so this check is independent of checkout mount perms.
    let local_bin_dir = td.join("trusted_prebuilt");
    fs::create_dir_all(&local_bin_dir).unwrap();
    let local_bin = local_bin_dir.join("lossless-agent-ctx");
    fs::copy(bin_path(), &local_bin).unwrap();
    fs::set_permissions(&local_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let decline_stdin = "\nn\n\nn\n\nn\n\nn\n";
    let dec_out = run_install_script(
        "/bin/bash",
        &["--binary", local_bin.to_str().unwrap()],
        &fake_home,
        "/usr/bin:/bin",
        Some(decline_stdin),
    );
    let dec_stdout = String::from_utf8_lossy(&dec_out.stdout);
    let dec_stderr = String::from_utf8_lossy(&dec_out.stderr);
    assert!(
        dec_out.status.success(),
        "decline run failed:\nSTDOUT:\n{dec_stdout}\nSTDERR:\n{dec_stderr}"
    );
    assert!(!fake_home.join(".local/bin/lossless-agent-ctx").exists());
    assert_eq!(fs::read_to_string(&claude_path).unwrap(), sentinel);
    assert!(!fake_home.join(".codex/hooks.json").exists());
    assert!(!fake_home.join(".gemini/config/hooks.json").exists());

    // 3. --dry-run --yes --agents claude,codex selects only claude and codex and writes nothing.
    let yes_dry = run_install_script(
        "/bin/bash",
        &[
            "--dry-run",
            "--yes",
            "--agents",
            "claude,codex",
            "--binary",
            bin_path(),
        ],
        &fake_home,
        "/usr/bin:/bin",
        None,
    );
    let yes_stdout = String::from_utf8_lossy(&yes_dry.stdout);
    assert!(
        yes_dry.status.success(),
        "yes dry-run failed:\n{yes_stdout}"
    );
    assert!(yes_stdout.contains("[Claude Code]"));
    assert!(yes_stdout.contains("[Codex CLI]"));
    assert!(!yes_stdout.contains("[Antigravity CLI]"));
    assert!(!fake_home.join(".local/bin/lossless-agent-ctx").exists());
    assert_eq!(fs::read_to_string(&claude_path).unwrap(), sentinel);

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn install_script_custom_binary_dir_and_codex_config_check() {
    let td = temp_dir("script_custom_dir_codex");
    let fake_home = td.join("home");
    let custom_bin_dir = fake_home.join("mybin");
    fs::create_dir_all(&custom_bin_dir).unwrap();
    fs::create_dir_all(fake_home.join(".codex")).unwrap();
    let codex_cfg = fake_home.join(".codex/config.toml");
    let codex_cfg_content = "# comment\ntool_output_token_limit = 80000\n\n[profile]\nfoo = 1\n";
    fs::write(&codex_cfg, codex_cfg_content).unwrap();

    let path_env = format!(
        "{}:/usr/bin:/bin",
        custom_bin_dir.canonicalize().unwrap().display()
    );
    let out = run_install_script(
        "/bin/bash",
        &[
            "--yes",
            "--binary",
            bin_path(),
            "--install-path",
            "~/mybin",
            "--agents",
            "codex",
        ],
        &fake_home,
        &path_env,
        None,
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "custom dir install failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );

    // Directory target ~/mybin resolved to ~/mybin/lossless-agent-ctx.
    assert!(custom_bin_dir.join("lossless-agent-ctx").is_file());
    // No PATH warning because custom_bin_dir was in PATH.
    assert!(!stdout.contains("is not currently in your PATH"));
    // Codex hooks installed, config.toml detected read-only and never mutated.
    assert!(fake_home.join(".codex/hooks.json").is_file());
    assert!(
        stdout.contains("Found top-level 'tool_output_token_limit = 80000'"),
        "expected detection of top-level tool_output_token_limit:\n{stdout}"
    );
    assert_eq!(fs::read_to_string(&codex_cfg).unwrap(), codex_cfg_content);

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn round1_review_regressions_cli_target_binary_path_doctor_and_double_slash_tilde() {
    let td = temp_dir("r1_cli_regressions");
    let fake_home = td.join("home");
    fs::create_dir_all(&fake_home).unwrap();

    // #61076 + #61140: Verify `~//...` expansion with `--dry-run` so even on regression
    // no file can ever be created outside the test temp directory.
    let out_tilde = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "claude",
            "--target",
            "~//nested/double-slash-settings.json",
            "--dry-run",
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        out_tilde.status.success(),
        "~// target dry-run failed: {:?}",
        out_tilde
    );
    let expected_tilde_claude = fake_home.join("nested/double-slash-settings.json");
    let tilde_stdout = String::from_utf8_lossy(&out_tilde.stdout);
    assert!(
        tilde_stdout.contains(&format!(
            "[dry-run] Would update {}",
            expected_tilde_claude.display()
        )),
        "expected ~// target to resolve under HOME in dry-run output: {tilde_stdout}"
    );
    assert!(
        !expected_tilde_claude.exists(),
        "dry-run must not write ~// target file"
    );

    // Real install to an explicit path under fake_home for the doctor verification below.
    let expected_claude = fake_home.join("alt-claude/settings.json");
    assert!(
        Command::new(bin_path())
            .args([
                "install",
                "--agent",
                "claude",
                "--target",
                expected_claude.to_str().unwrap(),
            ])
            .env("HOME", &fake_home)
            .output()
            .unwrap()
            .status
            .success()
    );

    // #61074: `--binary-path` previews exact destination path and rejects invalid values.
    let dst_bin = fake_home.join("custom-bin/lossless-agent-ctx");
    let preview = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "codex",
            "--target",
            fake_home.join("codex-preview.json").to_str().unwrap(),
            "--binary-path",
            dst_bin.to_str().unwrap(),
            "--dry-run",
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        preview.status.success(),
        "binary-path preview failed: {:?}",
        preview
    );
    let preview_out = String::from_utf8_lossy(&preview.stdout);
    assert!(
        preview_out.contains(&dst_bin.display().to_string()),
        "preview must display --binary-path destination: {preview_out}"
    );
    assert!(
        !preview_out.contains(bin_path()),
        "preview must not leak source executable path: {preview_out}"
    );

    // Reject relative --binary-path and non-APP_NAME basename.
    for bad_bin in ["relative/lossless-agent-ctx", "/tmp/other-name"] {
        let bad = Command::new(bin_path())
            .args([
                "install",
                "--agent",
                "claude",
                "--binary-path",
                bad_bin,
                "--dry-run",
            ])
            .env("HOME", &fake_home)
            .output()
            .unwrap();
        assert!(
            !bad.status.success(),
            "expected failure for --binary-path {bad_bin}: {:?}",
            bad
        );
    }

    // #61075: `doctor --claude-target/--codex-target/--antigravity-target` verifies custom files.
    let custom_codex = fake_home.join("alt-codex/hooks.json");
    let custom_agy = fake_home.join("alt-agy/hooks.json");
    assert!(
        Command::new(bin_path())
            .args([
                "install",
                "--agent",
                "codex",
                "--target",
                custom_codex.to_str().unwrap()
            ])
            .env("HOME", &fake_home)
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        Command::new(bin_path())
            .args([
                "install",
                "--agent",
                "antigravity",
                "--target",
                custom_agy.to_str().unwrap()
            ])
            .env("HOME", &fake_home)
            .output()
            .unwrap()
            .status
            .success()
    );

    let doc = Command::new(bin_path())
        .args([
            "doctor",
            "--claude-target",
            expected_claude.to_str().unwrap(),
            "--codex-target",
            custom_codex.to_str().unwrap(),
            "--antigravity-target",
            custom_agy.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        doc.status.success(),
        "doctor with custom targets failed: {:?}",
        doc
    );
    let doc_json: Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(doc_json["agents"]["claude"]["hook_installed"], json!(true));
    assert_eq!(
        doc_json["agents"]["claude"]["settings_path"],
        json!(expected_claude.display().to_string())
    );
    assert_eq!(doc_json["agents"]["codex"]["hook_installed"], json!(true));
    assert_eq!(
        doc_json["agents"]["codex"]["hooks_path"],
        json!(custom_codex.display().to_string())
    );
    assert_eq!(
        doc_json["agents"]["antigravity"]["hook_installed"],
        json!(true)
    );
    assert_eq!(
        doc_json["agents"]["antigravity"]["hooks_path"],
        json!(custom_agy.display().to_string())
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn round1_review_regressions_install_script_hardening() {
    let td = temp_dir("r1_script_hardening");
    let fake_home = td.join("home");
    fs::create_dir_all(&fake_home).unwrap();

    // #61069: Reject non-`lossless-agent-ctx` binary basename cleanly.
    let bad_name = run_install_script(
        "/bin/bash",
        &[
            "--yes",
            "--binary",
            bin_path(),
            "--install-path",
            "~/bin/my-custom-name",
            "--agents",
            "claude",
        ],
        &fake_home,
        "/usr/bin:/bin",
        None,
    );
    assert!(
        !bad_name.status.success(),
        "custom binary basename must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&bad_name.stderr).contains("lossless-agent-ctx"),
        "expected basename error: {}",
        String::from_utf8_lossy(&bad_name.stderr)
    );
    assert!(!fake_home.join("bin/my-custom-name").exists());

    // #61071: Do not consume option flags as missing values (`--install-path --dry-run`).
    for bad_flag_args in [
        vec![
            "--install-path",
            "--dry-run",
            "--yes",
            "--binary",
            bin_path(),
        ],
        vec!["--binary", "--dry-run", "--yes"],
        vec!["--agents", "--yes", "--binary", bin_path()],
    ] {
        let res = run_install_script(
            "/bin/bash",
            &bad_flag_args,
            &fake_home,
            "/usr/bin:/bin",
            None,
        );
        assert_eq!(
            res.status.code(),
            Some(2),
            "expected exit 2 for {:?}, got {:?}",
            bad_flag_args,
            res
        );
    }
    assert!(!fake_home.join(".local/bin/lossless-agent-ctx").exists());

    // #61070: EOF at binary confirmation aborts non-zero without writing binary or configs.
    let eof_step1 = run_install_script(
        "/bin/bash",
        &["--binary", bin_path(), "--agents", "claude"],
        &fake_home,
        "/usr/bin:/bin",
        Some("\n"), // Accepts binary path, then hits EOF at [Y/n] confirmation!
    );
    assert!(
        !eof_step1.status.success(),
        "EOF at Step 1 confirm must abort non-zero"
    );
    assert!(
        String::from_utf8_lossy(&eof_step1.stderr).contains("EOF"),
        "expected EOF message: {}",
        String::from_utf8_lossy(&eof_step1.stderr)
    );
    assert!(!fake_home.join(".local/bin/lossless-agent-ctx").exists());
    assert!(!fake_home.join(".claude/settings.json").exists());

    // #61070: EOF at Step 2 hook write confirmation aborts non-zero without writing hook config.
    let eof_home2 = td.join("home_eof2");
    fs::create_dir_all(&eof_home2).unwrap();
    let eof_step2 = run_install_script(
        "/bin/bash",
        &["--binary", bin_path(), "--agents", "claude"],
        &eof_home2,
        "/usr/bin:/bin",
        Some("\n\n\n"), // Step 1 path + Step 1 confirm + Step 2 path -> EOF at write confirm!
    );
    assert!(
        !eof_step2.status.success(),
        "EOF at Step 2 write confirm must abort non-zero"
    );
    assert!(
        !eof_home2.join(".claude/settings.json").exists(),
        "EOF at write confirm must not modify hook config"
    );

    // #61072: Legacy binary lacking `--target` is rejected cleanly.
    let legacy_bin = td.join("legacy-lossless-agent-ctx");
    fs::write(
        &legacy_bin,
        "#!/bin/sh\necho 'lossless-agent-ctx 0.1.0 usage: install --agent <a|b> [--dry-run]'\n",
    )
    .unwrap();
    fs::set_permissions(&legacy_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let legacy_res = run_install_script(
        "/bin/bash",
        &[
            "--yes",
            "--binary",
            legacy_bin.to_str().unwrap(),
            "--agents",
            "claude",
        ],
        &fake_home,
        "/usr/bin:/bin",
        None,
    );
    assert!(
        !legacy_res.status.success(),
        "legacy binary without --target must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&legacy_res.stderr).contains("--target"),
        "expected --target capability error: {}",
        String::from_utf8_lossy(&legacy_res.stderr)
    );

    // #61068: Bare filename `--binary lossless-agent-ctx` resolves in cwd, NOT via $PATH decoy.
    let cwd_dir = td.join("cwd_bin");
    let decoy_path_dir = td.join("decoy_path");
    fs::create_dir_all(&cwd_dir).unwrap();
    fs::create_dir_all(&decoy_path_dir).unwrap();
    fs::copy(bin_path(), cwd_dir.join("lossless-agent-ctx")).unwrap();
    fs::set_permissions(
        cwd_dir.join("lossless-agent-ctx"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::write(
        decoy_path_dir.join("lossless-agent-ctx"),
        "#!/bin/sh\nexit 99\n",
    )
    .unwrap();
    fs::set_permissions(
        decoy_path_dir.join("lossless-agent-ctx"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let bare_home = td.join("bare_home");
    fs::create_dir_all(&bare_home).unwrap();
    let bare_out = Command::new("/bin/bash")
        .current_dir(&cwd_dir)
        .arg(install_script_path())
        .args([
            "--dry-run",
            "--yes",
            "--binary",
            "lossless-agent-ctx",
            "--agents",
            "claude",
        ])
        .env("HOME", &bare_home)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", decoy_path_dir.display()),
        )
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(
        bare_out.status.success(),
        "bare filename --binary must resolve to cwd binary, not PATH decoy:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&bare_out.stdout),
        String::from_utf8_lossy(&bare_out.stderr)
    );

    // #61074: `--dry-run --binary <src> --install-path <dst>` previews `<dst>` in hooks!
    let preview_dst = bare_home.join("final-bin/lossless-agent-ctx");
    let preview_dst_phys = bare_home
        .canonicalize()
        .unwrap()
        .join("final-bin/lossless-agent-ctx");
    let dry_preview = run_install_script(
        "/bin/bash",
        &[
            "--dry-run",
            "--yes",
            "--binary",
            bin_path(),
            "--install-path",
            preview_dst.to_str().unwrap(),
            "--agents",
            "claude,codex,antigravity",
        ],
        &bare_home,
        "/usr/bin:/bin",
        None,
    );
    let dry_stdout = String::from_utf8_lossy(&dry_preview.stdout);
    assert!(
        dry_preview.status.success(),
        "dry-run destination preview failed:\n{dry_stdout}\n{}",
        String::from_utf8_lossy(&dry_preview.stderr)
    );
    assert!(
        dry_stdout.contains(&format!(
            "PostToolUse hook: {} hook --agent claude",
            preview_dst_phys.display()
        )),
        "dry-run preview must show exact destination binary path:\n{dry_stdout}"
    );
    assert!(
        dry_stdout.contains(&format!(
            "PostToolUse(^Bash$): {} hook --agent codex",
            preview_dst_phys.display()
        )),
        "codex dry-run preview must show exact destination binary path:\n{dry_stdout}"
    );

    // #61073: `CARGO_TARGET_DIR` respected for `--skip-build`.
    let custom_target_dir = td.join("cargo_target");
    fs::create_dir_all(custom_target_dir.join("release")).unwrap();
    fs::copy(
        bin_path(),
        custom_target_dir.join("release/lossless-agent-ctx"),
    )
    .unwrap();
    fs::set_permissions(
        custom_target_dir.join("release/lossless-agent-ctx"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    let cargo_home = td.join("cargo_home");
    fs::create_dir_all(&cargo_home).unwrap();
    let cargo_out = Command::new("/bin/bash")
        .arg(install_script_path())
        .args(["--skip-build", "--yes", "--agents", "claude"])
        .env("HOME", &cargo_home)
        .env("CARGO_TARGET_DIR", &custom_target_dir)
        .env("PATH", "/usr/bin:/bin")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(
        cargo_out.status.success(),
        "CARGO_TARGET_DIR --skip-build failed:\n{}\n{}",
        String::from_utf8_lossy(&cargo_out.stdout),
        String::from_utf8_lossy(&cargo_out.stderr)
    );
    assert!(cargo_home.join(".local/bin/lossless-agent-ctx").is_file());

    // #61076 + #61140: Verify `~//codex-double.json` expansion via `--dry-run` in install.sh
    // so even on regression no file is ever created outside temp dir.
    let tricky_home = td.join("tricky_home");
    let tricky_bin_dir = tricky_home.join("dir with 'quote' $HOME ; bin");
    fs::create_dir_all(&tricky_bin_dir).unwrap();
    let tilde_dry_out = run_install_script(
        "/bin/bash",
        &[
            "--dry-run",
            "--binary",
            bin_path(),
            "--install-path",
            tricky_bin_dir.to_str().unwrap(),
            "--agents",
            "codex",
        ],
        &tricky_home,
        "/usr/bin:/bin",
        Some("\n\n~//codex-double.json\ny\n"),
    );
    let tilde_dry_stdout = String::from_utf8_lossy(&tilde_dry_out.stdout);
    assert!(
        tilde_dry_out.status.success(),
        "install.sh ~// dry-run failed:\n{tilde_dry_stdout}\n{}",
        String::from_utf8_lossy(&tilde_dry_out.stderr)
    );
    assert!(
        tilde_dry_stdout.contains(&format!(
            "Previewing changes for {}",
            tricky_home.join("codex-double.json").display()
        )),
        "install.sh ~// must resolve under HOME in dry-run:\n{tilde_dry_stdout}"
    );
    assert!(!tricky_home.join("codex-double.json").exists());

    // #61077 + #61078:
    // - Quoted TOML key `"tool_output_token_limit" = 80000` detected via Rust TOML parser in doctor
    // - Tricky install dir with spaces, single quote, `$HOME`, `;` is safely single-quoted in PATH hint
    fs::create_dir_all(tricky_home.join(".codex")).unwrap();
    fs::write(
        tricky_home.join(".codex/config.toml"),
        "\"tool_output_token_limit\" = 80000\n",
    )
    .unwrap();
    let safe_codex_target = tricky_home.join("codex-safe.json");
    let tricky_out = run_install_script(
        "/bin/bash",
        &[
            "--binary",
            bin_path(),
            "--install-path",
            tricky_bin_dir.to_str().unwrap(),
            "--agents",
            "codex",
        ],
        &tricky_home,
        "/usr/bin:/bin",
        Some(&format!("\n\n{}\ny\n", safe_codex_target.display())),
    );
    let tricky_stdout = String::from_utf8_lossy(&tricky_out.stdout);
    let tricky_stderr = String::from_utf8_lossy(&tricky_out.stderr);
    assert!(
        tricky_out.status.success(),
        "tricky install failed:\nSTDOUT:\n{tricky_stdout}\nSTDERR:\n{tricky_stderr}"
    );
    assert!(safe_codex_target.is_file());
    assert!(
        tricky_stdout.contains("Found top-level 'tool_output_token_limit = 80000'"),
        "quoted TOML key must be detected via doctor:\n{tricky_stdout}"
    );
    let expected_export = format!(
        "export PATH='{}':\"$PATH\"",
        tricky_bin_dir
            .canonicalize()
            .unwrap()
            .display()
            .to_string()
            .replace('\'', "'\\''")
    );
    assert!(
        tricky_stdout.contains(&expected_export),
        "expected safely single-quoted PATH hint:\n  want: {expected_export}\n  stdout:\n{tricky_stdout}"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn round2_review_regressions_install_script_and_codex_doctor() {
    let td = temp_dir("r2_regressions");
    let fake_home = td.join("home");
    fs::create_dir_all(&fake_home).unwrap();

    // #61131: `.//bin/lossless-agent-ctx` must stay relative to physical cwd (NOT `/bin/lossless-agent-ctx`),
    // and symlinked ancestor resolves physically via `cd -P && pwd -P`.
    let real_work = td.join("real_work");
    fs::create_dir_all(&real_work).unwrap();
    let linked_work = td.join("linked_work");
    symlink(&real_work, &linked_work).unwrap();
    let dot_slash_out = Command::new("/bin/bash")
        .current_dir(&linked_work)
        .arg(install_script_path())
        .args([
            "--dry-run",
            "--yes",
            "--binary",
            bin_path(),
            "--install-path",
            ".//sub/lossless-agent-ctx",
            "--agents",
            "claude",
        ])
        .env("HOME", &fake_home)
        .env("PATH", "/usr/bin:/bin")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    let dot_slash_stdout = String::from_utf8_lossy(&dot_slash_out.stdout);
    assert!(
        dot_slash_out.status.success(),
        ".// relative install-path failed:\n{dot_slash_stdout}\n{}",
        String::from_utf8_lossy(&dot_slash_out.stderr)
    );
    let expected_phys_target = real_work
        .canonicalize()
        .unwrap()
        .join("sub/lossless-agent-ctx");
    assert!(
        dot_slash_stdout.contains(&format!(
            "Target binary path: {}",
            expected_phys_target.display()
        )),
        ".// must resolve under physical cwd, never /sub:\n{dot_slash_stdout}"
    );

    // #61132: Cargo build extracts exact executable from `compiler-artifact` NDJSON
    // even when Cargo outputs to a custom target triple directory (e.g. CARGO_BUILD_TARGET).
    let fake_cargo_dir = td.join("fake_cargo_bin");
    let custom_target_root = td.join("custom_cargo_target");
    let triple_bin = custom_target_root.join("aarch64-custom-triple/release/lossless-agent-ctx");
    fs::create_dir_all(&fake_cargo_dir).unwrap();
    fs::create_dir_all(triple_bin.parent().unwrap()).unwrap();
    fs::copy(bin_path(), &triple_bin).unwrap();
    fs::set_permissions(&triple_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let fake_cargo = fake_cargo_dir.join("cargo");
    let fake_cargo_script = format!(
        r#"#!/bin/sh
set -eu
saw_json=0
for arg in "$@"; do
  case "$arg" in
    --message-format=json-render-diagnostics) saw_json=1 ;;
  esac
done
if [ "$saw_json" -ne 1 ]; then
  echo "missing --message-format=json-render-diagnostics" >&2
  exit 42
fi
printf '%s\n' '{{"reason":"compiler-artifact","target":{{"kind":["lib"],"name":"lossless-agent-ctx"}},"executable":null}}'
printf '%s\n' '{{"reason":"compiler-artifact","target":{{"kind":["custom-build"],"name":"build-script-build"}},"executable":"/nonexistent/build-script"}}'
printf '%s\n' '{{"reason":"compiler-artifact","target":{{"kind":["bin"],"name":"lossless-agent-ctx"}},"executable":"{}"}}'
"#,
        triple_bin.display()
    );
    fs::write(&fake_cargo, fake_cargo_script).unwrap();
    fs::set_permissions(&fake_cargo, fs::Permissions::from_mode(0o755)).unwrap();
    let cargo_json_home = td.join("cargo_json_home");
    fs::create_dir_all(&cargo_json_home).unwrap();
    let cargo_json_out = Command::new("/bin/bash")
        .arg(install_script_path())
        .args(["--yes", "--agents", "claude"])
        .env("HOME", &cargo_json_home)
        .env("CARGO_TARGET_DIR", &custom_target_root)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", fake_cargo_dir.display()),
        )
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(
        cargo_json_out.status.success(),
        "cargo compiler-artifact install failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&cargo_json_out.stdout),
        String::from_utf8_lossy(&cargo_json_out.stderr)
    );
    assert!(
        cargo_json_home
            .join(".local/bin/lossless-agent-ctx")
            .is_file()
    );

    // #61133: Declining Step 1 with an aliased `--binary` basename must refuse hook registration.
    let alias_bin = td.join("lac-alias-bin");
    fs::copy(bin_path(), &alias_bin).unwrap();
    fs::set_permissions(&alias_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let alias_home = td.join("alias_home");
    fs::create_dir_all(&alias_home).unwrap();
    let alias_out = run_install_script(
        "/bin/bash",
        &[
            "--binary",
            alias_bin.to_str().unwrap(),
            "--agents",
            "claude",
        ],
        &alias_home,
        "/usr/bin:/bin",
        Some("\nn\n"),
    );
    assert!(
        !alias_out.status.success(),
        "aliased binary basename must be rejected when Step 1 is declined"
    );
    assert!(
        String::from_utf8_lossy(&alias_out.stderr).contains("basename"),
        "expected basename rejection error: {}",
        String::from_utf8_lossy(&alias_out.stderr)
    );
    assert!(!alias_home.join(".claude/settings.json").exists());

    // #61134: Unterminated EOF (even with spaces or partial 'y' without newline) must abort non-zero.
    for unterminated in ["\n   ", "\ny"] {
        let eof_home = td.join(format!("eof_unterm_{}", unterminated.len()));
        fs::create_dir_all(&eof_home).unwrap();
        let eof_res = run_install_script(
            "/bin/bash",
            &["--binary", bin_path(), "--agents", "claude"],
            &eof_home,
            "/usr/bin:/bin",
            Some(unterminated),
        );
        assert!(
            !eof_res.status.success(),
            "unterminated EOF ({unterminated:?}) must abort non-zero"
        );
        assert!(!eof_home.join(".local/bin/lossless-agent-ctx").exists());
        assert!(!eof_home.join(".claude/settings.json").exists());
    }

    // #61138: Reject symlink parent directory AND world-writable parent directory.
    let real_parent = td.join("real_parent");
    fs::create_dir_all(&real_parent).unwrap();
    let link_parent = td.join("link_parent");
    symlink(&real_parent, &link_parent).unwrap();
    for sym_target in [
        link_parent.to_str().unwrap().to_string(),
        link_parent
            .join("lossless-agent-ctx")
            .to_str()
            .unwrap()
            .to_string(),
    ] {
        let sym_res = run_install_script(
            "/bin/bash",
            &[
                "--yes",
                "--binary",
                bin_path(),
                "--install-path",
                &sym_target,
                "--agents",
                "claude",
            ],
            &fake_home,
            "/usr/bin:/bin",
            None,
        );
        assert!(
            !sym_res.status.success(),
            "symlink parent dir {sym_target} must be rejected"
        );
        assert!(
            String::from_utf8_lossy(&sym_res.stderr).contains("symlink"),
            "expected symlink parent error for {sym_target}: {}",
            String::from_utf8_lossy(&sym_res.stderr)
        );
    }

    let ww_dir = td.join("world_writable_bin");
    fs::create_dir_all(&ww_dir).unwrap();
    fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let ww_res = run_install_script(
        "/bin/bash",
        &[
            "--yes",
            "--binary",
            bin_path(),
            "--install-path",
            ww_dir.to_str().unwrap(),
            "--agents",
            "claude",
        ],
        &fake_home,
        "/usr/bin:/bin",
        None,
    );
    assert!(
        !ww_res.status.success(),
        "world-writable install dir must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&ww_res.stderr).contains("world-writable"),
        "expected world-writable error: {}",
        String::from_utf8_lossy(&ww_res.stderr)
    );
    assert!(!ww_dir.join("lossless-agent-ctx").exists());

    // #61139: `--dry-run` WITHOUT `--binary` must NEVER auto-execute decoys in PATH,
    // CARGO_TARGET_DIR/release/, or $INSTALL_PATH.
    let dry_iso_home = td.join("dry_iso_home");
    let dry_path_decoy = td.join("dry_path_decoy");
    let dry_target_decoy = td.join("dry_target_decoy");
    let trap_marker = td.join("trap_was_executed");
    fs::create_dir_all(dry_iso_home.join(".local/bin")).unwrap();
    fs::create_dir_all(&dry_path_decoy).unwrap();
    fs::create_dir_all(dry_target_decoy.join("release")).unwrap();
    let trap_script = format!(
        "#!/bin/sh\necho executed > '{}'\nexit 99\n",
        trap_marker.display()
    );
    for trap_loc in [
        dry_iso_home.join(".local/bin/lossless-agent-ctx"),
        dry_path_decoy.join("lossless-agent-ctx"),
        dry_target_decoy.join("release/lossless-agent-ctx"),
    ] {
        fs::write(&trap_loc, &trap_script).unwrap();
        fs::set_permissions(&trap_loc, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let dry_no_bin = Command::new("/bin/bash")
        .arg(install_script_path())
        .args(["--dry-run", "--yes", "--agents", "claude,codex"])
        .env("HOME", &dry_iso_home)
        .env("CARGO_TARGET_DIR", &dry_target_decoy)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", dry_path_decoy.display()),
        )
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    let dry_no_bin_out = String::from_utf8_lossy(&dry_no_bin.stdout);
    assert!(
        dry_no_bin.status.success(),
        "--dry-run without --binary failed:\n{dry_no_bin_out}\n{}",
        String::from_utf8_lossy(&dry_no_bin.stderr)
    );
    assert!(
        !trap_marker.exists(),
        "--dry-run without --binary must NEVER execute unrequested binaries"
    );
    assert!(
        dry_no_bin_out.contains("Planned command:")
            && dry_no_bin_out.contains("Planned verification command:"),
        "expected planned commands in --dry-run output:\n{dry_no_bin_out}"
    );

    // #61135: Codex `tool_output_token_limit` states: invalid (`0`, `"80000"`) and TOML parse error.
    for (case_name, cfg_body, expected_status, expected_snippet) in [
        (
            "invalid_zero",
            "tool_output_token_limit = 0\n",
            "invalid",
            "Replace the existing top-level 'tool_output_token_limit' key",
        ),
        (
            "invalid_string",
            "tool_output_token_limit = \"80000\"\n",
            "invalid",
            "Replace the existing top-level 'tool_output_token_limit' key",
        ),
        (
            "parse_error",
            "tool_output_token_limit = [unclosed\n",
            "config_error",
            "Could not read or parse",
        ),
    ] {
        let chome = td.join(format!("codex_state_{case_name}"));
        fs::create_dir_all(chome.join(".codex")).unwrap();
        fs::write(chome.join(".codex/config.toml"), cfg_body).unwrap();
        let res = run_install_script(
            "/bin/bash",
            &["--yes", "--binary", bin_path(), "--agents", "codex"],
            &chome,
            "/usr/bin:/bin",
            None,
        );
        let out_str = String::from_utf8_lossy(&res.stdout);
        assert!(
            res.status.success(),
            "codex state {case_name} install failed:\n{out_str}\n{}",
            String::from_utf8_lossy(&res.stderr)
        );
        assert!(
            out_str.contains(&format!(
                "\"tool_output_token_limit_status\": \"{expected_status}\""
            )),
            "expected status {expected_status} for {case_name}:\n{out_str}"
        );
        assert!(
            out_str.contains(expected_snippet),
            "expected checklist guidance '{expected_snippet}' for {case_name}:\n{out_str}"
        );
        assert!(
            !out_str.contains("Add the following at the TOP LEVEL"),
            "must NOT advise adding duplicate key for {case_name}:\n{out_str}"
        );
    }

    // #61136: `doctor --codex-target ./hooks.json` (relative path) matches canonical `[hooks.state]` keys!
    let rel_codex_home = td.join("rel_codex_home");
    let rel_codex_dir = rel_codex_home.join(".codex");
    fs::create_dir_all(&rel_codex_dir).unwrap();
    let hooks_file = rel_codex_dir.join("hooks.json");
    assert!(
        Command::new(bin_path())
            .args([
                "install",
                "--agent",
                "codex",
                "--target",
                hooks_file.to_str().unwrap(),
            ])
            .env("HOME", &rel_codex_home)
            .output()
            .unwrap()
            .status
            .success()
    );
    let canon_hooks = hooks_file.canonicalize().unwrap();
    fs::write(
        rel_codex_dir.join("config.toml"),
        format!(
            "tool_output_token_limit = 80000\n\n\
            [hooks.state.\"{}:post_tool_use:0:0\"]\ntrusted_hash = \"sha256:aaa\"\n\
            [hooks.state.\"{}:session_start:0:0\"]\ntrusted_hash = \"sha256:bbb\"\n\
            [hooks.state.\"{}:stop:0:0\"]\ntrusted_hash = \"sha256:ccc\"\n",
            canon_hooks.display(),
            canon_hooks.display(),
            canon_hooks.display()
        ),
    )
    .unwrap();
    let rel_doc = Command::new(bin_path())
        .current_dir(&rel_codex_dir)
        .args(["doctor", "--codex-target", "./hooks.json"])
        .env("HOME", &rel_codex_home)
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(
        rel_doc.status.success(),
        "relative codex doctor failed: {:?}",
        rel_doc
    );
    let rel_doc_json: Value = serde_json::from_slice(&rel_doc.stdout).unwrap();
    assert_eq!(
        rel_doc_json["agents"]["codex"]["hooks_state_hashes_present"],
        json!(true),
        "relative --codex-target must match canonicalized [hooks.state] keys: {rel_doc_json}"
    );
    assert_eq!(
        rel_doc_json["agents"]["codex"]["trust_verification"],
        json!("unverified_opaque_hash")
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn round3_review_regressions_trust_staging_args_codex_and_quoting() {
    let td = temp_dir("r3_regressions");
    let fake_home = td.join("home");
    fs::create_dir_all(&fake_home).unwrap();

    // -------------------------------------------------------------------------
    // #61164: Owner/write-permission checks on target file, target dir, ancestor dirs,
    // and existing `--binary` when Step 1 is skipped.
    // -------------------------------------------------------------------------
    // (a) World-writable ancestor directory (non-root owner, even with sticky bit) -> rejected!
    let ww_ancestor = td.join("ww_ancestor");
    let ww_child_bin = ww_ancestor.join("sub/bin");
    fs::create_dir_all(&ww_child_bin).unwrap();
    fs::set_permissions(&ww_ancestor, fs::Permissions::from_mode(0o1777)).unwrap();
    let anc_res = run_install_script(
        "/bin/bash",
        &[
            "--yes",
            "--binary",
            bin_path(),
            "--install-path",
            ww_child_bin.to_str().unwrap(),
            "--agents",
            "claude",
        ],
        &fake_home,
        "/usr/bin:/bin",
        None,
    );
    assert!(
        !anc_res.status.success(),
        "non-root world-writable ancestor directory must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&anc_res.stderr).contains("world-writable"),
        "expected world-writable ancestor error: {}",
        String::from_utf8_lossy(&anc_res.stderr)
    );
    // Restore permissions so cleanup works cleanly.
    let _ = fs::set_permissions(&ww_ancestor, fs::Permissions::from_mode(0o755));

    // (b) Existing world-writable target binary file at $INSTALL_PATH -> rejected!
    let existing_ww_dir = td.join("existing_ww_dir");
    fs::create_dir_all(&existing_ww_dir).unwrap();
    let existing_ww_bin = existing_ww_dir.join("lossless-agent-ctx");
    fs::copy(bin_path(), &existing_ww_bin).unwrap();
    fs::set_permissions(&existing_ww_bin, fs::Permissions::from_mode(0o777)).unwrap();
    let ww_file_res = run_install_script(
        "/bin/bash",
        &[
            "--yes",
            "--binary",
            bin_path(),
            "--install-path",
            existing_ww_bin.to_str().unwrap(),
            "--agents",
            "claude",
        ],
        &fake_home,
        "/usr/bin:/bin",
        None,
    );
    assert!(
        !ww_file_res.status.success(),
        "world-writable existing target binary must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&ww_file_res.stderr).contains("world-writable"),
        "expected world-writable target_file error: {}",
        String::from_utf8_lossy(&ww_file_res.stderr)
    );

    // (c) Untrusted (0777) `--binary` when Step 1 is skipped -> rejected before hook write!
    let untrusted_bin_dir = td.join("untrusted_direct_bin");
    fs::create_dir_all(&untrusted_bin_dir).unwrap();
    let untrusted_bin = untrusted_bin_dir.join("lossless-agent-ctx");
    fs::copy(bin_path(), &untrusted_bin).unwrap();
    fs::set_permissions(&untrusted_bin, fs::Permissions::from_mode(0o777)).unwrap();
    let untrusted_home = td.join("untrusted_home");
    fs::create_dir_all(&untrusted_home).unwrap();
    let skip_untrusted = run_install_script(
        "/bin/bash",
        &[
            "--binary",
            untrusted_bin.to_str().unwrap(),
            "--agents",
            "claude",
        ],
        &untrusted_home,
        "/usr/bin:/bin",
        Some("\nn\n\ny\n"),
    );
    assert!(
        !skip_untrusted.status.success(),
        "world-writable direct --binary must be rejected when Step 1 is skipped"
    );
    assert!(!untrusted_home.join(".claude/settings.json").exists());

    // -------------------------------------------------------------------------
    // #61165: Staged binary verified on temp dir BEFORE `mv -f`; broken build leaves
    // existing working binary untouched!
    // -------------------------------------------------------------------------
    let stage_home = td.join("stage_home");
    let stage_bin_dir = stage_home.join(".local/bin");
    fs::create_dir_all(&stage_bin_dir).unwrap();
    let existing_good = stage_bin_dir.join("lossless-agent-ctx");
    fs::copy(bin_path(), &existing_good).unwrap();
    fs::set_permissions(&existing_good, fs::Permissions::from_mode(0o755)).unwrap();
    let orig_bytes = fs::read(&existing_good).unwrap();

    let broken_cargo_dir = td.join("broken_cargo_bin");
    let broken_artifact = td.join("broken_target/release/lossless-agent-ctx");
    fs::create_dir_all(&broken_cargo_dir).unwrap();
    fs::create_dir_all(broken_artifact.parent().unwrap()).unwrap();
    fs::write(
        &broken_artifact,
        "#!/bin/sh\necho 'broken legacy binary without required flags'\n",
    )
    .unwrap();
    fs::set_permissions(&broken_artifact, fs::Permissions::from_mode(0o755)).unwrap();
    let broken_cargo = broken_cargo_dir.join("cargo");
    fs::write(
        &broken_cargo,
        format!(
            "#!/bin/sh\nprintf '%s\\n' '{{\"reason\":\"compiler-artifact\",\"target\":{{\"kind\":[\"bin\"],\"name\":\"lossless-agent-ctx\"}},\"executable\":\"{}\"}}'\n",
            broken_artifact.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&broken_cargo, fs::Permissions::from_mode(0o755)).unwrap();

    let stage_fail = Command::new("/bin/bash")
        .arg(install_script_path())
        .args(["--yes", "--agents", "claude"])
        .env("HOME", &stage_home)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", broken_cargo_dir.display()),
        )
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(
        !stage_fail.status.success(),
        "incompatible staged binary must fail before replacing existing binary"
    );
    assert_eq!(
        fs::read(&existing_good).unwrap(),
        orig_bytes,
        "existing binary must remain byte-for-byte untouched when staged verification fails"
    );

    // -------------------------------------------------------------------------
    // #61166: `doctor --codex-target link_dir/../real_codex/hooks.json` follows OS
    // symlink-then-`..` order (matching `install`) for both file reading and `[hooks.state]`.
    // -------------------------------------------------------------------------
    let sym_dotdot_home = td.join("sym_dotdot_home");
    let deep_sub = sym_dotdot_home.join("deep/sub");
    let deep_real_codex = sym_dotdot_home.join("deep/real_codex");
    fs::create_dir_all(&deep_sub).unwrap();
    fs::create_dir_all(&deep_real_codex).unwrap();
    fs::create_dir_all(sym_dotdot_home.join(".codex")).unwrap();
    let link_dir = sym_dotdot_home.join("link_dir");
    symlink(&deep_sub, &link_dir).unwrap();

    let rel_via_symlink = "link_dir/../real_codex/hooks.json";
    assert!(
        Command::new(bin_path())
            .current_dir(&sym_dotdot_home)
            .args(["install", "--agent", "codex", "--target", rel_via_symlink])
            .env("HOME", &sym_dotdot_home)
            .env_remove("CODEX_HOME")
            .output()
            .unwrap()
            .status
            .success()
    );
    let real_hooks_file = deep_real_codex.join("hooks.json");
    assert!(
        real_hooks_file.is_file(),
        "install must follow symlink before .."
    );
    let canon_real_hooks = real_hooks_file.canonicalize().unwrap();
    fs::write(
        sym_dotdot_home.join(".codex/config.toml"),
        format!(
            "tool_output_token_limit = 80000\n\n\
            [hooks.state.\"{}:post_tool_use:0:0\"]\ntrusted_hash = \"sha256:111\"\n\
            [hooks.state.\"{}:session_start:0:0\"]\ntrusted_hash = \"sha256:222\"\n\
            [hooks.state.\"{}:stop:0:0\"]\ntrusted_hash = \"sha256:333\"\n",
            canon_real_hooks.display(),
            canon_real_hooks.display(),
            canon_real_hooks.display()
        ),
    )
    .unwrap();
    let sym_doc = Command::new(bin_path())
        .current_dir(&sym_dotdot_home)
        .args(["doctor", "--codex-target", rel_via_symlink])
        .env("HOME", &sym_dotdot_home)
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(
        sym_doc.status.success(),
        "symlink+.. doctor failed: {:?}",
        sym_doc
    );
    let sym_doc_json: Value = serde_json::from_slice(&sym_doc.stdout).unwrap();
    assert_eq!(
        sym_doc_json["agents"]["codex"]["hook_installed"],
        json!(true),
        "doctor must open symlink/../real_codex/hooks.json using OS resolution: {sym_doc_json}"
    );
    assert_eq!(
        sym_doc_json["agents"]["codex"]["hooks_state_hashes_present"],
        json!(true),
        "doctor must match canonical [hooks.state] keys after symlink+..: {sym_doc_json}"
    );

    // -------------------------------------------------------------------------
    // #61167: Symlink named `lossless-agent-ctx` pointing to an aliased real binary,
    // passed via `--binary` with Step 1 declined -> registers `.../lossless-agent-ctx`
    // via explicit `--binary-path` so `uninstall` removes it cleanly!
    // -------------------------------------------------------------------------
    let sym_bin_dir = td.join("sym_bin_dir");
    let sym_home = td.join("sym_bin_home");
    fs::create_dir_all(&sym_bin_dir).unwrap();
    fs::create_dir_all(&sym_home).unwrap();
    let real_alias = sym_bin_dir.join("real-alias-binary");
    fs::copy(bin_path(), &real_alias).unwrap();
    fs::set_permissions(&real_alias, fs::Permissions::from_mode(0o755)).unwrap();
    let sym_lac = sym_bin_dir.join("lossless-agent-ctx");
    symlink(&real_alias, &sym_lac).unwrap();

    let sym_inst = run_install_script(
        "/bin/bash",
        &["--binary", sym_lac.to_str().unwrap(), "--agents", "claude"],
        &sym_home,
        "/usr/bin:/bin",
        Some("\nn\n\ny\n"),
    );
    assert!(
        sym_inst.status.success(),
        "symlink --binary install failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&sym_inst.stdout),
        String::from_utf8_lossy(&sym_inst.stderr)
    );
    let sym_claude_cfg = sym_home.join(".claude/settings.json");
    let sym_claude_body = fs::read_to_string(&sym_claude_cfg).unwrap();
    let expected_sym_path = sym_bin_dir
        .canonicalize()
        .unwrap()
        .join("lossless-agent-ctx");
    assert!(
        sym_claude_body.contains(&expected_sym_path.display().to_string()),
        "hook must record symlink path ending with lossless-agent-ctx: {sym_claude_body}"
    );
    assert!(
        !sym_claude_body.contains("real-alias-binary"),
        "hook must NOT record aliased real binary basename: {sym_claude_body}"
    );
    let sym_uninst = Command::new(&sym_lac)
        .args(["uninstall", "--agent", "claude"])
        .env("HOME", &sym_home)
        .env_remove("CLAUDE_CONFIG_DIR")
        .output()
        .unwrap();
    assert!(sym_uninst.status.success());
    let sym_claude_after = fs::read_to_string(&sym_claude_cfg).unwrap();
    assert!(
        !sym_claude_after.contains("lossless-agent-ctx"),
        "uninstall must cleanly remove hooks registered via symlink --binary-path: {sym_claude_after}"
    );

    // -------------------------------------------------------------------------
    // #61168: Strict single-pass arg parser rejects unknown flags & extra positional
    // args for `install`, `uninstall`, and `doctor` without modifying default files.
    // -------------------------------------------------------------------------
    let strict_home = td.join("strict_args_home");
    fs::create_dir_all(strict_home.join(".claude")).unwrap();
    let strict_claude = strict_home.join(".claude/settings.json");
    let sentinel = "{\"strict\": true}\n";
    fs::write(&strict_claude, sentinel).unwrap();

    for bad_argv in [
        vec!["install", "--agent", "claude", "--targt", "/tmp/typo.json"],
        vec!["install", "--agent", "claude", "extra_positional"],
        vec!["uninstall", "--agent", "claude", "--unknown-flag"],
        vec!["uninstall", "--agent", "claude", "extra_positional"],
        vec!["doctor", "--codex-targt", "/tmp/typo.json"],
        vec!["doctor", "extra_positional"],
    ] {
        let out = Command::new(bin_path())
            .args(&bad_argv)
            .env("HOME", &strict_home)
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("CODEX_HOME")
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {:?}, got {:?}",
            bad_argv,
            out
        );
        assert_eq!(
            fs::read_to_string(&strict_claude).unwrap(),
            sentinel,
            "default config must stay untouched after rejected args {:?}",
            bad_argv
        );
    }

    // -------------------------------------------------------------------------
    // #61169: Codex TOML parse errors are sanitized (line/col only; zero raw line leakage).
    // -------------------------------------------------------------------------
    let secret_home = td.join("secret_toml_home");
    fs::create_dir_all(secret_home.join(".codex")).unwrap();
    let secret_marker = "SUPER_SECRET_TOKEN_XYZ_999";
    fs::write(
        secret_home.join(".codex/config.toml"),
        format!("model = \"o3\"\napi_key = \"{secret_marker}\" [unclosed\n"),
    )
    .unwrap();
    let secret_doc = Command::new(bin_path())
        .args(["doctor"])
        .env("HOME", &secret_home)
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(secret_doc.status.success());
    let secret_stdout = String::from_utf8_lossy(&secret_doc.stdout);
    let secret_stderr = String::from_utf8_lossy(&secret_doc.stderr);
    assert!(
        !secret_stdout.contains(secret_marker) && !secret_stderr.contains(secret_marker),
        "doctor must NEVER leak raw config.toml lines/secrets:\n{secret_stdout}\n{secret_stderr}"
    );
    let secret_json: Value = serde_json::from_slice(&secret_doc.stdout).unwrap();
    assert_eq!(
        secret_json["agents"]["codex"]["config_status"],
        json!("parse_error")
    );
    let cfg_err = secret_json["agents"]["codex"]["config_error"]
        .as_str()
        .expect("config_error string");
    assert!(
        cfg_err.contains("invalid TOML syntax at line 2, column "),
        "expected sanitized line/col error, got: {cfg_err}"
    );

    // -------------------------------------------------------------------------
    // #61170: `--dry-run` quotes ALL planned command paths and arguments safely.
    // -------------------------------------------------------------------------
    let quote_home = td.join("quote_dry_home");
    let quote_bin_dir = quote_home.join("dir with 'quote' $USER ; bin");
    fs::create_dir_all(&quote_bin_dir).unwrap();
    let quote_target = quote_home.join("my 'hooks' $USER.json");
    let quote_dry = run_install_script(
        "/bin/bash",
        &[
            "--dry-run",
            "--install-path",
            quote_bin_dir.to_str().unwrap(),
            "--agents",
            "claude",
        ],
        &quote_home,
        "/usr/bin:/bin",
        Some(&format!("\n\n{}\ny\n", quote_target.display())),
    );
    let quote_stdout = String::from_utf8_lossy(&quote_dry.stdout);
    assert!(
        quote_dry.status.success(),
        "quoted dry-run failed:\n{quote_stdout}\n{}",
        String::from_utf8_lossy(&quote_dry.stderr)
    );
    let expected_q_bin = format!(
        "'{}'",
        quote_bin_dir
            .canonicalize()
            .unwrap()
            .join("lossless-agent-ctx")
            .display()
            .to_string()
            .replace('\'', "'\\''")
    );
    let expected_q_target = format!(
        "'--target={}'",
        quote_target.display().to_string().replace('\'', "'\\''")
    );
    let expected_q_doc_flag = format!(
        "'--claude-target={}'",
        quote_target.display().to_string().replace('\'', "'\\''")
    );
    assert!(
        quote_stdout.contains(&format!(
            "Planned command: {expected_q_bin} install --agent 'claude' {expected_q_target}"
        )),
        "Planned hook command must single-quote all args:\n{quote_stdout}"
    );
    assert!(
        quote_stdout.contains(&format!(
            "Planned verification command: {expected_q_bin} doctor {expected_q_doc_flag}"
        )),
        "Planned doctor command must single-quote all args:\n{quote_stdout}"
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn round4_review_regressions_preexec_trust_symlinks_acl_and_codex_logical_pwd() {
    let td = temp_dir("r4_regressions");
    let fake_home = td.join("home");
    fs::create_dir_all(&fake_home).unwrap();

    // -------------------------------------------------------------------------
    // #61199 (a): Untrusted `0777` `--binary` trap is rejected BEFORE execution or copy.
    // -------------------------------------------------------------------------
    let bin_trap_marker = td.join("bin_trap_executed");
    let trap_bin_dir = td.join("trap_bin_dir");
    fs::create_dir_all(&trap_bin_dir).unwrap();
    let trap_bin = trap_bin_dir.join("lossless-agent-ctx");
    fs::write(
        &trap_bin,
        format!(
            "#!/bin/sh\necho ran > '{}'\nexit 0\n",
            bin_trap_marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&trap_bin, fs::Permissions::from_mode(0o777)).unwrap();
    let res_trap_bin = run_install_script(
        "/bin/bash",
        &[
            "--yes",
            "--binary",
            trap_bin.to_str().unwrap(),
            "--agents",
            "claude",
        ],
        &fake_home,
        "/usr/bin:/bin",
        None,
    );
    assert!(
        !res_trap_bin.status.success(),
        "0777 --binary must be rejected"
    );
    assert!(
        !bin_trap_marker.exists(),
        "0777 --binary must NEVER be executed before trust validation"
    );

    // -------------------------------------------------------------------------
    // #61199 (b): Untrusted `0777` `--skip-build` artifact is rejected BEFORE execution/copy.
    // -------------------------------------------------------------------------
    let skip_trap_marker = td.join("skip_trap_executed");
    let skip_target_dir = td.join("skip_target");
    fs::create_dir_all(skip_target_dir.join("release")).unwrap();
    let skip_trap_bin = skip_target_dir.join("release/lossless-agent-ctx");
    fs::write(
        &skip_trap_bin,
        format!(
            "#!/bin/sh\necho ran > '{}'\nexit 0\n",
            skip_trap_marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&skip_trap_bin, fs::Permissions::from_mode(0o777)).unwrap();
    let res_skip_trap = Command::new("/bin/bash")
        .arg(install_script_path())
        .args(["--skip-build", "--yes", "--agents", "claude"])
        .env("HOME", &fake_home)
        .env("CARGO_TARGET_DIR", &skip_target_dir)
        .env("PATH", "/usr/bin:/bin")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(
        !res_skip_trap.status.success(),
        "0777 --skip-build artifact must be rejected"
    );
    assert!(
        !skip_trap_marker.exists(),
        "0777 --skip-build artifact must NEVER be executed before trust validation"
    );

    // -------------------------------------------------------------------------
    // #61199 (c): World-writable `CARGO_TARGET_DIR` is rejected BEFORE `cargo` runs,
    // and confirmation prompt explicitly mentions binary execution.
    // -------------------------------------------------------------------------
    let cargo_trap_marker = td.join("cargo_trap_executed");
    let cargo_shim_dir = td.join("cargo_shim_dir");
    let ww_target_dir = td.join("ww_cargo_target");
    fs::create_dir_all(&cargo_shim_dir).unwrap();
    fs::create_dir_all(&ww_target_dir).unwrap();
    fs::set_permissions(&ww_target_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let cargo_shim = cargo_shim_dir.join("cargo");
    fs::write(
        &cargo_shim,
        format!(
            "#!/bin/sh\necho ran > '{}'\nexit 99\n",
            cargo_trap_marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&cargo_shim, fs::Permissions::from_mode(0o755)).unwrap();
    let res_ww_cargo = Command::new("/bin/bash")
        .arg(install_script_path())
        .args(["--yes", "--agents", "claude"])
        .env("HOME", &fake_home)
        .env("CARGO_TARGET_DIR", &ww_target_dir)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", cargo_shim_dir.display()),
        )
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(
        !res_ww_cargo.status.success(),
        "world-writable CARGO_TARGET_DIR must be rejected before cargo build"
    );
    assert!(
        !cargo_trap_marker.exists(),
        "cargo must NEVER be invoked when CARGO_TARGET_DIR is untrusted"
    );
    assert!(
        String::from_utf8_lossy(&res_ww_cargo.stdout).contains("will execute binary"),
        "confirmation prompt must explicitly mention binary execution:\n{}",
        String::from_utf8_lossy(&res_ww_cargo.stdout)
    );
    let _ = fs::set_permissions(&ww_target_dir, fs::Permissions::from_mode(0o755));

    // -------------------------------------------------------------------------
    // #61200: Multi-hop symlink chain `link1 -> untrusted_dir/link2 -> trusted_bin`
    // and circular symlinks are rejected before execution.
    // -------------------------------------------------------------------------
    let hop_safe1 = td.join("hop_safe1");
    let hop_untrusted = td.join("hop_untrusted");
    let hop_safe2 = td.join("hop_safe2");
    fs::create_dir_all(&hop_safe1).unwrap();
    fs::create_dir_all(&hop_untrusted).unwrap();
    fs::create_dir_all(&hop_safe2).unwrap();
    let hop_real = hop_safe2.join("lossless-agent-ctx");
    fs::copy(bin_path(), &hop_real).unwrap();
    fs::set_permissions(&hop_real, fs::Permissions::from_mode(0o755)).unwrap();
    let hop_link2 = hop_untrusted.join("link2");
    let hop_link1 = hop_safe1.join("lossless-agent-ctx");
    symlink(&hop_real, &hop_link2).unwrap();
    symlink(&hop_link2, &hop_link1).unwrap();
    fs::set_permissions(&hop_untrusted, fs::Permissions::from_mode(0o777)).unwrap();

    let res_hop = run_install_script(
        "/bin/bash",
        &[
            "--yes",
            "--binary",
            hop_link1.to_str().unwrap(),
            "--agents",
            "claude",
        ],
        &fake_home,
        "/usr/bin:/bin",
        None,
    );
    assert!(
        !res_hop.status.success(),
        "symlink chain passing through 0777 intermediate directory must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&res_hop.stderr).contains("world-writable"),
        "expected world-writable error on intermediate hop: {}",
        String::from_utf8_lossy(&res_hop.stderr)
    );
    let _ = fs::set_permissions(&hop_untrusted, fs::Permissions::from_mode(0o755));

    // Circular symlink loop -> rejected cleanly.
    let loop_dir = td.join("loop_dir");
    fs::create_dir_all(&loop_dir).unwrap();
    let loop_a = loop_dir.join("lossless-agent-ctx");
    let loop_b = loop_dir.join("loop_b");
    symlink(&loop_b, &loop_a).unwrap();
    symlink(&loop_a, &loop_b).unwrap();
    let res_loop = run_install_script(
        "/bin/bash",
        &[
            "--yes",
            "--binary",
            loop_a.to_str().unwrap(),
            "--agents",
            "claude",
        ],
        &fake_home,
        "/usr/bin:/bin",
        None,
    );
    assert!(
        !res_loop.status.success(),
        "circular symlink must be rejected"
    );

    // -------------------------------------------------------------------------
    // #61201: Extended ACL check (real macOS APFS ACLs + portable getfacl parser check).
    // -------------------------------------------------------------------------
    #[cfg(target_os = "macos")]
    {
        let acl_bad_dir = td.join("acl_bad_dir");
        fs::create_dir_all(&acl_bad_dir).unwrap();
        let chmod_bad = Command::new("/bin/chmod")
            .args([
                "+a",
                "everyone allow add_file,delete",
                acl_bad_dir.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        if chmod_bad.success() {
            let acl_bad_res = run_install_script(
                "/bin/bash",
                &[
                    "--dry-run",
                    "--yes",
                    "--binary",
                    bin_path(),
                    "--install-path",
                    acl_bad_dir.to_str().unwrap(),
                    "--agents",
                    "claude",
                ],
                &fake_home,
                "/usr/bin:/bin",
                None,
            );
            assert!(
                !acl_bad_res.status.success(),
                "directory with third-party writable ACL must be rejected"
            );
            assert!(
                String::from_utf8_lossy(&acl_bad_res.stderr).contains("ACL"),
                "expected ACL rejection error: {}",
                String::from_utf8_lossy(&acl_bad_res.stderr)
            );
            let _ = Command::new("/bin/chmod")
                .args(["-N", acl_bad_dir.to_str().unwrap()])
                .status();
        }

        // Harmless macOS `group:everyone deny delete` ACL must be allowed!
        let acl_ok_dir = td.join("acl_deny_ok_dir");
        fs::create_dir_all(&acl_ok_dir).unwrap();
        let chmod_deny = Command::new("/bin/chmod")
            .args(["+a", "everyone deny delete", acl_ok_dir.to_str().unwrap()])
            .status()
            .unwrap();
        if chmod_deny.success() {
            let acl_ok_res = run_install_script(
                "/bin/bash",
                &[
                    "--dry-run",
                    "--yes",
                    "--binary",
                    bin_path(),
                    "--install-path",
                    acl_ok_dir.to_str().unwrap(),
                    "--agents",
                    "claude",
                ],
                &fake_home,
                "/usr/bin:/bin",
                None,
            );
            assert!(
                acl_ok_res.status.success(),
                "harmless deny-delete ACL must be allowed:\nSTDOUT:\n{}\nSTDERR:\n{}",
                String::from_utf8_lossy(&acl_ok_res.stdout),
                String::from_utf8_lossy(&acl_ok_res.stderr)
            );
            let _ = Command::new("/bin/chmod")
                .args(["-N", acl_ok_dir.to_str().unwrap()])
                .status();
        }
    }

    // Portable test of `check_path_acl` Linux `getfacl` branch (works on BOTH macOS and Linux CI).
    let mock_acl_bin = td.join("mock_acl_bin");
    fs::create_dir_all(&mock_acl_bin).unwrap();
    let mock_ls = mock_acl_bin.join("ls");
    fs::write(
        &mock_ls,
        "#!/bin/sh\necho 'drwxr-xr-x+ 2 root root 64 Jan 1 00:00 /mock'\n",
    )
    .unwrap();
    fs::set_permissions(&mock_ls, fs::Permissions::from_mode(0o755)).unwrap();
    let mock_getfacl = mock_acl_bin.join("getfacl");
    fs::write(
        &mock_getfacl,
        "#!/bin/sh\nprintf 'user::rwx\\nuser:otheruser:rwx\\ngroup::r-x\\nmask::rwx\\nother::r-x\\n'\n",
    )
    .unwrap();
    fs::set_permissions(&mock_getfacl, fs::Permissions::from_mode(0o755)).unwrap();
    let acl_func_check = Command::new("/bin/bash")
        .args([
            "-c",
            &format!(
                "eval \"$(sed -n '/^check_path_acl()/,/^}}/p' '{}')\"; OS_NAME=Linux; CUR_USER=alice; check_path_acl /mock target_dir",
                install_script_path().display()
            ),
        ])
        .env("PATH", format!("{}:/usr/bin:/bin", mock_acl_bin.display()))
        .output()
        .unwrap();
    assert!(
        !acl_func_check.status.success(),
        "Linux getfacl third-party write ACL must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&acl_func_check.stderr).contains("ACL"),
        "expected ACL error from getfacl branch: {}",
        String::from_utf8_lossy(&acl_func_check.stderr)
    );

    // -------------------------------------------------------------------------
    // #61204: Relative `--codex-target ./hooks.json` inside a symlinked logical cwd
    // matches `[hooks.state]` keyed by the logical absolute path!
    // -------------------------------------------------------------------------
    let log_home = td.join("codex_logical_pwd_home");
    let real_codex_dir = log_home.join("real_codex");
    let linked_codex_dir = log_home.join("linked_codex");
    fs::create_dir_all(&real_codex_dir).unwrap();
    fs::create_dir_all(log_home.join(".codex")).unwrap();
    symlink(&real_codex_dir, &linked_codex_dir).unwrap();

    let real_hooks = real_codex_dir.join("hooks.json");
    assert!(
        Command::new(bin_path())
            .args([
                "install",
                "--agent",
                "codex",
                "--target",
                real_hooks.to_str().unwrap(),
            ])
            .env("HOME", &log_home)
            .output()
            .unwrap()
            .status
            .success()
    );
    let logical_hooks_key = linked_codex_dir.join("hooks.json");
    fs::write(
        log_home.join(".codex/config.toml"),
        format!(
            "tool_output_token_limit = 80000\n\n\
            [hooks.state.\"{}:post_tool_use:0:0\"]\ntrusted_hash = \"sha256:l1\"\n\
            [hooks.state.\"{}:session_start:0:0\"]\ntrusted_hash = \"sha256:l2\"\n\
            [hooks.state.\"{}:stop:0:0\"]\ntrusted_hash = \"sha256:l3\"\n",
            logical_hooks_key.display(),
            logical_hooks_key.display(),
            logical_hooks_key.display()
        ),
    )
    .unwrap();
    let log_doc = Command::new(bin_path())
        .current_dir(&linked_codex_dir)
        .args(["doctor", "--codex-target", "./hooks.json"])
        .env("HOME", &log_home)
        .env("PWD", &linked_codex_dir)
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(
        log_doc.status.success(),
        "logical PWD relative codex doctor failed: {:?}",
        log_doc
    );
    let log_doc_json: Value = serde_json::from_slice(&log_doc.stdout).unwrap();
    assert_eq!(
        log_doc_json["agents"]["codex"]["hooks_state_hashes_present"],
        json!(true),
        "relative --codex-target ./hooks.json must match logical PWD [hooks.state] keys: {log_doc_json}"
    );
    assert_eq!(
        log_doc_json["agents"]["codex"]["trust_verification"],
        json!("unverified_opaque_hash")
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn round5_review_regressions_private_cargo_target_and_binary_path_exec() {
    let td = temp_dir("r5_regressions");
    let fake_home = td.join("home");
    fs::create_dir_all(&fake_home).unwrap();

    // -------------------------------------------------------------------------
    // #61216: `cargo build` receives a fresh, empty, mode-0700 private target dir
    // (never reusing an existing populated target dir) and cleans it up on exit.
    // -------------------------------------------------------------------------
    let reused_target = td.join("reused_cargo_target");
    fs::create_dir_all(&reused_target).unwrap();
    fs::write(reused_target.join("stale_poisoned_cache"), "poison").unwrap();

    let cargo_shim_dir = td.join("r5_cargo_shim");
    fs::create_dir_all(&cargo_shim_dir).unwrap();
    let recorded_dir_file = td.join("recorded_target_dir.txt");
    let cargo_shim = cargo_shim_dir.join("cargo");
    let cargo_shim_script = format!(
        r#"#!/bin/sh
set -eu
tdir=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --target-dir)
      tdir="$2"
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done
[ -n "$tdir" ] || {{ echo "missing --target-dir" >&2; exit 10; }}
[ -d "$tdir" ] || {{ echo "target-dir is not a directory: $tdir" >&2; exit 11; }}
if [ -n "$(ls -A -- "$tdir")" ]; then
  echo "target-dir must be brand-new and empty: $tdir" >&2
  exit 12
fi
mode="$(stat -c '%a' -- "$tdir" 2>/dev/null || stat -f '%Mp%Lp' -- "$tdir")"
case "$mode" in
  700|0700) ;;
  *) echo "target-dir must be mode 0700, got $mode" >&2; exit 13 ;;
esac
printf '%s' "$tdir" > '{}'
mkdir -p "$tdir/release"
cp '{}' "$tdir/release/lossless-agent-ctx"
chmod 755 "$tdir/release/lossless-agent-ctx"
printf '%s\n' '{{"reason":"compiler-artifact","target":{{"kind":["bin"],"name":"lossless-agent-ctx"}},"executable":"'"$tdir"'/release/lossless-agent-ctx"}}'
"#,
        recorded_dir_file.display(),
        bin_path()
    );
    fs::write(&cargo_shim, cargo_shim_script).unwrap();
    fs::set_permissions(&cargo_shim, fs::Permissions::from_mode(0o755)).unwrap();

    let build_res = Command::new("/bin/bash")
        .arg(install_script_path())
        .args(["--yes", "--agents", "claude"])
        .env("HOME", &fake_home)
        .env("CARGO_TARGET_DIR", &reused_target)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", cargo_shim_dir.display()),
        )
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(
        build_res.status.success(),
        "private target dir cargo build failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&build_res.stdout),
        String::from_utf8_lossy(&build_res.stderr)
    );
    let recorded_dir = fs::read_to_string(&recorded_dir_file).expect("recorded --target-dir");
    assert_ne!(
        PathBuf::from(&recorded_dir),
        reused_target.canonicalize().unwrap(),
        "must not reuse the existing CARGO_TARGET_DIR directly"
    );
    assert!(
        !Path::new(&recorded_dir).exists(),
        "private temporary build dir must be cleaned up on exit: {recorded_dir}"
    );
    assert!(fake_home.join(".local/bin/lossless-agent-ctx").is_file());

    // -------------------------------------------------------------------------
    // #61217/#61218: Real (`!dry_run`) `install --binary-path` requires an existing
    // executable regular file; `--dry-run` still allows non-existent paths for preview.
    // -------------------------------------------------------------------------
    let cfg_sentinel = "{\"untouched\": true}\n";

    // (a) Non-existent --binary-path: dry-run passes, real install fails without touching config.
    let missing_bin = td.join("does_not_exist/lossless-agent-ctx");
    let claude_cfg = td.join("claude_missing.json");
    fs::write(&claude_cfg, cfg_sentinel).unwrap();
    let dry_missing = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "claude",
            "--target",
            claude_cfg.to_str().unwrap(),
            "--binary-path",
            missing_bin.to_str().unwrap(),
            "--dry-run",
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        dry_missing.status.success(),
        "dry-run must allow non-existent --binary-path: {:?}",
        dry_missing
    );
    let real_missing = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "claude",
            "--target",
            claude_cfg.to_str().unwrap(),
            "--binary-path",
            missing_bin.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        !real_missing.status.success(),
        "real install must reject non-existent --binary-path"
    );
    assert_eq!(fs::read_to_string(&claude_cfg).unwrap(), cfg_sentinel);

    // (b) Non-executable (0644) --binary-path: dry-run passes, real install fails without touching config.
    let nonexec_dir = td.join("nonexec_dir");
    fs::create_dir_all(&nonexec_dir).unwrap();
    let nonexec_bin = nonexec_dir.join("lossless-agent-ctx");
    fs::write(&nonexec_bin, "#!/bin/sh\n").unwrap();
    fs::set_permissions(&nonexec_bin, fs::Permissions::from_mode(0o644)).unwrap();
    let codex_cfg = td.join("codex_nonexec.json");
    fs::write(&codex_cfg, cfg_sentinel).unwrap();
    let real_nonexec = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "codex",
            "--target",
            codex_cfg.to_str().unwrap(),
            "--binary-path",
            nonexec_bin.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        !real_nonexec.status.success(),
        "real install must reject non-executable (0644) --binary-path"
    );
    assert!(
        String::from_utf8_lossy(&real_nonexec.stderr).contains("not executable"),
        "expected not executable error: {:?}",
        real_nonexec
    );
    assert_eq!(fs::read_to_string(&codex_cfg).unwrap(), cfg_sentinel);

    // (c) Directory named `lossless-agent-ctx`: real install fails without touching config.
    let dir_named_bin = td.join("dir_case/lossless-agent-ctx");
    fs::create_dir_all(&dir_named_bin).unwrap();
    let agy_cfg = td.join("agy_dir.json");
    fs::write(&agy_cfg, cfg_sentinel).unwrap();
    let real_dir_bin = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "antigravity",
            "--target",
            agy_cfg.to_str().unwrap(),
            "--binary-path",
            dir_named_bin.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        !real_dir_bin.status.success(),
        "real install must reject directory as --binary-path"
    );
    assert_eq!(fs::read_to_string(&agy_cfg).unwrap(), cfg_sentinel);

    // (d) Valid existing executable regular file succeeds on real install.
    let valid_cfg = td.join("claude_valid.json");
    fs::write(&valid_cfg, cfg_sentinel).unwrap();
    let real_valid = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "claude",
            "--target",
            valid_cfg.to_str().unwrap(),
            "--binary-path",
            bin_path(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        real_valid.status.success(),
        "real install with valid executable --binary-path must succeed: {:?}",
        real_valid
    );
    assert!(fs::read_to_string(&valid_cfg).unwrap().contains(bin_path()));

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn round6_review_regressions_dir_symlink_build_dir_and_codex_config_toml() {
    let td = temp_dir("r6_regressions");
    let fake_home = td.join("home");
    fs::create_dir_all(&fake_home).unwrap();

    // -------------------------------------------------------------------------
    // #61234: Intermediate directory symlink stored inside an untrusted 0777 dir
    // (`untrusted_0777_dir/dir_link -> safe_dir`, binary at `safe_dir/sub/lossless-agent-ctx`)
    // MUST be rejected before execution or hook registration!
    // -------------------------------------------------------------------------
    let untrusted_holder = td.join("r6_untrusted_holder");
    let safe_root = td.join("r6_safe_root");
    let safe_sub = safe_root.join("sub");
    fs::create_dir_all(&untrusted_holder).unwrap();
    fs::create_dir_all(&safe_sub).unwrap();
    let safe_bin = safe_sub.join("lossless-agent-ctx");
    fs::copy(bin_path(), &safe_bin).unwrap();
    fs::set_permissions(&safe_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let dir_link = untrusted_holder.join("dir_link");
    symlink(&safe_root, &dir_link).unwrap();
    fs::set_permissions(&untrusted_holder, fs::Permissions::from_mode(0o777)).unwrap();

    let traversed_bin = dir_link.join("sub/lossless-agent-ctx");
    let r6_dir_link_res = run_install_script(
        "/bin/bash",
        &[
            "--binary",
            traversed_bin.to_str().unwrap(),
            "--agents",
            "claude",
        ],
        &fake_home,
        "/usr/bin:/bin",
        Some("\nn\n\ny\n"),
    );
    assert!(
        !r6_dir_link_res.status.success(),
        "binary traversed via symlink inside 0777 intermediate dir must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&r6_dir_link_res.stderr).contains("world-writable"),
        "expected world-writable rejection for intermediate dir symlink: {}",
        String::from_utf8_lossy(&r6_dir_link_res.stderr)
    );
    assert!(!fake_home.join(".claude/settings.json").exists());
    let _ = fs::set_permissions(&untrusted_holder, fs::Permissions::from_mode(0o755));

    // -------------------------------------------------------------------------
    // #61235: `CARGO_BUILD_BUILD_DIR` is isolated inside the fresh private target dir,
    // overriding any pre-existing untrusted `CARGO_BUILD_BUILD_DIR` env var.
    // -------------------------------------------------------------------------
    let cargo_shim_dir = td.join("r6_cargo_shim");
    fs::create_dir_all(&cargo_shim_dir).unwrap();
    let cargo_shim = cargo_shim_dir.join("cargo");
    let cargo_shim_script = format!(
        r#"#!/bin/sh
set -eu
tdir=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --target-dir)
      tdir="$2"
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done
[ -n "$tdir" ] || {{ echo "missing --target-dir" >&2; exit 20; }}
expected_build_dir="${{tdir}}/build"
if [ "${{CARGO_BUILD_BUILD_DIR:-}}" != "$expected_build_dir" ]; then
  echo "expected CARGO_BUILD_BUILD_DIR=$expected_build_dir, got '${{CARGO_BUILD_BUILD_DIR:-}}'" >&2
  exit 21
fi
mkdir -p "$tdir/release"
cp '{}' "$tdir/release/lossless-agent-ctx"
chmod 755 "$tdir/release/lossless-agent-ctx"
printf '%s\n' '{{"reason":"compiler-artifact","target":{{"kind":["bin"],"name":"lossless-agent-ctx"}},"executable":"'"$tdir"'/release/lossless-agent-ctx"}}'
"#,
        bin_path()
    );
    fs::write(&cargo_shim, cargo_shim_script).unwrap();
    fs::set_permissions(&cargo_shim, fs::Permissions::from_mode(0o755)).unwrap();

    let build_dir_home = td.join("r6_build_dir_home");
    fs::create_dir_all(&build_dir_home).unwrap();
    let build_dir_res = Command::new("/bin/bash")
        .arg(install_script_path())
        .args(["--yes", "--agents", "claude"])
        .env("HOME", &build_dir_home)
        .env("CARGO_BUILD_BUILD_DIR", "/tmp/untrusted-build-dir")
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", cargo_shim_dir.display()),
        )
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(
        build_dir_res.status.success(),
        "CARGO_BUILD_BUILD_DIR isolation check failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&build_dir_res.stdout),
        String::from_utf8_lossy(&build_dir_res.stderr)
    );
    assert!(
        build_dir_home
            .join(".local/bin/lossless-agent-ctx")
            .is_file()
    );

    // -------------------------------------------------------------------------
    // #61236: Non-existent `config.toml` must be refused as a Codex hooks target
    // on dry-run install, real install, and uninstall without creating the file.
    // -------------------------------------------------------------------------
    let codex_cfg_dir = td.join("r6_codex_cfg");
    fs::create_dir_all(&codex_cfg_dir).unwrap();
    let missing_config_toml = codex_cfg_dir.join("config.toml");

    for argv in [
        vec![
            "install",
            "--agent",
            "codex",
            "--target",
            missing_config_toml.to_str().unwrap(),
            "--dry-run",
        ],
        vec![
            "install",
            "--agent",
            "codex",
            "--target",
            missing_config_toml.to_str().unwrap(),
        ],
        vec![
            "uninstall",
            "--agent",
            "codex",
            "--target",
            missing_config_toml.to_str().unwrap(),
        ],
    ] {
        let res = Command::new(bin_path())
            .args(&argv)
            .env("HOME", &fake_home)
            .output()
            .unwrap();
        assert!(
            !res.status.success(),
            "codex config.toml target must be refused for {:?}",
            argv
        );
        assert!(
            String::from_utf8_lossy(&res.stderr).contains("config.toml"),
            "expected config.toml error for {:?}: {:?}",
            argv,
            res
        );
        assert!(
            !missing_config_toml.exists(),
            "missing config.toml must never be created by {:?}",
            argv
        );
    }

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn round7_review_regressions_newline_symlink_skip_build_and_rust_binary_trust() {
    let td = temp_dir("r7_regressions");
    let fake_home = td.join("home");
    fs::create_dir_all(&fake_home).unwrap();
    let cfg_sentinel = "{\"r7_untouched\": true}\n";

    // -------------------------------------------------------------------------
    // #61251: Symlink whose target filename ends with a trailing newline (`\n`)
    // MUST be rejected cleanly by BOTH `install.sh` and direct Rust `--binary-path`!
    // -------------------------------------------------------------------------
    let nl_dir = td.join("r7_nl_dir");
    fs::create_dir_all(&nl_dir).unwrap();
    let nl_real = nl_dir.join("lossless-agent-ctx\n");
    fs::copy(bin_path(), &nl_real).unwrap();
    fs::set_permissions(&nl_real, fs::Permissions::from_mode(0o755)).unwrap();
    let nl_link = nl_dir.join("lossless-agent-ctx");
    symlink(&nl_real, &nl_link).unwrap();

    let nl_script_res = run_install_script(
        "/bin/bash",
        &[
            "--yes",
            "--binary",
            nl_link.to_str().unwrap(),
            "--agents",
            "claude",
        ],
        &fake_home,
        "/usr/bin:/bin",
        None,
    );
    assert!(
        !nl_script_res.status.success(),
        "install.sh must reject symlink whose target has trailing newline"
    );
    assert!(
        String::from_utf8_lossy(&nl_script_res.stderr).contains("newline"),
        "expected newline rejection from install.sh: {}",
        String::from_utf8_lossy(&nl_script_res.stderr)
    );

    let nl_cfg = td.join("r7_nl_claude.json");
    fs::write(&nl_cfg, cfg_sentinel).unwrap();
    let nl_cli_res = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "claude",
            "--target",
            nl_cfg.to_str().unwrap(),
            "--binary-path",
            nl_link.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        !nl_cli_res.status.success(),
        "Rust CLI must reject symlink whose target has trailing newline"
    );
    assert!(
        String::from_utf8_lossy(&nl_cli_res.stderr).contains("newline"),
        "expected newline rejection from Rust CLI: {:?}",
        nl_cli_res
    );
    assert_eq!(fs::read_to_string(&nl_cfg).unwrap(), cfg_sentinel);

    // -------------------------------------------------------------------------
    // #61253: `--skip-build` with `CARGO_TARGET_DIR=untrusted_0777_dir/target_link`
    // MUST inspect uncollapsed path components BEFORE resolving symlinks!
    // -------------------------------------------------------------------------
    let r7_untrusted_holder = td.join("r7_untrusted_holder");
    let r7_safe_target = td.join("r7_safe_target");
    fs::create_dir_all(&r7_untrusted_holder).unwrap();
    fs::create_dir_all(r7_safe_target.join("release")).unwrap();
    let r7_safe_rel_bin = r7_safe_target.join("release/lossless-agent-ctx");
    fs::copy(bin_path(), &r7_safe_rel_bin).unwrap();
    fs::set_permissions(&r7_safe_rel_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let target_link = r7_untrusted_holder.join("target_link");
    symlink(&r7_safe_target, &target_link).unwrap();
    fs::set_permissions(&r7_untrusted_holder, fs::Permissions::from_mode(0o777)).unwrap();

    let skip_sym_res = Command::new("/bin/bash")
        .arg(install_script_path())
        .args(["--skip-build", "--yes", "--agents", "claude"])
        .env("HOME", &fake_home)
        .env("CARGO_TARGET_DIR", &target_link)
        .env("PATH", "/usr/bin:/bin")
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(
        !skip_sym_res.status.success(),
        "--skip-build through untrusted 0777 CARGO_TARGET_DIR symlink must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&skip_sym_res.stderr).contains("world-writable"),
        "expected world-writable error for --skip-build target_link: {}",
        String::from_utf8_lossy(&skip_sym_res.stderr)
    );
    assert!(!fake_home.join(".local/bin/lossless-agent-ctx").exists());
    let _ = fs::set_permissions(&r7_untrusted_holder, fs::Permissions::from_mode(0o755));

    // -------------------------------------------------------------------------
    // #61252: Direct Rust CLI `install --binary-path` validates all path components,
    // symlinks, owner, mode bits, and ACLs on real (`!dry_run`) install!
    // -------------------------------------------------------------------------
    let cli_cfg = td.join("r7_cli_trust.json");
    fs::write(&cli_cfg, cfg_sentinel).unwrap();

    // (a) 0777 parent directory -> rejected.
    let ww_parent = td.join("r7_ww_parent");
    fs::create_dir_all(&ww_parent).unwrap();
    let ww_parent_bin = ww_parent.join("lossless-agent-ctx");
    fs::copy(bin_path(), &ww_parent_bin).unwrap();
    fs::set_permissions(&ww_parent_bin, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&ww_parent, fs::Permissions::from_mode(0o777)).unwrap();
    let res_ww_parent = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "claude",
            "--target",
            cli_cfg.to_str().unwrap(),
            "--binary-path",
            ww_parent_bin.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(!res_ww_parent.status.success(), "0777 parent must fail");
    assert!(
        String::from_utf8_lossy(&res_ww_parent.stderr).contains("world-writable"),
        "expected world-writable parent error: {:?}",
        res_ww_parent
    );
    assert_eq!(fs::read_to_string(&cli_cfg).unwrap(), cfg_sentinel);
    let _ = fs::set_permissions(&ww_parent, fs::Permissions::from_mode(0o755));

    // (b) 0777 binary file -> rejected.
    let ww_file_dir = td.join("r7_ww_file_dir");
    fs::create_dir_all(&ww_file_dir).unwrap();
    let ww_file_bin = ww_file_dir.join("lossless-agent-ctx");
    fs::copy(bin_path(), &ww_file_bin).unwrap();
    fs::set_permissions(&ww_file_bin, fs::Permissions::from_mode(0o777)).unwrap();
    let res_ww_file = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "claude",
            "--target",
            cli_cfg.to_str().unwrap(),
            "--binary-path",
            ww_file_bin.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(!res_ww_file.status.success(), "0777 binary file must fail");
    assert_eq!(fs::read_to_string(&cli_cfg).unwrap(), cfg_sentinel);

    // (c) Intermediate directory symlink inside 0777 dir -> rejected.
    let cli_untrusted = td.join("r7_cli_untrusted");
    let cli_safe_root = td.join("r7_cli_safe_root");
    fs::create_dir_all(&cli_untrusted).unwrap();
    fs::create_dir_all(cli_safe_root.join("sub")).unwrap();
    let cli_safe_bin = cli_safe_root.join("sub/lossless-agent-ctx");
    fs::copy(bin_path(), &cli_safe_bin).unwrap();
    fs::set_permissions(&cli_safe_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let cli_dir_link = cli_untrusted.join("dir_link");
    symlink(&cli_safe_root, &cli_dir_link).unwrap();
    fs::set_permissions(&cli_untrusted, fs::Permissions::from_mode(0o777)).unwrap();
    let res_dir_link = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "claude",
            "--target",
            cli_cfg.to_str().unwrap(),
            "--binary-path",
            cli_dir_link
                .join("sub/lossless-agent-ctx")
                .to_str()
                .unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        !res_dir_link.status.success(),
        "intermediate dir symlink in 0777 dir must fail in Rust CLI"
    );
    assert_eq!(fs::read_to_string(&cli_cfg).unwrap(), cfg_sentinel);
    let _ = fs::set_permissions(&cli_untrusted, fs::Permissions::from_mode(0o755));

    // (d) macOS APFS writable ACL on binary dir -> rejected by direct Rust CLI.
    #[cfg(target_os = "macos")]
    {
        let cli_acl_dir = td.join("r7_cli_acl_dir");
        fs::create_dir_all(&cli_acl_dir).unwrap();
        let cli_acl_bin = cli_acl_dir.join("lossless-agent-ctx");
        fs::copy(bin_path(), &cli_acl_bin).unwrap();
        fs::set_permissions(&cli_acl_bin, fs::Permissions::from_mode(0o755)).unwrap();
        if Command::new("/bin/chmod")
            .args([
                "+a",
                "everyone allow add_file,delete",
                cli_acl_dir.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
        {
            let res_acl = Command::new(bin_path())
                .args([
                    "install",
                    "--agent",
                    "claude",
                    "--target",
                    cli_cfg.to_str().unwrap(),
                    "--binary-path",
                    cli_acl_bin.to_str().unwrap(),
                ])
                .env("HOME", &fake_home)
                .output()
                .unwrap();
            assert!(
                !res_acl.status.success(),
                "third-party writable ACL dir must be rejected by Rust CLI"
            );
            assert!(
                String::from_utf8_lossy(&res_acl.stderr).contains("ACL"),
                "expected ACL error: {:?}",
                res_acl
            );
            assert_eq!(fs::read_to_string(&cli_cfg).unwrap(), cfg_sentinel);
            let _ = Command::new("/bin/chmod")
                .args(["-N", cli_acl_dir.to_str().unwrap()])
                .status();
        }
    }

    // -------------------------------------------------------------------------
    // #61254: Strict POSIX effective execute permission check (`0641` rejected for
    // non-root owner; `0700` allowed).
    // -------------------------------------------------------------------------
    let perm_dir = td.join("r7_perm_dir");
    fs::create_dir_all(&perm_dir).unwrap();
    let perm_bin = perm_dir.join("lossless-agent-ctx");
    fs::copy(bin_path(), &perm_bin).unwrap();

    // Non-root owner with `0641` (owner has rw-, other has --x) must be REJECTED.
    let is_root = rustix::process::geteuid().as_raw() == 0;
    if !is_root {
        fs::set_permissions(&perm_bin, fs::Permissions::from_mode(0o641)).unwrap();
        let res_0641 = Command::new(bin_path())
            .args([
                "install",
                "--agent",
                "claude",
                "--target",
                cli_cfg.to_str().unwrap(),
                "--binary-path",
                perm_bin.to_str().unwrap(),
            ])
            .env("HOME", &fake_home)
            .output()
            .unwrap();
        assert!(
            !res_0641.status.success(),
            "owned 0641 file must be rejected for non-root user"
        );
        assert!(
            String::from_utf8_lossy(&res_0641.stderr).contains("not executable"),
            "expected not executable error for 0641: {:?}",
            res_0641
        );
        assert_eq!(fs::read_to_string(&cli_cfg).unwrap(), cfg_sentinel);
    }

    // Owned `0700` file MUST succeed!
    fs::set_permissions(&perm_bin, fs::Permissions::from_mode(0o700)).unwrap();
    let res_0700 = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "claude",
            "--target",
            cli_cfg.to_str().unwrap(),
            "--binary-path",
            perm_bin.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        res_0700.status.success(),
        "owned 0700 binary must succeed: {:?}",
        res_0700
    );
    assert!(
        fs::read_to_string(&cli_cfg)
            .unwrap()
            .contains(&perm_bin.display().to_string())
    );

    let _ = fs::remove_dir_all(&td);
}

#[test]
fn round8_review_regressions_nl_dir_config_parent_trust_and_group_writable() {
    let td = temp_dir("r8_regressions");
    let fake_home = td.join("home");
    fs::create_dir_all(&fake_home).unwrap();

    // -------------------------------------------------------------------------
    // #61263: Intermediate symlink pointing to a directory with a trailing newline
    // MUST be rejected when used as `--install-path` or `CARGO_TARGET_DIR`!
    // -------------------------------------------------------------------------
    let nl_dir_real = td.join("r8_nl_dir\n");
    let nl_dir_sub = nl_dir_real.join("sub");
    fs::create_dir_all(&nl_dir_sub).unwrap();
    let nl_dir_link = td.join("r8_nl_dir_link");
    symlink(&nl_dir_real, &nl_dir_link).unwrap();

    let nl_install_res = run_install_script(
        "/bin/bash",
        &[
            "--yes",
            "--binary",
            bin_path(),
            "--install-path",
            nl_dir_link.join("sub/lossless-agent-ctx").to_str().unwrap(),
            "--agents",
            "claude",
        ],
        &fake_home,
        "/usr/bin:/bin",
        None,
    );
    assert!(
        !nl_install_res.status.success(),
        "--install-path through trailing-newline directory symlink must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&nl_install_res.stderr).contains("newline"),
        "expected newline rejection for --install-path: {}",
        String::from_utf8_lossy(&nl_install_res.stderr)
    );
    assert!(!nl_dir_sub.join("lossless-agent-ctx").exists());

    let nl_cargo_dir = td.join("r8_nl_cargo_shim");
    fs::create_dir_all(&nl_cargo_dir).unwrap();
    let nl_cargo_trap = td.join("r8_nl_cargo_ran");
    let nl_cargo_shim = nl_cargo_dir.join("cargo");
    fs::write(
        &nl_cargo_shim,
        format!(
            "#!/bin/sh\necho ran > '{}'\nexit 99\n",
            nl_cargo_trap.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&nl_cargo_shim, fs::Permissions::from_mode(0o755)).unwrap();

    let nl_build_res = Command::new("/bin/bash")
        .arg(install_script_path())
        .args(["--yes", "--agents", "claude"])
        .env("HOME", &fake_home)
        .env("CARGO_TARGET_DIR", nl_dir_link.join("sub"))
        .env("PATH", format!("{}:/usr/bin:/bin", nl_cargo_dir.display()))
        .env_remove("CLAUDE_CONFIG_DIR")
        .env_remove("CODEX_HOME")
        .output()
        .unwrap();
    assert!(
        !nl_build_res.status.success(),
        "CARGO_TARGET_DIR through trailing-newline directory symlink must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&nl_build_res.stderr).contains("newline"),
        "expected newline rejection for CARGO_TARGET_DIR: {}",
        String::from_utf8_lossy(&nl_build_res.stderr)
    );
    assert!(
        !nl_cargo_trap.exists(),
        "cargo must never run on newline CARGO_TARGET_DIR"
    );

    // -------------------------------------------------------------------------
    // #61264: Config write (`--target`) rejects world-writable (0777) and
    // group-writable (0775) parent directories without creating files or subdirs!
    // -------------------------------------------------------------------------
    let cfg_ww_dir = td.join("r8_cfg_ww");
    fs::create_dir_all(&cfg_ww_dir).unwrap();
    fs::set_permissions(&cfg_ww_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let ww_target = cfg_ww_dir.join("settings.json");
    let ww_nested_target = cfg_ww_dir.join("newsub/hooks.json");

    let res_cfg_ww = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "claude",
            "--target",
            ww_target.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        !res_cfg_ww.status.success(),
        "0777 config parent directory must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&res_cfg_ww.stderr).contains("world-writable"),
        "expected world-writable error for config target: {:?}",
        res_cfg_ww
    );
    assert!(!ww_target.exists());

    let res_cfg_ww_nested = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "codex",
            "--target",
            ww_nested_target.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        !res_cfg_ww_nested.status.success(),
        "0777 ancestor of non-existent config subdir must be rejected"
    );
    assert!(!cfg_ww_dir.join("newsub").exists());
    let _ = fs::set_permissions(&cfg_ww_dir, fs::Permissions::from_mode(0o755));

    // -------------------------------------------------------------------------
    // #61266: Group-writable (0775) directories and binaries are rejected fail-closed
    // in BOTH `install.sh` and Rust CLI (`--target` and `--binary-path`)!
    // -------------------------------------------------------------------------
    let gw_dir = td.join("r8_gw_dir");
    fs::create_dir_all(&gw_dir).unwrap();
    let gw_cfg_target = gw_dir.join("settings.json");
    fs::set_permissions(&gw_dir, fs::Permissions::from_mode(0o775)).unwrap();

    // (a) Rust CLI --target in 0775 parent -> rejected.
    let res_gw_cfg = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "claude",
            "--target",
            gw_cfg_target.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        !res_gw_cfg.status.success(),
        "0775 config parent dir must be rejected fail-closed"
    );
    assert!(
        String::from_utf8_lossy(&res_gw_cfg.stderr).contains("group-writable"),
        "expected group-writable error for --target: {:?}",
        res_gw_cfg
    );
    assert!(!gw_cfg_target.exists());

    // (b) install.sh --install-path in 0775 dir -> rejected.
    let res_gw_script_dir = run_install_script(
        "/bin/bash",
        &[
            "--yes",
            "--binary",
            bin_path(),
            "--install-path",
            gw_dir.to_str().unwrap(),
            "--agents",
            "claude",
        ],
        &fake_home,
        "/usr/bin:/bin",
        None,
    );
    assert!(
        !res_gw_script_dir.status.success(),
        "install.sh must reject 0775 install dir fail-closed"
    );
    assert!(
        String::from_utf8_lossy(&res_gw_script_dir.stderr).contains("group-writable"),
        "expected group-writable error from install.sh: {}",
        String::from_utf8_lossy(&res_gw_script_dir.stderr)
    );
    let _ = fs::set_permissions(&gw_dir, fs::Permissions::from_mode(0o755));

    // (c) 0775 binary file rejected by BOTH install.sh `--binary` AND Rust CLI `--binary-path`.
    let gw_bin_dir = td.join("r8_gw_bin_dir");
    fs::create_dir_all(&gw_bin_dir).unwrap();
    let gw_bin = gw_bin_dir.join("lossless-agent-ctx");
    fs::copy(bin_path(), &gw_bin).unwrap();
    fs::set_permissions(&gw_bin, fs::Permissions::from_mode(0o775)).unwrap();

    let res_gw_script_bin = run_install_script(
        "/bin/bash",
        &[
            "--yes",
            "--binary",
            gw_bin.to_str().unwrap(),
            "--agents",
            "claude",
        ],
        &fake_home,
        "/usr/bin:/bin",
        None,
    );
    assert!(
        !res_gw_script_bin.status.success(),
        "install.sh must reject 0775 --binary fail-closed"
    );
    assert!(
        String::from_utf8_lossy(&res_gw_script_bin.stderr).contains("group-writable"),
        "expected group-writable error for 0775 --binary: {}",
        String::from_utf8_lossy(&res_gw_script_bin.stderr)
    );

    let safe_cfg = td.join("r8_safe_cfg.json");
    let res_gw_cli_bin = Command::new(bin_path())
        .args([
            "install",
            "--agent",
            "claude",
            "--target",
            safe_cfg.to_str().unwrap(),
            "--binary-path",
            gw_bin.to_str().unwrap(),
        ])
        .env("HOME", &fake_home)
        .output()
        .unwrap();
    assert!(
        !res_gw_cli_bin.status.success(),
        "Rust CLI must reject 0775 --binary-path fail-closed"
    );
    assert!(
        String::from_utf8_lossy(&res_gw_cli_bin.stderr).contains("group-writable"),
        "expected group-writable error from Rust CLI: {:?}",
        res_gw_cli_bin
    );
    assert!(!safe_cfg.exists());

    let _ = fs::remove_dir_all(&td);
}
