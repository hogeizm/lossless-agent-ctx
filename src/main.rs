#![forbid(unsafe_code)]

use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use lossless_agent_ctx::agents::compact::{derive_project_key, resolve_explicit_project_arg};
use lossless_agent_ctx::agents::{
    antigravity, claude, codex, current_exe_str, resolve_target_path,
};
use lossless_agent_ctx::config::{APP_NAME, Config, default_config_path};
use lossless_agent_ctx::core::archive::{
    GrepOptions, LinesOptions, list_session_archives, recall_grep, recall_lines,
};
use lossless_agent_ctx::core::memory_provider::{promote_entries, recall_chunks};
use lossless_agent_ctx::core::work_ledger::{
    NewLedgerEntry, PruneOutcome, list_entries, list_promotable_entries, marker_dedup_key,
    prune_expired_ledgers, render_snapshot, search_entries, step_dedup_key, upsert_entry,
};
use serde_json::{Value, json};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    match args[0].as_str() {
        "hook" => cmd_hook(&args[1..]),
        "recall" => cmd_recall(&args[1..]),
        "work-mem" => cmd_work_mem(&args[1..]),
        "status" => cmd_status(&args[1..]),
        "doctor" => cmd_doctor(&args[1..]),
        "install" => cmd_install(&args[1..], false),
        "uninstall" => cmd_install(&args[1..], true),
        "--version" | "-V" => {
            println!("{APP_NAME} {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown subcommand: {other}");
            print_usage();
            ExitCode::from(2)
        }
    }
}

fn print_usage() {
    println!(
        "{APP_NAME} {} — Local lossless context compaction hook, Work Ledger & recall archive

USAGE:
  {APP_NAME} hook --agent <claude|codex|antigravity> [--event <post-tool-use|pre-compact|session-start|pre-invocation|stop>]
  {APP_NAME} recall --session-id <ID> --obs-id <ID> (--grep <PAT> [--fixed-strings] [--ignore-case] [--context N] | --lines <START:END> [--offset N])
  {APP_NAME} work-mem checkpoint --project <NAME|DIR> --session-id <ID> [--step <TEXT>...] [--decision <TEXT>...] [--blocker <TEXT>...]
  {APP_NAME} work-mem search --project <NAME|DIR> --query <Q> [--limit N] [--json]
  {APP_NAME} work-mem snapshot --project <NAME|DIR> [--max-chars N]
  {APP_NAME} work-mem list --project <NAME|DIR> [--limit N] [--json]
  {APP_NAME} work-mem promote --project <NAME|DIR> [--limit N]
  {APP_NAME} work-mem recall-external --project <NAME|DIR> --query <Q>
  {APP_NAME} work-mem prune [--ttl-days N]
  {APP_NAME} status [--json]
  {APP_NAME} doctor [--claude-target <PATH>] [--codex-target <PATH>] [--antigravity-target <PATH>]
  {APP_NAME} install --agent <claude|codex|antigravity> [--target <PATH>] [--binary-path <PATH>] [--dry-run]
  {APP_NAME} uninstall --agent <claude|codex|antigravity> [--target <PATH>] [--dry-run]",
        env!("CARGO_PKG_VERSION")
    );
}

fn cmd_hook(args: &[String]) -> ExitCode {
    let Some(agent) = parse_flag_value(args, "--agent") else {
        println!("{{}}");
        return ExitCode::SUCCESS;
    };
    let event = parse_flag_value(args, "--event").unwrap_or_else(|| "post-tool-use".to_string());

    let mut stdin_buf = String::new();
    if io::stdin().read_to_string(&mut stdin_buf).is_err() || stdin_buf.trim().is_empty() {
        println!("{{}}");
        return ExitCode::SUCCESS;
    }
    let payload: Value = match serde_json::from_str(&stdin_buf) {
        Ok(v) => v,
        Err(_) => {
            println!("{{}}");
            return ExitCode::SUCCESS;
        }
    };

    let cfg = Config::load_user_strict();
    let recall_bin = current_exe_str();

    // Claude PreCompact uses plain text stdout as custom compaction instructions (<= 10k chars).
    if agent == "claude" && event == "pre-compact" {
        if let Some(instructions) = claude::handle_pre_compact(&payload, &cfg) {
            print!("{instructions}");
        }
        return ExitCode::SUCCESS;
    }

    let out = match (agent.as_str(), event.as_str()) {
        ("claude", "post-tool-use") => claude::handle_post_tool_use(&payload, &cfg, &recall_bin),
        ("claude", "session-start") => claude::handle_session_start(&payload, &cfg),
        ("claude", "stop") => claude::handle_stop(&payload, &cfg),
        ("codex", "post-tool-use") => codex::handle_post_tool_use(&payload, &cfg, &recall_bin),
        ("codex", "session-start") => codex::handle_session_start(&payload, &cfg),
        ("codex", "stop") => codex::handle_stop(&payload, &cfg),
        ("antigravity", "post-tool-use") => {
            antigravity::handle_post_tool_use(&payload, &cfg, &recall_bin)
        }
        ("antigravity", "pre-invocation") => antigravity::handle_pre_invocation(&payload, &cfg),
        ("antigravity", "stop" | "post-invocation") => antigravity::handle_stop(&payload, &cfg),
        _ => json!({}),
    };

    match serde_json::to_string(&out) {
        Ok(s) => println!("{s}"),
        Err(_) => println!("{{}}"),
    }
    ExitCode::SUCCESS
}

fn cmd_work_mem(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!(
            "error: work-mem requires a subcommand (checkpoint|search|snapshot|list|promote|recall-external|prune)"
        );
        return ExitCode::from(2);
    }
    let cfg = Config::load_user_strict();
    let state_dir = cfg.resolved_state_dir();
    let cwd_owned = std::env::current_dir()
        .ok()
        .and_then(|p| p.to_str().map(String::from));
    let project_arg = parse_flag_value(args, "--project");
    let project = match project_arg.as_deref() {
        Some(explicit) => resolve_explicit_project_arg(explicit),
        None => derive_project_key(cwd_owned.as_deref()),
    };

    match args[0].as_str() {
        "checkpoint" => {
            let session_id = parse_flag_value(&args[1..], "--session-id")
                .unwrap_or_else(|| "manual".to_string());
            let mut added = 0usize;
            let mut skipped_sensitive = 0usize;
            let mut errors: Vec<String> = Vec::new();
            for (flag, kind, status) in [
                ("--step", "plan_step", "open"),
                ("--step-done", "plan_step", "done"),
                ("--decision", "decision", "done"),
                ("--blocker", "blocker", "open"),
            ] {
                for val in parse_flag_values(&args[1..], flag) {
                    let dedup = if kind == "plan_step" {
                        step_dedup_key(&project, &val)
                    } else {
                        marker_dedup_key(&project, kind, &val)
                    };
                    match upsert_entry(
                        &state_dir,
                        &NewLedgerEntry {
                            session_id: &session_id,
                            project: &project,
                            kind,
                            status,
                            title: &val,
                            body: "",
                            obs_ids: Vec::new(),
                            files: Vec::new(),
                            dedup_key: Some(dedup),
                        },
                    ) {
                        Ok(Some(_)) => added += 1,
                        Ok(None) => skipped_sensitive += 1,
                        Err(e) => errors.push(format!("{flag} '{}': {e}", val)),
                    }
                }
            }
            println!(
                "{}",
                json!({
                    "project": project,
                    "recorded": added,
                    "skipped_sensitive": skipped_sensitive,
                    "errors": errors,
                })
            );
            if !errors.is_empty() {
                eprintln!(
                    "work-mem checkpoint failed for {} item(s) ({added} recorded before failure)",
                    errors.len()
                );
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        "search" => {
            let query = parse_flag_value(&args[1..], "--query").unwrap_or_default();
            let limit = match parse_optional_usize_flag(&args[1..], "--limit", 10) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            match search_entries(&state_dir, &project, &query, limit) {
                Ok(items) => {
                    if has_flag(&args[1..], "--json") {
                        println!("{}", serde_json::to_string_pretty(&items).unwrap());
                    } else {
                        for e in &items {
                            println!("[{}|{}] {} — {}", e.kind, e.status, e.title, e.body);
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("work-mem search error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "snapshot" => {
            let max_chars = match parse_optional_usize_flag(
                &args[1..],
                "--max-chars",
                cfg.compact.snapshot_max_chars,
            ) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            match render_snapshot(&state_dir, &project, max_chars) {
                Ok(Some(s)) => {
                    println!("{s}");
                    ExitCode::SUCCESS
                }
                Ok(None) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("work-mem snapshot error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "list" => {
            let limit = match parse_optional_usize_flag(&args[1..], "--limit", 20) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            match list_entries(&state_dir, &project, limit) {
                Ok(items) => {
                    if has_flag(&args[1..], "--json") {
                        println!("{}", serde_json::to_string_pretty(&items).unwrap());
                    } else {
                        for e in &items {
                            println!("#{} [{}|{}] {}", e.id, e.kind, e.status, e.title);
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("work-mem list error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "promote" => {
            let limit = match parse_optional_usize_flag(&args[1..], "--limit", 30) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            match list_promotable_entries(&state_dir, &project, limit)
                .and_then(|entries| promote_entries(&cfg.memory_provider, &project, &entries))
            {
                Ok(res) => {
                    println!("{}", serde_json::to_string_pretty(&res).unwrap());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("work-mem promote error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "recall-external" => {
            let query = parse_flag_value(&args[1..], "--query").unwrap_or_default();
            let chunks = recall_chunks(&cfg.memory_provider, &project, &query, &[]);
            println!("{}", serde_json::to_string_pretty(&chunks).unwrap());
            ExitCode::SUCCESS
        }
        "prune" => {
            let ttl = match parse_optional_u64_flag(&args[1..], "--ttl-days", 15) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            match prune_expired_ledgers(&state_dir, ttl) {
                Ok(PruneOutcome::Completed { removed }) => {
                    println!(
                        "{}",
                        json!({"status": "ok", "removed_ledgers": removed, "ttl_days": ttl})
                    );
                    ExitCode::SUCCESS
                }
                Ok(PruneOutcome::BusySkipped) => {
                    println!(
                        "{}",
                        json!({"status": "busy_skipped", "removed_ledgers": 0, "ttl_days": ttl})
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("work-mem prune error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("unknown work-mem subcommand: {other}");
            ExitCode::from(2)
        }
    }
}

fn cmd_recall(args: &[String]) -> ExitCode {
    let Some(session_id) = parse_flag_value(args, "--session-id") else {
        eprintln!("error: --session-id is required");
        return ExitCode::from(2);
    };
    let Some(obs_id) = parse_flag_value(args, "--obs-id") else {
        eprintln!("error: --obs-id is required");
        return ExitCode::from(2);
    };

    let cfg = Config::load_user_strict();
    let archive_dir = cfg.resolved_archive_dir();
    let max_chars = match parse_optional_usize_flag(args, "--max-chars", cfg.recall_page_chars) {
        Ok(v) => v.max(256),
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    if let Some(pattern) = parse_flag_value(args, "--grep") {
        let context_lines = match parse_optional_usize_flag(args, "--context", 0) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        };
        let opts = GrepOptions {
            pattern,
            fixed_strings: has_flag(args, "--fixed-strings") || has_flag(args, "-F"),
            ignore_case: has_flag(args, "--ignore-case") || has_flag(args, "-i"),
            context_lines,
            max_chars,
        };
        match recall_grep(&archive_dir, &session_id, &obs_id, &opts) {
            Ok(res) => {
                print!("{}", res.text);
                if let Some(hint) = res.next_hint {
                    eprintln!("{hint}");
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("recall error: {e}");
                ExitCode::from(1)
            }
        }
    } else if let Some(lines_spec) = parse_flag_value(args, "--lines") {
        let (start_line, end_line) = match parse_line_range(&lines_spec) {
            Some(pair) => pair,
            None => {
                eprintln!("error: --lines must be START:END or LINE (1-based)");
                return ExitCode::from(2);
            }
        };
        let char_offset = match parse_optional_usize_flag(args, "--offset", 0) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        };
        let opts = LinesOptions {
            start_line,
            end_line,
            char_offset,
            max_chars,
        };
        match recall_lines(&archive_dir, &session_id, &obs_id, &opts) {
            Ok(res) => {
                print!("{}", res.text);
                if let Some(hint) = res.next_hint {
                    eprintln!("{hint}");
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("recall error: {e}");
                ExitCode::from(1)
            }
        }
    } else {
        eprintln!("error: specify either --grep <PAT> or --lines <START:END>");
        ExitCode::from(2)
    }
}

fn cmd_status(args: &[String]) -> ExitCode {
    let cfg = Config::load_user_strict();
    let archive_dir = cfg.resolved_archive_dir();
    let as_json = has_flag(args, "--json");

    match list_session_archives(&archive_dir) {
        Ok(list) => {
            if as_json {
                let total_obs: i64 = list.iter().map(|s| s.observations).sum();
                let total_chars: i64 = list.iter().map(|s| s.total_chars).sum();
                let v = json!({
                    "archive_dir": archive_dir.display().to_string(),
                    "session_count": list.len(),
                    "total_observations": total_obs,
                    "total_archived_chars": total_chars,
                    "sessions": list,
                });
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
            } else {
                println!("Archive directory: {}", archive_dir.display());
                println!("Sessions: {}", list.len());
                for s in &list {
                    println!(
                        "  {}  obs={:<4} chars={:<10} bytes={}",
                        &s.session_hash[..12],
                        s.observations,
                        s.total_chars,
                        s.total_bytes
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("status error: {e}");
            ExitCode::from(1)
        }
    }
}

struct DoctorArgs {
    claude_target: Option<PathBuf>,
    codex_target: Option<PathBuf>,
    antigravity_target: Option<PathBuf>,
}

struct InstallArgs {
    agent: String,
    target: Option<PathBuf>,
    binary_path: Option<PathBuf>,
    dry_run: bool,
}

fn consume_next_value<'a>(
    args: &'a [String],
    i: &mut usize,
    flag: &str,
) -> Result<&'a str, String> {
    let raw = args
        .get(*i + 1)
        .map(String::as_str)
        .ok_or_else(|| format!("{flag} requires a non-empty value"))?;
    if raw.trim().is_empty() || raw.starts_with('-') {
        return Err(format!(
            "{flag} requires a non-empty value (use {flag}=<value> if the value starts with '-')"
        ));
    }
    *i += 2;
    Ok(raw)
}

fn set_unique_path(slot: &mut Option<PathBuf>, flag: &str, raw: &str) -> Result<(), String> {
    if raw.trim().is_empty() {
        return Err(format!("{flag} requires a non-empty file path"));
    }
    if slot.is_some() {
        return Err(format!("{flag} may only be specified once"));
    }
    *slot = Some(PathBuf::from(raw));
    Ok(())
}

fn parse_doctor_args(args: &[String]) -> Result<DoctorArgs, String> {
    let mut parsed = DoctorArgs {
        claude_target: None,
        codex_target: None,
        antigravity_target: None,
    };
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--claude-target" {
            let val = consume_next_value(args, &mut i, "--claude-target")?;
            set_unique_path(&mut parsed.claude_target, "--claude-target", val)?;
        } else if let Some(rest) = arg.strip_prefix("--claude-target=") {
            set_unique_path(&mut parsed.claude_target, "--claude-target", rest)?;
            i += 1;
        } else if arg == "--codex-target" {
            let val = consume_next_value(args, &mut i, "--codex-target")?;
            set_unique_path(&mut parsed.codex_target, "--codex-target", val)?;
        } else if let Some(rest) = arg.strip_prefix("--codex-target=") {
            set_unique_path(&mut parsed.codex_target, "--codex-target", rest)?;
            i += 1;
        } else if arg == "--antigravity-target" {
            let val = consume_next_value(args, &mut i, "--antigravity-target")?;
            set_unique_path(&mut parsed.antigravity_target, "--antigravity-target", val)?;
        } else if let Some(rest) = arg.strip_prefix("--antigravity-target=") {
            set_unique_path(&mut parsed.antigravity_target, "--antigravity-target", rest)?;
            i += 1;
        } else if arg.starts_with('-') {
            return Err(format!("unknown option for doctor: {arg}"));
        } else {
            return Err(format!("unexpected positional argument for doctor: {arg}"));
        }
    }
    Ok(parsed)
}

fn parse_install_args(args: &[String], uninstall: bool) -> Result<InstallArgs, String> {
    let subcmd = if uninstall { "uninstall" } else { "install" };
    let mut agent: Option<String> = None;
    let mut target: Option<PathBuf> = None;
    let mut binary_path: Option<PathBuf> = None;
    let mut dry_run = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--agent" {
            let val = consume_next_value(args, &mut i, "--agent")?;
            if agent.is_some() {
                return Err("--agent may only be specified once".to_string());
            }
            agent = Some(val.to_string());
        } else if let Some(rest) = arg.strip_prefix("--agent=") {
            if rest.trim().is_empty() {
                return Err("--agent requires a non-empty value".to_string());
            }
            if agent.is_some() {
                return Err("--agent may only be specified once".to_string());
            }
            agent = Some(rest.to_string());
            i += 1;
        } else if arg == "--target" {
            let val = consume_next_value(args, &mut i, "--target")?;
            set_unique_path(&mut target, "--target", val)?;
        } else if let Some(rest) = arg.strip_prefix("--target=") {
            set_unique_path(&mut target, "--target", rest)?;
            i += 1;
        } else if arg == "--binary-path" {
            if uninstall {
                return Err("--binary-path is only supported with install".to_string());
            }
            let val = consume_next_value(args, &mut i, "--binary-path")?;
            set_unique_path(&mut binary_path, "--binary-path", val)?;
        } else if let Some(rest) = arg.strip_prefix("--binary-path=") {
            if uninstall {
                return Err("--binary-path is only supported with install".to_string());
            }
            set_unique_path(&mut binary_path, "--binary-path", rest)?;
            i += 1;
        } else if arg == "--dry-run" {
            dry_run = true;
            i += 1;
        } else if arg.starts_with('-') {
            return Err(format!("unknown option for {subcmd}: {arg}"));
        } else {
            return Err(format!(
                "unexpected positional argument for {subcmd}: {arg}"
            ));
        }
    }

    let Some(agent) = agent else {
        return Err("--agent <claude|codex|antigravity> is required".to_string());
    };
    Ok(InstallArgs {
        agent,
        target,
        binary_path,
        dry_run,
    })
}

fn cmd_doctor(args: &[String]) -> ExitCode {
    let parsed = match parse_doctor_args(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let claude_target = match parsed.claude_target {
        Some(p) => match resolve_target_path(&p) {
            Ok(resolved) => Some(resolved),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        },
        None => None,
    };
    let codex_target = match parsed.codex_target {
        Some(p) => match resolve_target_path(&p) {
            Ok(resolved) => Some(resolved),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        },
        None => None,
    };
    let antigravity_target = match parsed.antigravity_target {
        Some(p) => match resolve_target_path(&p) {
            Ok(resolved) => Some(resolved),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        },
        None => None,
    };

    let cfg_path = default_config_path();
    let cfg_check = match Config::load_from_secure_path(&cfg_path) {
        Ok(Some(_)) => json!({"status": "ok", "path": cfg_path.display().to_string()}),
        Ok(None) => {
            json!({"status": "default (no config file)", "path": cfg_path.display().to_string()})
        }
        Err(e) => {
            json!({"status": "rejected_fail_open", "path": cfg_path.display().to_string(), "reason": e})
        }
    };
    let cfg = Config::load_user_strict();
    let claude_doc = match claude_target.as_deref() {
        Some(p) => claude::doctor_for_target(p),
        None => claude::doctor(),
    };
    let codex_doc = match codex_target.as_deref() {
        Some(p) => codex::doctor_for_target(p),
        None => codex::doctor(),
    };
    let antigravity_doc = match antigravity_target.as_deref() {
        Some(p) => antigravity::doctor_for_target(&cfg, p),
        None => antigravity::doctor(&cfg),
    };
    let report = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "binary": current_exe_str(),
        "config": cfg_check,
        "archive_dir": cfg.resolved_archive_dir().display().to_string(),
        "state_dir": cfg.resolved_state_dir().display().to_string(),
        "thresholds": cfg.thresholds,
        "memory_provider_type": cfg.memory_provider.provider_type,
        "agents": {
            "claude": claude_doc,
            "codex": codex_doc,
            "antigravity": antigravity_doc,
        }
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    ExitCode::SUCCESS
}

fn cmd_install(args: &[String], uninstall: bool) -> ExitCode {
    let parsed = match parse_install_args(args, uninstall) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let res = match (parsed.agent.as_str(), uninstall) {
        ("claude", false) => {
            let p = parsed.target.unwrap_or_else(claude::claude_settings_path);
            claude::install_to_with_binary(&p, parsed.dry_run, parsed.binary_path.as_deref())
        }
        ("claude", true) => match parsed.target.as_deref() {
            Some(p) => claude::uninstall_from(p, parsed.dry_run),
            None => claude::uninstall(parsed.dry_run),
        },
        ("codex", false) => {
            let p = parsed.target.unwrap_or_else(codex::codex_hooks_path);
            codex::install_to_with_binary(&p, parsed.dry_run, parsed.binary_path.as_deref())
        }
        ("codex", true) => match parsed.target.as_deref() {
            Some(p) => codex::uninstall_from(p, parsed.dry_run),
            None => codex::uninstall(parsed.dry_run),
        },
        ("antigravity", false) => {
            let p = parsed
                .target
                .unwrap_or_else(antigravity::antigravity_hooks_path);
            antigravity::install_to_with_binary(&p, parsed.dry_run, parsed.binary_path.as_deref())
        }
        ("antigravity", true) => match parsed.target.as_deref() {
            Some(p) => antigravity::uninstall_from(p, parsed.dry_run),
            None => antigravity::uninstall(parsed.dry_run),
        },
        _ => Err(format!("unsupported agent: {}", parsed.agent)),
    };
    match res {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn parse_flag_value(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == flag {
            return args.get(i + 1).cloned();
        }
        if let Some(rest) = args[i].strip_prefix(&prefix) {
            return Some(rest.to_string());
        }
        i += 1;
    }
    None
}

fn parse_flag_values(args: &[String], flag: &str) -> Vec<String> {
    let prefix = format!("{flag}=");
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == flag {
            if let Some(v) = args.get(i + 1) {
                out.push(v.clone());
                i += 2;
                continue;
            }
        } else if let Some(rest) = args[i].strip_prefix(&prefix) {
            out.push(rest.to_string());
        }
        i += 1;
    }
    out
}

/// Strictly parse an optional `u64` flag: returns `default` ONLY when the flag is absent.
/// Returns `Err` if the flag is present with a missing or unparseable value so destructive
/// operations (e.g. `prune --ttl-days 90d`) abort safely instead of falling back to defaults.
fn parse_optional_u64_flag(args: &[String], flag: &str, default: u64) -> Result<u64, String> {
    let prefix = format!("{flag}=");
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == flag {
            let raw = args
                .get(i + 1)
                .filter(|s| !s.starts_with('-'))
                .ok_or_else(|| format!("{flag} requires an integer value"))?;
            return raw
                .parse::<u64>()
                .map_err(|_| format!("invalid integer for {flag}: '{raw}'"));
        }
        if let Some(rest) = args[i].strip_prefix(&prefix) {
            if rest.is_empty() {
                return Err(format!("{flag} requires an integer value"));
            }
            return rest
                .parse::<u64>()
                .map_err(|_| format!("invalid integer for {flag}: '{rest}'"));
        }
        i += 1;
    }
    Ok(default)
}

fn parse_optional_usize_flag(args: &[String], flag: &str, default: usize) -> Result<usize, String> {
    let v = parse_optional_u64_flag(args, flag, default as u64)?;
    usize::try_from(v).map_err(|_| format!("value out of range for {flag}: {v}"))
}

fn parse_line_range(spec: &str) -> Option<(usize, usize)> {
    if let Some((a, b)) = spec.split_once(':') {
        let start = a.parse::<usize>().ok()?;
        let end = b.parse::<usize>().ok()?;
        if start == 0 || end < start {
            return None;
        }
        Some((start, end))
    } else {
        let single = spec.parse::<usize>().ok()?;
        if single == 0 {
            return None;
        }
        Some((single, single))
    }
}
