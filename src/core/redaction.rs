use std::path::Path;
use std::sync::OnceLock;

use regex::RegexSet;

/// Lazily compiled secret patterns (never compiled on the < threshold fast path).
fn secret_regex_set() -> &'static RegexSet {
    static SET: OnceLock<RegexSet> = OnceLock::new();
    SET.get_or_init(|| {
        RegexSet::new([
            // Private key PEM blocks
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
            // Common API key prefixes
            r"\bsk-[A-Za-z0-9_-]{20,}\b",
            r"\bsk-ant-[A-Za-z0-9_-]{20,}\b",
            r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
            r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
            r"\bAKIA[0-9A-Z]{16}\b",
            r"\bAIza[0-9A-Za-z_-]{35}\b",
            r"\bxox[baprs]-[0-9A-Za-z-]{15,}\b",
            // Authorization / Bearer headers (HTTP headers and JSON/YAML quoted fields)
            r#"(?i)authorization['"]?\s*:\s*['"]?(?:bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{16,}"#,
            // Explicit secret assignments in env/config/JSON/YAML dumps
            r#"(?i)\b(?:api_key|apikey|secret_key|access_token|refresh_token|id_token|auth_token|client_secret|private_key|password|passwd)['"]?\s*[=:]\s*['"]?[A-Za-z0-9._~+/=-]{16,}"#,
        ])
        .expect("valid static secret regexes")
    })
}

// Sensitive file names, extensions, or directories shared between shell and path-only checks.
const SENSITIVE_MARKERS: &[&str] = &[
    "/.env",
    ".env.",
    ".env\n",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "/.ssh/",
    "/credentials",
    "credentials.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    "/.aws/",
    "/.netrc",
    "/.claude/settings.json",
    "/keys/",
    "api_keys.toml",
    "auth.json",
];

/// Returns true if a file path or shell command appears to access sensitive key/credential material
/// or dump environment variables (while distinguishing `env VAR=1 cmd` delegation from bare `env`).
pub fn is_sensitive_command_or_path(command_or_path: &str) -> bool {
    let lower = command_or_path.to_ascii_lowercase();

    // Inspect every command segment in the shell line for environment dump invocations
    // (`/usr/bin/printenv`, bare `env`, `set`, `export`, `export -p`, pipelines, etc.)
    // without falsely blocking `env VAR=1 cargo test` command delegation.
    if has_env_dump_command(&lower) {
        return true;
    }

    // Tokenize respecting shell quotes/escapes and redirect/control operators (`<`, `>`, `;`, `|`,
    // `&`, `(`, `)`, `,`, `=`) and inspect EVERY path component (including the final component)
    // and basename against all documented sensitive path rules (`.env*`, `*.key`, `*.pem`, `id_*`,
    // `*credentials*`, `*secret*`, `keys/`, `.ssh/`, `.aws/`).
    for tok in extract_shell_path_tokens(&lower) {
        let path = Path::new(&tok);
        if let Some(fname) = path.file_name().and_then(|s| s.to_str())
            && is_sensitive_filename(fname)
        {
            return true;
        }
        let mut prev_seg: Option<&str> = None;
        for comp in path.components() {
            match comp {
                std::path::Component::Normal(os) => {
                    if let Some(seg) = os.to_str() {
                        if matches!(seg, "keys" | ".ssh" | ".aws") {
                            return true;
                        }
                        if prev_seg == Some(".claude")
                            && matches!(seg, "settings.json" | "settings.local.json")
                        {
                            return true;
                        }
                        prev_seg = Some(seg);
                    } else {
                        prev_seg = None;
                    }
                }
                std::path::Component::CurDir => {}
                _ => prev_seg = None,
            }
        }
    }
    SENSITIVE_MARKERS.iter().any(|m| lower.contains(m))
}

fn is_sensitive_filename(fname: &str) -> bool {
    fname.starts_with(".env")
        || fname.starts_with("id_")
        || fname.contains("credentials")
        || fname.contains("secret")
        || fname.ends_with(".key")
        || fname.ends_with(".pem")
        || fname.ends_with(".p12")
        || fname.ends_with(".pfx")
        || matches!(fname, ".netrc" | "auth.json" | "api_keys.toml")
}

/// Path-only sensitivity check (does NOT treat path components like `packages/env` as shell
/// commands). Inspects EVERY path component (including intermediate directories) against
/// sensitive directory/filename rules and high-risk secret patterns.
pub fn is_sensitive_path(raw: &str) -> bool {
    if raw.is_empty() {
        return false;
    }
    if contains_high_risk_secret(raw) {
        return true;
    }
    let lower = raw.to_ascii_lowercase();
    let path = Path::new(&lower);
    let mut prev_seg: Option<&str> = None;
    for comp in path.components() {
        match comp {
            std::path::Component::Normal(os) => {
                if let Some(seg) = os.to_str() {
                    if is_sensitive_filename(seg) || matches!(seg, "keys" | ".ssh" | ".aws") {
                        return true;
                    }
                    if prev_seg == Some(".claude")
                        && matches!(seg, "settings.json" | "settings.local.json")
                    {
                        return true;
                    }
                    prev_seg = Some(seg);
                } else {
                    prev_seg = None;
                }
            }
            std::path::Component::CurDir => {}
            _ => prev_seg = None,
        }
    }
    SENSITIVE_MARKERS.iter().any(|m| lower.contains(m))
}

/// Check both the raw path string and (when it exists on disk) its canonicalized symlink target.
pub fn is_sensitive_resolved_path(raw: &str) -> bool {
    if is_sensitive_path(raw) {
        return true;
    }
    if let Ok(canon) = std::fs::canonicalize(Path::new(raw))
        && let Some(canon_str) = canon.to_str()
        && is_sensitive_path(canon_str)
    {
        return true;
    }
    false
}

const MAX_ENV_PARSE_DEPTH: u8 = 4;

fn has_env_dump_command(lower: &str) -> bool {
    has_env_dump_command_inner(lower, MAX_ENV_PARSE_DEPTH)
}

fn has_env_dump_command_inner(lower: &str, depth: u8) -> bool {
    if depth == 0 {
        // Recursion limit reached on nested shell/eval/command-substitution -> fail-safe skip archiving.
        return true;
    }
    let Ok(parsed) = split_command_segments_checked(lower) else {
        // Unbalanced command substitution (`$(...` or `` `... ``) -> fail-safe skip archiving.
        return true;
    };
    for sub in &parsed.embedded_scripts {
        if has_env_dump_command_inner(sub, depth - 1) {
            return true;
        }
    }
    for seg in &parsed.segments {
        if segment_dumps_env(seg, depth) {
            return true;
        }
    }
    false
}

fn segment_dumps_env(tokens: &[String], depth: u8) -> bool {
    let mut i = 0usize;
    // Skip leading shell control keywords, `VAR=val` assignments, and benign wrappers.
    while i < tokens.len() {
        let tok = &tokens[i];
        if matches!(
            tok.as_str(),
            "if" | "then" | "else" | "elif" | "do" | "while" | "until" | "!" | "{" | "exec"
        ) {
            i += 1;
            continue;
        }
        if matches!(tok.as_str(), "function" | "coproc") {
            // Advance into compound body if `{` appears in the same segment (`function f { env; }`),
            // or step past `coproc` when directly wrapping a command (`coproc env`).
            if let Some(brace_pos) = tokens[i + 1..].iter().position(|t| t == "{") {
                i = i + 1 + brace_pos + 1;
            } else if tok == "coproc" {
                i += 1;
            } else {
                break;
            }
            continue;
        }
        if is_shell_assign(tok) {
            i += 1;
            continue;
        }
        let base = Path::new(tok)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(tok.as_str());
        if matches!(base, "command" | "builtin" | "time" | "nohup") {
            i += 1;
            while i < tokens.len() && tokens[i].starts_with('-') {
                i += 1;
            }
            continue;
        }
        if base == "eval" {
            if i + 1 < tokens.len() {
                let script = tokens[i + 1..].join(" ");
                return has_env_dump_command_inner(&script, depth.saturating_sub(1));
            }
            break;
        }
        if matches!(base, "sh" | "bash" | "zsh" | "dash" | "ksh") {
            let mut j = i + 1;
            while j < tokens.len() {
                let a = tokens[j].as_str();
                if a == "--" {
                    break;
                }
                if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") && a[1..].contains('c')
                {
                    if let Some(script) = tokens.get(j + 1) {
                        return has_env_dump_command_inner(script, depth.saturating_sub(1));
                    }
                    break;
                }
                if !a.starts_with('-') {
                    break;
                }
                j += 1;
            }
            break;
        }
        if base == "env" {
            // Walk env options (`-i`, `-0`, `-u NAME`, `-C DIR`, `--unset=NAME`, `--`) and
            // GNU/BSD `NAME=VALUE` operands (which allow dots/hyphens/etc., unlike shell vars).
            // If NO delegated command follows, `env` prints the full environment -> sensitive dump.
            // If a delegated command follows (e.g. `env RUST_LOG=debug cargo test`), continue checking
            // that delegated command instead of falsely rejecting the wrapper.
            i += 1;
            let mut end_of_opts = false;
            while i < tokens.len() {
                let a = tokens[i].as_str();
                if !end_of_opts && a == "--" {
                    end_of_opts = true;
                    i += 1;
                    continue;
                }
                if !end_of_opts && (a == "-s" || a == "--split-string") {
                    let Some(split_arg) = tokens.get(i + 1) else {
                        return true;
                    };
                    if depth <= 1 {
                        return true;
                    }
                    let Ok(parsed_split) = split_command_segments_checked(split_arg) else {
                        return true;
                    };
                    for sub in &parsed_split.embedded_scripts {
                        if has_env_dump_command_inner(sub, depth - 1) {
                            return true;
                        }
                    }
                    let mut combined = vec!["env".to_string()];
                    for seg in parsed_split.segments {
                        combined.extend(seg);
                    }
                    combined.extend_from_slice(&tokens[i + 2..]);
                    return segment_dumps_env(&combined, depth - 1);
                }
                if !end_of_opts && let Some(split_arg) = a.strip_prefix("--split-string=") {
                    if depth <= 1 {
                        return true;
                    }
                    let Ok(parsed_split) = split_command_segments_checked(split_arg) else {
                        return true;
                    };
                    for sub in &parsed_split.embedded_scripts {
                        if has_env_dump_command_inner(sub, depth - 1) {
                            return true;
                        }
                    }
                    let mut combined = vec!["env".to_string()];
                    for seg in parsed_split.segments {
                        combined.extend(seg);
                    }
                    combined.extend_from_slice(&tokens[i + 1..]);
                    return segment_dumps_env(&combined, depth - 1);
                }
                if !end_of_opts
                    && matches!(
                        a,
                        "-u" | "--unset"
                            | "-c"
                            | "--chdir"
                            | "-a"
                            | "--argv0"
                            | "--block-signal"
                            | "--default-signal"
                            | "--ignore-signal"
                    )
                {
                    i += 2;
                    continue;
                }
                if (!end_of_opts && a.starts_with('-')) || is_gnu_env_assign(a) {
                    i += 1;
                    continue;
                }
                break;
            }
            if i >= tokens.len() {
                return true; // bare `env`, `env -0`, `env foo.bar=1`, etc. dumps environment
            }
            continue; // inspect delegated command at `tokens[i]`
        }
        if base == "printenv" {
            return true;
        }
        if base == "set" {
            return i + 1 >= tokens.len(); // bare `set` dumps shell/env variables; `set -euo pipefail` does not
        }
        if base == "export" {
            // Walk options (`-p`, `-f`, `-n`, etc.) and optional `--` end-of-options marker.
            // If no variable/name operand follows, `export` prints the exported environment.
            let mut j = i + 1;
            while j < tokens.len() {
                let a = tokens[j].as_str();
                if a == "--" {
                    j += 1;
                    break;
                }
                if a.starts_with('-') && a.len() > 1 {
                    j += 1;
                    continue;
                }
                break;
            }
            return j >= tokens.len();
        }
        break;
    }
    false
}

fn is_shell_assign(tok: &str) -> bool {
    let Some((k, _)) = tok.split_once('=') else {
        return false;
    };
    !k.is_empty()
        && k.bytes()
            .enumerate()
            .all(|(idx, b)| b.is_ascii_alphabetic() || b == b'_' || (idx > 0 && b.is_ascii_digit()))
}

fn is_gnu_env_assign(tok: &str) -> bool {
    // GNU/BSD `env` accepts any non-empty name before `=` (including dots, hyphens, digits).
    matches!(tok.split_once('='), Some((k, _)) if !k.is_empty())
}

fn consume_shell_backslash(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    cur: Option<&mut String>,
) {
    match chars.next() {
        // POSIX/Bash line continuation removes ONLY `\<LF>`. `\<CR><LF>` escapes `<CR>` and
        // preserves `<LF>` as an unescaped command boundary.
        Some('\n') => {}
        Some(n) => {
            if let Some(buf) = cur {
                buf.push(n);
            }
        }
        None => {}
    }
}

fn consume_redirect_target(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    embedded_scripts: &mut Vec<String>,
) -> Result<bool, ()> {
    while let Some(&c) = chars.peek() {
        if c == ' ' || c == '\t' {
            chars.next();
        } else {
            break;
        }
    }
    let mut in_single = false;
    let mut in_double = false;
    let mut saw_quote_or_escape = false;
    while let Some(&c) = chars.peek() {
        if in_single {
            chars.next();
            if c == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            chars.next();
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                consume_shell_backslash(chars, None);
            } else if c == '$' && chars.peek() == Some(&'(') {
                chars.next();
                embedded_scripts.push(extract_dollar_paren_body(chars)?);
            } else if c == '`' {
                embedded_scripts.push(extract_backtick_body(chars)?);
            }
            continue;
        }
        if c.is_whitespace() || matches!(c, ';' | '|' | '&' | '(' | ')' | '<' | '>') {
            break;
        }
        chars.next();
        match c {
            '\'' => {
                in_single = true;
                saw_quote_or_escape = true;
            }
            '"' => {
                in_double = true;
                saw_quote_or_escape = true;
            }
            '\\' => {
                // `\<LF>` is a POSIX line continuation (removed, NOT quoting the delimiter);
                // only escaping a non-newline char quotes the heredoc delimiter.
                if chars.peek() != Some(&'\n') {
                    saw_quote_or_escape = true;
                }
                consume_shell_backslash(chars, None);
            }
            '$' if chars.peek() == Some(&'(') => {
                chars.next();
                embedded_scripts.push(extract_dollar_paren_body(chars)?);
            }
            '`' => {
                embedded_scripts.push(extract_backtick_body(chars)?);
            }
            _ => {}
        }
    }
    Ok(saw_quote_or_escape)
}

struct ParsedShell {
    segments: Vec<Vec<String>>,
    embedded_scripts: Vec<String>,
}

/// Extract the balanced body of `$(...)` starting just after `$(`. Returns `Err(())` if unbalanced.
fn extract_dollar_paren_body(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) -> Result<String, ()> {
    let mut body = String::new();
    let mut depth = 1usize;
    let mut in_single = false;
    let mut in_double = false;
    while let Some(c) = chars.next() {
        if in_single {
            body.push(c);
            if c == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            body.push(c);
            if c == '"' {
                in_double = false;
            } else if c == '\\'
                && let Some(n) = chars.next()
            {
                body.push(n);
            }
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                body.push(c);
            }
            '"' => {
                in_double = true;
                body.push(c);
            }
            '\\' => {
                body.push(c);
                if let Some(n) = chars.next() {
                    body.push(n);
                }
            }
            '(' => {
                depth += 1;
                body.push(c);
            }
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(body);
                }
                body.push(c);
            }
            _ => body.push(c),
        }
    }
    Err(())
}

/// Extract the body of a backtick command substitution inside double quotes. Returns `Err(())` if unbalanced.
fn extract_backtick_body(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) -> Result<String, ()> {
    let mut body = String::new();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\n') => {}
                Some(n @ ('$' | '`' | '"' | '\\')) => body.push(n),
                Some(n) => {
                    body.push('\\');
                    body.push(n);
                }
                None => return Err(()),
            }
            continue;
        }
        if c == '`' {
            return Ok(body);
        }
        body.push(c);
    }
    Err(())
}

fn split_command_segments_checked(input: &str) -> Result<ParsedShell, ()> {
    let mut segs: Vec<Vec<String>> = Vec::new();
    let mut embedded_scripts: Vec<String> = Vec::new();
    let mut cur_seg: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    let flush_tok = |seg: &mut Vec<String>, buf: &mut String| {
        if !buf.is_empty() {
            seg.push(std::mem::take(buf));
        }
    };
    let flush_seg = |all: &mut Vec<Vec<String>>, seg: &mut Vec<String>, buf: &mut String| {
        flush_tok(seg, buf);
        if !seg.is_empty() {
            all.push(std::mem::take(seg));
        }
    };

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                consume_shell_backslash(&mut chars, Some(&mut cur));
            } else if c == '$' && chars.peek() == Some(&'(') {
                chars.next();
                let sub = extract_dollar_paren_body(&mut chars)?;
                embedded_scripts.push(sub);
            } else if c == '`' {
                let sub = extract_backtick_body(&mut chars)?;
                embedded_scripts.push(sub);
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            '\\' => consume_shell_backslash(&mut chars, Some(&mut cur)),
            '>' => {
                if !cur.is_empty() && cur.bytes().all(|b| b.is_ascii_digit()) {
                    cur.clear(); // fd prefix like `2>/dev/null`
                } else {
                    flush_tok(&mut cur_seg, &mut cur);
                }
                if matches!(chars.peek(), Some(&'>' | &'|' | &'&')) {
                    chars.next();
                }
                let _ = consume_redirect_target(&mut chars, &mut embedded_scripts)?;
            }
            '<' => {
                if !cur.is_empty() && cur.bytes().all(|b| b.is_ascii_digit()) {
                    cur.clear();
                } else {
                    flush_tok(&mut cur_seg, &mut cur);
                }
                let mut is_heredoc = false;
                if let Some(&next) = chars.peek() {
                    if next == '<' {
                        chars.next();
                        if chars.peek() == Some(&'<') {
                            chars.next(); // `<<<` here-string
                        } else {
                            is_heredoc = true;
                            if chars.peek() == Some(&'-') {
                                chars.next();
                            }
                        }
                    } else if matches!(next, '>' | '&') {
                        chars.next();
                    }
                }
                let quoted_target = consume_redirect_target(&mut chars, &mut embedded_scripts)?;
                if is_heredoc && !quoted_target && chars.clone().any(|ch| ch == '$' || ch == '`') {
                    // Unquoted heredoc expands `$...` / `$(...)` / `` `...` `` even inside single quotes.
                    return Err(());
                }
            }
            ';' | '\n' | '(' | ')' | '`' => flush_seg(&mut segs, &mut cur_seg, &mut cur),
            '|' => {
                if chars.peek() == Some(&'|') {
                    chars.next();
                }
                flush_seg(&mut segs, &mut cur_seg, &mut cur);
            }
            '&' => {
                if chars.peek() == Some(&'>') {
                    flush_tok(&mut cur_seg, &mut cur);
                    chars.next();
                    if chars.peek() == Some(&'>') {
                        chars.next();
                    }
                    let _ = consume_redirect_target(&mut chars, &mut embedded_scripts)?;
                } else {
                    if chars.peek() == Some(&'&') {
                        chars.next();
                    }
                    flush_seg(&mut segs, &mut cur_seg, &mut cur);
                }
            }
            '#' if cur.is_empty() => {
                // Unquoted `#` at word start begins a shell comment through end of line.
                for next in chars.by_ref() {
                    if next == '\n' {
                        break;
                    }
                }
                flush_seg(&mut segs, &mut cur_seg, &mut cur);
            }
            c if c.is_whitespace() => flush_tok(&mut cur_seg, &mut cur),
            _ => cur.push(c),
        }
    }
    flush_seg(&mut segs, &mut cur_seg, &mut cur);
    Ok(ParsedShell {
        segments: segs,
        embedded_scripts,
    })
}

fn extract_shell_path_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    let flush = |out: &mut Vec<String>, buf: &mut String| {
        if !buf.is_empty() {
            out.push(std::mem::take(buf));
        }
    };

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                consume_shell_backslash(&mut chars, Some(&mut cur));
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            '\\' => consume_shell_backslash(&mut chars, Some(&mut cur)),
            c if c.is_whitespace()
                || matches!(c, '<' | '>' | ';' | '|' | '&' | '(' | ')' | ',' | '=') =>
            {
                flush(&mut tokens, &mut cur);
            }
            _ => cur.push(c),
        }
    }
    flush(&mut tokens, &mut cur);
    tokens
}

/// Best-effort high-risk secret detection on output text before archiving.
/// If a secret is detected, callers skip archiving (fail-open passthrough) so
/// credentials are not persisted into SQLite archives.
pub fn contains_high_risk_secret(text: &str) -> bool {
    secret_regex_set().is_match(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_sensitive_commands_and_paths() {
        assert!(is_sensitive_command_or_path("env"));
        assert!(is_sensitive_command_or_path("printenv PATH"));
        assert!(is_sensitive_command_or_path("cat ~/.ssh/id_ed25519"));
        assert!(is_sensitive_command_or_path("cat /app/.env.production"));
        assert!(is_sensitive_command_or_path(
            "/Users/u/.config/app/keys/agent.key"
        ));
        assert!(!is_sensitive_command_or_path(
            "pytest -q tests/test_archive.py"
        ));
        assert!(!is_sensitive_command_or_path("cargo test --workspace"));
    }

    #[test]
    fn detects_high_risk_secrets() {
        assert!(contains_high_risk_secret(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc"
        ));
        assert!(contains_high_risk_secret(
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc"
        ));
        assert!(contains_high_risk_secret(
            "token=ghp_1234567890abcdefghij123456"
        ));
        assert!(!contains_high_risk_secret(
            "test_archive ... ok\npassed: 42, failed: 0"
        ));
    }
}
