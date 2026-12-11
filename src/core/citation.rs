use sha2::{Digest, Sha256};

use crate::config::APP_NAME;

pub const CITATION_PREFIX: &str = "[arc] ";

/// Normalize either a raw session ID or an already-hashed 64-hex string into a
/// deterministic 64-lowercase-hex archive key.
pub fn normalize_session_hash(session_id: &str) -> String {
    let trimmed = session_id.trim();
    if trimmed.len() == 64
        && trimmed
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return trimmed.to_string();
    }
    let mut hasher = Sha256::new();
    hasher.update(b"lossless-agent-ctx:session:v1\x1f");
    hasher.update(trimmed.as_bytes());
    hex_encode(&hasher.finalize())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Prevent infinite recursion if the agent runs `lossless-agent-ctx recall ...`.
pub fn is_self_recall_command(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    lower.contains(APP_NAME)
        && (lower.contains(" recall") || lower.contains(" status") || lower.contains(" doctor"))
}

pub fn is_already_cited(content: &str) -> bool {
    content.trim_start().starts_with(CITATION_PREFIX)
}

/// If a tool output contains a configured header separator (e.g. a patch tool's
/// `--- 更新後の全文 ---`), split into `(preserved_header, archivable_body)`.
pub fn split_preserved_header<'a>(
    content: &'a str,
    separators: &[String],
) -> Option<(&'a str, &'a str)> {
    for sep in separators {
        if sep.is_empty() {
            continue;
        }
        if let Some(idx) = content.find(sep.as_str()) {
            let after_sep = idx + sep.len();
            let body_start = content[after_sep..]
                .find('\n')
                .map(|n| after_sep + n + 1)
                .unwrap_or(after_sep);
            return Some((&content[..body_start], &content[body_start..]));
        }
    }
    None
}

pub struct CitationOptions<'a> {
    pub session_id: &'a str,
    pub obs_id: &'a str,
    pub head_chars: usize,
    pub tail_chars: usize,
    pub recall_page_chars: usize,
    pub recall_bin: &'a str,
    pub leading_meta: Option<&'a str>,
}

/// Build a bounded head/tail citation pointing to the lossless SQLite archive.
/// Returns `None` if the citation would not be meaningfully shorter than the input.
pub fn build_citation(content: &str, opts: &CitationOptions<'_>) -> Option<String> {
    let CitationOptions {
        session_id,
        obs_id,
        head_chars,
        tail_chars,
        recall_page_chars,
        recall_bin,
        leading_meta,
    } = *opts;
    let lines: Vec<&str> = content.split('\n').collect();
    let total_lines = lines.len();
    let total_chars = content.chars().count();

    // Pick whole head lines up to `head_chars` (at least 1 line, clipped if huge single line).
    let mut head_lines: Vec<String> = Vec::new();
    let mut head_used = 0usize;
    let mut head_end_line = 0usize; // 1-based inclusive
    for (idx, line) in lines.iter().enumerate() {
        let lc = line.chars().count();
        if idx > 0 && head_used + lc + 1 > head_chars {
            break;
        }
        let clipped = clip_chars(line, head_chars.max(120));
        head_used += clipped.chars().count() + 1;
        head_lines.push(clipped);
        head_end_line = idx + 1;
        if head_used >= head_chars {
            break;
        }
    }

    // Pick whole tail lines up to `tail_chars` without overlapping head lines.
    let mut tail_lines_rev: Vec<String> = Vec::new();
    let mut tail_used = 0usize;
    let mut tail_start_line = total_lines + 1; // 1-based inclusive
    for (rev_offset, line) in lines.iter().enumerate().rev() {
        let line_no = rev_offset + 1;
        if line_no <= head_end_line {
            break;
        }
        let lc = line.chars().count();
        if !tail_lines_rev.is_empty() && tail_used + lc + 1 > tail_chars {
            break;
        }
        let clipped = clip_tail_chars(line, tail_chars.max(120));
        tail_used += clipped.chars().count() + 1;
        tail_lines_rev.push(clipped);
        tail_start_line = line_no;
        if tail_used >= tail_chars {
            break;
        }
    }
    tail_lines_rev.reverse();

    let mut out = String::with_capacity(head_chars + tail_chars + 512);
    if let Some(meta) = leading_meta
        && !meta.is_empty()
    {
        out.push_str(meta);
        if !meta.ends_with('\n') {
            out.push('\n');
        }
    }

    let shown_desc = if tail_start_line <= total_lines {
        format!("lines 1-{head_end_line} and {tail_start_line}-{total_lines}")
    } else {
        format!("lines 1-{head_end_line}")
    };
    out.push_str(&format!(
        "{CITATION_PREFIX}Output archived losslessly: {total_lines} lines, {total_chars} chars. Shown: {shown_desc}.\n"
    ));
    for l in &head_lines {
        out.push_str(l);
        out.push('\n');
    }

    let omit_start = head_end_line + 1;
    let omit_end = tail_start_line.saturating_sub(1);
    if omit_start <= omit_end {
        out.push_str(&format!(
            "{CITATION_PREFIX}… lines {omit_start}-{omit_end} omitted …\n"
        ));
    }
    for l in &tail_lines_rev {
        out.push_str(l);
        out.push('\n');
    }

    let quoted_bin = shell_quote_if_needed(recall_bin);
    let quoted_sid = shell_quote_if_needed(session_id);
    out.push_str(&format!(
        "{CITATION_PREFIX}Search every line: {quoted_bin} recall --session-id={quoted_sid} --obs-id={obs_id} --grep='TEXT' (add --context=3 or --ignore-case or --fixed-strings)\n"
    ));
    if omit_start <= omit_end {
        out.push_str(&format!(
            "{CITATION_PREFIX}Read omitted part: {quoted_bin} recall --session-id={quoted_sid} --obs-id={obs_id} --lines={omit_start}:{omit_end}\n"
        ));
    } else {
        out.push_str(&format!(
            "{CITATION_PREFIX}Read full lines: {quoted_bin} recall --session-id={quoted_sid} --obs-id={obs_id} --lines=1:{total_lines}\n"
        ));
    }
    out.push_str(&format!(
        "{CITATION_PREFIX}Run these commands as written. Each call prints at most {recall_page_chars} chars (use --offset=N for long single lines)."
    ));

    if out.len() >= content.len() {
        return None;
    }
    Some(out)
}

fn clip_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let prefix: String = s.chars().take(max_chars).collect();
    format!("{prefix}…[+{} chars]", count - max_chars)
}

fn clip_tail_chars(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let skip = count - max_chars;
    let suffix: String = s.chars().skip(skip).collect();
    format!("…[{skip} chars omitted]{suffix}")
}

pub fn shell_quote_if_needed(s: &str) -> String {
    if !s.is_empty()
        && s.bytes().all(|b| {
            matches!(
                b,
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'.' | b'_' | b'-' | b':' | b'+'
            )
        })
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_hash_is_idempotent() {
        let h1 = normalize_session_hash("sess_abc_123");
        let h2 = normalize_session_hash(&h1);
        assert_eq!(h1.len(), 64);
        assert_eq!(h1, h2);
    }

    #[test]
    fn citation_is_shorter_and_has_recall_commands() {
        let body = (1..=300)
            .map(|i| format!("line {i:04}: some pytest diagnostic output padding 0123456789abcdef"))
            .collect::<Vec<_>>()
            .join("\n");
        let cit = build_citation(
            &body,
            &CitationOptions {
                session_id: "sess_01",
                obs_id: "00000001deadbeef",
                head_chars: 300,
                tail_chars: 300,
                recall_page_chars: 8000,
                recall_bin: "lossless-agent-ctx",
                leading_meta: None,
            },
        )
        .expect("citation should be shorter");
        assert!(cit.len() < body.len() / 5);
        assert!(cit.contains("--obs-id=00000001deadbeef"));
        assert!(cit.contains("--grep="));
        assert!(cit.contains("--lines="));
        assert!(is_already_cited(&cit));
    }

    #[test]
    fn detects_self_recall() {
        assert!(is_self_recall_command(
            "lossless-agent-ctx recall --session-id=x --obs-id=y"
        ));
        assert!(!is_self_recall_command("pytest -q"));
    }

    #[test]
    fn splits_preserved_header() {
        let sample = "更新しました: a.md\nETag: \"abc123\"\n--- 更新後の全文 ---\nline1\nline2\n";
        let (hdr, body) =
            split_preserved_header(sample, &["--- 更新後の全文 ---".to_string()]).unwrap();
        assert!(hdr.contains("ETag: \"abc123\""));
        assert_eq!(body, "line1\nline2\n");
    }
}
