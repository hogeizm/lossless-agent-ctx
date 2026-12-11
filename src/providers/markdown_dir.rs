use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rustix::fs::OFlags;

use crate::core::memory_provider::{MemoryChunk, PromotableEntry};
use crate::core::redaction::contains_high_risk_secret;

static PROMOTE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const MAX_SCAN_FILES: usize = 200;
const MAX_SINGLE_FILE_BYTES: u64 = 512 * 1024;
const MAX_TOTAL_READ_BYTES: u64 = 2 * 1024 * 1024;
const MAX_SCORED_CANDIDATES: usize = 64;

/// Built-in reference MemoryProvider backed by a local folder of Markdown files.
/// Zero external dependencies; bounds file count, total bytes read, response bytes, and elapsed time,
/// and opens every candidate non-blockingly (`O_NOFOLLOW | O_NONBLOCK`) + verifies regular file via `fstat`.
pub fn recall(
    dir: &Path,
    query: &str,
    limit: usize,
    timeout: Duration,
    max_response_bytes: usize,
) -> Vec<MemoryChunk> {
    if !dir.is_dir() || limit == 0 {
        return Vec::new();
    }
    let terms: Vec<String> = query
        .split_whitespace()
        .map(|s| s.to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if terms.is_empty() {
        return Vec::new();
    }

    let deadline = Instant::now() + timeout;
    let mut md_files = Vec::new();
    collect_md_files(dir, &mut md_files, 0, deadline);

    let mut total_read: u64 = 0;
    let mut scored: Vec<(usize, MemoryChunk)> = Vec::new();
    for path in md_files {
        if Instant::now() >= deadline || total_read >= MAX_TOTAL_READ_BYTES {
            break;
        }
        let Ok(file) = OpenOptions::new()
            .read(true)
            .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC).bits() as i32)
            .open(&path)
        else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        // Reject FIFOs, sockets, devices, or oversized files based on opened FD metadata.
        if !meta.file_type().is_file() || meta.len() > MAX_SINGLE_FILE_BYTES {
            continue;
        }
        let remaining_budget = MAX_TOTAL_READ_BYTES.saturating_sub(total_read);
        let cap = MAX_SINGLE_FILE_BYTES.min(remaining_budget);
        if cap == 0 {
            break;
        }
        let mut raw_bytes = Vec::new();
        if file.take(cap).read_to_end(&mut raw_bytes).is_err() {
            continue;
        }
        total_read += raw_bytes.len() as u64;
        let Ok(raw) = String::from_utf8(raw_bytes) else {
            continue;
        };

        let rel = path
            .strip_prefix(dir)
            .unwrap_or(&path)
            .display()
            .to_string();
        for (heading, section) in split_markdown_sections(&raw) {
            let hay = format!("{heading}\n{section}").to_lowercase();
            let hits = terms.iter().filter(|t| hay.contains(t.as_str())).count();
            if hits > 0 {
                scored.push((
                    hits,
                    MemoryChunk {
                        source: rel.clone(),
                        heading,
                        text: section,
                    },
                ));
                if scored.len() > MAX_SCORED_CANDIDATES * 2 {
                    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.source.cmp(&b.1.source)));
                    scored.truncate(MAX_SCORED_CANDIDATES);
                }
            }
        }
    }

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.source.cmp(&b.1.source)));
    let mut out = Vec::new();
    let mut used_bytes = 0usize;
    for (_, mut chunk) in scored {
        if out.len() >= limit {
            break;
        }
        // Screen ALL fields BEFORE truncating to response budget so partial secret fragments
        // cannot survive truncation below regex minimum length.
        if contains_high_risk_secret(&chunk.source)
            || contains_high_risk_secret(&chunk.heading)
            || contains_high_risk_secret(&chunk.text)
        {
            continue;
        }
        let meta_sz = chunk.source.len() + chunk.heading.len();
        if used_bytes + meta_sz >= max_response_bytes {
            continue;
        }
        let budget = max_response_bytes - used_bytes - meta_sz;
        if chunk.text.len() > budget {
            chunk.text = truncate_utf8_bytes(&chunk.text, budget);
        }
        let sz = meta_sz + chunk.text.len();
        if used_bytes + sz > max_response_bytes {
            continue;
        }
        used_bytes += sz;
        out.push(chunk);
        if used_bytes >= max_response_bytes {
            break;
        }
    }
    out
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        if idx + ch.len_utf8() > max_bytes {
            break;
        }
        end = idx + ch.len_utf8();
    }
    s[..end].to_string()
}

pub fn promote(
    dir: &Path,
    project: &str,
    idempotency_key: &str,
    entries: &[PromotableEntry],
) -> Result<PathBuf, String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let safe_project: String = project
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let filename = format!(
        "promoted_{safe_project}_{}.md",
        &idempotency_key[..12.min(idempotency_key.len())]
    );
    let target = dir.join(filename);
    if target.exists() {
        return Ok(target);
    }

    let mut body = format!("# Promoted Notes ({project})\n\n");
    for e in entries {
        body.push_str(&format!("## [{}] {}\n", e.kind, e.title));
        if !e.body.is_empty() {
            body.push_str(&format!("{}\n\n", e.body));
        } else {
            body.push('\n');
        }
    }
    // Write full Markdown to an exclusive private temporary file in the same directory,
    // flush/sync, then publish atomically via `hard_link` so partial writes are never exposed
    // and concurrent retries never treat an incomplete file as already promoted.
    let pid = std::process::id();
    for attempt in 0..16u32 {
        let seq = PROMOTE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = dir.join(format!(".promote.{pid}.{seq}.{attempt}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(&tmp)
        {
            Ok(mut f) => {
                if let Err(e) = f.write_all(body.as_bytes()).and_then(|_| f.sync_all()) {
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("write temp markdown failed: {e}"));
                }
                drop(f);
                let link_res = fs::hard_link(&tmp, &target);
                let _ = fs::remove_file(&tmp);
                match link_res {
                    Ok(()) => return Ok(target),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(target),
                    Err(e) => return Err(format!("publish promoted markdown failed: {e}")),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create temp markdown failed: {e}")),
        }
    }
    Err("failed to allocate temp file for promoted markdown".to_string())
}

fn collect_md_files(dir: &Path, out: &mut Vec<PathBuf>, depth: usize, deadline: Instant) {
    if depth > 4 || out.len() >= MAX_SCAN_FILES || Instant::now() >= deadline {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_SCAN_FILES || Instant::now() >= deadline {
            break;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            collect_md_files(&path, out, depth + 1, deadline);
        } else if meta.file_type().is_file()
            && path.extension().and_then(|s| s.to_str()) == Some("md")
            && meta.len() <= MAX_SINGLE_FILE_BYTES
        {
            out.push(path);
        }
    }
}

fn split_markdown_sections(raw: &str) -> Vec<(String, String)> {
    let mut sections = Vec::new();
    let mut cur_heading = String::new();
    let mut cur_lines: Vec<&str> = Vec::new();
    for line in raw.lines() {
        if line.starts_with('#') {
            if !cur_lines.is_empty() {
                sections.push((cur_heading.clone(), cur_lines.join("\n").trim().to_string()));
                cur_lines.clear();
            }
            cur_heading = line.trim_start_matches('#').trim().to_string();
        } else {
            cur_lines.push(line);
        }
    }
    if !cur_lines.is_empty() {
        sections.push((cur_heading, cur_lines.join("\n").trim().to_string()));
    }
    sections
}
