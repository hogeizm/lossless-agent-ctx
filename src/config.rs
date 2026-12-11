use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags, openat};
use rustix::process::geteuid;
use serde::{Deserialize, Serialize};

pub const APP_NAME: &str = "lossless-agent-ctx";
pub const DEFAULT_TTL_DAYS: u64 = 7;
pub const DEFAULT_RECALL_PAGE_CHARS: usize = 8_000;
pub const DEFAULT_HEAD_CHARS: usize = 600;
pub const DEFAULT_TAIL_CHARS: usize = 600;
pub const DEFAULT_SNAPSHOT_MAX_CHARS: usize = 3_000;
pub const DEFAULT_MEMORY_RECALL_TIMEOUT_MS: u64 = 1_000;
pub const DEFAULT_MEMORY_PROMOTE_TIMEOUT_MS: u64 = 2_000;
pub const DEFAULT_MEMORY_MAX_RESPONSE_BYTES: usize = 16 * 1024;
pub const MIN_MEMORY_TIMEOUT_MS: u64 = 50;
pub const MAX_MEMORY_RECALL_TIMEOUT_MS: u64 = 1_000;
pub const MAX_MEMORY_PROMOTE_TIMEOUT_MS: u64 = 2_000;
pub const MIN_MEMORY_RESPONSE_BYTES: usize = 1024;
pub const MAX_MEMORY_RESPONSE_BYTES: usize = 16 * 1024;
pub const MAX_STEP_OUTPUT_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB safety cap
pub const MAX_TRANSCRIPT_INCREMENT_BYTES: usize = 2 * 1024 * 1024; // 2 MiB per incremental hook call
pub const MAX_TRANSCRIPT_LINE_BYTES: usize = 256 * 1024; // 256 KiB single transcript line cap
pub const TRUSTED_PROVIDER_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Thresholds {
    pub bash: usize,
    pub grep: usize,
    pub read: usize, // 0 = disabled by default (avoid recall loops on source files)
    pub mcp: usize,
    pub run_command: usize,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            bash: 10_000,
            grep: 10_000,
            read: 0,
            mcp: 12_000,
            run_command: 10_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct McpPolicy {
    /// MCP tools are opt-in by default to prevent breaking full-document readers
    /// whose ETag guards rely on complete content visibility.
    pub allowlist: Vec<String>,
    pub denylist: Vec<String>,
    /// Optional separator markers (e.g. "--- 更新後の全文 ---") where leading
    /// metadata headers (status/ETag/warnings) are preserved verbatim and only
    /// the trailing echoed body is archived.
    pub preserve_header_before: Vec<String>,
}

impl Default for McpPolicy {
    fn default() -> Self {
        Self {
            allowlist: Vec::new(),
            denylist: vec![
                "*get_file*".to_string(),
                "*batch_get*".to_string(),
                "*read_file*".to_string(),
            ],
            preserve_header_before: vec!["--- 更新後の全文 ---".to_string()],
        }
    }
}

impl McpPolicy {
    pub fn is_allowed(&self, tool_name: &str) -> bool {
        if self.allowlist.is_empty() {
            return false;
        }
        if self.denylist.iter().any(|pat| glob_match(pat, tool_name)) {
            return false;
        }
        self.allowlist.iter().any(|pat| glob_match(pat, tool_name))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MemoryProviderConfig {
    /// "none" (default: 100% local), "command" (JSON stdio plugin), or "markdown_dir" (built-in sample).
    #[serde(rename = "type")]
    pub provider_type: String,
    pub recall_cmd: Vec<String>,
    pub promote_cmd: Vec<String>,
    pub recall_timeout_ms: u64,
    pub promote_timeout_ms: u64,
    pub max_response_bytes: usize,
    pub recall_limit: usize,
    /// Additional non-secret environment variable names explicitly allowed to be passed
    /// to external provider commands. Variables matching KEY/TOKEN/SECRET/PASSWORD/CREDENTIAL
    /// are always stripped regardless of this list.
    pub env_allowlist: Vec<String>,
    /// Additional trusted absolute directories appended to the fixed provider `PATH`.
    pub extra_path_dirs: Vec<String>,
    /// Directory path used when `type == "markdown_dir"`.
    pub markdown_dir: Option<PathBuf>,
}

impl Default for MemoryProviderConfig {
    fn default() -> Self {
        Self {
            provider_type: "none".to_string(),
            recall_cmd: Vec::new(),
            promote_cmd: Vec::new(),
            recall_timeout_ms: DEFAULT_MEMORY_RECALL_TIMEOUT_MS,
            promote_timeout_ms: DEFAULT_MEMORY_PROMOTE_TIMEOUT_MS,
            max_response_bytes: DEFAULT_MEMORY_MAX_RESPONSE_BYTES,
            recall_limit: 5,
            env_allowlist: Vec::new(),
            extra_path_dirs: Vec::new(),
            markdown_dir: None,
        }
    }
}

impl MemoryProviderConfig {
    /// Spec-enforced effective recall timeout (<= 1,000 ms, per ADR-0002).
    pub fn effective_recall_timeout_ms(&self) -> u64 {
        self.recall_timeout_ms
            .clamp(MIN_MEMORY_TIMEOUT_MS, MAX_MEMORY_RECALL_TIMEOUT_MS)
    }

    /// Spec-enforced effective promote timeout (<= 2,000 ms, per ADR-0002).
    pub fn effective_promote_timeout_ms(&self) -> u64 {
        self.promote_timeout_ms
            .clamp(MIN_MEMORY_TIMEOUT_MS, MAX_MEMORY_PROMOTE_TIMEOUT_MS)
    }

    /// Spec-enforced effective max response bytes (<= 16 KiB, per ADR-0002).
    pub fn effective_max_response_bytes(&self) -> usize {
        self.max_response_bytes
            .clamp(MIN_MEMORY_RESPONSE_BYTES, MAX_MEMORY_RESPONSE_BYTES)
    }

    pub fn normalize_bounds(&mut self) {
        self.recall_timeout_ms = self.effective_recall_timeout_ms();
        self.promote_timeout_ms = self.effective_promote_timeout_ms();
        self.max_response_bytes = self.effective_max_response_bytes();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CompactConfig {
    pub snapshot_max_chars: usize,
    /// Skip SessionStart(compact) restore if the compaction trigger was manual (`/compact`).
    pub restore_on_manual_compact: bool,
    /// Antigravity token threshold for one-shot milestone reminder in PreInvocation (0 = disabled).
    pub antigravity_milestone_tokens: u64,
}

impl Default for CompactConfig {
    fn default() -> Self {
        Self {
            snapshot_max_chars: DEFAULT_SNAPSHOT_MAX_CHARS,
            restore_on_manual_compact: false,
            antigravity_milestone_tokens: 450_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub schema_version: u32,
    pub thresholds: Thresholds,
    pub mcp_policy: McpPolicy,
    pub memory_provider: MemoryProviderConfig,
    pub compact: CompactConfig,
    pub head_chars: usize,
    pub tail_chars: usize,
    pub recall_page_chars: usize,
    pub archive_ttl_days: u64,
    pub archive_dir: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub codex_output_token_limit: Option<u64>,
    /// Runtime-only flag set when an existing config file failed validation/parsing.
    /// Disables automatic archive TTL sweeps so a transient config error never deletes old archives.
    #[serde(skip)]
    pub config_load_failed: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: 1,
            thresholds: Thresholds::default(),
            mcp_policy: McpPolicy::default(),
            memory_provider: MemoryProviderConfig::default(),
            compact: CompactConfig::default(),
            head_chars: DEFAULT_HEAD_CHARS,
            tail_chars: DEFAULT_TAIL_CHARS,
            recall_page_chars: DEFAULT_RECALL_PAGE_CHARS,
            archive_ttl_days: DEFAULT_TTL_DAYS,
            archive_dir: None,
            state_dir: None,
            codex_output_token_limit: None,
            config_load_failed: false,
        }
    }
}

impl Config {
    /// Load user-owned config from `~/.config/lossless-agent-ctx/config.json`.
    /// Rejects symlinks, wrong owner, or overly permissive modes (fail-open to defaults).
    /// When an existing config file fails to load, disables automatic TTL deletion (`archive_ttl_days = 0`)
    /// and records a diagnostic counter so a broken config edit never triggers unintended cleanup.
    /// Never reads repository-local configuration files.
    pub fn load_user_strict() -> Self {
        let path = default_config_path();
        match Self::load_from_secure_path(&path) {
            Ok(Some(cfg)) => cfg,
            Ok(None) => Self::default(),
            Err(_) => {
                let cfg = Self {
                    config_load_failed: true,
                    archive_ttl_days: 0,
                    ..Self::default()
                };
                crate::core::archive::increment_metric(
                    &cfg.resolved_state_dir(),
                    "config_load_errors",
                );
                cfg
            }
        }
    }

    pub fn load_from_secure_path(path: &Path) -> Result<Option<Self>, String> {
        let Some(parent) = path.parent() else {
            return Ok(None);
        };
        // Distinguish true `NotFound` from `PermissionDenied` / I/O errors (never use `Path::exists()`
        // which conflates access errors with missing files and could fall back to default TTL sweep).
        match fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Verify parent itself didn't fail with PermissionDenied.
                match fs::symlink_metadata(parent) {
                    Ok(_) => return Ok(None),
                    Err(pe) if pe.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(pe) => {
                        return Err(format!("stat config parent {}: {pe}", parent.display()));
                    }
                }
            }
            Err(e) => return Err(format!("stat config {}: {e}", path.display())),
        }

        let uid = geteuid().as_raw();

        // Check parent directory ownership and group/other write bits (no symlink).
        let parent_meta = fs::symlink_metadata(parent).map_err(|e| e.to_string())?;
        if !parent_meta.file_type().is_dir() || parent_meta.file_type().is_symlink() {
            return Err("config parent is not a real directory".to_string());
        }
        if parent_meta.uid() != uid {
            return Err("config parent owner mismatch".to_string());
        }
        if (parent_meta.mode() & 0o022) != 0 {
            return Err("config parent is writable by group/other".to_string());
        }

        // Open config file with O_NOFOLLOW to avoid TOCTOU symlink swaps, then fstat.
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(path)
            .map_err(|e| format!("open config failed: {e}"))?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        if !meta.file_type().is_file() {
            return Err("config path is not a regular file".to_string());
        }
        if meta.uid() != uid {
            return Err("config owner mismatch".to_string());
        }
        if (meta.mode() & 0o077) != 0 {
            return Err(format!(
                "config permissions too open ({:o}); require 0600",
                meta.mode() & 0o777
            ));
        }
        if meta.len() > 256 * 1024 {
            return Err("config file exceeds 256 KiB limit".to_string());
        }

        let mut buf = String::new();
        file.read_to_string(&mut buf).map_err(|e| e.to_string())?;
        let mut cfg: Self =
            serde_json::from_str(&buf).map_err(|e| format!("invalid config JSON: {e}"))?;
        cfg.memory_provider.normalize_bounds();
        Ok(Some(cfg))
    }

    pub fn resolved_archive_dir(&self) -> PathBuf {
        // Explicit struct override takes precedence over environment variables so unit/integration
        // tests with explicit temp dirs are completely isolated from host env vars.
        if let Some(dir) = &self.archive_dir {
            return dir.clone();
        }
        if let Some(env_dir) = std::env::var_os("LOSSLESS_AGENT_CTX_ARCHIVE_DIR")
            && !env_dir.is_empty()
        {
            let p = PathBuf::from(env_dir);
            if p.is_absolute() {
                return p;
            }
        }
        default_cache_dir().join("arc")
    }

    pub fn resolved_state_dir(&self) -> PathBuf {
        if let Some(dir) = &self.state_dir {
            return dir.clone();
        }
        if let Some(env_dir) = std::env::var_os("LOSSLESS_AGENT_CTX_STATE_DIR")
            && !env_dir.is_empty()
        {
            let p = PathBuf::from(env_dir);
            if p.is_absolute() {
                return p;
            }
        }
        default_state_dir()
    }

    /// Quick threshold lookup before running any heavy work (fast-path).
    pub fn threshold_for_tool(&self, tool_name: &str) -> Option<usize> {
        let t = match tool_name {
            "Bash" => self.thresholds.bash,
            "Grep" => self.thresholds.grep,
            "Read" | "read_file" => self.thresholds.read,
            "run_command" => self.thresholds.run_command,
            name if name.starts_with("mcp__") && self.mcp_policy.is_allowed(name) => {
                self.thresholds.mcp
            }
            _ => 0,
        };
        if t == 0 { None } else { Some(t) }
    }
}

pub fn home_dir() -> PathBuf {
    if let Some(h) = std::env::var_os("HOME") {
        let p = PathBuf::from(h);
        if p.is_absolute() {
            return p;
        }
    }
    PathBuf::from("/tmp")
}

/// Only accept absolute XDG base paths so a relative `XDG_CONFIG_HOME` cannot redirect
/// config discovery into an untrusted repository working tree.
fn absolute_xdg_env(name: &str) -> Option<PathBuf> {
    let val = std::env::var_os(name)?;
    if val.is_empty() {
        return None;
    }
    let p = PathBuf::from(val);
    if p.is_absolute() { Some(p) } else { None }
}

pub fn default_config_path() -> PathBuf {
    if let Some(xdg) = absolute_xdg_env("XDG_CONFIG_HOME") {
        return xdg.join(APP_NAME).join("config.json");
    }
    home_dir()
        .join(".config")
        .join(APP_NAME)
        .join("config.json")
}

pub fn default_cache_dir() -> PathBuf {
    if let Some(xdg) = absolute_xdg_env("XDG_CACHE_HOME") {
        return xdg.join(APP_NAME);
    }
    home_dir().join(".cache").join(APP_NAME)
}

pub fn default_state_dir() -> PathBuf {
    if let Some(xdg) = absolute_xdg_env("XDG_STATE_HOME") {
        return xdg.join(APP_NAME);
    }
    home_dir().join(".local").join("state").join(APP_NAME)
}

/// Ensure a node-local private directory exists with mode 0700 and is not a symlink.
pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if dir.exists() {
        let meta = fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!("path is not a real directory: {}", dir.display()));
        }
        let uid = geteuid().as_raw();
        if meta.uid() != uid {
            return Err(format!("directory owner mismatch: {}", dir.display()));
        }
        if (meta.mode() & 0o077) != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod 0700 failed on {}: {e}", dir.display()))?;
        }
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|e| format!("create_dir_all {}: {e}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 failed on {}: {e}", dir.display()))?;
    Ok(())
}

/// Open a regular file safely with `O_NOFOLLOW | O_NONBLOCK` and verify it is a regular file within size cap.
pub fn open_regular_nofollow(path: &Path, max_bytes: u64) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC).bits() as i32)
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() {
        return Err(format!("not a regular file: {}", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "file {} exceeds max_bytes ({} > {})",
            path.display(),
            meta.len(),
            max_bytes
        ));
    }
    Ok(file)
}

/// Traverse `relative_dirs` under `root_dir` opening every component with `O_NOFOLLOW | O_DIRECTORY`,
/// then open `file_name` with `O_NOFOLLOW | O_NONBLOCK | O_RDONLY` and enforce regular-file + optional size cap.
/// Prevents any intermediate directory symlink from escaping `root_dir`.
pub fn open_nested_regular_nofollow(
    root_dir: &Path,
    relative_dirs: &[&str],
    file_name: &str,
    max_bytes: Option<u64>,
) -> Result<File, String> {
    let mut dir_fd = openat(
        rustix::fs::CWD,
        root_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open root dir {}: {e}", root_dir.display()))?;

    for seg in relative_dirs {
        if seg.is_empty() || *seg == "." || *seg == ".." || seg.contains('/') || seg.contains('\0')
        {
            return Err(format!("invalid path segment: {seg}"));
        }
        dir_fd = openat(
            &dir_fd,
            *seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| format!("open subdir {seg}: {e}"))?;
    }

    if file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains('/')
        || file_name.contains('\0')
    {
        return Err(format!("invalid file name: {file_name}"));
    }

    let file_fd = openat(
        &dir_fd,
        file_name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open file {file_name}: {e}"))?;
    let file = File::from(file_fd);
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() {
        return Err(format!("not a regular file: {file_name}"));
    }
    if let Some(cap) = max_bytes
        && meta.len() > cap
    {
        return Err(format!(
            "file {file_name} exceeds max_bytes ({} > {cap})",
            meta.len()
        ));
    }
    Ok(file)
}

/// Validate an external MemoryProvider executable path:
/// must be an absolute path (no relative / PATH-hijackable lookup), canonicalizable to an
/// existing executable regular file owned by the current user or root, and EVERY ancestor
/// directory along the canonical path must also be owned by the current user or root and
/// not writable by group/other (rejecting shared directories such as `/tmp`).
pub fn validate_provider_executable(program: &str) -> Result<PathBuf, String> {
    let p = Path::new(program);
    if !p.is_absolute() {
        return Err(format!(
            "provider executable must be an absolute path (got '{program}')"
        ));
    }
    let resolved = fs::canonicalize(p)
        .map_err(|e| format!("provider executable '{program}' not found: {e}"))?;
    let uid = geteuid().as_raw();
    let meta = fs::metadata(&resolved)
        .map_err(|e| format!("stat provider '{}': {e}", resolved.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "provider '{}' is not a regular file",
            resolved.display()
        ));
    }
    if meta.uid() != uid && meta.uid() != 0 {
        return Err(format!(
            "provider '{}' is owned by untrusted uid {}",
            resolved.display(),
            meta.uid()
        ));
    }
    if (meta.mode() & 0o111) == 0 {
        return Err(format!(
            "provider '{}' is not executable",
            resolved.display()
        ));
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(format!(
            "provider '{}' is writable by group/other",
            resolved.display()
        ));
    }
    for anc in resolved.ancestors().skip(1) {
        let am = fs::metadata(anc)
            .map_err(|e| format!("stat provider ancestor '{}': {e}", anc.display()))?;
        if am.uid() != uid && am.uid() != 0 {
            return Err(format!(
                "provider ancestor '{}' is owned by untrusted uid {}",
                anc.display(),
                am.uid()
            ));
        }
        if (am.mode() & 0o022) != 0 {
            return Err(format!(
                "provider ancestor '{}' is writable by group/other (mode {:o})",
                anc.display(),
                am.mode() & 0o7777
            ));
        }
    }
    Ok(resolved)
}

/// Simple wildcard glob matcher supporting `*` and `?`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
