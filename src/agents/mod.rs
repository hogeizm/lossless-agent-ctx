pub mod antigravity;
pub mod claude;
pub mod codex;
pub mod compact;

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{FlockOperation, OFlags, flock};
use rustix::process::{getegid, geteuid, getgroups};
use sha2::{Digest, Sha256};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Stage `bytes` into a unique private temporary file beside `target` with explicit `mode`
/// (via `O_CREAT|O_EXCL|O_NOFOLLOW`), without publishing it yet.
fn stage_temp_file_with_mode(target: &Path, bytes: &[u8], mode: u32) -> Result<PathBuf, String> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let pid = std::process::id();
    for attempt in 0..16u32 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp: PathBuf = parent.join(format!(".{fname}.{pid}.{seq}.{attempt}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(&tmp)
        {
            Ok(mut f) => {
                // Ensure mode is applied via fchmod on the open fd regardless of umask.
                if let Err(e) = f.set_permissions(fs::Permissions::from_mode(mode)) {
                    drop(f);
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("fchmod tmp {}: {e}", tmp.display()));
                }
                if let Err(e) = f.write_all(bytes) {
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("write tmp {}: {e}", tmp.display()));
                }
                drop(f);
                return Ok(tmp);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create tmp {}: {e}", tmp.display())),
        }
    }
    Err(format!(
        "failed to allocate temp file for {}",
        target.display()
    ))
}

/// Create a unique private temporary file beside `target` with explicit `mode` (via `O_CREAT|O_EXCL`),
/// write `bytes`, and atomically rename over `target` without loosening file permissions.
pub fn write_bytes_atomic_with_mode(target: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let tmp = stage_temp_file_with_mode(target, bytes, mode)?;
    if let Err(e) = fs::rename(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename {}: {e}", target.display()));
    }
    Ok(())
}

/// Create a unique backup file without overwriting any existing backup (even within the same second).
fn write_unique_backup(path: &Path, bytes: &[u8], mode: u32) -> Result<PathBuf, String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let pid = std::process::id();
    for attempt in 0..64u32 {
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let suffix = if attempt == 0 && seq == 0 {
            format!("json.bak-{ts}-{pid}")
        } else {
            format!("json.bak-{ts}-{pid}-{seq}-{attempt}")
        };
        let bak = path.with_extension(suffix);
        let parent = bak
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let fname = bak.file_name().and_then(|s| s.to_str()).unwrap_or("backup");
        let tmp = parent.join(format!(".{fname}.{pid}.{seq}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(OFlags::NOFOLLOW.bits() as i32)
            .open(&tmp)
        {
            Ok(mut f) => {
                if let Err(e) = f.set_permissions(fs::Permissions::from_mode(mode)) {
                    drop(f);
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("fchmod backup tmp {}: {e}", tmp.display()));
                }
                if let Err(e) = f.write_all(bytes) {
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("write backup tmp {}: {e}", tmp.display()));
                }
                drop(f);
                // Publish via hard_link so an existing backup path can NEVER be overwritten.
                let link_res = fs::hard_link(&tmp, &bak);
                let _ = fs::remove_file(&tmp);
                match link_res {
                    Ok(()) => return Ok(bak),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(format!("publish backup {}: {e}", bak.display())),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("create backup tmp {}: {e}", tmp.display())),
        }
    }
    Err(format!(
        "failed to allocate unique backup path for {}",
        path.display()
    ))
}

/// Read a hook config file with `O_NOFOLLOW`, rejecting symlinks and non-regular files so
/// symlinked dotfiles and restrictive target permissions (`0600`) can never be clobbered or loosened.
fn read_regular_file_nofollow(path: &Path) -> Result<Option<(Vec<u8>, u32)>, String> {
    match OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::CLOEXEC).bits() as i32)
        .open(path)
    {
        Ok(mut f) => {
            let meta = f
                .metadata()
                .map_err(|e| format!("stat {}: {e}", path.display()))?;
            if !meta.file_type().is_file() {
                return Err(format!(
                    "refusing to modify non-regular hook config {}",
                    path.display()
                ));
            }
            let mut mode = (meta.mode() & 0o666) & !0o022;
            if (mode & 0o600) == 0 {
                mode = 0o600;
            }
            let mut bytes = Vec::new();
            f.read_to_end(&mut bytes)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            Ok(Some((bytes, mode)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => {
            if fs::symlink_metadata(path)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(false)
            {
                return Err(format!(
                    "refusing to modify symlink hook config {}; edit the target directly or replace with a regular file",
                    path.display()
                ));
            }
            Err(format!("open {}: {e}", path.display()))
        }
    }
}

/// Validate and normalize a hook config target path before install/uninstall.
/// Expands leading `~/` (stripping any extra leading slashes) against `home_dir()`,
/// rejects empty paths, directory paths, symlinks (including broken symlinks),
/// and non-regular files.
pub fn resolve_target_path(raw: &Path) -> Result<PathBuf, String> {
    let raw_str = raw.to_string_lossy();
    if raw.as_os_str().is_empty() || raw_str.trim().is_empty() {
        return Err("target path must not be empty".to_string());
    }
    if raw.as_os_str().as_bytes().contains(&b'\n') {
        return Err("target path must not contain newline characters".to_string());
    }
    if raw_str.ends_with('/') {
        return Err(format!(
            "refusing to use directory path as hook config target: {}",
            raw.display()
        ));
    }
    let expanded = expand_tilde_path(&raw_str, raw);

    if expanded.file_name().is_none() {
        return Err(format!(
            "refusing to use directory path as hook config target: {}",
            expanded.display()
        ));
    }

    match fs::symlink_metadata(&expanded) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "refusing to modify symlink hook config {}; edit the target directly or replace with a regular file",
                    expanded.display()
                ));
            }
            if meta.file_type().is_dir() {
                return Err(format!(
                    "refusing to use directory as hook config target: {}",
                    expanded.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "refusing to modify non-regular hook config {}",
                    expanded.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("stat {}: {e}", expanded.display()));
        }
    }

    Ok(expanded)
}

/// Validate an explicit `--binary-path` override used by `install` (e.g. installer `--dry-run`
/// previewing the exact destination binary path). Requires an absolute UTF-8 path (free of
/// newlines) whose final component is `lossless-agent-ctx` so hook ownership matching stays
/// consistent.
/// When `require_existing_executable` is true (non-dry-run install), walks EVERY path component
/// from `/` left-to-right (restarting on any intermediate or final symlink up to 40 hops),
/// verifying owner (`euid` or `0`), POSIX mode bits, extended ACLs, regular-file target, and
/// strict POSIX effective execute permission.
pub fn resolve_binary_path_override(
    raw: &Path,
    require_existing_executable: bool,
) -> Result<String, String> {
    let raw_str = raw.to_string_lossy();
    if raw.as_os_str().is_empty() || raw_str.trim().is_empty() {
        return Err("--binary-path must not be empty".to_string());
    }
    if raw.as_os_str().as_bytes().contains(&b'\n') {
        return Err("--binary-path must not contain newline characters".to_string());
    }
    if raw_str.ends_with('/') {
        return Err(format!(
            "--binary-path must be an absolute path ending with '{}': {}",
            crate::config::APP_NAME,
            raw.display()
        ));
    }
    let expanded = expand_tilde_path(&raw_str, raw);
    if !expanded.is_absolute() {
        return Err(format!(
            "--binary-path must be an absolute path: {}",
            expanded.display()
        ));
    }
    if expanded.file_name().and_then(|s| s.to_str()) != Some(crate::config::APP_NAME) {
        return Err(format!(
            "--binary-path basename must be '{}': {}",
            crate::config::APP_NAME,
            expanded.display()
        ));
    }
    if require_existing_executable {
        validate_binary_path_trust(&expanded)?;
    }
    expanded
        .into_os_string()
        .into_string()
        .map_err(|_| "--binary-path must be valid UTF-8".to_string())
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum TrustRole {
    TargetFile,
    TargetDir,
    AncestorDir,
}

impl TrustRole {
    fn label(self) -> &'static str {
        match self {
            TrustRole::TargetFile => "target_file",
            TrustRole::TargetDir => "target_dir",
            TrustRole::AncestorDir => "ancestor_dir",
        }
    }
}

struct ProcessIdentity {
    euid: u32,
    egid: u32,
    sup_gids: Vec<u32>,
    username: Option<String>,
}

impl ProcessIdentity {
    fn current() -> Self {
        let euid = geteuid().as_raw();
        let egid = getegid().as_raw();
        let sup_gids = getgroups()
            .unwrap_or_default()
            .into_iter()
            .map(|g| g.as_raw())
            .collect();
        let username = lookup_username_by_uid(euid);
        Self {
            euid,
            egid,
            sup_gids,
            username,
        }
    }

    fn in_group(&self, gid: u32) -> bool {
        gid == self.egid || self.sup_gids.contains(&gid)
    }
}

fn lookup_username_by_uid(uid: u32) -> Option<String> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let mut parts = line.split(':');
        let name = parts.next()?;
        let _ = parts.next()?;
        let uid_str = parts.next()?;
        if uid_str.parse::<u32>().ok() == Some(uid) {
            return Some(name.to_string());
        }
    }
    None
}

fn is_standard_sticky_tmp_dir(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some("/tmp" | "/private/tmp" | "/var/tmp" | "/private/var/tmp")
    )
}

fn has_effective_exec_permission(meta: &fs::Metadata, id: &ProcessIdentity) -> bool {
    let mode = meta.mode();
    if id.euid == 0 {
        return (mode & 0o111) != 0;
    }
    if meta.uid() == id.euid {
        return (mode & 0o100) != 0;
    }
    if id.in_group(meta.gid()) {
        return (mode & 0o010) != 0;
    }
    (mode & 0o001) != 0
}

fn check_path_acl_rust(path: &Path, role: TrustRole, id: &ProcessIdentity) -> Result<(), String> {
    let ls_out = Command::new("/bin/ls")
        .env("LC_ALL", "C")
        .args(["-ld", "--"])
        .arg(path)
        .output()
        .map_err(|e| format!("failed to inspect ACL state on {}: {e}", path.display()))?;
    if !ls_out.status.success() {
        return Err(format!("failed to inspect ACL state on {}", path.display()));
    }
    let first_tok = String::from_utf8_lossy(&ls_out.stdout)
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    if !first_tok.ends_with('+') {
        return Ok(());
    }

    if cfg!(target_os = "macos") {
        let led_out = Command::new("/bin/ls")
            .env("LC_ALL", "C")
            .args(["-led", "--"])
            .arg(path)
            .output()
            .map_err(|e| format!("failed to inspect extended ACL on {}: {e}", path.display()))?;
        if !led_out.status.success() {
            return Err(format!(
                "unable to inspect extended ACL on {} ({})",
                path.display(),
                role.label()
            ));
        }
        let text = String::from_utf8_lossy(&led_out.stdout);
        let mut saw_entry = false;
        for line in text.lines().skip(1) {
            let trimmed = line.trim_start();
            let Some((_, rest)) = trimmed.split_once(':') else {
                continue;
            };
            saw_entry = true;
            let toks: Vec<&str> = rest.split_whitespace().collect();
            if toks.len() < 3 {
                continue;
            }
            let principal = toks[0];
            let mut action = "";
            let mut perms = "";
            for idx in 1..toks.len() {
                if toks[idx] == "allow" || toks[idx] == "deny" {
                    action = toks[idx];
                    if idx + 1 < toks.len() {
                        perms = toks[idx + 1];
                    }
                    break;
                }
            }
            if action != "allow" {
                continue;
            }
            let is_self_or_root = principal == "user:root"
                || id
                    .username
                    .as_deref()
                    .is_some_and(|u| principal == format!("user:{u}"));
            if is_self_or_root {
                continue;
            }
            for r in perms.split(',') {
                if matches!(
                    r,
                    "write"
                        | "append"
                        | "delete"
                        | "add_file"
                        | "add_subdirectory"
                        | "delete_child"
                        | "writeattr"
                        | "writeextattr"
                        | "writesecurity"
                        | "chown"
                        | "write_data"
                        | "append_data"
                        | "write_xattr"
                        | "write_attributes"
                        | "write_acl"
                        | "write_owner"
                        | "all"
                ) {
                    return Err(format!(
                        "refusing {} with third-party writable ACL ({principal} allow {perms}): {}",
                        role.label(),
                        path.display()
                    ));
                }
            }
        }
        if !saw_entry {
            return Err(format!(
                "path {} ({}) reports an extended ACL (+) but no entries could be read",
                path.display(),
                role.label()
            ));
        }
        return Ok(());
    }

    // Linux / POSIX getfacl inspection (fail-closed if getfacl is unavailable).
    let getfacl_bin = ["/usr/bin/getfacl", "/bin/getfacl", "/usr/local/bin/getfacl"]
        .into_iter()
        .find(|p| Path::new(p).is_file())
        .ok_or_else(|| {
            format!(
                "path {} ({}) has an extended ACL (+) but getfacl is unavailable to verify it",
                path.display(),
                role.label()
            )
        })?;
    let g_out = Command::new(getfacl_bin)
        .env("LC_ALL", "C")
        .args(["-p", "-c", "--"])
        .arg(path)
        .output()
        .map_err(|e| {
            format!(
                "unable to inspect extended ACL via getfacl on {}: {e}",
                path.display()
            )
        })?;
    if !g_out.status.success() {
        return Err(format!(
            "unable to inspect extended ACL via getfacl on {} ({})",
            path.display(),
            role.label()
        ));
    }
    let text = String::from_utf8_lossy(&g_out.stdout);
    let mut saw_entry = false;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("default:") {
            continue;
        }
        saw_entry = true;
        let eff = trimmed
            .find("#effective:")
            .map(|pos| trimmed[pos + 11..].split_whitespace().next().unwrap_or(""));
        let before_comment = trimmed.split('#').next().unwrap_or("").trim();
        let fields: Vec<&str> = before_comment.split(':').collect();
        if fields.len() < 3 {
            continue;
        }
        let (kind, who, perms) = (fields[0], fields[1], eff.unwrap_or(fields[2]));
        if kind == "mask" {
            continue;
        }
        if kind == "user"
            && (who.is_empty() || who == "root" || id.username.as_deref().is_some_and(|u| who == u))
        {
            continue;
        }
        if kind == "group" && (who.is_empty() || who == "root") {
            continue;
        }
        if perms.contains('w') {
            return Err(format!(
                "refusing {} with third-party writable ACL ({kind}:{who}:{perms}): {}",
                role.label(),
                path.display()
            ));
        }
    }
    if !saw_entry {
        return Err(format!(
            "path {} ({}) reports an extended ACL (+) but getfacl returned no entries",
            path.display(),
            role.label()
        ));
    }
    Ok(())
}

fn check_meta_trust(
    path: &Path,
    meta: &fs::Metadata,
    role: TrustRole,
    id: &ProcessIdentity,
) -> Result<(), String> {
    let uid = meta.uid();
    let gid = meta.gid();
    let mode = meta.mode();
    let is_ww = (mode & 0o002) != 0;
    let is_gw = (mode & 0o020) != 0;
    let is_sticky = (mode & 0o1000) != 0;

    if uid != id.euid && uid != 0 {
        return Err(format!(
            "refusing untrusted {} owned by uid {uid} (expected {} or 0): {}",
            role.label(),
            id.euid,
            path.display()
        ));
    }

    match role {
        TrustRole::TargetFile | TrustRole::TargetDir => {
            if is_ww {
                return Err(format!(
                    "refusing world-writable {} (mode {:04o}): {}",
                    role.label(),
                    mode & 0o7777,
                    path.display()
                ));
            }
            if is_gw {
                return Err(format!(
                    "refusing group-writable {} (mode {:04o}, gid {gid}): {}",
                    role.label(),
                    mode & 0o7777,
                    path.display()
                ));
            }
        }
        TrustRole::AncestorDir => {
            if is_ww && !(uid == 0 && is_sticky && is_standard_sticky_tmp_dir(path)) {
                return Err(format!(
                    "refusing untrusted world-writable ancestor directory (mode {:04o}, uid {uid}): {}",
                    mode & 0o7777,
                    path.display()
                ));
            }
            if is_gw && !(uid == 0 && is_sticky && is_standard_sticky_tmp_dir(path)) {
                return Err(format!(
                    "refusing untrusted group-writable ancestor directory (mode {:04o}, gid {gid}): {}",
                    mode & 0o7777,
                    path.display()
                ));
            }
        }
    }

    check_path_acl_rust(path, role, id)
}

/// Validate the parent directory chain of a config file write target from `/` down to
/// the deepest existing directory (which is checked strictly as `TargetDir`), following
/// and validating any intermediate symlinks (up to 40 hops) and rejecting newlines.
fn validate_parent_dir_chain_trust(target: &Path) -> Result<(), String> {
    if target.as_os_str().as_bytes().contains(&b'\n') {
        return Err("target path must not contain newline characters".to_string());
    }
    let raw_parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let abs_parent = if raw_parent.is_absolute() {
        raw_parent.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("getcwd: {e}"))?
            .join(raw_parent)
    };
    if abs_parent.as_os_str().as_bytes().contains(&b'\n') {
        return Err("target parent directory path must not contain newline characters".to_string());
    }

    let id = ProcessIdentity::current();
    let mut cur = abs_parent;
    let mut hops = 0u32;

    loop {
        let root_meta = fs::symlink_metadata(Path::new("/")).map_err(|e| format!("stat /: {e}"))?;
        check_meta_trust(Path::new("/"), &root_meta, TrustRole::AncestorDir, &id)?;

        let mut comps: Vec<OsString> = Vec::new();
        for comp in cur.components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => comps.push(OsString::from("..")),
                Component::Normal(seg) => comps.push(seg.to_os_string()),
                Component::Prefix(_) => {}
            }
        }
        if comps.is_empty() {
            check_meta_trust(Path::new("/"), &root_meta, TrustRole::TargetDir, &id)?;
            return Ok(());
        }

        let mut prefix = PathBuf::from("/");
        let mut restarted = false;

        for (idx, seg) in comps.iter().enumerate() {
            if seg == ".." {
                prefix.pop();
                if prefix.as_os_str().is_empty() {
                    prefix = PathBuf::from("/");
                }
                continue;
            }
            let parent_dir = prefix.clone();
            let candidate = parent_dir.join(seg);
            let meta = match fs::symlink_metadata(&candidate) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // Deepest existing directory reached; verify it strictly as TargetDir.
                    let deepest_meta = fs::symlink_metadata(&parent_dir)
                        .map_err(|se| format!("stat {}: {se}", parent_dir.display()))?;
                    check_meta_trust(&parent_dir, &deepest_meta, TrustRole::TargetDir, &id)?;
                    return Ok(());
                }
                Err(e) => {
                    return Err(format!("stat {}: {e}", candidate.display()));
                }
            };

            if meta.file_type().is_symlink() {
                if meta.uid() != id.euid && meta.uid() != 0 {
                    return Err(format!(
                        "refusing untrusted symlink owned by uid {} (expected {} or 0): {}",
                        meta.uid(),
                        id.euid,
                        candidate.display()
                    ));
                }
                hops += 1;
                if hops > 40 {
                    return Err(format!(
                        "too many symlink levels (possible loop) resolving parent of {}",
                        target.display()
                    ));
                }
                let link_target = fs::read_link(&candidate)
                    .map_err(|e| format!("readlink {}: {e}", candidate.display()))?;
                if link_target.as_os_str().as_bytes().contains(&b'\n') {
                    return Err(format!(
                        "refusing symlink target containing newline character at {}",
                        candidate.display()
                    ));
                }
                let mut next_path = if link_target.is_absolute() {
                    link_target
                } else {
                    parent_dir.join(link_target)
                };
                for tail_seg in &comps[idx + 1..] {
                    next_path.push(tail_seg);
                }
                cur = next_path;
                restarted = true;
                break;
            }

            if !meta.file_type().is_dir() {
                return Err(format!(
                    "parent path component is not a directory: {}",
                    candidate.display()
                ));
            }
            let role = if idx + 1 == comps.len() {
                TrustRole::TargetDir
            } else {
                TrustRole::AncestorDir
            };
            check_meta_trust(&candidate, &meta, role, &id)?;
            prefix = candidate;
        }

        if !restarted {
            let final_meta = fs::symlink_metadata(&prefix)
                .map_err(|e| format!("stat {}: {e}", prefix.display()))?;
            check_meta_trust(&prefix, &final_meta, TrustRole::TargetDir, &id)?;
            return Ok(());
        }
    }
}

fn validate_binary_path_trust(expanded: &Path) -> Result<(), String> {
    let id = ProcessIdentity::current();
    let mut cur = expanded.to_path_buf();
    let mut hops = 0u32;

    loop {
        let root_meta = fs::symlink_metadata(Path::new("/")).map_err(|e| format!("stat /: {e}"))?;
        check_meta_trust(Path::new("/"), &root_meta, TrustRole::AncestorDir, &id)?;

        let mut comps: Vec<OsString> = Vec::new();
        for comp in cur.components() {
            match comp {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => comps.push(OsString::from("..")),
                Component::Normal(seg) => comps.push(seg.to_os_string()),
                Component::Prefix(_) => {}
            }
        }
        if comps.is_empty() {
            return Err(format!(
                "--binary-path must not be root directory: {}",
                expanded.display()
            ));
        }

        let mut prefix = PathBuf::from("/");
        let mut restarted = false;
        let n = comps.len();

        for (idx, seg) in comps.iter().enumerate() {
            let is_last = idx + 1 == n;
            if seg == ".." {
                prefix.pop();
                if prefix.as_os_str().is_empty() {
                    prefix = PathBuf::from("/");
                }
                continue;
            }
            let parent_dir = prefix.clone();
            let candidate = parent_dir.join(seg);
            let meta = fs::symlink_metadata(&candidate).map_err(|e| {
                format!(
                    "--binary-path must point to an existing executable file ({}): {e}",
                    candidate.display()
                )
            })?;

            if meta.file_type().is_symlink() {
                if meta.uid() != id.euid && meta.uid() != 0 {
                    return Err(format!(
                        "refusing untrusted symlink owned by uid {} (expected {} or 0): {}",
                        meta.uid(),
                        id.euid,
                        candidate.display()
                    ));
                }
                hops += 1;
                if hops > 40 {
                    return Err(format!(
                        "too many symlink levels (possible loop) resolving --binary-path: {}",
                        expanded.display()
                    ));
                }
                let link_target = fs::read_link(&candidate)
                    .map_err(|e| format!("readlink {}: {e}", candidate.display()))?;
                if link_target.as_os_str().as_bytes().contains(&b'\n') {
                    return Err(format!(
                        "refusing symlink target containing newline character at {}",
                        candidate.display()
                    ));
                }
                let mut next_path = if link_target.is_absolute() {
                    link_target
                } else {
                    parent_dir.join(link_target)
                };
                for tail_seg in &comps[idx + 1..] {
                    next_path.push(tail_seg);
                }
                cur = next_path;
                restarted = true;
                break;
            }

            if is_last {
                let parent_meta = fs::symlink_metadata(&parent_dir)
                    .map_err(|e| format!("stat {}: {e}", parent_dir.display()))?;
                check_meta_trust(&parent_dir, &parent_meta, TrustRole::TargetDir, &id)?;
                if !meta.file_type().is_file() {
                    return Err(format!(
                        "--binary-path must be a regular executable file: {}",
                        candidate.display()
                    ));
                }
                check_meta_trust(&candidate, &meta, TrustRole::TargetFile, &id)?;
                if !has_effective_exec_permission(&meta, &id) {
                    return Err(format!(
                        "--binary-path is not executable by current user (mode {:04o}): {}",
                        meta.mode() & 0o7777,
                        candidate.display()
                    ));
                }
                return Ok(());
            } else {
                if !meta.file_type().is_dir() {
                    return Err(format!(
                        "--binary-path component is not a directory: {}",
                        candidate.display()
                    ));
                }
                check_meta_trust(&candidate, &meta, TrustRole::AncestorDir, &id)?;
                prefix = candidate;
            }
        }

        if !restarted {
            return Err(format!(
                "--binary-path must be a regular executable file: {}",
                expanded.display()
            ));
        }
    }
}

fn expand_tilde_path(raw_str: &str, raw: &Path) -> PathBuf {
    if let Some(rest) = raw_str.strip_prefix("~/") {
        let rel = rest.trim_start_matches('/');
        if rel.is_empty() {
            crate::config::home_dir()
        } else {
            crate::config::home_dir().join(rel)
        }
    } else if raw_str == "~" {
        crate::config::home_dir()
    } else {
        raw.to_path_buf()
    }
}

/// Serialize read-modify-write on a host JSON hook config file with an exclusive `flock`
/// lockfile, refusing symlinks and aborting cleanly if an external process modified the file
/// between initial read and atomic replacement. Backups are written directly from the verified
/// original bytes.
pub fn update_json_file_locked<T, F>(
    path: &Path,
    default_root: serde_json::Value,
    dry_run: bool,
    mutate: F,
) -> Result<(T, Option<String>), String>
where
    F: FnOnce(&mut serde_json::Value) -> Result<(T, bool), String>,
{
    if !dry_run {
        validate_parent_dir_chain_trust(path)?;
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !dry_run
    {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        validate_parent_dir_chain_trust(path)?;
    }

    let _lock = if !dry_run {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("hooks");
        let lock_path = parent.join(format!(".{fname}.lock"));
        let lf = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags((OFlags::NOFOLLOW | OFlags::CLOEXEC).bits() as i32)
            .open(&lock_path)
            .map_err(|e| format!("open config lock {}: {e}", lock_path.display()))?;
        flock(&lf, FlockOperation::LockExclusive)
            .map_err(|e| format!("flock {}: {e}", lock_path.display()))?;
        Some(lf)
    } else {
        None
    };

    let (orig_bytes_opt, orig_hash_opt, target_mode): (Option<Vec<u8>>, Option<[u8; 32]>, u32) =
        match read_regular_file_nofollow(path)? {
            Some((bytes, mode)) => {
                let hash: [u8; 32] = Sha256::digest(&bytes).into();
                (Some(bytes), Some(hash), mode)
            }
            None => (None, None, 0o600),
        };

    let mut root: serde_json::Value = match &orig_bytes_opt {
        Some(bytes) => {
            let text = std::str::from_utf8(bytes)
                .map_err(|e| format!("non-UTF-8 {}: {e}", path.display()))?;
            serde_json::from_str(text).map_err(|e| format!("invalid {}: {e}", path.display()))?
        }
        None => default_root,
    };

    let (result, should_write) = mutate(&mut root)?;
    if dry_run || !should_write {
        return Ok((result, None));
    }

    // Pre-stage replacement file BEFORE final verification / publication so the window between
    // verification and atomic publish contains zero disk write I/O.
    let body = serde_json::to_string_pretty(&root).map_err(|e| e.to_string())? + "\n";
    let tmp = stage_temp_file_with_mode(path, body.as_bytes(), target_mode)?;

    match (orig_bytes_opt, orig_hash_opt) {
        (None, None) => {
            // Initial creation: publish via hard_link so a concurrently created file can NEVER be overwritten.
            let link_res = fs::hard_link(&tmp, path);
            let _ = fs::remove_file(&tmp);
            match link_res {
                Ok(()) => Ok((result, None)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(format!(
                    "{} was created concurrently; aborting update",
                    path.display()
                )),
                Err(e) => Err(format!("publish {}: {e}", path.display())),
            }
        }
        (Some(orig_bytes), Some(expected)) => {
            // Write backup BEFORE the final re-check immediately preceding rename.
            let bak = match write_unique_backup(path, &orig_bytes, target_mode.min(0o600)) {
                Ok(b) => b,
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    return Err(e);
                }
            };
            match read_regular_file_nofollow(path) {
                Ok(Some((cur_bytes, _))) => {
                    let cur_hash: [u8; 32] = Sha256::digest(&cur_bytes).into();
                    if cur_hash != expected {
                        let _ = fs::remove_file(&tmp);
                        let _ = fs::remove_file(&bak);
                        return Err(format!(
                            "{} was modified concurrently; aborting update to avoid overwriting external changes",
                            path.display()
                        ));
                    }
                }
                Ok(None) => {
                    let _ = fs::remove_file(&tmp);
                    let _ = fs::remove_file(&bak);
                    return Err(format!(
                        "{} disappeared during update; aborting to avoid unexpected recreate",
                        path.display()
                    ));
                }
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    let _ = fs::remove_file(&bak);
                    return Err(format!(
                        "{} changed or became unreadable during update: {e}",
                        path.display()
                    ));
                }
            }
            if let Err(e) = fs::rename(&tmp, path) {
                let _ = fs::remove_file(&tmp);
                return Err(format!("rename {}: {e}", path.display()));
            }
            Ok((result, Some(bak.display().to_string())))
        }
        _ => {
            let _ = fs::remove_file(&tmp);
            Err(format!(
                "internal state mismatch updating {}",
                path.display()
            ))
        }
    }
}

/// Atomically write JSON with an optional unique timestamped private (`0600`) backup beside the target file.
/// Preserves restrictive file mode (never loosens existing `0600` to `0644` under umask 022) and
/// never overwrites an existing backup created in the same second.
pub fn write_json_atomic_with_backup(
    path: &Path,
    value: &serde_json::Value,
) -> Result<Option<String>, String> {
    validate_parent_dir_chain_trust(path)?;
    let mut backup_path = None;
    let target_mode = match read_regular_file_nofollow(path)? {
        Some((orig_bytes, mode)) => {
            let bak = write_unique_backup(path, &orig_bytes, mode.min(0o600))?;
            backup_path = Some(bak.display().to_string());
            mode
        }
        None => 0o600,
    };
    let body = serde_json::to_string_pretty(value).map_err(|e| e.to_string())? + "\n";
    write_bytes_atomic_with_mode(path, body.as_bytes(), target_mode)?;
    Ok(backup_path)
}

pub fn current_exe_str() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.into_os_string().into_string().ok())
        .unwrap_or_else(|| crate::config::APP_NAME.to_string())
}
