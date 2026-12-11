# lossless-agent-ctx

**English** | [日本語](README.ja.md)

Local, lossless context compaction hook and addressable recall archive for AI coding agent CLIs (**Claude Code**, **Codex CLI**, and **Antigravity CLI**).

Single native Rust binary with bundled SQLite/FTS5 — **zero Python runtime dependencies**, **zero external services required**, and **strictly fail-open**.

## Background & Premise

Addressable Recall Compaction (**ARC**, Dang et al., 2026) was originally designed for local models or custom agent loops where the host owns the full `messages` array and can rewrite past turns directly.

Commercial cloud agent CLIs (**Claude Code**, **Codex CLI**, **Antigravity CLI**) manage conversation history and built-in auto-compaction inside a closed loop; external tools and MCP servers cannot mutate past turns. Instead, `lossless-agent-ctx` hooks into each CLI's **official lifecycle hooks** (`PostToolUse`, `PreCompact`, `SessionStart`, `PreInvocation`) to:

1. **Intercept verbose tool outputs *before* they enter model context** (0 LLM tokens, milliseconds in native Rust):
   - Outputs below per-tool thresholds pass through untouched.
   - Verbose outputs (e.g., long test logs or grep dumps) are committed losslessly to a node-local SQLite archive (`SHA-256` verified, fixed-width handle `§<obs_id>`) and replaced with a compact head/tail excerpt plus exact `recall --grep` / `--lines` commands.
   - Because past turns are never rewritten, **Prompt Cache prefixes stay 100% intact**, while the model never reads the raw 40k-character dump.
2. **Preserve procedural state across compaction boundaries** (Work Ledger):
   - Local SQLite/FTS5 work ledger updated passively (zero extra tool-call turns) plus optional milestone checkpoints.
   - Core runs 100% locally with no external services required; an optional long-term knowledge bridge (`MemoryProvider`) is also available for future or custom integrations (see [docs/memory-provider.md](docs/memory-provider.md)).

## Feature Role Matrix

`lossless-agent-ctx`'s minimal local setup separates short-term lossless recall and mid-term task continuity into two independent layers:

| Layer | Role | When It Triggers | Retention / TTL (Default & How to Change) | Storage | External Dependencies |
| --- | --- | --- | --- | --- | --- |
| **ARC Archive** | Losslessly archives oversized tool outputs (`SHA-256` verified) and replaces them in-context with a compact head/tail excerpt + `§<obs_id>` handle and exact `recall` commands. | `PostToolUse` hook whenever a supported tool (`Bash`, `Grep` in `content` mode only, `run_command`, opt-in `mcp__*`) exceeds its character threshold (default `10,000` chars, `12,000` for opt-in `mcp__*`; `Read` disabled at `0`). | Session-scoped; archives whose newest DB/WAL mtime is older than **7 days** by default become eligible for file-level `unlink` (read-only `recall` does not extend retention; sweeps are attempted after subsequent successful `PostToolUse` archives). Configurable via `archive_ttl_days` in `$XDG_CONFIG_HOME/lossless-agent-ctx/config.json` when `XDG_CONFIG_HOME` is an absolute path, otherwise `~/.config/lossless-agent-ctx/config.json`; set `0` to disable. | Node-local `$XDG_CACHE_HOME/lossless-agent-ctx/arc/<session_sha256>.sqlite3` (fallback `~/.cache/...`, `0700`/`0600`) | None (bundled SQLite) |
| **Work Ledger** | Captures procedural state (plan steps, decisions, blockers, touched files, evidence `obs_id`s) so compaction and new sessions retain continuity without extra LLM turns. | Passively on `PreCompact`, `SessionStart(compact)`, `PreInvocation`, and `Stop` hooks (incremental transcript scan + snapshot injection), or explicitly via `work-mem checkpoint\|search\|snapshot\|list`. | Project-scoped across sessions; **not** auto-deleted and has no TTL key in `config.json`. Prune stale ledgers across **all projects** manually via `work-mem prune [--ttl-days N]` (default **15 days**; `--ttl-days 0` deletes nothing). | Node-local `$XDG_STATE_HOME/lossless-agent-ctx/ledger/<project_sha256>.sqlite3` (fallback `~/.local/state/...`, `0700`/`0600`) | None (bundled SQLite + FTS5) |

## Benchmarks (Measured on Real Workloads)

Measured by replaying **533 real oversized tool outputs collected across 62 production coding sessions** (from Claude Code, Codex CLI, and Antigravity CLI sessions) in a single isolated run through the release binary's Claude `PostToolUse` adapter (`hook --agent claude`, measuring `updatedToolOutput.stdout`) using default settings (`bash = 10,000`, `head_chars = 600`, `tail_chars = 600`, `read = 0` passthrough, `mcp__*` opt-in). Rows below group payloads by their **source agent CLI**; live per-host wrappers differ slightly (Codex CLI emits citations in `reason`, and Antigravity CLI prepends the command header inside `overwriteResult`). Codex CLI source payloads were collected with top-level `tool_output_token_limit = 80000` configured in `~/.codex/config.toml` so full command outputs reached `PostToolUse` without host-side pre-truncation.

### Raw-to-Citation Reduction by Source Workload (62 Sessions / 533 Archived Outputs)

| Source Agent CLI | Source Tool | Archived Outputs | Raw Archived Payload (Chars / Bytes) | Replayed Citation via Claude Adapter (Chars / Bytes) | Raw-to-Citation Reduction (Chars / Bytes) | Max Single Output |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **Claude Code** | `Bash` | 365 | 5,136,392 / 5.62 MiB | 604,631 / 650 KiB | **88.2%** / **88.7%** | 28,698 chars |
| **Codex CLI** | `Bash` | 123 | 1,728,333 / 1.90 MiB | 209,074 / 220 KiB | **87.9%** / **88.7%** | 30,869 chars |
| **Antigravity CLI** | `run_command` | 45 | 1,081,149 / 1.29 MiB | 69,610 / 73 KiB | **93.6%** / **94.5%** | 114,907 chars |
| **Total (62 sessions)** | — | **533** | **7,945,874 / 8.81 MiB** | **883,315 / 942 KiB** | **88.9%** / **89.6%** | **114,907 chars** |

> The **88.9%** (**7.06M characters**) reduction above compares each archived **raw payload** against the generated **in-context citation**. Because host CLIs may apply their own default truncation when ARC is not installed (for example, Antigravity truncates long command output before model injection while ARC reads full `output.txt`), net model-input savings relative to uninstrumented host-truncated baselines are not measured here. **100% of raw bytes received and archived by ARC** remain retrievable via `recall` (bytes truncated by a host CLI *before* `PostToolUse`—such as Codex CLI without raising `tool_output_token_limit`—cannot be recovered). In long multi-step sessions, agents autonomously ran **8–32 targeted `recall` calls per session** against `§<obs_id>` handles whenever deeper inspection was needed.

### Observed Command Outputs Across Phases of a Long-Running Session

The rows below record separate phases observed in real sessions (not a replay of identical commands across both conditions). The **93.4%** figure measures raw-to-citation reduction specifically for the 25 archived `run_command` outputs in the post-ARC phase, not total session-wide token reduction:

| Observed Session Phase | Oversized Outputs (`>10,000 chars`) | Raw Output Volume | Injected Into Model Context | Avg Size per Oversized Output | Raw-to-Citation Reduction |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Pre-ARC phase (long session)** | 39 *(unarchived)* | 399,239 chars *(host-truncated)* | 399,239 chars | 10,236 chars | — |
| **Post-ARC phase (same session)** | 25 *(archived by ARC)* | 632,783 chars *(max 114,907)* | **41,600 chars** | **1,664 chars** | **93.4%** *(25 archived outputs)* |
| **Lightweight session (all outputs `<=10,000`)** | 0 | — | Passed through untouched | — | — *(fast-path only)* |

### Hook & Recall Latency (macOS Apple Silicon, Release Binary)

Measured in the same isolated replay run (`hook --agent claude` `PostToolUse` followed by `recall --lines 1:50`). Every archived sample (**533/533**) was verified: `exit_code == 0`, `updatedToolOutput.stdout` began with `[arc] ` containing a valid `--obs-id`, `recall --lines 1:50` on that exact `obs_id` exited `0` and matched the original payload's first line, and the stored SQLite body matched its recorded `SHA-256` digest across all **533/533** rows:

| Operation | Median (p50) | p95 | Conditions & Verification |
| --- | ---: | ---: | --- |
| **Below-threshold pass-through (`<= 10,000 chars`)** | **7.0 ms** | 10.1 ms | `n=100`, benign `Bash` (`git status`, ~450 chars); verified `exit_code == 0` and `{}` output; runs pre-threshold command/path sensitivity checks and skips SQLite when no Work Ledger event applies (failing or verified test/commit commands below threshold still record a Work Ledger entry) |
| **Archive + Citation (`10K–115K chars`)** | **9.4 ms** | 24.0 ms | `n=533` real archived payloads; verified 533/533 SQLite commit (`SHA-256` verified) + `[arc]` citation + `obs_id` round-trip recall |
| **Lossless `recall --lines 1:50` (first-line match verified)** | **5.2 ms** | 7.4 ms | `n=533`, verified 533/533 `exit_code == 0` and exact first-line match from session-local SQLite |

## Why an Independent Rust Binary (Instead of Depending on `onecomp`)?

This project is an independent, clean-room Rust implementation inspired by ARC (arXiv:2607.25066) and `FujitsuResearch/OneCompression` (`onecomp.compaction`):

1. **Heavy PTQ dependencies in upstream `onecomp`**: Upstream `pyproject.toml` lists ML/quantization packages (`transformers`, `accelerate`, `scipy`, `hqq`, `ortools`, etc.) as mandatory dependencies without a standalone compaction extra.
2. **No Python version / venv / security-patch fragility**: Eliminates `requires-python` version conflicts, virtual environment management, and OS SQLite/FTS5 discrepancies via bundled SQLite.
3. **Single-digit millisecond hook latency**: Native binary startup avoids launching a Python interpreter on every tool invocation.
4. **Integrated safety & CLI-specific controls**: Per-tool thresholds (e.g., excluding `Read` and full-document MCP readers), race-safe 7-day file `unlink` TTL, and 3-CLI hook adapters live cleanly in one binary.

## Supported Platforms & Agents

- **OS**: Unix (macOS / Linux; relies on POSIX `0600`/`0700` permissions and `O_NOFOLLOW`).
- **Agents**:
  - **Claude Code (`2.1.121+`)**: `PostToolUse` (`updatedToolOutput`, preserving strict built-in `outputSchema` for `Bash` and `Grep` [`mode: "content"` only; non-content modes pass through]; `persistedOutputPath` passed through; `mcp__*` opt-in).
  - **Codex CLI (`0.124.0+`)**: `PostToolUse` (`decision: "block"` on `^Bash$`; installer appends to array tail to preserve `[hooks.state]` hashes, and `doctor` reports whether `[hooks.state]` hashes are present and checks top-level `tool_output_token_limit`, recommended `80000`; verify current hook trust status in Codex `/hooks`).
  - **Antigravity CLI (`1.5.27+`)**: `PostToolUse` reads `.system_generated/steps/<stepIdx>/output.txt` (with strict `u64` / `O_NOFOLLOW` / 16 MB / UTF-8 guards) and emits `overwriteResult`.

## Quick Start

### Interactive One-Shot Installer (Recommended)

Run `./install.sh` from the repository root to build the release binary, install it atomically, and configure hooks interactively:

```bash
./install.sh
```

What `./install.sh` does step by step:

1. **Binary build & install**: Prompts for the destination path (default: `~/.local/bin/lossless-agent-ctx`). Press **Enter** to accept the default, or type a custom path (supports `~/` expansion): either a file path whose basename is exactly `lossless-agent-ctx` (e.g., `~/custom/bin/lossless-agent-ctx`) or a directory path (append a trailing `/` when specifying a directory that does not exist yet, e.g., `~/custom/bin/`). Confirms `[Y/n]` before running `cargo build --release --locked` and installing atomically, and warns if the chosen directory is not in `$PATH`.
2. **Per-agent hook configuration** (`Claude Code`, `Codex CLI`, `Antigravity CLI`): For each agent, displays the default config path (`~/.claude/settings.json`, `~/.codex/hooks.json`, `~/.gemini/config/hooks.json`) and whether it exists.
   - Press **Enter** to use the default path, type a custom path to override via `--target <PATH>`, or enter `skip` / `s` to skip that agent.
   - Runs `lossless-agent-ctx install --agent <AGENT> --target <PATH> --dry-run` to show the exact preview first.
   - Asks explicit confirmation (`Write changes to <PATH>? [Y/n]`) before modifying any file.
3. **Post-install guidance & verification**: If Codex CLI hooks were installed, inspects `~/.codex/config.toml` (read-only) for top-level `tool_output_token_limit` and prints setup reminders, then runs `lossless-agent-ctx doctor`.

Useful non-interactive / scripting flags for `./install.sh`:

```bash
# Preview the entire install flow without modifying any binary or config file
./install.sh --dry-run

# Configure only Claude Code and Codex CLI with defaults
./install.sh --agents claude,codex --yes

# Install a prebuilt binary to a custom directory without rebuilding
./install.sh --binary /path/to/lossless-agent-ctx --install-path ~/.local/bin
```

### Manual Installation

If you prefer to build and wire hooks manually (invoking `~/.local/bin/lossless-agent-ctx` directly so hooks always reference the installed binary regardless of `$PATH`):

```bash
# 1. Build and install release binary to ~/.local/bin (respects CARGO_TARGET_DIR & build.target)
cargo install --path . --locked --root ~/.local --force

# 2. Preview hook changes safely (no files modified)
~/.local/bin/lossless-agent-ctx install --agent claude --dry-run
~/.local/bin/lossless-agent-ctx install --agent codex --dry-run
~/.local/bin/lossless-agent-ctx install --agent antigravity --dry-run

# 3. Apply hook changes (omit --dry-run)
~/.local/bin/lossless-agent-ctx install --agent claude
~/.local/bin/lossless-agent-ctx install --agent codex
~/.local/bin/lossless-agent-ctx install --agent antigravity

# Optional: install or uninstall against a custom config file path (--target)
~/.local/bin/lossless-agent-ctx install --agent claude --target ~/custom/settings.json --dry-run
~/.local/bin/lossless-agent-ctx install --agent claude --target ~/custom/settings.json
~/.local/bin/lossless-agent-ctx uninstall --agent claude --target ~/custom/settings.json

# 4. Verify installation status
~/.local/bin/lossless-agent-ctx doctor
```

### Daily CLI Usage (Recall & Work Ledger)

```bash
# Inspect archived observations & recall losslessly
lossless-agent-ctx status
lossless-agent-ctx recall --session-id <ID> --obs-id <OBS_ID> --grep 'FAILED' --context 3
lossless-agent-ctx recall --session-id <ID> --obs-id <OBS_ID> --lines 10:80

# Local Work Ledger (SQLite + FTS5 trigram)
lossless-agent-ctx work-mem checkpoint --project myproj --session-id s1 \
  --step "Verify migration" --decision "Use bundled SQLite"
lossless-agent-ctx work-mem search --project myproj --query "SQLite"
lossless-agent-ctx work-mem snapshot --project myproj
lossless-agent-ctx work-mem list --project myproj
```

### Codex CLI Post-Install Setup

1. **Trust the newly appended hooks**: start `codex` and open `/hooks` to approve the `lossless-agent-ctx` entries (Codex skips untrusted hooks; `install` appends only to array tails so existing `[hooks.state]` trust hashes remain intact).
2. **Raise `tool_output_token_limit` (recommended: `80000`)**: set `tool_output_token_limit` **at the top level** of `~/.codex/config.toml` (before the first `[table]` header) so Codex hands full command outputs to `PostToolUse` instead of truncating them before archival. If a top-level `tool_output_token_limit` key already exists, update its value in place rather than adding a duplicate key (duplicate keys make `config.toml` invalid TOML); only add the line when the key is absent:

```toml
# Top-level key in ~/.codex/config.toml (before the first [section])
tool_output_token_limit = 80000
```

`install` intentionally does not mutate `~/.codex/config.toml`; run `lossless-agent-ctx doctor` afterward to verify both `"hooks_state_hashes_present": true` (note: Codex computes opaque `trusted_hash` values internally, so `trust_verification` reports `"unverified_opaque_hash"` and you should re-confirm in `/hooks` if you move the binary) and `"tool_output_token_limit": 80000`.

## Storage, TTL & Configuration (XDG / Node-Local Only)

> **Never place SQLite archives on network filesystems (NFS/SMB).** All paths default to node-local XDG directories with `0700` / `0600` permissions. Each `XDG_*_HOME` variable is used **only when set to an absolute path**; when unset or relative, the `~/.config`, `~/.cache`, or `~/.local/state` fallback is used.

> **Upgrading from earlier versions:** the default ARC archive TTL changed from 14 to **7 days** and the default `work-mem prune --ttl-days` changed from 30 to **15 days**. Deleted archives and ledgers cannot be restored by downgrading. To keep the previous retention, set `"archive_ttl_days": 14` in `config.json` **before** installing the new binary, and pass `--ttl-days 30` explicitly in any scheduled `work-mem prune` job.

- **Config**: `$XDG_CONFIG_HOME/lossless-agent-ctx/config.json` (when `XDG_CONFIG_HOME` is an absolute path; otherwise `~/.config/lossless-agent-ctx/config.json`). Optional; when present, must be owned by the current UID, grant no permissions to group/others (e.g. `0600`), and sit in a parent directory owned by the current UID that is not writable by group/others (e.g. `0700`); repository-local configuration is strictly ignored.
- **ARC Archives**: resolved in order: (1) `archive_dir` in `config.json`, (2) absolute `LOSSLESS_AGENT_CTX_ARCHIVE_DIR`, (3) `$XDG_CACHE_HOME/lossless-agent-ctx/arc` (when `XDG_CACHE_HOME` is absolute), (4) `~/.cache/lossless-agent-ctx/arc/<session_sha256>.sqlite3`. Default TTL is **7 days**, judged by the newer mtime of the `.sqlite3` DB file and (if present) its `-wal` file—read-only `recall` lookups do **not** update mtime or extend retention. 7 days is the eligibility threshold, and file-level `unlink` sweeps (excluding the active session) are attempted **only after a subsequent `PostToolUse` archive write succeeds** (if only below-threshold outputs occur, expired archives remain untouched until the next archive write). Configurable via `archive_ttl_days` in `config.json` (set `0` to disable automatic deletion; if `config.json` already exists, merge `archive_ttl_days` while preserving existing keys):
  ```json
  {
    "schema_version": 1,
    "archive_ttl_days": 30
  }
  ```
- **Work Ledger**: stored under `<state_dir>/ledger/<project_sha256>.sqlite3`, where `<state_dir>` is resolved in order: (1) `state_dir` in `config.json`, (2) absolute `LOSSLESS_AGENT_CTX_STATE_DIR`, (3) `$XDG_STATE_HOME/lossless-agent-ctx` (when `XDG_STATE_HOME` is absolute), (4) `~/.local/state/lossless-agent-ctx`. **Not** auto-deleted and has no TTL key in `config.json`.
  - **Optional maintenance (all projects)**: before running `prune`, run `lossless-agent-ctx doctor` in the **same shell environment and same working directory** and confirm both that `config` was not rejected (permission/JSON errors fall back to env/default paths) and that `<state_dir>/ledger/` reported by `doctor` resolves to the intended directory (if `state_dir` in `config.json` is a relative path, it is resolved relative to the current working directory; absolute paths are recommended). Running the command below deletes stale ledger SQLite files (`unlink`, without interactive confirmation) across **every project** under `<state_dir>/ledger/` whose DB/WAL mtime is older than `N` days (default `--ttl-days`: **15**; `0` deletes nothing):
    ```bash
    lossless-agent-ctx work-mem prune --ttl-days 15
    ```

## Optional Long-Term Knowledge Integration

The core binary is designed to be self-contained and requires no external knowledge server. For users who later want to bridge project decisions and durable knowledge to an external store (e.g., a local Markdown directory or a dedicated knowledge-base adapter), `lossless-agent-ctx` includes an opt-in `MemoryProvider` plugin hook (disabled by default). See [docs/memory-provider.md](docs/memory-provider.md) for details.

## Security Notice

- Pre-archive secret detection (`src/core/redaction.rs`) excludes sensitive paths (`.env*`, `*.key`, `*.pem`, `id_*`, `*credentials*`, `*secret*`, `keys/`, `.ssh/`, `.aws/`) and skips archiving outputs that contain high-risk secret patterns (API tokens, private key blocks, `Authorization:` headers). **This is best-effort defense-in-depth and does not guarantee zero secret capture.**
- Expired archives are removed via file-level `unlink` (`.sqlite3-wal`, `.sqlite3-shm`, `.sqlite3`) rather than SQL `DELETE` so deleted bytes do not linger in SQLite free-lists.

## Disclaimer

- This software is provided **"AS IS"**, without warranty of any kind, express or implied, as stated in the [MIT License](LICENSE). Use it at your own risk.
- The author and contributors accept no liability for any damage, data loss, leaked secrets, service disruption, or other consequences arising from installing or using this software, including changes it makes to agent hook / configuration files.
- Benchmark figures in this README are measured on the author's own workloads and environment; your results may differ. They are not a guarantee of compression ratio, accuracy, or performance.
- This project is an independent personal work. It is not affiliated with, endorsed by, or supported by Anthropic, OpenAI, Google, Fujitsu, the authors of the referenced paper, or any other third party mentioned here. All product names and trademarks belong to their respective owners.

## Attribution & License

Copyright (c) 2026 Takashi Matsuo. Licensed under the [MIT License](LICENSE). See [NOTICE](NOTICE) for full academic and third-party attributions (Dang et al., 2026 / arXiv:2607.25066; `FujitsuResearch/OneCompression`).
