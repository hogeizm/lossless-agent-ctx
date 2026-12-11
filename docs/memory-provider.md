# Optional Long-Term Memory Plugin (`MemoryProvider`)

**English** | [日本語](memory-provider.ja.md)

`lossless-agent-ctx` runs 100% locally out of the box (`memory_provider.type = "none"` by default) and requires **no external services** for its minimal setup (ARC Archive + local Work Ledger).

When you want to connect an external long-term knowledge base (for example, a RAG server, a Markdown/Obsidian vault, or a custom knowledge store), you can optionally enable the **`MemoryProvider`** plugin interface via your user config file (`$XDG_CONFIG_HOME/lossless-agent-ctx/config.json` when `XDG_CONFIG_HOME` is an absolute path; otherwise `~/.config/lossless-agent-ctx/config.json`).

## Configuration

Config path resolution:
- Uses `$XDG_CONFIG_HOME/lossless-agent-ctx/config.json` whenever `XDG_CONFIG_HOME` is set to an absolute path.
- Falls back to `~/.config/lossless-agent-ctx/config.json` only when `XDG_CONFIG_HOME` is unset or relative.

The config directory must be owned by the current UID and not writable by group/others (e.g. `0700`), and `config.json` must be owned by the current UID with no group/other permissions (e.g. `0600`) (repository-local command configuration is strictly forbidden to prevent clone-time RCE).

> **Preserve existing settings when editing `config.json`:** If `config.json` already exists, **do not overwrite the whole file** with the snippets below—add or update only the `memory_provider` object while keeping existing keys such as `archive_ttl_days` (omitting `archive_ttl_days` falls back to the 7-day default and re-enables automatic archive deletion).

### Option A: Custom Command Adapter (`type: "command"`)

Executable trust requirements for `recall_cmd[0]` and `promote_cmd[0]`:
- Must be an **absolute path** (no relative paths or `$PATH` lookup).
- Its canonical target must be an existing **executable regular file**.
- Both the resolved file and **every ancestor directory** along its canonical path must be owned by the current user or `root` and **not writable by group or others** (no `0o022` write bits; shared directories like `/tmp` or group-writable paths are rejected).
- Behavior on validation failure:
  - **`recall` (`work-mem recall-external` and passive recovery hooks)**: execution is blocked and fails open with an empty result (`work-mem recall-external` exits `0` with empty chunks).
  - **`work-mem promote`**: when promotable entries exist and `promote_cmd` fails validation, the command prints the reason to `stderr` and exits with code `1`.

```json
{
  "schema_version": 1,
  "memory_provider": {
    "type": "command",
    "recall_cmd": ["/usr/local/bin/my-memory-adapter", "recall"],
    "promote_cmd": ["/usr/local/bin/my-memory-adapter", "promote"],
    "recall_timeout_ms": 1000,
    "promote_timeout_ms": 2000,
    "max_response_bytes": 16384,
    "recall_limit": 5,
    "env_allowlist": [],
    "extra_path_dirs": []
  }
}
```

### Option B: Built-In Local Markdown Directory (`type: "markdown_dir"`)

```json
{
  "schema_version": 1,
  "memory_provider": {
    "type": "markdown_dir",
    "markdown_dir": "/path/to/your/notes",
    "recall_limit": 5
  }
}
```

## JSON-over-stdio Plugin Contract

- **Recall (`recall_cmd`)**:
  - **stdin**:
    ```json
    {"schema_version":1,"op":"recall","project":"...","query":"...","files":[],"limit":5}
    ```
  - **stdout**:
    ```json
    {"schema_version":1,"chunks":[{"source":"...","heading":"...","text":"..."}],"truncated":false}
    ```
- **Promote (`promote_cmd`)**:
  - **stdin**:
    ```json
    {"schema_version":1,"op":"promote","project":"...","idempotency_key":"...","entries":[{"kind":"decision","title":"...","body":"..."}]}
    ```
  - **stdout**:
    ```json
    {"schema_version":1,"saved_paths":["..."]}
    ```

## CLI Usage & Lifecycle

When configured (`type != "none"`), `MemoryProvider` is invoked as follows:
- **Explicit CLI commands** (run inside the target repository with `--project` omitted or `--project .` to match the project key derived by hooks; passing a plain name like `--project myproj` targets a separate logical project ledger instead):
  - `lossless-agent-ctx work-mem promote` (or `lossless-agent-ctx work-mem promote --project .`; `promote` is **only** invoked explicitly—hooks never auto-promote).
  - `lossless-agent-ctx work-mem recall-external --query "<QUERY>"` (or `lossless-agent-ctx work-mem recall-external --project . --query "<QUERY>"`).
- **Passive recovery hooks (`recall` only)**:
  - During compaction / session recovery hooks, `lossless-agent-ctx` calls external `recall` **only when a non-empty search query can be constructed from the project's local Work Ledger** (for example, open steps or decisions). On brand-new projects with no Work Ledger entries yet, external `recall` is skipped.
  - All passive hook calls are strictly fail-open (timeouts or adapter errors never break the agent session).

## Isolation & Security Bounds

- Subprocesses run in isolated process groups (`setpgid`) and are terminated via `killpg` if they exceed bounded timeouts (`recall_timeout_ms`: clamped to `50..=1000` ms, `promote_timeout_ms`: clamped to `50..=2000` ms; `max_response_bytes`: clamped to `1024..=16384` bytes).
- Secret-looking environment variables (`*KEY*`, `*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*CREDENTIAL*`, `*AUTH*`) are always stripped even if listed in `env_allowlist`.
