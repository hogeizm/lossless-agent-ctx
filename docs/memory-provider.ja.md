# 長期ナレッジ連携プラグイン（`MemoryProvider`・オプション）

[English](memory-provider.md) | **日本語**

`lossless-agent-ctx` は既定で 100% ローカル完結（`memory_provider.type = "none"`）として動作し、最小構成（ARC Archive ＋ ローカル Work Ledger）では**外部サービスを一切必要としません**。

将来または任意で外部の長期ナレッジ基盤（RAG サーバー、Markdown / Obsidian Vault、独自の知識ストアなど）と連携したい場合のみ、ユーザー設定ファイル（`XDG_CONFIG_HOME` が絶対パスの場合は `$XDG_CONFIG_HOME/lossless-agent-ctx/config.json`、未設定／相対パス時は `~/.config/lossless-agent-ctx/config.json`）から **`MemoryProvider`** プラグイン口を有効化できます。

## 設定方法

設定ファイルの参照優先順位：
- `XDG_CONFIG_HOME` が絶対パスで設定されている場合は `$XDG_CONFIG_HOME/lossless-agent-ctx/config.json` が優先されます。
- `XDG_CONFIG_HOME` が未設定または相対パスの場合のみ `~/.config/lossless-agent-ctx/config.json` が使用されます。

設定ディレクトリは現在 UID 所有かつグループ・その他に書き込み権限なし（例: `0700`）、`config.json` は現在 UID 所有かつグループ・その他に権限なし（例: `0600`）である必要があります（クローン時 RCE 防止のため、リポジトリローカルのコマンド設定は厳格に禁止されています）。

> **既存設定の保持に注意:** すでに `config.json` がある場合は、下の例で**ファイル全体を置き換えず**、`archive_ttl_days` などの既存キーを保持したまま `memory_provider` オブジェクトだけを追加・更新してください（たとえば `archive_ttl_days: 0` を省略すると既定の 7 日へ戻り、後続の保存成功時に古いアーカイブの自動削除が再び有効になります）。

### 方式 A: カスタムコマンドアダプター（`type: "command"`）

`recall_cmd[0]` および `promote_cmd[0]` には以下の実行前検証が適用されます：
- 先頭要素は**絶対パス**である必要があります（相対パスや `$PATH` 検索は不可）。
- 正規化（canonicalize）後の解決先は、存在する**実行可能な通常ファイル**である必要があります。
- 解決先ファイルおよび**すべての祖先ディレクトリ**が、現在の実行ユーザーまたは `root` の所有であり、かつ**グループおよびその他のユーザーに書き込み権限がないこと**（`0o022` ビットなし。`/tmp` やグループ書き込み可能なディレクトリ配下は拒否されます）。
- 検証失敗時の挙動：
  - **`recall`（`work-mem recall-external` および復帰フックの受動呼び出し）**: 実行が拒否され、fail-open により空の結果を返します（`work-mem recall-external` は終了コード `0` で空結果となります）。
  - **`work-mem promote`**: 昇格対象エントリが存在する状態で `promote_cmd` の検証に失敗した場合、標準エラーに理由を出力して終了コード `1` で終了します。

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

### 方式 B: 組み込みローカル Markdown ディレクトリ（`type: "markdown_dir"`）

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

## JSON-over-stdio プラグイン契約

- **呼び出し（`recall_cmd`）**:
  - **stdin**:
    ```json
    {"schema_version":1,"op":"recall","project":"...","query":"...","files":[],"limit":5}
    ```
  - **stdout**:
    ```json
    {"schema_version":1,"chunks":[{"source":"...","heading":"...","text":"..."}],"truncated":false}
    ```
- **昇格（`promote_cmd`）**:
  - **stdin**:
    ```json
    {"schema_version":1,"op":"promote","project":"...","idempotency_key":"...","entries":[{"kind":"decision","title":"...","body":"..."}]}
    ```
  - **stdout**:
    ```json
    {"schema_version":1,"saved_paths":["..."]}
    ```

## CLI 操作と動作タイミング

有効化した場合（`type != "none"`）、`MemoryProvider` は以下のように動作します：
- **明示 CLI コマンド**（フックが記録した台帳と同じプロジェクトキーを選ぶには、対象リポジトリ内で `--project` を省略するか `--project .` を指定してください。`--project myproj` のように名前だけを渡した場合は独立した論理プロジェクト台帳が選ばれます）：
  - `lossless-agent-ctx work-mem promote`（または `lossless-agent-ctx work-mem promote --project .`。`promote` は**常に明示コマンドのみ**で実行され、フックから自動昇格されることはありません）
  - `lossless-agent-ctx work-mem recall-external --query "<QUERY>"`（または `lossless-agent-ctx work-mem recall-external --project . --query "<QUERY>"`）
- **受動実行（復帰フック時の `recall` のみ）**:
  - コンパクション／セッション復帰フック時は、**当該プロジェクトのローカル Work Ledger から検索語を構築できた場合のみ** 外部 `recall` を呼び出します（新規プロジェクトなど Work Ledger が空で検索語を作れない場合は外部検索を実行しません）。
  - 受動呼び出しはすべて厳格な fail-open 設計であり、タイムアウトやアダプター障害でセッションを止めません。

## 隔離とセキュリティ境界

- サブプロセスは隔離プロセスグループ（`setpgid`）で実行され、上限タイムアウト超過時は `killpg` で終了します（`recall_timeout_ms`: `50..=1000` ms にクランプ、`promote_timeout_ms`: `50..=2000` ms にクランプ、`max_response_bytes`: `1024..=16384` bytes にクランプ）。
- 機密情報らしい環境変数（`*KEY*`、`*TOKEN*`、`*SECRET*`、`*PASSWORD*`、`*CREDENTIAL*`、`*AUTH*`）は `env_allowlist` に含まれていても常に除去されます。
