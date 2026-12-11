# lossless-agent-ctx

[English](README.md) | **日本語**

AI コーディングエージェント CLI（**Claude Code**、**Codex CLI**、**Antigravity CLI**）向けの、ローカル完結・ロスレスなコンテキスト圧縮フックおよびアドレス可能リコール（ARC）アーカイブです。

SQLite / FTS5 を同梱した単一のネイティブ Rust バイナリで構成され、**Python 実行環境への依存ゼロ**、**外部サービス不要**、そして **厳格なフェイルオープン（fail-open）** で動作します。

## 背景と前提

Addressable Recall Compaction（**ARC**, Dang et al., 2026）は本来、ホスト側が会話の `messages` 配列全体を所有し、過去ターンを直接書き換えられるローカルモデルや独自エージェントループ向けに設計された手法です。

一方、商用のクラウド AI エージェント CLI（**Claude Code**、**Codex CLI**、**Antigravity CLI**）は会話履歴と組み込みの自動コンパクションを閉じたループ内で管理しており、外部ツールや MCP サーバーから過去ターンを書き換えることはできません。そこで `lossless-agent-ctx` は、各 CLI の**公式ライフサイクルフック**（`PostToolUse`、`PreCompact`、`SessionStart`、`PreInvocation`）へ介入し、次の 2 つを実現します：

1. **冗長なツール出力がモデルコンテキストへ入る*前*にインターセプト**（LLM トークン消費ゼロ、ネイティブ Rust による数ミリ秒処理）：
   - ツール別の閾値以下の出力はそのまま無加工で通過させます。
   - 閾値を超える長文出力（長いテストログや grep 結果など）は、ノードローカルの SQLite アーカイブへロスレス保存（`SHA-256` 検証済み、固定幅ハンドル `§<obs_id>` 発行）したうえで、先頭・末尾のコンパクトな抜粋と正確な `recall --grep` / `--lines` コマンドへ差し替えます。
   - 過去ターンを一切書き換えないため、**Prompt Cache のプレフィックスを 100% 維持**したまま、モデルが 4 万文字クラスの生ログを読み込むのを防げます。
2. **コンパクション境界を跨いだ作業状態の保持**（Work Ledger）：
   - 追加のツール呼び出しターンを増やさずに受動更新されるローカル SQLite / FTS5 の Work Ledger と、任意のマイルストーンチェックポイント機能を提供します。
   - コア単体で 100% ローカル完結し外部サービスは不要です。将来や任意の長期ナレッジ連携向けに、オプトインのプラグイン口（`MemoryProvider`）も備えています（詳細は別紙 [docs/memory-provider.ja.md](docs/memory-provider.ja.md)）。

## 機能・レイヤー別の役割一覧

`lossless-agent-ctx` の最小ローカル構成は、短期のロスレス復元と中期の作業継続性を 2 つの独立したレイヤーへ分離しています：

| レイヤー | 役割 | 発火タイミング | 保存期間 / TTL（既定値と変更方法） | 保存先 | 外部依存 |
| --- | --- | --- | --- | --- | --- |
| **ARC Archive** | 閾値を超えたツール出力をロスレス保存（`SHA-256` 検証）し、コンテキスト内を先頭・末尾抜粋＋`§<obs_id>` ハンドル＋正確な `recall` コマンドへ差し替えます。 | 対応ツール（`Bash`、`Grep`〔`mode: "content"` のみ〕、`run_command`、オプトイン `mcp__*`）が文字数閾値を超えた際の `PostToolUse` フック（既定 `10,000` 文字、オプトインの `mcp__*` は `12,000` 文字、`Read` は `0` で無効）。 | セッション単位。既定では DB ファイルおよび（存在する場合）WAL ファイルの更新時刻のうち新しい方が **7 日**より古くなると削除対象となり（読み取り専用の `recall` 閲覧では保持期間は延びません）、後続の `PostToolUse` でアーカイブ保存に成功した後にファイル単位の `unlink` を試行します（絶対パスの `XDG_CONFIG_HOME` 設定時は `$XDG_CONFIG_HOME/lossless-agent-ctx/config.json`、未設定／相対パス時は `~/.config/lossless-agent-ctx/config.json` の `archive_ttl_days` で変更可、`0` で無効化）。 | ノードローカル `$XDG_CACHE_HOME/lossless-agent-ctx/arc/<session_sha256>.sqlite3`（既定 `~/.cache/...`、`0700`/`0600`） | なし（SQLite 同梱） |
| **Work Ledger** | 手順上の作業状態（計画ステップ、決定事項、ブロッカー、変更ファイル、根拠 `obs_id`）を記録し、コンパクションや新規セッションでも追加 LLM ターンなしで文脈を維持します。 | `PreCompact`、`SessionStart(compact)`、`PreInvocation`、`Stop` フックで受動実行（増分トランスクリプト走査＋スナップショット注入）、または `work-mem checkpoint\|search\|snapshot\|list` で明示実行。 | プロジェクト単位でセッション横断。**自動削除なし**（`config.json` の TTL 設定項目なし）。不要分は `work-mem prune [--ttl-days N]` で**全プロジェクト対象**に手動削除（既定 **15 日**、`--ttl-days 0` は削除なし）。 | ノードローカル `$XDG_STATE_HOME/lossless-agent-ctx/ledger/<project_sha256>.sqlite3`（既定 `~/.local/state/...`、`0700`/`0600`） | なし（SQLite + FTS5 同梱） |

## ベンチマーク（実ワークロード実測）

実稼働の **62 コーディングセッションから採取した 533 件の閾値超過ツール出力**（Claude Code、Codex CLI、Antigravity CLI 各セッション由来）を、単一の隔離実行環境でリリースバイナリの Claude `PostToolUse` アダプター（`hook --agent claude`、`updatedToolOutput.stdout` を計測）へ既定設定（`bash = 10,000`、`head_chars = 600`、`tail_chars = 600`、`read = 0` パススルー、`mcp__*` オプトイン）でリプレイ計測した結果です。下の表の各行は**入力ペイロードの採取元エージェント CLI** ごとに集計しています。実ホスト上ではラッパー形式がわずかに異なります（Codex CLI は `reason` に引用を返し、Antigravity CLI は `overwriteResult` の先頭にコマンドヘッダーを付与します）。なお、Codex CLI の元ペイロード採取時は、ホスト側で事前切り詰めされずに全文が `PostToolUse` へ届くよう `~/.codex/config.toml` のトップレベルに `tool_output_token_limit = 80000` を設定しています。

### 採取元ワークロード別の「元出力 → 引用」縮小率（62 セッション / 533 件）

| 採取元 Agent CLI | 採取元ツール | アーカイブ件数 | アーカイブ元出力（文字数 / バイト数） | Claude アダプター経由リプレイ引用（文字数 / バイト数） | 元出力→引用の縮小率（文字数 / バイト数） | 最大単一出力 |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **Claude Code** | `Bash` | 365 | 5,136,392 / 5.62 MiB | 604,631 / 650 KiB | **88.2%** / **88.7%** | 28,698 chars |
| **Codex CLI** | `Bash` | 123 | 1,728,333 / 1.90 MiB | 209,074 / 220 KiB | **87.9%** / **88.7%** | 30,869 chars |
| **Antigravity CLI** | `run_command` | 45 | 1,081,149 / 1.29 MiB | 69,610 / 73 KiB | **93.6%** / **94.5%** | 114,907 chars |
| **合計（62 セッション）** | — | **533** | **7,945,874 / 8.81 MiB** | **883,315 / 942 KiB** | **88.9%** / **89.6%** | **114,907 chars** |

> 上記の **88.9%**（**706 万文字**）は、アーカイブ対象となった**元ペイロード**と生成された**コンテキスト内引用**を比較した縮小率です。ARC 未導入時は各ホスト CLI 独自の既定切り詰めが働く場合がある（例：Antigravity はモデル投入前に長いコマンド出力を短縮するが、ARC は全文の `output.txt` を読み取る）ため、ホスト側短縮を含む未導入時のモデル入力に対する純削減量は本表では計測していません。**ARC が受け取りアーカイブした生バイトは 100% `recall` で復元可能**です（`PostToolUse` 呼び出し*前*にホスト CLI 側で切り詰められたバイト—例：`tool_output_token_limit` を引き上げていない Codex CLI—は復元対象外です）。長期の複数ステップ作業では、詳細確認が必要な場面でエージェントが 1 セッションあたり **8〜32 回**、`§<obs_id>` に対して自律的に `recall` を実行しました。

### 長期セッションのフェーズ別観測（実セッション記録）

下表は実セッションで観測された別フェーズの記録です（両条件で同一コマンドをリプレイした比較ではありません）。**93.4%** は導入後フェーズで ARC にアーカイブされた 25 件の `run_command` 出力における元出力→引用の縮小率であり、セッション全体の総トークン削減率ではありません：

| 観測セッション・フェーズ | 閾値超過出力（`>10,000 chars`） | 元出力ボリューム | モデルコンテキスト実投入量 | 超過出力 1 件あたり平均 | 元出力→引用の縮小率 |
| --- | ---: | ---: | ---: | ---: | ---: |
| **ARC 導入前フェーズ（長期セッション）** | 39 *(未アーカイブ)* | 399,239 chars *(ホスト側短縮済)* | 399,239 chars | 10,236 chars | — |
| **ARC 導入後フェーズ（同一セッション）** | 25 *(ARC 保存済)* | 632,783 chars *(最大 114,907)* | **41,600 chars** | **1,664 chars** | **93.4%** *(保存 25 件対象)* |
| **軽量セッション（全出力 `<=10,000`）** | 0 | — | 無加工で通過 | — | — *(パススルーのみ)* |

### フック & Recall レイテンシ（macOS Apple Silicon・リリースバイナリ）

上記の同一隔離リプレイ実行（`hook --agent claude` `PostToolUse` に続けて `recall --lines 1:50` を実行）で計測しました。全アーカイブ対象サンプル（**533/533 件**）について、`exit_code == 0`、`updatedToolOutput.stdout` が `[arc] ` で始まり有効な `--obs-id` を含むこと、その `obs_id` への `recall --lines 1:50` が終了コード `0` で元ペイロードの先頭行と一致すること、さらに SQLite 保存本文と記録 `SHA-256` ダイジェストの一致を全 **533/533 件**で検証しています：

| 処理 | 中央値 (p50) | p95 | 計測条件・検証内容 |
| --- | ---: | ---: | --- |
| **閾値以下パススルー（`<= 10,000 chars`）** | **7.0 ms** | 10.1 ms | `n=100`、通常の `Bash`（`git status`、約 450 文字）。全件 `exit_code == 0` かつ `{}` 返却を検証。閾値判定前のコマンド／パス機密検査を実行し、Work Ledger 対象イベントがなければ SQLite へアクセスせず終了（閾値以下でも失敗コマンドや検証済みテスト／コミットは Work Ledger へ記録されます） |
| **Archive + Citation（`10K–115K chars`）** | **9.4 ms** | 24.0 ms | `n=533` の実アーカイブペイロード。全 533/533 件で SQLite 保存（`SHA-256` 検証済）＋`[arc]` 引用生成＋`obs_id` 往復 `recall` を検証 |
| **ロスレス `recall --lines 1:50`（先頭行一致検証済）** | **5.2 ms** | 7.4 ms | `n=533`、全 533/533 件で `exit_code == 0` かつセッションローカル SQLite からの先頭行一致を検証 |

## なぜ `onecomp` に依存せず独立した Rust バイナリにしたのか？

本プロジェクトは ARC（arXiv:2607.25066）および `FujitsuResearch/OneCompression`（`onecomp.compaction`）に着想を得た、独立・クリーンルームの Rust 実装です：

1. **上流 `onecomp` の重い PTQ 依存関係**: 上流の `pyproject.toml` には ML / 量子化パッケージ（`transformers`、`accelerate`、`scipy`、`hqq`、`ortools` 等）が必須依存として列挙されており、圧縮コア単体の extra がありません。
2. **Python バージョン／仮想環境／セキュリティ更新の脆さを排除**: `requires-python` の衝突や venv 管理、OS ごとの SQLite / FTS5 差異を SQLite 同梱バイナリで解消します。
3. **1 桁ミリ秒のフックレイテンシ**: ネイティブバイナリ起動により、ツール呼び出しのたびに Python インタプリタを起動する必要がありません。
4. **安全策と各 CLI 固有制御の一体実装**: ツール別閾値（`Read` や全文取得系 MCP ツールの除外など）、競合に安全な 7 日ファイル `unlink` TTL、3 種類の CLI フックアダプターを 1 バイナリへ統合しています。

## 対応プラットフォーム & エージェント

- **OS**: Unix 系（macOS / Linux。POSIX の `0600`/`0700` パーミッションと `O_NOFOLLOW` を利用）。
- **対応エージェント CLI**:
  - **Claude Code（`2.1.121+`）**: `PostToolUse`（`updatedToolOutput`。`Bash` および `Grep`〔`mode: "content"` のみアーカイブ、ファイル一覧モード等は素通り〕の厳格な組み込み `outputSchema` を保持、`persistedOutputPath` は素通り、`mcp__*` はオプトイン）。
  - **Codex CLI（`0.124.0+`）**: `PostToolUse`（`^Bash$` に対する `decision: "block"`。インストーラは既存の `[hooks.state]` 信頼ハッシュを壊さないよう配列末尾のみへ追記し、`doctor` は `[hooks.state]` ハッシュの存在有無とトップレベル `tool_output_token_limit`〔推奨 `80000`〕を報告します。現在のフック信頼・承認状態は Codex の `/hooks` で確認してください）。
  - **Antigravity CLI（`1.5.27+`）**: `PostToolUse` で `.system_generated/steps/<stepIdx>/output.txt` を読み取り（厳格な `u64` / `O_NOFOLLOW` / 16 MB / UTF-8 ガード付き）、`overwriteResult` を返却。

## クイックスタート

### 対話型ワンショットインストーラ（推奨）

リポジトリルートで `./install.sh` を実行すると、リリースバイナリのビルド・アトミック配置・各エージェントのフック設定までを対話的に進められます：

```bash
./install.sh
```

`./install.sh` の処理手順：

1. **バイナリのビルドと配置**: 配置先パスを確認します（既定: `~/.local/bin/lossless-agent-ctx`）。**Enter** のみで既定パスを採用できます。カスタムパス（`~/` 展開対応）を指定する場合は、ファイル名（ベース名）が厳密に `lossless-agent-ctx` のファイルパス（例: `~/custom/bin/lossless-agent-ctx`）または既存ディレクトリを指定してください（まだ存在しないディレクトリを指定する場合は末尾に `/` が必要です。例: `~/custom/bin/`）。`[Y/n]` 確認のうえ `cargo build --release --locked` とアトミック配置を行い、配置先が `$PATH` に含まれない場合は警告を表示します。
2. **エージェント別フック設定**（`Claude Code`、`Codex CLI`、`Antigravity CLI`）：各エージェントの既定設定パス（`~/.claude/settings.json`、`~/.codex/hooks.json`、`~/.gemini/config/hooks.json`）と存在有無を表示します。
   - **Enter** で既定パスを使用、カスタムパス入力で `--target <PATH>` を指定、または `skip` / `s` でそのエージェントをスキップできます。
   - 先に `lossless-agent-ctx install --agent <AGENT> --target <PATH> --dry-run` で正確な変更プレビューを表示します。
   - ファイルを書き換える前に必ず明示的な確認（`Write changes to <PATH>? [Y/n]`）を求めます。
3. **導入後ガイドと検証**: Codex CLI フックを設定した場合は `~/.codex/config.toml` を読み取り専用で検査し、トップレベル `tool_output_token_limit` の案内を表示したうえで `lossless-agent-ctx doctor` を実行します。

非対話・スクリプト向けの便利なオプション：

```bash
# バイナリも設定ファイルも変更せず全体の導入フローをプレビュー
./install.sh --dry-run

# Claude Code と Codex CLI のみを既定パスで自動構成
./install.sh --agents claude,codex --yes

# ビルド済みバイナリを再ビルドなしで指定ディレクトリへ配置
./install.sh --binary /path/to/lossless-agent-ctx --install-path ~/.local/bin
```

### 手動インストール

手動でビルドとフック登録を行う場合（`$PATH` に依存せず常に導入済みバイナリをフックへ登録するため、`~/.local/bin/lossless-agent-ctx` を直接実行します）：

```bash
# 1. リリースバイナリをビルドして ~/.local/bin へ配置（CARGO_TARGET_DIR & build.target 対応）
cargo install --path . --locked --root ~/.local --force

# 2. フック変更を安全にプレビュー（ファイル変更なし）
~/.local/bin/lossless-agent-ctx install --agent claude --dry-run
~/.local/bin/lossless-agent-ctx install --agent codex --dry-run
~/.local/bin/lossless-agent-ctx install --agent antigravity --dry-run

# 3. フック変更を適用（--dry-run を外す）
~/.local/bin/lossless-agent-ctx install --agent claude
~/.local/bin/lossless-agent-ctx install --agent codex
~/.local/bin/lossless-agent-ctx install --agent antigravity

# 任意: カスタム設定ファイルパス（--target）に対する導入／解除
~/.local/bin/lossless-agent-ctx install --agent claude --target ~/custom/settings.json --dry-run
~/.local/bin/lossless-agent-ctx install --agent claude --target ~/custom/settings.json
~/.local/bin/lossless-agent-ctx uninstall --agent claude --target ~/custom/settings.json

# 4. 導入状態の診断
~/.local/bin/lossless-agent-ctx doctor
```

### 日常の CLI 操作（Recall & Work Ledger）

```bash
# アーカイブ一覧の確認とロスレス復元
lossless-agent-ctx status
lossless-agent-ctx recall --session-id <ID> --obs-id <OBS_ID> --grep 'FAILED' --context 3
lossless-agent-ctx recall --session-id <ID> --obs-id <OBS_ID> --lines 10:80

# ローカル Work Ledger（SQLite + FTS5 trigram）
lossless-agent-ctx work-mem checkpoint --project myproj --session-id s1 \
  --step "Verify migration" --decision "Use bundled SQLite"
lossless-agent-ctx work-mem search --project myproj --query "SQLite"
lossless-agent-ctx work-mem snapshot --project myproj
lossless-agent-ctx work-mem list --project myproj
```

### Codex CLI 導入後の追加設定

1. **追加されたフックを信頼（承認）する**: `codex` を起動して `/hooks` を開き、`lossless-agent-ctx` のエントリを承認してください（Codex は未承認フックをスキップします。`install` は既存の `[hooks.state]` ハッシュを保つよう配列末尾のみへ追記します）。
2. **`tool_output_token_limit` を引き上げる（推奨: `80000`）**: アーカイブ前に Codex 側で出力が切り詰められないよう、`~/.codex/config.toml` の**トップレベル**（最初の `[table]` 見出しより前）で `tool_output_token_limit` を設定してください。既にトップレベルに `tool_output_token_limit` キーがある場合は重複させず既存の値を更新し、キーがない場合のみ最初の `[table]` 見出しより前に追加してください（重複キーは TOML 構文エラーとなります）：

```toml
# ~/.codex/config.toml のトップレベル（最初の [section] より前）
tool_output_token_limit = 80000
```

`install` は意図的に `~/.codex/config.toml` を書き換えません。設定後に `lossless-agent-ctx doctor` を実行し、`"hooks_state_hashes_present": true`（注：Codex は不透明な `trusted_hash` を内部計算するため `trust_verification` は `"unverified_opaque_hash"` となります。バイナリを移動した場合は `/hooks` で再承認してください）および `"tool_output_token_limit": 80000` を確認してください。

## 保存先・TTL・設定（XDG / ノードローカル専用）

> **SQLite アーカイブをネットワークファイルシステム（NFS / SMB）上へ配置しないでください。** すべてのパスは既定でノードローカルの XDG ディレクトリ（`0700` / `0600`）を使用します。各 `XDG_*_HOME` 環境変数は**絶対パスが設定されている場合のみ優先**され、未設定または相対パスの場合は `~/.config` / `~/.cache` / `~/.local/state` へフォールバックします。

> **旧バージョンからの更新時の注意:** ARC アーカイブの既定 TTL は 14 日から **7 日** に、`work-mem prune --ttl-days` の既定値は 30 日から **15 日** に変わりました。削除されたアーカイブや台帳は、バイナリを戻しても復元できません。従来の保持期間を維持する場合は、新しいバイナリを導入する**前に** `config.json` に `"archive_ttl_days": 14` を設定し、定期実行している `work-mem prune` には `--ttl-days 30` を明示してください。

- **設定ファイル**: `$XDG_CONFIG_HOME/lossless-agent-ctx/config.json`（`XDG_CONFIG_HOME` が絶対パスの場合。未設定／相対パス時は `~/.config/lossless-agent-ctx/config.json`）。配置は任意で、存在時は現在 UID 所有で、ファイルはグループ・その他に権限なし（例: `0600`）、親ディレクトリは現在 UID 所有かつグループ・その他に書き込み権限なし（例: `0700`）が必須です（リポジトリローカルの設定ファイルは読み込みません）。
- **ARC アーカイブ**: 解決優先順位は (1) `config.json` の `archive_dir`、(2) 絶対パスの `LOSSLESS_AGENT_CTX_ARCHIVE_DIR`、(3) 絶対パス設定時の `$XDG_CACHE_HOME/lossless-agent-ctx/arc`、(4) `~/.cache/lossless-agent-ctx/arc`（配下に `<session_sha256>.sqlite3`）。既定 TTL は **7 日** で、判定には `.sqlite3` DB ファイルおよび（存在する場合）`-wal` ファイルの更新時刻（mtime）のうち新しい方を使用します（読み取り専用の `recall` による閲覧では更新時刻が変わらないため、保持期間は延長されません）。7 日は削除対象となる経過日数の基準であり、実際の自動削除（アクティブセッションを除くファイル単位 `unlink`）は**後続の `PostToolUse` でアーカイブ保存に成功した後にのみ試行**されます（閾値以下の短い出力だけが続く間は削除されません）。`config.json` の `archive_ttl_days` で変更できます（`0` で自動削除を無効化。既存の `config.json` がある場合は丸ごと上書きせず既存キーを保持して追記・更新してください）：
  ```json
  {
    "schema_version": 1,
    "archive_ttl_days": 30
  }
  ```
- **Work Ledger**: `<state_dir>/ledger/<project_sha256>.sqlite3` に保存されます。`<state_dir>` の解決優先順位は (1) `config.json` の `state_dir`、(2) 絶対パスの `LOSSLESS_AGENT_CTX_STATE_DIR`、(3) 絶対パス設定時の `$XDG_STATE_HOME/lossless-agent-ctx`、(4) `~/.local/state/lossless-agent-ctx` です。**自動削除されず、`config.json` に TTL 設定項目はありません**。
  - **任意のメンテナンス手順（全プロジェクト対象）**: 実行前に `prune` と**同じシェル環境・同じ作業ディレクトリ**で `lossless-agent-ctx doctor` を実行し、`config` が拒否されていないこと（権限不備や JSON 誤りがあると環境変数または既定パスへフォールバックします）と、`doctor` が出力する `state_dir` 配下の `ledger/` が意図した削除先であることを確認してください（`config.json` の `state_dir` が相対パスの場合、実行時の作業ディレクトリ基準で解決されます。絶対パス指定を推奨します）。以下のコマンドは `<state_dir>/ledger/` 配下の**全プロジェクト**について、DB / WAL の更新時刻が `N` 日より古い台帳を確認なしでファイル単位（`unlink`）削除します（`--ttl-days` の既定値は **15 日**、`0` は削除なし）：
    ```bash
    lossless-agent-ctx work-mem prune --ttl-days 15
    ```

## 長期ナレッジ連携（オプション構想）

本バイナリは外部ナレッジサーバーなしで単体完結するよう設計されています。将来または任意でプロジェクトの決定事項や長期知見を外部ストア（ローカル Markdown フォルダや別途連携するナレッジ基盤アダプター等）へ接続したい場合向けに、既定無効のオプトイン拡張口（`MemoryProvider`）を備えています。詳細は別紙 [docs/memory-provider.ja.md](docs/memory-provider.ja.md) を参照してください。

## セキュリティに関する注意

- アーカイブ前機密検出（`src/core/redaction.rs`）は、機密パス（`.env*`、`*.key`、`*.pem`、`id_*`、`*credentials*`、`*secret*`、`keys/`、`.ssh/`、`.aws/`）を除外し、高リスクな秘密情報パターン（API トークン、秘密鍵ブロック、`Authorization:` ヘッダー）を含む出力のアーカイブをスキップします。**これはベストエフォートの多層防御であり、機密情報の取り込みゼロを保証するものではありません。**
- 期限切れアーカイブは SQL `DELETE` ではなくファイル単位の `unlink`（`.sqlite3-wal`、`.sqlite3-shm`、`.sqlite3`）で削除し、SQLite のフリーリストに削除済みバイトが残留しないようにしています。

## 免責事項

- 本ソフトウェアは [MIT License](LICENSE) に定めるとおり **「現状のまま（AS IS）」** 提供され、明示・黙示を問わず一切の保証はありません。ご利用は自己責任でお願いします。
- 本ソフトウェアの導入・利用（エージェントのフック／設定ファイルへの変更を含む）により生じたいかなる損害、データ消失、機密情報の漏えい、サービス障害その他の結果についても、作者および貢献者は一切の責任を負いません。
- 本 README のベンチマーク値は作者自身のワークロード・環境での実測値であり、利用環境によって結果は異なります。圧縮率・精度・性能を保証するものではありません。
- 本プロジェクトは個人による独立した成果物であり、Anthropic、OpenAI、Google、富士通、参照論文の著者その他本書で言及する第三者とは一切関係がなく、承認・支援を受けたものではありません。製品名・商標はそれぞれの権利者に帰属します。

## 帰属表記・ライセンス

Copyright (c) 2026 Takashi Matsuo. [MIT License](LICENSE) の下で公開されています。学術論文およびサードパーティの完全な帰属表記は [NOTICE](NOTICE) を参照してください（Dang et al., 2026 / arXiv:2607.25066、`FujitsuResearch/OneCompression`）。
