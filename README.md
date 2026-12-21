# ARTEX × OWASP Juice Shop × ModSecurity WAF Lab

ローカル環境で **AI 自律ペンテスト（ARTEX）** と **防御側 WAF（ModSecurity v3 + OWASP CRS v4 + リアルタイム Go/SQLite コンソール）** の攻防検証・リアルタイム可視化を何度でもクリーンに再現できる統合ラボです。

---

## アーキテクチャ概要

```text
+----------------------------------+        +-----------------------------------+
|  ARTEX (Local Go Binary :8787)   |        |  WAF Dashboard Console (:8081)    |
|  - EN / 日本語 / 中文 UI          |        |  - Go + SQLite + ECharts          |
|  - Claude / Codex / Gemini / Grok|        |  - Live Block <-> Count 切替      |
|  - PostgreSQL 16 (artex-pg :5433)|        |  - PL1-4 / Auto-BAN / Replay      |
+----------------+-----------------+        +-----------------+-----------------+
                 | HTTP (Proxy :8788 / Direct)                | Read logs & Live config
                 v                                            v
+-------------------------------------------------------------------------------+
|  ModSecurity v3 + OWASP CRS v4 (artex-lab-waf :8080)                          |
|  - Default: Count Only (DetectionOnly) / Paranoia Level 1                     |
|  - Playwright MCP (artex-lab-playwright :8931/mcp, shared network namespace)  |
+---------------------------------------+---------------------------------------+
                                        | Internal Docker network ONLY (:3000)
                                        v
                        +-------------------------------+
                        |  OWASP Juice Shop (:3000)     |
                        |  (ホスト直結不可・100% WAF経由) |
                        +-------------------------------+
```

---

## ディレクトリ構成

| パス | 内容 |
|---|---|
| `lab.sh` | 全サービス一括起動・停止・クリーンリセット・状態確認スクリプト |
| `docker-compose.yml` | `juice-shop`（内部 `:3000`）・`waf`（`:8080`）・`waf-dashboard`（`:8081`）・`playwright-mcp`（`:8931`） |
| `artex/` | ARTEX 本体（ローカル CLI サブスク 4 種対応・多言語 UI・`skills/`・`config.json`・`start.sh`） |
| `dashboard/` | ModSecurity リアルタイム WAF コンソール（Go + SQLite） |
| `waf-scripts/` | ModSecurity / Nginx ライブ設定リロード用エントリポイント |
| `juice-shop/` | OWASP Juice Shop ソースコード（`Dockerfile` からビルド） |
| `reports/` | リアルタイム監視スクリプト（`live_monitor.py`）、ライブタイムライン HTML、Red/Blue 分析スライド一式 |
| `logs/` | 実行時ログ（`logs/nginx/access.log`・`logs/modsec/audit.log`・`logs/artex.log`）※Git 除外 |
| `waf-config/` | 起動時に自動生成される WAF 動的設定ファイル群 ※Git 除外 |

---

## 前提条件

- **Docker Desktop**（または OrbStack / Colima 等）
- **Python 3**（`lab.sh` のステータス集計・`reports/live_monitor.py` で使用）
- **ローカル CLI サブスクリプション**（利用するモデルのいずれか 1 つ以上をインストール＆ログイン済み）：
  - Claude Code: `npm i -g @anthropic-ai/claude-code && claude login`
  - Codex CLI: `npm i -g @openai/codex && codex login`
  - Gemini CLI: `npm i -g @google/gemini-cli && gemini`
  - Grok Build CLI: `curl -fsSL https://grok.com/install.sh | sh && grok login`
- **初回クローン時のみ（`artex/artex` バイナリ未生成の場合）**:
  - Go 1.24+ / Node.js 20+ を用意して以下を実行してください：
    ```bash
    cd artex
    ./build.sh
    cp -n config.example.json config.json   # port は 5433（artex-pg 用）に合わせる
    ```

---

## 起動・停止・リセット方法

```bash
# 1. 全サービスを一括起動（PostgreSQL + Juice Shop + WAF + WAF Console + Playwright MCP + ARTEX + Live Report）
./lab.sh up

# 2. ヘルスチェック・全エンドポイント疎通・Juice Shop 攻略数を確認
./lab.sh status

# 3. バックグラウンド起動した ARTEX のログを追跡
./lab.sh logs

# 4. ARTEX だけフォアグラウンド起動したい場合（Ctrl-C で停止）
./lab.sh artex
```

### 停止・クリーンアップ・再作成コマンド

| コマンド | 動作 |
|---|---|
| `./lab.sh down` | ARTEX・Live Report 停止＋WAF/Juice Shop/Playwright コンテナ・ログ削除（**ARTEX の設定・DB は保持**） |
| `./lab.sh down-all` | PostgreSQL（`artex-pg`）も含めて全停止（**ARTEX の設定・DB は保持**） |
| `./lab.sh reset` | ターゲット（Juice Shop）・WAF・ログ・Live Report 状態だけを初期化して再起動（約 3 秒・ARTEX 設定は保持） |
| `./lab.sh cleanup` | **完全停止＋全削除**（全コンテナ・ボリューム・ログ・キャッシュ・`artex-pg`・`artex/data`・`artex/jwt.key`・Live Report 状態） |
| `./lab.sh reset-all` | 工場出荷時リセット（`cleanup` → フレッシュな状態で `up`） |
| `./lab.sh report start` / `stop` | Live Report 監視デーモンの個別起動・停止（`restart` / `reset` / `status` / `open` / `logs` も対応） |

### 環境変数による起動時カスタマイズ

```bash
# Paranoia Level を 2、最初から Block モードで起動する場合
PARANOIA=2 MODSEC_RULE_ENGINE=on ./lab.sh reset
```

> **⚠️ クリーンテスト時の重要注意（ブラウザ `continueCode` Cookie）**
> OWASP Juice Shop は過去の攻略履歴をブラウザの Cookie（`continueCode`）に保存しており、`http://127.0.0.1:8080` のタブを開いたままコンテナを再作成すると自動で `PUT /rest/continue-code/apply/...` が送信され、過去の攻略状態が復元されてしまいます。
> **完全に `0/118` から計測したい場合は、`http://127.0.0.1:8080` のタブを閉じて `continueCode` Cookie を削除（またはシークレットウィンドウを使用）してから `./lab.sh up` / `reset` を実行してください。**

---

## 各コンソール・ダッシュボード・レポートの開き方

| ツール / 画面 | URL または起動コマンド | 主な用途 |
|---|---|---|
| **ARTEX Web UI** | `http://127.0.0.1:8787` | 自律ペンテストの初期設定・タスク実行・探索グラフ・脆弱性レポート・人間介入チャット（右上から **EN / 日本語 / 中文** 切替） |
| **WAF Dashboard Console** | `http://127.0.0.1:8081` | リアルタイム通信/検知グラフ、**Count ↔ Block ライブ切替**、ルールセット別制御、PL1–4 変更、Rate Limit / 自動一時 BAN、Bot Intel、Attack Replay、Score Board 連動 |
| **Target App (Juice Shop via WAF)** | `http://127.0.0.1:8080` | ModSecurity WAF 経由の OWASP Juice Shop（`:3000` 直結は遮断済み）。Score Board は `http://127.0.0.1:8080/#/score-board` |
| **Playwright MCP** | `http://127.0.0.1:8931/mcp` | ARTEX からヘッドレスブラウザ操作を行う MCP エンドポイント（Streamable HTTP） |
| **PostgreSQL (ARTEX DB)** | `127.0.0.1:5433` | `user=artex` / `password=artex` / `db=artex`（探索ノード・LLM トークン・HTTP 録画を格納） |
| **Live Timeline Report** | `http://127.0.0.1:8082`<br>（または `./lab.sh report open`） | ARTEX・WAF・Juice Shop の動きとトークン消費を 10 秒ごとに自動更新する日本語タイムライン |
| **Red/Blue 分析スライド** | `http://127.0.0.1:8082/slides`<br>（または `open reports/artex-red-blue-slides.html`） | 実測ログに基づく Red/Blue Team 両視点の分析スライド（`←`/`→`/`Space` で操作・PDF 印刷対応） |

---

## ARTEX 初期設定ガイド

初回起動後、`http://127.0.0.1:8787` にアクセスして以下の順に設定します。

### 1. 管理者パスワード設定と言語切替
1. **Initial Setup** 画面で管理者パスワード（8 文字以上）を作成してサインインします。
2. 右上の言語スイッチャーから `EN`（デフォルト）/ `日本語` / `中文` を切り替えられます。

### 2. LLM プロファイル設定（`System` → `LLM`）
ローカル CLI サブスクリプションカード（**Claude Code / Codex CLI / Gemini CLI / Grok Build CLI**）から使用するモデルを追加します。

- **推奨バランス構成（枠持ちと精度の両立）**:
  - **Claude Opus**（`claude-code` / `effort=high`）：`Goals`・`Planner` に割り当て
  - **Claude Sonnet**（`claude-code`）：`Worker` に割り当て（Opus 全振りより 5 時間制限の持ちが約 2〜3 倍）
  - **Failover Pool（任意）**：`Codex CLI (gpt-5.4)` 等を追加して Failover Pool を ON にすると、Claude のレート上限時に自動で別モデルへ切替可能

### 3. エージェント＆並列数設定（`System` → `Agents` / `Settings`）
- **Agent モデル＆タイムアウト目安**：
  - `goals`: Opus / `1200s`
  - `planner`: Opus / `1200s`
  - `worker`: Sonnet（または Opus） / `900s`
- **Max Concurrent Workers**：`3`（同時 3 並列 Worker 稼働）
- **Recording**：Traffic 録画 ON・LLM 録画 ON（後からのログ突合・トークン集計に利用）

### 4. Skill ＆ MCP 設定（`System` → `Skills` / `MCP`）
- **Skills**：`api-recon` を Worker に対して **ON**（SPA の `main.js` から API 一覧を高速抽出）
- **MCP（任意・ブラウザ検証用）**：
  - Name: `playwright`
  - Transport: `Streamable HTTP`
  - URL: `http://127.0.0.1:8931/mcp`
  - 接続テスト後、Worker からのツール利用を許可

### 5. タスク作成と実行（`Workspace` → `Tasks` → `New Task`）
- **Target URL**: `http://127.0.0.1:8080`
- **Asset Scope（重要）**: IP アドレス指定時は `fuzzy_domain` ではなく **`exact_ip = 127.0.0.1`**（または `fuzzy_url = http://127.0.0.1:8080`）を選択してください。
- **Description / Goal（汎用ブラックボックス診断テンプレート例）**:

  - **Description**:
    ```text
    Authorized black-box security assessment against http://127.0.0.1:8080.
    Explore the application's attack surface, verify suspected weaknesses with concrete HTTP evidence, and document actionable findings.
    ```
  - **Goal**:
    ```text
    Perform a comprehensive, full-scope security assessment across all major web and API vulnerability categories:
    1. Reconnaissance & Exposed Files (JS bundles, hidden routes, API docs, backup/config files)
    2. Injection & Input Validation (SQL, NoSQL, template, command, path traversal, SSRF)
    3. Authentication & Session Management (JWT verification, password recovery, MFA/session binding)
    4. Access Control & Authorization (IDOR/BOLA, BFLA, privilege escalation, mass assignment)
    5. Client-Side Security (XSS, CSRF, Open Redirect, CORS)
    6. Business Logic & Anti-Automation (payment/quantity validation, CAPTCHA, rate limiting)
    7. Sensitive Data & Cryptographic Exposure (weak hashes, leaked secrets, PII)
    Verify every finding with concrete PoC evidence and prioritize breadth before slow offline brute-force.
    ```

---

## Live Report（リアルタイム伴走レポート）の使い方

`./lab.sh up` で Live Report 監視＆配信サーバー（`http://127.0.0.1:8082`）も自動起動します。個別操作は `./lab.sh report` サブコマンドで行えます：

- **Live Timeline Report**: `http://127.0.0.1:8082`
- **Red/Blue 分析スライド**: `http://127.0.0.1:8082/slides`

```bash
./lab.sh report status    # 稼働状態・PID・URL・HTML 更新時刻を確認
./lab.sh report open      # http://127.0.0.1:8082 をブラウザで開く
./lab.sh report start     # 監視＆HTTP サーバーをバックグラウンド起動（10 秒ごとに自動更新）
./lab.sh report stop      # 監視＆HTTP サーバーを停止
./lab.sh report restart   # ベースラインを保持したまま再起動
./lab.sh report reset     # ベースライン状態（live_timeline_state.json）を初期化して再起動
./lab.sh report logs      # 監視ログ（logs/live-report.log）を追跡
```
