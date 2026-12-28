# tsgateway API 仕様

すべての API リクエストには `Authorization: Bearer <token>` が必要です。
- **マスタートークン**（`%LOCALAPPDATA%\tsgateway\token`）は `/manage`（承認ルートを除く）および `/system` を操作できます（`/shell` と承認専用ルート `approve:*` には使用不可）。
- **スコープ付きトークン**（管理画面から発行、SHA-256 ハッシュ保存）を使うと、`provision`・`restart`・`shell`・`approve:manage`・`approve:shell`（および `*`）の単位で権限を限定でき、権限外ルートは `403 forbidden` になります。
- HTTP/1.1 の `Transfer-Encoding: chunked` リクエストに対応します。

---

## 1. Muse からの管理ゲート API (`/manage/...`)

**起動時は既定で OFF** です。ローカル管理 UI で `auto_enable_manage` を有効にした場合、リモート再起動を含む起動時に設定検証を通過すると自動で ON になります。Windows のトレイ／ローカル管理画面、または **iPhone 承認フロー（Muse 非経由）** で ON にしたあと、明示的な停止（iPhone `POST /manage/disable`・PC OFF・Panic OFF・Gateway 再起動）まで利用できます（稼働時間窓 TTL はありません）。OFF の間は管理操作ルートが `503 remote_config_disabled` を返します。

`*` は申請・申請状態照会と、ゲート ON 中の通常管理（`/manage/schema`・`/manage/status`）に使えます。`*` 単独では承認・緊急停止・`/manage/restart`・`/manage/system/info` は許可されません。

### 1-1. 承認フロー＆緊急停止ルート（OFF の間も到達可・厳格スコープ分離）

| 操作 | ルート | 必要スコープ | 内容 |
| --- | --- | --- | --- |
| 有効化リクエスト作成 | `POST /manage/request` | `master`・`provision`・`*` のいずれか（`approve:*` 不可） | `{"reason":"...","requester":"muse"}` で保留リクエスト作成（`201`、保留失効既定 15 分、レート制限あり）。既 ON 時は `already_enabled`、既保留時は `already_pending` を返却 |
| リクエスト状態照会 | `GET /manage/request/{id}` | `master`・`provision`・`*` のいずれか | `pending` / `approved` / `rejected` / `expired` / `canceled` を返却 |
| 保留リクエスト一覧取得 | `GET /manage/requests` | **`approve:manage` 専用**（`master`/`*` 不可） | iPhone ショートカット向け。保留中リクエストと現在の ON/OFF 状態を返却 |
| 保留リクエスト承認 | `POST /manage/enable` | **`approve:manage` 専用**（`master`/`*` 不可） | `{"request_id":"..."}` で保留を 1 回限り消費し `/manage` を ON 化（保留なし `404`・消費済 `409`・失効済 `410`） |
| 保留リクエスト却下 | `POST /manage/reject` | **`approve:manage` 専用**（`master`/`*` 不可） | `{"request_id":"...","reason":"..."}` で明示却下 |
| 緊急停止（第 1 層） | `POST /manage/disable` | **`approve:manage` 専用**（`master`/`*` 不可） | 空ボディまたは `{}` で即時 `/manage` OFF ＋ 保留リクエスト破棄 |

> **`approve:manage` トークンの分離制約**: `approve:manage` は単一スコープでのみ発行でき、マスタートークン・`*`・`provision` は承認ルートへ到達できません（`403 forbidden`）。逆に `approve:manage` トークンは通常サービスや下記プロビジョニング操作へ到達できません。さらに `config/gateway.json` の `security.approver_tailscale_users` で承認元の `Tailscale-User-Login` を限定できます。詳細は [docs/iphone-approval.md](iphone-approval.md) を参照してください。

### 1-2. 管理操作ルート（`/manage` が ON の間のみ・`master`・`provision`・`*` のいずれか）

| 操作 | ルート | 内容 |
| --- | --- | --- |
| プロセス情報確認（OFF 時も到達可） | `GET /manage/system/info` | `master` または明示的 `provision`（`*` 不可）。`GET /system/info` と同一形式の `version`/`pid`/`started_at` を返却（再起動直後の `/manage` OFF 状態でも版数・PID 切替を確認可能） |
| スキーマ案内 | `GET /manage/schema` | 承認フロー・統合承認・`/manage/restart` の形式案内を取得 |
| 全体状態確認 | `GET /manage/status` | ゲートウェイ状態・予約ポートを取得（`/shell` の内部設定・状態は非公開） |
| 自己再起動要求（ゲート必須） | `POST /manage/restart` | `master` または明示的 `provision`（`*` 不可）。`/manage` が ON の間のみ `POST /system/restart` と同一のスキーマ・ビジーガード・自己再起動シーケンスを実行（OFF 中は `503 remote_config_disabled`） |

> **ローカル限定の操作（`/manage` からは変更不可）**: トークンの閲覧・再生成・スコープ発行、`gateway.json`、`shell.json`・`/shell` 資格情報・`/shell` 有効化、Windows 自動起動。

---

## 2. ローカル PC シェル権限 API (`/shell/...`)

**既定は無効（明示オプトイン）** です。通常起動時は、ローカル管理 UI で `auto_enable_shell` を有効にし、専用ユーザー・資格情報・作業ディレクトリ登録の検証を通過した場合に限り自動で ON になります。**リモート再起動時は必ず OFF** です。`/manage` とは認証・ゲート・承認摩擦・ログ粒度を完全に分離しています。詳細は [docs/iphone-approval.md](iphone-approval.md) を参照してください。

- **専用トークン完全分離**:
  - 実行・申請側は **`shell` 専用スコープ** のみ許可（`master`・`*`・`provision`・`approve:*` はすべて `403 forbidden`）。
  - 承認・緊急停止側は **`approve:shell` 専用スコープ** のみ許可（単一スコープ専用、`master`・`*`・`approve:manage`・`shell` はすべて `403 forbidden`）。
- **実行隔離と強制記録**:
  - 専用の標準 Windows ユーザー（Administrators 非所属・Gateway 実行ユーザーとは別 SID）のみで PowerShell を起動。
  - 全コマンド・標準出力・標準エラーを 2 段階同期（`fsync`）で `%LOCALAPPDATA%\tsgateway\shell-transcripts\` へ全文記録（記録失敗時はコマンドを実行しない Fail-Closed）。
  - **承認の範囲はゲート全体**です。明示停止まで、有効な `shell` トークンの全保持者が実行できます。申請者、理由、予定操作による制限も稼働時間窓（TTL）もありません。
  - **4 層緊急停止**のうち、iPhone の `POST /shell/disable` と Panic OFF はゲートを閉じ、ジョブと転送の停止を要求します。Tailscale 切断は通信を、専用アカウント無効化は新規ログオンを遮断します。いずれも既存ジョブの終了は別途確認してください。

### 2-1. 承認＆第 1 層緊急停止ルート（OFF 時も到達可）

| 操作 | ルート | 必要スコープ | 内容 |
| --- | --- | --- | --- |
| 有効化リクエスト作成 | `POST /shell/request` | **`shell` 専用** | `{"reason":"...","planned_summary":"...","requester":"muse"}` で保留作成（`201`、保留失効既定 15 分） |
| リクエスト状態照会 | `GET /shell/request/{id}` | **`shell` 専用** | `pending` / `approved` / `rejected` / `expired` / `canceled` を返却 |
| 保留リクエスト一覧取得 | `GET /shell/requests` | **`approve:shell` 専用** | iPhone `/shell` 用ショートカット向け。保留内容・ON/OFF・実行中/常駐プロセス数・停止未確認件数（`unconfirmed_stop_count` / `remaining_job_ids`）を返却 |
| 保留リクエスト承認 | `POST /shell/enable` | **`approve:shell` 専用** | `{"request_id":"..."}` のみで承認・ON 化（確認コードなし・稼働時間窓なし。前回停止の終了未確認プロセスが残っている復旧中は `409 shell_recovery_in_progress` で拒否） |
| 保留リクエスト却下 | `POST /shell/reject` | **`approve:shell` 専用** | `{"request_id":"...","reason":"..."}` で却下 |
| 緊急停止（第 1 層） | `POST /shell/disable` | **`approve:shell` 専用** | 即時 `/shell` OFF（進行中の起動予約も含め遮断）＋ 保留破棄 ＋ 全 Job Object の強制終了と転送キャンセルを要求。ゲート閉鎖成功時は常に **HTTP 200**（`enabled: false`, `gate_closed: true`）を返し、一部終了未確認がある場合は `all_terminated: false`, `remaining_exec_count`, `remaining_bg_count`, `remaining_job_ids`, `remaining_transfers`, `errors` を確認。ジョブの終了は自動再試行し、残る転送は `/shell/status` の `active_transfers` で確認 |

### 2-2. コマンド実行＆常駐プロセス管理ルート（原則 ON 中・`shell` 専用）

**結果の閲覧権限**は作成者ごとに分離されません。有効な `shell` トークンとジョブ ID があれば、OFF 後も他のトークンで実行したジョブの記録と出力を取得できます。閲覧を止めるには、ゲート停止とは別にローカル管理画面で該当するトークンを失効させてください。

| 操作 | ルート | 内容 |
| --- | --- | --- |
| 状態確認 | `GET /shell/status` | 実行アカウント・作業ディレクトリ・承認元・稼働中プロセス一覧（終了済みは除外）・停止未確認件数（`unconfirmed_stop_count` / `remaining_job_ids` / `termination_retrying`）。ゲート OFF 中も `shell` トークンで照会可 |
| PowerShell 実行 / エンジン起動 | `POST /shell/exec`（任意 `Idempotency-Key`） | `{"script":"...","working_dir":"相対パス","timeout_seconds":60,"async":false,"background":false,"label":"..."}` を実行。`background: true` は検証用エンジン等を Job Object 配下で常駐起動（`202`） |
| ジョブ一覧取得 | `GET /shell/jobs`（任意 `?running=true`） | 直近の同期／非同期／常駐ジョブ一覧と稼働件数（`active_exec_count` / `background_count`）を取得 |
| 実行結果取得 | `GET /shell/jobs/{id}`（任意 `?omit_output=true`） | 同期／非同期／常駐ジョブの終了コード・`stdout` / `stderr`・累計バイト数（`stdout_bytes` / `stderr_bytes`）・transcript ファイル名を取得（OFF 後も照会可）。`omit_output=true`（`1` / `yes` 可）指定時は `stdout` / `stderr` 本文を空にして軽量ポーリングでき、`stdout_bytes` / `stderr_bytes` は保持 |
| ジョブ出力の増分取得 | `GET /shell/jobs/{id}/output` | 永続化済み transcript から `stdout` / `stderr` を `offset` / `length` 指定で増分取得（実行中リアルタイム取得に対応。**`/shell` OFF 後・Gateway 再起動後も `shell` トークンで照会可**） |
| 実行中ジョブ停止 | `POST /shell/jobs/{id}/stop`, `DELETE /shell/jobs/{id}`, `POST /shell/jobs/{id}/kill` | 指定ジョブを Job Object 配下の子プロセスツリーごと強制終了し、終了確認完了後に最終状態（`terminated`, `already_stopped`, `status`, `exit_code`, `background_count` 等）を返却。任意ボディ `{"timeout_seconds":10}`（1〜30 秒）対応。未存在 UUID は `404 job_not_found`、停止済み再呼出は冪等に `200`（`already_stopped: true`） |
| 常駐プロセス一覧 / 詳細 / 停止 | `GET /shell/processes`（任意 `?running=true`）, `GET /shell/processes/{id}`, `POST /shell/processes/{id}/stop`, `DELETE /shell/processes/{id}`, `POST /shell/processes/{id}/kill` | `/shell` 経由で起動した検証用エンジン等の確認・終了確認付き個別停止（未存在 UUID は `404 process_not_found`） |
| 常駐プロセス出力の増分取得 | `GET /shell/processes/{id}/output` | 常駐プロセス（`background: true`）向け増分出力エイリアス（クエリ・応答形式は `GET /shell/jobs/{id}/output` と同一。常駐以外・未存在 UUID は `404 process_not_found`）。他の `/shell/processes/*` ルートと同様、**`/shell` が ON の間のみ**到達可（OFF 後の事後確認には `GET /shell/jobs/{id}/output` を使用） |

`Idempotency-Key` は小文字 UUID です。Gateway が返すジョブ ID を状態照会・停止に使用してください。
受付済みのキーは Gateway の稼働中、認証済みのトークン ID・Tailnet ユーザー・リクエスト内容に結び付きます。
同じ送信は登録済みジョブの現在の状態を返します。登録中は `409 idempotency_in_progress`、呼び出し元または内容が異なる場合は `409 idempotency_conflict`、ジョブ結果が履歴から削除された場合は `410 idempotency_result_expired` です。

省略または空の `working_dir` は登録済みのルートを選びます。指定する場合はルート配下の既存ディレクトリへの相対パスを使います。無効な相対パスや拒否されたサブディレクトリは `400 invalid_working_dir`、ルートの登録や同一性を確認できない場合や共有競合は `503 shell_workdir_unavailable` を返します。受理済みの非同期前景ジョブは `status: "failed"` と対応する `error` を記録し、PID と終了コードは付きません。拒否は `shell_workdir_rejected` として監査されます。承認後にルート検証に失敗した場合、`GET /shell/status` の `workdir_unavailable` が true になり、新規実行を拒否します。緊急停止は引き続き実行できます。登録方法と ACL ポリシーの詳細は [ローカルシェルのセットアップ](iphone-approval.md#6-2-ローカル管理画面での登録と検証step-14)を参照してください。

PowerShell の起動には、保持中の作業ディレクトリハンドルから取得した DOS 形式の絶対パス（例 `D:\work`）を使います。ドライブが登録済みのボリューム GUID に対応し、正規化された各パス要素と専用ユーザーで確認したディレクトリ ID が一致する場合に限り起動します。DOS パスを取得・検証できない場合は `503 shell_workdir_unavailable` になります。

前景実行（同期・非同期）は PowerShell が終了した時点で残存する子プロセスを終了します。出力の回収には最大 1 秒の猶予があり、回収し切れなかった場合は実行結果と transcript に `output_incomplete: true` が記録されます。

#### ジョブ出力の増分取得（`GET /shell/jobs/{id}/output`・`GET /shell/processes/{id}/output`）
- **クエリパラメータ**:
  - `stream`: `stdout`（既定）または `stderr`
  - `offset`: 開始バイト位置（既定 `0`、0 以上の整数）
  - `length`: 読取上限バイト数（既定 `65536` = 64 KiB、範囲 `1`〜`1048576` = 1 MiB）
  - `encoding`: `utf-8`（既定）または `base64`
- **応答形式 (`200 OK`)**: `job_id`, `status`, `completed`, `stream`, `encoding`, `offset`, `length`, `returned_bytes`, `next_offset`, `total_bytes`, `has_more`, `eof`, `data`, `encoding_lossy` を返します。`utf-8` モードではチャンク末尾が不完全なマルチバイト UTF-8 列（最大 3 バイト）で分断される場合に文字境界まで切り戻して `next_offset` を調整し、結合時の文字化けを防ぎます。
- **エラー**: パラメータ不正・不正 UUID は `400 invalid_input`、未存在ジョブは `404 job_not_found`（`/shell/processes/{id}/output` は `404 process_not_found`）、出力ストリーム未存在は `404 output_not_found`。
- **OFF 後の扱い**: `GET /shell/jobs/{id}` および `GET /shell/jobs/{id}/output` は事後の結果・証跡確認のため `/shell` OFF 後や Gateway 再起動後も `shell` トークンで取得できます。一方、`GET /shell/processes/{id}/output` は稼働中プロセス管理ルート（`/shell/processes/*`）の一部として `/shell` ON 中のみ利用可能（OFF 時は `503 shell_disabled`）です。

### 2-3. ファイル転送ルート（`/shell` が ON の間のみ・`shell` 専用）

`stat` と `download` は各リクエスト開始時に取得したサイズを上限に読み込み、早期 EOF または読み込み前後のサイズ差を検出すると `409 file_changed` を返します。同サイズの書き換えやリクエスト間の変更は検出できないため、更新が止まってから再取得して全体の SHA-256 を確認してください。

登録済み `shell.working_dir`（例: `D:\work`）配下に厳密に隔離されたチャンク分割アップロード・ダウンロードを提供します。`shell` 専用スコープのみ許可し（`master`・`*`・`provision`・`restart`・`approve:*` は `403 forbidden`）、`/shell` OFF 中はすべて `503 shell_disabled` を返します。

| 操作 | ルート | 成功応答 / 内容 |
| --- | --- | --- |
| アップロード開始 | `POST /shell/files/uploads` | `201 Created`。`{"path":"相対パス","size":12345,"sha256":"<64文字hex>","chunk_size":1048576,"overwrite":false}` で再開可能なセッションを作成し、`upload_id`, `total_chunks`, `received_chunks`, `missing_chunks`, `received_bytes`, `status`, `created_at`, `expires_at` 等を返却。既存ファイルあり・`overwrite: false` は `409 file_exists`、同時上限超過は `429 too_many_uploads` |
| アップロード進捗照会 | `GET /shell/files/uploads/{id}` | `200 OK`。再開（resume）用に `received_chunks` / `missing_chunks` / `received_bytes` / `expires_at` 等を返却（未存在・期限切れは `404 upload_not_found`） |
| チャンク送信 | `PUT /shell/files/uploads/{id}/chunks/{index}` | `200 OK`。バイナリ本体（`Content-Type: application/octet-stream` または省略、それ以外は `415 unsupported_content_type`）を `index` 指定で冪等・順不同書込。任意ヘッダー `X-Chunk-SHA256`（64 文字 hex）でチャンク検証（不一致時 `400 checksum_mismatch`）。応答は `upload_id`, `chunk_index`, `offset`, `bytes_written`, `chunk_sha256`, `received_chunks_count`, `total_chunks`, `received_bytes`, `complete` |
| アップロード確定 | `POST /shell/files/uploads/{id}/commit` | `200 OK`。全チャンク完備および全体サイズ・SHA-256 再検証のうえ対象パスへ原子的配置し、`ok`, `upload_id`, `path`, `size`, `sha256`, `committed_at` を返却。未完備時は `409 upload_incomplete`（`missing_chunks` 付き）、全体不一致時はセッションを破棄し `422 checksum_mismatch` |
| アップロード中止 | `DELETE /shell/files/uploads/{id}` | `200 OK`。進行中セッションを破棄しステージング `.part` を即時削除（`{"ok":true,"upload_id":"...","path":"...","aborted":true}`）。削除できない場合は `500 upload_cleanup_failed` を返し、セッションは再開不可 |
| ファイルメタデータ照会 | `GET /shell/files/stat?path=<相対パス>` | `200 OK`。通常ファイルの `{"path":"...","size":12345,"sha256":"...","mod_time":"..."}` を返却（未存在は `404 file_not_found`） |
| ファイルダウンロード | `GET /shell/files/download?path=<相対パス>[&offset=<n>][&length=<n>]` | `200 OK`（`application/octet-stream`）。`offset`（既定 `0`）・`length`（既定 `1 MiB`、範囲 `1`〜`4 MiB`）で部分／一括取得。`offset > size` は `416 range_not_satisfiable`、未存在は `404 file_not_found`。応答ヘッダーに `X-File-Path`, `X-File-Size`, `X-File-Offset`, `X-File-Returned-Bytes`, `X-File-Next-Offset`, `X-File-EOF`, `X-Chunk-SHA256` を付与し、単一チャンク完結時（`offset=0` かつ `eof=true`）のみ `X-File-SHA256` も付与 |

- **サイズ・セッション上限**: ファイルサイズ上限 `2 GiB`（`0` バイト可）、`chunk_size` は既定 `1 MiB`（範囲 `64 KiB`〜`4 MiB`）、最大チャンク数 `32768`、同時セッション上限 `16`、セッション TTL 既定 `1 時間`（チャンク受信ごとに延長）。チャンク送信（`PUT`）は認証・認可・ゲート通過後にのみ読取タイムアウトを 60 秒へ延長します。
- **容量制限**　開始時に申告サイズの合計が `4 GiB` を超える場合、または起動時の残存ファイルの回収に失敗している場合は `507 upload_staging_limit` を返します。開始時とチャンク書き込み前に、未受信分を差し引いてステージング先の空き容量が `512 MiB` 未満になる場合は `507 insufficient_storage`、空き容量を確認できない場合は `503 upload_space_unavailable` を返します。
- **配置先隔離とパス検証**: 登録済み `shell.working_dir` 配下の相対パスのみ許可し、空文字・絶対パス・ドライブレター・UNC・代替データストリーム（`:`）・`.` / `..`・空セグメント・末尾ドット/スペース・禁止文字/制御文字・Windows 予約デバイス名・深さ > 32・UTF-16 長 > 200・Gateway 内部予約ディレクトリ（`.tgw-scripts` / `.tgw-uploads`）・シンボリックリンク／NTFS ジャンクションは `400 invalid_path` で拒否します。`shell.working_dir` が Gateway の `StateDir`（`%LOCALAPPDATA%\tsgateway`）と重複・包含関係にある場合は `503 shell_workdir_unavailable` で Fail-Closed とします。
- **ステージングとライフサイクル**: 受信途中のデータは `<root>\.tgw-uploads\<upload_id>.part` へチャンクごとに offset 指定で書き込みます（init 時の事前全量確保は行いません）。セッション状態は Gateway プロセス内メモリ管理とし、`shell.working_dir` 変更時および Gateway 終了時に進行中セッションと `.part` を破棄するほか、Gateway 起動時に `.tgw-uploads` 内の残存 `.part` を自動掃除します。転送受付中は 1 分ごとに期限切れセッションを回収し、削除失敗分を再試行します。削除を確認するまでセッション数と申告サイズを上限に算入します。
- **監査ログ**: `shell_file_upload_started` / `shell_file_upload_committed` / `shell_file_upload_aborted` / `shell_file_download` のほか、起動時の残存ファイル回収を `shell_orphaned_uploads_cleaned`、削除失敗を `shell_file_upload_cleanup_failed` に記録します。ファイル本文・トークン・`StateDir` パスは監査ログに記録しません。

---

## 3. 統合承認 API (`/approvals/...`・任意追加)

既存の個別承認ルート（`/manage/requests` 等および `/shell/requests` 等）は一切変更せず、そのまま動作します。将来の単一 iPhone ショートカット化に備え、**`approve:manage` と `approve:shell` の独立トークン分離を維持したまま** 両方の保留を一括取得・処理できる承認側専用エンドポイントを追加しています。

- **認証ヘッダ（権限分離維持）**:
  - `Authorization: Bearer <token1>`（必須、`approve:manage` または `approve:shell`）
  - `X-Secondary-Authorization: Bearer <token2>`（任意、もう一方の承認スコープを同時提示する場合のみ。不正トークン・非承認スコープ・同一スコープ重複・検証済み承認者未登録はすべて Fail-Closed 拒否）
  - 単一トークン提示時は、そのトークンが持つスコープの情報のみ返却・操作でき、もう一方のスコープ情報は一切露出せず操作も `403 forbidden` で拒否されます（どちらか一方の侵害で両方は開きません）。
  - 検証済み承認インレス（`approval-ingress` + mTLS）経由でも利用可能で、スコープごとに `verified_approvers` 登録および `legacy_approval` ポリシーを個別に検証します。

| 操作 | ルート | 内容 |
| --- | --- | --- |
| 保留一覧の統合取得 | `GET /approvals/requests` | 認可済みスコープ（`authorized_scopes`）の保留リクエスト一覧（`requests`, `pending_count`）と各スコープ詳細（`manage` / `shell`）を返却 |
| 個別／一括承認 | `POST /approvals/enable` | 単一 `{"target":"manage"\|"shell","request_id":"..."}`（`target` 省略可）または一括 `{"requests":[...]}` で承認。対象スコープの認可を全件事前検証してから各ゲートを有効化 |
| 個別／一括却下 | `POST /approvals/reject` | 単一または `{"requests":[...]}`（任意 `reason` 付き）で却下 |
| 統合緊急停止（第 1 層） | `POST /approvals/disable` | 専用緊急停止スロットで処理。空ボディ／`{}` で認可済み全ゲートを閉鎖（`/shell` はジョブ・転送の停止を要求し、`all_terminated` と残件数で確認）、または `{"targets":["manage"\|"shell"]}` で指定対象を停止 |

---

## 4. システム管理・自己再起動 API (`/system/...`・互換レイヤ)

稼働中の Gateway プロセス自身の版数・PID 確認および自己再起動を行うルートです（既存 Gateway HTTP サーバー・`127.0.0.1` ループバック限定で提供）。

> **権限統合と後方互換**: 新規構成では `/manage` 承認ゲート下の **`POST /manage/restart`** ＋ **`GET /manage/system/info`**（`provision` または `master` トークン）の利用を推奨します。既存の `restart` ショートカットや `gateway-restart` コネクタが無変更で動き続けられるよう、従来の `GET /system/info`・`POST /system/restart` および単独 `restart` スコープトークンは互換レイヤとして維持しています。

実行ファイルの差し替え自体は `/shell` 等で行い（旧 exe をリネーム退避 → 新 exe を正規パスへ同名配置）、最後の切り替え手順として `POST /manage/restart`（または互換 `POST /system/restart`）を呼び出します。

| 操作 | ルート | 必要スコープ | 成功応答 |
| --- | --- | --- | --- |
| プロセス情報確認 | `GET /system/info` | `master` または厳格スコープ `restart` | `200 {"version":"...","pid":12345,"started_at":"2026-12-01T08:00:00Z"}` |
| 自己再起動要求 | `POST /system/restart` | `master` または厳格スコープ `restart` | `202 {"ok":true,"status":"restarting","pid":12345,"child_pid":23456,"force":false,"breakaway":true}` |

### 認証とトークン分離
- **マスタートークン**、または明示的な厳格スコープ **`restart`** を単独で持つ専用トークンのみ許可します。
- ワイルドカード（`*`）・`provision`・`shell`・承認者トークン（`approve:manage` / `approve:shell`）はすべて `403 forbidden`（無トークン・不正トークンは `401 unauthorized`）とし、既存ルートと同様に監査ログ（`kind: "auth_denied"`）へ記録します。
- `restart` スコープは **いかなる他スコープとも同時付与できません**（発行時および保存済み `tokens.json` 読み込み時の双方で同一ルールを検証し、混在レコードは失効扱いとなります）。また `restart` 単体トークンは `/manage` や `/shell` へ到達できません。

### ビジーガード・受付ゲートとリクエストスキーマ
`POST /system/restart` のリクエストボディは **空（または空白のみ）・`{}`・`{"force": false}`・`{"force": true}`** の 4 形式のみを厳格に受け付けます。トップレベル `null`、配列・プリミティブ、`{"force": null}`、大文字小文字違いの別名（`Force` / `FORCE` 等）、非 boolean 値、重複キー、未知フィールドはすべて `400 Bad Request` で拒否されます。

既定（`force: false`）では、新規ジョブ受付の閉鎖と不可分に状態を確認し、次のいずれかに該当する場合 **`409 Conflict`** を返して再起動しません（拒否または spawn 失敗時は受付ゲートを即時再開します）。
- `/shell` の実行中ジョブ（同期／非同期 exec・常駐バックグラウンドジョブ・起動予約中・停止未確認プロセス）が存在する → `409 gateway_busy`（`busy` オブジェクトに件数と理由一覧を含む）
- 既に自己再起動が進行中（二重起動防止） → `409 restart_in_progress`

再起動が進行中（`restartPending`）の間は、新規の `/shell/exec`（同期・非同期・常駐）も共有ゲートにより `409 restart_in_progress` で拒否されます。

`{"force": true}` を明示した場合のみ、`/shell` のビジーガードを迂回して再起動できます（監査ログに `force=true` と呼び出し元トークンラベルを記録）。ただし **既に再起動が進行中の二重リクエストは `force: true` でも必ず `409 restart_in_progress` で拒否** し、後継プロセスが 2 つ起動しないことを保証します。

### 再起動シーケンスと Windows 対策
1. **後継プロセスの先行 spawn と早期終了監視**: 現プロセスは起動時に記憶した正規の実行ファイルパス（差し替え後の新版 exe が置かれたパス）を、元の起動引数（`--console` 等を維持し、位置引数または `--` 終端より前のパース対象部分からのみ旧 `--wait-pid` と一時メンテナンスフラグを除外）＋隠し内部フラグ `--wait-pid <親PID>`（位置引数／`--` の直前へ挿入、公開 `--help` には非表示）付きで先に起動します。起動直後は約 1 秒間の猶予監視を行い、猶予内に後継プロセスが終了した場合（旧版バイナリの引数エラーや起動時クラッシュ等）は `500 restart_spawn_failed` を返し、**現プロセスは終了しません**。
2. **Windows Job Object 巻き添え対策（fail-closed）**: Windows では `CREATE_BREAKAWAY_FROM_JOB | CREATE_NEW_PROCESS_GROUP`（トレイモード時は `DETACHED_PROCESS` も併用）で後継を起動し、親プロセス終了時に親の Job Object へ巻き添え終了されることを防ぎます。`ERROR_ACCESS_DENIED` で breakaway が拒否された場合は `CREATE_BREAKAWAY_FROM_JOB` なしで再試行したうえで、`kernel32!IsProcessInJob` により後継が Job Object に所属していないことを確認します。Job 非所属を証明できない場合（Job 所属中または検証失敗）は後継を終了して `500 restart_spawn_failed` を返し、現プロセスを維持します（応答・監査ログの `breakaway` フィールドは breakaway フラグ適用の有無を事実どおり返却）。非 Windows 環境では `Setsid: true` で別セッション化します。
   - **コンソールモードの Ctrl+C に関する注記**: Windows 版では親プロセスグループ向けシグナルとの分離のため `CREATE_NEW_PROCESS_GROUP` を付与しています。Windows 仕様上、新規プロセスグループは Ctrl+C 処理が無効状態で開始される場合があるため、コンソールモード再起動後の Ctrl+C 挙動は Windows 実機での検証対象です。
3. **202 応答のフラッシュ確認と通常終了**: spawn 成功後に `202 Accepted`（`Connection: close`）を書き込み・フラッシュします。ローカル配送（書き込みまたはフラッシュ）に失敗した場合は準備済みの後継プロセスの終了を要求し、未確認なら再試行します。確認に失敗した場合は監査に記録します。進行中フラグと受付ゲートを解除して（監査 `restart_delivery_failed`）現プロセスを維持します。フラッシュ成功後にのみ通常の終了経路（HTTP サーバー graceful shutdown → `Manager.Close()` → 監査ログ `gateway_stopped` → 単一インスタンス Mutex 解放）へ進みます。トレイモードでは `PostMessageW` の結果検証とリトライ／フォールバックにより停止通知の取りこぼしを防ぎ、トレイアイコン破棄後に終了します。
4. **後継プロセスの待機と引き継ぎ**: 後継プロセスは `--wait-pid` を実際の親 PID と照合します。Windows では継承した親プロセスハンドルの PID も確認し、そのハンドルで終了を待ちます。非 Windows では継承したパイプの引き継ぎ情報を確認し、親 PID の変化を待ちます。PID だけを渡す旧版から新版への初回切り替えはローカルで停止・起動してください。**親の終了確認に失敗した場合（タイムアウト・ハンドル取得失敗等）は、共有ログのオープン・単一インスタンスロック・状態初期化・ポートバインドへ進む前にエラー終了します**。親終了確認後、ログ初期化・単一インスタンス Mutex 取得（短時間リトライ付き）・待受ポートバインド（短時間リトライ付き）へ進み、起動完了時に `gateway.log` と監査ログ（`action: "gateway_restarted"`, `parent_pid`・新 `pid`・版数を記録）へ記録します。
5. **再起動後の状態**: `POST /manage/restart`・`POST /system/restart` のどちらでも、`force` や `auto_enable_shell` の値にかかわらず `/shell` は OFF で起動します。再度 ON にするにはローカル操作または承認端末からの直接承認が必要です。`/manage` には `auto_enable_manage` が通常どおり適用されます。Panic OFF・`POST /shell/disable`・リモート再起動はいずれも保存済みの自動有効化設定を変更しません。再起動前後に `GET /system/info` を呼び出すことで、`version` と `pid` の変化から新版への切り替え完了を確認できます。




