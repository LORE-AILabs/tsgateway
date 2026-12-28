# iPhone 承認フロー設定・運用ガイド（`/manage`）

Windows PC の前にいない外出時でも、**Muse からの申請 → iPhone からの直接承認（Muse 非経由）** によって `/manage` を安全に開閉するための設定・ショートカット作成・緊急停止手順です。

専用 Tailscale ノードで iPhone の本人確認と端末照合を行う構成への移行は、[検証済み承認経路の運用手順](verified-approver-ingress.md)を参照してください。既存の Serve 経由の URL を移行中に使う場合は、このページの手順を適用します。

---

## 1. セキュリティ前提とトークン分離

- **許可信号は iPhone → Gateway へ直接送信**します（チャット経由で Muse が中継する形は禁止）。
- 承認には **`approve:manage` 専用トークン** を使います：
  - マスタートークン・`*` スコープ・`provision` トークンでは承認 API（`/manage/requests`, `/manage/enable`, `/manage/reject`, `/manage/disable`）を叩けません（必ず `403 forbidden`）。
  - 逆に `approve:manage` トークンでは `/manage/status` や `/manage/request`、`/shell`、`/system` 等の通常操作を一切行えません（必ず `403 forbidden`）。
  - `approve:manage` トークンは PC（SHA-256 ハッシュのみ保存）と **iPhone 内のみ** に保管し、**Muse には絶対に渡さないでください**。
- `/manage` の承認画面には、`*` でも申請・状態照会ができ、ON 中は通常管理も可能と表示してください。`*` 単独では再起動・プロセス情報照会・承認はできません。
- **時間窓（TTL）なしの明示停止モデル**:
  - 保留中のリクエスト自体は未承認のまま放置されると自動失効します（`/manage`・`/shell` ともに既定 15 分、`manage_request_ttl_minutes` / `shell.request_ttl_minutes`）。
  - 承認して ON になった `/manage` は、明示的な停止（iPhone `POST /manage/disable`・統合 `POST /approvals/disable`・Windows PC 管理画面/トレイ OFF・Panic OFF・Gateway 再起動）まで有効を維持します。
- **既存ショートカットの完全互換と任意の統合承認エンドポイント**:
  - 既存の `/manage` 用・`/shell` 用ショートカットは設定変更なしでそのまま動き続けます。
  - 将来 1 つのショートカットで両方の保留を確認・処理したい場合は、2 つの独立トークンを `Authorization: Bearer <approve:manage>` と `X-Secondary-Authorization: Bearer <approve:shell>` で同時提示する任意の統合承認 API（`GET /approvals/requests`, `POST /approvals/enable`, `POST /approvals/reject`, `POST /approvals/disable`）を利用できます（単一トークン漏洩では他方スコープを開けない分離設計を維持）。

---

## 2. Tailscale Grants と多層防御の設定

> **変更前の確認**: Tailscale Serve（`HTTPS 8443 -> http://127.0.0.1:18789`、Funnel 不使用・ループバック限定）は**変更不要**です。

1. **Tailscale Grants へ iPhone を追加**
   - 現行の `Muse Secure VM -> Windows TCP 8443` に加え、`所有者の iPhone -> Windows TCP 8443` の接続のみ許可します。
   - 既存の `18789` や管理 UI ポート等のローカルループバックポートは引き続き Tailnet 非公開のまま維持します。
2. **Gateway 側の Approver ユーザー限定（任意・強く推奨）**
   - `config/gateway.json` の `security.approver_tailscale_users` に所有者の Tailscale ログイン名を設定します：
     ```json
     "approver_tailscale_users": ["you@example.com"]
     ```
   - Tailscale Serve が接続元ノードの `Tailscale-User-Login` を検証・付与するため、万一 `approve:manage` トークンが漏洩しても、別ノード（タグ付き Muse VM 等）からの承認・停止リクエストを `403` で拒否できます。
   - 既存の `allowed_tailscale_users` とは独立しているため、Muse VM 側の動作には影響しません。
3. **`approve:manage` トークンの発行**
   - Windows のトレイアイコンからローカル管理画面を開き、**トークン管理** タブの **「iPhone 承認用トークン発行 (`approve:manage` 専用)」** をクリックします。
   - 一度だけ表示される平文トークンを iPhone 側へ安全に移します。紛失時は管理画面から即座に「失効」できます。

---

## 3. iPhone ショートカットの構築手順（`Gateway /manage 承認`）

iPhone が Tailscale アプリで Tailnet に接続していることが前提です。

### 事前準備
- ベース URL: `https://<WindowsのTailnet名>:8443`
- 認証ヘッダ: `Authorization: Bearer <approve:manage トークン>`
- トークンはショートカット内のテキストまたは iOS パスワード／キーチェーン連携に保管し、ロック解除（Face ID）時のみ実行する運用にします。

### ショートカットのアクション構成

1. **現在の保留リクエストと状態を取得**
   - アクション: **「URL の内容を取得」**
   - URL: `https://<WindowsのTailnet名>:8443/manage/requests`
   - メソッド: `GET`
   - ヘッダ: `Authorization` = `Bearer <approve:manage トークン>`
2. **JSON を辞書として取得**
   - アクション: **「入力から辞書を取得」**
   - 取得キー:
     - `pending_count`（保留件数: `0` または `1`）
     - `active_enabled`（現在 `/manage` が ON か: `true` / `false`）
     - `pending`（保留リクエストオブジェクト: `id`, `reason`, `requester`, `remaining_seconds`）
3. **分岐 A: `pending_count` が `1` の場合（承認待ちあり）**
   - アクション: **「メニューから選択」**
     - プロンプトに以下を表示：
       ```text
       /manage 承認リクエスト
       ON 中は * スコープでも通常管理が可能です。
       要求元: [pending.requester]
       理由: [pending.reason]
       保留残り: [pending.remaining_seconds]秒
       ```
     - 選択肢 1: **承認する（ON にする）**
       - **「URL の内容を取得」**: `POST https://<WindowsのTailnet名>:8443/manage/enable`
       - ヘッダ: `Authorization: Bearer <approve:manage トークン>`, `Content-Type: application/json`
       - 本文（JSON）: `{"request_id": "[pending.id]"}`
       - 結果表示: `/manage を ON にしました（明示停止まで有効）`
     - 選択肢 2: **却下する**
       - **「URL の内容を取得」**: `POST https://<WindowsのTailnet名>:8443/manage/reject`
       - ヘッダ: `Authorization: Bearer <approve:manage トークン>`, `Content-Type: application/json`
       - 本文（JSON）: `{"request_id": "[pending.id]", "reason": "iPhone から却下"}`
       - 結果表示: `リクエストを却下しました`
     - 選択肢 3: **キャンセル**（何もしない）
4. **分岐 B: `pending_count` が `0` の場合（保留なし）**
   - もし `active_enabled` が `true`（現在 ON）なら **「メニューから選択」**：
     - プロンプト: `/manage は現在 ON です（保留リクエストなし）`
     - 選択肢 1: **今すぐ停止する（緊急停止）**
       - **「URL の内容を取得」**: `POST https://<WindowsのTailnet名>:8443/manage/disable`
       - ヘッダ: `Authorization: Bearer <approve:manage トークン>`（空ボディまたは `{}` で OK）
       - 結果表示: `/manage を OFF にしました`
     - 選択肢 2: **閉じる**
   - `active_enabled` が `false` なら結果表示: `/manage は OFF（保留リクエストなし）`

---

## 4. Muse 側からのリクエスト手順

```sh
base='https://<WindowsのTailnet名>:8443'
header='/path/to/muse/authorization'  # master または provision スコープのトークン

# 1) 有効化リクエストを作成（OFF の間も到達可）
curl --max-time 15 -fsS -H "@$header" -H 'Content-Type: application/json' \
  -d '{"reason":"新しい検証エンジンを登録するため","requester":"muse"}' \
  "$base/manage/request"

# 2) チャットで所有者に理由を通知し、iPhone 承認を待つ
# 3) リクエスト状態確認（pending / approved / rejected / expired / canceled）
curl --max-time 15 -fsS -H "@$header" "$base/manage/request/<request_id>"

# 4) 承認後は通常の /manage/* が利用可能
curl --max-time 15 -fsS -H "@$header" "$base/manage/status"
```

---

## 5. 緊急停止手順（4 層防御・必須要件）

第 1・2 層はゲートを閉じてジョブとファイル転送の停止を要求します。第 3・4 層は既存の非同期・常駐ジョブの終了を保証しません。

1. **第 1 層（iPhone 直接即時停止 — Muse 非経由）**:
   - `/manage`: `POST /manage/disable`（`approve:manage` トークン）で即時 OFF ＋ 保留破棄。
   - `/shell`: `POST /shell/disable`（`approve:shell` トークン）で即時 OFF ＋ 保留破棄 ＋ Job Object の強制終了と転送のキャンセルを要求。HTTP 200 でも `all_terminated` が false なら、`remaining_job_ids` と `remaining_transfers` を表示し、再度停止を要求して結果を確認します。
2. **第 2 層（Windows トレイ / 管理画面 Panic OFF）**:
   - トレイまたは管理画面の **Panic OFF** で `/manage` と `/shell` を閉じ、保留リクエストを破棄します。通知でジョブと転送の停止を確認します。
3. **第 3 層（Tailscale 自体の切断）**:
   - Tailscale Serve はループバック（`127.0.0.1:18789`）限定かつ Funnel 不使用のため、Windows 側または Tailscale 管理画面（iPhone からも操作可能）で Tailscale 接続／Grants を無効化すれば、その経路の通信を遮断できます。
   - 検証済み承認経路を使用している場合は、Windows の Tailscale に加え、専用承認ノードも個別に遮断します。[検証済み承認経路の切り替え手順](verified-approver-ingress.md#4-cut-over-one-scope-at-a-time)
4. **第 4 層（専用標準ユーザー `muse-shell` のアカウント無効化 — 最終手段）**:
   - すべての `/shell` 実行は専用標準ユーザー（`muse-shell`）のログオンと実行前検証に紐づきます。管理者 PowerShell で `Disable-LocalUser -Name muse-shell` を実行すれば、このユーザーの新規ログオンを禁止できます。既存のログオンセッションは残り得ます。

---

## 6. Phase 2：`/shell`（ローカル PC シェル権限）のセットアップと運用

### 6-1. 専用標準 Windows ユーザー（`muse-shell`）の作成

**管理者権限（`Administrators`）を持たない専用標準ローカルユーザー**を Windows に作成します。Gateway の実行ユーザーとは別アカウント（別 SID）にすることで、NTFS ACL で保護された `%LOCALAPPDATA%\tsgateway`（トークン・監査ログ・全文 transcript）への `/shell` 側からの読み取り・改ざんも OS レベルで遮断されます。

```powershell
# 管理者 PowerShell で 1 回だけ実行
$pw = Read-Host -AsSecureString "muse-shell の強力なパスワードを入力"
New-LocalUser -Name "muse-shell" -Password $pw -FullName "Muse Shell Standard User" -Description "Non-admin user for tsgateway /shell"
Add-LocalGroupMember -Group "Users" -Member "muse-shell"
# ※ Administrators グループへは絶対に追加しないこと（Gateway 側でも起動前に自動拒否します）

```

### 6-2. ローカル管理画面での登録と検証（Step 1〜4）

1. Windows トレイからローカル管理画面を開き、左メニューの **「ローカルシェル」** タブへ移動します。
2. **Step 1（実行アカウント・作業ディレクトリ）**:
   - 実行ユーザー: `.\muse-shell`
   - 作業ディレクトリ: 既存のローカル固定 NTFS ボリューム上のフォルダ（例 `D:\work`）。Gateway の実行ユーザーと専用標準ユーザーの双方がディレクトリを開ける場所を指定します。
   - ACL ポリシー: `report`（既定）または `enforce`。
   - PowerShell バイナリ: `powershell.exe`（または `pwsh.exe`）
   - **「Step 1 の基本設定を保存」** をクリックします。
3. **Step 2（Windows 資格情報登録 & 標準ユーザー検証）**:
   - パスワードを入力し **「資格情報を登録して検証」** をクリックします。
   - 自動的に非管理者・UAC 非昇格・Gateway と別 SID・作業ディレクトリの整合性を検証します（管理者アカウントを指定した場合は確実に拒否されます）。
4. **Step 3（`/shell` 機能の明示オプトイン）**:
   - **「オプトインを有効にする」** をクリックします（即時保存され、ダッシュボードや iPhone 承認から ON/OFF できるようになります）。
5. **Step 4（専用トークン発行 — Muse / iPhone 分離）**:
   - マスタートークンでは `/shell` も承認も一切利用できないため、以下 2 本を**個別に発行してコピー**します：
     - **Muse `/shell` 実行専用トークン (`shell`)** → Muse へ設定（承認・停止権限はなし）
     - **iPhone `/shell` 承認専用トークン (`approve:shell`)** → iPhone の `/shell` 専用ショートカットへ（Face ID 保護下・Muse には絶対に渡さない）

#### 作業ディレクトリの登録と ACL ポリシー

初めてゲートを ON にすると、Gateway がボリューム GUID、ボリュームシリアル、ディレクトリのファイル ID、取得できた所有者 SID を現在の設定世代とともに、ローカルの保護された状態ファイル `%LOCALAPPDATA%\tsgateway\shell-workdir.json` に保存します。起動時、承認時、各ジョブの生成直前に登録済み ID と照合します。固定ローカル NTFS のドライブ文字からたどり、再解析ポイント、置換ドライブ、ネットワークドライブ、大文字・小文字を区別するディレクトリを拒否します。

ジョブの起動時には、保持中の作業ディレクトリハンドルから DOS 形式の絶対パス（例 `D:\work`）を取得します。登録済みのボリューム GUID、各パス要素、専用ユーザーで開いたディレクトリの ID が一致したパスを PowerShell の初期ディレクトリに使います。

ルート、ボリューム、シェル設定を意図的に変更した場合は、**シェルを OFF にして全停止を要求** でゲートを閉じ、全ジョブと転送の停止を確認してから設定を保存します。稼働中はオプトイン無効化も拒否されます。ローカル管理画面の **「作業ディレクトリを再登録」** を選び、新しい登録を確認した後、通常どおりゲートを ON にします。再登録でゲートは開きません。登録済みルートの検証に失敗した場合は、ローカル画面で原因を確認します。元の状態に戻した場合はローカルで再検証し、意図した変更だった場合は再登録します。

- `shell.workdir_policy: "report"` は既定値です。作業ディレクトリまでの所有者・DACL の所見をローカル確認画面に表示します。例として、信頼外 SID への変更権限、継承された変更権限、保護されていない DACL、読み取れないディスクリプターがあります。有効化時はパスや SID を省いた所見の分類と件数を `shell_workdir_diagnostics` として監査ログに記録します。ID や再解析ポイントなどの整合性チェックは引き続き強制されます。
- `shell.workdir_policy: "enforce"` は設定ルートとその下にある起動経路の各ディレクトリで、信頼された所有者と保護された DACL を要求し、信頼外 SID への変更権限や継承された変更権限を拒否します。設定ルートより上ではボリューム・ID・再解析ポイントなどの整合性を検証します。
- 作業ディレクトリの登録、検証、起動はディレクトリの ACL や所有者を一切変更しません。書き込みが必要なスクリプトには、運用者が権限を管理するデータ用ディレクトリを指定できます。

`report` では、変更権限を持つ別プロセスが検証から起動までの間にディレクトリをその場で変更し、名前の解決先を変えられる残存リスクがあります。`enforce` でも設定ルートより上に変更権限があれば、その部分に同じリスクが残ります。プロセス生成と Job Object への割り当てが終わるまでディレクトリハンドルを保持し、削除と名前変更を防ぎます。異常が疑われる場合の補完対策は iPhone の `/shell/disable`、トレイの Panic OFF、Job Object の強制終了です。停止の成否は応答・通知で確認してください。実機の受け入れ試験では、初期ディレクトリのファイル ID に加え、`Get-Location` の結果、相対パスでの書き込み先、同時に名前を変更しようとしたときの拒否を確認してください。

### 6-3. iPhone ショートカット 2（`Gateway /shell 承認（高権限）`）

`/manage` 用とは **完全に別のショートカット** を作成し、**Face ID 保護 ＋ リクエスト理由の表示** を承認の摩擦とします（4 桁確認コードの入力は不要）。

1. `GET https://<WindowsのTailnet名>:8443/shell/requests`（`Authorization: Bearer <approve:shell トークン>`）で保留リクエスト・現在状態・稼働中プロセス数を取得。
2. `pending_count == 1` の場合：
   - **「有効な shell トークンの全保持者が実行できます。申請者や予定操作に限定されません。OFF 後もジョブ ID で他の保持者の出力を取得できます」** と表示してください。閲覧を止めるには、ローカル管理画面で対象トークンを別途失効させます。
   - 警告見出し付きで **要求元・理由 (`pending.reason`)・予定操作 (`pending.planned_summary`)** を表示し、「メニューから選択」：
     - **⚠ `/shell` を承認する（ON にする）** → `POST /shell/enable` 本文 `{"request_id": "[pending.id]"}`
     - **却下する** → `POST /shell/reject` 本文 `{"request_id": "[pending.id]", "reason": "iPhone から却下"}`
     - **キャンセル**
3. `pending_count == 0` かつ `active_enabled == true` の場合：
   - 「現在 `/shell` は ON です（実行中 `[active_exec_count]` / 常駐 `[background_count]`）」と表示し、**「⚠ 今すぐ緊急停止を要求」** → `POST /shell/disable`（空ボディまたは `{}`）を実行可能にします。

### 6-4. 運用前提：検証用エンジンの `/shell` 起動

今後の検証用推論エンジンや評価ハーネスは **`/shell` 経由（`background: true`）で `muse-shell` ユーザーとして起動する運用** を基本とします。
- 起動・停止・設定変更・ログ確認がすべて専用ユーザーの持ち物として一貫し、第 1 層（iPhone `POST /shell/disable`）・第 2 層（トレイ Panic OFF）で検証用エンジンも Job Object ごと停止を要求できます。
- 所有者が自身のログインユーザーで手動起動したプロセスは `/shell` の管理外とします。

```sh
base='https://<WindowsのTailnet名>:8443'
shell_header='/path/to/muse/shell_authorization'  # "shell" 専用スコープトークン（master不可）

# 1) 承認リクエスト作成
curl --max-time 15 -fsS -H "@$shell_header" -H 'Content-Type: application/json' \
  -d '{"reason":"検証エンジンを起動するため","planned_summary":"llama-server --host 127.0.0.1 --port 8000","requester":"muse"}' \
  "$base/shell/request"

# 2) iPhone 承認後、単発コマンド実行（全文 transcript 自動記録）
curl --max-time 60 -fsS -H "@$shell_header" -H 'Content-Type: application/json' \
  -d '{"script":"whoami"}' \
  "$base/shell/exec"

# 3) 検証用エンジンをバックグラウンド常駐起動（Job Object 管理下）
curl --max-time 30 -fsS -H "@$shell_header" -H 'Content-Type: application/json' \
  -d '{"script":"& C:\\Tools\\llama-server.exe --host 127.0.0.1 --port 8000 ...","background":true,"label":"llama-exp"}' \
  "$base/shell/exec"

# 4) 起動中ジョブ・プロセス確認 / 個別停止（終了確認付き・Job Object 配下の子プロセスツリーごと終了）
curl --max-time 15 -fsS -H "@$shell_header" "$base/shell/status"
curl --max-time 15 -fsS -H "@$shell_header" "$base/shell/jobs?running=true"
curl --max-time 20 -fsS -H "@$shell_header" -X POST "$base/shell/jobs/<job_id>/stop"
# または DELETE "$base/shell/jobs/<job_id>" / POST "$base/shell/processes/<process_id>/stop"
```

