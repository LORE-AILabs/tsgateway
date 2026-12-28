# tsgateway

This is an independent, unofficial project. It is not affiliated with or endorsed by Tailscale Inc. “Tailscale” is a trademark of Tailscale Inc. and is used here nominatively.

Windows PC 上で動くローカル操作・管理機能（`/shell`・`/manage`・`/system`）を、**Tailscale Serve (`HTTPS 8443 -> 127.0.0.1:18789`)** と認証トークン・iPhone 直接承認越しにリモート（Muse 等）から安全に制御するための、**Windows トレイ常駐型シングル `.exe` ゲートウェイ**です。

```mermaid
flowchart LR
    M["リモートクライアント (Muse VM)"] -->|"Tailscale Grants + HTTPS 8443"| TS["Tailscale Serve"]
    TS -->|"127.0.0.1:18789"| GW["tsgateway.exe"]
    IP["承認端末 (iPhone)"] -->|"Tailnet 直接承認 / 検証済み承認経路"| GW
    ADM["ローカル専用管理 Web UI"] -.->|"127.0.0.1:ランダムポート (Tailnet非公開)"| GW
    GW -.->|"専用標準ユーザー + Job Object"| SH["/shell PowerShell 実行・ファイル転送"]
```

---

## 特長とセキュリティ設計

1. **トレイ常駐 `.exe` と Windows 自動起動**
   - `tsgateway.exe` を起動するとタスクバー通知領域に常駐します（二重起動防止済み）。
   - 右クリックメニューまたは管理画面から **Windows サインイン時に起動** を有効化すると、`HKCU\Software\Microsoft\Windows\CurrentVersion\Run` に実行ファイル自身を登録します。
   - トレイアイコンの色で状態を即座に判別できます（アイコンはゲートウェイを表す独自グリフ）：
     - シアン：いずれかのゲートが ON で稼働中
     - 橙：過渡状態（起動中、承認待ち、停止未確認の再試行中）
     - 灰：待機中（`/manage`・`/shell` ともに OFF）
     - 赤：実エラーのみ（設定読込失敗、バックエンド障害、作業ディレクトリ検証失敗、ストレージ障害）

2. **承認制リモート管理（`/manage`）・ローカル PC シェル権限（`/shell`）・自己再起動（`/system`）**
   - **Muse からの管理ゲート（`/manage`）と iPhone 承認フロー**: 起動時は既定で OFF（ローカル管理画面でのみ設定できる自動有効化 `auto_enable_manage` を有効にした場合に限り、起動時に設定検証を通過すると自動で ON になります。詳細は後述の「起動時の自動有効化」）。ローカル PC 操作または **Muse からの保留リクエストに対する iPhone からの直接承認（`approve:manage` 専用トークン・Muse 非経由）** で ON になり、明示停止（iPhone `POST /manage/disable`・PC OFF・Panic OFF・Gateway 再起動）まで状態確認（`/manage/status`・`/manage/schema`）を受け付けます。
   - **承認制ローカル PC シェル権限（`/shell`・既定無効オプトイン）**: `/manage` とはトークン（`shell` / `approve:shell`、マスタートークン・`*` 非継承）・ゲート・承認ショートカットを完全分離。専用標準 Windows ユーザー（非管理者・別 SID）限定＋Job Object 隔離＋全文 transcript 必須（Fail-Closed）＋ファイル転送・増分出力取得＋4 層緊急停止に対応します（詳細は [docs/iphone-approval.md](docs/iphone-approval.md)）。
   - **Panic OFF**: トレイ／管理画面の **Panic OFF** で `/manage`・`/shell` を閉じ、保留中の申請を破棄します。ジョブと転送の停止結果は通知で確認してください。
   - **システム管理・自己再起動（`/system`）**: `master` または厳格な単独 `restart` スコープトークンで `GET /system/info`・`POST /system/restart`（`/shell` ビジーガード・後継プロセス先行 spawn・`--wait-pid` 引き継ぎ）を実行できます。

3. **ループバック閉域とアクセス制御**
   - Gateway (`127.0.0.1:18789`) と承認専用 mTLS バックエンドはすべてループバックに限定し、Windows では `SO_EXCLUSIVEADDRUSE` でポート横取りを防止します。
   - 認証はマスタートークンに加え、用途ごとに権限を絞れる **スコープ付きトークン**（`provision`・`restart`・`shell`・`approve:manage`・`approve:shell`・`*`、SHA-256 ハッシュ保存）と、任意の `Tailscale-User-Login` / `approver_tailscale_users` / 検証済み承認経路（[docs/verified-approver-ingress.md](docs/verified-approver-ingress.md)）に対応しています。
   - トークンやファイル本文を除いた構造化 **監査ログ**（`audit.jsonl`）を記録し、管理画面から `401`/`403` や操作履歴を確認できます。

4. **Tailnet 非公開のローカル管理 Web UI**
   - トレイアイコンのダブルクリックまたは **管理画面を開く…** からブラウザで開きます。
   - Gateway とは別のランダムポート（`127.0.0.1:0`）で待受し、1 回限り・60 秒失効のワンタイムコード認証 + `HttpOnly` Cookie + CSRF トークンで保護されます（Tailscale Serve 経由では到達不可）。
   - `/manage`・`/shell` の承認・停止・設定、トークン発行・失効、監査ログおよび `/shell` transcript の閲覧を行えます。
   - **起動時の自動有効化（任意・既定 OFF）**: ローカル管理画面でのみ、`/shell` / `/manage` を Gateway 起動時に自動で ON にする設定ができます。有効化すると「再起動で全て OFF に戻る」安全策が外れるため、画面上に警告を表示します。起動時は通常の検証（専用ユーザー・作業ディレクトリ等）を全て通過した場合に限って有効化され、結果は監査ログに `startup_auto_enable` として記録されます。リモート経路（`/manage`・`/shell`・トークン認証）からはこの設定を変更できません。

---

## ビルド方法

Go 1.27.4 以降が必要です。

### Windows 上でビルド

```powershell
.\scripts\build-windows.ps1
# 生成先: dist\tsgateway.exe
```

コンソールウィンドウ付きでデバッグビルドする場合:

```powershell
.\scripts\build-windows.ps1 -Console
```

### Linux / macOS から Windows 用 `.exe` をクロスビルド

```bash
./scripts/build.sh
# 生成先: dist/tsgateway.exe
```

---

## セットアップと起動

1. ビルドした `tsgateway.exe` を、このリポジトリのルート（または `config/gateway.json` を配置したフォルダ）から起動します（`dist\tsgateway.exe` のまま実行しても親ディレクトリの `config/` を自動検出します）。
   - `gateway.json` がない場合、状態フォルダが空（起動ログを除く）の初回だけ既定設定の `{}` を新規作成します。トークンなどが残っている場合はリモート承認や自動有効化の前に起動を中止します。元の設定を復元するか、`TAILSCALE_GATEWAY_ROOT` で正しいルートを指定してください。
2. 基本設定ファイル `config/gateway.json` は、実行ファイルのあるフォルダ（ルート）配下の `config/` に置きます。一方、トークンや自動有効化などのローカル状態（`token`・`tokens.json`・`startup.json`・`shell.json`・監査ログ・transcript 等）は状態フォルダ `%LOCALAPPDATA%\tsgateway\` に保存されます（Windows 上で所有者限定 DACL を自動適用）。
   - 既存のトークンを引き継ぐ場合は、初回起動前に `%LOCALAPPDATA%\tsgateway\token` へ配置してください。
   - 旧名称（TailscaleGateway）時代の状態フォルダ `%LOCALAPPDATA%\TailscaleGateway\` が残っている場合は、初回起動時に新しいフォルダへ自動コピーされます（旧フォルダは削除されません）。
   - マスタートークンの平文はファイルに保存されません（`token` ファイルに残るのは SHA-256 ハッシュのみ）。初回のマスタートークンは、次のいずれかで取得してください。(a) 初回起動前に `tsgateway.exe --init-token` を実行すると、トークンが一度だけコンソールに表示されます。(b) 起動後にローカル管理画面の **トークン管理** タブで **再生成** すると、新しいトークンがその場で一度だけ表示されるので、その時にコピーして接続側の設定へ反映してください。初回起動時に内部で自動作成されたトークンの平文は、後から確認・コピーすることはできません。
3. トレイアイコンを右クリックするか、ダブルクリックで管理画面を開いてトークン発行や `/shell` 設定を行います。

---

## 旧バージョン（v0.9.2 以前）からの更新と初回ポリシー確認

現行版では、起動時に承認ポリシーを固定記録する仕組みが入っています。状態フォルダの `gateway-policy.json` に、設定ファイルの絶対パス・検証済みのセキュリティ設定・承認リスナー・旧承認の期限を記録し、記録と食い違う状態ではローカル確認のため起動を止めます（設定ファイルの喪失や差し替えで承認制限が黙って緩むのを防ぐためです）。

**更新の進め方**: v0.9.2 以前から更新する場合は、自己再起動（`/system/restart`）経由で exe を差し替えないでください。世代間で再起動時の引き継ぎ方式が変わることがあり、旧版のプロセスから新版への引き継ぎが成立しない場合があります。ローカルでトレイから完全に停止 → exe を差し替え → 初回起動、の順で進めてください。

そのため、**v0.9.2 以前から更新した直後の初回起動では、`gateway policy changed or incomplete` というエラーで起動が止まることがあります**。既存の状態はあるのに固定記録がまだ無いためで、想定された動作です。あわてず、以下の手順でローカル確認を行ってください。

1. 起動エラーに表示される設定ファイルのパスが、意図した設置場所のものか確認します。
2. `config/gateway.json` を開き、許可リスト（`security.allowed_tailscale_users` / `security.approver_tailscale_users`）、登録済み端末、承認リスナーの設定、旧承認のモードと期限が、意図したポリシーと一致するか照合します。**許可リストが空だとログイン制限が無くなります。** 中身を照合せずに確認を済ませることはしないでください。
3. 変更に心当たりがない、または想定と違う場合は、確認を書き込まず、元のファイル（`gateway.json` と状態フォルダ一式）を復元して原因を確認してください。
4. 照合して問題ない場合に限り、起動エラーに表示される `confirm <digest>` の行そのものを、**起動エラーに表示される実際の状態フォルダのパス**にある `gateway-policy.json` の中身として書き込みます（ファイルが無ければ新規作成。引用符なし、UTF-8・BOM なしで保存）。ポリシー記録の置き場は既定の `%LOCALAPPDATA%\tsgateway\` と決め打ちせず、エラー表示の実際のパスを優先してください。その後再起動すると、確認済みのポリシーが記録されます。

詳細な手順と背景は [検証済み承認経路の運用手順](docs/verified-approver-ingress.md#local-policy-review-at-startup) の「Local policy review at startup」を参照してください。状態のバックアップでは、`gateway-policy.json` と `legacy-approval-manage` / `legacy-approval-shell` を一緒に保管してください。

---

## CLI オプション（メンテナンス・デバッグ用）

通常運用では引数なしでダブルクリック起動します。CLI から以下を実行することもできます。

```powershell
.\dist\tsgateway.exe --console     # トレイなしでコンソール起動
.\dist\tsgateway.exe --version     # バージョン表示
.\dist\tsgateway.exe --token-path  # マスタートークンのファイルパス表示
.\dist\tsgateway.exe --init-token  # マスタートークンを明示初期化（既存時は上書きしない）
```

---

## テスト

```bash
go vet ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go vet ./...
go test -race -v ./...
```

---

## リポジトリ構成と関連ドキュメント

- [`cmd/tsgateway/`](cmd/tsgateway/main.go) — エントリーポイント
- [`internal/`](internal/) — 認証・監査・設定・ゲートウェイ・承認インレス・`/shell`・自己再起動・トレイ・管理 Web UI
- [`config/gateway.json`](config/gateway.json) — ゲートウェイ基本・セキュリティ・`/shell` 既定設定
- [API 仕様とエラー](docs/api.md)
- [iPhone 承認フロー・ショートカット設定・緊急停止手順](docs/iphone-approval.md)
- [検証済み承認経路の運用手順](docs/verified-approver-ingress.md)
- [設計・セキュリティモデル](docs/design.md)
- [Tailnet 接続と AI エージェントからの確認手順（構成例）](docs/tailnet-and-muse.md)
