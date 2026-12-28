# Tailnet 接続と AI エージェントからの検証手順（構成例）

リモートの AI エージェント（例：Muse の VM）から Windows PC を操作する構成例です。Tailscale Serve（`HTTPS 8443 -> http://127.0.0.1:18789`）を使い、Tailscale Grants ではエージェント側ノードから Windows の TCP `8443` のみを許可します。

## 1. Windows PC 側の起動チェックリスト

1. **`tsgateway.exe` を起動**する（通知領域にアイコンが表示）。
   - 初回のみ、既存の Muse トークンを `%LOCALAPPDATA%\tsgateway\token` へ配置するか、初回起動前に `tsgateway.exe --init-token` で一度だけ表示されるトークン、または起動後に管理画面の **トークン管理** タブで **再生成** してその場で一度だけ表示されるトークンを Muse へ設定します（初回起動時に内部で自動作成されたトークンの平文はファイルに保存されず、後から確認することはできません）。
   - 用途ごとに権限を分離するため、管理画面から `provision`・`restart`・`shell`・`approve:manage`・`approve:shell` スコープのトークンを個別に発行して配布します。
2. **必要なときだけトレイ／管理画面または iPhone 承認で `/manage` や `/shell` を ON にする**（いずれも起動時は既定で OFF。ローカル管理画面で自動有効化を設定した場合に限り、検証を通過したゲートは起動時に自動で ON になります。不要になったら iPhone `disable` または Panic OFF で停止）。

## 2. Muse 側からの疎通・セキュリティ確認コマンド

```sh
base='https://<既存のWindowsのTailnet名>:8443'
header='/path/to/existing/authorization'  # "Authorization: Bearer <token>" の1行

# 1) トークンなしで 401 になること（監査ログにも auth_denied が記録される）
curl --max-time 15 -sS -o /dev/null -w '%{http_code}\n' "$base/system/info"

# 2) プロセス情報確認（master または restart 専用トークンで 200）
curl --max-time 15 -fsS -H "@$header" "$base/system/info"
```

## 3. Muse から `/manage` 承認リクエストを送信する手順

1. Windows 側でトレイを右クリック → **「Muse 設定受付（/manage）を開始」**（または管理画面から ON）にするか、外出時は Muse から `POST /manage/request` を送信して **iPhone ショートカット（`approve:manage` トークン）から直接承認** します（手順詳細は [docs/iphone-approval.md](iphone-approval.md)）。
2. 承認後、Muse 側から `/manage/status` や `/manage/schema` を確認します。
3. 作業が終わったら iPhone の `POST /manage/disable`、または PC トレイ／管理画面／Panic OFF で設定受付を OFF に戻します（OFF 時は `503 remote_config_disabled`）。

```sh
# 1) 外出時は OFF の状態から承認リクエストを作成可能
curl --max-time 15 -fsS -H "@$header" -H 'Content-Type: application/json' \
  -d '{"reason":"状態確認のため","requester":"muse"}' \
  "$base/manage/request"

# 2) 設定受付が OFF の間は 503、承認・ON の間だけ 200
curl --max-time 15 -fsS -H "@$header" "$base/manage/status"
curl --max-time 15 -fsS -H "@$header" "$base/manage/schema"
```

## 4. 境界分離の個別検証

- **Tailnet 側**: 許可外ノードから Windows `8443` へ到達できないこと（iPhone 承認を使う場合は Grants に iPhone → Windows `8443` のみ追加、または [検証済み承認経路](verified-approver-ingress.md) を利用）、Muse から Windows `18789` や管理 UI ポートへ直接到達できないこと。
- **Gateway 側**:
  - トークンなし → `401`
  - `restart` 専用トークンで `GET /manage/status` や `GET /shell/status` → `403 forbidden`
  - `provision` トークンで `GET /system/info` → `403 forbidden`
  - マスタートークン／`provision` トークンで `GET /manage/requests` や `POST /manage/enable` / `/manage/disable` → **`403 forbidden`**
  - `approve:manage` トークンで `GET /system/info` や `GET /manage/status` や `POST /manage/request` → **`403 forbidden`**
  - マスタートークン／`provision`／`approve:manage` で `/shell/*` の全ルート → **`403 forbidden`**
  - `approve:shell` で `POST /shell/exec`、`shell` で `POST /shell/enable` や `POST /shell/disable` → **`403 forbidden`**
  - 保留なし・失効後・消費済み ID での `POST /manage/enable`・`POST /shell/enable` → `404` / `410` / `409` 拒否
  - 設定受付 OFF 時に `GET /manage/status` → `503 remote_config_disabled`、`/shell` OFF 時に `POST /shell/exec` → `503 shell_disabled`
  - iPhone の `POST /shell/disable` とトレイの Panic OFF でゲートが閉じること。ジョブとファイル転送の停止は応答または通知で確認する。
  - Tailscale 切断で通信が遮断され、`Disable-LocalUser -Name muse-shell` で新規ログオンが拒否されること。いずれも既存の非同期・常駐ジョブの終了は保証しません。
  - 管理画面の **監査ログ** タブおよび **シェル設定・Transcript** タブに承認・操作・実行全文が記録され、トークンが含まれていないこと。
