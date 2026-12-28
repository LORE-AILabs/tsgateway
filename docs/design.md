# 設計とセキュリティモデル

## 1. 全体構成

本ゲートウェイは **CGO 不使用（`CGO_ENABLED=0`）** で単一 Windows 実行ファイル `tsgateway.exe` にコンパイルされます。

- **境界 1（Tailnet ネットワーク層）**: Tailscale Grants で許可ノード（Muse Secure VM）のみ Windows の TCP `8443` へ接続許可。Tailscale Serve が TLS 終端し `127.0.0.1:18789` へ転送（Funnel 不使用）。承認経路には検証済み承認インレス（`docs/verified-approver-ingress.md`）による専用 Tailscale ノード＋ループバック mTLS 中継も利用可能。
- **境界 2（Gateway API・`127.0.0.1:18789`）**:
  - Windows `SO_EXCLUSIVEADDRUSE` 付きで `127.0.0.1` に排他バインド。
  - 定数時間 Bearer 認証（マスタートークン + SHA-256 ハッシュ保存のスコープ付きトークン + 任意の `Tailscale-User-Login` 許可リスト + Approver 専用の `approver_tailscale_users` 許可リストおよび検証済み承認端末リスト）。`approve:manage`・`approve:shell`・`shell`・`restart` 等の厳格スコープはマスタートークンや `*` スコープからの暗黙継承を禁止（`restart` のみ `master` または単独 `restart` を許可）。
  - `ReadHeaderTimeout`・`MaxHeaderBytes`・`MaxBytesReader`・同時接続スロット上限により Slowloris と接続枯渇を防御。`/manage/disable`・`/shell/disable`・`/approvals/disable` は通常スロットと分離した緊急停止専用枠で処理。
- **境界 3（ローカル専用管理 Web UI・`127.0.0.1:0`）**:
  - Gateway ポート (`18789`) とは完全に別ソケットのランダムなループバックポートで待受するため、Tailscale Serve 経由では到達不能（起動時に内部予約ポートとして自動登録され、`/manage/status` には露出しない）。
  - トレイから開くたびに 1 回限り・60 秒失効のワンタイムコードを発行し、`HttpOnly; SameSite=Strict` Cookie へ交換（ブラウザ履歴に再利用可能な秘密情報を残さない）。全変更 API で `X-CSRF-Token` 必須・厳格 CSP 適用。
- **境界 4（ローカルファイル・監査ログ）**:
  - `%LOCALAPPDATA%\tsgateway` 配下のトークン・設定・監査ログは Windows では Win32 `SetNamedSecurityInfoW`（所有者＋SYSTEM 限定の保護 DACL、外部プロセス不使用）で保護。
  - `audit.jsonl`（ローテーション 2 MiB × 5）へ全認証失敗・API メタデータ・ON/OFF・承認リクエスト履歴・自己再起動履歴を記録（トークン・ファイル本文は非記録）。

## 2. ゲート制御と `/shell` 隔離設計

- **Muse 管理ゲート (`/manage`) と iPhone 承認フロー**: 初期状態・起動時は常に OFF（例外は後述のローカル限定の自動有効化設定のみ）。ローカル操作（トレイ／管理画面）または **Muse からの保留リクエスト（既定 15 分で失効、`shell` も 15 分に統一）に対する iPhone からの直接承認（`approve:manage` 専用トークン・Muse 非経由）** によって ON になり、明示停止（iPhone `POST /manage/disable`・統合 `POST /approvals/disable`・PC OFF・Panic OFF・Gateway 再起動）まで有効を維持します（稼働時間窓なし）。`POST /manage/restart` もこの `/manage` ゲート下で提供し、旧 `restart` トークン・`/system/restart` は互換レイヤとして維持します。変更・承認・却下・停止のたびに監査ログとトレイ通知を出します。
- **ローカル PC シェル権限 (`/shell`) の格の分離と隔離設計**:
  - `/manage` とは認証トークン（`shell` / `approve:shell`、マスタートークン・`*` 非継承）、ゲート状態、承認ショートカット、ログ粒度を完全に分離し、`/manage` からは `/shell` の設定・有効化に一切触れられません。
  - **専用標準ユーザー限定**: Win32 `CreateProcessWithLogonW(..., LOGON_WITH_PROFILE, lpEnvironment=NULL)` ＋ Windows Credential Manager により、`Administrators`・UAC 昇格可能アカウント・Gateway 実行ユーザーと同一アカウントを実行前に強制拒否（Fail-Closed）します。別 SID 実行により `%LOCALAPPDATA%\tsgateway`（トークン・監査ログ・transcript）へのアクセスも NTFS ACL で OS レベル遮断されます。また環境ブロック構築を Secondary Logon サービス（`seclogon`）へ委譲することで、Gateway の環境変数を引き継がず、バックグラウンドジョブ稼働中で対象ユーザーのプロファイルハイブ（`HKEY_USERS\<SID>`）がマウントされた状態でも後続 `/shell/exec` が安全に実行できます。
  - **全文 Transcript 必須（Fail-Closed）**: 実行前（`phase: "start"`）と実行後（`phase: "finish"`）の 2 段階でコマンド全文・標準出力・標準エラーを `shell-transcripts/transcript-YYYY-MM-DD.jsonl` へ `fsync` 追記します。書込に失敗した場合はコマンドを実行しません。
  - **2 層 Job Object・起動予約（Admission）と確実な停止確認**: ブロッキング I/O（transcript 書込・`CreateProcessWithLogonW`）に入る前に共有状態上で起動予約とバックグラウンド上限枠を原子的に確保し、緊急停止時は全予約を即取消、`CREATE_SUSPENDED` → `AssignProcessToJobObject(KILL_ON_JOB_CLOSE)` 後も `ResumeThread` 直前に再検証します。停止時は `QueryInformationJobObject` で Job Object 内の全子プロセス終了（`ActiveProcesses == 0`）を確認してから完了扱いとし、未確認が残る場合はサーバー側で自動再試行を継続しつつ `/shell/status`・`/shell/requests`・トレイ橙表示で可視化し、復旧完了までゲート再オープンを拒否します。
- **4 層緊急停止（必須要件）**: (1) iPhone からの直接 `POST /shell/disable` / `POST /manage/disable`（Muse 非経由・`/shell` は起動予約取消＋全 Job Object の強制終了と転送キャンセルを要求、ゲート閉鎖成功時は HTTP 200 のまま未確認残存・残ジョブ ID・エラーを本文で通知）、(2) Windows トレイ／管理画面の Panic OFF（両ゲートを閉じ、ジョブと転送の停止を要求。トレイ表示は稼働中シアン、停止未確認などの過渡状態は橙、実エラー時のみ赤）、(3) Tailscale 自体の切断（Serve がループバック限定・Funnel 不使用）、(4) 専用標準ユーザー（`muse-shell`）のアカウント無効化。

- **起動時の自動有効化（ローカル限定のオプトイン）**: 所有者はローカル管理 UI からのみ、`startup.json` の `auto_enable_shell` / `auto_enable_manage`（いずれも既定 `false`）を設定できます。通常起動時、設定が ON のゲートは承認リクエストを介さず有効化されますが、通常の有効化と同一の検証（`/shell` は専用標準ユーザーと作業ディレクトリ登録の検証、`/manage` は設定検証）を全て通過した場合に限ります。検証に失敗した場合は OFF のままとなり、成否はいずれも監査ログへ出所 `startup_auto_enable` として記録されます。リモート経路からはこの設定を読み書きできません。Panic OFF や明示的な disable は実行時状態だけを変え、次の通常起動時には保存済みの設定が適用されます。
  - **リモート再起動**（`POST /manage/restart`・`POST /system/restart`）では、親 PID と継承したハンドルまたはパイプを確認した後継プロセスは `auto_enable_shell` を適用せず、再起動前の状態や `force` にかかわらず `/shell` を OFF で起動します。再度 ON にするにはローカル操作または承認端末からの直接承認が必要です。`auto_enable_manage` は通常起動時と同じ検証を経て独立に適用します。

## 3. 永続化とクリーン終了

- **状態ファイル**: ローカル専用 `shell.json`、`shell-workdir.json`、`token`、`tokens.json`、`audit.jsonl`、`gateway.log`、および `shell-transcripts/transcript-YYYY-MM-DD.jsonl` を所有者限定 DACL 配下へ永続化します。
- **トレイ終了**: Win32 `WM_QUERYENDSESSION` / `WM_ENDSESSION` および右クリック「終了」時に、まず HTTP サーバー群を最大 10 秒の猶予で `Shutdown` し、`/shell` の全 Job Object を強制終了してからトレイアイコンを削除するため、アイコン無しプロセスや孤児プロセスが裏に残留しません。
