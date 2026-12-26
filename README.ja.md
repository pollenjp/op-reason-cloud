# op-reason-cloud

English: [README.md](README.md)

> **非公式の道具です。** op-reason-cloud は個人のプロジェクトであり、1Password (AgileBits Inc.)、Amazon Web Services、Google Cloud が制作・承認・サポートするものではありません。1Password は AgileBits Inc. の商標です。AWS および Amazon Web Services は Amazon.com, Inc. の商標です。Google Cloud は Google LLC の商標です。

`op-reason-cloud` は、**1Password** と **[op-reason](https://github.com/pollenjp/op-reason)** に連携する Rust 製の **AWS・GCP 短命認証ブローカー**です。

標準のクラウド CLI ログイン（`aws sso login`、`aws login`、`gcloud auth login`、`gcloud auth application-default login`）は、再利用可能なリフレッシュトークンや署名秘密鍵をホームディレクトリ配下に平文保存します。AI コーディングエージェントや自動化ツールが同じユーザーセッションで動く環境では、ローカルの任意のプロセスがこれらのファイルを無断で読み取り、長期認証情報を持ち出せてしまうリスクがあります。

`op-reason-cloud` は元鍵を 1Password に閉じ込め、呼び出し元ごとに理由付きの `op-reason` 承認窓を挟んだうえで、トークン更新・DPoP 署名・サービスアカウント（SA）impersonation を**ブローカー内部で完結**させ、対象プロセスには短命アクセストークンまたは一時 STS クレデンシャルだけを供給します。

## 主な特徴

- **ローカルに平文シークレットを残さない**: `config.toml` に書けるのは `op://vault/item/field` 参照と非秘密メタ情報のみ。平文シークレットは読み込み時に拒否します。
- **`op-reason` による理由付きの呼び出し単位承認**: `OPREASON_CLOUD_REASON`（`op-reason` のフックが渡す `pct:` パーセント符号化 UTF-8 形式に対応）と `OPREASON_CLOUD_REASON_SOURCE`、呼び出し元プロセス情報を収集して `op-reason` へ渡します。
- **AWS SSO（主軸）+ AWS Login 対応**:
  - `aws-sso`: 期限切れの SSO OIDC トークンを `CreateToken` で更新し、`sso:GetRoleCredentials` で一時 STS クレデンシャルを取得して `credential_process` Version 1 JSON を出力します。
  - `aws-login`: 1Password 上の P-256 秘密鍵（`dpopKey`）で RFC 9449 ES256 DPoP JWT を生成し、AWS Sign-In `CreateOAuth2Token` で 15 分の短命 STS クレデンシャルを取得します。更新時にローテーションされた新しい `refreshToken` は**デーモンのメモリ上にセッション寿命（最大 12 時間）だけ保持**し（破棄時に `zeroize` で消去）、毎回 1Password に書き戻しません。
- **GCP OAuth + SA impersonation 対応**:
  - 1Password の OAuth `refresh_token` からブローカー内でユーザーの短命トークンを取得します。
  - `impersonate_service_account` を指定した場合、続けて IAM Credentials API (`:generateAccessToken`) で対象 SA の短命アクセストークンを発行し、**ユーザー自身の強いトークンは直ちにゼロ化・破棄して子プロセスへ一切渡しません**。
- **クロスプラットフォームな常駐デーモン＋オンデマンドフォールバック**:
  - Linux / macOS: Unix Domain Socket（ディレクトリ `0700`・ソケット `0600`、Linux では `SO_PEERCRED` による同一 UID 検証）。
  - Windows: Named Pipe（`\\.\pipe\op-reason-cloud-<user>`、`reject_remote_clients(true)`）。
  - デーモン未起動時は CLI がオンデマンド実行へフォールバックします（`aws-login` のローテーション保持と同一呼び出し元キャッシュにはデーモン起動を推奨）。
- **将来フロントエンドを見据えた層分離**: トークン交換・承認コアを `op-reason-cloud-core` に分離し、`CredentialFrontend` 境界を用意しています。

## アーキテクチャ

```text
aws / gcloud / terraform (または AI コーディングエージェント)
        |  OPREASON_CLOUD_REASON (平文 または pct:...)
        v
+-------------------------------------------------------------+
| op-reason-cloud (CLI & ローカルデーモン・供給フロントエンド) |
|  - aws-credential-process  (AWS credential_process JSON)    |
|  - gcp-env                 (CLOUDSDK_AUTH_ACCESS_TOKEN /    |
|                             GOOGLE_OAUTH_ACCESS_TOKEN 注入) |
|  - login                   (キャッシュ取込 -> 1Password+消去)|
|  - daemon                  (Unix socket 0600 / Named Pipe)  |
+-----------------------------+-------------------------------+
                              |
                              v
+-------------------------------------------------------------+
| op-reason-cloud-core                                        |
|  - config.toml (op:// 参照のみ) + 呼び出し単位承認キャッシュ  |
|  - OpRunner -> op / op-reason --reason "<理由>"             |
|  - AWS SSO (OIDC + GetRoleCredentials)                      |
|  - AWS Login (RFC 9449 DPoP ES256 + メモリ内ローテーション)  |
|  - GCP OAuth + IAM Credentials SA Impersonation             |
+-------------------------------------------------------------+
```

## インストール

### リリースからインストール (Linux / WSL)

各 GitHub Release では、静的リンクの Linux バイナリ（`op-reason-cloud-x86_64-linux`・`op-reason-cloud-aarch64-linux`）と対応する `.sha256` ファイルを配布しています。配置前に必ず SHA-256 を検証してください:

```sh
arch=$(uname -m)   # x86_64 または aarch64
base=https://github.com/pollenjp/op-reason-cloud/releases/latest/download
curl -fLO "${base}/op-reason-cloud-${arch}-linux"
curl -fLO "${base}/op-reason-cloud-${arch}-linux.sha256"
sha256sum -c "op-reason-cloud-${arch}-linux.sha256"
install -m 755 "op-reason-cloud-${arch}-linux" ~/.local/bin/op-reason-cloud
```

### リリースからインストール (Windows)

各 GitHub Release では `op-reason-cloud-x86_64-windows.zip`（`op-reason-cloud.exe`・`skill/SKILL.md`・README・ライセンスを同梱）と `op-reason-cloud-x86_64-windows.zip.sha256` を配布しています。ダウンロード後に SHA-256 を検証し、既定の配置先（`op-reason --settings` が導入済み判定に参照する `%LOCALAPPDATA%\Programs\op-reason-cloud`）へ展開してください:

```powershell
$base = 'https://github.com/pollenjp/op-reason-cloud/releases/latest/download'
$zip = "$env:TEMP\op-reason-cloud-x86_64-windows.zip"
Invoke-WebRequest "$base/op-reason-cloud-x86_64-windows.zip" -OutFile $zip -UseBasicParsing
Invoke-WebRequest "$base/op-reason-cloud-x86_64-windows.zip.sha256" -OutFile "$zip.sha256" -UseBasicParsing
$want = (Get-Content "$zip.sha256").Split(' ')[0]
if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $want) { throw 'the SHA-256 does not match' }
$dest = "$env:LOCALAPPDATA\Programs\op-reason-cloud"
$stage = "$env:TEMP\op-reason-cloud-extract"
Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
Expand-Archive -Path $zip -DestinationPath $stage -Force
New-Item -ItemType Directory -Path $dest -Force | Out-Null
Copy-Item "$stage\op-reason-cloud-x86_64-windows\*" -Destination $dest -Recurse -Force
```

新しい端末から `op-reason-cloud.exe` を実行できるよう、`%LOCALAPPDATA%\Programs\op-reason-cloud` をユーザー環境変数 `PATH` に追加してください。

### ソースからビルド

```sh
cargo install --path crates/op-reason-cloud
```

Nix を使う場合（Linux / macOS）:

```sh
nix develop path:./nix --command cargo build --release --locked
```

動作確認:

```sh
op-reason-cloud --version
```

## 設定 (`config.toml`)

既定の配置先（`OPREASON_CLOUD_CONFIG` 環境変数または `--config` で上書き可能）:

- **Linux / macOS**: `${XDG_CONFIG_HOME:-~/.config}/op-reason-cloud/config.toml`
- **Windows**: `%LOCALAPPDATA%\op-reason-cloud\config.toml`

`config.toml` の例:

```toml
[op]
# 省略時は Windows で op-reason、Linux/WSL で op / op-reason を自動判定
timeout_secs = 600

[broker]
# 同一呼び出し元キャッシュの上限秒数（トークン期限 - 60秒を超えない）
cache_ttl_secs = 300

[profiles.aws-dev]
kind = "aws-sso"
cache_ref = "op://Private/aws-sso-example/cache_json"
region = "ap-northeast-1"
account_id = "123456789012"
role_name = "DeveloperReadOnly"

[profiles.aws-root]
kind = "aws-login"
cache_ref = "op://Private/aws-login-example/cache_json"
region = "us-east-1"
session_max_lifetime_secs = 43200

[profiles.gcp-dev]
kind = "gcp"
credentials_ref = "op://Private/gcp-oauth-example/credentials_json"
impersonate_service_account = "deployer@example-project.iam.gserviceaccount.com"
scopes = ["https://www.googleapis.com/auth/cloud-platform"]
token_lifetime_secs = 3600
quota_project_id = "example-project"
```

## 初回ログインキャッシュの 1Password 取り込み

各クラウド CLI で一時ログインした後、すぐに `op-reason-cloud login` で `op-reason` 経由の 1Password 保存とローカル平文キャッシュのゼロ上書き削除を行います:

```sh
# AWS SSO
aws sso login --profile bootstrap-sso
op-reason-cloud login aws-sso --profile aws-dev

# AWS Login (コンソールログイン)
aws login
op-reason-cloud login aws --profile aws-root

# GCP OAuth
gcloud auth application-default login
op-reason-cloud login gcp --profile gcp-dev
```

明示的にキャッシュファイルを指定する場合は `--from-cache <パス>`、手順だけ確認する場合は `--instructions` を使います。

## 使い方

### ローカルデーモンの起動（推奨）

```sh
op-reason-cloud daemon
```

デーモンを常駐させると次の 2 点が有効になります:
1. 同一呼び出し元プロセス内での短命トークンキャッシュ（連続呼び出し時の重複承認を抑制）。
2. `aws login` の 15 分更新でローテーションされる `refreshToken` のメモリ保持（最大 12 時間、1Password 書き戻しなし）。

### AWS CLI (`~/.aws/config`)

`~/.aws/config` に `credential_process` を設定します:

```ini
[profile aws-dev]
region = ap-northeast-1
credential_process = op-reason-cloud aws-credential-process --profile aws-dev

[profile aws-root]
region = us-east-1
credential_process = op-reason-cloud aws-credential-process --profile aws-root
```

設定後は通常どおり AWS CLI や AWS SDK を実行できます:

```sh
OPREASON_CLOUD_REASON="AWS の呼び出し元アカウントを確認する" \
  aws --profile aws-dev sts get-caller-identity
```

### gcloud CLI

`gcp-env` はシェルを介さず子プロセスへ `CLOUDSDK_AUTH_ACCESS_TOKEN` と `GOOGLE_OAUTH_ACCESS_TOKEN` を直接注入します:

```sh
OPREASON_CLOUD_REASON="example-project の GCS バケット一覧を確認する" \
  op-reason-cloud gcp-env --profile gcp-dev -- gcloud storage ls --project example-project
```

### Terraform (GCP / AWS)

GCP プロバイダは `GOOGLE_OAUTH_ACCESS_TOKEN` を自動で読み取ります:

```sh
OPREASON_CLOUD_REASON="staging 環境の Terraform plan を実行する" \
  op-reason-cloud gcp-env --profile gcp-dev -- terraform plan
```

AWS プロバイダは `profile = "aws-dev"`（または `AWS_PROFILE=aws-dev`）を指定するだけで `~/.aws/config` の `credential_process` が呼ばれます。

### `op-reason` フックとの連携

`op-reason` のコーディングエージェント用 `PreToolUse` フックと併用すると、クラウド CLI コマンド実行時に `OPREASON_CLOUD_REASON`（`pct:` 形式）と `OPREASON_CLOUD_REASON_SOURCE` が自動注入されます。

状態確認（シークレットは一切表示されません）およびエージェント向け手引きの表示:

```sh
op-reason-cloud status
op-reason-cloud skill
```

## ロードマップ（将来の拡張フロントエンド）

v0.1 は元鍵をブローカー外へ出さない**案 A（認証ブローカー型）**を中核としています。`op-reason-cloud-core` はトークン交換コアと供給フロントエンドを `CredentialFrontend` トレイトで分離しており、コアに手を入れずに次の拡張を追加できる構造になっています:

- **案 B — 仮想 FS フロントエンド（FUSE / WinFsp）**: `credential_process` や環境変数注入に対応していないレガシーツール向けに、透過マウントした仮想ファイルへの読み取りを検知して承認・供給する補完フロントエンド。
- **汎用 GCP ADC フロントエンド（プロセス単位 `GCE_METADATA_HOST` プロキシ）**: 任意の GCP SDK（Go / Python / Node.js / Java）が平文 JSON を読まずに標準 ADC 経路で短命トークンを取得できるローカルメタデータプロキシ。

## ライセンス

[MIT](LICENSE-MIT) または [Apache-2.0](LICENSE-APACHE) のデュアルライセンスです。
