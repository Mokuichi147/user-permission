# UserPermission

![Crates.io License](https://img.shields.io/crates/l/user-permission?cacheSeconds=0)
![Crates.io Version](https://img.shields.io/crates/v/user-permission?cacheSeconds=0)

ユーザーとグループを管理するための非同期 Rust ライブラリです。

- **コア (`user-permission-core`)**: tokio + sqlx(SQLite) + argon2 + jsonwebtoken
- **サーバー (`user-permission`)**: axum で実装した REST API ライブラリ + `user-permission` CLI
- **リレー**: ローカル SQLite と中央サーバーを同じインターフェースで切り替え可能

## インストール

```bash
cargo add user-permission-core   # コア (DB / 認証 / JWT) のみ
cargo add user-permission        # axum ルーターを別アプリに組み込む
cargo install user-permission    # 単体サーバーとしてインストール
```

## 使い方

### コアだけ使う (`user-permission-core`)

```rust
use std::time::Duration;
use user_permission_core::Database;

#[tokio::main]
async fn main() -> user_permission_core::Result<()> {
    // パスを渡すとローカル SQLite、URL を渡すと HTTP 中継になる
    let db = Database::open("app.db", Some("secret.key")).await?;

    // 最初に作成したユーザーは自動的に管理者になる
    let alice = db.users().create("alice", "s3cret-pass", "Alice", None).await?;
    let token = db
        .login("alice", "s3cret-pass", Duration::from_secs(3600))
        .await?
        .expect("credentials");
    println!("token = {token}");

    let editors = db.groups().create("editors", "Editors", false, None).await?;
    db.groups().add_user(editors.id, alice.id, None).await?;

    Ok(())
}
```

### axum ルーターを別アプリに組み込む (`user-permission`)

```rust
use user_permission::{build_app, WebConfig};
use user_permission_core::Database;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let db = Database::open("app.db", Some("secret.key")).await?;
    let app = build_app(db, WebConfig { api_prefix: "/api".into(), ..Default::default() });
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8001").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

### サーバー単体起動 (CLI)

```bash
cargo install user-permission
user-permission create-admin --username admin   # 最初の管理者を作成（パスワードは対話入力）
user-permission serve --host 0.0.0.0 --port 8001 --prefix /api --webui
```

`create-admin` は、有効な管理者がまだいないときだけ成功します。標準入力が端末でない場合は
1 行をパスワードとして読みます。指定したユーザーが既に存在する場合は、パスワードを変えずに
管理者へ昇格するので、管理者を失った DB の復旧にも使えます。`--database` は `serve` と同じ値を指定してください。

`serve` のオプション:

| オプション | デフォルト | 説明 |
|---|---|---|
| `--host` | `127.0.0.1` | バインドアドレス |
| `--port` | `8000` | バインドポート |
| `--database` | `user_permission.db` | SQLiteデータベースのパス |
| `--secret` | `secret.key` | シークレットキーファイルのパス |
| `--prefix` | (なし) | APIルートプレフィックス（例: `/api`） |
| `--webui` | 無効 | Web管理画面（HTMX+Tailwind）を有効化 |
| `--webui-prefix` | `/ui` | 管理画面のURLプレフィックス |
| `--cookie-secure` | 無効 | セッションCookieに `Secure` 属性を付与（HTTPS運用時は必ず有効化） |
| `--password-min-len` | `8` | パスワードの最小文字数 |
| `--allow-registration` | 無効 | 認証なしのユーザー登録（`POST /users` と WebUI の登録画面）を受け付ける |

`--allow-registration` を付けても、有効な管理者がいない間は登録を拒否します。最初のユーザーが
管理者になるため、先に登録した第三者に乗っ取られるのを防ぐためです。

### リレー（中継）

`Database::open()` はターゲット文字列の形で backend を自動的に振り分けるので、
ローカル SQLite と中央サーバーを同じインターフェースで切り替えられます。

```rust
use user_permission_core::Database;

// ファイルパス → ローカル SQLite（secret は JWT 署名鍵のパス）
let db = Database::open("app.db", Some("secret.key")).await?;

// URL → リモートサーバーへ HTTP 中継（署名鍵はサーバーが持つため secret は None）
let db = Database::open("http://localhost:8001", None).await?;

// リレー先へログインすると以後のリクエストにトークンが自動付与される
let _token = db.login("alice", "s3cret-pass", std::time::Duration::from_secs(3600)).await?;
```

backend が確定している場合は `Database::open_local()` / `Database::open_relay()` も使えます。

### ユーザー ID と server_id

ユーザー ID は **UUID v7**(`uuid::Uuid`)です。API・JWT の `sub`・DB 上のすべてで
文字列表現(ハイフン付き36文字)を使います。

各サーバー(=各データベース)は初回起動時に固有の **server_id**(UUID)を生成して
`meta` テーブルに永続化し、発行する JWT の `iss` クレームに埋め込みます。検証時は
`iss` の一致が必須のため、同じ署名鍵を使い回した別サーバーのトークンでも拒否されます。
server_id は認証不要の `GET /server-info` と `POST /token` のレスポンスで取得できます。

リレークライアントは初回応答の server_id を pin し、以後の応答と不一致なら内部トークンを
破棄して `Error::RelayServerMismatch` を返します。接続先の切り替え・すり替わりを確実に
検出したい場合は、取得済みの server_id を永続化して `Database::open_relay_pinned()` に
渡してください。

```rust,ignore
let db = Database::open_relay("http://central:8001")?;
let server_id = db.server_id().await?; // 永続化しておく

// 次回以降: 別サーバーにすり替わっていればログイン時点でエラーになる
let db = Database::open_relay_pinned("http://central:8001", &server_id)?;
```

**旧バージョン(連番 i64 の id)からの移行**: 既存 DB は起動時に自動でテーブルを再構築し、
全ユーザーへ UUID を割り当てます(グループ所属も引き継がれます)。実行前に
`<db>.pre-uuid.bak` へバックアップが作成されます。旧形式の JWT(数値 sub・`iss` なし)は
すべて無効になるため、全ユーザーの再ログインが必要です。旧クライアントと新サーバーの
混在は動作しません。

### トークンの失効

発行済みトークンはユーザーごとの `token_version` 方式で失効できます。JWT には発行時点の
バージョンが `ver` クレームとして埋め込まれ、検証時に DB の現在値と一致しない場合は
無効扱いになります。

- `db.revoke_tokens(user_id)` / `POST /users/{id}/revoke-tokens` で、
  そのユーザーの発行済みトークンをすべて失効
- パスワード変更・アカウント無効化・WebUI からのログアウトでも自動的に失効
- サービスクライアントのトークンは、クライアントの削除または有効期限切れで失効

権限はトークンに含めず検証のたびに DB から求めるため、権限の付与・剥奪は失効操作を
しなくても発行済みのトークンにすぐ反映されます。

トレードオフ: 失効の単位はユーザー全体で、トークン個別の失効はできません（ログアウトは
そのユーザーの全セッション・全トークンを無効化します）。検証のたびに SQLite への軽い
参照が1回増えますが、deny-list 方式と違い失効レコードの掃除が不要で、サーバー側に増える
状態はユーザー行の整数1つだけです。

### ログイン試行のレート制限

ログイン（`POST /token` の password / client_credentials 両グラント、および WebUI の
ログイン）は、同一ユーザー名（またはクライアントID）での連続失敗が
`WebConfig::login_max_failures` 回（デフォルト 5 回）に達すると、
`WebConfig::login_lockout`（デフォルト 5 分）の間 `429 Too Many Requests` で
拒否されます。成功するとカウントはリセットされます。失敗は `tracing` の
warn レベルで記録されます。`login_max_failures: 0` で無効化できます。

カウンタはプロセス内メモリ上にあるため、複数インスタンス構成では
インスタンスごとに独立して数えられる点に注意してください。

### パスワードポリシー

パスワードを設定するすべての経路（作成・更新・WebUI の登録／変更／リセット）で、
core 層の共通バリデーションが適用されます。

- 最小長は既定 8文字（`MIN_PASSWORD_LEN`）、`PasswordPolicy` で変更可能
- 1024バイト以下（`MAX_PASSWORD_LEN`、こちらは固定の安全上限で変更不可）
- `password` や `12345678` などのよくあるパスワードは長さを満たしても拒否

違反時は `Error::WeakPassword`（REST API では `400 Bad Request`）が返ります。
`user_permission_core::validate_password()` で既定ポリシーの事前チェックもできます。

最小長を変えたい場合は `Database::open_local_with_policy()` に `PasswordPolicy` を渡します。

```rust
use user_permission_core::{Database, PasswordPolicy};

let policy = PasswordPolicy { min_len: 12 };
let db = Database::open_local_with_policy("app.db", Some("secret.key"), policy).await?;
```

CLI サーバーでは `--password-min-len`（既定 8）で指定できます。

```bash
user-permission serve --password-min-len 12
```

リレー backend ではポリシーは中央サーバー側が権威を持ち、クライアント側では
チェックしません（サーバーの `POST /users` / `PATCH /users/{id}` が拒否します）。

### 暗号とポスト量子暗号への対応

| 用途 | 方式 |
|------|------|
| リレー先への HTTPS 接続 | rustls + aws-lc-rs、TLS 1.3 のみ。鍵交換はポスト量子ハイブリッド方式 `X25519MLKEM768` を最優先で提示し、接続先が未対応なら従来の X25519 / ECDHE で接続 |
| アクセストークン（JWT） | HMAC-SHA512（HS512）で発行。`secret.key` を自動生成する場合は 256 ビットのランダム鍵 |
| パスワード・サービスクライアントの secret | Argon2 ハッシュ |

公開鍵暗号を使うのはリレー先への TLS 接続だけで、JWT とパスワードは共通鍵方式・ハッシュです。

リレーの通信路にはパスワード・クライアント secret・トークンが流れるため、通信を記録しておき
将来解読する攻撃（harvest now, decrypt later）への対策として、ハイブリッド鍵交換を使います。
暗号プロバイダはリレー用クライアントにだけ渡し、プロセス全体の既定プロバイダ
（`rustls::crypto::CryptoProvider::install_default`）は変更しません。
ハイブリッド鍵交換は TLS 1.3 でしか使えないため、TLS 1.2 にしか対応しないリレー先には接続できません。

JWT は以前のバージョンでは HS256 で発行していました。移行措置として HS256 のトークンも
検証では受け入れるため、アップデート前に発行されたトークンは有効期限まで使えます。

サーバー本体（`user-permission serve`）は平文 HTTP で待ち受けます。外部に公開する場合は
リバースプロキシで TLS を終端し、TLS 1.3 と `X25519MLKEM768` などのハイブリッド鍵交換を
有効にしてください。

## REST API

「必要な権限」の意味は[権限](#権限)を参照してください。`admin` はすべての操作ができます。

| メソッド | パス | 説明 | 必要な権限 |
|---|---|---|---|
| POST | `/token` | ログイン（`password` / `client_credentials` grant）。`server_id` を含む | 認証不要 |
| GET | `/server-info` | サーバー識別子（`server_id`）を返す | 認証不要 |
| POST | `/introspect` | トークンの持ち主と現在の権限を返す（`{server_id, principal, permissions}`）。`?app=wiki` でそのアプリの権限だけに絞る | ログインのみ |
| GET | `/me` | 現在のユーザー情報（`is_admin` と `permissions` を含む） | ログインのみ |
| POST | `/users` | ユーザー作成 | `users:write`（`--allow-registration` 時は認証不要） |
| GET | `/users` | ユーザー一覧（`?username=...` で完全一致検索） | `users:read`（なければ自分だけを返す） |
| GET | `/users/{id}` | ユーザー取得 | 本人 or `users:read` |
| PATCH / DELETE | `/users/{id}` | ユーザー更新 / 削除 | 本人 or `users:write`※ |
| POST | `/users/{id}/revoke-tokens` | 発行済みトークンを全失効 | 本人 or `users:write`※ |
| GET | `/users/{id}/groups` | 所属グループ一覧 | 本人 or `users:read` |
| GET | `/users/{id}/permissions` | 有効な権限の一覧 | 本人 or `users:read` |
| POST | `/groups` | グループ作成 | `groups:write` |
| GET | `/groups` | グループ一覧 | `groups:read`（なければ所属グループだけを返す） |
| GET | `/groups/{id}` | グループ取得 | メンバー or `groups:read` |
| PATCH / DELETE | `/groups/{id}` | グループ更新 / 削除 | `groups:write`※ |
| GET | `/groups/{id}/members` | メンバー一覧（`role` を含む） | メンバー or `groups:read` |
| POST | `/groups/{id}/members` | メンバー追加（`user_id` か `username` を指定） | manager or `groups:write`※ |
| PUT | `/groups/{id}/members/{user_id}` | 役割の変更（`{"role": "manager"}`） | `groups:write`※ |
| DELETE | `/groups/{id}/members/{user_id}` | メンバー削除 | manager or `groups:write`※ |
| GET | `/groups/{id}/permissions` | グループに付与された権限 | メンバー or `groups:read` |
| PUT / DELETE | `/groups/{id}/permissions/{permission}` | 権限の付与 / 剥奪 | アプリ権限: `groups:write`※、システム権限: `admin` |
| GET | `/permissions` | 付与できるすべての権限 | `groups:read` |
| GET | `/apps`、`/apps/{key}`、`/apps/{key}/permissions` | アプリとその権限の参照 | `groups:read` |
| PUT / DELETE | `/apps/{key}` | アプリの登録・更新 / 削除 | `admin` |
| PUT | `/apps/{key}/permissions` | アプリの権限一覧を置き換え | `admin` |
| POST / GET | `/service-clients` | サービスクライアント作成（secret を返却） / 一覧 | `admin` |
| DELETE | `/service-clients/{id}` | サービスクライアント削除 | `admin` |
| POST | `/service-clients/{id}/rotate` | secret の再生成 | `admin` |

※ 対象がシステム権限を持つグループ、またはそのメンバーの場合は `admin` が必要です。

権限が足りない場合は `403 Forbidden`、有効な管理者が 1 人もいなくなる操作（最後の管理者の
削除・無効化・降格など）は `409 Conflict` になります。

## 権限

権限は**グループに付与**し、ユーザーは所属グループの権限をすべて合わせて持ちます。
種類は次の 2 つで、名前に `/` を含むかどうかで区別します。

| 種類 | 例 | 定義するもの | 意味 |
|---|---|---|---|
| システム権限 | `users:write` | UserPermission（固定） | UserPermission 自身の管理 |
| アプリ権限 | `wiki/page.edit` | 各アプリ（登録制） | アプリが自由に決める |

### システム権限

| 権限 | できること |
|---|---|
| `users:read` | 全ユーザーの閲覧 |
| `users:write` | ユーザーの作成・編集・削除（`users:read` を含む） |
| `groups:read` | 全グループ・アプリ・権限一覧の閲覧 |
| `groups:write` | グループの作成・編集・削除、メンバー管理、アプリ権限の付与（`groups:read` を含む） |
| `admin` | すべてのシステム権限に加え、システム権限の付与、アプリとサービスクライアントの管理 |

システム権限を持つグループとそのメンバーは `admin` だけが変更できます。`users:write` や
`groups:write` を委譲された人が、管理者のパスワードを変えたり自分を管理者グループに入れたり
して昇格することはできません。`admin` はアプリ権限を含まないため、管理者がアプリを使う場合も
アプリ権限を付与してください。

API の `is_admin`（ユーザー・グループ）は、`admin` 権限の有無を表す派生値です。

### グループの manager

グループのメンバーには `member` / `manager` の役割があります。`manager` は、システム権限が
なくても自分のグループのメンバーを追加・削除できます。役割の変更と権限の付与はできません。

### アプリ権限を使う

1. **登録**: アプリと権限を登録します（WebUI の「アプリ」、または `admin` のトークンで API）。

   ```bash
   curl -X PUT "$BASE/apps/wiki" -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' -d '{"description": "社内 Wiki"}'
   curl -X PUT "$BASE/apps/wiki/permissions" -H "Authorization: Bearer $TOKEN" \
     -H 'Content-Type: application/json' \
     -d '[{"name": "wiki/page.view", "description": "閲覧"}, {"name": "wiki/page.edit", "description": "編集"}]'
   ```

   `PUT` は何度実行しても同じ結果になるので、デプロイ時に毎回実行できます。一覧から外した
   権限は削除されますが、まだ付与されている権限を外そうとすると `409 Conflict` になります。
   アプリを削除すると、その権限と付与もすべて消えます。

2. **付与**: グループに付与します（WebUI のグループ詳細、または API）。

   ```bash
   curl -X PUT "$BASE/groups/2/permissions/wiki/page.edit" -H "Authorization: Bearer $TOKEN"
   ```

3. **判定**: アプリは、ユーザーから受け取ったトークンで権限を確認します。

   ```rust,ignore
   let db = Database::open("http://central:8001", None).await?;

   match db.resolve_access(&token).await? {
       Some(access) if access.can("wiki/page.edit") => { /* 許可 */ }
       Some(_) => { /* 403: 権限がない */ }
       None => { /* 401: トークンが無効 */ }
   }
   ```

   Rust 以外からは `POST /introspect` の `permissions` を参照してください。未登録の名前や
   打ち間違えた名前は単に「権限なし」になります。

同じプロセスに組み込む場合は `db.apps().put()` と `db.apps().set_permissions()` を起動時に
呼べます。「この記事は作成者だけが編集できる」のような個別データごとの判定は、アプリ側で
行ってください。

### サービスクライアント

バッチや他サーバーなど、ユーザーではない呼び出し元には `client_credentials` 用の
サービスクライアントを使います。持てるのは `users:read` / `groups:read` とアプリ権限だけで、
UserPermission のデータを変更することはできません。

### 運用上の注意

- `groups:write` を持つ人は、アプリ権限を自分の所属グループにも付与できます。どのアプリの
  権限でも扱えるため、信頼できる人にだけ付与してください
- `users:write` を持つ人は、システム権限を持たないユーザーのパスワードを変更できるため、
  そのユーザーとしてログインできます
- アプリが `/introspect` の結果をキャッシュすると、その間は権限の剥奪が反映されません
- ユーザートークンに宛先の区別はなく、同じサーバーを使うどのアプリでも有効です。トークンを
  受け取ったアプリはそのユーザーとして振る舞えるため、信頼できないアプリには渡さないでください

### 以前のバージョンからの移行

既存の DB は起動時に自動で移行します。`groups.is_admin` が立ったグループには `admin` 権限を
付与し、列を削除します。実行前に `<db>.pre-permissions.bak` へバックアップを作成します。
以前のバージョンに戻す場合は、必ずこのバックアップを使ってください。移行後の DB も以前の
バージョンで開けてしまいますが、管理者が 1 人もいない状態に見えます。

発行済みのトークンはそのまま使えます。次の動作が変わります。

- `POST /users` と WebUI の登録画面は、既定で認証なしでは使えません。以前と同じく誰でも
  登録できるようにするには `--allow-registration`（組み込みでは `WebConfig::allow_registration`）
  を指定してください
- 最初の管理者は `create-admin` で作成します。core の `users().create()` を直接呼ぶ場合は、
  これまでどおり最初のユーザーが管理者になります
- JWT の `is_admin` クレームは廃止しました。`/me` または `/introspect` を参照してください
- 有効な管理者がいなくなる操作は `Error::LastAdmin`（`409 Conflict`）で失敗します
- リレー先が以前のバージョンの場合、`resolve_access()` は「権限なし」ではなくエラーを
  返します。サーバーを先に更新してください

## データベーススキーマ

| テーブル | 説明 |
|---|---|
| `users` | ユーザー情報（`username` は UNIQUE） |
| `groups` | グループ情報（`name` は UNIQUE） |
| `user_groups` | グループのメンバーと役割（`role` は `member` / `manager`） |
| `apps` | 権限を登録したアプリ |
| `permissions` | 付与できる権限（システム権限は `app_key` が NULL） |
| `group_permissions` | グループに付与した権限 |
| `service_clients` | サービスクライアント（secret は Argon2 ハッシュ） |
| `meta` | `server_id` などサーバー固有の値 |

ユーザー・グループ・アプリを削除すると、関連するレコードも自動的に削除されます（CASCADE）。

## 開発

```bash
cargo test --workspace
cargo build --release
```

## ライセンス

MIT OR Apache-2.0
