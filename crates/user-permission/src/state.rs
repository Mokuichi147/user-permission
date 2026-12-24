use std::time::Duration;

use user_permission_core::Database;

use crate::login_guard::LoginGuard;

#[derive(Clone)]
pub struct WebConfig {
    pub api_prefix: String,
    pub webui_prefix: String,
    pub webui_enabled: bool,
    pub token_expires: Duration,
    pub webui_token_expires: Duration,
    /// WebUI のセッション Cookie に `Secure` 属性を付ける。HTTPS で運用する
    /// 場合は必ず有効にすること。`http://localhost` などの開発環境では
    /// Cookie が送信されなくなるため既定は無効。
    pub cookie_secure: bool,
    /// 同一ユーザー名（またはサービスの client_id）で連続してログインに
    /// 失敗できる回数。超えると `login_lockout` の間ロックされる。
    /// 0 でレート制限を無効化。
    pub login_max_failures: u32,
    /// ロックアウトの継続時間。
    pub login_lockout: Duration,
    /// 認証なしのユーザー登録 (`POST /users` と WebUI の登録画面) を受け付ける。
    /// 既定は無効。有効にしても、管理者がまだいない間は受け付けない。最初の
    /// ユーザーは管理者になるため、先に登録した他人に乗っ取られるのを防ぐ。
    pub allow_registration: bool,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            api_prefix: String::new(),
            webui_prefix: "/ui".to_string(),
            webui_enabled: false,
            token_expires: Duration::from_secs(3600),
            webui_token_expires: Duration::from_secs(86_400),
            cookie_secure: false,
            login_max_failures: 5,
            login_lockout: Duration::from_secs(300),
            allow_registration: false,
        }
    }
}

pub struct AppState {
    pub db: Database,
    pub config: WebConfig,
    pub login_guard: LoginGuard,
}

impl AppState {
    pub fn new(db: Database, config: WebConfig) -> Self {
        let login_guard = LoginGuard::new(config.login_max_failures, config.login_lockout);
        Self {
            db,
            config,
            login_guard,
        }
    }

    /// 認証なしのユーザー登録を今受け付けてよいか。
    pub async fn registration_open(&self) -> Result<bool, user_permission_core::Error> {
        Ok(self.config.allow_registration && !self.db.needs_admin_bootstrap().await?)
    }
}
