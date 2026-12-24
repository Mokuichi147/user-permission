use std::io::{BufRead, IsTerminal};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use user_permission::{build_app, WebConfig};
use user_permission_core::{Database, PasswordPolicy, MIN_PASSWORD_LEN};

#[derive(Parser)]
#[command(
    name = "user-permission",
    about = "UserPermission - centralized user & group management",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the HTTP server
    Serve {
        /// Bind address
        #[arg(long, default_value = "127.0.0.1")]
        host: String,

        /// Bind port
        #[arg(long, default_value_t = 8000)]
        port: u16,

        /// SQLite database path
        #[arg(long, default_value = "user_permission.db")]
        database: PathBuf,

        /// Secret-key file path (created on first run)
        #[arg(long, default_value = "secret.key")]
        secret: PathBuf,

        /// API route prefix (e.g. "/api")
        #[arg(long, default_value = "")]
        prefix: String,

        /// Enable HTMX + Tailwind admin UI
        #[arg(long)]
        webui: bool,

        /// WebUI URL prefix
        #[arg(long = "webui-prefix", default_value = "/ui")]
        webui_prefix: String,

        /// Set the Secure attribute on the WebUI session cookie (enable when
        /// serving over HTTPS; leave off for http://localhost development)
        #[arg(long = "cookie-secure")]
        cookie_secure: bool,

        /// Minimum password length enforced on every create/update path
        #[arg(long = "password-min-len", default_value_t = MIN_PASSWORD_LEN)]
        password_min_len: usize,

        /// Accept sign-ups without authentication (POST /users and the WebUI
        /// register page). Refused until an administrator exists
        #[arg(long = "allow-registration")]
        allow_registration: bool,
    },

    /// Create the first administrator directly in the database
    ///
    /// The password is prompted for on a terminal, or read as one line from
    /// standard input otherwise. If the user already exists it is promoted and
    /// keeps its password. Fails when an active administrator already exists.
    CreateAdmin {
        /// Username of the administrator
        #[arg(long, default_value = "admin")]
        username: String,

        /// Display name (defaults to empty)
        #[arg(long = "display-name", default_value = "")]
        display_name: String,

        /// SQLite database path
        #[arg(long, default_value = "user_permission.db")]
        database: PathBuf,

        /// Minimum password length
        #[arg(long = "password-min-len", default_value_t = MIN_PASSWORD_LEN)]
        password_min_len: usize,
    },
}

/// 端末なら確認つきで入力を求め、そうでなければ標準入力から 1 行読む。引数で
/// 受け取らないのは、シェルの履歴やプロセス一覧に残るため。
fn read_new_password() -> anyhow::Result<String> {
    if std::io::stdin().is_terminal() {
        let password = rpassword::prompt_password("Password: ")?;
        if rpassword::prompt_password("Confirm password: ")? != password {
            bail!("passwords do not match");
        }
        return Ok(password);
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

async fn create_admin(
    db: &Database,
    username: &str,
    display_name: &str,
) -> anyhow::Result<()> {
    if !db.needs_admin_bootstrap().await? {
        bail!("an active administrator already exists; ask them to grant access instead");
    }
    let exists = db.users().get_by_username(username, None).await?.is_some();
    let password = if exists {
        String::new()
    } else {
        read_new_password()?
    };
    if db
        .bootstrap_admin_if_needed(username, &password, display_name)
        .await?
        .is_none()
    {
        bail!("an active administrator already exists");
    }
    if exists {
        println!("existing user '{username}' is now an administrator (password unchanged)");
    } else {
        println!("administrator '{username}' created");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::Serve {
            host,
            port,
            database,
            secret,
            prefix,
            webui,
            webui_prefix,
            cookie_secure,
            password_min_len,
            allow_registration,
        } => {
            let policy = PasswordPolicy {
                min_len: password_min_len,
            };
            let db = Database::open_local_with_policy(&database, Some(&secret), policy)
                .await
                .with_context(|| format!("opening database at {}", database.display()))?;

            if db.needs_admin_bootstrap().await? {
                tracing::warn!(
                    "no active administrator exists; create one with `user-permission create-admin --database {}`",
                    database.display()
                );
            }

            let config = WebConfig {
                api_prefix: prefix,
                webui_prefix,
                webui_enabled: webui,
                token_expires: Duration::from_secs(3600),
                webui_token_expires: Duration::from_secs(86_400),
                cookie_secure,
                allow_registration,
                ..Default::default()
            };
            let app = build_app(db, config);

            let addr = format!("{host}:{port}");
            let listener = tokio::net::TcpListener::bind(&addr)
                .await
                .with_context(|| format!("binding to {addr}"))?;
            tracing::info!("listening on http://{}", addr);
            axum::serve(listener, app).await?;
        }
        Command::CreateAdmin {
            username,
            display_name,
            database,
            password_min_len,
        } => {
            let policy = PasswordPolicy {
                min_len: password_min_len,
            };
            let db = Database::open_local_with_policy(&database, None::<PathBuf>, policy)
                .await
                .with_context(|| format!("opening database at {}", database.display()))?;
            create_admin(&db, &username, &display_name).await?;
            db.close().await?;
        }
    }
    Ok(())
}
