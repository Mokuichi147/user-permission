//! 認証なしのユーザー登録と、最初の管理者を作る CLI のテスト。

mod common;

use std::io::Write;
use std::process::{Command, Stdio};

use common::{TestServer, PASSWORD};
use reqwest::Method;
use serde_json::json;
use user_permission::WebConfig;
use user_permission_core::{Database, PERM_USERS_WRITE};

fn config(allow_registration: bool) -> WebConfig {
    WebConfig {
        webui_enabled: true,
        allow_registration,
        ..Default::default()
    }
}

fn signup(name: &str) -> Option<serde_json::Value> {
    Some(json!({"username": name, "password": PASSWORD}))
}

#[tokio::test]
async fn anonymous_registration_is_closed_by_default() {
    let s = TestServer::start_empty(config(false)).await;
    s.user("admin").await;
    let bob = s.user("bob").await;
    let bob_token = s.token("bob").await;
    let admin = s.token("admin").await;

    assert_eq!(s.api(Method::POST, "/users", None, signup("x")).await.0, 401);
    assert_eq!(s.api(Method::POST, "/users", Some(&bob_token), signup("x")).await.0, 403);
    assert_eq!(s.api(Method::POST, "/users", Some(&admin), signup("by-admin")).await.0, 201);

    // users:write を委譲されたユーザーは作成できる。
    let g = s.db.groups().create("helpdesk", "", false, None).await.unwrap().id;
    s.db.groups().grant(g, PERM_USERS_WRITE, None).await.unwrap();
    s.db.groups().add_user(g, bob, None).await.unwrap();
    assert_eq!(s.api(Method::POST, "/users", Some(&bob_token), signup("by-bob")).await.0, 201);

    let form = [("username", "x"), ("password", PASSWORD)];
    assert_eq!(s.form("/register", None, &form).await.0, 403);
    assert_eq!(s.page("/register", None).await.0, 303);
    assert!(!s.page("/login", None).await.1.contains("/ui/register"));
    assert!(s.db.users().get_by_username("x", None).await.unwrap().is_none());
}

#[tokio::test]
async fn open_registration_never_hands_out_the_first_admin() {
    let s = TestServer::start_empty(config(true)).await;
    assert_eq!(s.api(Method::POST, "/users", None, signup("mallory")).await.0, 401);
    let form = [("username", "mallory"), ("password", PASSWORD)];
    assert_eq!(s.form("/register", None, &form).await.0, 403);

    s.user("admin").await;
    let (status, user) = s.api(Method::POST, "/users", None, signup("alice")).await;
    assert_eq!((status, user["is_admin"].as_bool()), (201, Some(false)));
    assert!(s.page("/login", None).await.1.contains("/ui/register"));
    let form = [("username", "bob"), ("password", PASSWORD)];
    assert_eq!(s.form("/register", None, &form).await.0, 303);
}

/// `create-admin` を実行し、成否と標準エラーを返す。
fn create_admin(db: &std::path::Path, username: &str, stdin: &str) -> (bool, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_user-permission"))
        .args(["create-admin", "--username", username, "--database"])
        .arg(db)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // パスワードを読まずに終了する場合もあるため、書き込みの失敗は無視する。
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    let out = child.wait_with_output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[tokio::test]
async fn create_admin_command_bootstraps_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cli.db");

    assert!(!create_admin(&path, "root", "short\n").0);
    let (ok, stderr) = create_admin(&path, "root", &format!("{PASSWORD}\n"));
    assert!(ok, "{stderr}");
    let (ok, stderr) = create_admin(&path, "second", &format!("{PASSWORD}\n"));
    assert!(!ok && stderr.contains("already exists"), "{stderr}");

    let db = Database::open_local(&path, Some(dir.path().join("secret.key"))).await.unwrap();
    let token = db.login("root", PASSWORD, std::time::Duration::from_secs(60)).await.unwrap();
    let access = db.resolve_access(&token.expect("login")).await.unwrap().unwrap();
    assert!(access.is_admin());
    assert!(db.users().get_by_username("second", None).await.unwrap().is_none());
}
