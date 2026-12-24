//! 権限まわりのテストで共有するサーバー起動と HTTP のヘルパー。
#![allow(dead_code)]

use std::time::Duration;

use reqwest::Method;
use serde_json::Value;
use user_permission::{build_app, WebConfig};
use user_permission_core::Database;
use uuid::Uuid;

pub const PASSWORD: &str = "pw-123456";

pub struct TestServer {
    pub base: String,
    /// サーバーと同じ DB を直接操作するためのハンドル (認可を通らない)。
    pub db: Database,
    http: reqwest::Client,
    _dir: tempfile::TempDir,
}

impl TestServer {
    /// 最初のユーザー `admin` (管理者) だけがいるサーバーを起動する。
    pub async fn start() -> Self {
        let server = Self::start_empty(WebConfig {
            webui_enabled: true,
            ..Default::default()
        })
        .await;
        server.user("admin").await;
        server
    }

    pub async fn start_empty(config: WebConfig) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db =
            Database::open_local(dir.path().join("test.db"), Some(dir.path().join("secret.key")))
                .await
                .expect("open db");
        let app = build_app(db.clone(), config);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            base: format!("http://{addr}"),
            db,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            _dir: dir,
        }
    }

    pub async fn user(&self, name: &str) -> Uuid {
        self.db
            .users()
            .create(name, PASSWORD, name, None)
            .await
            .unwrap()
            .id
    }

    pub async fn token(&self, name: &str) -> String {
        self.db
            .login(name, PASSWORD, Duration::from_secs(600))
            .await
            .unwrap()
            .expect("login")
    }

    /// REST API を呼び、ステータスと JSON 本文 (なければ `Null`) を返す。
    pub async fn api(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (u16, Value) {
        let mut req = self.http.request(method, format!("{}{path}", self.base));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    /// WebUI のフォームを Cookie 認証で送り、ステータスと本文を返す。
    pub async fn form(
        &self,
        path: &str,
        token: Option<&str>,
        fields: &[(&str, &str)],
    ) -> (u16, String) {
        let req = self.http.post(format!("{}/ui{path}", self.base)).form(fields);
        Self::page_response(req, token).await
    }

    pub async fn page(&self, path: &str, token: Option<&str>) -> (u16, String) {
        let req = self.http.get(format!("{}/ui{path}", self.base));
        Self::page_response(req, token).await
    }

    pub async fn page_delete(&self, path: &str, token: Option<&str>) -> (u16, String) {
        let req = self.http.delete(format!("{}/ui{path}", self.base));
        Self::page_response(req, token).await
    }

    async fn page_response(req: reqwest::RequestBuilder, token: Option<&str>) -> (u16, String) {
        let req = match token {
            Some(t) => req.header("cookie", format!("up_token={t}")),
            None => req,
        };
        let resp = req.send().await.unwrap();
        (resp.status().as_u16(), resp.text().await.unwrap())
    }
}
