//! アプリと、アプリが定義する権限の登録。

use std::collections::BTreeSet;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqliteConnection};

use crate::database::Backend;
use crate::error::{Error, Result};
use crate::permission::{app_of, validate_name};

/// 権限を登録するアプリ。`key` が権限名の接頭辞になる。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct App {
    pub key: String,
    pub description: String,
    pub created_at: String,
    pub updated_at: String,
}

impl App {
    fn from_row(row: &SqliteRow) -> Result<Self> {
        Ok(Self {
            key: row.try_get("key")?,
            description: row.try_get("description")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

/// グループに付与できる権限。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permission {
    /// 完全な名前。アプリ権限なら `wiki/page.edit` のように `<app>/` で始まる。
    pub name: String,
    #[serde(default)]
    pub description: String,
}

impl Permission {
    pub fn new(name: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
        }
    }

    pub(crate) fn from_row(row: &SqliteRow) -> Result<Self> {
        Ok(Self {
            name: row.try_get("name")?,
            description: row.try_get("description")?,
        })
    }
}

/// アプリと権限の登録を管理する。末尾の `token` 引数の意味は
/// [`UserManager`](crate::UserManager) と同じ。
///
/// アプリを組み込みで使う場合は、起動時に [`put`](Self::put) と
/// [`set_permissions`](Self::set_permissions) を呼べばよい。どちらも同じ内容なら
/// 何度呼んでも結果は変わらない。
pub struct AppManager {
    backend: Arc<Backend>,
}

impl AppManager {
    pub(crate) fn new(backend: Arc<Backend>) -> Self {
        Self { backend }
    }

    /// アプリを登録する。登録済みなら説明を更新する。
    pub async fn put(&self, key: &str, description: &str, token: Option<&str>) -> Result<App> {
        validate_key(key)?;
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let row = sqlx::query(
                    "INSERT INTO apps (key, description) VALUES (?, ?) \
                     ON CONFLICT(key) DO UPDATE SET description = excluded.description, \
                     updated_at = datetime('now') RETURNING *",
                )
                .bind(key)
                .bind(description)
                .fetch_one(&local.pool)
                .await?;
                App::from_row(&row)
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                relay
                    .request_json(
                        "PUT",
                        &format!("/apps/{key}"),
                        Some(serde_json::json!({ "description": description })),
                        bearer.as_deref(),
                    )
                    .await
            }
        }
    }

    pub async fn get(&self, key: &str, token: Option<&str>) -> Result<Option<App>> {
        validate_key(key)?;
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let row = sqlx::query("SELECT * FROM apps WHERE key = ?")
                    .bind(key)
                    .fetch_optional(&local.pool)
                    .await?;
                row.as_ref().map(App::from_row).transpose()
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                relay
                    .request_json_opt("GET", &format!("/apps/{key}"), None, bearer.as_deref())
                    .await
            }
        }
    }

    pub async fn list_all(&self, token: Option<&str>) -> Result<Vec<App>> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let rows = sqlx::query("SELECT * FROM apps ORDER BY key")
                    .fetch_all(&local.pool)
                    .await?;
                rows.iter().map(App::from_row).collect()
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                relay
                    .request_json("GET", "/apps", None, bearer.as_deref())
                    .await
            }
        }
    }

    /// アプリを、その権限とすべての付与ごと削除する。
    pub async fn delete(&self, key: &str, token: Option<&str>) -> Result<bool> {
        validate_key(key)?;
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let mut tx = local.pool.begin_with("BEGIN IMMEDIATE").await?;
                // グループへの付与は外部キーで消えるが、サービスクライアントの
                // スコープは文字列で持っているため自分で取り除く。残すと、同じ
                // key のアプリを作り直したときに権限が復活してしまう。
                for (id, scopes) in client_scopes(&mut tx).await? {
                    let kept: Vec<&str> = scopes
                        .split_whitespace()
                        .filter(|s| app_of(s) != Some(key))
                        .collect();
                    if kept.len() != scopes.split_whitespace().count() {
                        sqlx::query("UPDATE service_clients SET scopes = ? WHERE id = ?")
                            .bind(kept.join(" "))
                            .bind(id)
                            .execute(&mut *tx)
                            .await?;
                    }
                }
                let res = sqlx::query("DELETE FROM apps WHERE key = ?")
                    .bind(key)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
                Ok(res.rows_affected() > 0)
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                relay
                    .request_no_content("DELETE", &format!("/apps/{key}"), None, bearer.as_deref())
                    .await
            }
        }
    }

    /// アプリが定義している権限。
    pub async fn permissions(&self, key: &str, token: Option<&str>) -> Result<Vec<Permission>> {
        validate_key(key)?;
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let rows = sqlx::query("SELECT * FROM permissions WHERE app_key = ? ORDER BY name")
                    .bind(key)
                    .fetch_all(&local.pool)
                    .await?;
                rows.iter().map(Permission::from_row).collect()
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                Ok(relay
                    .request_json_opt(
                        "GET",
                        &format!("/apps/{key}/permissions"),
                        None,
                        bearer.as_deref(),
                    )
                    .await?
                    .unwrap_or_default())
            }
        }
    }

    /// アプリの権限一覧を `permissions` で置き換える。
    ///
    /// 一覧から消えた権限がまだグループやサービスクライアントに付与されている
    /// 場合は [`Error::Conflict`] で失敗し、何も変更しない。名前の打ち間違いで
    /// 付与がまとめて消えるのを防ぐためで、先に剥奪してから取り除く。アプリが
    /// 未登録なら [`Error::NotFound`]。
    pub async fn set_permissions(
        &self,
        key: &str,
        permissions: &[Permission],
        token: Option<&str>,
    ) -> Result<()> {
        validate_key(key)?;
        for p in permissions {
            validate_name(&p.name)?;
            if app_of(&p.name) != Some(key) {
                return Err(Error::InvalidArgument(format!(
                    "permission {:?} must be named \"{key}/<name>\"",
                    p.name
                )));
            }
        }
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let mut tx = local.pool.begin_with("BEGIN IMMEDIATE").await?;
                let exists: bool =
                    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM apps WHERE key = ?)")
                        .bind(key)
                        .fetch_one(&mut *tx)
                        .await?;
                if !exists {
                    return Err(Error::NotFound);
                }

                let wanted: BTreeSet<&str> = permissions.iter().map(|p| p.name.as_str()).collect();
                let current: Vec<String> =
                    sqlx::query_scalar("SELECT name FROM permissions WHERE app_key = ?")
                        .bind(key)
                        .fetch_all(&mut *tx)
                        .await?;
                for name in current.iter().filter(|n| !wanted.contains(n.as_str())) {
                    if is_granted(&mut tx, name).await? {
                        return Err(Error::Conflict(format!(
                            "permission {name} is still granted; revoke it first"
                        )));
                    }
                    sqlx::query("DELETE FROM permissions WHERE name = ?")
                        .bind(name)
                        .execute(&mut *tx)
                        .await?;
                }
                for p in permissions {
                    sqlx::query(
                        "INSERT INTO permissions (name, app_key, description) VALUES (?, ?, ?) \
                         ON CONFLICT(name) DO UPDATE SET description = excluded.description",
                    )
                    .bind(&p.name)
                    .bind(key)
                    .bind(&p.description)
                    .execute(&mut *tx)
                    .await?;
                }
                tx.commit().await?;
                Ok(())
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                let found = relay
                    .request_no_content(
                        "PUT",
                        &format!("/apps/{key}/permissions"),
                        Some(serde_json::json!(permissions)),
                        bearer.as_deref(),
                    )
                    .await?;
                found.then_some(()).ok_or(Error::NotFound)
            }
        }
    }
}

/// アプリの key は権限名の `/` より前の部分になるため、`/` を含められない。
fn validate_key(key: &str) -> Result<()> {
    if key.contains('/') {
        return Err(Error::InvalidArgument(format!("invalid app key: {key:?}")));
    }
    validate_name(key)
}

async fn client_scopes(conn: &mut SqliteConnection) -> Result<Vec<(i64, String)>> {
    Ok(sqlx::query_as("SELECT id, scopes FROM service_clients")
        .fetch_all(conn)
        .await?)
}

async fn is_granted(conn: &mut SqliteConnection, permission: &str) -> Result<bool> {
    let to_group: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM group_permissions WHERE permission = ?)")
            .bind(permission)
            .fetch_one(&mut *conn)
            .await?;
    Ok(to_group
        || client_scopes(conn)
            .await?
            .iter()
            .any(|(_, scopes)| scopes.split_whitespace().any(|s| s == permission)))
}
