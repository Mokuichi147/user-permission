use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::{Row, SqliteConnection};
use uuid::Uuid;

use crate::database::Backend;
use crate::error::{Error, Result};
use crate::permission::{validate_name, PERM_ADMIN};
use crate::policy::AdminGuardedTx;
use crate::user::User;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Group {
    pub id: i64,
    pub name: String,
    pub description: String,
    /// `admin` 権限が付与されているか (権限テーブルから導いた値)。
    pub is_admin: bool,
    pub created_at: String,
    pub updated_at: String,
}

/// `Group::from_row` が読む列。`is_admin` は保存せず、権限の付与から導く。
const SELECT_GROUP: &str = "SELECT g.*, EXISTS( \
     SELECT 1 FROM group_permissions gp \
     WHERE gp.group_id = g.id AND gp.permission = 'admin') AS is_admin \
     FROM groups g";

/// グループ内での役割。`Manager` はそのグループのメンバーを増減できる。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GroupRole {
    Member,
    Manager,
}

impl GroupRole {
    pub fn as_str(self) -> &'static str {
        match self {
            GroupRole::Member => "member",
            GroupRole::Manager => "manager",
        }
    }

    fn from_db(value: &str) -> Self {
        // CHECK 制約により、この 2 値以外は保存されない。
        if value == "manager" {
            GroupRole::Manager
        } else {
            GroupRole::Member
        }
    }
}

/// グループのメンバーとその役割。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Membership {
    #[serde(flatten)]
    pub user: User,
    pub role: GroupRole,
}

impl Group {
    fn from_row(row: &sqlx::sqlite::SqliteRow) -> Result<Self> {
        Ok(Self {
            id: row.try_get("id")?,
            name: row.try_get("name")?,
            description: row.try_get("description")?,
            is_admin: row.try_get::<i64, _>("is_admin")? != 0,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

#[derive(Default)]
pub struct GroupUpdate {
    pub name: Option<String>,
    pub description: Option<String>,
    /// `admin` 権限を付与 (`true`) または剥奪 (`false`) する。
    pub is_admin: Option<bool>,
}

pub struct GroupManager {
    backend: Arc<Backend>,
}

/// Manager for group records and membership.
///
/// The trailing `token: Option<&str>` argument on each method controls the
/// `Authorization: Bearer` header used for the relay backend:
///
/// - `Some(t)` — send `t` as the bearer token (per-call override, useful for
///   pass-through of an end-user cookie from a shared `Database` instance).
/// - `None` — fall back to the token stored internally via
///   [`Database::login`](crate::Database::login).
///
/// For the local SQLite backend, `Some(t)` causes the token to be verified
/// via the configured [`TokenManager`](crate::TokenManager) before the
/// operation proceeds (`Error::MissingTokenManager` if none is configured,
/// or a JWT error if verification fails); `None` skips verification and
/// accesses SQLite directly.
impl GroupManager {
    pub(crate) fn new(backend: Arc<Backend>) -> Self {
        Self { backend }
    }

    pub async fn create(
        &self,
        name: &str,
        description: &str,
        is_admin: bool,
        token: Option<&str>,
    ) -> Result<Group> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let mut tx = local.pool.begin().await?;
                let id: i64 = sqlx::query_scalar(
                    "INSERT INTO groups (name, description) VALUES (?, ?) RETURNING id",
                )
                .bind(name)
                .bind(description)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| {
                    if let sqlx::Error::Database(ref db_err) = e {
                        if db_err
                            .code()
                            .map(|c| c == "2067" || c == "1555")
                            .unwrap_or(false)
                        {
                            return Error::Conflict("group name already exists".into());
                        }
                    }
                    Error::Db(e)
                })?;
                if is_admin {
                    insert_grant(&mut tx, id, PERM_ADMIN).await?;
                }
                let row = sqlx::query(&format!("{SELECT_GROUP} WHERE g.id = ?"))
                    .bind(id)
                    .fetch_one(&mut *tx)
                    .await?;
                tx.commit().await?;
                Group::from_row(&row)
            }
            Backend::Relay(relay) => {
                let body = serde_json::json!({
                    "name": name,
                    "description": description,
                    "is_admin": is_admin,
                });
                let bearer = relay.resolve_auth(token);
                relay
                    .request_json("POST", "/groups", Some(body), bearer.as_deref())
                    .await
            }
        }
    }

    pub async fn get_by_id(&self, group_id: i64, token: Option<&str>) -> Result<Option<Group>> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let row = sqlx::query(&format!("{SELECT_GROUP} WHERE g.id = ?"))
                    .bind(group_id)
                    .fetch_optional(&local.pool)
                    .await?;
                row.as_ref().map(Group::from_row).transpose()
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                relay
                    .request_json_opt(
                        "GET",
                        &format!("/groups/{group_id}"),
                        None,
                        bearer.as_deref(),
                    )
                    .await
            }
        }
    }

    pub async fn get_by_name(&self, name: &str, token: Option<&str>) -> Result<Option<Group>> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let row = sqlx::query(&format!("{SELECT_GROUP} WHERE g.name = ?"))
                    .bind(name)
                    .fetch_optional(&local.pool)
                    .await?;
                row.as_ref().map(Group::from_row).transpose()
            }
            Backend::Relay(_) => {
                // The relay API has no name lookup; filter the full list, which
                // keeps the result identical to the local SQL query.
                Ok(self
                    .list_all(token)
                    .await?
                    .into_iter()
                    .find(|g| g.name == name))
            }
        }
    }

    pub async fn list_all(&self, token: Option<&str>) -> Result<Vec<Group>> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let rows = sqlx::query(&format!("{SELECT_GROUP} ORDER BY g.id"))
                    .fetch_all(&local.pool)
                    .await?;
                rows.iter().map(Group::from_row).collect()
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                relay
                    .request_json("GET", "/groups", None, bearer.as_deref())
                    .await
            }
        }
    }

    pub async fn list_admin_groups(&self, token: Option<&str>) -> Result<Vec<Group>> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let rows = sqlx::query(&format!("{SELECT_GROUP} WHERE is_admin ORDER BY g.id"))
                    .fetch_all(&local.pool)
                    .await?;
                rows.iter().map(Group::from_row).collect()
            }
            Backend::Relay(_) => Ok(self
                .list_all(token)
                .await?
                .into_iter()
                .filter(|g| g.is_admin)
                .collect()),
        }
    }

    pub async fn update(
        &self,
        group_id: i64,
        update: GroupUpdate,
        token: Option<&str>,
    ) -> Result<Option<Group>> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                if update.name.is_none()
                    && update.description.is_none()
                    && update.is_admin.is_none()
                {
                    return self.get_by_id(group_id, token).await;
                }
                let mut guarded = AdminGuardedTx::begin(&local.pool).await?;
                let res = sqlx::query(
                    "UPDATE groups SET name = COALESCE(?, name), \
                     description = COALESCE(?, description), \
                     updated_at = datetime('now') WHERE id = ?",
                )
                .bind(&update.name)
                .bind(&update.description)
                .bind(group_id)
                .execute(&mut *guarded.tx)
                .await?;
                if res.rows_affected() == 0 {
                    return Ok(None);
                }
                match update.is_admin {
                    Some(true) => insert_grant(&mut guarded.tx, group_id, PERM_ADMIN).await?,
                    Some(false) => {
                        delete_grant(&mut guarded.tx, group_id, PERM_ADMIN).await?;
                    }
                    None => {}
                }
                guarded.commit().await?;
                self.get_by_id(group_id, token).await
            }
            Backend::Relay(relay) => {
                let mut body = Map::new();
                if let Some(n) = update.name {
                    body.insert("name".into(), Value::String(n));
                }
                if let Some(d) = update.description {
                    body.insert("description".into(), Value::String(d));
                }
                if let Some(a) = update.is_admin {
                    body.insert("is_admin".into(), Value::Bool(a));
                }
                let bearer = relay.resolve_auth(token);
                relay
                    .request_json_opt(
                        "PATCH",
                        &format!("/groups/{group_id}"),
                        Some(Value::Object(body)),
                        bearer.as_deref(),
                    )
                    .await
            }
        }
    }

    pub async fn delete(&self, group_id: i64, token: Option<&str>) -> Result<bool> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let mut guarded = AdminGuardedTx::begin(&local.pool).await?;
                let res = sqlx::query("DELETE FROM groups WHERE id = ?")
                    .bind(group_id)
                    .execute(&mut *guarded.tx)
                    .await?;
                guarded.commit().await?;
                Ok(res.rows_affected() > 0)
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                relay
                    .request_no_content(
                        "DELETE",
                        &format!("/groups/{group_id}"),
                        None,
                        bearer.as_deref(),
                    )
                    .await
            }
        }
    }

    pub async fn add_user(
        &self,
        group_id: i64,
        user_id: Uuid,
        token: Option<&str>,
    ) -> Result<bool> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let res = sqlx::query("INSERT INTO user_groups (user_id, group_id) VALUES (?, ?)")
                    .bind(user_id.to_string())
                    .bind(group_id)
                    .execute(&local.pool)
                    .await;
                Ok(res.is_ok())
            }
            Backend::Relay(relay) => {
                let body = serde_json::json!({"group_id": group_id, "user_id": user_id});
                let bearer = relay.resolve_auth(token);
                relay
                    .request_no_content_strict(
                        "POST",
                        &format!("/groups/{group_id}/members"),
                        Some(body),
                        bearer.as_deref(),
                        201,
                    )
                    .await
            }
        }
    }

    pub async fn remove_user(
        &self,
        group_id: i64,
        user_id: Uuid,
        token: Option<&str>,
    ) -> Result<bool> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let mut guarded = AdminGuardedTx::begin(&local.pool).await?;
                let res = sqlx::query("DELETE FROM user_groups WHERE user_id = ? AND group_id = ?")
                    .bind(user_id.to_string())
                    .bind(group_id)
                    .execute(&mut *guarded.tx)
                    .await?;
                guarded.commit().await?;
                Ok(res.rows_affected() > 0)
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                relay
                    .request_no_content(
                        "DELETE",
                        &format!("/groups/{group_id}/members/{user_id}"),
                        None,
                        bearer.as_deref(),
                    )
                    .await
            }
        }
    }

    pub async fn get_members(&self, group_id: i64, token: Option<&str>) -> Result<Vec<User>> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let rows = sqlx::query(
                    "SELECT u.* FROM users u \
                     JOIN user_groups ug ON u.id = ug.user_id \
                     WHERE ug.group_id = ? \
                     ORDER BY u.id",
                )
                .bind(group_id)
                .fetch_all(&local.pool)
                .await?;
                rows.iter().map(User::from_row).collect()
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                relay
                    .request_json(
                        "GET",
                        &format!("/groups/{group_id}/members"),
                        None,
                        bearer.as_deref(),
                    )
                    .await
            }
        }
    }

    pub async fn get_user_groups(&self, user_id: Uuid, token: Option<&str>) -> Result<Vec<Group>> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let rows = sqlx::query(&format!(
                    "{SELECT_GROUP} \
                     JOIN user_groups ug ON g.id = ug.group_id \
                     WHERE ug.user_id = ? \
                     ORDER BY g.id",
                ))
                .bind(user_id.to_string())
                .fetch_all(&local.pool)
                .await?;
                rows.iter().map(Group::from_row).collect()
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                relay
                    .request_json(
                        "GET",
                        &format!("/users/{user_id}/groups"),
                        None,
                        bearer.as_deref(),
                    )
                    .await
            }
        }
    }

    /// メンバーを役割つきで返す。
    pub async fn list_memberships(
        &self,
        group_id: i64,
        token: Option<&str>,
    ) -> Result<Vec<Membership>> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let rows = sqlx::query(
                    "SELECT u.*, ug.role FROM users u \
                     JOIN user_groups ug ON u.id = ug.user_id \
                     WHERE ug.group_id = ? \
                     ORDER BY u.id",
                )
                .bind(group_id)
                .fetch_all(&local.pool)
                .await?;
                rows.iter()
                    .map(|row| {
                        let role: String = row.try_get("role")?;
                        Ok(Membership {
                            user: User::from_row(row)?,
                            role: GroupRole::from_db(&role),
                        })
                    })
                    .collect()
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                relay
                    .request_json(
                        "GET",
                        &format!("/groups/{group_id}/members"),
                        None,
                        bearer.as_deref(),
                    )
                    .await
            }
        }
    }

    /// ユーザーのグループ内での役割。メンバーでなければ `None`。
    pub async fn role_of(
        &self,
        group_id: i64,
        user_id: Uuid,
        token: Option<&str>,
    ) -> Result<Option<GroupRole>> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let role: Option<String> = sqlx::query_scalar(
                    "SELECT role FROM user_groups WHERE group_id = ? AND user_id = ?",
                )
                .bind(group_id)
                .bind(user_id.to_string())
                .fetch_optional(&local.pool)
                .await?;
                Ok(role.as_deref().map(GroupRole::from_db))
            }
            Backend::Relay(_) => Ok(self
                .list_memberships(group_id, token)
                .await?
                .into_iter()
                .find(|m| m.user.id == user_id)
                .map(|m| m.role)),
        }
    }

    /// メンバーの役割を変更する。メンバーでなければ `false`。
    pub async fn set_role(
        &self,
        group_id: i64,
        user_id: Uuid,
        role: GroupRole,
        token: Option<&str>,
    ) -> Result<bool> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let res = sqlx::query(
                    "UPDATE user_groups SET role = ? WHERE group_id = ? AND user_id = ?",
                )
                .bind(role.as_str())
                .bind(group_id)
                .bind(user_id.to_string())
                .execute(&local.pool)
                .await?;
                Ok(res.rows_affected() > 0)
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                relay
                    .request_no_content(
                        "PUT",
                        &format!("/groups/{group_id}/members/{user_id}"),
                        Some(serde_json::json!({ "role": role })),
                        bearer.as_deref(),
                    )
                    .await
            }
        }
    }

    /// グループに付与されている権限名 (含意は展開しない)。
    pub async fn permissions(&self, group_id: i64, token: Option<&str>) -> Result<Vec<String>> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                Ok(sqlx::query_scalar(
                    "SELECT permission FROM group_permissions WHERE group_id = ? ORDER BY permission",
                )
                .bind(group_id)
                .fetch_all(&local.pool)
                .await?)
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                Ok(relay
                    .request_json_opt(
                        "GET",
                        &format!("/groups/{group_id}/permissions"),
                        None,
                        bearer.as_deref(),
                    )
                    .await?
                    .unwrap_or_default())
            }
        }
    }

    /// グループに権限を付与する。付与済みなら何もしない。グループがなければ
    /// [`Error::NotFound`]、未登録の権限なら [`Error::InvalidArgument`]。
    pub async fn grant(&self, group_id: i64, permission: &str, token: Option<&str>) -> Result<()> {
        validate_name(permission)?;
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let mut tx = local.pool.begin_with("BEGIN IMMEDIATE").await?;
                let known: bool =
                    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM permissions WHERE name = ?)")
                        .bind(permission)
                        .fetch_one(&mut *tx)
                        .await?;
                if !known {
                    return Err(Error::InvalidArgument(format!(
                        "unknown permission: {permission}"
                    )));
                }
                let group: bool =
                    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM groups WHERE id = ?)")
                        .bind(group_id)
                        .fetch_one(&mut *tx)
                        .await?;
                if !group {
                    return Err(Error::NotFound);
                }
                insert_grant(&mut tx, group_id, permission).await?;
                tx.commit().await?;
                Ok(())
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                let found = relay
                    .request_no_content(
                        "PUT",
                        &format!("/groups/{group_id}/permissions/{permission}"),
                        None,
                        bearer.as_deref(),
                    )
                    .await?;
                found.then_some(()).ok_or(Error::NotFound)
            }
        }
    }

    /// グループから権限を剥奪する。付与されていなければ `false`。最後の有効な
    /// 管理者がいなくなる剥奪は [`Error::LastAdmin`] で失敗する。
    pub async fn revoke(
        &self,
        group_id: i64,
        permission: &str,
        token: Option<&str>,
    ) -> Result<bool> {
        validate_name(permission)?;
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let mut guarded = AdminGuardedTx::begin(&local.pool).await?;
                let removed = delete_grant(&mut guarded.tx, group_id, permission).await?;
                guarded.commit().await?;
                Ok(removed)
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                relay
                    .request_no_content(
                        "DELETE",
                        &format!("/groups/{group_id}/permissions/{permission}"),
                        None,
                        bearer.as_deref(),
                    )
                    .await
            }
        }
    }
}

pub(crate) async fn insert_grant(
    conn: &mut SqliteConnection,
    group_id: i64,
    permission: &str,
) -> Result<()> {
    sqlx::query("INSERT OR IGNORE INTO group_permissions (group_id, permission) VALUES (?, ?)")
        .bind(group_id)
        .bind(permission)
        .execute(conn)
        .await?;
    Ok(())
}

async fn delete_grant(
    conn: &mut SqliteConnection,
    group_id: i64,
    permission: &str,
) -> Result<bool> {
    let res = sqlx::query("DELETE FROM group_permissions WHERE group_id = ? AND permission = ?")
        .bind(group_id)
        .bind(permission)
        .execute(conn)
        .await?;
    Ok(res.rows_affected() > 0)
}
