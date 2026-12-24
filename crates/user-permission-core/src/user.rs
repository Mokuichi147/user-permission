use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sqlx::{Row, SqliteConnection};
use uuid::Uuid;

use crate::database::Backend;
use crate::error::{Error, Result};
use crate::group::{insert_grant, Group, GroupManager};
use crate::password::{hash, verify};
use crate::permission::{PermissionSet, PERM_ADMIN};
use crate::policy::AdminGuardedTx;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub is_active: bool,
    pub created_at: String,
    pub updated_at: String,
}

impl User {
    pub(crate) fn from_row(row: &sqlx::sqlite::SqliteRow) -> Result<Self> {
        let id: String = row.try_get("id")?;
        Ok(Self {
            id: Uuid::parse_str(&id)
                .map_err(|e| Error::InvalidArgument(format!("invalid user id in database: {e}")))?,
            username: row.try_get("username")?,
            display_name: row.try_get("display_name")?,
            is_active: row.try_get::<i64, _>("is_active")? != 0,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

#[derive(Default)]
pub struct UserUpdate {
    pub username: Option<String>,
    pub password: Option<String>,
    pub display_name: Option<String>,
    pub is_active: Option<bool>,
}

pub struct UserManager {
    backend: Arc<Backend>,
}

/// Manager for user records.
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
impl UserManager {
    pub(crate) fn new(backend: Arc<Backend>) -> Self {
        Self { backend }
    }

    pub async fn create(
        &self,
        username: &str,
        password: &str,
        display_name: &str,
        token: Option<&str>,
    ) -> Result<User> {
        match &*self.backend {
            Backend::Local(local) => {
                local.password_policy.validate(password)?;
                local.verify_if_present(token)?;
                let pool = &local.pool;
                let hashed = hash(password)?;

                let mut tx = pool.begin().await?;

                let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
                    .fetch_one(&mut *tx)
                    .await?;
                let is_first = count == 0;

                let row = sqlx::query(
                    "INSERT INTO users (id, username, password_hash, display_name) VALUES (?, ?, ?, ?) RETURNING *",
                )
                .bind(Uuid::now_v7().to_string())
                .bind(username)
                .bind(&hashed)
                .bind(display_name)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_unique_error)?;

                let user = User::from_row(&row)?;

                if is_first {
                    let existing: Option<(i64,)> =
                        sqlx::query_as("SELECT id FROM groups WHERE name = ?")
                            .bind("admin")
                            .fetch_optional(&mut *tx)
                            .await?;
                    let admin_group_id = if let Some((id,)) = existing {
                        insert_grant(&mut tx, id, PERM_ADMIN).await?;
                        id
                    } else {
                        create_admin_group(&mut tx).await?
                    };

                    sqlx::query(
                        "INSERT OR IGNORE INTO user_groups (user_id, group_id) VALUES (?, ?)",
                    )
                    .bind(user.id.to_string())
                    .bind(admin_group_id)
                    .execute(&mut *tx)
                    .await?;
                }

                tx.commit().await?;
                Ok(user)
            }
            Backend::Relay(relay) => {
                let body = serde_json::json!({
                    "username": username,
                    "password": password,
                    "display_name": display_name,
                });
                let bearer = relay.resolve_auth(token);
                relay
                    .request_json("POST", "/users", Some(body), bearer.as_deref())
                    .await
                    .map_err(map_relay_conflict)
            }
        }
    }

    pub async fn get_by_id(&self, user_id: Uuid, token: Option<&str>) -> Result<Option<User>> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let row = sqlx::query("SELECT * FROM users WHERE id = ?")
                    .bind(user_id.to_string())
                    .fetch_optional(&local.pool)
                    .await?;
                row.as_ref().map(User::from_row).transpose()
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                relay
                    .request_json_opt("GET", &format!("/users/{user_id}"), None, bearer.as_deref())
                    .await
            }
        }
    }

    pub async fn get_by_username(
        &self,
        username: &str,
        token: Option<&str>,
    ) -> Result<Option<User>> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let row = sqlx::query("SELECT * FROM users WHERE username = ?")
                    .bind(username)
                    .fetch_optional(&local.pool)
                    .await?;
                row.as_ref().map(User::from_row).transpose()
            }
            Backend::Relay(relay) => {
                let encoded: String =
                    url::form_urlencoded::byte_serialize(username.as_bytes()).collect();
                let bearer = relay.resolve_auth(token);
                let users: Vec<User> = relay
                    .request_json(
                        "GET",
                        &format!("/users?username={encoded}"),
                        None,
                        bearer.as_deref(),
                    )
                    .await?;
                Ok(users.into_iter().next())
            }
        }
    }

    pub async fn list_all(&self, token: Option<&str>) -> Result<Vec<User>> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let rows = sqlx::query("SELECT * FROM users ORDER BY id")
                    .fetch_all(&local.pool)
                    .await?;
                rows.iter().map(User::from_row).collect()
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                let users: Vec<User> = relay
                    .request_json("GET", "/users", None, bearer.as_deref())
                    .await?;
                Ok(users)
            }
        }
    }

    pub async fn update(
        &self,
        user_id: Uuid,
        update: UserUpdate,
        token: Option<&str>,
    ) -> Result<Option<User>> {
        match &*self.backend {
            Backend::Local(local) => {
                if let Some(p) = &update.password {
                    local.password_policy.validate(p)?;
                }
                local.verify_if_present(token)?;
                let mut fields: Vec<&str> = Vec::new();
                let mut params: Vec<Value> = Vec::new();

                if let Some(u) = &update.username {
                    fields.push("username = ?");
                    params.push(Value::String(u.clone()));
                }
                if let Some(p) = &update.password {
                    fields.push("password_hash = ?");
                    params.push(Value::String(hash(p)?));
                }
                if let Some(d) = &update.display_name {
                    fields.push("display_name = ?");
                    params.push(Value::String(d.clone()));
                }
                if let Some(a) = update.is_active {
                    fields.push("is_active = ?");
                    params.push(Value::Number((a as i64).into()));
                }
                if fields.is_empty() {
                    return self.get_by_id(user_id, token).await;
                }
                // Changing the password or deactivating the account revokes
                // every previously issued token (see `resolve_principal`).
                if update.password.is_some() || update.is_active == Some(false) {
                    fields.push("token_version = token_version + 1");
                }
                fields.push("updated_at = datetime('now')");
                let sql = format!("UPDATE users SET {} WHERE id = ?", fields.join(", "));
                let mut q = sqlx::query(&sql);
                for p in &params {
                    q = match p {
                        Value::String(s) => q.bind(s.clone()),
                        Value::Number(n) => q.bind(n.as_i64().unwrap_or(0)),
                        _ => q,
                    };
                }
                q = q.bind(user_id.to_string());
                let mut guarded = AdminGuardedTx::begin(&local.pool).await?;
                q.execute(&mut *guarded.tx)
                    .await
                    .map_err(map_unique_error)?;
                guarded.commit().await?;
                self.get_by_id(user_id, token).await
            }
            Backend::Relay(relay) => {
                let mut body = Map::new();
                if let Some(u) = update.username {
                    body.insert("username".into(), Value::String(u));
                }
                if let Some(p) = update.password {
                    body.insert("password".into(), Value::String(p));
                }
                if let Some(d) = update.display_name {
                    body.insert("display_name".into(), Value::String(d));
                }
                if let Some(a) = update.is_active {
                    body.insert("is_active".into(), Value::Bool(a));
                }
                let bearer = relay.resolve_auth(token);
                relay
                    .request_json_opt(
                        "PATCH",
                        &format!("/users/{user_id}"),
                        Some(Value::Object(body)),
                        bearer.as_deref(),
                    )
                    .await
            }
        }
    }

    pub async fn delete(&self, user_id: Uuid, token: Option<&str>) -> Result<bool> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let mut guarded = AdminGuardedTx::begin(&local.pool).await?;
                let res = sqlx::query("DELETE FROM users WHERE id = ?")
                    .bind(user_id.to_string())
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
                        &format!("/users/{user_id}"),
                        None,
                        bearer.as_deref(),
                    )
                    .await
            }
        }
    }

    /// Revoke every token previously issued to `user_id` by bumping the user's
    /// `token_version`. Outstanding JWTs carry the old version in their `ver`
    /// claim and are rejected on the next verification. Returns `false` if the
    /// user does not exist.
    pub async fn revoke_tokens(&self, user_id: Uuid, token: Option<&str>) -> Result<bool> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let res = sqlx::query(
                    "UPDATE users SET token_version = token_version + 1, \
                     updated_at = datetime('now') WHERE id = ?",
                )
                .bind(user_id.to_string())
                .execute(&local.pool)
                .await?;
                Ok(res.rows_affected() > 0)
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                relay
                    .request_no_content(
                        "POST",
                        &format!("/users/{user_id}/revoke-tokens"),
                        None,
                        bearer.as_deref(),
                    )
                    .await
            }
        }
    }

    /// 所属グループを通じてユーザーが持つ権限を、含意を展開して返す。
    /// ユーザーがいなければ空集合。
    pub async fn permissions(&self, user_id: Uuid, token: Option<&str>) -> Result<PermissionSet> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let granted: Vec<String> = sqlx::query_scalar(
                    "SELECT DISTINCT gp.permission FROM group_permissions gp \
                     JOIN user_groups ug ON ug.group_id = gp.group_id \
                     WHERE ug.user_id = ?",
                )
                .bind(user_id.to_string())
                .fetch_all(&local.pool)
                .await?;
                Ok(PermissionSet::from_granted(granted))
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                Ok(relay
                    .request_json_opt(
                        "GET",
                        &format!("/users/{user_id}/permissions"),
                        None,
                        bearer.as_deref(),
                    )
                    .await?
                    .unwrap_or_default())
            }
        }
    }

    pub async fn is_admin(&self, user_id: Uuid, token: Option<&str>) -> Result<bool> {
        match &*self.backend {
            Backend::Local(local) => {
                local.verify_if_present(token)?;
                let row = sqlx::query(
                    "SELECT 1 AS one FROM user_groups ug \
                     JOIN group_permissions gp ON gp.group_id = ug.group_id \
                     WHERE ug.user_id = ? AND gp.permission = 'admin' \
                     LIMIT 1",
                )
                .bind(user_id.to_string())
                .fetch_optional(&local.pool)
                .await?;
                Ok(row.is_some())
            }
            Backend::Relay(relay) => {
                let bearer = relay.resolve_auth(token);
                let user: Value = relay
                    .request_json("GET", &format!("/users/{user_id}"), None, bearer.as_deref())
                    .await?;
                Ok(user
                    .get("is_admin")
                    .and_then(Value::as_bool)
                    .unwrap_or(false))
            }
        }
    }

    /// Promote or demote a user by joining/leaving an admin group. Demoting the
    /// last active admin fails with [`Error::LastAdmin`].
    pub async fn set_admin(
        &self,
        user_id: Uuid,
        is_admin: bool,
        token: Option<&str>,
    ) -> Result<bool> {
        let local = match &*self.backend {
            Backend::Local(local) => local,
            Backend::Relay(_) => return self.set_admin_relay(user_id, is_admin, token).await,
        };
        local.verify_if_present(token)?;
        let mut guarded = AdminGuardedTx::begin(&local.pool).await?;
        let tx = &mut guarded.tx;

        if is_admin {
            // `admin` という名前の管理者グループを優先し、なければ最初の管理者
            // グループを使う。
            let existing: Option<i64> = sqlx::query_scalar(
                "SELECT g.id FROM groups g \
                 JOIN group_permissions gp ON gp.group_id = g.id \
                 WHERE gp.permission = 'admin' \
                 ORDER BY g.name <> 'admin', g.id LIMIT 1",
            )
            .fetch_optional(&mut **tx)
            .await?;
            let group_id = match existing {
                Some(id) => id,
                None => create_admin_group(tx).await?,
            };
            sqlx::query("INSERT OR IGNORE INTO user_groups (user_id, group_id) VALUES (?, ?)")
                .bind(user_id.to_string())
                .bind(group_id)
                .execute(&mut **tx)
                .await?;
        } else {
            sqlx::query(
                "DELETE FROM user_groups \
                 WHERE user_id = ? \
                   AND group_id IN (SELECT group_id FROM group_permissions \
                                    WHERE permission = 'admin')",
            )
            .bind(user_id.to_string())
            .execute(&mut **tx)
            .await?;
        }

        guarded.commit().await?;
        Ok(true)
    }

    /// Relay implementation of [`set_admin`](Self::set_admin): drives the same
    /// admin-group membership change through the public group endpoints. Unlike
    /// the local path this is not a single transaction, but admin changes are
    /// rare enough that the extra round-trips are acceptable.
    async fn set_admin_relay(
        &self,
        user_id: Uuid,
        is_admin: bool,
        token: Option<&str>,
    ) -> Result<bool> {
        let groups = GroupManager::new(self.backend.clone());
        let admin_groups: Vec<Group> = groups
            .list_all(token)
            .await?
            .into_iter()
            .filter(|g| g.is_admin)
            .collect();
        if is_admin {
            let group_id = if let Some(g) = admin_groups.iter().find(|g| g.name == "admin") {
                g.id
            } else if let Some(g) = admin_groups.first() {
                g.id
            } else {
                groups
                    .create("admin", "UserPermission 管理者", true, token)
                    .await?
                    .id
            };
            groups.add_user(group_id, user_id, token).await?;
        } else {
            for g in admin_groups {
                groups.remove_user(g.id, user_id, token).await?;
            }
        }
        Ok(true)
    }

    /// Log in with a username and password, returning a freshly issued access
    /// token (or `None` if the credentials are rejected).
    ///
    /// - local: verifies the password and signs a JWT with the configured
    ///   token manager. `expires_in` sets the token lifetime.
    /// - relay: delegates to the central server's `POST /token` and stores the
    ///   returned token internally for subsequent requests. `expires_in` is
    ///   ignored — the server owns the token lifetime.
    pub(crate) async fn login(
        &self,
        username: &str,
        password: &str,
        expires_in: Duration,
    ) -> Result<Option<String>> {
        match &*self.backend {
            Backend::Local(local) => {
                let token_manager = local
                    .token_manager
                    .as_ref()
                    .ok_or(Error::MissingTokenManager)?;
                let row = sqlx::query("SELECT * FROM users WHERE username = ? AND is_active = 1")
                    .bind(username)
                    .fetch_optional(&local.pool)
                    .await?;
                let Some(row) = row else {
                    return Ok(None);
                };
                let stored_hash: String = row.try_get("password_hash")?;
                if !verify(password, &stored_hash) {
                    return Ok(None);
                }
                let user = User::from_row(&row)?;
                let token_version: i64 = row.try_get("token_version")?;
                // 権限はトークンに含めない。発行後の付与・剥奪が反映されなくなる
                // ため、検証側は常に DB の現在値を参照する。
                let mut extra = Map::new();
                extra.insert("ver".into(), Value::Number(token_version.into()));
                let token = token_manager.create_token(
                    user.id,
                    &user.username,
                    expires_in,
                    Some(&extra),
                )?;
                Ok(Some(token))
            }
            Backend::Relay(relay) => match relay.login(username, password).await {
                Ok(token) => Ok(Some(token)),
                // Invalid credentials surface as 401 on the relay; map to `None`
                // so both backends report a failed login the same way.
                Err(Error::Relay { status: 401, .. }) => Ok(None),
                Err(e) => Err(e),
            },
        }
    }
}

/// `admin` 権限を持つグループを新しく作る。
///
/// `admin` という名前の別のグループが既にある場合は、そのメンバーまで管理者に
/// してしまわないように、権限を足さず別名 (`admin-2` など) で作る。
async fn create_admin_group(conn: &mut SqliteConnection) -> Result<i64> {
    let mut name = "admin".to_string();
    let mut suffix = 1;
    while sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM groups WHERE name = ?)")
        .bind(&name)
        .fetch_one(&mut *conn)
        .await?
    {
        suffix += 1;
        name = format!("admin-{suffix}");
    }
    let id: i64 =
        sqlx::query_scalar("INSERT INTO groups (name, description) VALUES (?, ?) RETURNING id")
            .bind(name)
            .bind("UserPermission 管理者")
            .fetch_one(&mut *conn)
            .await?;
    insert_grant(conn, id, PERM_ADMIN).await?;
    Ok(id)
}

/// Map a relay `409 Conflict` response onto [`Error::Conflict`] so a duplicate
/// username raises the same error variant as the local backend (and is caught
/// by [`Error::is_unique_violation`]).
fn map_relay_conflict(err: Error) -> Error {
    match err {
        Error::Relay { status: 409, body } => Error::Conflict(body),
        other => other,
    }
}

fn map_unique_error(err: sqlx::Error) -> Error {
    if let sqlx::Error::Database(ref db_err) = err {
        if db_err
            .code()
            .map(|c| c == "2067" || c == "1555")
            .unwrap_or(false)
        {
            return Error::Conflict("UNIQUE constraint failed".into());
        }
    }
    Error::Db(err)
}
