use std::sync::Arc;

use axum::extract::{Form, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use user_permission_core::{
    is_system_permission, Action, App, Group, GroupRole, GroupUpdate, Permission, PermissionSet,
    Principal, User, UserUpdate, PERM_ADMIN,
};
use uuid::Uuid;

use crate::auth::{forbidden, require, AdminUser, AuthUser, Caller};
use crate::error::ApiError;
use crate::state::AppState;

/// `POST /token` form. Supports two OAuth2-style grants:
/// - `password` (default when `grant_type` is omitted): `username` + `password`.
/// - `client_credentials`: `client_id` + `client_secret` for service clients.
#[derive(Deserialize)]
pub struct TokenForm {
    #[serde(default)]
    pub grant_type: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
}

#[derive(Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    /// 発行元サーバーの識別子。クライアントはこれを保存し、リレー先を
    /// 切り替えた際に別サーバーへ誤接続していないか検証できる。
    pub server_id: String,
}

#[derive(Serialize)]
pub struct UserResponse {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub is_active: bool,
    pub is_admin: bool,
    pub created_at: String,
    pub updated_at: String,
}

impl UserResponse {
    fn from_user(user: User, is_admin: bool) -> Self {
        Self {
            id: user.id,
            username: user.username,
            display_name: user.display_name,
            is_active: user.is_active,
            is_admin,
            created_at: user.created_at,
            updated_at: user.updated_at,
        }
    }
}

/// `GET /me`。`permissions` は含意を展開した、実際に使える権限の一覧。
#[derive(Serialize)]
pub struct MeResponse {
    #[serde(flatten)]
    pub user: UserResponse,
    pub permissions: PermissionSet,
}

#[derive(Serialize)]
pub struct MemberResponse {
    #[serde(flatten)]
    pub user: UserResponse,
    pub role: GroupRole,
}

#[derive(Serialize)]
pub struct GroupResponse {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub is_admin: bool,
    pub created_at: String,
    pub updated_at: String,
}

impl From<user_permission_core::Group> for GroupResponse {
    fn from(g: user_permission_core::Group) -> Self {
        Self {
            id: g.id,
            name: g.name,
            description: g.description,
            is_admin: g.is_admin,
            created_at: g.created_at,
            updated_at: g.updated_at,
        }
    }
}

#[derive(Deserialize)]
pub struct UserListQuery {
    #[serde(default)]
    pub username: Option<String>,
}

#[derive(Deserialize)]
pub struct UserCreate {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub display_name: String,
}

#[derive(Deserialize)]
pub struct UserPatch {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub is_active: Option<bool>,
}

#[derive(Deserialize)]
pub struct GroupCreate {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub is_admin: bool,
}

#[derive(Deserialize)]
pub struct GroupPatch {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub is_admin: Option<bool>,
}

#[derive(Deserialize)]
pub struct GroupMember {
    /// 省略可。指定する場合はパスのグループ ID と一致していなければならない。
    #[serde(default)]
    pub group_id: Option<i64>,
    /// 追加するユーザー。`user_id` か `username` のどちらか一方を指定する。
    /// 全ユーザーを閲覧できない manager は ID を調べられないため、ユーザー名でも
    /// 指定できるようにしている。
    #[serde(default)]
    pub user_id: Option<Uuid>,
    #[serde(default)]
    pub username: Option<String>,
}

#[derive(Deserialize)]
pub struct MemberRolePut {
    pub role: GroupRole,
}

#[derive(Deserialize)]
pub struct IntrospectQuery {
    /// 指定すると、そのアプリの権限だけを返す。
    #[serde(default)]
    pub app: Option<String>,
}

#[derive(Deserialize)]
pub struct AppPut {
    #[serde(default)]
    pub description: String,
}

#[derive(Deserialize)]
pub struct ServiceClientCreate {
    #[serde(default)]
    pub name: String,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

#[derive(Serialize)]
pub struct ServiceClientResponse {
    pub id: i64,
    pub client_id: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub is_active: bool,
    pub expires_at: Option<String>,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

impl From<user_permission_core::ServiceClient> for ServiceClientResponse {
    fn from(c: user_permission_core::ServiceClient) -> Self {
        Self {
            id: c.id,
            client_id: c.client_id,
            name: c.name,
            scopes: c.scopes,
            is_active: c.is_active,
            expires_at: c.expires_at,
            created_at: c.created_at,
            last_used_at: c.last_used_at,
        }
    }
}

/// Returned only at creation / rotation: includes the plaintext secret, which
/// is never retrievable afterwards.
#[derive(Serialize)]
pub struct ServiceClientCreated {
    #[serde(flatten)]
    pub client: ServiceClientResponse,
    pub client_secret: String,
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/token", post(login))
        .route("/introspect", post(introspect))
        .route("/server-info", get(server_info))
        .route("/me", get(me))
        .route("/users", post(create_user).get(list_users))
        .route(
            "/users/:user_id",
            get(get_user).patch(update_user).delete(delete_user),
        )
        .route("/users/:user_id/groups", get(list_user_groups))
        .route("/users/:user_id/permissions", get(list_user_permissions))
        .route("/users/:user_id/revoke-tokens", post(revoke_tokens))
        .route("/groups", post(create_group).get(list_groups))
        .route(
            "/groups/:group_id",
            get(get_group).patch(update_group).delete(delete_group),
        )
        .route(
            "/groups/:group_id/members",
            post(add_member).get(list_members),
        )
        .route(
            "/groups/:group_id/members/:user_id",
            put(set_member_role).delete(remove_member),
        )
        .route(
            "/groups/:group_id/permissions",
            get(list_group_permissions),
        )
        // アプリ権限の名前は `/` を含むため、ワイルドカードで受ける。
        .route(
            "/groups/:group_id/permissions/*permission",
            put(grant_group_permission).delete(revoke_group_permission),
        )
        .route("/permissions", get(list_permissions))
        .route("/apps", get(list_apps))
        .route("/apps/:key", get(get_app).put(put_app).delete(delete_app))
        .route(
            "/apps/:key/permissions",
            get(list_app_permissions).put(set_app_permissions),
        )
        .route(
            "/service-clients",
            post(create_service_client).get(list_service_clients),
        )
        .route("/service-clients/:id", delete(delete_service_client))
        .route(
            "/service-clients/:id/rotate",
            post(rotate_service_client_secret),
        )
}

/// Reject the request with 429 when the login-guard key is currently locked.
fn ensure_not_locked(state: &AppState, key: &str) -> Result<(), ApiError> {
    if let Some(remaining) = state.login_guard.check(key) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            format!(
                "too many failed login attempts; retry in {}s",
                remaining.as_secs().max(1)
            ),
        ));
    }
    Ok(())
}

async fn login(
    State(state): State<Arc<AppState>>,
    Form(form): Form<TokenForm>,
) -> Result<Json<TokenResponse>, ApiError> {
    let token = match form.grant_type.as_deref() {
        Some("client_credentials") => {
            let client_id = form
                .client_id
                .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "client_id is required"))?;
            let client_secret = form.client_secret.ok_or_else(|| {
                ApiError::new(StatusCode::BAD_REQUEST, "client_secret is required")
            })?;
            let guard_key = format!("client:{client_id}");
            ensure_not_locked(&state, &guard_key)?;
            match state
                .db
                .login_service(&client_id, &client_secret, state.config.token_expires)
                .await?
            {
                Some(token) => {
                    state.login_guard.record_success(&guard_key);
                    token
                }
                None => {
                    let failures = state.login_guard.record_failure(&guard_key);
                    tracing::warn!(client_id = %client_id, failures, "client-credentials login failed");
                    return Err(ApiError::unauthorized("Invalid client credentials"));
                }
            }
        }
        Some("password") | None => {
            let username = form
                .username
                .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "username is required"))?;
            let password = form
                .password
                .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "password is required"))?;
            let guard_key = format!("user:{username}");
            ensure_not_locked(&state, &guard_key)?;
            match state
                .db
                .login(&username, &password, state.config.token_expires)
                .await?
            {
                Some(token) => {
                    state.login_guard.record_success(&guard_key);
                    token
                }
                None => {
                    let failures = state.login_guard.record_failure(&guard_key);
                    tracing::warn!(username = %username, failures, "login failed");
                    return Err(ApiError::unauthorized("Invalid username or password"));
                }
            }
        }
        Some(other) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("unsupported grant_type: {other}"),
            ));
        }
    };
    let server_id = state.db.server_id().await?;
    Ok(Json(TokenResponse {
        access_token: token,
        token_type: "bearer",
        server_id,
    }))
}

#[derive(Serialize)]
pub struct ServerInfo {
    pub server_id: String,
}

/// このサーバーインスタンスの識別子を返す。認証不要。クライアントは接続先の
/// すり替わり検出のためにこの値を pin できる。
async fn server_info(State(state): State<Arc<AppState>>) -> Result<Json<ServerInfo>, ApiError> {
    let server_id = state.db.server_id().await?;
    Ok(Json(ServerInfo { server_id }))
}

#[derive(Serialize)]
pub struct IntrospectResponse {
    pub server_id: String,
    pub principal: Principal,
    /// 現在有効な権限 (含意は展開済み)。毎回 DB から求めるので、付与や剥奪は
    /// 発行済みのトークンにもすぐ反映される。
    pub permissions: PermissionSet,
}

/// Resolve the bearer token to its [`Principal`] (user or service client) and
/// effective permissions. Apps call this to authorize their own users; relay
/// backends use it to delegate token classification to this server.
/// 応答には発行元の `server_id` を含み、リレークライアントが接続先の
/// すり替わりを検出できるようにする。
async fn introspect(
    State(state): State<Arc<AppState>>,
    Query(query): Query<IntrospectQuery>,
    headers: HeaderMap,
) -> Result<Json<IntrospectResponse>, ApiError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .ok_or_else(|| ApiError::unauthorized("missing token"))?;
    let access = state
        .db
        .resolve_access(token)
        .await?
        .ok_or_else(|| ApiError::unauthorized("invalid or expired token"))?;
    let permissions = match &query.app {
        Some(key) => access.permissions.for_app(key),
        None => access.permissions,
    };
    let server_id = state.db.server_id().await?;
    Ok(Json(IntrospectResponse {
        server_id,
        principal: access.principal,
        permissions,
    }))
}

async fn me(
    State(state): State<Arc<AppState>>,
    AuthUser(user): AuthUser,
) -> Result<Json<MeResponse>, ApiError> {
    let permissions = state.db.users().permissions(user.id, None).await?;
    let is_admin = permissions.contains(PERM_ADMIN);
    Ok(Json(MeResponse {
        user: UserResponse::from_user(user, is_admin),
        permissions,
    }))
}

async fn create_user(
    State(state): State<Arc<AppState>>,
    caller: Option<Caller>,
    Json(body): Json<UserCreate>,
) -> Result<(StatusCode, Json<UserResponse>), ApiError> {
    let authorized = match &caller {
        Some(Caller(access)) => state.db.authorize(access, Action::CreateUser).await?,
        None => false,
    };
    if !authorized && !state.registration_open().await? {
        return Err(match caller {
            Some(_) => forbidden(),
            None => ApiError::unauthorized("self-registration is disabled; log in first"),
        });
    }
    let user = state
        .db
        .users()
        .create(&body.username, &body.password, &body.display_name, None)
        .await
        .map_err(|e| {
            if e.is_unique_violation() {
                ApiError::new(StatusCode::CONFLICT, "Username already exists")
            } else {
                ApiError::from(e)
            }
        })?;
    let is_admin = state.db.users().is_admin(user.id, None).await?;
    Ok((
        StatusCode::CREATED,
        Json(UserResponse::from_user(user, is_admin)),
    ))
}

async fn list_users(
    State(state): State<Arc<AppState>>,
    Caller(access): Caller,
    Query(query): Query<UserListQuery>,
) -> Result<Json<Vec<UserResponse>>, ApiError> {
    let users = if state.db.authorize(&access, Action::ReadUsers).await? {
        match query.username {
            Some(username) => state
                .db
                .users()
                .get_by_username(&username, None)
                .await?
                .into_iter()
                .collect(),
            None => state.db.users().list_all(None).await?,
        }
    } else if let Principal::User(me) = access.principal {
        // 一般ユーザーには自分自身だけを返す（他ユーザー名の探索を防ぐ）。
        match &query.username {
            Some(username) if *username != me.username => vec![],
            _ => vec![me],
        }
    } else {
        return Err(forbidden());
    };
    let mut out = Vec::with_capacity(users.len());
    for u in users {
        let admin = state.db.users().is_admin(u.id, None).await?;
        out.push(UserResponse::from_user(u, admin));
    }
    Ok(Json(out))
}

async fn get_user(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<Uuid>,
    Caller(access): Caller,
) -> Result<Json<UserResponse>, ApiError> {
    require(&state, &access, Action::ReadUser(user_id)).await?;
    let user = state
        .db
        .users()
        .get_by_id(user_id, None)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "User not found"))?;
    let is_admin = state.db.users().is_admin(user.id, None).await?;
    Ok(Json(UserResponse::from_user(user, is_admin)))
}

async fn update_user(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<Uuid>,
    Caller(access): Caller,
    Json(body): Json<UserPatch>,
) -> Result<Json<UserResponse>, ApiError> {
    require(&state, &access, Action::WriteUser(user_id)).await?;
    let updated = state
        .db
        .users()
        .update(
            user_id,
            UserUpdate {
                username: body.username,
                password: body.password,
                display_name: body.display_name,
                is_active: body.is_active,
            },
            None,
        )
        .await
        .map_err(|e| {
            if e.is_unique_violation() {
                ApiError::new(StatusCode::CONFLICT, "Username already exists")
            } else {
                ApiError::from(e)
            }
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "User not found"))?;
    let is_admin = state.db.users().is_admin(updated.id, None).await?;
    Ok(Json(UserResponse::from_user(updated, is_admin)))
}

async fn delete_user(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<Uuid>,
    Caller(access): Caller,
) -> Result<StatusCode, ApiError> {
    require(&state, &access, Action::WriteUser(user_id)).await?;
    if !state.db.users().delete(user_id, None).await? {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "User not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Invalidate every outstanding token for a user (their own, or any user's
/// when called by an admin). The caller's current token is revoked too when
/// targeting themselves.
async fn revoke_tokens(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<Uuid>,
    Caller(access): Caller,
) -> Result<StatusCode, ApiError> {
    require(&state, &access, Action::WriteUser(user_id)).await?;
    if !state.db.users().revoke_tokens(user_id, None).await? {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "User not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_user_groups(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<Uuid>,
    Caller(access): Caller,
) -> Result<Json<Vec<GroupResponse>>, ApiError> {
    require(&state, &access, Action::ReadUser(user_id)).await?;
    let groups = state.db.groups().get_user_groups(user_id, None).await?;
    Ok(Json(groups.into_iter().map(Into::into).collect()))
}

async fn list_user_permissions(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<Uuid>,
    Caller(access): Caller,
) -> Result<Json<PermissionSet>, ApiError> {
    require(&state, &access, Action::ReadUser(user_id)).await?;
    if state.db.users().get_by_id(user_id, None).await?.is_none() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "User not found"));
    }
    Ok(Json(state.db.users().permissions(user_id, None).await?))
}

async fn create_group(
    State(state): State<Arc<AppState>>,
    Caller(access): Caller,
    Json(body): Json<GroupCreate>,
) -> Result<(StatusCode, Json<GroupResponse>), ApiError> {
    require(&state, &access, Action::CreateGroup).await?;
    if body.is_admin {
        require(&state, &access, Action::Administer).await?;
    }
    let group = state
        .db
        .groups()
        .create(&body.name, &body.description, body.is_admin, None)
        .await
        .map_err(|e| {
            if e.is_unique_violation() {
                ApiError::new(StatusCode::CONFLICT, "Group name already exists")
            } else {
                ApiError::from(e)
            }
        })?;
    Ok((StatusCode::CREATED, Json(group.into())))
}

async fn list_groups(
    State(state): State<Arc<AppState>>,
    Caller(access): Caller,
) -> Result<Json<Vec<GroupResponse>>, ApiError> {
    let groups = if state.db.authorize(&access, Action::ReadGroups).await? {
        state.db.groups().list_all(None).await?
    } else if let Some(me) = access.user_id() {
        // 一般ユーザーには所属グループだけを返す。
        state.db.groups().get_user_groups(me, None).await?
    } else {
        return Err(forbidden());
    };
    Ok(Json(groups.into_iter().map(Into::into).collect()))
}

async fn get_group(
    State(state): State<Arc<AppState>>,
    Path(group_id): Path<i64>,
    Caller(access): Caller,
) -> Result<Json<GroupResponse>, ApiError> {
    require(&state, &access, Action::ReadGroup(group_id)).await?;
    Ok(Json(find_group(&state, group_id).await?.into()))
}

async fn find_group(state: &AppState, group_id: i64) -> Result<Group, ApiError> {
    state
        .db
        .groups()
        .get_by_id(group_id, None)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Group not found"))
}

async fn update_group(
    State(state): State<Arc<AppState>>,
    Path(group_id): Path<i64>,
    Caller(access): Caller,
    Json(body): Json<GroupPatch>,
) -> Result<Json<GroupResponse>, ApiError> {
    require(&state, &access, Action::WriteGroup(group_id)).await?;
    if body.is_admin.is_some() {
        let current = find_group(&state, group_id).await?;
        if body.is_admin != Some(current.is_admin) {
            require(&state, &access, Action::Administer).await?;
        }
    }
    let updated = state
        .db
        .groups()
        .update(
            group_id,
            GroupUpdate {
                name: body.name,
                description: body.description,
                is_admin: body.is_admin,
            },
            None,
        )
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Group not found"))?;
    Ok(Json(updated.into()))
}

async fn delete_group(
    State(state): State<Arc<AppState>>,
    Path(group_id): Path<i64>,
    Caller(access): Caller,
) -> Result<StatusCode, ApiError> {
    require(&state, &access, Action::WriteGroup(group_id)).await?;
    if !state.db.groups().delete(group_id, None).await? {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "Group not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn add_member(
    State(state): State<Arc<AppState>>,
    Path(group_id): Path<i64>,
    Caller(access): Caller,
    Json(body): Json<GroupMember>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    require(&state, &access, Action::ManageMembers(group_id)).await?;
    if body.group_id.is_some_and(|id| id != group_id) {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "group_id mismatch"));
    }
    let user_id = match (body.user_id, body.username) {
        (Some(id), None) => id,
        (None, Some(name)) => {
            state
                .db
                .users()
                .get_by_username(&name, None)
                .await?
                .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "User not found"))?
                .id
        }
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "specify either user_id or username",
            ))
        }
    };
    if !state.db.groups().add_user(group_id, user_id, None).await? {
        return Err(ApiError::new(StatusCode::CONFLICT, "Already a member"));
    }
    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({"detail": "Member added"})),
    ))
}

async fn remove_member(
    State(state): State<Arc<AppState>>,
    Path((group_id, user_id)): Path<(i64, Uuid)>,
    Caller(access): Caller,
) -> Result<StatusCode, ApiError> {
    require(&state, &access, Action::ManageMembers(group_id)).await?;
    if !state
        .db
        .groups()
        .remove_user(group_id, user_id, None)
        .await?
    {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "Member not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_members(
    State(state): State<Arc<AppState>>,
    Path(group_id): Path<i64>,
    Caller(access): Caller,
) -> Result<Json<Vec<MemberResponse>>, ApiError> {
    require(&state, &access, Action::ReadGroup(group_id)).await?;
    let members = state.db.groups().list_memberships(group_id, None).await?;
    let mut out = Vec::with_capacity(members.len());
    for m in members {
        let admin = state.db.users().is_admin(m.user.id, None).await?;
        out.push(MemberResponse {
            user: UserResponse::from_user(m.user, admin),
            role: m.role,
        });
    }
    Ok(Json(out))
}

/// 役割の変更は manager 自身には許さない。manager が別の manager を任命できると、
/// 委譲の範囲が広がり続けるため。
async fn set_member_role(
    State(state): State<Arc<AppState>>,
    Path((group_id, user_id)): Path<(i64, Uuid)>,
    Caller(access): Caller,
    Json(body): Json<MemberRolePut>,
) -> Result<StatusCode, ApiError> {
    require(&state, &access, Action::WriteGroup(group_id)).await?;
    if !state
        .db
        .groups()
        .set_role(group_id, user_id, body.role, None)
        .await?
    {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "Member not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// グループに付与されている権限。含意は展開しない。
async fn list_group_permissions(
    State(state): State<Arc<AppState>>,
    Path(group_id): Path<i64>,
    Caller(access): Caller,
) -> Result<Json<Vec<String>>, ApiError> {
    require(&state, &access, Action::ReadGroup(group_id)).await?;
    find_group(&state, group_id).await?;
    Ok(Json(state.db.groups().permissions(group_id, None).await?))
}

/// 権限の付与・剥奪に必要な操作。システム権限は `admin` だけが扱える。
fn grant_action(group_id: i64, permission: &str) -> Action {
    if is_system_permission(permission) {
        Action::Administer
    } else {
        Action::WriteGroup(group_id)
    }
}

async fn grant_group_permission(
    State(state): State<Arc<AppState>>,
    Path((group_id, permission)): Path<(i64, String)>,
    Caller(access): Caller,
) -> Result<StatusCode, ApiError> {
    require(&state, &access, grant_action(group_id, &permission)).await?;
    state.db.groups().grant(group_id, &permission, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke_group_permission(
    State(state): State<Arc<AppState>>,
    Path((group_id, permission)): Path<(i64, String)>,
    Caller(access): Caller,
) -> Result<StatusCode, ApiError> {
    require(&state, &access, grant_action(group_id, &permission)).await?;
    if !state.db.groups().revoke(group_id, &permission, None).await? {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "Permission not granted",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// 付与できるすべての権限 (システム権限とアプリ権限)。
async fn list_permissions(
    State(state): State<Arc<AppState>>,
    Caller(access): Caller,
) -> Result<Json<Vec<Permission>>, ApiError> {
    require(&state, &access, Action::ReadGroups).await?;
    Ok(Json(state.db.list_permissions(None).await?))
}

async fn list_apps(
    State(state): State<Arc<AppState>>,
    Caller(access): Caller,
) -> Result<Json<Vec<App>>, ApiError> {
    require(&state, &access, Action::ReadGroups).await?;
    Ok(Json(state.db.apps().list_all(None).await?))
}

async fn find_app(state: &AppState, key: &str) -> Result<App, ApiError> {
    state
        .db
        .apps()
        .get(key, None)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "App not found"))
}

async fn get_app(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    Caller(access): Caller,
) -> Result<Json<App>, ApiError> {
    require(&state, &access, Action::ReadGroups).await?;
    Ok(Json(find_app(&state, &key).await?))
}

async fn put_app(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    AdminUser(_): AdminUser,
    Json(body): Json<AppPut>,
) -> Result<Json<App>, ApiError> {
    Ok(Json(state.db.apps().put(&key, &body.description, None).await?))
}

async fn delete_app(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    AdminUser(_): AdminUser,
) -> Result<StatusCode, ApiError> {
    if !state.db.apps().delete(&key, None).await? {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "App not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_app_permissions(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    Caller(access): Caller,
) -> Result<Json<Vec<Permission>>, ApiError> {
    require(&state, &access, Action::ReadGroups).await?;
    find_app(&state, &key).await?;
    Ok(Json(state.db.apps().permissions(&key, None).await?))
}

async fn set_app_permissions(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    AdminUser(_): AdminUser,
    Json(body): Json<Vec<Permission>>,
) -> Result<StatusCode, ApiError> {
    state.db.apps().set_permissions(&key, &body, None).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn create_service_client(
    State(state): State<Arc<AppState>>,
    AdminUser(_): AdminUser,
    Json(body): Json<ServiceClientCreate>,
) -> Result<(StatusCode, Json<ServiceClientCreated>), ApiError> {
    let (client, secret) = state
        .db
        .service_clients()
        .create(&body.name, &body.scopes, body.expires_at.as_deref())
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(ServiceClientCreated {
            client: client.into(),
            client_secret: secret,
        }),
    ))
}

async fn list_service_clients(
    State(state): State<Arc<AppState>>,
    AdminUser(_): AdminUser,
) -> Result<Json<Vec<ServiceClientResponse>>, ApiError> {
    let clients = state.db.service_clients().list().await?;
    Ok(Json(clients.into_iter().map(Into::into).collect()))
}

async fn delete_service_client(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    AdminUser(_): AdminUser,
) -> Result<StatusCode, ApiError> {
    if !state.db.service_clients().delete(id).await? {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "Service client not found",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn rotate_service_client_secret(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    AdminUser(_): AdminUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    let secret = state
        .db
        .service_clients()
        .rotate_secret(id)
        .await?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Service client not found"))?;
    Ok(Json(serde_json::json!({ "client_secret": secret })))
}
