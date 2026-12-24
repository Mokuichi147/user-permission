//! HTMX + Tailwind WebUI ported from the legacy `webui.py`.
//!
//! Askama templates live under `crates/user-permission/templates/`. Handlers ask
//! the core policy (via `denied` / `allowed`) both to gate each operation and to
//! decide which controls to show.

use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Path, State};
use axum::http::header::{CONTENT_TYPE, LOCATION, SET_COOKIE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::Router;
use serde::Deserialize;
use user_permission_core::{
    is_system_permission, Access, Action, App, Error, Group, GroupRole, GroupUpdate, Membership,
    Permission, PermissionSet, Principal, User, UserUpdate,
};
use uuid::Uuid;

use crate::state::AppState;

const COOKIE_NAME: &str = "up_token";
const LAST_ADMIN_MESSAGE: &str = "有効な管理者がいなくなるため、この操作はできません";
const STILL_GRANTED_MESSAGE: &str =
    "グループまたはサービスクライアントに付与されています。先に剥奪してください";
const HX_REQUEST: HeaderName = HeaderName::from_static("hx-request");
const HX_REDIRECT: HeaderName = HeaderName::from_static("hx-redirect");

// ---------------------------------------------------------------------------
// View structs
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct UserView {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub is_active: bool,
    pub created_at: String,
    pub updated_at: String,
    pub is_admin: bool,
}

impl UserView {
    fn from_user(u: User, is_admin: bool) -> Self {
        Self {
            id: u.id,
            username: u.username,
            display_name: u.display_name,
            is_active: u.is_active,
            created_at: u.created_at,
            updated_at: u.updated_at,
            is_admin,
        }
    }
}

/// ユーザー一覧の 1 行。`can_write` は閲覧者がこのユーザーを変更できるか。
struct UserRow {
    user: UserView,
    can_write: bool,
}

/// グループ一覧の 1 行。
struct GroupRow {
    group: Group,
    can_write: bool,
}

/// グループ詳細の権限 1 行。
struct PermissionRow {
    name: String,
    description: String,
    granted: bool,
    can_change: bool,
}

// ---------------------------------------------------------------------------
// Templates
// ---------------------------------------------------------------------------

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate<'a> {
    prefix: &'a str,
    user: Option<&'a UserView>,
    is_admin: bool,
    registration_open: bool,
    error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "register.html")]
struct RegisterTemplate<'a> {
    prefix: &'a str,
    user: Option<&'a UserView>,
    is_admin: bool,
    error: Option<&'a str>,
    values_username: &'a str,
    values_display_name: &'a str,
}

#[derive(Template)]
#[template(path = "index.html")]
struct IndexTemplate<'a> {
    prefix: &'a str,
    user: Option<&'a UserView>,
    is_admin: bool,
    user_count: usize,
    group_count: usize,
    my_groups: &'a [Group],
}

#[derive(Template)]
#[template(path = "users.html")]
struct UsersTemplate<'a> {
    prefix: &'a str,
    user: Option<&'a UserView>,
    is_admin: bool,
    can_create: bool,
    rows: &'a [UserRow],
    current_user_id: Uuid,
}

#[derive(Template)]
#[template(path = "user_row.html")]
struct UserRowTemplate<'a> {
    prefix: &'a str,
    row: &'a UserRow,
    current_user_id: Uuid,
    is_admin: bool,
}

#[derive(Template)]
#[template(path = "me.html")]
struct MeTemplate<'a> {
    prefix: &'a str,
    user: Option<&'a UserView>,
    is_admin: bool,
    my_groups: &'a [Group],
    permissions: &'a PermissionSet,
    profile_success: bool,
    profile_error: Option<&'a str>,
    password_success: bool,
    password_error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "user_edit.html")]
struct UserEditTemplate<'a> {
    prefix: &'a str,
    user: Option<&'a UserView>,
    is_admin: bool,
    target: &'a UserView,
    target_is_admin: bool,
    target_groups: &'a [Group],
    profile_success: bool,
    profile_error: Option<&'a str>,
    password_success: bool,
    password_error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "groups.html")]
struct GroupsTemplate<'a> {
    prefix: &'a str,
    user: Option<&'a UserView>,
    is_admin: bool,
    can_create: bool,
    rows: &'a [GroupRow],
}

#[derive(Template)]
#[template(path = "group_row.html")]
struct GroupRowTemplate<'a> {
    prefix: &'a str,
    row: &'a GroupRow,
}

#[derive(Template)]
#[template(path = "group_detail.html")]
struct GroupDetailTemplate<'a> {
    prefix: &'a str,
    user: Option<&'a UserView>,
    is_admin: bool,
    group: &'a Group,
    /// グループの変更・削除と、メンバーの役割変更ができる。
    can_write: bool,
    /// メンバーの追加・削除ができる。
    can_manage_members: bool,
    /// 全ユーザーを閲覧できる。できなければ、追加するユーザーは名前で指定する。
    can_list_users: bool,
    members: &'a [Membership],
    non_members: &'a [User],
    permissions: &'a [PermissionRow],
    update_success: bool,
    update_error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "member_row.html")]
struct MemberRowTemplate<'a> {
    prefix: &'a str,
    m: &'a Membership,
    group: &'a Group,
    can_write: bool,
    can_manage_members: bool,
}

#[derive(Template)]
#[template(path = "permission_row.html")]
struct PermissionRowTemplate<'a> {
    prefix: &'a str,
    group: &'a Group,
    p: &'a PermissionRow,
}

#[derive(Template)]
#[template(path = "apps.html")]
struct AppsTemplate<'a> {
    prefix: &'a str,
    user: Option<&'a UserView>,
    is_admin: bool,
    apps: &'a [App],
    error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "app_detail.html")]
struct AppDetailTemplate<'a> {
    prefix: &'a str,
    user: Option<&'a UserView>,
    is_admin: bool,
    app: &'a App,
    permissions: &'a [Permission],
    error: Option<&'a str>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn render<T: Template>(tpl: T) -> Response {
    match tpl.render() {
        Ok(html) => (
            StatusCode::OK,
            [(CONTENT_TYPE, "text/html; charset=utf-8")],
            html,
        )
            .into_response(),
        Err(e) => {
            tracing::error!(error = %e, "template render failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "template render failed").into_response()
        }
    }
}

fn render_with_status<T: Template>(tpl: T, status: StatusCode) -> Response {
    match tpl.render() {
        Ok(html) => (status, [(CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "template render failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "template render failed").into_response()
        }
    }
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    let needle = format!("{COOKIE_NAME}=");
    for piece in raw.split(';') {
        let p = piece.trim();
        if let Some(v) = p.strip_prefix(&needle) {
            return Some(v.to_string());
        }
    }
    None
}

fn set_cookie_value(token: &str, max_age_secs: i64, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{COOKIE_NAME}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}{secure_attr}"
    )
}

fn delete_cookie_value(secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure_attr}")
}

/// パスワード起因のエラーを WebUI 向けの日本語メッセージにする。
fn password_error_message(err: &Error) -> &'static str {
    match err {
        Error::WeakPassword(_) => {
            "パスワードは8文字以上で、推測されやすいものは使えません"
        }
        _ => "更新に失敗しました",
    }
}

fn is_htmx(headers: &HeaderMap) -> bool {
    headers
        .get(&HX_REQUEST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("true"))
        .unwrap_or(false)
}

fn redirect_to(target: &str) -> Response {
    (
        StatusCode::SEE_OTHER,
        [(
            LOCATION,
            HeaderValue::from_str(target).unwrap_or(HeaderValue::from_static("/")),
        )],
    )
        .into_response()
}

/// HTMX にページ全体の遷移をさせる。
fn hx_redirect(target: &str) -> Response {
    match HeaderValue::from_str(target) {
        Ok(value) => (StatusCode::OK, [(HX_REDIRECT, value)]).into_response(),
        Err(_) => server_error_response(),
    }
}

fn redirect_to_login(prefix: &str, htmx: bool) -> Response {
    let target = format!("{prefix}/login");
    if htmx {
        (
            StatusCode::UNAUTHORIZED,
            [(
                HX_REDIRECT,
                HeaderValue::from_str(&target).unwrap_or(HeaderValue::from_static("/login")),
            )],
        )
            .into_response()
    } else {
        redirect_to(&target)
    }
}

/// ログイン中のユーザー。`access` は認可判定に、`user` は表示に使う。
struct Session {
    access: Access,
    user: UserView,
}

async fn current_user(state: &AppState, headers: &HeaderMap) -> Option<Session> {
    let token = cookie_token(headers)?;
    let access = state.db.resolve_access(&token).await.ok()??;
    let Principal::User(user) = &access.principal else {
        return None;
    };
    let user = UserView::from_user(user.clone(), access.is_admin());
    Some(Session { access, user })
}

/// `action` が許可されていれば `None`、いなければそのまま返せるエラー応答を返す。
async fn denied(state: &AppState, session: &Session, action: Action) -> Option<Response> {
    match state.db.authorize(&session.access, action).await {
        Ok(true) => None,
        Ok(false) => {
            Some((StatusCode::FORBIDDEN, "この操作を行う権限がありません").into_response())
        }
        Err(_) => Some(server_error_response()),
    }
}

async fn allowed(state: &AppState, session: &Session, action: Action) -> bool {
    denied(state, session, action).await.is_none()
}

/// 変更系の操作が失敗したときの応答。`fallback` は想定外のエラーの文言。
fn mutation_error(err: &Error, fallback: &'static str) -> Response {
    match err {
        Error::LastAdmin => (StatusCode::CONFLICT, LAST_ADMIN_MESSAGE).into_response(),
        Error::NotFound => (StatusCode::NOT_FOUND, "対象が見つかりません").into_response(),
        Error::Conflict(_) => (StatusCode::CONFLICT, STILL_GRANTED_MESSAGE).into_response(),
        _ => (StatusCode::INTERNAL_SERVER_ERROR, fallback).into_response(),
    }
}

fn prefix(state: &AppState) -> &str {
    state.config.webui_prefix.trim_end_matches('/')
}

fn webui_token_secs(state: &AppState) -> i64 {
    state.config.webui_token_expires.as_secs() as i64
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// Register every WebUI route under the given prefix. Uses `Router::merge`
/// (not `nest`) because axum 0.7's nest does not dispatch trailing-slash
/// requests like `/ui/` to the inner router's `/` route.
pub fn router(prefix: &str) -> Router<Arc<AppState>> {
    let p = prefix.trim_end_matches('/');
    let join = |path: &str| -> String {
        if p.is_empty() {
            format!("/{path}")
        } else {
            format!("{p}/{path}")
        }
    };
    let mut r: Router<Arc<AppState>> = Router::new();
    if p.is_empty() {
        r = r.route("/", get(index));
    } else {
        // `/ui` and `/ui/` both serve the dashboard.
        r = r.route(p, get(index)).route(&format!("{p}/"), get(index));
    }
    r.route(&join("login"), get(login_page).post(login_submit))
        .route(&join("logout"), post(logout))
        .route(&join("register"), get(register_page).post(register_submit))
        .route(&join("me"), get(me_page).post(me_update))
        .route(&join("me/password"), post(me_password))
        .route(&join("users"), get(users_page).post(users_create))
        .route(
            &join("users/:user_id"),
            get(users_edit_page)
                .post(users_edit_submit)
                .delete(users_delete),
        )
        .route(&join("users/:user_id/active"), post(users_toggle_active))
        .route(&join("users/:user_id/admin"), post(users_toggle_admin))
        .route(&join("users/:user_id/password"), post(users_reset_password))
        .route(&join("groups"), get(groups_page).post(groups_create))
        .route(
            &join("groups/:group_id"),
            get(group_detail).post(group_update).delete(group_delete),
        )
        .route(&join("groups/:group_id/members"), post(group_add_member))
        .route(
            &join("groups/:group_id/members/:user_id"),
            delete(group_remove_member),
        )
        .route(
            &join("groups/:group_id/members/:user_id/role"),
            post(group_set_role),
        )
        .route(
            &join("groups/:group_id/permissions"),
            post(group_set_permission),
        )
        .route(&join("apps"), get(apps_page).post(apps_create))
        .route(
            &join("apps/:key"),
            get(app_detail).post(app_update).delete(app_delete),
        )
        .route(&join("apps/:key/permissions"), post(app_add_permission))
        .route(
            &join("apps/:key/permissions/*name"),
            delete(app_remove_permission),
        )
}

// ---------------------------------------------------------------------------
// Auth handlers
// ---------------------------------------------------------------------------

async fn login_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let prefix = prefix(&state).to_string();
    if current_user(&state, &headers).await.is_some() {
        return redirect_to(&format!("{prefix}/"));
    }
    render(LoginTemplate {
        prefix: &prefix,
        user: None,
        is_admin: false,
        registration_open: state.registration_open().await.unwrap_or(false),
        error: None,
    })
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

async fn login_submit(State(state): State<Arc<AppState>>, Form(form): Form<LoginForm>) -> Response {
    let prefix = prefix(&state).to_string();
    let expires = state.config.webui_token_expires;
    // API の /token と同じキーを使い、両経路合算で試行回数を制限する。
    let guard_key = format!("user:{}", form.username);
    if state.login_guard.check(&guard_key).is_some() {
        return render_with_status(
            LoginTemplate {
                prefix: &prefix,
                user: None,
                is_admin: false,
                registration_open: state.registration_open().await.unwrap_or(false),
                error: Some("ログイン試行が多すぎます。しばらく待ってから再試行してください"),
            },
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    match state
        .db
        .login(&form.username, &form.password, expires)
        .await
    {
        Ok(Some(token)) => {
            state.login_guard.record_success(&guard_key);
            let max_age = webui_token_secs(&state);
            let cookie = set_cookie_value(&token, max_age, state.config.cookie_secure);
            let target = format!("{prefix}/");
            (
                StatusCode::SEE_OTHER,
                [
                    (LOCATION, HeaderValue::from_str(&target).unwrap()),
                    (SET_COOKIE, HeaderValue::from_str(&cookie).unwrap()),
                ],
            )
                .into_response()
        }
        _ => {
            let failures = state.login_guard.record_failure(&guard_key);
            tracing::warn!(username = %form.username, failures, "webui login failed");
            render_with_status(
                LoginTemplate {
                    prefix: &prefix,
                    user: None,
                    is_admin: false,
                    registration_open: state.registration_open().await.unwrap_or(false),
                    error: Some("ユーザー名またはパスワードが間違っています"),
                },
                StatusCode::OK,
            )
        }
    }
}

async fn logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let prefix = prefix(&state).to_string();
    let target = format!("{prefix}/login");
    // Server-side revocation: bump the user's token_version so the cookie's
    // JWT (and any other outstanding token of theirs) stops verifying, instead
    // of merely deleting the cookie client-side.
    if let Some(session) = current_user(&state, &headers).await {
        let _ = state.db.users().revoke_tokens(session.user.id, None).await;
    }
    let cookie = delete_cookie_value(state.config.cookie_secure);
    (
        StatusCode::SEE_OTHER,
        [
            (LOCATION, HeaderValue::from_str(&target).unwrap()),
            (SET_COOKIE, HeaderValue::from_str(&cookie).unwrap()),
        ],
    )
        .into_response()
}

async fn register_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let prefix = prefix(&state).to_string();
    if current_user(&state, &headers).await.is_some() {
        return redirect_to(&format!("{prefix}/"));
    }
    if !state.registration_open().await.unwrap_or(false) {
        return redirect_to(&format!("{prefix}/login"));
    }
    render(RegisterTemplate {
        prefix: &prefix,
        user: None,
        is_admin: false,
        error: None,
        values_username: "",
        values_display_name: "",
    })
}

#[derive(Deserialize)]
struct RegisterForm {
    username: String,
    password: String,
    #[serde(default)]
    display_name: String,
}

async fn register_submit(
    State(state): State<Arc<AppState>>,
    Form(form): Form<RegisterForm>,
) -> Response {
    let prefix = prefix(&state).to_string();
    if !state.registration_open().await.unwrap_or(false) {
        return (StatusCode::FORBIDDEN, "ユーザー登録は受け付けていません").into_response();
    }
    let expires = state.config.webui_token_expires;
    if let Err(err) = state
        .db
        .users()
        .create(&form.username, &form.password, &form.display_name, None)
        .await
    {
        let msg = if err.is_unique_violation() {
            "そのユーザー名は既に使われています"
        } else if matches!(err, Error::WeakPassword(_)) {
            "パスワードは8文字以上で、推測されやすいものは使えません"
        } else {
            "登録に失敗しました"
        };
        return render(RegisterTemplate {
            prefix: &prefix,
            user: None,
            is_admin: false,
            error: Some(msg),
            values_username: &form.username,
            values_display_name: &form.display_name,
        });
    }
    let target = format!("{prefix}/");
    match state
        .db
        .login(&form.username, &form.password, expires)
        .await
    {
        Ok(Some(token)) => {
            let cookie =
                set_cookie_value(&token, webui_token_secs(&state), state.config.cookie_secure);
            (
                StatusCode::SEE_OTHER,
                [
                    (LOCATION, HeaderValue::from_str(&target).unwrap()),
                    (SET_COOKIE, HeaderValue::from_str(&cookie).unwrap()),
                ],
            )
                .into_response()
        }
        _ => redirect_to(&target),
    }
}

// ---------------------------------------------------------------------------
// Dashboard
// ---------------------------------------------------------------------------

async fn index(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    let users = match state.db.users().list_all(None).await {
        Ok(v) => v,
        Err(_) => return server_error_response(),
    };
    let groups = match state.db.groups().list_all(None).await {
        Ok(v) => v,
        Err(_) => return server_error_response(),
    };
    let my_groups = match state.db.groups().get_user_groups(session.user.id, None).await {
        Ok(v) => v,
        Err(_) => return server_error_response(),
    };
    render(IndexTemplate {
        prefix: &prefix,
        user: Some(&session.user),
        is_admin: session.user.is_admin,
        user_count: users.len(),
        group_count: groups.len(),
        my_groups: &my_groups,
    })
}

fn server_error_response() -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
}

// ---------------------------------------------------------------------------
// Profile (/me)
// ---------------------------------------------------------------------------

async fn me_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    let my_groups = match state.db.groups().get_user_groups(session.user.id, None).await {
        Ok(v) => v,
        Err(_) => return server_error_response(),
    };
    render(MeTemplate {
        prefix: &prefix,
        user: Some(&session.user),
        is_admin: session.user.is_admin,
        my_groups: &my_groups,
        permissions: &session.access.permissions,
        profile_success: false,
        profile_error: None,
        password_success: false,
        password_error: None,
    })
}

#[derive(Deserialize)]
struct MeUpdateForm {
    username: String,
    #[serde(default)]
    display_name: String,
}

async fn me_update(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<MeUpdateForm>,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    let update = state
        .db
        .users()
        .update(
            session.user.id,
            UserUpdate {
                username: Some(form.username),
                display_name: Some(form.display_name),
                ..Default::default()
            },
            None,
        )
        .await;
    let my_groups = state
        .db
        .groups()
        .get_user_groups(session.user.id, None)
        .await
        .unwrap_or_default();
    match update {
        Ok(Some(updated)) => {
            let updated_view = UserView::from_user(updated, session.user.is_admin);
            render(MeTemplate {
                prefix: &prefix,
                user: Some(&updated_view),
                is_admin: session.user.is_admin,
                my_groups: &my_groups,
                permissions: &session.access.permissions,
                profile_success: true,
                profile_error: None,
                password_success: false,
                password_error: None,
            })
        }
        Err(err) if err.is_unique_violation() => render(MeTemplate {
            prefix: &prefix,
            user: Some(&session.user),
            is_admin: session.user.is_admin,
            my_groups: &my_groups,
            permissions: &session.access.permissions,
            profile_success: false,
            profile_error: Some("そのユーザー名は既に使われています"),
            password_success: false,
            password_error: None,
        }),
        _ => render(MeTemplate {
            prefix: &prefix,
            user: Some(&session.user),
            is_admin: session.user.is_admin,
            my_groups: &my_groups,
            permissions: &session.access.permissions,
            profile_success: false,
            profile_error: Some("更新に失敗しました"),
            password_success: false,
            password_error: None,
        }),
    }
}

#[derive(Deserialize)]
struct MePasswordForm {
    current_password: String,
    new_password: String,
}

async fn me_password(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<MePasswordForm>,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    let my_groups = state
        .db
        .groups()
        .get_user_groups(session.user.id, None)
        .await
        .unwrap_or_default();
    let one_hour = std::time::Duration::from_secs(3600);
    match state
        .db
        .login(&session.user.username, &form.current_password, one_hour)
        .await
    {
        Ok(Some(_)) => {
            let result = state
                .db
                .users()
                .update(
                    session.user.id,
                    UserUpdate {
                        password: Some(form.new_password),
                        ..Default::default()
                    },
                    None,
                )
                .await;
            let (password_success, password_error) = match &result {
                Ok(_) => (true, None),
                Err(err) => (false, Some(password_error_message(err))),
            };
            render(MeTemplate {
                prefix: &prefix,
                user: Some(&session.user),
                is_admin: session.user.is_admin,
                my_groups: &my_groups,
                permissions: &session.access.permissions,
                profile_success: false,
                profile_error: None,
                password_success,
                password_error,
            })
        }
        _ => render(MeTemplate {
            prefix: &prefix,
            user: Some(&session.user),
            is_admin: session.user.is_admin,
            my_groups: &my_groups,
            permissions: &session.access.permissions,
            profile_success: false,
            profile_error: None,
            password_success: false,
            password_error: Some("現在のパスワードが一致しません"),
        }),
    }
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

async fn build_user_view(state: &Arc<AppState>, u: User) -> UserView {
    let is_admin = state.db.users().is_admin(u.id, None).await.unwrap_or(false);
    UserView::from_user(u, is_admin)
}

/// ユーザー一覧の行を作る。操作ボタンは、閲覧者がその相手に実際に行える
/// ものだけを出す。
async fn build_user_row(state: &Arc<AppState>, session: &Session, u: User) -> UserRow {
    let can_write = allowed(state, session, Action::WriteUser(u.id)).await;
    UserRow {
        user: build_user_view(state, u).await,
        can_write,
    }
}

async fn users_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    // ユーザー一覧はディレクトリ全体の開示になるため管理者専用。
    // 一般ユーザーは自分のプロフィールへ誘導する。
    if !allowed(&state, &session, Action::ReadUsers).await {
        return redirect_to(&format!("{prefix}/me"));
    }
    let raw = match state.db.users().list_all(None).await {
        Ok(v) => v,
        Err(_) => return server_error_response(),
    };
    let mut rows = Vec::with_capacity(raw.len());
    for u in raw {
        rows.push(build_user_row(&state, &session, u).await);
    }
    render(UsersTemplate {
        prefix: &prefix,
        user: Some(&session.user),
        is_admin: session.user.is_admin,
        can_create: allowed(&state, &session, Action::CreateUser).await,
        rows: &rows,
        current_user_id: session.user.id,
    })
}

#[derive(Deserialize)]
struct UserCreateForm {
    username: String,
    password: String,
    #[serde(default)]
    display_name: String,
}

async fn users_create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<UserCreateForm>,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    if let Some(resp) = denied(&state, &session, Action::CreateUser).await {
        return resp;
    }
    match state
        .db
        .users()
        .create(&form.username, &form.password, &form.display_name, None)
        .await
    {
        Ok(new_user) => {
            let row = build_user_row(&state, &session, new_user).await;
            render_with_status(
                UserRowTemplate {
                    prefix: &prefix,
                    row: &row,
                    current_user_id: session.user.id,
                    is_admin: session.user.is_admin,
                },
                StatusCode::CREATED,
            )
        }
        Err(err) if err.is_unique_violation() => {
            (StatusCode::CONFLICT, "そのユーザー名は既に使われています").into_response()
        }
        Err(err @ Error::WeakPassword(_)) => {
            (StatusCode::BAD_REQUEST, password_error_message(&err)).into_response()
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "作成に失敗しました").into_response(),
    }
}

async fn users_delete(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    if let Some(resp) = denied(&state, &session, Action::WriteUser(user_id)).await {
        return resp;
    }
    match state.db.users().delete(user_id, None).await {
        Ok(true) => {
            if session.user.id == user_id {
                let target = format!("{prefix}/login");
                let cookie = delete_cookie_value(state.config.cookie_secure);
                (
                    StatusCode::OK,
                    [
                        (HX_REDIRECT, HeaderValue::from_str(&target).unwrap()),
                        (SET_COOKIE, HeaderValue::from_str(&cookie).unwrap()),
                        (
                            CONTENT_TYPE,
                            HeaderValue::from_static("text/html; charset=utf-8"),
                        ),
                    ],
                    "",
                )
                    .into_response()
            } else {
                (StatusCode::OK, "").into_response()
            }
        }
        Ok(false) => (StatusCode::NOT_FOUND, "ユーザーが見つかりません").into_response(),
        Err(err) => mutation_error(&err, "削除に失敗しました"),
    }
}

async fn users_toggle_active(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    if let Some(resp) = denied(&state, &session, Action::WriteUser(user_id)).await {
        return resp;
    }
    let target = match state.db.users().get_by_id(user_id, None).await {
        Ok(Some(u)) => u,
        Ok(None) => return (StatusCode::NOT_FOUND, "ユーザーが見つかりません").into_response(),
        Err(_) => return server_error_response(),
    };
    let updated = match state
        .db
        .users()
        .update(
            user_id,
            UserUpdate {
                is_active: Some(!target.is_active),
                ..Default::default()
            },
            None,
        )
        .await
    {
        Ok(Some(u)) => u,
        Ok(None) => return (StatusCode::NOT_FOUND, "ユーザーが見つかりません").into_response(),
        Err(err) => return mutation_error(&err, "更新に失敗しました"),
    };
    let row = build_user_row(&state, &session, updated).await;
    render(UserRowTemplate {
        prefix: &prefix,
        row: &row,
        current_user_id: session.user.id,
        is_admin: session.user.is_admin,
    })
}

async fn users_toggle_admin(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    if let Some(resp) = denied(&state, &session, Action::Administer).await {
        return resp;
    }
    if session.user.id == user_id {
        return (
            StatusCode::BAD_REQUEST,
            "自分自身の管理者状態は変更できません",
        )
            .into_response();
    }
    let target = match state.db.users().get_by_id(user_id, None).await {
        Ok(Some(u)) => u,
        Ok(None) => return (StatusCode::NOT_FOUND, "ユーザーが見つかりません").into_response(),
        Err(_) => return server_error_response(),
    };
    let currently_admin = state
        .db
        .users()
        .is_admin(user_id, None)
        .await
        .unwrap_or(false);
    if let Err(err) = state
        .db
        .users()
        .set_admin(user_id, !currently_admin, None)
        .await
    {
        return mutation_error(&err, "更新に失敗しました");
    }
    let row = build_user_row(&state, &session, target).await;
    render(UserRowTemplate {
        prefix: &prefix,
        row: &row,
        current_user_id: session.user.id,
        is_admin: session.user.is_admin,
    })
}

async fn users_edit_page(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<Uuid>,
    headers: HeaderMap,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    if session.user.id == user_id {
        return redirect_to(&format!("{prefix}/me"));
    }
    if let Some(resp) = denied(&state, &session, Action::WriteUser(user_id)).await {
        return resp;
    }
    let target = match state.db.users().get_by_id(user_id, None).await {
        Ok(Some(u)) => u,
        Ok(None) => return (StatusCode::NOT_FOUND, "ユーザーが見つかりません").into_response(),
        Err(_) => return server_error_response(),
    };
    let target_view = build_user_view(&state, target).await;
    let target_groups = state
        .db
        .groups()
        .get_user_groups(user_id, None)
        .await
        .unwrap_or_default();
    render(UserEditTemplate {
        prefix: &prefix,
        user: Some(&session.user),
        is_admin: session.user.is_admin,
        target: &target_view,
        target_is_admin: target_view.is_admin,
        target_groups: &target_groups,
        profile_success: false,
        profile_error: None,
        password_success: false,
        password_error: None,
    })
}

#[derive(Deserialize)]
struct UserEditForm {
    username: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    is_active: Option<String>,
}

async fn users_edit_submit(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<UserEditForm>,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    if session.user.id == user_id {
        return redirect_to(&format!("{prefix}/me"));
    }
    if let Some(resp) = denied(&state, &session, Action::WriteUser(user_id)).await {
        return resp;
    }
    let target = match state.db.users().get_by_id(user_id, None).await {
        Ok(Some(u)) => u,
        Ok(None) => return (StatusCode::NOT_FOUND, "ユーザーが見つかりません").into_response(),
        Err(_) => return server_error_response(),
    };
    let target_is_admin = state
        .db
        .users()
        .is_admin(user_id, None)
        .await
        .unwrap_or(false);
    let target_groups = state
        .db
        .groups()
        .get_user_groups(user_id, None)
        .await
        .unwrap_or_default();
    let is_active = form.is_active.is_some();
    let update_result = state
        .db
        .users()
        .update(
            user_id,
            UserUpdate {
                username: Some(form.username),
                display_name: Some(form.display_name),
                is_active: Some(is_active),
                ..Default::default()
            },
            None,
        )
        .await;
    match update_result {
        Ok(Some(updated)) => {
            let view = UserView::from_user(updated, target_is_admin);
            render(UserEditTemplate {
                prefix: &prefix,
                user: Some(&session.user),
                is_admin: session.user.is_admin,
                target: &view,
                target_is_admin,
                target_groups: &target_groups,
                profile_success: true,
                profile_error: None,
                password_success: false,
                password_error: None,
            })
        }
        other => {
            let message = match other {
                Err(err) if err.is_unique_violation() => "そのユーザー名は既に使われています",
                Err(Error::LastAdmin) => LAST_ADMIN_MESSAGE,
                _ => "更新に失敗しました",
            };
            let view = UserView::from_user(target, target_is_admin);
            render(UserEditTemplate {
                prefix: &prefix,
                user: Some(&session.user),
                is_admin: session.user.is_admin,
                target: &view,
                target_is_admin,
                target_groups: &target_groups,
                profile_success: false,
                profile_error: Some(message),
                password_success: false,
                password_error: None,
            })
        }
    }
}

#[derive(Deserialize)]
struct UserResetPasswordForm {
    new_password: String,
}

async fn users_reset_password(
    State(state): State<Arc<AppState>>,
    Path(user_id): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<UserResetPasswordForm>,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    if session.user.id == user_id {
        return redirect_to(&format!("{prefix}/me"));
    }
    if let Some(resp) = denied(&state, &session, Action::WriteUser(user_id)).await {
        return resp;
    }
    let target = match state.db.users().get_by_id(user_id, None).await {
        Ok(Some(u)) => u,
        Ok(None) => return (StatusCode::NOT_FOUND, "ユーザーが見つかりません").into_response(),
        Err(_) => return server_error_response(),
    };
    let result = state
        .db
        .users()
        .update(
            user_id,
            UserUpdate {
                password: Some(form.new_password),
                ..Default::default()
            },
            None,
        )
        .await;
    let (password_success, password_error) = match &result {
        Ok(_) => (true, None),
        Err(err) => (false, Some(password_error_message(err))),
    };
    let target_is_admin = state
        .db
        .users()
        .is_admin(user_id, None)
        .await
        .unwrap_or(false);
    let target_groups = state
        .db
        .groups()
        .get_user_groups(user_id, None)
        .await
        .unwrap_or_default();
    let view = UserView::from_user(target, target_is_admin);
    render(UserEditTemplate {
        prefix: &prefix,
        user: Some(&session.user),
        is_admin: session.user.is_admin,
        target: &view,
        target_is_admin,
        target_groups: &target_groups,
        profile_success: false,
        profile_error: None,
        password_success,
        password_error,
    })
}

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

async fn groups_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    // 管理者は全グループ、一般ユーザーは所属グループのみ表示する。
    let groups = if allowed(&state, &session, Action::ReadGroups).await {
        match state.db.groups().list_all(None).await {
            Ok(v) => v,
            Err(_) => return server_error_response(),
        }
    } else {
        match state.db.groups().get_user_groups(session.user.id, None).await {
            Ok(v) => v,
            Err(_) => return server_error_response(),
        }
    };
    let mut rows = Vec::with_capacity(groups.len());
    for group in groups {
        let can_write = allowed(&state, &session, Action::WriteGroup(group.id)).await;
        rows.push(GroupRow { group, can_write });
    }
    render(GroupsTemplate {
        prefix: &prefix,
        user: Some(&session.user),
        is_admin: session.user.is_admin,
        can_create: allowed(&state, &session, Action::CreateGroup).await,
        rows: &rows,
    })
}

#[derive(Deserialize)]
struct GroupCreateForm {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    is_admin: Option<String>,
}

async fn groups_create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<GroupCreateForm>,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    if let Some(resp) = denied(&state, &session, Action::CreateGroup).await {
        return resp;
    }
    if form.is_admin.is_some() {
        if let Some(resp) = denied(&state, &session, Action::Administer).await {
            return resp;
        }
    }
    match state
        .db
        .groups()
        .create(&form.name, &form.description, form.is_admin.is_some(), None)
        .await
    {
        Ok(group) => render_with_status(
            GroupRowTemplate {
                prefix: &prefix,
                row: &GroupRow {
                    group,
                    can_write: true,
                },
            },
            StatusCode::CREATED,
        ),
        Err(err) if err.is_unique_violation() => {
            (StatusCode::CONFLICT, "そのグループ名は既に使われています").into_response()
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "作成に失敗しました").into_response(),
    }
}

async fn group_detail(
    State(state): State<Arc<AppState>>,
    Path(group_id): Path<i64>,
    headers: HeaderMap,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    // 一般ユーザーは自分が所属するグループの詳細のみ閲覧できる。
    if let Some(resp) = denied(&state, &session, Action::ReadGroup(group_id)).await {
        return resp;
    }
    let group = match state.db.groups().get_by_id(group_id, None).await {
        Ok(Some(g)) => g,
        Ok(None) => return (StatusCode::NOT_FOUND, "グループが見つかりません").into_response(),
        Err(_) => return server_error_response(),
    };
    render_group_detail(&state, &session, &group, None).await
}

/// グループ詳細を描画する。`update` は直前の更新の結果 (エラーなら文言)。
async fn render_group_detail(
    state: &Arc<AppState>,
    session: &Session,
    group: &Group,
    update: Option<Result<(), &str>>,
) -> Response {
    let can_write = allowed(state, session, Action::WriteGroup(group.id)).await;
    let can_manage_members = allowed(state, session, Action::ManageMembers(group.id)).await;
    let can_list_users = allowed(state, session, Action::ReadUsers).await;
    let Ok(members) = state.db.groups().list_memberships(group.id, None).await else {
        return server_error_response();
    };
    let non_members = if can_manage_members && can_list_users {
        let member_ids: std::collections::HashSet<Uuid> =
            members.iter().map(|m| m.user.id).collect();
        state
            .db
            .users()
            .list_all(None)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|u| !member_ids.contains(&u.id))
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let (Ok(granted), Ok(known)) = (
        state.db.groups().permissions(group.id, None).await,
        state.db.list_permissions(None).await,
    ) else {
        return server_error_response();
    };
    // 変更できない閲覧者には、付与済みの権限だけを見せる。
    let permissions: Vec<PermissionRow> = known
        .into_iter()
        .map(|p| PermissionRow {
            granted: granted.contains(&p.name),
            can_change: if is_system_permission(&p.name) {
                session.user.is_admin
            } else {
                can_write
            },
            name: p.name,
            description: p.description,
        })
        .filter(|p| p.granted || p.can_change)
        .collect();
    render(GroupDetailTemplate {
        prefix: prefix(state),
        user: Some(&session.user),
        is_admin: session.user.is_admin,
        group,
        can_write,
        can_manage_members,
        can_list_users,
        members: &members,
        non_members: &non_members,
        permissions: &permissions,
        update_success: matches!(update, Some(Ok(()))),
        update_error: update.and_then(Result::err),
    })
}

#[derive(Deserialize)]
struct GroupUpdateForm {
    name: String,
    #[serde(default)]
    description: String,
}

async fn group_update(
    State(state): State<Arc<AppState>>,
    Path(group_id): Path<i64>,
    headers: HeaderMap,
    Form(form): Form<GroupUpdateForm>,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    if let Some(resp) = denied(&state, &session, Action::WriteGroup(group_id)).await {
        return resp;
    }
    let existing = match state.db.groups().get_by_id(group_id, None).await {
        Ok(Some(g)) => g,
        Ok(None) => return (StatusCode::NOT_FOUND, "グループが見つかりません").into_response(),
        Err(_) => return server_error_response(),
    };
    let update = state
        .db
        .groups()
        .update(
            group_id,
            GroupUpdate {
                name: Some(form.name),
                description: Some(form.description),
                ..Default::default()
            },
            None,
        )
        .await;
    match update {
        Ok(Some(g)) => render_group_detail(&state, &session, &g, Some(Ok(()))).await,
        Ok(None) => (StatusCode::NOT_FOUND, "グループが見つかりません").into_response(),
        Err(err) => {
            let message = if err.is_unique_violation() {
                "そのグループ名は既に使われています"
            } else {
                "更新に失敗しました"
            };
            render_group_detail(&state, &session, &existing, Some(Err(message))).await
        }
    }
}

async fn group_delete(
    State(state): State<Arc<AppState>>,
    Path(group_id): Path<i64>,
    headers: HeaderMap,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    if let Some(resp) = denied(&state, &session, Action::WriteGroup(group_id)).await {
        return resp;
    }
    match state.db.groups().delete(group_id, None).await {
        Ok(true) => (StatusCode::OK, "").into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "グループが見つかりません").into_response(),
        Err(err) => mutation_error(&err, "削除に失敗しました"),
    }
}

#[derive(Deserialize)]
struct AddMemberForm {
    /// 全ユーザーを閲覧できる場合の選択肢。
    #[serde(default)]
    user_id: Option<Uuid>,
    /// 閲覧できない manager はユーザー名で指定する。
    #[serde(default)]
    username: Option<String>,
}

async fn group_add_member(
    State(state): State<Arc<AppState>>,
    Path(group_id): Path<i64>,
    headers: HeaderMap,
    Form(form): Form<AddMemberForm>,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    if let Some(resp) = denied(&state, &session, Action::ManageMembers(group_id)).await {
        return resp;
    }
    let group = match state.db.groups().get_by_id(group_id, None).await {
        Ok(Some(g)) => g,
        _ => return (StatusCode::NOT_FOUND, "対象が見つかりません").into_response(),
    };
    let target = match (form.user_id, &form.username) {
        (Some(id), _) => state.db.users().get_by_id(id, None).await,
        (None, Some(name)) => state.db.users().get_by_username(name, None).await,
        (None, None) => Ok(None),
    };
    let target = match target {
        Ok(Some(u)) => u,
        _ => return (StatusCode::NOT_FOUND, "ユーザーが見つかりません").into_response(),
    };
    match state
        .db
        .groups()
        .add_user(group_id, target.id, None)
        .await
    {
        Ok(true) => render_with_status(
            MemberRowTemplate {
                prefix: &prefix,
                m: &Membership {
                    user: target,
                    role: GroupRole::Member,
                },
                group: &group,
                can_write: allowed(&state, &session, Action::WriteGroup(group_id)).await,
                can_manage_members: true,
            },
            StatusCode::CREATED,
        ),
        Ok(false) => (StatusCode::CONFLICT, "既にメンバーです").into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "追加に失敗しました").into_response(),
    }
}

async fn group_remove_member(
    State(state): State<Arc<AppState>>,
    Path((group_id, user_id)): Path<(i64, Uuid)>,
    headers: HeaderMap,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    if let Some(resp) = denied(&state, &session, Action::ManageMembers(group_id)).await {
        return resp;
    }
    match state.db.groups().remove_user(group_id, user_id, None).await {
        Ok(true) => (StatusCode::OK, "").into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "メンバーが見つかりません").into_response(),
        Err(err) => mutation_error(&err, "削除に失敗しました"),
    }
}

#[derive(Deserialize)]
struct SetRoleForm {
    role: GroupRole,
}

async fn group_set_role(
    State(state): State<Arc<AppState>>,
    Path((group_id, user_id)): Path<(i64, Uuid)>,
    headers: HeaderMap,
    Form(form): Form<SetRoleForm>,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    if let Some(resp) = denied(&state, &session, Action::WriteGroup(group_id)).await {
        return resp;
    }
    let groups = state.db.groups();
    match groups.set_role(group_id, user_id, form.role, None).await {
        Ok(true) => {}
        Ok(false) => return (StatusCode::NOT_FOUND, "メンバーが見つかりません").into_response(),
        Err(err) => return mutation_error(&err, "更新に失敗しました"),
    }
    let (Ok(Some(group)), Ok(Some(user))) = (
        groups.get_by_id(group_id, None).await,
        state.db.users().get_by_id(user_id, None).await,
    ) else {
        return server_error_response();
    };
    render(MemberRowTemplate {
        prefix: &prefix,
        m: &Membership {
            user,
            role: form.role,
        },
        group: &group,
        can_write: true,
        can_manage_members: true,
    })
}

#[derive(Deserialize)]
struct SetPermissionForm {
    permission: String,
    grant: bool,
}

async fn group_set_permission(
    State(state): State<Arc<AppState>>,
    Path(group_id): Path<i64>,
    headers: HeaderMap,
    Form(form): Form<SetPermissionForm>,
) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    let action = Action::for_grant(group_id, &form.permission);
    if let Some(resp) = denied(&state, &session, action).await {
        return resp;
    }
    let groups = state.db.groups();
    let result = if form.grant {
        groups.grant(group_id, &form.permission, None).await
    } else {
        groups.revoke(group_id, &form.permission, None).await.map(drop)
    };
    if let Err(err) = result {
        return mutation_error(&err, "更新に失敗しました");
    }
    // 自分の管理者権限やこのグループの扱いが変わると、他の行のボタンや見出しも
    // 変わる。その場合は行だけでなくページ全体を読み込み直す。
    if is_system_permission(&form.permission) {
        let target = format!("{prefix}/groups/{group_id}");
        return hx_redirect(&target);
    }
    let (Ok(Some(group)), Ok(known)) = (
        groups.get_by_id(group_id, None).await,
        state.db.list_permissions(None).await,
    ) else {
        return server_error_response();
    };
    let description = known
        .into_iter()
        .find(|p| p.name == form.permission)
        .map(|p| p.description)
        .unwrap_or_default();
    render(PermissionRowTemplate {
        prefix: &prefix,
        group: &group,
        p: &PermissionRow {
            name: form.permission,
            description,
            granted: form.grant,
            can_change: true,
        },
    })
}

// ---------------------------------------------------------------------------
// Apps
// ---------------------------------------------------------------------------

/// アプリ画面はすべて管理者専用。ログイン確認と認可をまとめて行う。
async fn admin_session(state: &AppState, headers: &HeaderMap) -> Result<Session, Box<Response>> {
    let Some(session) = current_user(state, headers).await else {
        return Err(Box::new(redirect_to_login(prefix(state), is_htmx(headers))));
    };
    match denied(state, &session, Action::Administer).await {
        Some(resp) => Err(Box::new(resp)),
        None => Ok(session),
    }
}

async fn render_apps(state: &AppState, session: &Session, error: Option<&str>) -> Response {
    let Ok(apps) = state.db.apps().list_all(None).await else {
        return server_error_response();
    };
    render(AppsTemplate {
        prefix: prefix(state),
        user: Some(&session.user),
        is_admin: session.user.is_admin,
        apps: &apps,
        error,
    })
}

async fn render_app_detail(
    state: &AppState,
    session: &Session,
    key: &str,
    error: Option<&str>,
) -> Response {
    let app = match state.db.apps().get(key, None).await {
        Ok(Some(app)) => app,
        Ok(None) | Err(Error::InvalidArgument(_)) => {
            return (StatusCode::NOT_FOUND, "アプリが見つかりません").into_response()
        }
        Err(_) => return server_error_response(),
    };
    let Ok(permissions) = state.db.apps().permissions(key, None).await else {
        return server_error_response();
    };
    render(AppDetailTemplate {
        prefix: prefix(state),
        user: Some(&session.user),
        is_admin: session.user.is_admin,
        app: &app,
        permissions: &permissions,
        error,
    })
}

async fn apps_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    match admin_session(&state, &headers).await {
        Ok(session) => render_apps(&state, &session, None).await,
        Err(resp) => *resp,
    }
}

#[derive(Deserialize)]
struct AppCreateForm {
    key: String,
    #[serde(default)]
    description: String,
}

async fn apps_create(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<AppCreateForm>,
) -> Response {
    let session = match admin_session(&state, &headers).await {
        Ok(session) => session,
        Err(resp) => return *resp,
    };
    let apps = state.db.apps();
    // `put` は上書きになるため、作成フォームからは既存のアプリを変更させない。
    if matches!(apps.get(&form.key, None).await, Ok(Some(_))) {
        return render_apps(&state, &session, Some("そのキーは既に使われています")).await;
    }
    match apps.put(&form.key, &form.description, None).await {
        Ok(app) => redirect_to(&format!("{}/apps/{}", prefix(&state), app.key)),
        Err(Error::InvalidArgument(_)) => {
            render_apps(&state, &session, Some("キーに使えない文字が含まれています")).await
        }
        Err(_) => render_apps(&state, &session, Some("作成に失敗しました")).await,
    }
}

async fn app_detail(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    match admin_session(&state, &headers).await {
        Ok(session) => render_app_detail(&state, &session, &key, None).await,
        Err(resp) => *resp,
    }
}

#[derive(Deserialize)]
struct AppUpdateForm {
    #[serde(default)]
    description: String,
}

async fn app_update(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Form(form): Form<AppUpdateForm>,
) -> Response {
    let session = match admin_session(&state, &headers).await {
        Ok(session) => session,
        Err(resp) => return *resp,
    };
    // 削除済みのアプリを `put` で作り直してしまわないように確認する。
    if !matches!(state.db.apps().get(&key, None).await, Ok(Some(_))) {
        return (StatusCode::NOT_FOUND, "アプリが見つかりません").into_response();
    }
    match state.db.apps().put(&key, &form.description, None).await {
        Ok(_) => redirect_to(&format!("{}/apps/{key}", prefix(&state))),
        Err(_) => render_app_detail(&state, &session, &key, Some("更新に失敗しました")).await,
    }
}

async fn app_delete(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = admin_session(&state, &headers).await {
        return *resp;
    }
    match state.db.apps().delete(&key, None).await {
        Ok(true) => (StatusCode::OK, "").into_response(),
        Ok(false) => (StatusCode::NOT_FOUND, "アプリが見つかりません").into_response(),
        Err(err) => mutation_error(&err, "削除に失敗しました"),
    }
}

#[derive(Deserialize)]
struct AppPermissionForm {
    /// `<app>/` を除いた名前。接頭辞は画面が固定で表示する。
    name: String,
    #[serde(default)]
    description: String,
}

async fn app_add_permission(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Form(form): Form<AppPermissionForm>,
) -> Response {
    let session = match admin_session(&state, &headers).await {
        Ok(session) => session,
        Err(resp) => return *resp,
    };
    let apps = state.db.apps();
    let mut permissions = apps.permissions(&key, None).await.unwrap_or_default();
    let added = Permission::new(format!("{key}/{}", form.name), form.description);
    permissions.retain(|p| p.name != added.name);
    permissions.push(added);
    let error = match apps.set_permissions(&key, &permissions, None).await {
        Ok(()) => return redirect_to(&format!("{}/apps/{key}", prefix(&state))),
        Err(Error::InvalidArgument(_)) => "権限名に使えない文字が含まれています",
        Err(_) => "追加に失敗しました",
    };
    render_app_detail(&state, &session, &key, Some(error)).await
}

async fn app_remove_permission(
    State(state): State<Arc<AppState>>,
    Path((key, name)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = admin_session(&state, &headers).await {
        return *resp;
    }
    let apps = state.db.apps();
    let Ok(mut permissions) = apps.permissions(&key, None).await else {
        return server_error_response();
    };
    permissions.retain(|p| p.name != name);
    match apps.set_permissions(&key, &permissions, None).await {
        Ok(()) => (StatusCode::OK, "").into_response(),
        Err(err) => mutation_error(&err, "削除に失敗しました"),
    }
}

// ---------------------------------------------------------------------------
// Placeholder fallback (kept so unknown WebUI paths fall back to the index).
// ---------------------------------------------------------------------------

pub async fn placeholder() -> Response {
    redirect_to("/ui/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_attribute_follows_config() {
        let set = set_cookie_value("tok", 60, true);
        assert!(set.ends_with("; Secure"), "got: {set}");
        assert!(set.contains("HttpOnly"));
        assert!(set.contains("SameSite=Lax"));

        let set_plain = set_cookie_value("tok", 60, false);
        assert!(!set_plain.contains("Secure"), "got: {set_plain}");

        let del = delete_cookie_value(true);
        assert!(del.ends_with("; Secure"), "got: {del}");
        assert!(!delete_cookie_value(false).contains("Secure"));
    }
}
