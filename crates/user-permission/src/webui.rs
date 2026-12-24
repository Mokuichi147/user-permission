//! HTMX + Tailwind WebUI ported from the legacy `webui.py`.
//!
//! Layout: 12 askama templates live under `crates/user-permission/templates/`,
//! 24 handlers below cover the same routes the FastAPI version provided.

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
    Access, Action, Error, Group, GroupUpdate, Principal, User, UserUpdate,
};
use uuid::Uuid;

use crate::state::AppState;

const COOKIE_NAME: &str = "up_token";
const LAST_ADMIN_MESSAGE: &str = "有効な管理者がいなくなるため、この操作はできません";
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
    users: &'a [UserView],
    current_user_id: Uuid,
}

#[derive(Template)]
#[template(path = "user_row.html")]
struct UserRowTemplate<'a> {
    prefix: &'a str,
    u: &'a UserView,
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
    groups: &'a [Group],
}

#[derive(Template)]
#[template(path = "group_row.html")]
struct GroupRowTemplate<'a> {
    prefix: &'a str,
    g: &'a Group,
    is_admin: bool,
}

#[derive(Template)]
#[template(path = "group_detail.html")]
struct GroupDetailTemplate<'a> {
    prefix: &'a str,
    user: Option<&'a UserView>,
    is_admin: bool,
    group: &'a Group,
    members: &'a [User],
    non_members: &'a [User],
    update_success: bool,
    update_error: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "member_row.html")]
struct MemberRowTemplate<'a> {
    prefix: &'a str,
    u: &'a User,
    group: &'a Group,
    is_admin: bool,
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

/// 変更系の操作が失敗したときの応答。`fallback` は想定外のエラーの文言。
fn mutation_error(err: &Error, fallback: &'static str) -> Response {
    match err {
        Error::LastAdmin => (StatusCode::CONFLICT, LAST_ADMIN_MESSAGE).into_response(),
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

async fn users_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let prefix = prefix(&state).to_string();
    let Some(session) = current_user(&state, &headers).await else {
        return redirect_to_login(&prefix, is_htmx(&headers));
    };
    // ユーザー一覧はディレクトリ全体の開示になるため管理者専用。
    // 一般ユーザーは自分のプロフィールへ誘導する。
    if denied(&state, &session, Action::ReadUsers).await.is_some() {
        return redirect_to(&format!("{prefix}/me"));
    }
    let raw = match state.db.users().list_all(None).await {
        Ok(v) => v,
        Err(_) => return server_error_response(),
    };
    let mut views = Vec::with_capacity(raw.len());
    for u in raw {
        views.push(build_user_view(&state, u).await);
    }
    render(UsersTemplate {
        prefix: &prefix,
        user: Some(&session.user),
        is_admin: session.user.is_admin,
        users: &views,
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
            let view = build_user_view(&state, new_user).await;
            render_with_status(
                UserRowTemplate {
                    prefix: &prefix,
                    u: &view,
                    current_user_id: session.user.id,
                    is_admin: session.user.is_admin,
                },
                StatusCode::CREATED,
            )
        }
        Err(err) if err.is_unique_violation() => {
            (StatusCode::CONFLICT, "そのユーザー名は既に使われています").into_response()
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
    let view = build_user_view(&state, updated).await;
    render(UserRowTemplate {
        prefix: &prefix,
        u: &view,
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
    let view = build_user_view(&state, target).await;
    render(UserRowTemplate {
        prefix: &prefix,
        u: &view,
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
    let groups = if denied(&state, &session, Action::ReadGroups).await.is_none() {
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
    render(GroupsTemplate {
        prefix: &prefix,
        user: Some(&session.user),
        is_admin: session.user.is_admin,
        groups: &groups,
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
                g: &group,
                is_admin: session.user.is_admin,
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
    let members = state
        .db
        .groups()
        .get_members(group_id, None)
        .await
        .unwrap_or_default();
    let non_members = if session.user.is_admin {
        let member_ids: std::collections::HashSet<Uuid> = members.iter().map(|u| u.id).collect();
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
    render(GroupDetailTemplate {
        prefix: &prefix,
        user: Some(&session.user),
        is_admin: session.user.is_admin,
        group: &group,
        members: &members,
        non_members: &non_members,
        update_success: false,
        update_error: None,
    })
}

#[derive(Deserialize)]
struct GroupUpdateForm {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    is_admin: Option<String>,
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
    if form.is_admin.is_some() != existing.is_admin {
        if let Some(resp) = denied(&state, &session, Action::Administer).await {
            return resp;
        }
    }
    let update = state
        .db
        .groups()
        .update(
            group_id,
            GroupUpdate {
                name: Some(form.name),
                description: Some(form.description),
                is_admin: Some(form.is_admin.is_some()),
            },
            None,
        )
        .await;
    let (group_to_show, error_msg) = match update {
        Ok(Some(g)) => (g, None),
        Err(err) if err.is_unique_violation() => {
            (existing, Some("そのグループ名は既に使われています"))
        }
        Err(Error::LastAdmin) => (existing, Some(LAST_ADMIN_MESSAGE)),
        _ => (existing, Some("更新に失敗しました")),
    };
    let members = state
        .db
        .groups()
        .get_members(group_id, None)
        .await
        .unwrap_or_default();
    let member_ids: std::collections::HashSet<Uuid> = members.iter().map(|u| u.id).collect();
    let non_members = state
        .db
        .users()
        .list_all(None)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|u| !member_ids.contains(&u.id))
        .collect::<Vec<_>>();
    render(GroupDetailTemplate {
        prefix: &prefix,
        user: Some(&session.user),
        is_admin: session.user.is_admin,
        group: &group_to_show,
        members: &members,
        non_members: &non_members,
        update_success: error_msg.is_none(),
        update_error: error_msg,
    })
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
    user_id: Uuid,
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
    let target = match state.db.users().get_by_id(form.user_id, None).await {
        Ok(Some(u)) => u,
        _ => return (StatusCode::NOT_FOUND, "対象が見つかりません").into_response(),
    };
    match state
        .db
        .groups()
        .add_user(group_id, form.user_id, None)
        .await
    {
        Ok(true) => render_with_status(
            MemberRowTemplate {
                prefix: &prefix,
                u: &target,
                group: &group,
                is_admin: session.user.is_admin,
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
