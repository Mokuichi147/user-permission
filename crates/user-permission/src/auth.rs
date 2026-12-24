use axum::async_trait;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{header, StatusCode};
use std::sync::Arc;
use user_permission_core::{Access, Action, Principal, User};

use crate::error::ApiError;
use crate::state::AppState;

/// 有効なトークンを持つ呼び出し元 (ユーザーまたはサービスクライアント)。
/// 認証だけを行う。操作の可否はハンドラが [`require`] で判定する。
pub struct Caller(pub Access);

/// Bearer-token authentication extractor. Resolves to the current `User` by
/// verifying the JWT and looking the user up in the database. Service tokens
/// (machine-to-machine clients) are rejected — they have no backing user.
pub struct AuthUser(pub User);

/// Like `AuthUser` but additionally enforces that the user is an administrator.
pub struct AdminUser(pub User);

const COOKIE_NAME: &str = "up_token";

fn extract_token(parts: &Parts) -> Option<String> {
    if let Some(value) = parts.headers.get(header::AUTHORIZATION) {
        if let Ok(s) = value.to_str() {
            if let Some(stripped) = s.strip_prefix("Bearer ") {
                return Some(stripped.trim().to_string());
            }
        }
    }
    // Cookie-based auth (webui).
    if let Some(value) = parts.headers.get(header::COOKIE) {
        if let Ok(cookies) = value.to_str() {
            for cookie in cookies.split(';') {
                let cookie = cookie.trim();
                if let Some(val) = cookie.strip_prefix(&format!("{COOKIE_NAME}=")) {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

/// `action` が許可されていなければ 403 を返す。判定は core のポリシーに一任する。
pub async fn require(state: &AppState, access: &Access, action: Action) -> Result<(), ApiError> {
    if state.db.authorize(access, action).await? {
        Ok(())
    } else {
        Err(forbidden())
    }
}

pub(crate) fn forbidden() -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "Insufficient permissions")
}

/// Resolve the request's token to an [`Access`]. A missing, invalid or expired
/// token maps to 401; a backend error maps to 500.
async fn resolve_access(parts: &Parts, state: &AppState) -> Result<Access, ApiError> {
    let token = extract_token(parts).ok_or_else(|| ApiError::unauthorized("missing token"))?;
    state
        .db
        .resolve_access(&token)
        .await?
        .ok_or_else(|| ApiError::unauthorized("invalid or expired token"))
}

fn into_user(access: Access) -> Result<User, ApiError> {
    match access.principal {
        Principal::User(user) => Ok(user),
        Principal::Service { .. } => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "service token cannot act as a user",
        )),
    }
}

#[async_trait]
impl FromRequestParts<Arc<AppState>> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        Ok(Caller(resolve_access(parts, state).await?))
    }
}

#[async_trait]
impl FromRequestParts<Arc<AppState>> for AuthUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        Ok(AuthUser(into_user(resolve_access(parts, state).await?)?))
    }
}

#[async_trait]
impl FromRequestParts<Arc<AppState>> for AdminUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let access = resolve_access(parts, state).await?;
        require(state, &access, Action::Administer).await?;
        Ok(AdminUser(into_user(access)?))
    }
}
