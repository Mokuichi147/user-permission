//! 管理操作の認可ポリシー。
//!
//! 「誰が何をできるか」はこのファイルだけで決める。REST API と WebUI は
//! どちらも [`Database::authorize`] を呼び、独自の条件分岐を持たない。
//!
//! [`UserManager`](crate::UserManager) などの各メソッド自体は認可を行わない
//! (ライブラリとして組み込む側を信頼する)。例外は [`Error::LastAdmin`] で、
//! これは認可ではなくデータの不変条件なので常に強制する。

use sqlx::{Sqlite, SqliteConnection, SqlitePool, Transaction};
use uuid::Uuid;

use crate::database::{Database, Principal};
use crate::error::{Error, Result};
use crate::service_client::{SCOPE_GROUPS_READ, SCOPE_USERS_READ};

/// トークンを解決した結果の呼び出し元。[`Database::resolve_access`] で得る。
#[derive(Debug, Clone)]
pub struct Access {
    pub principal: Principal,
    pub is_admin: bool,
}

impl Access {
    /// 人間のユーザーならその ID。サービスクライアントなら `None`。
    pub fn user_id(&self) -> Option<Uuid> {
        match &self.principal {
            Principal::User(user) => Some(user.id),
            Principal::Service { .. } => None,
        }
    }

    fn has_scope(&self, scope: &str) -> bool {
        match &self.principal {
            Principal::User(_) => false,
            Principal::Service { scopes, .. } => scopes.iter().any(|s| s == scope),
        }
    }
}

/// 認可の対象になる操作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// 全ユーザーの閲覧。
    ReadUsers,
    /// 特定ユーザーの閲覧。
    ReadUser(Uuid),
    /// 特定ユーザーの編集・無効化・削除・トークン失効。
    WriteUser(Uuid),
    /// 全グループの閲覧。
    ReadGroups,
    /// 特定グループとそのメンバーの閲覧。
    ReadGroup(i64),
    /// グループの作成・変更・削除、メンバー管理、サービスクライアントの管理など、
    /// 上記以外の管理操作。
    Administer,
}

impl Database {
    /// トークンを検証し、呼び出し元とその権限を返す。無効・期限切れなら
    /// `Ok(None)`。
    pub async fn resolve_access(&self, token: &str) -> Result<Option<Access>> {
        let Some(principal) = self.resolve_principal(token).await? else {
            return Ok(None);
        };
        let is_admin = match &principal {
            Principal::User(user) => self.users().is_admin(user.id, None).await?,
            Principal::Service { .. } => false,
        };
        Ok(Some(Access {
            principal,
            is_admin,
        }))
    }

    /// `access` に `action` を許可するかどうかを判定する。
    pub async fn authorize(&self, access: &Access, action: Action) -> Result<bool> {
        if access.is_admin {
            return Ok(true);
        }
        let me = access.user_id();
        Ok(match action {
            Action::ReadUsers => access.has_scope(SCOPE_USERS_READ),
            Action::ReadUser(id) => me == Some(id) || access.has_scope(SCOPE_USERS_READ),
            Action::WriteUser(id) => me == Some(id),
            Action::ReadGroups => access.has_scope(SCOPE_GROUPS_READ),
            Action::ReadGroup(id) => {
                access.has_scope(SCOPE_GROUPS_READ)
                    || match me {
                        Some(me) => self
                            .groups()
                            .get_user_groups(me, None)
                            .await?
                            .iter()
                            .any(|g| g.id == id),
                        None => false,
                    }
            }
            Action::Administer => false,
        })
    }
}

/// 有効な管理者を減らしうる変更のためのトランザクション。
///
/// `BEGIN IMMEDIATE` で最初から書き込みロックを取るので、2 つの降格が同時に
/// 走って両方とも「まだもう 1 人いる」と判断することはない。
pub(crate) struct AdminGuardedTx {
    pub tx: Transaction<'static, Sqlite>,
    had_admin: bool,
}

impl AdminGuardedTx {
    pub(crate) async fn begin(pool: &SqlitePool) -> Result<Self> {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        let had_admin = active_admin_exists(&mut tx).await?;
        Ok(Self { tx, had_admin })
    }

    /// 変更前にいた有効な管理者が 0 人になっていたら、コミットせずに
    /// [`Error::LastAdmin`] を返す (変更はロールバックされる)。もともと管理者が
    /// いない DB では何も妨げない。
    pub(crate) async fn commit(mut self) -> Result<()> {
        if self.had_admin && !active_admin_exists(&mut self.tx).await? {
            self.tx.rollback().await?;
            return Err(Error::LastAdmin);
        }
        self.tx.commit().await?;
        Ok(())
    }
}

/// 有効 (`is_active`) な管理者が 1 人以上いるか。
pub(crate) async fn active_admin_exists(conn: &mut SqliteConnection) -> Result<bool> {
    let row: Option<(i64,)> = sqlx::query_as(
        "SELECT 1 FROM user_groups ug \
         JOIN groups g ON g.id = ug.group_id \
         JOIN users u ON u.id = ug.user_id \
         WHERE g.is_admin = 1 AND u.is_active = 1 LIMIT 1",
    )
    .fetch_optional(conn)
    .await?;
    Ok(row.is_some())
}
