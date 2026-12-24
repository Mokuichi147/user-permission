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

use crate::database::{Backend, Database, Principal};
use crate::error::{Error, Result};
use crate::group::GroupRole;
use crate::permission::{
    is_system_permission, PermissionSet, PERM_ADMIN, PERM_GROUPS_READ, PERM_GROUPS_WRITE,
    PERM_USERS_READ, PERM_USERS_WRITE,
};

/// トークンを解決した結果の呼び出し元。[`Database::resolve_access`] で得る。
#[derive(Debug, Clone)]
pub struct Access {
    pub principal: Principal,
    /// 解決した時点で持っている権限。トークンではなく DB の値から求める。
    pub permissions: PermissionSet,
}

impl Access {
    /// 人間のユーザーならその ID。サービスクライアントなら `None`。
    pub fn user_id(&self) -> Option<Uuid> {
        match &self.principal {
            Principal::User(user) => Some(user.id),
            Principal::Service { .. } => None,
        }
    }

    /// `permission` を持っているか。
    pub fn can(&self, permission: &str) -> bool {
        self.permissions.contains(permission)
    }

    pub fn is_admin(&self) -> bool {
        self.can(PERM_ADMIN)
    }
}

/// 認可の対象になる操作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// 全ユーザーの閲覧。
    ReadUsers,
    /// 特定ユーザーの閲覧。
    ReadUser(Uuid),
    CreateUser,
    /// 特定ユーザーの編集・無効化・削除・トークン失効。
    WriteUser(Uuid),
    /// 全グループの閲覧。
    ReadGroups,
    /// 特定グループとそのメンバーの閲覧。
    ReadGroup(i64),
    CreateGroup,
    /// 特定グループの変更・削除、メンバーの役割変更。
    WriteGroup(i64),
    /// 特定グループのメンバーの追加・削除。
    ManageMembers(i64),
    /// システム権限の付与・剥奪、アプリやサービスクライアントの管理など、
    /// `admin` だけに許す操作。
    Administer,
}

impl Action {
    /// `permission` をグループへ付与・剥奪するのに必要な操作。システム権限は
    /// `admin` だけが扱える。
    pub fn for_grant(group_id: i64, permission: &str) -> Self {
        if is_system_permission(permission) {
            Action::Administer
        } else {
            Action::WriteGroup(group_id)
        }
    }
}

impl Database {
    /// トークンを検証し、呼び出し元とその権限を返す。無効・期限切れなら
    /// `Ok(None)`。
    ///
    /// アプリは [`Access::can`] で自分の権限を確認する。
    ///
    /// ```no_run
    /// # async fn run(db: user_permission_core::Database, token: &str) -> user_permission_core::Result<()> {
    /// if let Some(access) = db.resolve_access(token).await? {
    ///     if access.can("wiki/page.edit") { /* 編集を許可 */ }
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// リレー先が権限に未対応の旧バージョンの場合は、「権限なし」と区別できる
    /// ように [`Error::Relay`] を返す。
    pub async fn resolve_access(&self, token: &str) -> Result<Option<Access>> {
        if let Backend::Relay(relay) = &*self.backend {
            return match relay.introspect(token).await? {
                None => Ok(None),
                Some((principal, Some(permissions))) => Ok(Some(Access {
                    principal,
                    permissions,
                })),
                Some((_, None)) => Err(Error::Relay {
                    status: 200,
                    body: "server does not report permissions; upgrade it".into(),
                }),
            };
        }
        let Some(principal) = self.resolve_principal(token).await? else {
            return Ok(None);
        };
        let permissions = match &principal {
            Principal::User(user) => self.users().permissions(user.id, None).await?,
            Principal::Service { scopes, .. } => PermissionSet::from_granted(scopes.clone()),
        };
        Ok(Some(Access {
            principal,
            permissions,
        }))
    }

    /// `access` に `action` を許可するかどうかを判定する。
    ///
    /// 権限の昇格を防ぐため、システム権限を持つグループとそのメンバーは
    /// `admin` だけが変更できる。これがないと、`groups:write` やグループの
    /// manager は自分を管理者グループへ加えられ、`users:write` は管理者の
    /// パスワードを変更して成り代われる。
    pub async fn authorize(&self, access: &Access, action: Action) -> Result<bool> {
        if access.is_admin() {
            return Ok(true);
        }
        let me = access.user_id();
        Ok(match action {
            Action::ReadUsers => access.can(PERM_USERS_READ),
            Action::ReadUser(id) => me == Some(id) || access.can(PERM_USERS_READ),
            Action::CreateUser => access.can(PERM_USERS_WRITE),
            Action::WriteUser(id) => {
                me == Some(id)
                    || (access.can(PERM_USERS_WRITE)
                        && !self.users().permissions(id, None).await?.has_system())
            }
            Action::ReadGroups => access.can(PERM_GROUPS_READ),
            Action::ReadGroup(id) => {
                access.can(PERM_GROUPS_READ) || self.role_in(me, id).await?.is_some()
            }
            Action::CreateGroup => access.can(PERM_GROUPS_WRITE),
            Action::WriteGroup(id) => {
                access.can(PERM_GROUPS_WRITE) && !self.is_system_group(id).await?
            }
            Action::ManageMembers(id) => {
                (access.can(PERM_GROUPS_WRITE)
                    || self.role_in(me, id).await? == Some(GroupRole::Manager))
                    && !self.is_system_group(id).await?
            }
            Action::Administer => false,
        })
    }

    async fn role_in(&self, user_id: Option<Uuid>, group_id: i64) -> Result<Option<GroupRole>> {
        match user_id {
            Some(user_id) => self.groups().role_of(group_id, user_id, None).await,
            None => Ok(None),
        }
    }

    /// システム権限を 1 つでも付与されたグループか。
    async fn is_system_group(&self, group_id: i64) -> Result<bool> {
        let granted = self.groups().permissions(group_id, None).await?;
        Ok(granted.iter().any(|p| is_system_permission(p)))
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
         JOIN group_permissions gp ON gp.group_id = ug.group_id \
         JOIN users u ON u.id = ug.user_id \
         WHERE gp.permission = 'admin' AND u.is_active = 1 LIMIT 1",
    )
    .fetch_optional(conn)
    .await?;
    Ok(row.is_some())
}
