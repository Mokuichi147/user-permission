//! 権限名と、ユーザーやサービスクライアントが持つ権限の集合。

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// 全ユーザーを閲覧できる。
pub const PERM_USERS_READ: &str = "users:read";
/// ユーザーの作成・変更・削除ができる (`users:read` を含む)。
pub const PERM_USERS_WRITE: &str = "users:write";
/// 全グループと、そのメンバー・権限を閲覧できる。
pub const PERM_GROUPS_READ: &str = "groups:read";
/// グループの作成・変更・削除とメンバー管理ができる (`groups:read` を含む)。
pub const PERM_GROUPS_WRITE: &str = "groups:write";
/// UserPermission の管理者。すべてのシステム権限を含む。
pub const PERM_ADMIN: &str = "admin";

/// UserPermission 自身の操作を制御するシステム権限と、その説明。
pub const SYSTEM_PERMISSIONS: &[(&str, &str)] = &[
    (PERM_ADMIN, "UserPermission の管理者（すべてのシステム権限を含む）"),
    (PERM_GROUPS_READ, "全グループの閲覧"),
    (PERM_GROUPS_WRITE, "グループとメンバーの管理"),
    (PERM_USERS_READ, "全ユーザーの閲覧"),
    (PERM_USERS_WRITE, "ユーザーの管理"),
];

const MAX_NAME_LEN: usize = 128;

/// `name` がシステム権限かどうか。
pub fn is_system_permission(name: &str) -> bool {
    SYSTEM_PERMISSIONS.iter().any(|(n, _)| *n == name)
}

/// アプリ権限ならアプリの key を返す。`wiki/page.edit` → `wiki`。システム権限は
/// `/` を含まないので `None` になる。
pub fn app_of(name: &str) -> Option<&str> {
    name.split_once('/').map(|(app, _)| app)
}

/// 権限名に使える文字だけで構成されているかを検査する。URL のパスや、空白
/// 区切りの `scope` クレームにそのまま埋め込める文字に限っている。
pub(crate) fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name.split('/').all(|part| {
            part.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit())
                && part.chars().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.' | ':')
                })
        });
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidArgument(format!("invalid name: {name:?}")))
    }
}

/// 実際に使える権限の集合。
///
/// 含意 (`admin` はすべてのシステム権限を、`users:write` は `users:read` を
/// 含む、など) は構築時に展開済みなので、判定は名前の一致だけでよい。JSON では
/// 文字列の配列になる。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PermissionSet(BTreeSet<String>);

impl PermissionSet {
    /// 付与された権限名から、含意を展開した集合を作る。
    pub fn from_granted<I, S>(granted: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut set: BTreeSet<String> = granted.into_iter().map(Into::into).collect();
        if set.contains(PERM_ADMIN) {
            set.extend(SYSTEM_PERMISSIONS.iter().map(|(n, _)| n.to_string()));
        }
        for (write, read) in [
            (PERM_USERS_WRITE, PERM_USERS_READ),
            (PERM_GROUPS_WRITE, PERM_GROUPS_READ),
        ] {
            if set.contains(write) {
                set.insert(read.to_string());
            }
        }
        Self(set)
    }

    pub fn contains(&self, permission: &str) -> bool {
        self.0.contains(permission)
    }

    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }

    /// アプリ `key` の権限だけを取り出す。
    pub fn for_app(&self, key: &str) -> Self {
        Self(
            self.0
                .iter()
                .filter(|p| app_of(p) == Some(key))
                .cloned()
                .collect(),
        )
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// システム権限を 1 つでも含むか。
    pub fn has_system(&self) -> bool {
        self.iter().any(is_system_permission)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn implications_are_expanded() {
        let admin = PermissionSet::from_granted([PERM_ADMIN]);
        assert!(SYSTEM_PERMISSIONS.iter().all(|(n, _)| admin.contains(n)));

        let writer = PermissionSet::from_granted([PERM_USERS_WRITE]);
        assert_eq!(writer.iter().collect::<Vec<_>>(), [PERM_USERS_READ, PERM_USERS_WRITE]);
        assert!(!PermissionSet::from_granted([PERM_USERS_READ]).contains(PERM_USERS_WRITE));

        // admin はアプリ権限を含まない。
        let mixed = PermissionSet::from_granted([PERM_ADMIN, "wiki/page.edit", "wikipedia/x"]);
        assert_eq!(mixed.for_app("wiki").iter().collect::<Vec<_>>(), ["wiki/page.edit"]);
        assert!(admin.for_app("wiki").is_empty());
    }

    #[test]
    fn names_are_restricted_to_url_and_scope_safe_characters() {
        for ok in ["admin", "users:read", "wiki/page.edit"] {
            assert!(validate_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "a b", "Wiki/x", "wiki/", "/x", "wiki//x", "wiki/../x", "wiki/x?y", "権限"] {
            assert!(validate_name(bad).is_err(), "{bad}");
        }
    }
}
