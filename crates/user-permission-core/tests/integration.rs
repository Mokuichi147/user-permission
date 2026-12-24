use std::time::Duration;

use user_permission_core::{
    Database, Error, GroupRole, GroupUpdate, PasswordPolicy, Principal, UserUpdate, PERM_ADMIN,
    SCOPE_USERS_READ,
};

async fn open_test_db() -> (Database, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("test.db");
    let secret_path = dir.path().join("secret.key");
    let db = Database::open_local(&db_path, Some(&secret_path))
        .await
        .expect("open db");
    (db, dir)
}

async fn open_test_db_with_policy(policy: PasswordPolicy) -> (Database, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("test.db");
    let secret_path = dir.path().join("secret.key");
    let db = Database::open_local_with_policy(&db_path, Some(&secret_path), policy)
        .await
        .expect("open db");
    (db, dir)
}

/// 最初のユーザーは管理者になり、最後の管理者は無効化も削除もできない。対象を
/// 自由に変更できる一般ユーザーにするため、先に別の管理者を作っておく。
async fn open_test_db_with_admin() -> (Database, tempfile::TempDir) {
    let (db, dir) = open_test_db().await;
    db.users()
        .create("root", "pw-123456", "Root", None)
        .await
        .unwrap();
    (db, dir)
}

#[tokio::test]
async fn first_user_auto_admin() {
    let (db, _dir) = open_test_db().await;
    let alice = db
        .users()
        .create("alice", "pw-123456", "Alice", None)
        .await
        .unwrap();
    assert!(db.users().is_admin(alice.id, None).await.unwrap());

    let bob = db.users().create("bob", "pw-123456", "Bob", None).await.unwrap();
    assert!(!db.users().is_admin(bob.id, None).await.unwrap());
}

#[tokio::test]
async fn user_crud() {
    let (db, _dir) = open_test_db_with_admin().await;
    let alice = db
        .users()
        .create("alice", "pw-123456", "Alice", None)
        .await
        .unwrap();
    assert_eq!(alice.username, "alice");
    assert_eq!(alice.display_name, "Alice");
    assert!(alice.is_active);

    let fetched = db.users().get_by_id(alice.id, None).await.unwrap().unwrap();
    assert_eq!(fetched.username, "alice");

    let by_name = db
        .users()
        .get_by_username("alice", None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_name.id, alice.id);

    let updated = db
        .users()
        .update(
            alice.id,
            UserUpdate {
                display_name: Some("Alice Smith".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.display_name, "Alice Smith");

    let users = db.users().list_all(None).await.unwrap();
    assert_eq!(users.len(), 2);

    let deleted = db.users().delete(alice.id, None).await.unwrap();
    assert!(deleted);
    assert!(db
        .users()
        .get_by_id(alice.id, None)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn weak_passwords_are_rejected_on_every_path() {
    let (db, _dir) = open_test_db().await;

    // 作成時: 8文字未満・よくあるパスワードは拒否
    for weak in ["", "1", "short7c", "password", "12345678"] {
        let err = db.users().create("alice", weak, "", None).await.unwrap_err();
        assert!(
            matches!(err, user_permission_core::Error::WeakPassword(_)),
            "expected WeakPassword for {weak:?}, got {err}"
        );
    }

    // 妥当なパスワードでは作成できる
    let alice = db
        .users()
        .create("alice", "pw-123456", "", None)
        .await
        .unwrap();

    // 更新時も同じポリシーが適用される
    let err = db
        .users()
        .update(
            alice.id,
            UserUpdate {
                password: Some("123".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        user_permission_core::Error::WeakPassword(_)
    ));

    // パスワード以外の更新はポリシーの影響を受けない
    db.users()
        .update(
            alice.id,
            UserUpdate {
                display_name: Some("Alice".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn password_min_len_is_configurable() {
    // 最小長を12文字に設定すると、デフォルトでは通る8〜11文字が拒否される。
    let (strict_db, _dir) = open_test_db_with_policy(PasswordPolicy { min_len: 12 }).await;
    let err = strict_db
        .users()
        .create("alice", "eleven-char", "", None) // 11文字
        .await
        .unwrap_err();
    assert!(matches!(err, user_permission_core::Error::WeakPassword(_)));
    strict_db
        .users()
        .create("alice", "twelve-chars", "", None) // 12文字
        .await
        .unwrap();

    // 最小長を4文字に緩めると、デフォルトでは拒否される短いパスワードが通る。
    let (lenient_db, _dir2) = open_test_db_with_policy(PasswordPolicy { min_len: 4 }).await;
    lenient_db
        .users()
        .create("bob", "ab12", "", None) // 4文字
        .await
        .unwrap();
    // よくあるパスワードの拒否は最小長に関わらず維持される。
    let err = lenient_db
        .users()
        .create("carol", "password", "", None)
        .await
        .unwrap_err();
    assert!(matches!(err, user_permission_core::Error::WeakPassword(_)));
}

#[tokio::test]
async fn duplicate_username_conflict() {
    let (db, _dir) = open_test_db().await;
    db.users().create("alice", "pw-123456", "", None).await.unwrap();
    let err = db
        .users()
        .create("alice", "pw2-123456", "", None)
        .await
        .unwrap_err();
    assert!(
        err.is_unique_violation(),
        "expected unique violation, got {err}"
    );
}

#[tokio::test]
async fn authenticate_and_verify() {
    let (db, _dir) = open_test_db().await;
    db.users().create("alice", "pw-123456", "", None).await.unwrap();
    let token = db
        .login("alice", "pw-123456", Duration::from_secs(60))
        .await
        .unwrap()
        .expect("token");
    let principal = db.resolve_principal(&token).await.unwrap().expect("principal");
    let user_permission_core::Principal::User(user) = principal else {
        panic!("expected a user principal");
    };
    assert_eq!(user.username, "alice");
    assert!(
        db.users().is_admin(user.id, None).await.unwrap(),
        "first user is admin"
    );

    assert!(db
        .login("alice", "wrong", Duration::from_secs(60))
        .await
        .unwrap()
        .is_none());
    assert!(db
        .login("nobody", "pw-123456", Duration::from_secs(60))
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn revoke_tokens_invalidates_existing_token() {
    let (db, _dir) = open_test_db().await;
    let alice = db.users().create("alice", "pw-123456", "", None).await.unwrap();
    let token = db
        .login("alice", "pw-123456", Duration::from_secs(60))
        .await
        .unwrap()
        .expect("token");
    assert!(db.resolve_principal(&token).await.unwrap().is_some());

    assert!(db.revoke_tokens(alice.id).await.unwrap());
    assert!(
        db.resolve_principal(&token).await.unwrap().is_none(),
        "revoked token must be rejected"
    );

    // A fresh login works and yields a token with the new version.
    let token2 = db
        .login("alice", "pw-123456", Duration::from_secs(60))
        .await
        .unwrap()
        .expect("token");
    assert!(db.resolve_principal(&token2).await.unwrap().is_some());

    // Unknown user id → false.
    assert!(!db.revoke_tokens(uuid::Uuid::now_v7()).await.unwrap());
}

#[tokio::test]
async fn password_change_revokes_existing_token() {
    let (db, _dir) = open_test_db().await;
    let alice = db.users().create("alice", "pw-123456", "", None).await.unwrap();
    let token = db
        .login("alice", "pw-123456", Duration::from_secs(60))
        .await
        .unwrap()
        .expect("token");
    assert!(db.resolve_principal(&token).await.unwrap().is_some());

    db.users()
        .update(
            alice.id,
            UserUpdate {
                password: Some("new-pw-123456".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(
        db.resolve_principal(&token).await.unwrap().is_none(),
        "token issued before a password change must be rejected"
    );
}

#[tokio::test]
async fn deactivation_revokes_token_even_after_reactivation() {
    let (db, _dir) = open_test_db_with_admin().await;
    let alice = db.users().create("alice", "pw-123456", "", None).await.unwrap();
    let token = db
        .login("alice", "pw-123456", Duration::from_secs(60))
        .await
        .unwrap()
        .expect("token");

    let deactivate = UserUpdate {
        is_active: Some(false),
        ..Default::default()
    };
    db.users().update(alice.id, deactivate, None).await.unwrap();
    assert!(db.resolve_principal(&token).await.unwrap().is_none());

    let reactivate = UserUpdate {
        is_active: Some(true),
        ..Default::default()
    };
    db.users().update(alice.id, reactivate, None).await.unwrap();
    assert!(
        db.resolve_principal(&token).await.unwrap().is_none(),
        "reactivation must not resurrect tokens issued before deactivation"
    );
}

#[tokio::test]
async fn group_crud_and_membership() {
    let (db, _dir) = open_test_db().await;
    let alice = db.users().create("alice", "pw-123456", "", None).await.unwrap(); // admin
    let bob = db.users().create("bob", "pw-123456", "", None).await.unwrap();

    let editors = db
        .groups()
        .create("editors", "Editors", false, None)
        .await
        .unwrap();
    assert!(!editors.is_admin);

    assert!(db
        .groups()
        .add_user(editors.id, bob.id, None)
        .await
        .unwrap());
    let members = db.groups().get_members(editors.id, None).await.unwrap();
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].username, "bob");

    let bobs_groups = db.groups().get_user_groups(bob.id, None).await.unwrap();
    assert_eq!(bobs_groups.len(), 1);
    assert_eq!(bobs_groups[0].name, "editors");

    // alice (first user) is in the auto-created admin group.
    let alice_groups = db.groups().get_user_groups(alice.id, None).await.unwrap();
    assert_eq!(alice_groups.len(), 1);
    assert!(alice_groups[0].is_admin);

    assert!(db
        .groups()
        .remove_user(editors.id, bob.id, None)
        .await
        .unwrap());
    assert!(db
        .groups()
        .get_members(editors.id, None)
        .await
        .unwrap()
        .is_empty());

    let updated = db
        .groups()
        .update(
            editors.id,
            GroupUpdate {
                description: Some("New desc".into()),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.description, "New desc");

    assert!(db.groups().delete(editors.id, None).await.unwrap());
}

#[tokio::test]
async fn promote_and_demote_admin() {
    let (db, _dir) = open_test_db().await;
    let _alice = db.users().create("alice", "pw-123456", "", None).await.unwrap(); // admin
    let bob = db.users().create("bob", "pw-123456", "", None).await.unwrap();

    assert!(!db.users().is_admin(bob.id, None).await.unwrap());

    db.users().set_admin(bob.id, true, None).await.unwrap();
    assert!(db.users().is_admin(bob.id, None).await.unwrap());

    db.users().set_admin(bob.id, false, None).await.unwrap();
    assert!(!db.users().is_admin(bob.id, None).await.unwrap());
}

#[tokio::test]
async fn legacy_db_missing_is_admin_column() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("legacy.db");

    // Simulate a pre-v0.2 database without the is_admin column.
    let conn = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=rwc", db_path.display()))
        .await
        .unwrap();
    sqlx::query(
        "CREATE TABLE users (\
            id INTEGER PRIMARY KEY AUTOINCREMENT,\
            username TEXT NOT NULL UNIQUE,\
            password_hash TEXT NOT NULL,\
            display_name TEXT NOT NULL DEFAULT '',\
            is_active INTEGER NOT NULL DEFAULT 1,\
            created_at TEXT NOT NULL DEFAULT (datetime('now')),\
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))\
        )",
    )
    .execute(&conn)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TABLE groups (\
            id INTEGER PRIMARY KEY AUTOINCREMENT,\
            name TEXT NOT NULL UNIQUE,\
            description TEXT NOT NULL DEFAULT '',\
            created_at TEXT NOT NULL DEFAULT (datetime('now')),\
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))\
        )",
    )
    .execute(&conn)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TABLE user_groups (\
            user_id INTEGER NOT NULL,\
            group_id INTEGER NOT NULL,\
            joined_at TEXT NOT NULL DEFAULT (datetime('now')),\
            PRIMARY KEY (user_id, group_id)\
        )",
    )
    .execute(&conn)
    .await
    .unwrap();
    conn.close().await;

    // Now open with the new version.
    let secret = dir.path().join("secret.key");
    let db = Database::open_local(&db_path, Some(&secret)).await.unwrap();
    let alice = db.users().create("alice", "pw-123456", "", None).await.unwrap();
    // alice is the first user → automatically admin
    assert!(db.users().is_admin(alice.id, None).await.unwrap());
}

#[tokio::test]
async fn uuid_migration_preserves_users_and_memberships() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("legacy.db");

    // 旧スキーマ (INTEGER 連番 id、token_version なし) の DB を用意する。
    let conn = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=rwc", db_path.display()))
        .await
        .unwrap();
    sqlx::query(
        "CREATE TABLE users (\
            id INTEGER PRIMARY KEY AUTOINCREMENT,\
            username TEXT NOT NULL UNIQUE,\
            password_hash TEXT NOT NULL,\
            display_name TEXT NOT NULL DEFAULT '',\
            is_active INTEGER NOT NULL DEFAULT 1,\
            created_at TEXT NOT NULL DEFAULT (datetime('now')),\
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))\
        )",
    )
    .execute(&conn)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TABLE groups (\
            id INTEGER PRIMARY KEY AUTOINCREMENT,\
            name TEXT NOT NULL UNIQUE,\
            description TEXT NOT NULL DEFAULT '',\
            is_admin INTEGER NOT NULL DEFAULT 0,\
            created_at TEXT NOT NULL DEFAULT (datetime('now')),\
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))\
        )",
    )
    .execute(&conn)
    .await
    .unwrap();
    sqlx::query(
        "CREATE TABLE user_groups (\
            user_id INTEGER NOT NULL,\
            group_id INTEGER NOT NULL,\
            joined_at TEXT NOT NULL DEFAULT (datetime('now')),\
            PRIMARY KEY (user_id, group_id),\
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,\
            FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE\
        )",
    )
    .execute(&conn)
    .await
    .unwrap();
    sqlx::query("INSERT INTO users (username, password_hash) VALUES ('alice', 'h1'), ('bob', 'h2')")
        .execute(&conn)
        .await
        .unwrap();
    sqlx::query("INSERT INTO groups (name, is_admin) VALUES ('admin', 1), ('editors', 0)")
        .execute(&conn)
        .await
        .unwrap();
    sqlx::query("INSERT INTO user_groups (user_id, group_id) VALUES (1, 1), (2, 2)")
        .execute(&conn)
        .await
        .unwrap();
    conn.close().await;

    // 新バージョンで開くと users.id が UUID 化され、所属も引き継がれる。
    let db = Database::open_local(&db_path, None::<&str>).await.unwrap();
    let alice = db
        .users()
        .get_by_username("alice", None)
        .await
        .unwrap()
        .expect("alice survives migration");
    let bob = db
        .users()
        .get_by_username("bob", None)
        .await
        .unwrap()
        .expect("bob survives migration");
    assert_ne!(alice.id, bob.id);
    assert!(db.users().is_admin(alice.id, None).await.unwrap());
    assert!(!db.users().is_admin(bob.id, None).await.unwrap());
    let bob_groups = db.groups().get_user_groups(bob.id, None).await.unwrap();
    assert_eq!(bob_groups.len(), 1);
    assert_eq!(bob_groups[0].name, "editors");

    // バックアップファイルが作成されている。
    assert!(dir.path().join("legacy.db.pre-uuid.bak").exists());

    // 再オープンしても id は変わらない(マイグレーションは一度きり)。
    db.close().await.unwrap();
    let db2 = Database::open_local(&db_path, None::<&str>).await.unwrap();
    let alice2 = db2
        .users()
        .get_by_username("alice", None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alice2.id, alice.id);
}

#[tokio::test]
async fn server_id_is_stable_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("test.db");
    let db = Database::open_local(&db_path, None::<&str>).await.unwrap();
    let first = db.server_id().await.unwrap();
    assert!(uuid::Uuid::parse_str(&first).is_ok());
    db.close().await.unwrap();

    let db2 = Database::open_local(&db_path, None::<&str>).await.unwrap();
    assert_eq!(db2.server_id().await.unwrap(), first);

    // 別の DB は別の server_id を持つ。
    let other = Database::open_local(dir.path().join("other.db"), None::<&str>)
        .await
        .unwrap();
    assert_ne!(other.server_id().await.unwrap(), first);
}

#[tokio::test]
async fn local_backend_verifies_per_call_token() {
    let (db, _dir) = open_test_db().await;
    let alice = db
        .users()
        .create("alice", "pw-123456", "Alice", None)
        .await
        .unwrap();

    // 有効な JWT を発行して渡せばアクセスできる
    let token = db
        .login("alice", "pw-123456", Duration::from_secs(60))
        .await
        .unwrap()
        .expect("token issued");
    let fetched = db
        .users()
        .get_by_id(alice.id, Some(&token))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched.id, alice.id);

    // 不正な JWT はエラーになる
    let err = db
        .users()
        .get_by_id(alice.id, Some("not-a-valid-jwt"))
        .await
        .unwrap_err();
    // Error::Jwt(_) であること
    let msg = err.to_string();
    assert!(msg.contains("jwt"), "expected jwt error, got: {msg}");

    // token: None は従来どおり通る
    let fetched = db.users().get_by_id(alice.id, None).await.unwrap().unwrap();
    assert_eq!(fetched.id, alice.id);
}

#[tokio::test]
async fn local_backend_without_token_manager_rejects_token() {
    // secret_path = None → TokenManager 未設定の local backend
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("test.db");
    let db = Database::open_local(&db_path, None::<&std::path::Path>)
        .await
        .unwrap();
    let alice = db
        .users()
        .create("alice", "pw-123456", "Alice", None)
        .await
        .unwrap();

    // token を渡すと MissingTokenManager になる
    let err = db
        .users()
        .get_by_id(alice.id, Some("anything"))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        user_permission_core::Error::MissingTokenManager
    ));

    // None なら従来通り通る
    assert!(db
        .users()
        .get_by_id(alice.id, None)
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn local_login_service_and_resolve_principal_classifies_service_token() {
    let (db, _dir) = open_test_db().await;
    let (client, secret) = db
        .service_clients()
        .create("svc", &[SCOPE_USERS_READ.to_string()], None)
        .await
        .unwrap();
    let token = db
        .login_service(&client.client_id, &secret, Duration::from_secs(60))
        .await
        .unwrap()
        .expect("service token");

    match db.resolve_principal(&token).await.unwrap().expect("principal") {
        Principal::Service { client_id, scopes } => {
            assert_eq!(client_id, client.client_id);
            assert_eq!(scopes, vec![SCOPE_USERS_READ.to_string()]);
        }
        other => panic!("expected a service principal, got {other:?}"),
    }

    // A service token must never resolve to a user.
    assert!(db.verify_token_and_get_user(&token).await.unwrap().is_none());

    // Wrong secret is rejected as a failed login.
    assert!(db
        .login_service(&client.client_id, "wrong", Duration::from_secs(60))
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn local_resolve_principal_rejects_inactive_user() {
    let (db, _dir) = open_test_db_with_admin().await;
    let alice = db.users().create("alice", "pw-123456", "", None).await.unwrap();
    let token = db
        .login("alice", "pw-123456", Duration::from_secs(60))
        .await
        .unwrap()
        .expect("token");

    // An active user resolves fine.
    assert!(matches!(
        db.resolve_principal(&token).await.unwrap(),
        Some(Principal::User(_))
    ));

    // Once deactivated, the same (still-valid) token resolves to None.
    db.users()
        .update(
            alice.id,
            UserUpdate {
                is_active: Some(false),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(db.resolve_principal(&token).await.unwrap().is_none());
}

#[tokio::test]
async fn last_active_admin_is_protected() {
    let (db, _dir) = open_test_db().await;
    let alice = db.users().create("alice", "pw-123456", "", None).await.unwrap(); // admin
    let bob = db.users().create("bob", "pw-123456", "", None).await.unwrap();
    let deactivate = || UserUpdate {
        is_active: Some(false),
        ..Default::default()
    };
    let is_last_admin = |r: Result<(), Error>| matches!(r, Err(Error::LastAdmin));

    assert!(is_last_admin(db.users().set_admin(alice.id, false, None).await.map(drop)));

    // 無効化された管理者は「残っている管理者」に数えない。
    db.users().set_admin(bob.id, true, None).await.unwrap();
    db.users().update(bob.id, deactivate(), None).await.unwrap();
    assert!(is_last_admin(db.users().update(alice.id, deactivate(), None).await.map(drop)));
    assert!(is_last_admin(db.users().delete(alice.id, None).await.map(drop)));
    assert!(db.users().get_by_id(alice.id, None).await.unwrap().unwrap().is_active);

    // 管理者数に影響しない変更は妨げない。
    assert!(db.users().delete(bob.id, None).await.unwrap());
}

#[tokio::test]
async fn concurrent_demotions_leave_one_admin() {
    let (db, _dir) = open_test_db().await;
    let alice = db.users().create("alice", "pw-123456", "", None).await.unwrap();
    let bob = db.users().create("bob", "pw-123456", "", None).await.unwrap();
    db.users().set_admin(bob.id, true, None).await.unwrap();

    let (users_a, users_b) = (db.users(), db.users());
    let (a, b) = tokio::join!(
        users_a.set_admin(alice.id, false, None),
        users_b.set_admin(bob.id, false, None),
    );
    assert_eq!([a.is_ok(), b.is_ok()].iter().filter(|ok| **ok).count(), 1);
}

#[tokio::test]
async fn is_admin_column_is_migrated_to_admin_permission() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("v05.db");
    // v0.5 のスキーマ。
    let conn = sqlx::SqlitePool::connect(&format!("sqlite://{}?mode=rwc", db_path.display()))
        .await
        .unwrap();
    let (alice, bob) = (uuid::Uuid::now_v7(), uuid::Uuid::now_v7());
    for sql in [
        "CREATE TABLE users (id TEXT PRIMARY KEY NOT NULL, username TEXT NOT NULL UNIQUE, \
         password_hash TEXT NOT NULL, display_name TEXT NOT NULL DEFAULT '', \
         is_active INTEGER NOT NULL DEFAULT 1, token_version INTEGER NOT NULL DEFAULT 0, \
         created_at TEXT NOT NULL DEFAULT (datetime('now')), \
         updated_at TEXT NOT NULL DEFAULT (datetime('now')))"
            .to_string(),
        "CREATE TABLE groups (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, \
         description TEXT NOT NULL DEFAULT '', is_admin INTEGER NOT NULL DEFAULT 0, \
         created_at TEXT NOT NULL DEFAULT (datetime('now')), \
         updated_at TEXT NOT NULL DEFAULT (datetime('now')))"
            .to_string(),
        "CREATE TABLE user_groups (user_id TEXT NOT NULL, group_id INTEGER NOT NULL, \
         joined_at TEXT NOT NULL DEFAULT (datetime('now')), PRIMARY KEY (user_id, group_id), \
         FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE, \
         FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE)"
            .to_string(),
        format!(
            "INSERT INTO users (id, username, password_hash) \
             VALUES ('{alice}', 'alice', 'h'), ('{bob}', 'bob', 'h')"
        ),
        "INSERT INTO groups (name, is_admin) VALUES ('root', 1), ('editors', 0)".to_string(),
        format!("INSERT INTO user_groups (user_id, group_id) VALUES ('{alice}', 1), ('{bob}', 2)"),
    ] {
        sqlx::query(&sql).execute(&conn).await.unwrap();
    }
    conn.close().await;

    for _ in 0..2 {
        // 2 回目は移行済みの DB を開き直しても結果が変わらないことの確認。
        let db = Database::open_local(&db_path, None::<&str>).await.unwrap();
        assert!(db.users().is_admin(alice, None).await.unwrap());
        assert!(!db.users().is_admin(bob, None).await.unwrap());
        assert_eq!(db.groups().permissions(1, None).await.unwrap(), [PERM_ADMIN]);
        assert!(db.groups().permissions(2, None).await.unwrap().is_empty());
        assert_eq!(db.groups().role_of(2, bob, None).await.unwrap(), Some(GroupRole::Member));
        db.close().await.unwrap();
    }
    let backup = dir.path().join("v05.db.pre-permissions.bak");
    let first = std::fs::read(&backup).unwrap();

    // 旧バージョンは移行済みの DB も開け、列を足し直してしまう。もう一度移行しても
    // 権限と最初のバックアップは失われない。
    let conn = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query("ALTER TABLE groups ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0")
        .execute(&conn)
        .await
        .unwrap();
    conn.close().await;
    let db = Database::open_local(&db_path, None::<&str>).await.unwrap();
    assert!(db.users().is_admin(alice, None).await.unwrap());
    assert_eq!(std::fs::read(&backup).unwrap(), first);
    assert!(dir.path().join("v05.db.pre-permissions.bak.2").exists());
}

#[tokio::test]
async fn bootstrap_recovers_a_database_without_admins() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("test.db");
    let db = Database::open_local(&db_path, Some(dir.path().join("secret.key"))).await.unwrap();
    let alice = db.users().create("alice", "pw-123456", "", None).await.unwrap();
    let bob = db.users().create("bob", "pw-123456", "", None).await.unwrap();
    // 旧バージョンは管理者を全員失えた。alice のいる `admin` グループだけが残る。
    let conn = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
        .await
        .unwrap();
    sqlx::query("DELETE FROM group_permissions").execute(&conn).await.unwrap();
    conn.close().await;
    assert!(db.needs_admin_bootstrap().await.unwrap());

    // 既存ユーザーの昇格にはパスワードを使わない。
    let promoted = db.bootstrap_admin_if_needed("bob", "", "").await.unwrap().unwrap();
    assert_eq!(promoted.id, bob.id);
    assert!(db.users().is_admin(bob.id, None).await.unwrap());
    assert!(db.login("bob", "pw-123456", Duration::from_secs(60)).await.unwrap().is_some());
    // 残っていた `admin` グループのメンバーまで管理者にはしない。
    assert!(!db.users().is_admin(alice.id, None).await.unwrap());
}

#[tokio::test]
async fn revoking_admin_permission_respects_the_last_admin() {
    let (db, _dir) = open_test_db().await;
    db.users().create("alice", "pw-123456", "", None).await.unwrap();
    let admin_group = db.groups().list_admin_groups(None).await.unwrap().remove(0);
    assert!(matches!(
        db.groups().revoke(admin_group.id, PERM_ADMIN, None).await,
        Err(Error::LastAdmin)
    ));
    assert!(matches!(
        db.groups().grant(admin_group.id, "no-such-permission", None).await,
        Err(Error::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn relay_reports_servers_without_permission_support() {
    use wiremock::{matchers, Mock, MockServer, ResponseTemplate};

    // 権限に未対応の旧サーバーは `permissions` を返さない。
    let server = MockServer::start().await;
    Mock::given(matchers::path("/introspect"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "server_id": "s1",
            "principal": {"kind": "service", "client_id": "svc_1", "scopes": ["users:read"]},
        })))
        .mount(&server)
        .await;
    let relay = Database::open_relay(server.uri()).unwrap();
    assert!(relay.resolve_principal("t").await.unwrap().is_some());
    assert!(matches!(relay.resolve_access("t").await, Err(Error::Relay { .. })));
}
