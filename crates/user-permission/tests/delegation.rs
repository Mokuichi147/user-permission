//! システム権限の委譲と、委譲された権限から `admin` へ昇格できないことのテスト。

mod common;

use common::TestServer;
use reqwest::Method;
use serde_json::{json, Value};
use user_permission_core::{
    Database, Error, GroupRole, PERM_ADMIN, PERM_GROUPS_READ, PERM_GROUPS_WRITE, PERM_USERS_READ,
    PERM_USERS_WRITE,
};
use uuid::Uuid;

/// `permission` を持つグループに属するユーザーを作り、その ID とトークンを返す。
async fn user_with(s: &TestServer, name: &str, permission: &str) -> (Uuid, String) {
    let id = s.user(name).await;
    let group = s
        .db
        .groups()
        .create(&format!("{name}-group"), "", false, None)
        .await
        .unwrap();
    s.db.groups().grant(group.id, permission, None).await.unwrap();
    s.db.groups().add_user(group.id, id, None).await.unwrap();
    (id, s.token(name).await)
}

async fn status(s: &TestServer, m: Method, path: &str, token: &str, body: Option<Value>) -> u16 {
    s.api(m, path, Some(token), body).await.0
}

#[tokio::test]
async fn users_write_manages_ordinary_users_but_not_privileged_ones() {
    let s = TestServer::start().await;
    let admin_id = s.db.users().get_by_username("admin", None).await.unwrap().unwrap().id;
    let (_, helpdesk) = user_with(&s, "helpdesk", PERM_USERS_WRITE).await;
    // 読み取りだけのシステム権限でも、横方向の乗っ取りを防ぐ対象になる。
    let (auditor_id, _) = user_with(&s, "auditor", PERM_GROUPS_READ).await;
    let bob = s.user("bob").await;

    let new_password = || Some(json!({"password": "another-pass-1"}));
    assert_eq!(status(&s, Method::GET, "/users", &helpdesk, None).await, 200);
    assert_eq!(status(&s, Method::PATCH, &format!("/users/{bob}"), &helpdesk, new_password()).await, 200);
    for target in [admin_id, auditor_id] {
        let path = format!("/users/{target}");
        assert_eq!(status(&s, Method::PATCH, &path, &helpdesk, new_password()).await, 403);
        assert_eq!(status(&s, Method::DELETE, &path, &helpdesk, None).await, 403);
        assert_eq!(status(&s, Method::POST, &format!("{path}/revoke-tokens"), &helpdesk, None).await, 403);
    }
    // users 系の権限ではグループに触れない。
    assert_eq!(status(&s, Method::GET, "/service-clients", &helpdesk, None).await, 403);
    assert_eq!(status(&s, Method::POST, "/groups", &helpdesk, Some(json!({"name": "x"}))).await, 403);
}

#[tokio::test]
async fn users_read_does_not_allow_changes() {
    let s = TestServer::start().await;
    let (_, viewer) = user_with(&s, "viewer", PERM_USERS_READ).await;
    let bob = s.user("bob").await;
    assert_eq!(status(&s, Method::GET, &format!("/users/{bob}"), &viewer, None).await, 200);
    assert_eq!(status(&s, Method::DELETE, &format!("/users/{bob}"), &viewer, None).await, 403);
}

#[tokio::test]
async fn groups_write_cannot_escalate() {
    let s = TestServer::start().await;
    let (me, token) = user_with(&s, "lead", PERM_GROUPS_WRITE).await;
    let admin_group = s.db.groups().list_admin_groups(None).await.unwrap()[0].id;
    let own_group = s.db.groups().get_by_name("lead-group", None).await.unwrap().unwrap().id;

    let (code, team) = s
        .api(Method::POST, "/groups", Some(&token), Some(json!({"name": "team"})))
        .await;
    assert_eq!(code, 201);
    let team = team["id"].as_i64().unwrap();
    let member = json!({"user_id": me});
    assert_eq!(status(&s, Method::POST, &format!("/groups/{team}/members"), &token, Some(member.clone())).await, 201);

    // 管理者グループの作成・昇格・加入、システム権限の付与はすべて拒否される。
    let refused = [
        (Method::POST, "/groups".to_string(), Some(json!({"name": "evil", "is_admin": true}))),
        (Method::PATCH, format!("/groups/{team}"), Some(json!({"is_admin": true}))),
        (Method::POST, format!("/groups/{admin_group}/members"), Some(member)),
        (Method::PATCH, format!("/groups/{admin_group}"), Some(json!({"name": "x"}))),
        (Method::DELETE, format!("/groups/{admin_group}"), None),
        (Method::PUT, format!("/groups/{team}/permissions/{PERM_ADMIN}"), None),
        (Method::PUT, format!("/groups/{team}/permissions/{PERM_USERS_WRITE}"), None),
        (Method::PUT, format!("/groups/{own_group}/permissions/{PERM_ADMIN}"), None),
    ];
    for (method, path, body) in refused {
        assert_eq!(status(&s, method.clone(), &path, &token, body).await, 403, "{method} {path}");
    }
    // 値が変わらない is_admin は通す (既存クライアントは常に送ってくる)。
    let same = Some(json!({"description": "d", "is_admin": false}));
    assert_eq!(status(&s, Method::PATCH, &format!("/groups/{team}"), &token, same).await, 200);
}

#[tokio::test]
async fn group_manager_controls_only_membership_of_own_group() {
    let s = TestServer::start().await;
    let bob = s.user("bob").await;
    let carol = s.user("carol").await;
    let groups = s.db.groups();
    let editors = groups.create("editors", "", false, None).await.unwrap().id;
    let others = groups.create("others", "", false, None).await.unwrap().id;
    groups.add_user(editors, bob, None).await.unwrap();
    let bob_token = s.token("bob").await;
    let members = format!("/groups/{editors}/members");

    // 普通のメンバーのうちは何も変更できない。
    let by_name = json!({"username": "carol"});
    assert_eq!(status(&s, Method::POST, &members, &bob_token, Some(by_name.clone())).await, 403);

    // manager に任命できるのは管理側だけ。
    let admin = s.token("admin").await;
    let manager = Some(json!({"role": "manager"}));
    assert_eq!(status(&s, Method::PUT, &format!("{members}/{bob}"), &bob_token, manager.clone()).await, 403);
    assert_eq!(status(&s, Method::PUT, &format!("{members}/{bob}"), &admin, manager.clone()).await, 204);
    assert_eq!(status(&s, Method::PUT, &format!("{members}/{carol}"), &admin, manager.clone()).await, 404);

    // manager はユーザー名で追加できるが、他のグループや役割には触れない。
    assert_eq!(status(&s, Method::POST, &members, &bob_token, Some(by_name.clone())).await, 201);
    assert_eq!(status(&s, Method::PUT, &format!("{members}/{carol}"), &bob_token, manager).await, 403);
    assert_eq!(status(&s, Method::PATCH, &format!("/groups/{editors}"), &bob_token, Some(json!({"name": "x"}))).await, 403);
    assert_eq!(status(&s, Method::POST, &format!("/groups/{others}/members"), &bob_token, Some(by_name.clone())).await, 403);

    let (_, list) = s.api(Method::GET, &members, Some(&bob_token), None).await;
    let roles: Vec<_> = list
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["username"].as_str().unwrap(), m["role"].as_str().unwrap()))
        .collect();
    assert_eq!(roles, [("bob", "manager"), ("carol", "member")]);
    assert_eq!(status(&s, Method::DELETE, &format!("{members}/{carol}"), &bob_token, None).await, 204);

    // グループがシステム権限を得たら、manager はメンバーを増やせなくなる。
    groups.grant(editors, PERM_USERS_READ, None).await.unwrap();
    assert_eq!(status(&s, Method::POST, &members, &bob_token, Some(by_name)).await, 403);
}

#[tokio::test]
async fn permission_changes_apply_to_existing_tokens() {
    let s = TestServer::start().await;
    let (_, token) = user_with(&s, "lead", PERM_USERS_READ).await;
    let group = s.db.groups().get_by_name("lead-group", None).await.unwrap().unwrap().id;

    let (_, me) = s.api(Method::GET, "/me", Some(&token), None).await;
    assert_eq!((&me["permissions"], &me["is_admin"]), (&json!([PERM_USERS_READ]), &json!(false)));

    s.db.groups().grant(group, PERM_ADMIN, None).await.unwrap();
    let (_, me) = s.api(Method::GET, "/me", Some(&token), None).await;
    assert_eq!(me["is_admin"], true);
    assert_eq!(me["permissions"].as_array().unwrap().len(), 5);

    s.db.groups().revoke(group, PERM_ADMIN, None).await.unwrap();
    s.db.groups().revoke(group, PERM_USERS_READ, None).await.unwrap();
    let (_, me) = s.api(Method::GET, "/me", Some(&token), None).await;
    assert_eq!(me["permissions"], json!([]));
}

#[tokio::test]
async fn relay_manages_permissions_and_roles() {
    let s = TestServer::start().await;
    let bob = s.user("bob").await;
    let admin = s.token("admin").await;
    let tok = Some(admin.as_str());
    let relay = Database::open_relay(&s.base).unwrap();
    let groups = relay.groups();

    let g = groups.create("ops", "", false, tok).await.unwrap().id;
    groups.add_user(g, bob, tok).await.unwrap();
    groups.grant(g, PERM_USERS_WRITE, tok).await.unwrap();
    assert_eq!(groups.permissions(g, tok).await.unwrap(), [PERM_USERS_WRITE]);
    assert!(relay.users().permissions(bob, tok).await.unwrap().contains(PERM_USERS_READ));

    assert!(groups.set_role(g, bob, GroupRole::Manager, tok).await.unwrap());
    assert_eq!(groups.role_of(g, bob, tok).await.unwrap(), Some(GroupRole::Manager));

    assert!(groups.revoke(g, PERM_USERS_WRITE, tok).await.unwrap());
    assert!(!groups.revoke(g, PERM_USERS_WRITE, tok).await.unwrap());
    assert!(matches!(groups.grant(9999, PERM_ADMIN, tok).await, Err(Error::NotFound)));
}
