mod common;

use common::TestServer;
use reqwest::Method;
use serde_json::json;
use user_permission_core::{Database, Error, SCOPE_USERS_READ};

#[tokio::test]
async fn last_admin_cannot_be_removed_over_http() {
    let s = TestServer::start().await;
    let admin = s.token("admin").await;
    let id = s.db.users().get_by_username("admin", None).await.unwrap().unwrap().id;
    let gid = s.db.groups().list_admin_groups(None).await.unwrap()[0].id;
    let tok = Some(admin.as_str());

    let attempts = [
        (Method::DELETE, format!("/users/{id}"), None),
        (Method::PATCH, format!("/users/{id}"), Some(json!({"is_active": false}))),
        (Method::DELETE, format!("/groups/{gid}"), None),
        (Method::PATCH, format!("/groups/{gid}"), Some(json!({"is_admin": false}))),
        (Method::DELETE, format!("/groups/{gid}/members/{id}"), None),
    ];
    for (method, path, body) in attempts {
        let (status, _) = s.api(method.clone(), &path, tok, body).await;
        assert_eq!(status, 409, "{method} {path}");
    }
    // 拒否された変更は残っておらず、同じトークンで管理を続けられる。
    let (status, me) = s.api(Method::GET, "/me", tok, None).await;
    assert_eq!((status, me["is_admin"].as_bool()), (200, Some(true)));

    // もう 1 人いれば通る。
    let bob = s.user("bob").await;
    s.db.users().set_admin(bob, true, None).await.unwrap();
    let (status, _) = s.api(Method::DELETE, &format!("/users/{id}"), tok, None).await;
    assert_eq!(status, 204);
}

#[tokio::test]
async fn relay_surfaces_refusals_instead_of_reporting_not_found() {
    let s = TestServer::start().await;
    let admin_id = s.db.users().get_by_username("admin", None).await.unwrap().unwrap().id;
    s.user("bob").await;
    let relay = Database::open_relay(&s.base).unwrap();

    let admin = s.token("admin").await;
    let err = relay.users().set_admin(admin_id, false, Some(&admin)).await.unwrap_err();
    assert!(matches!(err, Error::Relay { status: 409, .. }), "{err:?}");

    let bob = s.token("bob").await;
    let err = relay.users().delete(admin_id, Some(&bob)).await.unwrap_err();
    assert!(matches!(err, Error::Relay { status: 403, .. }), "{err:?}");
}

#[tokio::test]
async fn deleting_a_service_client_kills_its_issued_tokens() {
    let s = TestServer::start().await;
    let (client, secret) = s
        .db
        .service_clients()
        .create("svc", &[SCOPE_USERS_READ.to_string()], None)
        .await
        .unwrap();
    let token = s
        .db
        .login_service(&client.client_id, &secret, std::time::Duration::from_secs(600))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s.api(Method::GET, "/users", Some(&token), None).await.0, 200);

    s.db.service_clients().delete(client.id).await.unwrap();
    assert_eq!(s.api(Method::GET, "/users", Some(&token), None).await.0, 401);
}

#[tokio::test]
async fn webui_does_not_let_ordinary_users_create_accounts() {
    let s = TestServer::start().await;
    s.user("bob").await;
    let bob = s.token("bob").await;
    let form = [("username", "mallory"), ("password", common::PASSWORD)];
    assert_eq!(s.form("/users", Some(&bob), &form).await.0, 403);
    assert!(s.db.users().get_by_username("mallory", None).await.unwrap().is_none());

    let admin = s.token("admin").await;
    assert_eq!(s.form("/users", Some(&admin), &form).await.0, 201);
}
