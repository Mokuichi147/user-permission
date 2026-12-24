//! アプリが定義する権限の登録・付与・参照のテスト。

mod common;

use std::time::Duration;

use common::TestServer;
use reqwest::Method;
use serde_json::json;
use user_permission_core::{Database, Error, Permission, PERM_GROUPS_WRITE};

const EDIT: &str = "wiki/page.edit";
const VIEW: &str = "wiki/page.view";

fn wiki() -> Vec<Permission> {
    vec![Permission::new(EDIT, "編集"), Permission::new(VIEW, "閲覧")]
}

/// `wiki` アプリを登録済みのサーバー。
async fn start_with_wiki() -> TestServer {
    let s = TestServer::start().await;
    s.db.apps().put("wiki", "Wiki", None).await.unwrap();
    s.db.apps().set_permissions("wiki", &wiki(), None).await.unwrap();
    s
}

#[tokio::test]
async fn app_reads_user_permissions_through_introspect() {
    let s = TestServer::start().await;
    let admin = s.token("admin").await;
    let tok = Some(admin.as_str());
    let bob = s.user("bob").await;
    let bob_token = s.token("bob").await;

    // 登録から付与まで REST だけで行う。
    assert_eq!(s.api(Method::PUT, "/apps/wiki", tok, Some(json!({"description": "Wiki"}))).await.0, 200);
    let body = json!([{"name": EDIT, "description": "編集"}, {"name": VIEW}]);
    assert_eq!(s.api(Method::PUT, "/apps/wiki/permissions", tok, Some(body)).await.0, 204);
    let (_, group) = s.api(Method::POST, "/groups", tok, Some(json!({"name": "editors"}))).await;
    let g = group["id"].as_i64().unwrap();
    let path = format!("/groups/{g}/permissions/{EDIT}");
    assert_eq!(s.api(Method::PUT, &path, tok, None).await.0, 204);
    let member = json!({"user_id": bob});
    assert_eq!(s.api(Method::POST, &format!("/groups/{g}/members"), tok, Some(member)).await.0, 201);

    // 権限を与える前に発行したトークンにも反映される。
    let (_, body) = s.api(Method::POST, "/introspect", Some(&bob_token), None).await;
    assert_eq!(body["permissions"], json!([EDIT]));
    assert_eq!(body["principal"]["username"], "bob");

    // admin はアプリ権限を自動では持たない。?app= はそのアプリの分だけ返す。
    let (_, body) = s.api(Method::POST, "/introspect", tok, None).await;
    assert_eq!(body["permissions"].as_array().unwrap().len(), 5);
    let (_, body) = s.api(Method::POST, "/introspect?app=wiki", tok, None).await;
    assert_eq!(body["permissions"], json!([]));

    assert_eq!(s.api(Method::DELETE, &path, tok, None).await.0, 204);
    let (_, body) = s.api(Method::POST, "/introspect", Some(&bob_token), None).await;
    assert_eq!(body["permissions"], json!([]));
}

#[tokio::test]
async fn relay_app_checks_access_with_one_call() {
    let s = start_with_wiki().await;
    let bob = s.user("bob").await;
    let g = s.db.groups().create("editors", "", false, None).await.unwrap().id;
    s.db.groups().grant(g, EDIT, None).await.unwrap();
    s.db.groups().add_user(g, bob, None).await.unwrap();

    let relay = Database::open_relay(&s.base).unwrap();
    let access = relay.resolve_access(&s.token("bob").await).await.unwrap().unwrap();
    assert!(access.can(EDIT));
    assert!(!access.can(VIEW));
    assert_eq!(access.user_id(), Some(bob));
    assert!(relay.resolve_access("garbage").await.unwrap().is_none());

    // 登録系もリレー越しに同じ API で使える。
    let admin = s.token("admin").await;
    let tok = Some(admin.as_str());
    let apps = relay.apps();
    assert_eq!(apps.put("crm", "CRM", tok).await.unwrap().key, "crm");
    let perms = [Permission::new("crm/deal.close", "")];
    apps.set_permissions("crm", &perms, tok).await.unwrap();
    assert_eq!(apps.permissions("crm", tok).await.unwrap(), perms);
    assert_eq!(apps.list_all(tok).await.unwrap().len(), 2);
    assert_eq!(relay.list_permissions(tok).await.unwrap().len(), 5 + 3);
    assert!(apps.delete("crm", tok).await.unwrap());
    assert!(apps.get("crm", tok).await.unwrap().is_none());
    assert!(matches!(apps.set_permissions("crm", &perms, tok).await, Err(Error::NotFound)));
}

#[tokio::test]
async fn groups_write_grants_app_permissions_but_only_admin_defines_them() {
    let s = start_with_wiki().await;
    let lead = s.user("lead").await;
    let leads = s.db.groups().create("leads", "", false, None).await.unwrap().id;
    s.db.groups().grant(leads, PERM_GROUPS_WRITE, None).await.unwrap();
    s.db.groups().add_user(leads, lead, None).await.unwrap();
    let editors = s.db.groups().create("editors", "", false, None).await.unwrap().id;
    let token = s.token("lead").await;
    let tok = Some(token.as_str());

    let grant = |g: i64, p: &str| format!("/groups/{g}/permissions/{p}");
    assert_eq!(s.api(Method::PUT, &grant(editors, EDIT), tok, None).await.0, 204);
    assert_eq!(s.api(Method::GET, "/permissions", tok, None).await.0, 200);
    assert_eq!(s.api(Method::PUT, &grant(editors, "wiki/typo"), tok, None).await.0, 400);
    // 自分が属するシステム権限つきグループには、アプリ権限でも付与できない。
    assert_eq!(s.api(Method::PUT, &grant(leads, EDIT), tok, None).await.0, 403);
    assert_eq!(s.api(Method::PUT, "/apps/evil", tok, Some(json!({}))).await.0, 403);
    assert_eq!(s.api(Method::PUT, "/apps/wiki/permissions", tok, Some(json!([]))).await.0, 403);
    assert_eq!(s.api(Method::DELETE, "/apps/wiki", tok, None).await.0, 403);

    // アプリ権限だけのグループなら、manager がメンバーを増やせる。
    let bob = s.user("bob").await;
    s.user("carol").await;
    s.db.groups().add_user(editors, bob, None).await.unwrap();
    s.db.groups()
        .set_role(editors, bob, user_permission_core::GroupRole::Manager, None)
        .await
        .unwrap();
    let bob_token = s.token("bob").await;
    let add = Some(json!({"username": "carol"}));
    let members = format!("/groups/{editors}/members");
    assert_eq!(s.api(Method::POST, &members, Some(&bob_token), add).await.0, 201);
    assert_eq!(s.api(Method::GET, "/permissions", Some(&bob_token), None).await.0, 403);
    assert_eq!(s.api(Method::DELETE, &grant(editors, EDIT), Some(&bob_token), None).await.0, 403);
}

#[tokio::test]
async fn definitions_are_validated_and_granted_ones_are_kept() {
    let s = start_with_wiki().await;
    let apps = s.db.apps();
    let bad_names = ["page.edit", "crm/x", "wiki/", "wiki/a b", "admin", "users:write"];
    for name in bad_names {
        let err = apps.set_permissions("wiki", &[Permission::new(name, "")], None).await;
        assert!(matches!(err, Err(Error::InvalidArgument(_))), "{name}");
    }
    assert!(matches!(apps.put("a/b", "", None).await, Err(Error::InvalidArgument(_))));

    // 付与中の権限は、一覧から外そうとしても消えない。途中までの変更も残らない。
    let g = s.db.groups().create("editors", "", false, None).await.unwrap().id;
    s.db.groups().grant(g, EDIT, None).await.unwrap();
    let other = [Permission::new("wiki/new", "")];
    let err = apps.set_permissions("wiki", &other, None).await;
    assert!(matches!(err, Err(Error::Conflict(_))));
    assert_eq!(apps.permissions("wiki", None).await.unwrap(), wiki());

    s.db.groups().revoke(g, EDIT, None).await.unwrap();
    apps.set_permissions("wiki", &other, None).await.unwrap();
    assert_eq!(apps.permissions("wiki", None).await.unwrap(), other);
}

#[tokio::test]
async fn service_clients_can_hold_app_permissions() {
    let s = start_with_wiki().await;
    let clients = s.db.service_clients();
    assert!(clients.create("x", &["wiki/typo".into()], None).await.is_err());
    assert!(clients.create("x", &["admin".into()], None).await.is_err());

    let scopes = ["users:read".to_string(), EDIT.to_string()];
    let (client, secret) = clients.create("bot", &scopes, None).await.unwrap();
    let token = s
        .db
        .login_service(&client.client_id, &secret, Duration::from_secs(600))
        .await
        .unwrap()
        .unwrap();
    let (_, body) = s.api(Method::POST, "/introspect", Some(&token), None).await;
    assert_eq!(body["permissions"], json!(["users:read", EDIT]));

    // クライアントが持っている権限も「付与中」として守られる。
    assert!(matches!(
        s.db.apps().set_permissions("wiki", &[], None).await,
        Err(Error::Conflict(_))
    ));

    // アプリを消して同名で作り直しても、以前の権限は復活しない。
    s.db.apps().delete("wiki", None).await.unwrap();
    s.db.apps().put("wiki", "", None).await.unwrap();
    s.db.apps().set_permissions("wiki", &wiki(), None).await.unwrap();
    let (_, body) = s.api(Method::POST, "/introspect", Some(&token), None).await;
    assert_eq!(body["permissions"], json!(["users:read"]));
}
