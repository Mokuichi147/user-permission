//! WebUI の権限管理画面と、閲覧者の権限に応じた操作ボタンの出し分けのテスト。

mod common;

use common::TestServer;
use user_permission_core::{GroupRole, Permission, PERM_GROUPS_READ, PERM_USERS_WRITE};

const EDIT: &str = "wiki/page.edit";

async fn group(s: &TestServer, name: &str) -> i64 {
    s.db.groups().create(name, "", false, None).await.unwrap().id
}

#[tokio::test]
async fn admin_manages_apps_and_grants_from_the_ui() {
    let s = TestServer::start().await;
    let admin = s.token("admin").await;
    let tok = Some(admin.as_str());
    let g = group(&s, "editors").await;

    let app = [("key", "wiki"), ("description", "Wiki <b>")];
    assert_eq!(s.form("/apps", tok, &app).await.0, 303);
    // 登録済みのキーで作成しても、既存のアプリは上書きされない。
    let (_, page) = s.form("/apps", tok, &[("key", "wiki"), ("description", "other")]).await;
    assert!(page.contains("既に使われています"));
    assert!(page.contains("Wiki &lt;b&gt;"), "説明はエスケープして表示する");
    let (_, page) = s.form("/apps", tok, &[("key", "a/b")]).await;
    assert!(page.contains("使えない文字"));

    let perm = [("name", "page.edit"), ("description", "編集")];
    assert_eq!(s.form("/apps/wiki/permissions", tok, &perm).await.0, 303);
    assert!(s.page("/apps/wiki", tok).await.1.contains(EDIT));

    // アプリ権限は行だけ、システム権限は見出しも変わるのでページごと更新する。
    let path = format!("/groups/{g}/permissions");
    let (status, row) = s.form(&path, tok, &[("permission", EDIT), ("grant", "true")]).await;
    assert_eq!(status, 200);
    assert!(row.contains("付与済み") && row.contains("剥奪"));
    let users_write = [("permission", PERM_USERS_WRITE), ("grant", "true")];
    assert_eq!(s.form(&path, tok, &users_write).await, (200, String::new()));
    let granted = s.db.groups().permissions(g, None).await.unwrap();
    assert_eq!(granted, [PERM_USERS_WRITE, EDIT]);

    // 付与中の権限は消せず、剥奪すれば消せる。
    let delete = format!("/apps/wiki/permissions/{EDIT}");
    assert_eq!(s.page_delete(&delete, tok).await.0, 409);
    assert_eq!(s.form(&path, tok, &[("permission", EDIT), ("grant", "false")]).await.0, 200);
    assert_eq!(s.page_delete(&delete, tok).await.0, 200);
    assert_eq!(s.page_delete("/apps/wiki", tok).await.0, 200);
    assert_eq!(s.page("/apps/wiki", tok).await.0, 404);
    assert_eq!(s.form("/apps/wiki", tok, &[("description", "x")]).await.0, 404);

    // 最後の管理者を失う剥奪は理由つきで拒否する。
    let admins = s.db.groups().list_all(None).await.unwrap();
    let admins = admins.iter().find(|g| g.is_admin).unwrap().id;
    let revoke = [("permission", "admin"), ("grant", "false")];
    let (status, body) = s.form(&format!("/groups/{admins}/permissions"), tok, &revoke).await;
    assert_eq!(status, 409);
    assert!(body.contains("管理者"));
}

#[tokio::test]
async fn group_edit_keeps_admin_permission() {
    // 編集フォームに管理者のチェック欄はないので、保存しても権限は変わらない。
    let s = TestServer::start().await;
    let admin = s.token("admin").await;
    let g = s.db.groups().create("ops", "", true, None).await.unwrap().id;
    let form = [("name", "ops2"), ("description", "")];
    assert_eq!(s.form(&format!("/groups/{g}"), Some(&admin), &form).await.0, 200);
    let after = s.db.groups().get_by_id(g, None).await.unwrap().unwrap();
    assert_eq!((after.name.as_str(), after.is_admin), ("ops2", true));
}

#[tokio::test]
async fn manager_sees_only_member_controls() {
    let s = TestServer::start().await;
    s.db.apps().put("wiki", "", None).await.unwrap();
    let perms = [Permission::new(EDIT, ""), Permission::new("wiki/page.view", "")];
    s.db.apps().set_permissions("wiki", &perms, None).await.unwrap();
    let g = group(&s, "editors").await;
    s.db.groups().grant(g, EDIT, None).await.unwrap();
    let bob = s.user("bob").await;
    let carol = s.user("carol").await;
    s.user("dave").await;
    s.db.groups().add_user(g, bob, None).await.unwrap();
    s.db.groups().add_user(g, carol, None).await.unwrap();
    s.db.groups().set_role(g, bob, GroupRole::Manager, None).await.unwrap();
    let bob_token = s.token("bob").await;
    let tok = Some(bob_token.as_str());

    let (_, page) = s.page(&format!("/groups/{g}"), tok).await;
    assert!(page.contains(r#"name="username""#), "ユーザー名で追加する");
    assert!(!page.contains("dave"), "他のユーザーの一覧は見せない");
    assert!(page.contains(EDIT) && !page.contains("wiki/page.view"));
    assert!(!page.contains("剥奪") && !page.contains("マネージャーにする"));
    assert!(!page.contains("/ui/apps"));

    let members = format!("/groups/{g}/members");
    assert_eq!(s.form(&members, tok, &[("username", "nobody")]).await.0, 404);
    assert_eq!(s.form(&members, tok, &[("username", "dave")]).await.0, 201);
    let role = format!("{members}/{carol}/role");
    assert_eq!(s.form(&role, tok, &[("role", "manager")]).await.0, 403);
    let grant = [("permission", "wiki/page.view"), ("grant", "true")];
    assert_eq!(s.form(&format!("/groups/{g}/permissions"), tok, &grant).await.0, 403);
    assert_eq!(s.page("/apps", tok).await.0, 403);
    assert_eq!(s.form("/apps", tok, &[("key", "evil")]).await.0, 403);

    // 一般メンバーには操作ボタンを出さない。
    let carol_token = s.token("carol").await;
    let (_, page) = s.page(&format!("/groups/{g}"), Some(&carol_token)).await;
    assert!(!page.contains("メンバー追加") && !page.contains("hx-delete"));
}

#[tokio::test]
async fn user_list_hides_controls_the_viewer_cannot_use() {
    let s = TestServer::start().await;
    let admin_id = s.db.users().get_by_username("admin", None).await.unwrap().unwrap().id;
    let helper = s.user("helper").await;
    let bob = s.user("bob").await;
    let g = group(&s, "helpdesk").await;
    s.db.groups().grant(g, PERM_USERS_WRITE, None).await.unwrap();
    s.db.groups().add_user(g, helper, None).await.unwrap();
    let token = s.token("helper").await;

    let (_, page) = s.page("/users", Some(&token)).await;
    assert!(page.contains("新規ユーザー作成"));
    assert!(page.contains(&format!(r#"href="/ui/users/{bob}""#)));
    assert!(!page.contains(&format!(r#"href="/ui/users/{admin_id}""#)));
    assert!(!page.contains("昇格"));

    // 閲覧だけのユーザーには、グループの作成・削除を出さない。
    let viewers = group(&s, "viewers").await;
    s.db.groups().grant(viewers, PERM_GROUPS_READ, None).await.unwrap();
    s.db.groups().add_user(viewers, bob, None).await.unwrap();
    let (_, page) = s.page("/groups", Some(&s.token("bob").await)).await;
    assert!(page.contains("helpdesk"));
    assert!(!page.contains("hx-delete") && !page.contains("hx-post"));
}
