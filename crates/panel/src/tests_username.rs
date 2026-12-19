//! 管理员改名只在临时库、回环和模拟代理上验证，所有登录均使用测试凭据。
use crate::{
    auth,
    db::Db,
    tests::{ADMIN_PW, INITIAL_PW, cookie_pair, login, next_frame, req_from, send},
    tests_lan::{Env, env},
};
use axum::http::StatusCode;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::time::Duration;
use tower::ServiceExt;

const RENAME: &str = "/api/auth/change-username";
const ME: &str = "/api/auth/me";
const HERE: &str = "127.0.0.1";
const ACCOUNTS: &str = "/api/auth/accounts";
fn payload(name: &str) -> Value {
    json!({"current_password":ADMIN_PW,"new_username":name})
}
async fn rename(e: &Env, ck: &str, name: &str) -> StatusCode {
    send(&e.app, req_from("POST", RENAME, Some(ck), Some(payload(name)), HERE)).await.0
}
async fn sign_in(e: &Env, name: &str, pw: &str) -> (StatusCode, Option<String>, Value) {
    send(&e.app, req_from("POST", "/api/auth/login", None, Some(json!({"username":name,"password":pw})), HERE)).await
}
async fn create(e: &Env, ck: &str, name: &str) -> StatusCode {
    let v = json!({"username":name,"password":ADMIN_PW,"action":{"kind":"create","sources":[],"initial_password":"observer-password"}});
    send(&e.app, req_from("POST", ACCOUNTS, Some(ck), Some(v), HERE)).await.0
}

#[tokio::test]
async fn rejects_insecure_invalid_wrong_password_and_taken_names_without_revocation() {
    let e = env(Duration::from_secs(10)).await;
    assert_eq!(send(&e.app, req_from("POST", RENAME, None, Some(payload("owner")), HERE)).await.0, 401);
    assert_eq!(e.post(RENAME, payload("owner")).await.0, 403);
    for n in
        ["", "admin", "aa", "Alpha", "owner/invalid", "_foo", "1user", "a\nname", "用户名", " test", &"a".repeat(33)]
    {
        assert_eq!(rename(&e, &e.ck, n).await, 400);
    }
    let wrong = json!({"current_password":"incorrect","new_username":"owner"});
    assert_eq!(send(&e.app, req_from("POST", RENAME, Some(&e.ck), Some(wrong), HERE)).await.0, 403);
    let extras = json!({"current_password":ADMIN_PW,"new_username":"owner","user_id":1});
    assert_eq!(send(&e.app, req_from("POST", RENAME, Some(&e.ck), Some(extras), HERE)).await.0, 400);
    assert_eq!(create(&e, &e.ck, "observer").await, 200);
    assert_eq!(rename(&e, &e.ck, "observer").await, 409);
    assert_eq!(e.get(ME).await.1["username"], "admin");
    let v = cookie_pair(&sign_in(&e, "observer", "observer-password").await.1.unwrap());
    assert_eq!(rename(&e, &v, "viewer2").await, 403);
    assert_eq!(rename(&e, &e.ck, "desk_3-user").await, 200);
    assert_eq!(send(&e.app, req_from("GET", ME, Some(&v), None, HERE)).await.2["role"], "viewer");
    let ck = cookie_pair(&sign_in(&e, "desk_3-user", ADMIN_PW).await.1.unwrap());
    for name in ["admin", "desk_3-user"] {
        assert_eq!(create(&e, &ck, name).await, 400)
    }
    assert_eq!(create(&e, &ck, "second").await, 200);
    assert_eq!(
        send(&e.app, req_from("GET", ACCOUNTS, Some(&ck), None, HERE)).await.2["accounts"].as_array().unwrap().len(),
        2
    );
    assert_eq!(rename(&e, &ck, "admin").await, 200);
    assert_eq!(login(&e.app, ADMIN_PW).await.0, 200);
}

#[tokio::test]
async fn old_name_and_concurrent_password_check_cannot_reenter_after_rename() {
    let e = env(Duration::from_secs(10)).await;
    let second = cookie_pair(&login(&e.app, ADMIN_PW).await.1.unwrap());
    let hash: String = e
        .state
        .db
        .call(|c| c.query_row("SELECT password_hash FROM users WHERE is_admin=1", [], |r| r.get(0)))
        .await
        .unwrap();
    let mut stream = e
        .app
        .clone()
        .oneshot(req_from("GET", "/api/overview/stream", Some(&second), None, HERE))
        .await
        .unwrap()
        .into_body();
    next_frame(&mut stream).await;
    let (a, b) = tokio::join!(rename(&e, &e.ck, "owner_one"), rename(&e, &second, "owner_two"));
    assert!(matches!((a.as_u16(), b.as_u16()), (200, 401) | (401, 200)));
    assert!(tokio::time::timeout(Duration::from_secs(2), stream.frame()).await.unwrap().is_none());
    for ck in [&second, &e.ck] {
        assert_eq!(send(&e.app, req_from("GET", ME, Some(ck), None, HERE)).await.0, 401)
    }
    assert_eq!(login(&e.app, ADMIN_PW).await.0, 401);
    assert!(
        auth::issue_session(
            &e.state.db,
            1,
            HERE.into(),
            crate::api_sessions::Method::Password,
            &Default::default(),
            Some(("admin".into(), hash))
        )
        .await
        .is_err()
    );
    let name = if a == 200 { "owner_one" } else { "owner_two" };
    let session = cookie_pair(&sign_in(&e, name, ADMIN_PW).await.1.unwrap());
    let me = send(&e.app, req_from("GET", ME, Some(&session), None, HERE)).await.2;
    assert_eq!(me["role"], "admin");
    assert_eq!(me["username"], name);
    let rows:i64=e.state.db.call(|c|c.query_row("SELECT COUNT(*) FROM audit_log WHERE action='username_changed' AND category='auth' AND detail IS NULL AND actor IS NULL",[],|r|r.get(0))).await.unwrap();
    assert_eq!(rows, 1);
}

#[tokio::test]
async fn recovery_codes_and_local_reset_follow_the_renamed_account() {
    let e = env(Duration::from_secs(10)).await;
    let code =
        e.post("/api/auth/recovery/regenerate", json!({"password":ADMIN_PW})).await.1["recovery_codes"][0].clone();
    assert!(code.is_string());
    assert_eq!(rename(&e, &e.ck, "operator").await, 200);
    let recover = |name: &str| {
        req_from("POST", "/api/auth/recovery/login", None, Some(json!({"username":name,"recovery_code":code})), HERE)
    };
    assert_eq!(send(&e.app, recover("admin")).await.0, 401);
    let (s, c, b) = send(&e.app, recover("operator")).await;
    assert_eq!(s, 200);
    assert_eq!(b["must_change_password"], true);
    assert_eq!(rename(&e, &cookie_pair(&c.unwrap()), "next").await, 403);
    assert_eq!(send(&e.app, recover("operator")).await.0, 401);
    let (name, secret) = auth::reset_admin_password(&e.state.db, None).await.unwrap().unwrap();
    assert_eq!(name, "operator");
    assert_eq!(sign_in(&e, "operator", secret.as_str()).await.0, 200);
    assert_eq!(sign_in(&e, "admin", secret.as_str()).await.0, 401);
}

#[tokio::test]
async fn old_database_becomes_one_stable_admin_after_repeated_starts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.db");
    let pw = dir.path().join("initial-password");
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "CREATE TABLE users(id INTEGER PRIMARY KEY,username TEXT NOT NULL UNIQUE,password_hash TEXT NOT NULL,
             must_change_password INTEGER NOT NULL,created_at INTEGER NOT NULL);
             INSERT INTO users VALUES(7,'admin','unchanged',0,11),(2,'reader','unused',0,12);",
        )
        .unwrap();
    }
    for n in ["admin", "owner"] {
        let db = Db::open(&path).unwrap();
        assert!(!auth::ensure_admin(&db, &pw).await.unwrap());
        assert!(!pw.exists());
        db.call(move |c| {
            let admin: (i64, String, String) =
                c.query_row("SELECT id,username,password_hash FROM users WHERE is_admin=1", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?;
            assert_eq!(admin, (7, n.into(), "unchanged".into()));
            assert!(c.execute("UPDATE users SET is_admin=1 WHERE id=2", []).is_err());
            c.execute("UPDATE users SET username='owner' WHERE id=7", [])?;
            let legacy = "INSERT INTO users(username,password_hash,must_change_password,created_at)
                          VALUES('admin','unused',0,0)";
            assert!(c.execute(legacy, []).is_err());
            Ok(())
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn missing_admin_marker_never_promotes_an_existing_viewer() {
    let db = Db::open_memory().unwrap();
    db.call(|c| {
        c.execute("INSERT INTO users(username,password_hash,created_at) VALUES('observer','unused',0)", [])?;
        c.execute("INSERT INTO viewer_access VALUES(1,1,'[]','test')", [])?;
        Ok(())
    })
    .await
    .unwrap();
    let d = tempfile::tempdir().unwrap();
    let output = d.path().join("initial-password");
    assert!(auth::ensure_admin(&db, &output).await.is_err());
    assert!(!output.exists());
}

#[tokio::test]
async fn fresh_admin_must_change_initial_password_before_rename() {
    let (app, _) = crate::tests::app().await;
    let ck = cookie_pair(&login(&app, INITIAL_PW).await.1.unwrap());
    assert_eq!(send(&app, req_from("POST", RENAME, Some(&ck), Some(payload("owner")), HERE)).await.0, 403);
}

#[tokio::test]
async fn proxy_rename_clears_secure_cookie_and_keeps_password() {
    use crate::tests_proxy::{request, setup};
    let e = setup().await;
    let (status, cookie, _) = send(&e.app, request("POST", RENAME, Some(&e.ck), Some(payload("new_admin")))).await;
    assert_eq!(status, 200);
    let c = cookie.unwrap();
    assert!(c.starts_with("__Host-ferrite_session=") && c.contains("Max-Age=0") && c.contains("Secure"));
    assert_eq!(send(&e.app, request("GET", ME, Some(&e.ck), None)).await.0, 401);
    let (status, _, b) = send(
        &e.app,
        request("POST", "/api/auth/login", None, Some(json!({"username":"new_admin","password":ADMIN_PW}))),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(b["username"], "new_admin");
}
