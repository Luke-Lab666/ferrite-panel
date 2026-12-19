//! 使用隔离的内存数据库和临时数据库验证会话管理。
use crate::{
    auth,
    db::{Db, now_secs},
    tests::{cookie_pair, login, req, req_from, send},
    tests_lan::{Env, env},
};
use axum::http::header;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::time::Duration;
use tower::ServiceExt;

const LIST: &str = "/api/auth/sessions";
const REVOKE: &str = "/api/auth/sessions/revoke";
const PW: &str = "a-brand-new-password";
async fn second(e: &Env, ua: &str, ip: &str) -> String {
    let mut r = req_from("POST", "/api/auth/login", None, Some(json!({"username":"admin","password":PW})), ip);
    r.headers_mut().insert(header::USER_AGENT, ua.parse().unwrap());
    let (code, cookie, _) = send(&e.app, r).await;
    assert_eq!(code, 200);
    cookie_pair(&cookie.unwrap())
}
async fn revoke(e: &Env, cookie: &str, target: Value, pw: &str) -> (u16, Value) {
    let r = req_from("POST", REVOKE, Some(cookie), Some(json!({"password":pw,"target":target})), "127.0.0.1");
    let (s, _, body) = send(&e.app, r).await;
    (s.as_u16(), body)
}
async fn me(e: &Env, ck: &str) -> u16 {
    send(&e.app, req("GET", "/api/auth/me", Some(ck), None)).await.0.as_u16()
}
async fn setup() -> Env {
    env(Duration::from_secs(1)).await
}

#[tokio::test]
async fn list_is_masked_and_never_exposes_credentials() {
    let e = setup().await;
    let ck = second(&e, "Mozilla/5.0 (iPhone; friendly-test-data) CriOS/111 Safari/604", "2001:db8:aa:11::23").await;
    let (code, list) = e.get(LIST).await;
    assert_eq!(code, 200);
    let rows = list["sessions"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows[0]["current"] == true && rows[1]["current"] == false);
    assert_eq!(rows[0]["source"], "10.0.0.*");
    assert_eq!(rows[1]["source"], "2001:db8:aa:…");
    assert_eq!(rows[1]["browser"], "Chrome");
    assert_eq!(rows[1]["system"], "iOS");
    assert_eq!(rows[1]["method"], "password");
    assert_eq!(
        rows[1]["expires_at"].as_i64().unwrap() - rows[1]["created_at"].as_i64().unwrap(),
        auth::SESSION_TTL_SECS
    );
    let text = list.to_string();
    for private in [PW, "friendly-test-data", "token_hash", "2001:db8:aa:11::23", "10.0.0.9"] {
        assert!(!text.contains(private))
    }
    for cookie in [&ck, &e.ck] {
        let token = cookie.split_once('=').unwrap().1;
        assert!(!text.contains(token) && !text.contains(&auth::sha256_hex(token)));
    }
    assert_ne!(rows[1]["id"], rows[0]["id"]);
    assert_eq!(rows[1]["id"].as_str().unwrap().len(), 32);
    assert_eq!(send(&e.app, req("GET", LIST, Some(&ck), None)).await.2["sessions"][0]["id"], rows[1]["id"]);
    assert_eq!(crate::api_sessions::masked(Some("::ffff:192.0.2.155")), "192.0.2.*");
    assert_eq!(crate::api_sessions::masked(Some("bad-ip")), "未知");
}

#[tokio::test]
async fn authentication_transport_and_confirmation_required() {
    let e = setup().await;
    for (method, path) in [("GET", LIST), ("POST", REVOKE)] {
        assert_eq!(send(&e.app, req(method, path, None, None)).await.0, 401);
    }
    let ck = second(&e, "Mozilla/5.0", "192.0.2.99").await;
    assert_eq!(e.post(REVOKE, json!({"target":"others","password":PW})).await.0, 403);
    for value in [json!({"one":"no"}), json!({"one":""}), json!("all"), Value::Null] {
        assert_eq!(revoke(&e, &e.ck, value, PW).await.0, 400);
    }
    assert_eq!(revoke(&e, &e.ck, json!("others"), "wrong").await.0, 403);
    assert_eq!(me(&e, &ck).await, 200);
    let id = e.get(LIST).await.1["sessions"][0]["id"].clone();
    assert_eq!(revoke(&e, &e.ck, json!({"one":id}), PW).await.0, 409);
    assert_eq!(me(&e, &e.ck).await, 200);
    e.state.db.call(|c| c.execute("UPDATE users SET must_change_password=1", [])).await.unwrap();
    assert_eq!(e.get(LIST).await.0, 403);
    assert_eq!(revoke(&e, &e.ck, json!("others"), PW).await.0, 403);
}

#[tokio::test]
async fn single_revoke_closes_both_event_streams_and_preserves_current() {
    let e = setup().await;
    let ck = second(&e, "Mozilla/5.0 (Linux) Firefox/130", "192.0.2.91").await;
    let id = e.get(LIST).await.1["sessions"][1]["id"].clone();
    let stream = |cookie: &str, path: &str| e.app.clone().oneshot(req("GET", path, Some(cookie), None));
    let mut current = stream(&e.ck, "/api/overview/stream").await.unwrap().into_body();
    let mut body = stream(&ck, "/api/overview/stream").await.unwrap().into_body();
    let log_response = stream(&ck, "/api/logs/system/stream?source=kernel").await.unwrap();
    assert_eq!(log_response.status(), 200);
    let mut logs = log_response.into_body();
    crate::tests::next_frame(&mut current).await;
    crate::tests::next_frame(&mut body).await;
    let waiting = tokio::spawn(async move { while logs.frame().await.is_some() {} });
    tokio::task::yield_now().await;
    let (code, result) = revoke(&e, &e.ck, json!({"one":id}), PW).await;
    assert_eq!(code, 200);
    assert_eq!(result["revoked"], 1);
    assert_eq!(me(&e, &ck).await, 401);
    assert_eq!(me(&e, &e.ck).await, 200);
    e.state.metrics.publish(crate::metrics::test_sample(55));
    assert!(tokio::time::timeout(Duration::from_secs(2), body.frame()).await.unwrap().is_none());
    tokio::time::timeout(Duration::from_secs(2), waiting).await.unwrap().unwrap();
    assert!(crate::tests::next_frame(&mut current).await.contains("event: sample"));
    assert_eq!(revoke(&e, &e.ck, json!({"one":id}), PW).await.0, 409);
    let log = e.get("/api/logs/audit").await.1.to_string();
    assert!(log.contains("session_revoked") && !log.contains(id.as_str().unwrap()) && !log.contains(PW));
}

#[tokio::test]
async fn batch_is_scoped_and_expired_sessions_are_hidden() {
    let e = setup().await;
    let a = second(&e, "Safari/603", "192.0.2.2").await;
    let b = second(&e, "Chrome/120", "192.0.2.3").await;
    let expired = second(&e, "Firefox/121", "192.0.2.4").await;
    e.state
        .db
        .call(|c| {
            c.execute("UPDATE sessions SET expires_at=0 WHERE ip='192.0.2.4'", [])?;
            c.execute("INSERT INTO users(id,username,password_hash,created_at) VALUES (2,'test-user','unused',0)", [])?;
            c.execute("INSERT INTO viewer_access VALUES (2,1,'[]','test')", [])?;
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(me(&e, &expired).await, 401);
    assert_eq!(e.get(LIST).await.1["sessions"].as_array().unwrap().len(), 3);
    let token = auth::create_session(
        &e.state.db,
        2,
        "127.0.0.1".into(),
        crate::api_sessions::Method::Password,
        &Default::default(),
    )
    .await
    .unwrap();
    let other = format!("{}={token}", auth::COOKIE_NAME);
    let id = send(&e.app, req_from("GET", LIST, Some(&other), None, "127.0.0.1")).await.2["sessions"][0]["id"].clone();
    assert_eq!(revoke(&e, &e.ck, json!({"one":id}), PW).await.0, 409);
    let (code, r) = revoke(&e, &e.ck, json!("others"), PW).await;
    assert_eq!(code, 200);
    assert_eq!(r["revoked"], 2);
    assert_eq!(me(&e, &a).await, 401);
    assert_eq!(me(&e, &b).await, 401);
    assert_eq!(send(&e.app, req_from("GET", "/api/auth/me", Some(&other), None, "127.0.0.1")).await.0, 200);
    assert_eq!(me(&e, &e.ck).await, 200);
    let count: i64 =
        e.state.db.call(|c| c.query_row("SELECT count(*) FROM session_details", [], |r| r.get(0))).await.unwrap();
    assert_eq!(count, 2);
    assert_eq!(revoke(&e, &e.ck, json!("others"), PW).await.0, 409);
}

#[tokio::test]
async fn upgrade_preserves_old_cookie_expiry_and_management_id() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("old.db");
    let token = auth::new_token();
    let until = now_secs() + 900;
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE users (id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,must_change_password INTEGER NOT NULL,created_at INTEGER NOT NULL);
            CREATE TABLE sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,created_at INTEGER NOT NULL,expires_at INTEGER NOT NULL,ip TEXT);
            INSERT INTO users VALUES(1,'admin','unused',0,1);").unwrap();
        conn.execute("INSERT INTO sessions VALUES(?1,1,1,?2,NULL)", rusqlite::params![auth::sha256_hex(&token), until])
            .unwrap();
    }
    let mut id = None;
    for _ in 0..2 {
        let db = Db::open(&path).unwrap();
        assert!(auth::load_session(&db, &token).await.unwrap().is_some());
        let row: (String, String, String, String, i64) = db
            .call(|c| {
                c.query_row(
            "SELECT public_id,method,browser,system,expires_at FROM sessions JOIN session_details USING(token_hash)",[],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))
            })
            .await
            .unwrap();
        if let Some(old) = id {
            assert_eq!(row.0, old)
        }
        id = Some(row.0);
        assert_eq!((row.1, row.2, row.3, row.4), ("unknown".into(), "未知".into(), "未知".into(), until));
    }
}

#[tokio::test]
async fn concurrent_revocations_keep_one_valid_login() {
    let e = setup().await;
    let ck = cookie_pair(&login(&e.app, PW).await.1.unwrap());
    let (a, b) = tokio::join!(revoke(&e, &ck, json!("others"), PW), revoke(&e, &e.ck, json!("others"), PW));
    assert!(matches!((a.0, b.0), (200, 401) | (401, 200)));
    let left = me(&e, &ck).await;
    let right = me(&e, &e.ck).await;
    assert!(matches!((left, right), (200, 401) | (401, 200)));
}

#[tokio::test]
async fn pagination_pins_current_and_batch_includes_other_pages() {
    let e = setup().await;
    let headers = Default::default();
    for _ in 0..13 {
        auth::create_session(&e.state.db, 1, "127.0.0.1".into(), crate::api_sessions::Method::Password, &headers)
            .await
            .unwrap();
    }
    let first = e.get(LIST).await.1;
    let last = e.get(&format!("{LIST}?page=100")).await.1;
    assert_eq!(first["others"], 13);
    assert_eq!(first["pages"], 2);
    assert_eq!(last["page"], 2);
    assert_eq!(first["sessions"][0], last["sessions"][0]);
    let a = first["sessions"].as_array().unwrap();
    let b = last["sessions"].as_array().unwrap();
    assert_eq!((a.len(), b.len()), (11, 4));
    assert!(b[1..].iter().all(|row| !a.contains(row)));
    assert_eq!(revoke(&e, &e.ck, json!("others"), PW).await.1["revoked"], 13);
    assert_eq!(e.get(LIST).await.1["others"], 0);
}

#[tokio::test]
async fn password_confirmation_is_rate_limited_and_audit_minimal() {
    let e = setup().await;
    let cookie = second(&e, "Firefox/99", "192.0.2.245").await;
    for _ in 0..5 {
        assert_eq!(revoke(&e, &e.ck, json!("others"), "incorrect-session-test").await.0, 403);
    }
    assert_eq!(revoke(&e, &e.ck, json!("others"), PW).await.0, 429);
    assert_eq!(me(&e, &cookie).await, 200);
    let audits = e
        .state
        .db
        .call(|c| {
            c.query_row(
                "SELECT count(*) FROM audit_log WHERE action='password_verify_failed' AND ip='本机' AND detail IS NULL",
                [],
                |r| r.get::<_, i64>(0),
            )
        })
        .await
        .unwrap();
    assert_eq!(audits, 5);
}

#[tokio::test]
async fn idle_sessions_expire_and_activity_extends_them() {
    let e = setup().await;
    let e = &e;
    let headers = axum::http::HeaderMap::new();
    let token = auth::create_session(&e.state.db, 1, "127.0.0.1".into(), crate::api_sessions::Method::Password, &headers)
        .await
        .unwrap();
    let hash = auth::sha256_hex(&token);
    let set = |ago: i64| {
        let hash = hash.clone();
        async move {
            e.state
                .db
                .call(move |c| c.execute("UPDATE sessions SET last_seen=?1 WHERE token_hash=?2", rusqlite::params![now_secs() - ago, hash]))
                .await
                .unwrap();
        }
    };
    let last_seen = || {
        let hash = hash.clone();
        async move {
            e.state
                .db
                .call(move |c| c.query_row("SELECT last_seen FROM sessions WHERE token_hash=?1", [hash], |r| r.get::<_, i64>(0)))
                .await
                .unwrap()
        }
    };
    // 一分钟内的请求不写库；超过一分钟刷新活动时间
    set(30).await;
    assert!(auth::load_session(&e.state.db, &token).await.unwrap().is_some());
    assert!(now_secs() - last_seen().await >= 29);
    set(auth::SESSION_IDLE_SECS - 10).await;
    assert!(auth::load_session(&e.state.db, &token).await.unwrap().is_some());
    assert!(now_secs() - last_seen().await <= 2);
    // 空闲超时：即使离绝对过期还早也不能再用
    set(auth::SESSION_IDLE_SECS + 1).await;
    assert!(auth::load_session(&e.state.db, &token).await.unwrap().is_none());
    assert!(now_secs() - last_seen().await > auth::SESSION_IDLE_SECS, "过期会话不会被请求续上");
}
