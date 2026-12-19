//! 只在内存库、临时目录和模拟 agent 中验证角色、来源及会话生命周期。
use crate::{
    api_access::allowed,
    auth,
    routes::{self, Scheme},
    tests::{cookie_pair, next_frame, req_from, send},
    tests_lan::{Env, env},
};
use axum::{Router, http::StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::time::Duration;
use tower::ServiceExt;

const ADMIN: &str = "a-brand-new-password";
const TEMP: &str = "test-start-one";
const NEW: &str = "test-changed-two";
const ACCOUNTS: &str = "/api/auth/accounts";
const INFO: &str = "/api/overview/info";
const ME: &str = "/api/auth/me";
const LOGIN: &str = "/api/auth/login";
const CHANGE: &str = "/api/auth/change-password";
const HERE: &str = "127.0.0.1";
async fn setup() -> Env {
    env(Duration::from_secs(15)).await
}
fn create(nets: Value) -> Value {
    json!({"kind":"create","initial_password":TEMP,"sources":nets})
}
fn request(name: &str, action: Value) -> Value {
    json!({"username":name,"action":action,"password":ADMIN})
}
async fn call(app: &Router, method: &str, path: &str, cookie: &str, body: Option<Value>, ip: &str) -> (u16, Value) {
    let (code, _, v) = send(app, req_from(method, path, Some(cookie), body, ip)).await;
    (code.as_u16(), v)
}
async fn change(e: &Env, action: Value) -> u16 {
    call(&e.app, "POST", ACCOUNTS, &e.ck, Some(request("observer", action)), HERE).await.0
}
async fn list(e: &Env) -> Value {
    e.get(ACCOUNTS).await.1["accounts"].clone()
}
async fn revision(e: &Env) -> Value {
    list(e).await[0]["revision"].clone()
}
async fn login(app: &Router, pw: &str, ip: &str) -> (StatusCode, Option<String>, Value) {
    send(app, req_from("POST", LOGIN, None, Some(json!({"username":"observer","password":pw})), ip)).await
}
async fn ready(e: &Env) -> String {
    assert_eq!(change(e, create(json!([]))).await, 200);
    let (code, ck, b) = login(&e.app, TEMP, HERE).await;
    assert_eq!(code, 200);
    assert_eq!(b["must_change_password"], true);
    let ck = cookie_pair(&ck.unwrap());
    assert_eq!(call(&e.app, "GET", INFO, &ck, None, HERE).await.0, 403);
    assert_eq!(call(&e.app, "GET", "/api/auth/sessions", &ck, None, HERE).await.0, 403);
    let (code, data) = call(&e.app, "POST", CHANGE, &ck, Some(json!({"new_password":NEW})), HERE).await;
    assert_eq!(code, 200);
    assert!(data["recovery_codes"].is_null());
    ck
}

#[tokio::test]
async fn only_admin_can_manage_and_admin_is_immutable() {
    let e = setup().await;
    assert_eq!(e.get(ME).await.1["role"], "admin");
    assert_eq!(send(&e.app, req_from("GET", ACCOUNTS, None, None, HERE)).await.0, 401);
    assert_eq!(send(&e.app, req_from("POST", ACCOUNTS, None, None, HERE)).await.0, 401);
    let body = request("observer", create(json!([])));
    assert_eq!(e.post(ACCOUNTS, body.clone()).await.0, 403);
    let mut bad = body.clone();
    bad["password"] = json!("wrong");
    assert_eq!(call(&e.app, "POST", ACCOUNTS, &e.ck, Some(bad), HERE).await.0, 403);
    for k in ["admin", "Admin", "a", "too long", "name*", "1foo", "user\n"] {
        assert_eq!(call(&e.app, "POST", ACCOUNTS, &e.ck, Some(request(k, create(json!([])))), HERE).await.0, 400);
    }
    for a in [
        json!({"kind":"delete","revision":"1","confirm_name":"admin"}),
        json!({"kind":"set_enabled","revision":"1","enabled":false}),
        json!({"kind":"reset","revision":"1","initial_password":TEMP}),
    ] {
        assert_eq!(call(&e.app, "POST", ACCOUNTS, &e.ck, Some(request("admin", a)), HERE).await.0, 400);
    }
    let mut invalid = body;
    invalid["role"] = json!("admin");
    assert_eq!(call(&e.app, "POST", ACCOUNTS, &e.ck, Some(invalid), HERE).await.0, 400);
    assert!(list(&e).await.as_array().unwrap().is_empty());
    assert_eq!(e.get(INFO).await.0, 200);
}
#[tokio::test]
async fn viewer_scope_enforced_by_handlers() {
    let e = setup().await;
    let ck = ready(&e).await;
    let (s, me) = call(&e.app, "GET", ME, &ck, None, HERE).await;
    assert_eq!(s, 200);
    assert_eq!(me["role"], "viewer");
    assert_eq!(call(&e.app, "GET", INFO, &ck, None, HERE).await.0, 200);
    let sessions = call(&e.app, "GET", "/api/auth/sessions", &ck, None, HERE).await.1;
    assert_eq!(sessions["others"], 0);
    for path in [
        ACCOUNTS,
        "/api/auth/passkeys",
        "/api/wan/config",
        "/api/firewall/status",
        "/api/firewall/rule-stats",
        "/api/bark/config",
        "/api/bark/history",
        "/api/logs/audit",
        "/api/logs/system/stream?source=kernel",
        "/api/lan/leases",
        "/api/lan/lease-count",
        "/api/traffic/status",
        "/api/tailscale/summary",
        "/api/tailscale/status",
        "/api/policy/status",
        "/api/maintenance/status",
        "/api/maintenance/router",
        "/api/storage/disks",
        "/api/docker/status",
        "/api/nas/status",
        "/api/routing/status",
        "/api/guest/status",
        "/api/backups/list",
        "/api/tls/status",
        "/api/tls/sites",
        "/api/ipv6/status",
        "/api/ddns/status",
        "/api/dns/status",
        "/api/dns/listeners",
    ] {
        assert_eq!(call(&e.app, "GET", path, &ck, None, HERE).await.0, 403, "{path}");
    }
    for path in [
        ACCOUNTS,
        "/api/auth/change-username",
        "/api/auth/recovery/regenerate",
        "/api/auth/passkeys/register/start",
        "/api/lan/save",
        "/api/wan/apply",
        "/api/bark/save",
        "/api/bark/test",
        "/api/tailscale/apply",
        "/api/guest/apply",
        "/api/routing/save",
        "/api/policy/preview",
        "/api/maintenance/reboot",
        "/api/storage/smart",
        "/api/docker/sample",
        "/api/docker/action",
        "/api/docker/save",
        "/api/docker/apply",
        "/api/docker/preview",
        "/api/docker/confirm",
        "/api/docker/rollback-now",
        "/api/nas/save",
        "/api/nas/preview",
        "/api/nas/apply",
        "/api/nas/confirm",
        "/api/nas/rollback-now",
        "/api/backups/create",
        "/api/traffic/clear",
        "/api/tls/confirm",
        "/api/tls/sites",
        "/api/tls/sites/check",
    ] {
        assert_eq!(call(&e.app, "POST", path, &ck, Some(json!({})), HERE).await.0, 403, "{path}");
    }
    assert_eq!(e.get(INFO).await.0, 200);
    assert_eq!(login(&e.app, TEMP, HERE).await.0, 401);
    assert_eq!(login(&e.app, NEW, HERE).await.0, 200);
}
#[test]
fn address_rules_canonicalize_the_client_and_fail_closed() {
    let nets = r#"["192.0.2.0/24","2001:db8:44::/48","10.1.1.1"]"#;
    for ip in ["192.0.2.2", "::ffff:192.0.2.2", "2001:db8:44::3", "10.1.1.1"] {
        assert!(allowed(Some(nets), ip.parse().unwrap()));
    }
    for ip in ["192.0.3.1", "2001:db8:43::3", "10.1.1.2"] {
        assert!(!allowed(Some(nets), ip.parse().unwrap()));
    }
    for f in [None, Some("bad"), Some(r#"["10.0.0.1","bad"]"#), Some(r#"["0.0.0.0/0"]"#)] {
        assert!(!allowed(f, "10.0.0.1".parse().unwrap()));
    }
}
#[tokio::test]
async fn network_restriction_checked_at_login_and_each_request() {
    let e = setup().await;
    for sources in [
        json!(["10.0.0.2/24"]),
        json!(["0.0.0.0/0"]),
        json!(["::/0"]),
        json!(["10.0.0.0/8", "10.42.0.1"]),
        json!(["::ffff:192.0.2.1"]),
        json!(["bad"]),
        json!(["224.0.0.2"]),
        json!(["1", "2", "3", "4", "5", "6", "7", "8", "9"]),
    ] {
        assert_eq!(change(&e, create(sources)).await, 400);
    }
    let nets = json!(["192.0.2.0/24", "2001:db8:44::/48"]);
    assert_eq!(change(&e, create(nets.clone())).await, 200);
    assert_eq!(change(&e, create(nets.clone())).await, 409);
    let https = routes::router(e.state.clone(), Scheme::Https);
    let inside = "192.0.2.8";
    let outside = "198.51.100.4";
    assert_eq!(login(&e.app, TEMP, inside).await.0, 401);
    let denied = login(&https, TEMP, outside).await;
    assert_eq!(denied.0, 401);
    assert!(denied.1.is_none());
    let ck = cookie_pair(&login(&https, TEMP, inside).await.1.unwrap());
    assert_eq!(call(&https, "GET", ME, &ck, None, inside).await.0, 200);
    assert_eq!(call(&https, "GET", ME, &ck, None, "2001:db8:44::2").await.0, 200);
    assert_eq!(call(&https, "GET", ME, &ck, None, outside).await.0, 401);
    assert_eq!(call(&e.app, "GET", ME, &ck, None, inside).await.0, 401);
    assert_eq!(list(&e).await[0]["sources"], nets);
    let log = e.get("/api/logs/audit").await.1.to_string();
    for v in [TEMP, ADMIN, "2001:db8:44::/48", "192.0.2.0/24"] {
        assert!(!log.contains(v))
    }
    assert!(log.contains("viewer_created"));
}
#[tokio::test]
async fn trusted_proxy_uses_verified_client_not_proxy() {
    use crate::tests_proxy::{request as proxied, setup};
    let e = setup().await;
    let body = request("observer", create(json!(["192.0.2.42"])));
    assert_eq!(send(&e.app, proxied("POST", ACCOUNTS, Some(&e.ck), Some(body))).await.0, 200);
    let data = json!({"username":"observer","password":TEMP});
    let mut denied = proxied("POST", LOGIN, None, Some(data.clone()));
    denied.headers_mut().insert("x-real-ip", "127.0.0.1".parse().unwrap());
    assert_eq!(send(&e.app, denied).await.0, 401);
    let (code, cookie, _) = send(&e.app, proxied("POST", LOGIN, None, Some(data))).await;
    assert_eq!(code, 200);
    let mut req = proxied("GET", ME, Some(&cookie_pair(&cookie.unwrap())), None);
    req.headers_mut().insert("x-real-ip", "192.0.2.43".parse().unwrap());
    assert_eq!(send(&e.app, req).await.0, 401);
}
#[tokio::test]
async fn lifecycle_stale_actions_and_stream_revocation() {
    let e = setup().await;
    let ck = ready(&e).await;
    let mut body = e
        .app
        .clone()
        .oneshot(req_from("GET", "/api/overview/stream", Some(&ck), None, HERE))
        .await
        .unwrap()
        .into_body();
    assert!(next_frame(&mut body).await.contains("history"));
    let revision1 = revision(&e).await;
    let disable = json!({"kind":"set_enabled","revision":revision1,"enabled":false});
    assert_eq!(change(&e, disable.clone()).await, 200);
    assert!(tokio::time::timeout(Duration::from_secs(2), body.frame()).await.unwrap().is_none());
    assert_eq!(login(&e.app, NEW, HERE).await.0, 401);
    assert_eq!(change(&e, disable.clone()).await, 409);
    assert_eq!(change(&e, json!({"kind":"set_enabled","enabled":true,"revision":revision(&e).await})).await, 200);
    assert_eq!(call(&e.app, "GET", ME, &ck, None, HERE).await.0, 401);
    let fresh = cookie_pair(&login(&e.app, NEW, HERE).await.1.unwrap());
    assert_eq!(change(&e, json!({"kind":"sources","sources":["127.0.0.1"],"revision":revision(&e).await})).await, 200);
    assert_eq!(call(&e.app, "GET", ME, &fresh, None, HERE).await.0, 401);
    let before_reset = cookie_pair(&login(&e.app, NEW, HERE).await.1.unwrap());
    assert_eq!(change(&e, json!({"kind":"reset","initial_password":TEMP,"revision":revision(&e).await})).await, 200);
    assert_eq!(call(&e.app, "GET", ME, &before_reset, None, HERE).await.0, 401);
    assert_eq!(login(&e.app, NEW, HERE).await.0, 401);
    let (code, _, reset) = login(&e.app, TEMP, HERE).await;
    assert_eq!(code, 200);
    assert_eq!(reset["must_change_password"], true);
    let rev = revision(&e).await;
    assert_eq!(change(&e, json!({"kind":"delete","confirm_name":"other","revision":rev})).await, 400);
    assert_eq!(change(&e, json!({"kind":"delete","confirm_name":"observer","revision":rev})).await, 200);
    assert_eq!(login(&e.app, TEMP, HERE).await.0, 401);
    assert_eq!(change(&e, create(json!([]))).await, 200);
    assert_eq!(change(&e, disable).await, 409);
    assert_eq!(e.get(INFO).await.0, 200);
    let violations: i64 = e
        .state
        .db
        .call(|c| c.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r.get(0)))
        .await
        .unwrap();
    assert_eq!(violations, 0);
}

#[tokio::test]
async fn stale_password_verification_cannot_create_session_after_reset() {
    let e = setup().await;
    let _ = ready(&e).await;
    let (id, old): (i64, String) = e
        .state
        .db
        .call(|c| {
            c.query_row("SELECT id,password_hash FROM users WHERE username='observer'", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
        })
        .await
        .unwrap();
    assert_eq!(change(&e, json!({"kind":"reset","initial_password":TEMP,"revision":revision(&e).await})).await, 200);
    assert!(
        auth::issue_session(
            &e.state.db,
            id,
            HERE.into(),
            crate::api_sessions::Method::Password,
            &Default::default(),
            Some(("observer".into(), old))
        )
        .await
        .is_err()
    );
    assert_eq!(list(&e).await[0]["sessions"], 0);
}

/// 只读账号登录成功只退回自己的名额，不能清零同一来源猜管理员密码的失败记录。
#[tokio::test]
async fn viewer_success_does_not_reset_admin_guess_counter() {
    let e = setup().await;
    ready(&e).await;
    let guess = || req_from("POST", LOGIN, None, Some(json!({"username":"admin","password":"wrong-guess"})), HERE);
    for round in 0..2 {
        for _ in 0..2 {
            let (code, _, b) = send(&e.app, guess()).await;
            assert_eq!(code, StatusCode::UNAUTHORIZED, "第 {round} 轮：{b}");
        }
        assert_eq!(login(&e.app, NEW, HERE).await.0, StatusCode::OK, "只读账号自己的登录不受影响");
    }
    // 第 5 次失败触发锁定：穿插的只读账号登录没有清零前 4 次
    assert_eq!(send(&e.app, guess()).await.0, StatusCode::UNAUTHORIZED);
    let (code, _, b) = send(&e.app, guess()).await;
    assert_eq!(code, StatusCode::TOO_MANY_REQUESTS, "{b}");
}

/// 同一来源的并发登录在校验结果出来前就占满名额，突发请求无法越过锁定。
#[tokio::test]
async fn concurrent_logins_cannot_bypass_lockout() {
    let e = setup().await;
    let tasks: Vec<_> = (0..24)
        .map(|_| {
            let app = e.app.clone();
            tokio::spawn(async move {
                let body = json!({"username":"admin","password":"wrong-guess"});
                send(&app, req_from("POST", LOGIN, None, Some(body), "10.9.8.7")).await.0
            })
        })
        .collect();
    let mut checked = 0;
    for t in tasks {
        match t.await.unwrap() {
            StatusCode::UNAUTHORIZED => checked += 1,
            StatusCode::TOO_MANY_REQUESTS => {}
            other => panic!("意外状态 {other}"),
        }
    }
    assert!(checked <= 5, "同一来源最多 5 次真实校验，实际 {checked} 次");
}
