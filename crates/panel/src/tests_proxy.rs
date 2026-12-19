//! 用独立面板数据、内存库和临时密钥验证单跳代理，不依赖主机环境变量或真实网络。
use std::{fs, net::SocketAddr, os::unix::fs::PermissionsExt};

use axum::{
    Router,
    extract::{ConnectInfo, Request},
    http::StatusCode,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

use crate::{
    config::Config,
    proxy::TrustedProxy,
    state::AppState,
    tests::{INITIAL_PW, app_with, cookie_pair, req_from, send},
};

const PEER: &str = "127.0.0.1";
const CLIENT: &str = "192.0.2.42";
const HOST: &str = "router.example.test:8443";
pub(super) const ORIGIN: &str = "https://router.example.test:8443";
const KEY: &str = "x-ferrite-proxy-token";

fn fixture() -> (TempDir, Config) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("proxy.key");
    fs::write(&path, format!("{}\n", "a".repeat(64))).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let listen = "127.0.0.1:8080".parse().unwrap();
    let proxy = TrustedProxy::configure(listen, Some(PEER), Some(ORIGIN), path.to_str()).unwrap();
    let cfg = Config {
        listen,
        proxy,
        data_dir: dir.path().join("panel"),
        cookie_secure: false,
        agent_socket: dir.path().join("agent.sock"),
        ddns: Default::default(),
    };
    (dir, cfg)
}

pub(super) struct Env {
    _dir: TempDir,
    pub app: Router,
    pub(super) state: AppState,
    pub ck: String,
    recovery: String,
}

pub(super) fn request(method: &str, path: &str, cookie: Option<&str>, body: Option<Value>) -> Request {
    let mut r = req_from(method, path, cookie, body, PEER);
    let h = r.headers_mut();
    for (k, v) in [("host", HOST), ("origin", ORIGIN), ("x-forwarded-proto", "https"), ("x-real-ip", CLIENT)] {
        h.insert(k, v.parse().unwrap());
    }
    h.insert(KEY, "a".repeat(64).parse().unwrap());
    r
}

fn login_request(ip: &str, pw: &str) -> Request {
    let mut r = request("POST", "/api/auth/login", None, Some(json!({"username":"admin","password":pw})));
    r.headers_mut().insert("x-real-ip", ip.parse().unwrap());
    r
}

pub(super) async fn setup() -> Env {
    let (dir, cfg) = fixture();
    let (app, state) = app_with(cfg).await;
    let (s, cookie, _) = send(&app, login_request(CLIENT, INITIAL_PW)).await;
    assert_eq!(s, 200);
    let c = cookie.unwrap();
    assert!(c.contains("; Secure") && c.contains("SameSite=Strict") && c.contains("HttpOnly"));
    let r = request(
        "POST",
        "/api/auth/change-password",
        Some(&cookie_pair(&c)),
        Some(json!({"new_password":"a-brand-new-password"})),
    );
    let (s, _, b) = send(&app, r).await;
    assert_eq!(s, 200);
    Env { _dir: dir, app, state, ck: cookie_pair(&c), recovery: b["recovery_codes"][0].as_str().unwrap().into() }
}

#[test]
fn settings_require_private_file_loopback_and_exact_https_origin() {
    let (dir, cfg) = fixture();
    let p = dir.path().join("proxy.key");
    let configure = |listen: &str, peer: &str, url: &str| {
        TrustedProxy::configure(listen.parse().unwrap(), Some(peer), Some(url), p.to_str())
    };
    assert!(TrustedProxy::configure(cfg.listen, None, None, None).unwrap().is_none());
    assert!(TrustedProxy::configure(cfg.listen, Some(PEER), None, None).is_err());
    assert!(TrustedProxy::configure(cfg.listen, Some(PEER), Some(ORIGIN), None).is_err());
    for bad in [
        "http://router.example.test",
        "https://localhost",
        "https://127.0.0.1",
        "https://[::1]",
        "https://*.test",
        "https://user@router.test",
        "https://router.test/p",
        "https://router.test?x",
        "https://router.test#fragment",
        "https://router.test:0",
    ] {
        assert!(configure("127.0.0.1:8080", PEER, bad).is_err(), "{bad}");
    }
    assert!(configure("0.0.0.0:8080", PEER, ORIGIN).is_err());
    assert!(configure("[::]:8080", "::1", ORIGIN).is_err());
    assert!(configure("127.0.0.1:8080", CLIENT, ORIGIN).is_err());
    assert!(configure("[::1]:8080", "::1", "https://router.test").is_ok());
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(configure("127.0.0.1:8080", PEER, ORIGIN).is_err());
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&p, "short").unwrap();
    assert!(configure("127.0.0.1:8080", PEER, ORIGIN).is_err());
}

#[tokio::test]
async fn rejects_untrusted_peers_ambiguous_headers_and_wrong_origins() {
    let (_dir, cfg) = fixture();
    let (app, _) = app_with(cfg).await;
    let good = || request("GET", "/api/health", None, None);
    assert_eq!(send(&app, good()).await.0, 200);
    for ip in ["127.0.0.2", CLIENT, "::1"] {
        let mut r = good();
        r.extensions_mut().insert(ConnectInfo(SocketAddr::new(ip.parse().unwrap(), 1234)));
        assert_eq!(send(&app, r).await.0, 403);
    }
    let mut r = good();
    r.extensions_mut().remove::<ConnectInfo<SocketAddr>>();
    assert_eq!(send(&app, r).await.0, 403);
    for name in ["host", KEY, "x-real-ip", "x-forwarded-proto", "origin"] {
        let mut r = good();
        let value = r.headers_mut().remove(name).unwrap();
        if name != "origin" {
            assert_eq!(send(&app, r).await.0, 403, "缺少 {name}");
        }
        let mut duplicate = good();
        duplicate.headers_mut().append(name, value);
        assert_eq!(send(&app, duplicate).await.0, 403, "重复 {name}");
    }
    for (name, value) in [
        ("host", "router.example.test"),
        ("host", "other.example.test:8443"),
        ("origin", "http://router.example.test:8443"),
        ("origin", "https://other.example.test"),
        ("origin", "null"),
        ("x-forwarded-proto", "http"),
        ("x-forwarded-proto", "https,http"),
        ("x-real-ip", "192.0.2.2, 192.0.2.3"),
        ("x-real-ip", "unknown"),
        ("x-real-ip", "::"),
        ("x-real-ip", "224.0.0.1"),
        ("x-real-ip", "192.0.2.1:443"),
        ("x-forwarded-for", CLIENT),
        ("forwarded", "for=192.0.2.42"),
        ("x-forwarded-host", HOST),
        ("x-forwarded-port", "8443"),
        (KEY, &"b".repeat(64)),
    ] {
        let mut r = login_request(CLIENT, INITIAL_PW);
        r.headers_mut().insert(name, value.parse().unwrap());
        let (s, c, body) = send(&app, r).await;
        assert_eq!(s, 403, "{name}");
        assert!(c.is_none() && !body.to_string().contains(&"a".repeat(64)));
    }
}

#[tokio::test]
async fn only_local_health_bypasses_proxy_and_disabled_mode_ignores_headers() {
    let (_dir, mut cfg) = fixture();
    let (app, _) = app_with(cfg.clone()).await;
    for (ip, path, expected) in
        [(PEER, "/api/health", 200), (CLIENT, "/api/health", 403), (PEER, "/api/auth/me", 403), (PEER, "/", 403)]
    {
        let mut r = req_from("GET", path, None, None, ip);
        r.headers_mut().insert("host", "localhost".parse().unwrap());
        assert_eq!(send(&app, r).await.0, expected);
    }
    cfg.proxy = None;
    let (normal, st) = app_with(cfg).await;
    // 关闭代理后按直连校验 Host：代理域名不再被接受，改用 IP 访问时其余代理头一律忽略
    assert_eq!(send(&normal, login_request(CLIENT, INITIAL_PW)).await.0, 421);
    let mut r = login_request(CLIENT, INITIAL_PW);
    r.headers_mut().insert("host", "127.0.0.1:8443".parse().unwrap());
    r.headers_mut().insert("origin", "https://127.0.0.1:8443".parse().unwrap());
    let (status, cookie, _) = send(&normal, r).await;
    assert_eq!(status, 200);
    assert!(!cookie.unwrap().contains("; Secure"));
    let ip: String = st.db.call(|c| c.query_row("SELECT ip FROM sessions", [], |r| r.get(0))).await.unwrap();
    assert_eq!(ip, PEER);
}

#[tokio::test]
async fn proxy_uses_client_for_audit_and_remote_guard_and_preserves_stream() {
    let e = setup().await;
    let ip: String = e
        .state
        .db
        .call(|c| c.query_row("SELECT ip FROM audit_log WHERE action='login_ok'", [], |r| r.get(0)))
        .await
        .unwrap();
    assert_eq!(ip, CLIENT);
    let (code, _, list) = send(&e.app, request("GET", "/api/auth/sessions", Some(&e.ck), None)).await;
    assert_eq!(code, 200);
    assert_eq!(list["can_revoke"], true);
    assert_eq!(list["sessions"][0]["source"], crate::api_sessions::masked(Some(CLIENT)));
    assert!(!list.to_string().contains(CLIENT));
    for ip in ["100.70.1.2", "::ffff:100.70.1.2", "fd7a:115c:a1e0::1"] {
        for (action, body) in [
            ("preview", json!({"action":"stop"})),
            ("apply", json!({"preview_id":"test","acknowledge_risk":true})),
            ("account", json!({"action":"logout","acknowledge_risk":true})),
        ] {
            let mut r = request("POST", &format!("/api/tailscale/{action}"), Some(&e.ck), Some(body));
            r.headers_mut().insert("x-real-ip", ip.parse().unwrap());
            let (s, _, b) = send(&e.app, r).await;
            assert_eq!(s, 403);
            assert!(b["message"].as_str().unwrap().contains("Tailscale"));
        }
    }
    let r = request("GET", "/api/overview/stream", Some(&e.ck), None);
    let res = e.app.oneshot(r).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["content-type"], "text/event-stream");
    let mut body = res.into_body().into_data_stream();
    use futures_util::StreamExt;
    let first = tokio::time::timeout(std::time::Duration::from_secs(2), body.next()).await.unwrap().unwrap().unwrap();
    assert!(std::str::from_utf8(&first).unwrap().contains("event: history"));
}

#[tokio::test]
async fn proxy_does_not_mix_client_rate_limits() {
    let (_dir, cfg) = fixture();
    let (app, _) = app_with(cfg).await;
    for _ in 0..5 {
        assert_eq!(send(&app, login_request(CLIENT, "invalid")).await.0, 401);
    }
    assert_eq!(send(&app, login_request("::ffff:192.0.2.42", INITIAL_PW)).await.0, 429);
    assert_eq!(send(&app, login_request("192.0.2.43", INITIAL_PW)).await.0, 200);
}

#[tokio::test]
async fn proxy_status_is_read_only_and_recovery_cookie_is_secure() {
    let e = setup().await;
    let (_, _, b) = send(&e.app, request("GET", "/api/tls/status", Some(&e.ck), None)).await;
    assert_eq!(b["via_https"], true);
    assert_eq!(b["proxy_origin"], ORIGIN);
    assert!(b["pending"].is_null() && b["ca_domain"].is_null());
    for path in ["save", "apply", "confirm", "rollback-now"] {
        assert_eq!(
            send(&e.app, request("POST", &format!("/api/tls/{path}"), Some(&e.ck), Some(json!({})))).await.0,
            409
        );
    }
    for path in ["/ca", "/ca.crt"] {
        assert_eq!(send(&e.app, request("GET", path, None, None)).await.0, 404);
    }
    assert!(!e.state.cfg.data_dir.join("config/tls.toml").exists());
    let (_, cookie, _) = send(&e.app, request("POST", "/api/auth/logout", Some(&e.ck), None)).await;
    assert!(cookie.unwrap().contains("; Secure"));
    let body = json!({"username":"admin","recovery_code":e.recovery});
    let (s, cookie, b) = send(&e.app, request("POST", "/api/auth/recovery/login", None, Some(body))).await;
    assert_eq!(s, 200);
    assert!(cookie.unwrap().contains("; Secure"));
    assert_eq!(b["must_change_password"], true);
}
