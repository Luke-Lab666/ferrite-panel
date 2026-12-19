//! 登录流程的端到端测试：用内存数据库 + 真实路由，逐个请求验证。

use std::net::SocketAddr;

use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{Request, Response, StatusCode, header},
};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::{auth, config::Config, db::Db, routes, state::AppState};

pub(crate) const INITIAL_PW: &str = "initial-password-123";

/// 造一个应用：已有 admin（密码 INITIAL_PW，需要改密码）。
pub(crate) async fn app() -> (Router, AppState) {
    app_with(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: "unused".into(),
        proxy: None,
        cookie_secure: true,
        agent_socket: "/nonexistent/ferrite-agent.sock".into(),
        ddns: Default::default(),
    })
    .await
}

pub(crate) async fn app_with(cfg: Config) -> (Router, AppState) {
    let db = Db::open_memory().unwrap();
    let state = AppState::new(db.clone(), cfg).await.unwrap();
    // 直接写入已知密码的 admin，避免依赖随机初始密码
    let hash = crate::password::hash(INITIAL_PW.to_string()).await.unwrap();
    db.call(move |c| {
        c.execute(
            "INSERT INTO users (username, password_hash, must_change_password, created_at, is_admin) VALUES ('admin', ?1, 1, 0, 1)",
            [hash],
        )
    })
    .await
    .unwrap();
    (routes::build(state.clone()), state)
}

pub(crate) fn req(method: &str, uri: &str, cookie: Option<&str>, body: Option<Value>) -> Request<Body> {
    req_from(method, uri, cookie, body, "10.0.0.9")
}

/// 测试登录后改成的管理员密码
pub(crate) const ADMIN_PW: &str = "a-brand-new-password";

/// 这些应用接口只接受本机或 HTTPS 来源，并复核当前密码（见 `api_network_change::guard_apply`）。
pub(crate) fn is_guarded_apply(uri: &str) -> bool {
    matches!(
        uri,
        "/api/wan/apply" | "/api/lan/apply" | "/api/dns/apply" | "/api/firewall/apply" | "/api/ipv6/apply" | "/api/logs/journald/apply"
    )
}

/// POST 请求；受保护的应用接口改从本机发出，并在没写密码时补上管理员密码。
pub(crate) fn post_req(uri: &str, cookie: Option<&str>, mut body: Value) -> Request<Body> {
    if !is_guarded_apply(uri) {
        return req("POST", uri, cookie, Some(body));
    }
    if let Some(o) = body.as_object_mut() {
        o.entry("password").or_insert(json!(ADMIN_PW));
    }
    req_from("POST", uri, cookie, Some(body), "127.0.0.1")
}

/// 指定来源 IP 的请求（测试按 IP 限速用）。
pub(crate) fn req_from(method: &str, uri: &str, cookie: Option<&str>, body: Option<Value>, ip: &str) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(uri).header(header::HOST, "192.0.2.10");
    if let Some(c) = cookie {
        // 浏览器在 HTTPS 上带的是 `__Host-` 会话 cookie；测试两种名字都带上，HTTP/HTTPS 路由各取所需
        let c = match c.strip_prefix("ferrite_session=") {
            Some(v) => format!("{c}; __Host-ferrite_session={v}"),
            None => c.to_string(),
        };
        b = b.header(header::COOKIE, c);
    }
    let body = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let mut r = b.body(body).unwrap();
    r.extensions_mut().insert(ConnectInfo(SocketAddr::new(ip.parse().unwrap(), 5555)));
    r
}

pub(crate) async fn send(app: &Router, r: Request<Body>) -> (StatusCode, Option<String>, Value) {
    let resp: Response<Body> = app.clone().oneshot(r).await.unwrap();
    let status = resp.status();
    let cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .map(|v| v.to_str().unwrap().to_string());
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, cookie, json)
}

/// 从 Set-Cookie 里取出 "name=value" 部分，用于后续请求。
pub(crate) fn cookie_pair(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap().to_string()
}

pub(crate) async fn login(app: &Router, pw: &str) -> (StatusCode, Option<String>, Value) {
    send(app, req("POST", "/api/auth/login", None, Some(json!({"username":"admin","password":pw})))).await
}

#[tokio::test]
async fn health_is_public() {
    let (app, _) = app().await;
    let (status, _, body) = send(&app, req("GET", "/api/health", None, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
}

#[tokio::test]
async fn wrong_password_and_unknown_user_look_identical() {
    let (app, _) = app().await;
    let (s1, c1, b1) = login(&app, "wrong-password").await;
    let (s2, c2, b2) = send(
        &app,
        req("POST", "/api/auth/login", None, Some(json!({"username":"nobody","password":"whatever-123"}))),
    )
    .await;
    assert_eq!((s1, s2), (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED));
    assert!(c1.is_none() && c2.is_none(), "失败时不能下发 cookie");
    assert_eq!(b1, b2, "不能泄露用户名是否存在");
}

#[tokio::test]
async fn login_sets_hardened_cookie_and_me_works() {
    let (app, _) = app().await;
    let (status, cookie, body) = login(&app, INITIAL_PW).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["must_change_password"], true);
    let set_cookie = cookie.expect("应该下发会话 cookie");
    for flag in ["HttpOnly", "SameSite=Strict", "Secure", "Path=/"] {
        assert!(set_cookie.contains(flag), "cookie 缺少 {flag}: {set_cookie}");
    }

    let (status, _, me) = send(&app, req("GET", "/api/auth/me", Some(&cookie_pair(&set_cookie)), None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["username"], "admin");

    // 没有 cookie 就是未登录
    let (status, _, _) = send(&app, req("GET", "/api/auth/me", None, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn must_change_password_blocks_business_endpoints_until_changed() {
    let (app, _) = app().await;
    let (_, cookie, _) = login(&app, INITIAL_PW).await;
    let ck = cookie_pair(&cookie.unwrap());

    // 改密码前：业务接口（这里用“重新生成恢复码”代表）返回 403
    let (status, _, body) =
        send(&app, req("POST", "/api/auth/recovery/regenerate", Some(&ck), Some(json!({"password": INITIAL_PW})))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "password_change_required");

    // 密码太短被拒
    let (status, _, _) = send(
        &app,
        req("POST", "/api/auth/change-password", Some(&ck), Some(json!({"current_password": INITIAL_PW, "new_password": "short"}))),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 正常修改：返回首批恢复码
    let (status, _, body) = send(
        &app,
        req("POST", "/api/auth/change-password", Some(&ck), Some(json!({"new_password": "a-brand-new-password"}))),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["recovery_codes"].as_array().unwrap().len(), auth::RECOVERY_CODE_COUNT);

    // 改完后：旧密码失效、新密码可登录、业务接口放行
    assert_eq!(login(&app, INITIAL_PW).await.0, StatusCode::UNAUTHORIZED);
    let (status, cookie, body) = login(&app, "a-brand-new-password").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["must_change_password"], false);
    let ck2 = cookie_pair(&cookie.unwrap());
    let (status, _, body) = send(
        &app,
        req("POST", "/api/auth/recovery/regenerate", Some(&ck2), Some(json!({"password": "a-brand-new-password"}))),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["recovery_codes"].as_array().unwrap().len(), auth::RECOVERY_CODE_COUNT);

    // 常规改密码（已非强制状态）：旧密码填错被拒，不带旧密码也被拒
    let (status, _, body) = send(
        &app,
        req("POST", "/api/auth/change-password", Some(&ck2), Some(json!({"current_password": "nope-nope-nope", "new_password": "another-new-password"}))),
    )
    .await;
    assert_eq!((status, body["error"].as_str()), (StatusCode::FORBIDDEN, Some("wrong_password")));
    let (status, _, _) = send(
        &app,
        req("POST", "/api/auth/change-password", Some(&ck2), Some(json!({"new_password": "another-new-password"}))),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn forced_change_rejects_reusing_current_password() {
    let (app, _) = app().await;
    let (_, cookie, _) = login(&app, INITIAL_PW).await;
    let ck = cookie_pair(&cookie.unwrap());
    let (status, _, _) = send(
        &app,
        req("POST", "/api/auth/change-password", Some(&ck), Some(json!({"new_password": INITIAL_PW}))),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn changing_password_logs_out_other_sessions() {
    let (app, _) = app().await;
    let (_, c1, _) = login(&app, INITIAL_PW).await;
    let (_, c2, _) = login(&app, INITIAL_PW).await;
    let (ck1, ck2) = (cookie_pair(&c1.unwrap()), cookie_pair(&c2.unwrap()));
    let (status, _, _) = send(
        &app,
        req("POST", "/api/auth/change-password", Some(&ck1), Some(json!({"current_password": INITIAL_PW, "new_password": "a-brand-new-password"}))),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(send(&app, req("GET", "/api/auth/me", Some(&ck1), None)).await.0, StatusCode::OK);
    assert_eq!(send(&app, req("GET", "/api/auth/me", Some(&ck2), None)).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn logout_invalidates_session() {
    let (app, _) = app().await;
    let (_, cookie, _) = login(&app, INITIAL_PW).await;
    let ck = cookie_pair(&cookie.unwrap());
    let (status, clear, _) = send(&app, req("POST", "/api/auth/logout", Some(&ck), None)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(clear.unwrap().contains("Max-Age=0"));
    assert_eq!(send(&app, req("GET", "/api/auth/me", Some(&ck), None)).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn repeated_failures_are_rate_limited_even_with_correct_password() {
    let (app, _) = app().await;
    for _ in 0..5 {
        assert_eq!(login(&app, "wrong-password").await.0, StatusCode::UNAUTHORIZED);
    }
    // 第 6 次起被锁定；此时哪怕密码正确也要等
    let (status, cookie, body) = login(&app, INITIAL_PW).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "too_many_requests");
    assert!(cookie.is_none());
}

#[tokio::test]
async fn recovery_code_logs_in_once_and_forces_password_change() {
    let (app, _) = app().await;
    // 先改密码，拿到恢复码
    let (_, cookie, _) = login(&app, INITIAL_PW).await;
    let ck = cookie_pair(&cookie.unwrap());
    let (_, _, body) = send(
        &app,
        req("POST", "/api/auth/change-password", Some(&ck), Some(json!({"current_password": INITIAL_PW, "new_password": "a-brand-new-password"}))),
    )
    .await;
    let code = body["recovery_codes"][0].as_str().unwrap().to_string();

    // 用恢复码登录（故意用小写、去掉横线，验证容错）
    let sloppy = code.to_lowercase().replace('-', "");
    let (status, cookie, body) = send(
        &app,
        req("POST", "/api/auth/recovery/login", None, Some(json!({"username":"admin","recovery_code": sloppy}))),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["must_change_password"], true, "恢复码登录后必须改密码");
    assert_eq!(send(&app, req("GET", "/api/auth/me", Some(&ck), None)).await.0, StatusCode::UNAUTHORIZED);
    let ck = cookie_pair(&cookie.unwrap());
    let (_, _, me) = send(&app, req("GET", "/api/auth/me", Some(&ck), None)).await;
    assert_eq!(me["recovery_codes_remaining"], auth::RECOVERY_CODE_COUNT as i64 - 1);

    // 忘了密码才用恢复码，所以此时改密码不需要旧密码
    let (status, _, _) = send(
        &app,
        req("POST", "/api/auth/change-password", Some(&ck), Some(json!({"new_password": "reset-after-recovery-1"}))),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(login(&app, "reset-after-recovery-1").await.0, StatusCode::OK);

    let (status, _, sessions) = send(&app, req("GET", "/api/auth/sessions", Some(&ck), None)).await;
    assert_eq!(status, 200);
    assert_eq!(sessions["sessions"][0]["method"], "recovery");

    // 同一个恢复码不能再用第二次
    let (status, _, _) = send(
        &app,
        req("POST", "/api/auth/recovery/login", None, Some(json!({"username":"admin","recovery_code": code}))),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn cross_origin_post_is_rejected() {
    let (app, _) = app().await;
    let mut r = req("POST", "/api/auth/login", None, Some(json!({"username":"admin","password":INITIAL_PW})));
    r.headers_mut().insert(header::ORIGIN, "https://evil.example".parse().unwrap());
    let (status, cookie, _) = send(&app, r).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(cookie.is_none());

    // 同源的 Origin 放行
    let mut r = req("POST", "/api/auth/login", None, Some(json!({"username":"admin","password":INITIAL_PW})));
    r.headers_mut().insert(header::ORIGIN, "https://192.0.2.10".parse().unwrap());
    assert_eq!(send(&app, r).await.0, StatusCode::OK);
}

#[tokio::test]
async fn responses_carry_security_headers() {
    let (app, _) = app().await;
    let resp = app.clone().oneshot(req("GET", "/api/health", None, None)).await.unwrap();
    let h = resp.headers();
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
    assert!(h.contains_key(header::CONTENT_SECURITY_POLICY));
}

#[tokio::test]
async fn first_run_creates_admin_once_and_reset_works() {
    let db = Db::open_memory().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("initial-password");
    assert!(auth::ensure_admin(&db, &path).await.unwrap());
    let pw = std::fs::read_to_string(&path).unwrap();
    assert_eq!(pw.trim().len(), 16);
    assert!(!auth::ensure_admin(&db, &path).await.unwrap(), "已有用户时不能再创建");

    let (name, new_pw) = auth::reset_admin_password(&db, None).await.unwrap().unwrap();
    assert_eq!(name, "admin");
    assert_ne!(pw.trim(), new_pw.as_str());
}

// ───────────── 概览接口 ─────────────

/// 登录、完成强制改密码，返回可访问业务接口的 cookie。
pub(crate) async fn authed_cookie(app: &Router) -> String {
    let (_, cookie, _) = login(app, INITIAL_PW).await;
    let ck = cookie_pair(&cookie.unwrap());
    let (status, _, _) = send(
        app,
        req("POST", "/api/auth/change-password", Some(&ck), Some(json!({"new_password": "a-brand-new-password"}))),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    ck
}

#[tokio::test]
async fn overview_endpoints_require_login_and_finished_password_change() {
    let (app, _) = app().await;
    for uri in ["/api/overview/info", "/api/overview/stream"] {
        assert_eq!(send(&app, req("GET", uri, None, None)).await.0, StatusCode::UNAUTHORIZED, "{uri} 未登录");
    }
    // 登录了但还没改初始密码：同样不放行
    let (_, cookie, _) = login(&app, INITIAL_PW).await;
    let ck = cookie_pair(&cookie.unwrap());
    for uri in ["/api/overview/info", "/api/overview/stream"] {
        assert_eq!(send(&app, req("GET", uri, Some(&ck), None)).await.0, StatusCode::FORBIDDEN, "{uri} 未改密码");
    }
}

#[tokio::test]
async fn overview_info_returns_host_details() {
    let (app, _) = app().await;
    let ck = authed_cookie(&app).await;
    let (status, _, body) = send(&app, req("GET", "/api/overview/info", Some(&ck), None)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["cpu_cores"].as_u64().unwrap() >= 1);
    assert!(body["mem_total"].as_u64().unwrap() > 0);
    assert_eq!(body["version"], ferrite_core::VERSION);
}

/// 读下一帧 SSE 文本，最多等 `wait`。
pub(crate) async fn next_frame_wait(body: &mut Body, wait: std::time::Duration) -> String {
    use http_body_util::BodyExt;
    let frame = tokio::time::timeout(wait, body.frame()).await.expect("应收到数据").expect("流不应结束").unwrap();
    String::from_utf8(frame.into_data().unwrap().to_vec()).unwrap()
}

/// 读下一帧 SSE 文本（最多等 2 秒）。
pub(crate) async fn next_frame(body: &mut Body) -> String {
    use http_body_util::BodyExt;
    let frame = tokio::time::timeout(std::time::Duration::from_secs(2), body.frame())
        .await
        .expect("2 秒内应收到数据")
        .expect("流不应结束")
        .unwrap();
    String::from_utf8(frame.into_data().unwrap().to_vec()).unwrap()
}

#[tokio::test]
async fn sse_stream_sends_history_then_live_samples() {
    let (app, state) = app().await;
    let ck = authed_cookie(&app).await;
    state.metrics.publish(crate::metrics::test_sample(1));
    state.metrics.publish(crate::metrics::test_sample(2));

    let resp = app.clone().oneshot(req("GET", "/api/overview/stream", Some(&ck), None)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[header::CONTENT_TYPE], "text/event-stream");
    let mut body = resp.into_body();

    let first = next_frame(&mut body).await;
    assert!(first.contains("event: history"), "第一帧应是历史: {first}");
    assert!(first.contains("\"ts\":1") && first.contains("\"ts\":2"), "历史应包含已有的两个点");

    state.metrics.publish(crate::metrics::test_sample(3));
    let live = next_frame(&mut body).await;
    assert!(live.contains("event: sample") && live.contains("\"ts\":3"), "随后应收到实时点: {live}");
}

#[tokio::test]
async fn sse_stream_closes_when_server_shuts_down() {
    use http_body_util::BodyExt;
    let (app, state) = app().await;
    let ck = authed_cookie(&app).await;
    let resp = app.clone().oneshot(req("GET", "/api/overview/stream", Some(&ck), None)).await.unwrap();
    let mut body = resp.into_body();
    let _history = next_frame(&mut body).await;

    state.shutdown.send_replace(true);
    // 关闭信号发出后，流应当结束（frame() 返回 None），而不是一直挂着
    let end = tokio::time::timeout(std::time::Duration::from_secs(2), body.frame()).await.expect("应在 2 秒内结束");
    assert!(end.is_none());
}

// ═════════════ 第二轮审查：登录锁定与审计脱敏 ═════════════

fn login_from(ip: &str, username: &str, pw: &str) -> Request<Body> {
    req_from("POST", "/api/auth/login", None, Some(json!({"username": username, "password": pw})), ip)
}

/// 改完初始密码，拿到一组恢复码。
async fn setup_with_recovery_codes(app: &Router) -> Vec<String> {
    let (_, cookie, _) = login(app, INITIAL_PW).await;
    let ck = cookie_pair(&cookie.unwrap());
    let (_, _, body) =
        send(app, req("POST", "/api/auth/change-password", Some(&ck), Some(json!({"new_password": "a-brand-new-password"})))).await;
    body["recovery_codes"].as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect()
}

/// 锁定只按来源 IP 计：局域网里有人乱试 admin 的密码，只会锁住他自己的 IP，
/// 不会把真正的管理员（别的 IP）锁在外面；恢复码登录不受锁定影响。
#[tokio::test]
async fn lockout_is_per_source_ip_and_recovery_codes_still_work() {
    let (app, _) = app().await;
    let codes = setup_with_recovery_codes(&app).await;
    let attacker = "10.0.0.66";

    for _ in 0..5 {
        assert_eq!(send(&app, login_from(attacker, "admin", "wrong-password")).await.0, StatusCode::UNAUTHORIZED);
    }
    // 同一 IP：被锁，哪怕密码正确
    let (s, _, b) = send(&app, login_from(attacker, "admin", "a-brand-new-password")).await;
    assert_eq!((s, b["error"].as_str()), (StatusCode::TOO_MANY_REQUESTS, Some("too_many_requests")));

    // 换一个 IP：不受影响
    let (s, _, b) = send(&app, login_from("10.0.0.20", "admin", "a-brand-new-password")).await;
    assert_eq!(s, StatusCode::OK, "管理员从别的 IP 登录不应被锁: {b}");

    // 锁定期内，同一个被锁的 IP 用恢复码仍能登录
    let body = json!({"username": "admin", "recovery_code": codes[0]});
    let (s, _, b) = send(&app, req_from("POST", "/api/auth/recovery/login", None, Some(body), attacker)).await;
    assert_eq!(s, StatusCode::OK, "恢复码登录不应受锁定影响: {b}");
}

/// 已登录用户核对当前密码（改密码、重新生成恢复码）输错，也按 IP 计数。
#[tokio::test]
async fn password_reverification_failures_count_per_ip() {
    let (app, _) = app().await;
    let ck = authed_cookie(&app).await;
    for _ in 0..5 {
        let body = json!({"current_password": "wrong-password", "new_password": "another-new-password-1"});
        send(&app, req_from("POST", "/api/auth/change-password", Some(&ck), Some(body), "10.0.0.77")).await;
    }
    let (s, _, _) = send(&app, login_from("10.0.0.77", "admin", "a-brand-new-password")).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "同一 IP 应被锁");
    let (s, _, _) = send(&app, login_from("10.0.0.78", "admin", "a-brand-new-password")).await;
    assert_eq!(s, StatusCode::OK, "别的 IP 不受影响");
}

async fn audit_actors(st: &AppState, action: &'static str) -> Vec<String> {
    st.db
        .call(move |c| {
            let mut q = c.prepare("SELECT COALESCE(actor, '') FROM audit_log WHERE action = ?1")?;
            
            q.query_map([action], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()
        })
        .await
        .unwrap()
}

/// 用户常把密码误填进用户名框。失败登录的审计日志只能留用户名的前 2 位和长度。
#[tokio::test]
async fn failed_login_audit_masks_the_username() {
    let (app, st) = app().await;
    let typed = "Hunter2-MySecretPassw0rd";
    send(&app, login_from("10.0.0.30", typed, "whatever")).await;
    send(&app, req_from("POST", "/api/auth/recovery/login", None, Some(json!({"username": typed, "recovery_code": "AAAA-BBBB-CCCC"})), "10.0.0.31")).await;

    for action in ["login_failed", "recovery_login_failed"] {
        let actors = audit_actors(&st, action).await;
        assert_eq!(actors.len(), 1, "{action}");
        let a = &actors[0];
        assert!(!a.contains("MySecret") && !a.contains("nter2"), "{action} 审计里出现了原文: {a}");
        assert!(a.starts_with("Hu") && a.contains("24"), "{action} 应保留前 2 位和长度: {a}");
    }
}

/// 恢复码有独立限速：乱试恢复码会被锁，但不影响同一来源的密码登录，反之亦然。
#[tokio::test]
async fn recovery_code_attempts_are_rate_limited_separately() {
    let (app, _) = app().await;
    let codes = setup_with_recovery_codes(&app).await;
    let ip = "10.0.0.91";
    let bad = json!({"username": "admin", "recovery_code": "aaaa-bbbb-cccc"});
    for _ in 0..5 {
        let (s, _, _) = send(&app, req_from("POST", "/api/auth/recovery/login", None, Some(bad.clone()), ip)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let good = json!({"username": "admin", "recovery_code": codes[0]});
    let (s, _, _) = send(&app, req_from("POST", "/api/auth/recovery/login", None, Some(good), ip)).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "恢复码锁定期内连正确的也要等");
    let (s, _, b) = send(&app, login_from(ip, "admin", "a-brand-new-password")).await;
    assert_eq!(s, StatusCode::OK, "恢复码锁定不影响密码登录: {b}");
}

/// 直连模式防 DNS rebinding：陌生域名作为 Host 一律拒绝，IP、localhost 和 HTTPS 设置里的域名可用。
#[tokio::test]
async fn direct_mode_rejects_unknown_host_names() {
    let (app, _) = app().await;
    for (host, expected) in [
        ("attacker.example:8080", StatusCode::MISDIRECTED_REQUEST),
        ("192.168.50.1:8080", StatusCode::OK),
        ("[fd00::1]:8080", StatusCode::OK),
        ("localhost:8080", StatusCode::OK),
    ] {
        let mut r = req("POST", "/api/auth/login", None, Some(json!({"username":"admin","password":"wrong-guess"})));
        r.headers_mut().insert(header::HOST, host.parse().unwrap());
        r.headers_mut().insert(header::ORIGIN, format!("http://{host}").parse().unwrap());
        let (s, _, b) = send(&app, r).await;
        let s = if s == StatusCode::UNAUTHORIZED { StatusCode::OK } else { s };
        assert_eq!(s, expected, "{host}: {b}");
    }
    let mut r = req("GET", "/", None, None);
    r.headers_mut().insert(header::HOST, "attacker.example".parse().unwrap());
    assert_eq!(send(&app, r).await.0, StatusCode::MISDIRECTED_REQUEST, "静态页面同样拒绝");
}
