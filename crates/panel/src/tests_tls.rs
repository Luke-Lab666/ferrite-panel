//! HTTPS 的端到端测试：真的开 HTTPS 监听，用只信任本地 CA 的客户端去连。

use std::{net::SocketAddr, os::unix::fs::PermissionsExt, time::Duration};

use axum::{Router, http::StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::{
    config::Config,
    routes::{self, Scheme},
    state::AppState,
    tests::{INITIAL_PW, app_with, authed_cookie, login, req, send},
    tls_run,
};

const NEW_PW: &str = "a-brand-new-password";

pub(crate) struct T {
    pub(crate) app: Router,
    pub(crate) state: AppState,
    pub(crate) ck: String,
    pub(crate) dir: TempDir,
    pub(crate) port: u16,
}

fn provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// 同一进程里的测试并行跑，端口不能重复：从一个随机起点往上递增，跳过被占用的
fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let _ = NEXT.compare_exchange(0, 20000 + (std::process::id() % 20000) as u16, Ordering::SeqCst, Ordering::SeqCst);
    loop {
        let p = NEXT.fetch_add(1, Ordering::SeqCst);
        if std::net::TcpListener::bind(("127.0.0.1", p)).is_ok() {
            return p;
        }
    }
}

fn cfg_for(dir: &TempDir) -> Config {
    Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: dir.path().to_path_buf(),
        proxy: None,
        cookie_secure: false,
        agent_socket: "/nonexistent/ferrite-agent.sock".into(),
        ddns: Default::default(),
    }
}

pub(crate) async fn setup() -> T {
    provider();
    let dir = TempDir::new().unwrap();
    let (app, state) = app_with(cfg_for(&dir)).await;
    let ck = authed_cookie(&app).await;
    T { app, state, ck, dir, port: free_port() }
}

impl T {
    pub(crate) async fn post(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        let (s, _, b) = send(&self.app, req("POST", uri, Some(&self.ck), Some(body))).await;
        (s, b)
    }
    pub(crate) async fn save_local(&self) {
        let (s, b) = self.post("/api/tls/save", json!({"mode": "local_ca", "domain": "ferrite.lan", "port": self.port})).await;
        assert_eq!(s, StatusCode::OK, "{b}");
    }
    pub(crate) fn ca(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("tls/ca-ferrite.lan.pem")).unwrap()
    }
    /// 只信任本地 CA、把 ferrite.lan 解析到本机的客户端
    pub(crate) fn client(&self, trust: bool) -> reqwest::Client {
        let mut b = reqwest::Client::builder()
            .resolve("ferrite.lan", SocketAddr::from(([127, 0, 0, 1], self.port)))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(5));
        let certs = if trust { vec![reqwest::Certificate::from_pem(self.ca().as_bytes()).unwrap()] } else { vec![] };
        b = b.tls_certs_only(certs);
        b.build().unwrap()
    }
    pub(crate) fn url(&self, path: &str) -> String {
        format!("https://ferrite.lan:{}{path}", self.port)
    }
    /// 通过 HTTPS 登录，返回 (cookie 对, 完整 Set-Cookie)
    pub(crate) async fn https_login(&self, c: &reqwest::Client) -> (String, String) {
        let r = c.post(self.url("/api/auth/login")).header("content-type", "application/json").body(json!({"username": "admin", "password": NEW_PW}).to_string()).send().await.unwrap();
        assert_eq!(r.status(), 200);
        let sc = r.headers().get("set-cookie").unwrap().to_str().unwrap().to_string();
        (sc.split(';').next().unwrap().to_string(), sc)
    }
    /// 开好本地 CA 的 HTTPS 并确认，返回信任 CA 的客户端和 HTTPS 上的会话 cookie
    pub(crate) async fn https_ready(&self) -> (reqwest::Client, String) {
        self.save_local().await;
        assert_eq!(self.post("/api/tls/apply", json!({})).await.0, StatusCode::OK);
        let c = self.client(true);
        let (ck, _) = self.https_login(&c).await;
        assert_eq!(c.post(self.url("/api/tls/confirm")).header("cookie", &ck).send().await.unwrap().status(), 200);
        (c, ck)
    }
    pub(crate) async fn audit_actions(&self) -> Vec<String> {
        self.state
            .db
            .call(|c| {
                let mut s = c.prepare("SELECT action FROM audit_log ORDER BY id")?;
                let v = s.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
                Ok(v)
            })
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn local_ca_apply_confirm_redirect() {
    let t = setup().await;
    t.save_local().await;
    // 保存时就生成了 CA，私钥 0600，HTTP 上可以下载
    let key = t.dir.path().join("tls/ca-ferrite.lan.key");
    assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    let (s, _, _) = send(&t.app, req("GET", "/ca.crt", None, None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(send(&t.app, req("GET", "/ca", None, None)).await.0, StatusCode::OK);

    let (s, b) = t.post("/api/tls/apply", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["pending"], true);
    assert_eq!(b["origin"], format!("https://ferrite.lan:{}", t.port));
    let leaf_key = t.dir.path().join("tls/local-ferrite.lan.key");
    assert_eq!(std::fs::metadata(&leaf_key).unwrap().permissions().mode() & 0o777, 0o600);

    // 信任 CA 能连上；不信任连不上
    let c = t.client(true);
    let r = c.get(t.url("/api/health")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    // 待确认期间不下发 HSTS，回滚后浏览器还能退回 http
    assert!(r.headers().get("strict-transport-security").is_none());
    let csp = r.headers()["content-security-policy"].to_str().unwrap().to_string();
    for d in ["object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'"] {
        assert!(csp.contains(d), "{csp}");
    }
    assert!(t.client(false).get(t.url("/api/health")).send().await.is_err());

    // 待确认期间 HTTP 照常可用；从 HTTP 不能确认
    let (s, _) = t.post("/api/tls/confirm", json!({})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // HTTPS 登录下发的 cookie 带 Secure（HTTP 这边配置的是不带）
    let (ck, sc) = t.https_login(&c).await;
    assert!(sc.contains("Secure") && sc.contains("HttpOnly") && sc.contains("SameSite=Strict"), "{sc}");

    // Host 对不上（用 IP 访问）不能确认
    let r = c
        .post(format!("https://ferrite.lan:{}/api/tls/confirm", t.port))
        .header("cookie", &ck)
        .header("host", format!("127.0.0.1:{}", t.port))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    let r = c.post(t.url("/api/tls/confirm")).header("cookie", &ck).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let r = c.get(t.url("/api/health")).send().await.unwrap();
    assert_eq!(r.headers()["strict-transport-security"], "max-age=604800");
    // HTTP 监听从不下发 HSTS
    let resp = tower::ServiceExt::oneshot(t.app.clone(), req("GET", "/api/health", None, None)).await.unwrap();
    assert!(resp.headers().get("strict-transport-security").is_none());

    // 确认后：HTTP 只做跳转，CA 下载和健康检查例外
    let (s, _, _) = send(&t.app, req("GET", "/api/overview/info?x=1", Some(&t.ck), None)).await;
    assert_eq!(s, StatusCode::PERMANENT_REDIRECT);
    let resp = tower::ServiceExt::oneshot(t.app.clone(), req("GET", "/api/overview/info?x=1", None, None)).await.unwrap();
    assert_eq!(resp.headers()["location"], format!("https://ferrite.lan:{}/api/overview/info?x=1", t.port));
    assert_eq!(send(&t.app, req("GET", "/ca.crt", None, None)).await.0, StatusCode::OK);
    assert_eq!(send(&t.app, req("GET", "/api/health", None, None)).await.0, StatusCode::OK);

    // 状态
    let r: Value = serde_json::from_str(&c.get(t.url("/api/tls/status")).header("cookie", &ck).send().await.unwrap().text().await.unwrap()).unwrap();
    assert_eq!(r["via_https"], true);
    assert_eq!(r["applied"]["mode"], "local_ca");
    assert!(r["pending"].is_null());
    assert_eq!(r["running"]["cert"]["names"], json!(["ferrite.lan"]));

    let a = t.audit_actions().await;
    for x in ["tls_saved", "tls_applied_pending", "tls_confirmed"] {
        assert!(a.iter().any(|v| v == x), "缺审计 {x}: {a:?}");
    }

    // 重启面板：按已确认的设置直接开 HTTPS，HTTP 继续跳转
    t.state.tls.stop().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (app2, st2) = app_with(cfg_for(&t.dir)).await;
    st2.tls.startup(&st2).await;
    assert_eq!(c.get(t.url("/api/health")).send().await.unwrap().status(), 200);
    assert_eq!(send(&app2, req("GET", "/", None, None)).await.0, StatusCode::PERMANENT_REDIRECT);
    st2.tls.stop().await;
}

#[tokio::test]
async fn pending_write_failure_keeps_confirmed_listener() {
    let t = setup().await;
    let (client, ck) = t.https_ready().await;
    let next = free_port();
    let mut cfg = tls_run::load_saved(&t.state.cfg).await.unwrap().unwrap();
    cfg.port = next;
    tls_run::save(&t.state.cfg, &cfg).await.unwrap();
    // 用同名目录模拟待确认记录不能原子替换，即使测试以 root 运行也会失败。
    let blocked = t.dir.path().join("config/tls.pending.json");
    std::fs::create_dir(&blocked).unwrap();
    let result = client.post(t.url("/api/tls/apply")).header("cookie", &ck).send().await.unwrap();
    assert_eq!(result.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let status = t.state.tls.status(&t.state).await;
    assert!(status.pending.is_none());
    assert_eq!(status.running.unwrap().port, t.port);
    assert_eq!(status.redirect.unwrap(), t.url(""));
    assert!(std::net::TcpListener::bind(("127.0.0.1", next)).is_ok());
    assert_eq!(t.client(true).get(t.url("/api/health")).send().await.unwrap().status(), 200);
    t.state.tls.stop().await;
}

#[tokio::test]
async fn disable_write_failure_keeps_confirmed_listener() {
    let t = setup().await;
    let (client, ck) = t.https_ready().await;
    tls_run::save(&t.state.cfg, &Default::default()).await.unwrap();
    let applied = t.dir.path().join("config/tls.applied.toml");
    std::fs::remove_file(&applied).unwrap();
    std::fs::create_dir(&applied).unwrap();
    let result = client.post(t.url("/api/tls/apply")).header("cookie", &ck).send().await.unwrap();
    assert_eq!(result.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let status = t.state.tls.status(&t.state).await;
    assert_eq!(status.running.unwrap().port, t.port);
    assert_eq!(status.redirect.unwrap(), t.url(""));
    assert_eq!(t.client(true).get(t.url("/api/health")).send().await.unwrap().status(), 200);
    t.state.tls.stop().await;
}

#[tokio::test]
async fn occupied_port_clears_pending_record_and_allows_retry() {
    let t = setup().await;
    t.save_local().await;
    let occupied = std::net::TcpListener::bind(("127.0.0.1", t.port)).unwrap();
    assert_eq!(t.post("/api/tls/apply", json!({})).await.0, StatusCode::BAD_REQUEST);
    let status = t.state.tls.status(&t.state).await;
    assert!(status.pending.is_none() && status.running.is_none() && status.redirect.is_none());
    assert!(!t.dir.path().join("config/tls.pending.json").exists());
    drop(occupied);
    assert_eq!(t.post("/api/tls/apply", json!({})).await.0, StatusCode::OK);
    assert_eq!(t.post("/api/tls/rollback-now", json!({})).await.0, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn unconfirmed_change_reverts_automatically() {
    let t = setup().await;
    t.state.tls.set_confirm_window(Duration::from_millis(800));
    t.save_local().await;
    assert_eq!(t.post("/api/tls/apply", json!({})).await.0, StatusCode::OK);
    let c = t.client(true);
    assert_eq!(c.get(t.url("/api/health")).send().await.unwrap().status(), 200);
    // 待确认时不能再应用
    assert_eq!(t.post("/api/tls/apply", json!({})).await.0, StatusCode::CONFLICT);

    tokio::time::sleep(Duration::from_millis(1500)).await;
    let st = t.state.tls.status(&t.state).await;
    assert!(st.pending.is_none() && st.running.is_none() && st.redirect.is_none());
    assert!(c.get(t.url("/api/health")).send().await.is_err(), "HTTPS 应已关闭");
    assert!(!t.dir.path().join("config/tls.pending.json").exists());
    assert!(t.audit_actions().await.iter().any(|v| v == "tls_reverted"));
    // HTTP 完整可用
    assert_eq!(send(&t.app, req("GET", "/api/tls/status", Some(&t.ck), None)).await.0, StatusCode::OK);
}

#[tokio::test]
async fn rollback_now_and_restart_with_pending() {
    let t = setup().await;
    t.save_local().await;
    assert_eq!(t.post("/api/tls/apply", json!({})).await.0, StatusCode::OK);
    assert_eq!(t.post("/api/tls/rollback-now", json!({})).await.0, StatusCode::NO_CONTENT);
    assert!(t.state.tls.status(&t.state).await.running.is_none());
    assert_eq!(t.post("/api/tls/rollback-now", json!({})).await.0, StatusCode::CONFLICT);

    // 待确认时“面板重启”：恢复原设置（没开 HTTPS），留下的记录被清掉
    assert_eq!(t.post("/api/tls/apply", json!({})).await.0, StatusCode::OK);
    t.state.tls.stop().await;
    let (_app2, st2) = app_with(cfg_for(&t.dir)).await;
    st2.tls.startup(&st2).await;
    let s = st2.tls.status(&st2).await;
    assert!(s.running.is_none() && s.pending.is_none() && s.redirect.is_none());
    assert!(!t.dir.path().join("config/tls.pending.json").exists());
}

#[tokio::test]
async fn reset_tls_command_turns_https_off() {
    let t = setup().await;
    t.save_local().await;
    assert_eq!(t.post("/api/tls/apply", json!({})).await.0, StatusCode::OK);
    let c = t.client(true);
    let (ck, _) = t.https_login(&c).await;
    assert_eq!(c.post(t.url("/api/tls/confirm")).header("cookie", &ck).send().await.unwrap().status(), 200);
    t.state.tls.stop().await;

    tls_run::reset(&t.state.cfg, &t.state.db).await.unwrap();
    let (app2, st2) = app_with(cfg_for(&t.dir)).await;
    st2.tls.startup(&st2).await;
    assert!(st2.tls.status(&st2).await.running.is_none());
    // HTTP 不再跳转，已保存的设置也是关闭
    assert_eq!(send(&app2, req("GET", "/api/health", None, None)).await.0, StatusCode::OK);
    let saved = tls_run::load_saved(&st2.cfg).await.unwrap().unwrap();
    assert_eq!(saved.mode, ferrite_core::tls::TlsMode::Off);
}

#[tokio::test]
async fn save_validates_and_hides_token() {
    let t = setup().await;
    // 端口太小（没有绑低端口权限时；CI 容器以 root 运行有这个权限，所以按实际情况断言）、端口 0、ACME 用了 .lan
    let low = if crate::config::low_ports() { StatusCode::OK } else { StatusCode::BAD_REQUEST };
    assert_eq!(t.post("/api/tls/save", json!({"mode": "local_ca", "domain": "ferrite.lan", "port": 80})).await.0, low);
    assert_eq!(t.post("/api/tls/save", json!({"mode": "local_ca", "domain": "ferrite.lan", "port": 0})).await.0, StatusCode::BAD_REQUEST);
    let (s, _) = t
        .post("/api/tls/save", json!({"mode": "acme_cloudflare", "domain": "ferrite.lan", "port": t.port, "acme": {"token": "a".repeat(40)}}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let token = "tok_".to_string() + &"x".repeat(36);
    let (s, b) = t
        .post("/api/tls/save", json!({"mode": "acme_cloudflare", "domain": "router.home.example.com", "port": t.port, "acme": {"token": token}}))
        .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (_, _, cfg) = send(&t.app, req("GET", "/api/tls/config", Some(&t.ck), None)).await;
    assert_eq!(cfg["token_set"], true);
    assert!(!cfg.to_string().contains(&token));
    // 留空保存不丢令牌
    let (s, _) = t.post("/api/tls/save", json!({"mode": "acme_cloudflare", "domain": "router.home.example.com", "port": t.port})).await;
    assert_eq!(s, StatusCode::OK);
    let saved = tls_run::load_saved(&t.state.cfg).await.unwrap().unwrap();
    assert_eq!(saved.acme.token, token);
    let p = t.dir.path().join("config/tls.toml");
    assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
    // 没开本地 CA 时没有 CA 可下载
    assert_eq!(send(&t.app, req("GET", "/ca.crt", None, None)).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn https_router_always_marks_cookies_secure() {
    provider();
    let dir = TempDir::new().unwrap();
    let (http, state) = app_with(cfg_for(&dir)).await;
    let (_, sc, _) = login(&http, INITIAL_PW).await;
    assert!(!sc.unwrap().contains("Secure"));
    let https = routes::router(state, Scheme::Https);
    let (_, sc, _) = login(&https, INITIAL_PW).await;
    assert!(sc.unwrap().contains("; Secure"));
}

/// 假 Cloudflare：记下查询过的 zone 名字，一律回“没有这个域名”
async fn fake_cloudflare() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use axum::{extract::Query, routing::get};
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let s2 = seen.clone();
    let app = Router::new().route(
        "/zones",
        get(move |Query(q): Query<std::collections::HashMap<String, String>>| {
            let s2 = s2.clone();
            async move {
                s2.lock().unwrap().push(q.get("name").cloned().unwrap_or_default());
                axum::Json(json!({"success": true, "result": []}))
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}"), seen)
}

#[tokio::test]
async fn acme_renewal_failure_keeps_old_cert() {
    provider();
    let dir = TempDir::new().unwrap();
    let (cf, seen) = fake_cloudflare().await;
    let mut cfg = cfg_for(&dir);
    cfg.ddns.endpoints.cloudflare = cf;
    let port = free_port();
    let token = "secret_".to_string() + &"t".repeat(33);
    // 已确认的 Cloudflare 设置 + 一张旧证书（名字和现在的设置对不上 → 需要续签）
    let c = ferrite_core::tls::TlsConfig {
        mode: ferrite_core::tls::TlsMode::AcmeCloudflare,
        domain: "router.home.example.com".into(),
        port,
        acme: ferrite_core::tls::AcmeCfg { email: String::new(), token: token.clone(), wildcard: false },
    };
    std::fs::create_dir_all(dir.path().join("config")).unwrap();
    std::fs::write(dir.path().join("config/tls.applied.toml"), c.to_toml().unwrap()).unwrap();
    let ca = crate::tls_certs::new_local_ca("home.example.com").unwrap();
    let old = crate::tls_certs::issue_leaf(&ca, "*.home.example.com", &[]).unwrap();
    std::fs::create_dir_all(dir.path().join("tls")).unwrap();
    std::fs::write(dir.path().join("tls/acme-router.home.example.com.pem"), &old.cert).unwrap();
    std::fs::write(dir.path().join("tls/acme-router.home.example.com.key"), &old.key).unwrap();

    let (_app, st) = app_with(cfg).await;
    st.tls.startup(&st).await;
    let s = st.tls.status(&st).await;
    let fp = s.running.as_ref().expect("启动时用已有证书开 HTTPS").cert.sha256.clone();
    assert_eq!(s.redirect.as_deref(), Some(format!("https://router.home.example.com:{port}").as_str()));

    st.tls.renew_once(&st).await;
    // 从记录名一级级往上找 zone
    assert_eq!(*seen.lock().unwrap(), vec!["router.home.example.com", "home.example.com", "example.com"]);
    let s = st.tls.status(&st).await;
    assert_eq!(s.running.as_ref().unwrap().cert.sha256, fp, "续签失败要继续用旧证书");
    let err = s.last_error.unwrap();
    assert!(err.contains("找不到") && !err.contains(&token), "{err}");
    let audits: Vec<String> = st
        .db
        .call(|c| {
            let mut s = c.prepare("SELECT action || ' ' || COALESCE(detail, '') FROM audit_log")?;
            let v = s.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
            Ok(v)
        })
        .await
        .unwrap();
    assert!(audits.iter().any(|a| a.starts_with("tls_failed")), "{audits:?}");
    assert!(!audits.iter().any(|a| a.contains(&token)));
    st.tls.stop().await;
}

#[tokio::test]
async fn saved_https_domain_resolves_in_lan_dns() {
    let t = setup().await;
    assert!(tls_run::lan_host(&t.state.cfg).await.is_none());
    let (s, _) = t
        .post(
            "/api/tls/save",
            json!({"mode": "acme_cloudflare", "domain": "router.home.example.com", "port": t.port, "acme": {"token": "x".repeat(40)}}),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(tls_run::lan_host(&t.state.cfg).await.as_deref(), Some("router.home.example.com"));
    let extra = crate::api_dns::dns_extra(&t.state).await.unwrap();
    let (conf, _) = ferrite_core::dns::render_with(&ferrite_core::dns::DnsConfig { enabled: true, ..Default::default() }, &extra);
    assert!(conf.contains("interface-name=router.home.example.com,br-lan/4\n"), "{conf}");
}
