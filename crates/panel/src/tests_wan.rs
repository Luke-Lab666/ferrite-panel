//! WAN 全流程端到端测试：panel 的真实路由 + 进程内启动的真实 agent。
//! agent 受控路径指向临时目录、命令走假执行，所以不需要 root、不碰真实网络，
//! 但“panel → Unix socket → agent → 原子写文件 → 状态机 → 回滚”整条链路都是真代码。

use std::{os::unix::fs::PermissionsExt, path::Path, time::Duration};

use axum::{Router, http::StatusCode};
use ferrite_agent::{config::test_config, server};
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::{
    config::Config,
    state::AppState,
    tests::{app_with, authed_cookie, req, send},
};

const NET: &str = "etc/systemd/network/10-ferrite-wan.network";
const PEER: &str = "etc/ppp/peers/ferrite-wan";
const FW_LIVE: &str = "fake-nft-live";

struct Env {
    app: Router,
    _state: AppState,
    ck: String,
    agent_root: TempDir,
    data_dir: TempDir,
}

/// 启动 agent（回滚时限可调）+ panel，并完成登录与改初始密码。
async fn env(rollback: Duration) -> Env {
    let agent_root = TempDir::new().unwrap();
    // 模拟防火墙已生效：接管 WAN 前要求内核里已有 Ferrite 防火墙表
    std::fs::write(agent_root.path().join(FW_LIVE), "table inet ferrite {\n}\n").unwrap();
    let mut acfg = test_config(agent_root.path());
    acfg.rollback_after = rollback;
    let socket = acfg.socket_path.clone();
    let listener = server::listen(&acfg).await.unwrap();
    tokio::spawn(server::run(listener, acfg));

    let data_dir = TempDir::new().unwrap();
    let (app, state) = app_with(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.path().to_path_buf(),
        proxy: None,
        cookie_secure: true,
        agent_socket: socket,
        ddns: Default::default(),
    })
    .await;
    let ck = authed_cookie(&app).await;
    Env { app, _state: state, ck, agent_root, data_dir }
}

impl Env {
    async fn get(&self, uri: &str) -> (StatusCode, Value) {
        let (s, _, b) = send(&self.app, req("GET", uri, Some(&self.ck), None)).await;
        (s, b)
    }
    async fn post(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        let (s, _, b) = send(&self.app, crate::tests::post_req(uri, Some(&self.ck), body)).await;
        (s, b)
    }
    fn agent_file(&self, rel: &str) -> std::path::PathBuf {
        self.agent_root.path().join(rel)
    }
    fn flag(&self, name: &str) {
        std::fs::write(self.agent_root.path().join(name), "").unwrap();
    }
    /// 带上当前已保存配置的版本号去应用（和前端行为一致）
    async fn apply(&self) -> (StatusCode, Value) {
        let (_, cfg) = self.get("/api/wan/config").await;
        self.post("/api/wan/apply", json!({ "acknowledge_risk": true, "revision": cfg["revision"] })).await
    }
    async fn decide(&self, what: &str, change_id: &Value) -> StatusCode {
        self.post(&format!("/api/wan/{what}"), json!({ "change_id": change_id })).await.0
    }
}

fn dhcp(iface: &str) -> Value {
    json!({ "mode": "dhcp", "iface": iface, "use_dns": true, "send_hostname": true })
}

fn pppoe(password: &str) -> Value {
    json!({ "mode": "pppoe", "iface": "eth0", "username": "user@isp", "password": password, "mtu": 1492, "service_name": null })
}

#[tokio::test]
async fn wan_endpoints_require_login() {
    let e = env(Duration::from_secs(5)).await;
    for (m, uri) in [("GET", "/api/wan/status"), ("GET", "/api/wan/config"), ("POST", "/api/wan/apply")] {
        let (s, _, _) = send(&e.app, req(m, uri, None, Some(json!({})))).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{uri}");
    }
}

#[tokio::test]
async fn save_rejects_invalid_config_and_does_not_touch_the_system() {
    let e = env(Duration::from_secs(5)).await;
    let (s, b) = e.post("/api/wan/save", json!({ "mode": "static", "iface": "eth0", "address": "nope", "gateway": "x", "dns": [] })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(!e.data_dir.path().join("config/wan.toml").exists());

    let (s, _) = e.post("/api/wan/save", dhcp("eth0")).await;
    assert_eq!(s, StatusCode::OK);
    let toml = e.data_dir.path().join("config/wan.toml");
    assert_eq!(std::fs::metadata(&toml).unwrap().permissions().mode() & 0o777, 0o600);
    // 保存只是保存：系统受控文件一个都没写
    assert!(!e.agent_file(NET).exists(), "保存不能改动系统");

    let (_, st) = e.get("/api/wan/status").await;
    assert_eq!(st["has_saved"], true);
    assert_eq!(st["unapplied_changes"], true, "保存后应提示“尚未应用”");
}

#[tokio::test]
async fn preview_shows_diff_semantic_issues_and_agent_checks() {
    let e = env(Duration::from_secs(5)).await;
    let (s, b) = e.post("/api/wan/preview", dhcp("eth0")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["agent_available"], true);
    assert!(b["diff"][0]["diff"].as_str().unwrap().contains("+Name=eth0"));
    assert!(!b["checks"].as_array().unwrap().is_empty(), "应包含 agent 预检结果");
    assert!(!e.agent_file(NET).exists(), "预览不能改动系统");

    // 语义错误时不再去问 agent
    let (_, b) = e.post("/api/wan/preview", dhcp("")).await;
    assert!(b["issues"].as_array().unwrap().iter().any(|i| i["level"] == "error"));
    assert!(b["checks"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn apply_requires_saved_config_and_explicit_risk_acknowledgement() {
    let e = env(Duration::from_secs(5)).await;
    let (s, b) = e.apply().await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "未保存就应用: {b}");

    e.post("/api/wan/save", dhcp("eth0")).await;
    let (s, _) = e.post("/api/wan/apply", json!({ "acknowledge_risk": false })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "未确认风险");
    assert!(!e.agent_file(NET).exists());
}

#[tokio::test]
async fn full_flow_save_apply_confirm() {
    let e = env(Duration::from_secs(5)).await;
    e.post("/api/wan/save", dhcp("eth0")).await;

    let (s, b) = e.apply().await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["result"], "applied", "{b}");
    assert!(e.agent_file(NET).exists(), "应用后受控文件应已写入（临时目录）");

    let (_, st) = e.get("/api/wan/status").await;
    assert!(st["pending"].is_object(), "应处于待确认: {st}");

    // 待确认期间不能再应用
    let (s, _) = e.apply().await;
    assert_eq!(s, StatusCode::CONFLICT);

    assert_eq!(e.decide("confirm", &b["change_id"]).await, StatusCode::OK);
    let (_, st) = e.get("/api/wan/status").await;
    assert!(st["pending"].is_null());
    assert_eq!(st["last"]["kind"], "confirmed");
    assert_eq!(st["has_applied"], true);
    assert_eq!(st["unapplied_changes"], false, "确认后不应再提示未应用");

    // 再次预览：和已生效配置一致，没有 diff
    let (_, b) = e.post("/api/wan/preview", dhcp("eth0")).await;
    assert!(b["diff"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn timeout_rollback_is_reflected_in_status_and_applied_snapshot_stays_old() {
    let e = env(Duration::from_millis(300)).await;
    e.post("/api/wan/save", dhcp("eth0")).await;
    let (_, b) = e.apply().await;
    assert_eq!(b["result"], "applied");

    tokio::time::sleep(Duration::from_millis(700)).await;
    let (_, st) = e.get("/api/wan/status").await;
    assert!(st["pending"].is_null());
    assert_eq!(st["last"]["kind"], "rolled_back_timeout");
    assert_eq!(st["has_applied"], false, "超时回滚的配置不能算已生效");
    assert_eq!(st["unapplied_changes"], true);
    assert!(!e.agent_file(NET).exists(), "文件应恢复到应用前（原本不存在）");
}

#[tokio::test]
async fn rollback_now_restores_and_reports_manual() {
    let e = env(Duration::from_secs(5)).await;
    e.post("/api/wan/save", dhcp("eth0")).await;
    let (_, b) = e.apply().await;
    assert_eq!(e.decide("rollback-now", &b["change_id"]).await, StatusCode::OK);
    let (_, st) = e.get("/api/wan/status").await;
    assert_eq!(st["last"]["kind"], "rolled_back_manual");
    assert!(!e.agent_file(NET).exists());

    // 没有待确认时再点确认/回滚，返回冲突而不是假装成功
    assert_eq!(e.decide("confirm", &b["change_id"]).await, StatusCode::CONFLICT);
    assert_eq!(e.decide("rollback-now", &b["change_id"]).await, StatusCode::CONFLICT);
}

#[tokio::test]
async fn health_check_failure_is_reported_with_details_and_rolled_back() {
    let e = env(Duration::from_secs(5)).await;
    e.post("/api/wan/save", dhcp("eth0")).await;
    e.flag("fake-health-fail");
    let (s, b) = e.apply().await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["result"], "failed", "{b}");
    assert_eq!(b["stage"], "health");
    assert_eq!(b["rolled_back"], true);
    assert!(b["checks"].as_array().unwrap().iter().any(|c| c["outcome"] == "fail"));
    assert!(!e.agent_file(NET).exists());
    let (_, st) = e.get("/api/wan/status").await;
    assert!(st["pending"].is_null());
}

#[tokio::test]
async fn preflight_failure_blocks_apply() {
    let e = env(Duration::from_secs(5)).await;
    e.post("/api/wan/save", dhcp("eth0")).await;
    e.flag("fake-preflight-fail");
    let (_, b) = e.apply().await;
    assert_eq!((b["result"].as_str(), b["stage"].as_str(), b["rolled_back"].as_bool()), (Some("failed"), Some("preflight"), Some(false)));
    assert!(!e.agent_file(NET).exists());
}

#[tokio::test]
async fn pppoe_password_is_never_sent_back_and_blank_means_keep() {
    let e = env(Duration::from_secs(5)).await;
    let (s, _) = e.post("/api/wan/save", pppoe("TopSecret9")).await;
    assert_eq!(s, StatusCode::OK);

    let (_, cfg) = e.get("/api/wan/config").await;
    assert_eq!(cfg["config"]["password"], "", "密码不能回传给浏览器");
    assert_eq!(cfg["password_set"], true);
    assert!(!cfg.to_string().contains("TopSecret9"));

    // 预览里也不能出现明文
    let (_, pv) = e.post("/api/wan/preview", pppoe("")).await;
    assert!(!pv.to_string().contains("TopSecret9"), "{pv}");
    assert!(pv["issues"].as_array().unwrap().iter().all(|i| i["level"] != "error"), "留空应沿用已保存的密码: {pv}");

    // 留空保存 = 不修改密码；应用后 peer 文件里仍是原密码，且权限 0600
    e.post("/api/wan/save", pppoe("")).await;
    let (_, b) = e.apply().await;
    assert_eq!(b["result"], "applied", "{b}");
    let peer = e.agent_file(PEER);
    assert!(std::fs::read_to_string(&peer).unwrap().contains("password \"TopSecret9\""));
    assert_eq!(std::fs::metadata(&peer).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!b.to_string().contains("TopSecret9"));
}

#[tokio::test]
async fn agent_down_means_preview_only() {
    let data_dir = TempDir::new().unwrap();
    let (app, _) = app_with(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.path().to_path_buf(),
        proxy: None,
        cookie_secure: true,
        agent_socket: Path::new("/nonexistent/agent.sock").to_path_buf(),
        ddns: Default::default(),
    })
    .await;
    let ck = authed_cookie(&app).await;
    let (_, _, st) = send(&app, req("GET", "/api/wan/status", Some(&ck), None)).await;
    assert_eq!(st["agent_available"], false);
    let (s, _, pv) = send(&app, req("POST", "/api/wan/preview", Some(&ck), Some(dhcp("eth0")))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(pv["agent_available"], false);
    let (_, _, saved) = send(&app, req("POST", "/api/wan/save", Some(&ck), Some(dhcp("eth0")))).await;
    let body = json!({ "acknowledge_risk": true, "revision": saved["revision"] });
    let (s, _, b) = send(&app, crate::tests::post_req("/api/wan/apply", Some(&ck), body)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{b}");
    assert_eq!(b["error"], "agent_unavailable");
}

/// 防火墙未生效时拒绝接管 WAN，避免拨号后本机服务直接暴露在公网；
/// 由其他工具负责过滤时可以单独确认，并留下审计记录。
#[tokio::test]
async fn wan_apply_requires_active_firewall_or_explicit_override() {
    let e = env(Duration::from_secs(30)).await;
    std::fs::remove_file(e.agent_root.path().join(FW_LIVE)).unwrap();
    e.post("/api/wan/save", dhcp("eth0")).await;
    let (_, st) = e.get("/api/wan/status").await;
    assert_eq!(st["firewall_active"], false, "{st}");

    let (s, b) = e.apply().await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert!(b["message"].as_str().unwrap().contains("防火墙"), "{b}");
    assert!(!e.agent_file(NET).exists(), "被拒绝时不能动系统");

    let (_, cfg) = e.get("/api/wan/config").await;
    let body = json!({ "acknowledge_risk": true, "revision": cfg["revision"], "without_firewall": true });
    let (s, b) = e.post("/api/wan/apply", body).await;
    assert_eq!((s, b["result"].as_str()), (StatusCode::OK, Some("applied")), "{b}");
    let n: i64 = e
        ._state
        .db
        .call(|c| c.query_row("SELECT COUNT(*) FROM audit_log WHERE action = 'wan_apply_without_firewall'", [], |r| r.get(0)))
        .await
        .unwrap();
    assert_eq!(n, 1, "跳过防火墙检查必须留下审计");

    // 防火墙生效后状态随之变化
    std::fs::write(e.agent_root.path().join(FW_LIVE), "table inet ferrite {\n}\n").unwrap();
    let (_, st) = e.get("/api/wan/status").await;
    assert_eq!(st["firewall_active"], true, "{st}");
}

// ═════════════ 对抗性审查补充的测试 ═════════════

fn static_cfg(iface: &str, dns_count: usize) -> Value {
    let dns: Vec<String> = (0..dns_count).map(|i| format!("10.0.{}.{}", i / 250, i % 250 + 1)).collect();
    json!({ "mode": "static", "iface": iface, "address": "203.0.113.5/24", "gateway": "203.0.113.1", "dns": dns })
}

/// 所有 WAN 接口：未登录 401；登录了但还没改初始密码 403。之前只抽查了 3 个。
#[tokio::test]
async fn every_wan_endpoint_requires_login_and_finished_password_change() {
    let e = env(Duration::from_secs(5)).await;
    let endpoints = [
        ("GET", "/api/wan/config"),
        ("GET", "/api/wan/interfaces"),
        ("GET", "/api/wan/status"),
        ("POST", "/api/wan/preview"),
        ("POST", "/api/wan/save"),
        ("POST", "/api/wan/apply"),
        ("POST", "/api/wan/confirm"),
        ("POST", "/api/wan/rollback-now"),
    ];
    // 另起一个还没改初始密码的会话
    let (app2, _) = app_with(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: e.data_dir.path().join("other"),
        proxy: None,
        cookie_secure: true,
        agent_socket: e.agent_root.path().join("agent.sock"),
        ddns: Default::default(),
    })
    .await;
    let (_, set, _) = crate::tests::login(&app2, crate::tests::INITIAL_PW).await;
    let fresh = crate::tests::cookie_pair(&set.unwrap());

    for (m, uri) in endpoints {
        let body = (m == "POST").then(|| dhcp("eth0"));
        let (s, _, _) = send(&e.app, req(m, uri, None, body.clone())).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "未登录 {m} {uri}");
        let (s, _, b) = send(&app2, req(m, uri, Some(&fresh), body)).await;
        assert_eq!((s, b["error"].as_str()), (StatusCode::FORBIDDEN, Some("password_change_required")), "未改初始密码 {m} {uri}");
    }
    assert!(!e.agent_file(NET).exists());
}

async fn wait_pending(e: &Env) -> Value {
    for _ in 0..50 {
        let (_, st) = e.get("/api/wan/status").await;
        if st["pending"].is_object() {
            return st;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("agent 一直没有进入待确认");
}

/// 应用要几十秒（PPPoE 拨号）。期间浏览器关掉、刷新、网络断开，HTTP 处理函数会被直接取消；
/// 但 agent 那边照样完成应用并进入待确认。panel 不能因此“失忆”：
/// 之后确认了，“已生效”快照和“已保存，尚未应用”提示都必须正确。
#[tokio::test]
async fn client_disconnect_during_apply_does_not_lose_track_of_the_change() {
    let e = env(Duration::from_secs(30)).await;
    e.post("/api/wan/save", dhcp("eth0")).await;
    std::fs::write(e.agent_root.path().join("fake-health-slow"), "800").unwrap();

    let (_, cfg) = e.get("/api/wan/config").await;
    let body = json!({ "acknowledge_risk": true, "revision": cfg["revision"] });
    let cancelled = tokio::time::timeout(Duration::from_millis(200), send(&e.app, crate::tests::post_req("/api/wan/apply", Some(&e.ck), body))).await;
    assert!(cancelled.is_err(), "前提：请求在 agent 完成前被取消");

    let st = wait_pending(&e).await;
    let change_id = st["pending"]["change_id"].clone();
    let (s, b) = e.post("/api/wan/confirm", json!({ "change_id": change_id })).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (_, st) = e.get("/api/wan/status").await;
    assert_eq!(st["last"]["kind"], "confirmed");
    assert_eq!(st["has_applied"], true, "确认过的变更必须记为已生效: {st}");
    assert_eq!(st["unapplied_changes"], false, "不能在确认后还提示“尚未应用”: {st}");
}

/// 应用的是“已保存的配置”。如果在你预览、点应用之间，别的标签页/别人又保存了一份，
/// 必须拒绝，而不是悄悄应用一份你没预览过的配置。
#[tokio::test]
async fn apply_is_rejected_if_saved_config_changed_since_it_was_reviewed() {
    let e = env(Duration::from_secs(5)).await;
    e.post("/api/wan/save", dhcp("eth0")).await;
    let (_, cfg) = e.get("/api/wan/config").await;
    let reviewed = cfg["revision"].clone();
    assert!(reviewed.is_string(), "GET /config 应返回已保存配置的版本号: {cfg}");

    e.post("/api/wan/save", static_cfg("eth1", 1)).await; // 另一个标签页保存了别的
    let (s, b) = e.post("/api/wan/apply", json!({ "acknowledge_risk": true, "revision": reviewed })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert!(!e.agent_file(NET).exists(), "被拒绝时不能动系统");

    let (_, cfg) = e.get("/api/wan/config").await;
    let (s, b) = e.post("/api/wan/apply", json!({ "acknowledge_risk": true, "revision": cfg["revision"] })).await;
    assert_eq!((s, b["result"].as_str()), (StatusCode::OK, Some("applied")), "{b}");
    assert!(std::fs::read_to_string(e.agent_file(NET)).unwrap().contains("Name=eth1"));
}

/// 同时点两次“保存”（或两个标签页同时保存）不能把 wan.toml 写坏。
#[tokio::test]
async fn concurrent_saves_never_corrupt_wan_toml() {
    let e = std::sync::Arc::new(env(Duration::from_secs(5)).await);
    let inputs: Vec<Value> = (0..40).map(|i| if i % 2 == 0 { static_cfg("eth0", 200) } else { dhcp("eth1") }).collect();
    let mut tasks = Vec::new();
    for v in inputs.clone() {
        let e = e.clone();
        tasks.push(tokio::spawn(async move { e.post("/api/wan/save", v).await.0 }));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap(), StatusCode::OK);
    }
    let text = std::fs::read_to_string(e.data_dir.path().join("config/wan.toml")).unwrap();
    let parsed = ferrite_core::wan::WanConfig::from_toml(&text).expect("wan.toml 被并发写坏了");
    let parsed = serde_json::to_value(parsed).unwrap();
    assert!(inputs.contains(&parsed), "wan.toml 的内容不是任何一次保存的结果");
}

/// panel 的确认/回滚也必须带上 change_id，迟到的请求不能误伤后来的变更。
#[tokio::test]
async fn panel_confirm_and_rollback_must_name_the_change() {
    let e = env(Duration::from_secs(30)).await;
    e.post("/api/wan/save", dhcp("eth0")).await;
    let (_, cfg) = e.get("/api/wan/config").await;
    let (_, b) = e.post("/api/wan/apply", json!({ "acknowledge_risk": true, "revision": cfg["revision"] })).await;
    let id = b["change_id"].as_i64().unwrap();

    assert_eq!(e.post("/api/wan/confirm", json!({ "change_id": id - 1 })).await.0, StatusCode::CONFLICT);
    assert_eq!(e.post("/api/wan/rollback-now", json!({ "change_id": id - 1 })).await.0, StatusCode::CONFLICT);
    assert!(e.post("/api/wan/confirm", json!({})).await.0.is_client_error(), "不带 change_id 应拒绝");
    let (_, st) = e.get("/api/wan/status").await;
    assert!(st["pending"].is_object(), "错误的确认不应影响待确认状态");
    assert_eq!(e.post("/api/wan/confirm", json!({ "change_id": id })).await.0, StatusCode::OK);
}

/// 数据目录里有 PPPoE 密码（wan.toml、数据库里的已生效快照）和密码哈希，
/// 目录本身必须只有属主能进，数据库及其 -wal/-shm 文件只有属主能读。
#[tokio::test]
async fn data_dir_and_database_files_are_owner_only() {
    let root = TempDir::new().unwrap();
    let data = root.path().join("data");
    let db = crate::db::Db::open(&data.join("ferrite.db")).unwrap();
    crate::db::set_module_state(&db, "wan_applied", "x".into()).await.unwrap();
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&data), 0o700, "数据目录应为 0700");
    for f in ["ferrite.db", "ferrite.db-wal", "ferrite.db-shm"] {
        let p = data.join(f);
        if p.exists() {
            assert_eq!(mode(&p), 0o600, "{f}");
        }
    }
}

/// 契约测试：panel 渲染出的每一种配置，agent 的白名单都必须放行
/// （agent 收紧校验后，防止把正常配置也拒掉）。
#[test]
fn every_rendered_config_passes_agent_allowlist() {
    use ferrite_core::wan::{WanConfig, render};
    use ferrite_proto::{FileWrite, ManagedFile, ReloadAction};
    let cfgs = [
        WanConfig::Dhcp { iface: "eth0".into(), use_dns: false, send_hostname: true },
        WanConfig::Static {
            iface: "enp1s0".into(),
            address: "203.0.113.5/24".into(),
            gateway: "203.0.113.1".into(),
            dns: vec!["223.5.5.5".into(), "2400:3200::1".into()],
        },
        WanConfig::Static { iface: "eth0".into(), address: "10.0.0.2/8".into(), gateway: "10.0.0.1".into(), dns: vec![] },
        WanConfig::Pppoe {
            iface: "eth1".into(),
            username: "user@isp".into(),
            password: "p\"a\\ss word".into(),
            mtu: 1480,
            service_name: Some("INTERNET".into()),
            use_peer_dns: true,
            modem: None,
        },
        WanConfig::Pppoe {
            iface: "enp1s0".into(),
            username: "u".into(),
            password: "p".into(),
            mtu: 1492,
            service_name: None,
            use_peer_dns: false,
            modem: Some(ferrite_core::wan::ModemAccess::Dhcp),
        },
        WanConfig::Pppoe {
            iface: "enp1s0".into(),
            username: "u".into(),
            password: "p".into(),
            mtu: 1492,
            service_name: None,
            use_peer_dns: false,
            modem: Some(ferrite_core::wan::ModemAccess::Static { address: "192.168.100.2/24".into() }),
        },
    ];
    for cfg in cfgs {
        let r = render(&cfg);
        let mut writes = vec![FileWrite { file: ManagedFile::WanNetwork, content: r.network.clone() }];
        if let Some(p) = r.ppp_peer {
            writes.push(FileWrite { file: ManagedFile::WanPppPeer, content: p });
        }
        let reload = ReloadAction::Wan { iface: cfg.iface().into(), pppoe: cfg.is_pppoe() };
        if let Err(e) = ferrite_agent::validate::build_plan(&writes, &reload) {
            panic!("agent 拒绝了正常渲染的配置：{e}\n{}", r.network);
        }
    }
}

// ═════════════ 第二轮审查：预览 diff 以磁盘真实文件为准 ═════════════

async fn apply_and_confirm(e: &Env, cfg: Value) {
    let (s, _) = e.post("/api/wan/save", cfg).await;
    assert_eq!(s, StatusCode::OK);
    let (_, b) = e.apply().await;
    assert_eq!(b["result"], "applied", "{b}");
    assert_eq!(e.decide("confirm", &b["change_id"]).await, StatusCode::OK);
}

fn diff_text(pv: &Value) -> String {
    pv["diff"].as_array().unwrap().iter().map(|d| d["diff"].as_str().unwrap().to_string()).collect::<Vec<_>>().join("\n")
}

/// 有人绕过 Ferrite 手工改了 / 删了配置文件，预览要如实显示“真实现状 → 即将写入”的差异，
/// 状态也要提示“尚未应用”，而不是拿面板自己记的“上次生效配置”自欺欺人。
#[tokio::test]
async fn preview_diff_reflects_manual_edits_on_disk() {
    let e = env(Duration::from_secs(30)).await;
    apply_and_confirm(&e, dhcp("eth0")).await;
    let (_, pv) = e.post("/api/wan/preview", dhcp("eth0")).await;
    assert!(pv["diff"].as_array().unwrap().is_empty(), "未改动时不应有 diff: {pv}");
    assert_eq!(pv["diff_base"], "disk", "{pv}");

    // 手工在文件里加了一行
    let net = e.agent_file(NET);
    let mut text = std::fs::read_to_string(&net).unwrap();
    text.push_str("DNS=9.9.9.9\n");
    std::fs::write(&net, text).unwrap();
    let (_, pv) = e.post("/api/wan/preview", dhcp("eth0")).await;
    assert!(diff_text(&pv).contains("-DNS=9.9.9.9"), "手工加的行应显示为将被删除: {pv}");
    let (_, st) = e.get("/api/wan/status").await;
    assert_eq!(st["unapplied_changes"], true, "磁盘和已保存配置不一致，应提示尚未应用: {st}");

    // 手工把文件删了
    std::fs::remove_file(&net).unwrap();
    let (_, pv) = e.post("/api/wan/preview", dhcp("eth0")).await;
    assert!(diff_text(&pv).contains("+Name=eth0"), "文件不存在时应显示为整段新增: {pv}");
}

/// 对比真实文件时，密码照样不能出现在预览里；但手工改过密码要能看出来。
#[tokio::test]
async fn disk_based_diff_hides_passwords_but_detects_manual_password_change() {
    let e = env(Duration::from_secs(30)).await;
    apply_and_confirm(&e, pppoe("TopSecret9")).await;
    let (_, pv) = e.post("/api/wan/preview", pppoe("")).await;
    assert!(pv["diff"].as_array().unwrap().is_empty(), "密码未变、文件未改，不应有 diff: {pv}");

    let peer = e.agent_file(PEER);
    let text = std::fs::read_to_string(&peer).unwrap().replace("TopSecret9", "OtherSecret7");
    std::fs::write(&peer, text).unwrap();
    let (_, pv) = e.post("/api/wan/preview", pppoe("")).await;
    let all = pv.to_string();
    assert!(!all.contains("TopSecret9") && !all.contains("OtherSecret7"), "预览里出现了密码: {all}");
    assert!(diff_text(&pv).contains("密码已修改"), "磁盘上的密码被改过，应提示: {pv}");
}

/// agent 不在线时退回到面板记录的“上次生效配置”，并明确告诉前端对比基准是什么。
#[tokio::test]
async fn diff_falls_back_to_panel_record_when_agent_is_down() {
    let data_dir = TempDir::new().unwrap();
    let (app, _) = app_with(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: data_dir.path().to_path_buf(),
        proxy: None,
        cookie_secure: true,
        agent_socket: Path::new("/nonexistent/agent.sock").to_path_buf(),
        ddns: Default::default(),
    })
    .await;
    let ck = authed_cookie(&app).await;
    let (_, _, pv) = send(&app, req("POST", "/api/wan/preview", Some(&ck), Some(dhcp("eth0")))).await;
    assert_eq!(pv["diff_base"], "panel_record", "{pv}");
    assert!(diff_text(&pv).contains("+Name=eth0"));
}

#[tokio::test]
async fn bark_auto_rollback_without_an_open_page() {
    let e = env(Duration::from_millis(300)).await;
    let cfg = json!({"enabled": true, "devices": [{
        "name":"测试设备", "server":"https://example.test", "device_key":"local-test", "events":["rollback"]
    }]});
    assert_eq!(e.post("/api/bark/save", cfg).await.0, 200);
    e.post("/api/wan/save", dhcp("eth0")).await;
    assert_eq!(e.apply().await.1["result"], "applied");
    tokio::time::sleep(Duration::from_millis(800)).await;
    // 先让后台观察，再让页面对账，同一次超时只能有一条通知。
    crate::bark_events::check(&e._state).await.unwrap();
    let (_, rows) = e.get("/api/bark/history").await;
    assert_eq!(rows[0]["title"], "配置自动回滚");
    assert_eq!(e.get("/api/wan/status").await.1["last"]["kind"], "rolled_back_timeout");
    assert_eq!(e.get("/api/bark/history").await.1, rows);
}

/// 使用临时接口样本，检查断线时落盘、面板重启后恢复，以及保存草稿不会改变监视对象。
#[tokio::test]
async fn bark_pppoe_reconnect_survives_restart_and_ignores_drafts() {
    let e = env(Duration::from_secs(5)).await;
    e.post("/api/wan/save", pppoe("lab-only")).await;
    let (_, applied) = e.apply().await;
    assert_eq!(e.decide("confirm", &applied["change_id"]).await, StatusCode::OK);
    assert_eq!(e.post("/api/wan/save", dhcp("eth1")).await.0, StatusCode::OK);
    let cfg = json!({"enabled":true,"devices":[
        {"name":"甲","server":"https://example.test","device_key":"lab-only","events":["wan","ipv4"]}
    ]});
    assert_eq!(e.post("/api/bark/save", cfg).await.0, StatusCode::OK);
    let mut cfg = (*e._state.cfg).clone();
    cfg.ddns.fake_ip_dir = Some(e.data_dir.path().into());
    let st = AppState::new(e._state.db.clone(), cfg.clone()).await.unwrap();
    let path = e.data_dir.path().join("pppoe-wan.json");
    let sample = |ip: &str| json!([{"addr_info":[{"family":"inet","scope":"global","local":ip}]}]).to_string();
    std::fs::write(&path, sample("1.2.3.4")).unwrap();
    crate::bark_events::check(&st).await.unwrap();
    std::fs::remove_file(&path).unwrap();
    crate::bark_events::check(&st).await.unwrap();
    let mut watch = crate::changes::load_json::<Value>(&st.db, "bark_watch").await.unwrap().unwrap();
    assert_eq!(watch["last_ip"], "1.2.3.4");
    assert!(watch["wan_since"].is_number());
    watch["wan_since"] = json!(crate::changes::now_ms() - 38_000);
    crate::changes::store_json(&st.db, "bark_watch", &watch).await.unwrap();
    assert_eq!(e.get("/api/bark/history").await.1, json!([]));
    let restarted = AppState::new(st.db.clone(), cfg).await.unwrap();
    std::fs::write(&path, sample("1.2.3.5")).unwrap();
    crate::bark_events::check(&restarted).await.unwrap();
    crate::bark_events::check(&restarted).await.unwrap();
    let rows = e.get("/api/bark/history").await.1;
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(rows[0]["title"], "WAN 已恢复");
    assert!(rows[0]["summary"].as_str().unwrap().contains("IPv4"));
    assert!(!rows.to_string().contains("1.2.3."));
}

/// PPPoE 密码只存在 wan.toml 和系统 peer 文件里，面板的记账记录不能多出一份明文；
/// 旧版本留下的明文记录在启动时被清洗。
#[tokio::test]
async fn pppoe_password_never_lands_in_module_state() {
    const PW: &str = "MARK-ppp-secret-42";
    let rows = |st: &AppState| {
        let db = st.db.clone();
        async move {
            db.call(|c| {
                let mut q = c.prepare("SELECT data FROM module_state")?;
                q.query_map([], |r| r.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()
            })
            .await
            .unwrap()
        }
    };
    let e = env(Duration::from_secs(30)).await;
    e.post("/api/wan/save", pppoe(PW)).await;
    let (_, b) = e.apply().await;
    assert_eq!(b["result"], "applied", "{b}");
    assert!(rows(&e._state).await.iter().all(|d| !d.contains(PW)), "待确认记录含明文密码");
    assert_eq!(e.decide("confirm", &b["change_id"]).await, StatusCode::OK);
    let (_, st) = e.get("/api/wan/status").await;
    assert!(st["has_applied"].as_bool().unwrap(), "{st}");
    assert!(rows(&e._state).await.iter().all(|d| !d.contains(PW)), "已应用记录含明文密码");

    // 模拟旧版本写入的明文记录，启动清洗后只剩打码形式
    let old = ferrite_core::wan::render(&serde_json::from_value(pppoe(PW)).unwrap());
    crate::changes::store_json(&e._state.db, crate::changes::WAN.applied_key, &old).await.unwrap();
    assert!(rows(&e._state).await.iter().any(|d| d.contains(PW)));
    crate::api_wan::scrub_stored_passwords(&e._state).await.unwrap();
    assert!(rows(&e._state).await.iter().all(|d| !d.contains(PW)));
    let (_, st) = e.get("/api/wan/status").await;
    assert_eq!(st["has_applied"], true);
}
