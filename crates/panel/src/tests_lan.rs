//! LAN 全流程端到端测试：panel 的真实路由 + 进程内启动的真实 agent（假执行、临时目录）。
//! 覆盖方案里列出的失败用例：输入校验、多文件回滚、跨模块互斥、未登录 401、版本号不符拒绝应用。

use std::{path::Path, time::Duration};

use axum::{Router, http::StatusCode};
use ferrite_agent::{config::test_config, server};
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::{
    config::Config,
    state::AppState,
    tests::{app_with, authed_cookie, req, send},
};

const NETDEV: &str = "etc/systemd/network/20-ferrite-lan.netdev";
const BRIDGE: &str = "etc/systemd/network/21-ferrite-lan-bridge.network";
const PORTS: &str = "etc/systemd/network/22-ferrite-lan-ports.network";
const DNSMASQ: &str = "etc/ferrite/dnsmasq-lan.conf";
const WAN_NET: &str = "etc/systemd/network/10-ferrite-wan.network";

pub(crate) struct Env {
    pub(crate) app: Router,
    pub(crate) state: AppState,
    pub(crate) ck: String,
    pub(crate) agent_root: TempDir,
    pub(crate) data_dir: TempDir,
}

pub(crate) async fn env(rollback: Duration) -> Env {
    let agent_root = TempDir::new().unwrap();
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
    Env { app, state, ck, agent_root, data_dir }
}

impl Env {
    pub(crate) async fn get(&self, uri: &str) -> (StatusCode, Value) {
        let (s, _, b) = send(&self.app, req("GET", uri, Some(&self.ck), None)).await;
        (s, b)
    }
    pub(crate) async fn post(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        let (s, _, b) = send(&self.app, crate::tests::post_req(uri, Some(&self.ck), body)).await;
        (s, b)
    }
    pub(crate) fn agent_file(&self, rel: &str) -> std::path::PathBuf {
        self.agent_root.path().join(rel)
    }
    pub(crate) fn read(&self, rel: &str) -> String {
        std::fs::read_to_string(self.agent_file(rel)).unwrap_or_default()
    }
    pub(crate) fn flag(&self, name: &str) {
        std::fs::write(self.agent_root.path().join(name), "").unwrap();
    }
    pub(crate) async fn apply(&self, module: &str) -> (StatusCode, Value) {
        let (_, cfg) = self.get(&format!("/api/{module}/config")).await;
        // 跨模块测试按 WAN → LAN → 防火墙的顺序搭环境；防火墙前置检查另有专门测试，这里显式跳过
        let without_firewall = module == "wan";
        let body = json!({ "acknowledge_risk": true, "revision": cfg["revision"], "without_firewall": without_firewall });
        self.post(&format!("/api/{module}/apply"), body).await
    }
    pub(crate) async fn decide(&self, module: &str, what: &str, change_id: &Value) -> (StatusCode, Value) {
        self.post(&format!("/api/{module}/{what}"), json!({ "change_id": change_id })).await
    }
    pub(crate) async fn save_ok(&self, module: &str, cfg: Value) {
        let (s, b) = self.post(&format!("/api/{module}/save"), cfg).await;
        assert_eq!(s, StatusCode::OK, "保存 {module} 失败: {b}");
    }
    pub(crate) async fn apply_and_confirm_lan(&self, cfg: Value) {
        self.save_ok("lan", cfg).await;
        let (_, b) = self.apply("lan").await;
        assert_eq!(b["result"], "applied", "{b}");
        assert_eq!(self.decide("lan", "confirm", &b["change_id"]).await.0, StatusCode::OK);
    }
}

/// 一份正常的 LAN 配置：br-lan 192.168.50.1/24，地址池 .100–.199
fn lan(address: &str, start: &str, end: &str) -> Value {
    json!({
        "members": ["lan0"],
        "address": address,
        "dhcp": {
            "enabled": true,
            "range_start": start,
            "range_end": end,
            "lease_minutes": 720,
            "dns_servers": ["223.5.5.5"],
            "static_leases": [],
        }
    })
}

pub(crate) fn lan50() -> Value {
    lan("192.168.50.1/24", "192.168.50.100", "192.168.50.199")
}

pub(crate) fn lan60() -> Value {
    lan("192.168.60.1/24", "192.168.60.100", "192.168.60.199")
}

pub(crate) fn wan_dhcp(iface: &str) -> Value {
    json!({ "mode": "dhcp", "iface": iface, "use_dns": true, "send_hostname": true })
}

fn nothing_written(e: &Env) -> bool {
    [NETDEV, BRIDGE, PORTS, DNSMASQ].iter().all(|f| !e.agent_file(f).exists())
}

// ───────────── 登录与权限 ─────────────

/// 所有 LAN 接口：未登录 401；登录了但还没改初始密码 403。
#[tokio::test]
async fn every_lan_endpoint_requires_login_and_finished_password_change() {
    let e = env(Duration::from_secs(5)).await;
    let endpoints = [
        ("GET", "/api/lan/config"),
        ("GET", "/api/lan/interfaces"),
        ("GET", "/api/lan/status"),
        ("GET", "/api/lan/leases"),
        ("POST", "/api/lan/preview"),
        ("POST", "/api/lan/save"),
        ("POST", "/api/lan/apply"),
        ("POST", "/api/lan/confirm"),
        ("POST", "/api/lan/rollback-now"),
    ];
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
        let body = (m == "POST").then(|| json!({ "acknowledge_risk": true, "revision": null, "change_id": 1 }));
        let body = if uri.ends_with("/save") || uri.ends_with("/preview") { Some(lan50()) } else { body };
        let (s, _, _) = send(&e.app, req(m, uri, None, body.clone())).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "未登录 {m} {uri}");
        let (s, _, b) = send(&app2, req(m, uri, Some(&fresh), body)).await;
        assert_eq!((s, b["error"].as_str()), (StatusCode::FORBIDDEN, Some("password_change_required")), "未改初始密码 {m} {uri}");
    }
    assert!(nothing_written(&e));
    assert!(!e.data_dir.path().join("config/lan.toml").exists());
}

// ───────────── 输入校验（方案里列出的失败用例） ─────────────

#[tokio::test]
async fn save_rejects_every_listed_invalid_input_without_touching_anything() {
    let e = env(Duration::from_secs(5)).await;
    // WAN 静态地址 203.0.113.5/24，网卡 eth0
    e.save_ok("wan", json!({ "mode": "static", "iface": "eth0", "address": "203.0.113.5/24", "gateway": "203.0.113.1", "dns": [] }))
        .await;

    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut c = lan50();
    c["members"] = json!(["eth0"]);
    cases.push(("WAN", c));
    cases.push(("重叠", lan("203.0.113.1/24", "203.0.113.100", "203.0.113.199")));
    cases.push(("超出", lan("192.168.50.1/24", "192.168.50.100", "192.168.51.10")));
    cases.push(("路由器自己", lan("192.168.50.1/24", "192.168.50.1", "192.168.50.199")));
    let mut c = lan50();
    c["dhcp"]["static_leases"] = json!([{ "mac": "02:00:00:00:50:zz", "ip": "192.168.50.10" }]);
    cases.push(("MAC", c));
    let mut c = lan50();
    c["dhcp"]["static_leases"] =
        json!([{ "mac": "02:00:00:00:50:10", "ip": "192.168.50.10" }, { "mac": "02:00:00:00:50:11", "ip": "192.168.50.10" }]);
    cases.push(("已经分给", c));
    let mut c = lan50();
    c["dhcp"]["static_leases"] =
        json!([{ "mac": "02:00:00:00:50:10", "ip": "192.168.50.10" }, { "mac": "02-00-00-00-50-10", "ip": "192.168.50.11" }]);
    cases.push(("重复", c));
    let mut c = lan50();
    c["dhcp"]["static_leases"] = json!([{ "mac": "02:00:00:00:50:10", "ip": "192.168.50.10", "hostname": "nas\ndhcp-script=/tmp/x" }]);
    cases.push(("主机名", c));
    for minutes in [1, 10081] {
        let mut c = lan50();
        c["dhcp"]["lease_minutes"] = json!(minutes);
        cases.push(("租期", c));
    }

    for (want, cfg) in cases {
        let (s, b) = e.post("/api/lan/save", cfg.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "应拒绝（{want}）：{cfg}");
        assert!(b["message"].as_str().unwrap_or_default().contains(want), "报错应提到「{want}」：{b}");
    }
    assert!(!e.data_dir.path().join("config/lan.toml").exists(), "校验失败不能落盘");
    assert!(nothing_written(&e), "保存从不碰系统");

    // 预览同样给出错误，且不去问 agent
    let mut c = lan50();
    c["members"] = json!(["eth0"]);
    let (_, pv) = e.post("/api/lan/preview", c).await;
    assert!(pv["issues"].as_array().unwrap().iter().any(|i| i["level"] == "error"));
    assert!(pv["checks"].as_array().unwrap().is_empty());
}

/// 反方向：已经挂到 LAN 网桥上的网口，WAN 不能再用。
#[tokio::test]
async fn wan_cannot_use_a_lan_member() {
    let e = env(Duration::from_secs(5)).await;
    e.save_ok("lan", lan50()).await;
    let (s, b) = e.post("/api/wan/save", wan_dhcp("lan0")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b["message"].as_str().unwrap().contains("LAN"), "{b}");
    let (_, pv) = e.post("/api/wan/preview", wan_dhcp("lan0")).await;
    assert!(pv["issues"].as_array().unwrap().iter().any(|i| i["level"] == "error"));
}

#[tokio::test]
async fn save_writes_owner_only_lan_toml_and_marks_unapplied() {
    use std::os::unix::fs::PermissionsExt;
    let e = env(Duration::from_secs(5)).await;
    let (_, cfg) = e.get("/api/lan/config").await;
    assert!(cfg["config"].is_null());
    assert_eq!(cfg["suggested"]["address"], "192.168.50.1/24", "第一次配置给建议值");

    let mut c = lan50();
    c["dhcp"]["static_leases"] = json!([{ "mac": " 02-00-00-00-50-AA ", "ip": "192.168.50.10", "hostname": "nas" }]);
    e.save_ok("lan", c).await;
    let toml = e.data_dir.path().join("config/lan.toml");
    assert_eq!(std::fs::metadata(&toml).unwrap().permissions().mode() & 0o777, 0o600);
    let (_, cfg) = e.get("/api/lan/config").await;
    assert_eq!(cfg["config"]["dhcp"]["static_leases"][0]["mac"], "02:00:00:00:50:aa", "MAC 统一成小写冒号");
    assert!(nothing_written(&e));
    let (_, st) = e.get("/api/lan/status").await;
    assert_eq!((st["has_saved"].as_bool(), st["unapplied_changes"].as_bool()), (Some(true), Some(true)), "{st}");
}

// ───────────── 应用 / 确认 / 回滚 ─────────────

#[tokio::test]
async fn full_flow_preview_apply_confirm() {
    let e = env(Duration::from_secs(5)).await;
    let (_, pv) = e.post("/api/lan/preview", lan50()).await;
    assert_eq!(pv["agent_available"], true);
    assert_eq!(pv["diff_base"], "disk");
    let all_diff: String = pv["diff"].as_array().unwrap().iter().map(|d| d["diff"].as_str().unwrap()).collect();
    assert!(all_diff.contains("+Name=br-lan") && all_diff.contains("+dhcp-range=192.168.50.100"), "{all_diff}");
    assert!(!pv["checks"].as_array().unwrap().is_empty(), "应包含 agent 预检结果");
    assert_eq!(pv["transitional"], false);
    assert!(nothing_written(&e), "预览不能改动系统");

    // 没保存就应用 / 没确认风险
    assert_eq!(e.apply("lan").await.0, StatusCode::BAD_REQUEST);
    e.save_ok("lan", lan50()).await;
    assert_eq!(e.post("/api/lan/apply", json!({ "acknowledge_risk": false })).await.0, StatusCode::BAD_REQUEST);
    assert!(nothing_written(&e));

    let (s, b) = e.apply("lan").await;
    assert_eq!((s, b["result"].as_str()), (StatusCode::OK, Some("applied")), "{b}");
    assert!(e.read(BRIDGE).contains("Address=192.168.50.1/24"));
    assert!(e.read(DNSMASQ).contains("dhcp-range=192.168.50.100,192.168.50.199,255.255.255.0,720m"));
    let (_, st) = e.get("/api/lan/status").await;
    assert!(st["pending"].is_object(), "{st}");
    assert_eq!(st["pending"]["module"], "lan");
    assert_eq!(e.apply("lan").await.0, StatusCode::CONFLICT, "待确认期间不能再应用");

    assert_eq!(e.decide("lan", "confirm", &b["change_id"]).await.0, StatusCode::OK);
    let (_, st) = e.get("/api/lan/status").await;
    assert!(st["pending"].is_null());
    assert_eq!(st["last"]["kind"], "confirmed");
    assert_eq!(st["has_applied"], true);
    assert_eq!(st["unapplied_changes"], false, "{st}");
    let (_, pv) = e.post("/api/lan/preview", lan50()).await;
    assert!(pv["diff"].as_array().unwrap().is_empty(), "{pv}");
}

#[tokio::test]
async fn revision_mismatch_rejects_apply() {
    let e = env(Duration::from_secs(5)).await;
    e.save_ok("lan", lan50()).await;
    let (_, cfg) = e.get("/api/lan/config").await;
    let old_rev = cfg["revision"].clone();
    // 别的标签页又保存了一次
    e.save_ok("lan", lan60()).await;
    let (s, b) = e.post("/api/lan/apply", json!({ "acknowledge_risk": true, "revision": old_rev })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    let (s, _) = e.post("/api/lan/apply", json!({ "acknowledge_risk": true, "revision": null })).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(nothing_written(&e));
}

#[tokio::test]
async fn health_failure_rolls_back_every_file() {
    let e = env(Duration::from_secs(5)).await;
    e.save_ok("lan", lan50()).await;
    e.flag("fake-health-fail");
    let (_, b) = e.apply("lan").await;
    assert_eq!((b["result"].as_str(), b["stage"].as_str(), b["rolled_back"].as_bool()), (Some("failed"), Some("health"), Some(true)));
    assert!(nothing_written(&e), "4 个文件都应恢复到应用前（原本不存在）");
    let (_, st) = e.get("/api/lan/status").await;
    assert!(st["pending"].is_null());
    assert_eq!(st["has_applied"], false);
}

#[tokio::test]
async fn preflight_failure_blocks_apply() {
    let e = env(Duration::from_secs(5)).await;
    e.save_ok("lan", lan50()).await;
    e.flag("fake-preflight-fail");
    let (_, b) = e.apply("lan").await;
    assert_eq!((b["result"].as_str(), b["stage"].as_str(), b["rolled_back"].as_bool()), (Some("failed"), Some("preflight"), Some(false)));
    assert!(nothing_written(&e));
}

#[tokio::test]
async fn timeout_rollback_restores_and_is_reported() {
    let e = env(Duration::from_millis(300)).await;
    e.save_ok("lan", lan50()).await;
    let (_, b) = e.apply("lan").await;
    assert_eq!(b["result"], "applied");
    tokio::time::sleep(Duration::from_millis(800)).await;
    let (_, st) = e.get("/api/lan/status").await;
    assert!(st["pending"].is_null());
    assert_eq!(st["last"]["kind"], "rolled_back_timeout");
    assert_eq!(st["has_applied"], false);
    assert!(nothing_written(&e));
}

#[tokio::test]
async fn manual_rollback_restores_and_is_reported() {
    let e = env(Duration::from_secs(5)).await;
    e.save_ok("lan", lan50()).await;
    let (_, b) = e.apply("lan").await;
    assert_eq!(e.decide("lan", "rollback-now", &b["change_id"]).await.0, StatusCode::OK);
    let (_, st) = e.get("/api/lan/status").await;
    assert_eq!(st["last"]["kind"], "rolled_back_manual");
    assert!(nothing_written(&e));
    assert_eq!(e.decide("lan", "confirm", &b["change_id"]).await.0, StatusCode::CONFLICT, "没有待确认时不能假装成功");
}

/// 改 LAN 地址：待确认期间 br-lan 同时有新旧地址；确认后只剩新地址；超时则完整恢复旧配置。
#[tokio::test]
async fn address_change_keeps_old_address_until_confirm() {
    let e = env(Duration::from_secs(5)).await;
    e.apply_and_confirm_lan(lan50()).await;
    let old_files: Vec<String> = [NETDEV, BRIDGE, PORTS, DNSMASQ].iter().map(|f| e.read(f)).collect();

    let (_, pv) = e.post("/api/lan/preview", lan60()).await;
    assert_eq!(pv["transitional"], true, "{pv}");
    e.save_ok("lan", lan60()).await;
    let (_, b) = e.apply("lan").await;
    assert_eq!((b["result"].as_str(), b["transitional"].as_bool()), (Some("applied"), Some(true)), "{b}");
    let bridge = e.read(BRIDGE);
    assert!(bridge.contains("Address=192.168.60.1/24") && bridge.contains("Address=192.168.50.1/24"), "过渡期新旧地址都在：{bridge}");

    assert_eq!(e.decide("lan", "confirm", &b["change_id"]).await.0, StatusCode::OK);
    let bridge = e.read(BRIDGE);
    assert!(bridge.contains("Address=192.168.60.1/24") && !bridge.contains("192.168.50.1"), "确认后旧地址去掉：{bridge}");
    let (_, st) = e.get("/api/lan/status").await;
    assert_eq!(st["unapplied_changes"], false, "{st}");

    // 再改回 50，这次不确认：超时后恢复成“只有 60”的样子
    let e2 = env(Duration::from_millis(300)).await;
    e2.apply_and_confirm_lan(lan50()).await;
    e2.save_ok("lan", lan60()).await;
    let (_, b) = e2.apply("lan").await;
    assert_eq!(b["result"], "applied");
    tokio::time::sleep(Duration::from_millis(800)).await;
    let (_, st) = e2.get("/api/lan/status").await;
    assert_eq!(st["last"]["kind"], "rolled_back_timeout");
    let restored: Vec<String> = [NETDEV, BRIDGE, PORTS, DNSMASQ].iter().map(|f| e2.read(f)).collect();
    assert_eq!(restored, old_files, "超时回滚后 4 个文件应和改地址前一模一样");
}

// ───────────── 跨模块互斥 ─────────────

#[tokio::test]
async fn wan_pending_blocks_lan_apply_and_vice_versa() {
    let e = env(Duration::from_secs(30)).await;
    e.save_ok("wan", wan_dhcp("eth0")).await;
    e.save_ok("lan", lan50()).await;

    // WAN 待确认 → LAN 应用 409
    let (_, w) = e.apply("wan").await;
    assert_eq!(w["result"], "applied", "{w}");
    let (s, b) = e.apply("lan").await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert!(b["message"].as_str().unwrap().contains("WAN"), "报错应指明是 WAN 在等确认：{b}");
    assert!(nothing_written(&e));
    let (_, st) = e.get("/api/lan/status").await;
    assert_eq!((st["pending"].is_null(), st["other_pending"].as_str()), (true, Some("wan")), "{st}");
    // LAN 页面不能把 WAN 的变更确认掉
    let (s, _) = e.decide("lan", "confirm", &w["change_id"]).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let (_, ws) = e.get("/api/wan/status").await;
    assert!(ws["pending"].is_object(), "WAN 仍在待确认");
    assert_eq!(e.decide("wan", "confirm", &w["change_id"]).await.0, StatusCode::OK);

    // LAN 待确认 → WAN 应用 409
    let (_, l) = e.apply("lan").await;
    assert_eq!(l["result"], "applied", "{l}");
    let wan_before = e.read(WAN_NET);
    e.save_ok("wan", wan_dhcp("eth1")).await;
    let (s, b) = e.apply("wan").await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert!(b["message"].as_str().unwrap().contains("LAN"), "{b}");
    assert_eq!(e.read(WAN_NET), wan_before, "WAN 文件不能被动");
    let (_, ws) = e.get("/api/wan/status").await;
    assert_eq!(ws["other_pending"], "lan");
    assert_eq!(e.decide("wan", "rollback-now", &l["change_id"]).await.0, StatusCode::CONFLICT, "WAN 页面不能回滚 LAN 的变更");
    assert_eq!(e.decide("lan", "confirm", &l["change_id"]).await.0, StatusCode::OK);

    // 各自的“上次变更”互不覆盖
    let (_, ws) = e.get("/api/wan/status").await;
    let (_, ls) = e.get("/api/lan/status").await;
    assert_eq!((ws["last"]["module"].as_str(), ls["last"]["module"].as_str()), (Some("wan"), Some("lan")));
    assert_eq!((ws["has_applied"].as_bool(), ls["has_applied"].as_bool()), (Some(true), Some(true)));
}

// ───────────── 磁盘 diff、租约 ─────────────

#[tokio::test]
async fn preview_diff_reflects_manual_edits_on_disk() {
    let e = env(Duration::from_secs(5)).await;
    e.apply_and_confirm_lan(lan50()).await;
    // 有人手工改了 dnsmasq 配置
    let conf = e.read(DNSMASQ).replace("720m", "60m");
    std::fs::write(e.agent_file(DNSMASQ), conf).unwrap();
    let (_, pv) = e.post("/api/lan/preview", lan50()).await;
    let d = pv["diff"].as_array().unwrap();
    assert_eq!(d.len(), 1, "{pv}");
    assert_eq!(d[0]["file"], "dnsmasq");
    assert!(d[0]["diff"].as_str().unwrap().contains("-dhcp-range=192.168.50.100,192.168.50.199,255.255.255.0,60m"));
    let (_, st) = e.get("/api/lan/status").await;
    assert_eq!(st["unapplied_changes"], true, "磁盘被手工改过，应提示未应用");
}

#[tokio::test]
async fn leases_endpoint_lists_dnsmasq_leases() {
    let e = env(Duration::from_secs(5)).await;
    assert_eq!(send(&e.app, req("GET", "/api/lan/lease-count", None, None)).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(e.get("/api/lan/lease-count").await.1, json!(0));
    let (s, b) = e.get("/api/lan/leases").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b["leases"].as_array().unwrap().is_empty(), "还没有租约文件时返回空列表");

    let f = e.agent_file("var/lib/misc/ferrite-dnsmasq.leases");
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(&f, "1797340000 02:00:00:00:50:10 192.168.50.10 nas *\n1797340100 02:00:00:00:50:11 192.168.50.123 * *\n").unwrap();
    let (_, b) = e.get("/api/lan/leases").await;
    let l = b["leases"].as_array().unwrap();
    assert_eq!(l.len(), 2, "{b}");
    assert_eq!(e.get("/api/lan/lease-count").await.1, json!(2));
    assert_eq!((l[0]["ip"].as_str(), l[0]["hostname"].as_str()), (Some("192.168.50.10"), Some("nas")));
    assert!(l[1]["hostname"].is_null());
    assert!(b["server_now_unix"].as_i64().unwrap() > 0);
}

#[tokio::test]
async fn agent_down_means_preview_only_and_no_leases() {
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
    let (s, _, pv) = send(&app, req("POST", "/api/lan/preview", Some(&ck), Some(lan50()))).await;
    assert_eq!((s, pv["agent_available"].as_bool(), pv["diff_base"].as_str()), (StatusCode::OK, Some(false), Some("panel_record")));
    let (s, _, b) = send(&app, req("GET", "/api/lan/leases", Some(&ck), None)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{b}");
    let (_, _, saved) = send(&app, req("POST", "/api/lan/save", Some(&ck), Some(lan50()))).await;
    let body = json!({ "acknowledge_risk": true, "revision": saved["revision"] });
    let (s, _, _) = send(&app, crate::tests::post_req("/api/lan/apply", Some(&ck), body)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    let (_, _, st) = send(&app, req("GET", "/api/lan/status", Some(&ck), None)).await;
    assert_eq!((st["agent_available"].as_bool(), st["unapplied_changes"].as_bool()), (Some(false), Some(true)));
}

// ───────────── 契约：panel 渲染的每种 LAN 配置都能过 agent 白名单 ─────────────

#[test]
fn every_rendered_lan_config_passes_agent_allowlist() {
    use ferrite_core::lan::{self, LanConfig, StaticLease};
    use ferrite_proto::{FileWrite, ManagedFile, ReloadAction};

    let mut cfgs = Vec::new();
    let mut c = LanConfig { members: vec!["lan0".into()], ..LanConfig::default() };
    cfgs.push(c.clone());
    c.members = vec!["enp2s0".into(), "enp3s0".into(), "eth4".into()];
    c.dhcp.dns_servers = vec!["223.5.5.5".into(), "119.29.29.29".into(), "1.1.1.1".into(), "8.8.8.8".into()];
    c.dhcp.lease_minutes = 2;
    c.dhcp.static_leases = vec![
        StaticLease { mac: "02:00:00:00:50:10".into(), ip: "192.168.50.10".into(), hostname: "nas".into() },
        StaticLease { mac: "aa:bb:cc:dd:ee:ff".into(), ip: "192.168.50.11".into(), hostname: String::new() },
    ];
    cfgs.push(c.clone());
    c.address = "10.10.0.1/16".into();
    c.dhcp.range_start = "10.10.1.1".into();
    c.dhcp.range_end = "10.10.9.254".into();
    c.dhcp.lease_minutes = 10080;
    c.dhcp.static_leases.clear();
    cfgs.push(c.clone());
    c.dhcp.enabled = false;
    cfgs.push(c.clone());

    for cfg in cfgs {
        let r = lan::render(&cfg);
        // 普通应用，以及“从 192.168.50.1 改过来”的过渡应用，两种都要能过
        let disk_old = lan::render_bridge(&["192.168.50.1/24"]);
        for disk in [None, Some(disk_old.as_str())] {
            let trans = lan::transitional_bridge(&cfg, disk);
            let mut writes = vec![
                FileWrite { file: ManagedFile::LanNetdev, content: r.netdev.clone() },
                FileWrite { file: ManagedFile::LanBridgeNetwork, content: trans.clone().unwrap_or_else(|| r.bridge_network.clone()) },
                FileWrite { file: ManagedFile::LanPortsNetwork, content: r.ports_network.clone() },
            ];
            if let Some(d) = &r.dnsmasq {
                writes.push(FileWrite { file: ManagedFile::LanDnsmasq, content: d.clone() });
            }
            let reload = ReloadAction::Lan {
                members: cfg.members.clone(),
                dhcp: cfg.dhcp.enabled,
                final_bridge: trans.is_some().then(|| r.bridge_network.clone()),
            };
            if let Err(e) = ferrite_agent::validate::build_lan_plan(&writes, &reload) {
                panic!("agent 拒绝了正常渲染的 LAN 配置：{e}\n{cfg:?}\n{:?}", r.dnsmasq);
            }
        }
    }
}

/// 六个网络模块的应用与访客网络等新模块一致：只接受本机或 HTTPS 来源（排除 Tailnet）、
/// 复核当前密码，并与 HTTPS 待确认变更互斥。会话被盗也不能经明文 HTTP 改动网络。
#[tokio::test]
async fn network_apply_requires_protected_source_password_and_no_https_pending() {
    let e = env(Duration::from_secs(30)).await;
    e.save_ok("lan", lan50()).await;
    let (_, cfg) = e.get("/api/lan/config").await;
    let body = |pw: Option<&str>| {
        let mut b = json!({ "acknowledge_risk": true, "revision": cfg["revision"] });
        if let Some(pw) = pw {
            b["password"] = json!(pw);
        }
        b
    };
    let call = |ip: &'static str, b: Value| {
        let app = e.app.clone();
        let ck = e.ck.clone();
        async move { send(&app, crate::tests::req_from("POST", "/api/lan/apply", Some(&ck), Some(b), ip)).await }
    };
    // 局域网明文 HTTP、Tailnet 地址：拒绝
    for ip in ["192.168.50.20", "100.100.1.2"] {
        let (s, _, b) = call(ip, body(Some(crate::tests::ADMIN_PW))).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{ip}: {b}");
    }
    // 本机：缺密码、错密码都拒绝
    assert_eq!(call("127.0.0.1", body(None)).await.0, StatusCode::BAD_REQUEST);
    let (s, _, b) = call("127.0.0.1", body(Some("wrong-password"))).await;
    assert_eq!((s, b["error"].as_str()), (StatusCode::FORBIDDEN, Some("wrong_password")), "{b}");
    // 网络变更待确认时不能应用 HTTPS
    let (s, _, b) = call("127.0.0.1", body(Some(crate::tests::ADMIN_PW))).await;
    assert_eq!((s, b["result"].as_str()), (StatusCode::OK, Some("applied")), "{b}");
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let (s, b) = e.post("/api/tls/save", json!({"mode": "local_ca", "domain": "ferrite.lan", "port": port})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, b) = e.post("/api/tls/apply", json!({})).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(e.decide("lan", "rollback-now", &b_change(&e).await).await.0, StatusCode::OK);
    // HTTPS 待确认时不能应用网络变更
    let (s, b) = e.post("/api/tls/apply", json!({})).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (_, cfg2) = e.get("/api/lan/config").await;
    let b2 = json!({ "acknowledge_risk": true, "revision": cfg2["revision"], "password": crate::tests::ADMIN_PW });
    let (s, _, b) = call("127.0.0.1", b2).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert!(b["message"].as_str().unwrap().contains("HTTPS"), "{b}");
}

async fn b_change(e: &Env) -> Value {
    let (_, st) = e.get("/api/lan/status").await;
    st["pending"]["change_id"].clone()
}
