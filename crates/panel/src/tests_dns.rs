//! DNS 全流程端到端测试：panel 的真实路由 + 进程内启动的真实 agent（假执行、临时目录）。
//! 覆盖：未登录 401、输入校验、和 LAN / WAN 的双向交叉检查、版本号、完整流程（含上游状态）、
//! 超时 / 手动回滚、跨模块互斥，以及“panel 生成的规格一定能通过 agent 的白名单”。

use std::time::Duration;

use axum::http::StatusCode;
use ferrite_core::dns::{DnsConfig, DnsContext, DnsRecord, UpstreamMode};
use ferrite_proto::ReloadAction;
use serde_json::{Value, json};

use crate::tests_lan::{Env, env, lan50, wan_dhcp};

const DNS: &str = "etc/ferrite/dnsmasq-dns.conf";
const FALLBACK: &str = "etc/ferrite/dns-fallback.conf";
const LAN_CONF: &str = "etc/ferrite/dnsmasq-lan.conf";

fn dns(enabled: bool, mode: &str, records: Value) -> Value {
    json!({
        "enabled": enabled,
        "domain": "lan",
        "router_name": "ferrite",
        "upstream_mode": mode,
        "fallback": ["223.5.5.5"],
        "servers": ["1.1.1.1"],
        "records": records,
    })
}

fn nas() -> Value {
    json!([{ "name": "nas", "ip": "192.168.50.20" }])
}

fn lan_router_dns() -> Value {
    let mut l = lan50();
    l["dhcp"]["dns_router"] = json!(true);
    l
}

/// LAN 已应用并确认（DHCP 开），DNS 文件是“关闭”的默认文件
async fn base(e: &Env) {
    e.save_ok("wan", wan_dhcp("eth0")).await;
    e.apply_and_confirm_lan(lan50()).await;
    assert!(e.read(DNS).ends_with("port=0\n"), "LAN 应用时应补上 DNS 关闭的默认文件");
}

async fn apply_confirm(e: &Env, module: &str) {
    let (_, b) = e.apply(module).await;
    assert_eq!(b["result"], "applied", "{module}: {b}");
    assert_eq!(e.decide(module, "confirm", &b["change_id"]).await.0, StatusCode::OK);
}

#[tokio::test]
async fn every_dns_endpoint_requires_login() {
    let e = env(Duration::from_secs(5)).await;
    for (m, uri) in [
        ("GET", "/api/dns/config"),
        ("GET", "/api/dns/listeners"),
        ("GET", "/api/dns/status"),
        ("POST", "/api/dns/preview"),
        ("POST", "/api/dns/save"),
        ("POST", "/api/dns/apply"),
        ("POST", "/api/dns/confirm"),
        ("POST", "/api/dns/rollback-now"),
    ] {
        let body = (m == "POST").then(|| dns(true, "wan", json!([])));
        let (s, _, _) = crate::tests::send(&e.app, crate::tests::req(m, uri, None, body)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "未登录 {m} {uri}");
    }
    assert!(!e.data_dir.path().join("config/dns.toml").exists());
}

#[tokio::test]
async fn listeners_do_not_return_addresses_or_touch_configuration() {
    let e = env(Duration::from_secs(5)).await;
    let line = r#"UNCONN 0 0 192.0.2.1:53 0.0.0.0:* users:(("AdGuardHome",pid=42,fd=1))"#;
    std::fs::write(e.agent_file("fake-dns-udp"), line).unwrap();
    std::fs::write(e.agent_file("fake-dns-tcp"), line.replace("AdGuardHome", "private-service")).unwrap();
    let (code, result) = e.get("/api/dns/listeners").await;
    assert_eq!(code, 200);
    assert_eq!(result, json!({"udp":["adguard_home"],"tcp":["other"],"simulated":true}));
    assert!(!e.agent_file(DNS).exists() && !e.agent_file(LAN_CONF).exists());
    assert!(!e.data_dir.path().join("config/dns.toml").exists());
    assert!(!e.agent_file("fake-actions.log").exists());
}

#[tokio::test]
async fn save_rejects_invalid_input_and_requires_dhcp() {
    let e = env(Duration::from_secs(5)).await;
    // LAN 还没生效：DNS 不能启用（关着可以保存）
    let (s, b) = e.post("/api/dns/save", dns(true, "wan", json!([]))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b["message"].as_str().unwrap().contains("DHCP"), "{b}");
    e.save_ok("dns", dns(false, "wan", json!([]))).await;

    base(&e).await;
    let mut cases: Vec<(&str, Value)> = vec![
        ("本地域", json!({ "domain": "la n" })),
        ("路由器名称", json!({ "router_name": "a.b" })),
        ("死循环", json!({ "upstream_mode": "manual", "servers": ["192.168.50.1"] })),
        ("不能带端口", json!({ "upstream_mode": "manual", "servers": ["1.1.1.1#53"] })),
        ("至少要填一个", json!({ "upstream_mode": "manual", "servers": [] })),
        ("不合法", json!({ "records": [{ "name": "nas\nserver=/x/1.1.1.1", "ip": "192.168.50.20" }] })),
        ("不是合法的 IP", json!({ "records": [{ "name": "nas", "ip": "192.168.50.20,10.0.0.1" }] })),
        ("路由器自己的名字", json!({ "records": [{ "name": "ferrite", "ip": "192.168.50.2" }] })),
    ];
    for (want, patch) in cases.drain(..) {
        let mut body = dns(true, "wan", nas());
        for (k, v) in patch.as_object().unwrap() {
            body[k] = v.clone();
        }
        let (s, b) = e.post("/api/dns/save", body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{want}: {b}");
        assert!(b["message"].as_str().unwrap().contains(want), "{want}: {b}");
    }
    // 结构外的字段 / 类型不对，在反序列化阶段就被拒
    assert!(e.post("/api/dns/save", json!({ "enabled": true, "records": "conf-file=/x" })).await.0.is_client_error());
    assert!(e.post("/api/dns/save", json!({ "enabled": true, "upstream_mode": "raw" })).await.0.is_client_error());
    assert!(e.read(DNS).ends_with("port=0\n"), "保存不改系统");
}

#[tokio::test]
async fn full_flow_preview_apply_confirm_and_upstream_status() {
    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    let (_, cfg) = e.get("/api/dns/config").await;
    assert!(cfg["config"].is_null() && cfg["suggested"]["enabled"] == true, "{cfg}");

    let body = dns(true, "wan", nas());
    let (_, pv) = e.post("/api/dns/preview", body.clone()).await;
    assert_eq!((pv["agent_available"].as_bool(), pv["diff_base"].as_str()), (Some(true), Some("disk")), "{pv}");
    let diffs = pv["diff"].to_string();
    assert!(diffs.contains("+port=53") && diffs.contains("+host-record=nas.lan,192.168.50.20"), "{diffs}");
    assert!(diffs.contains("dns_fallback") && diffs.contains("+nameserver 223.5.5.5"), "{diffs}");
    assert!(pv["checks"].to_string().contains("LAN 的 dnsmasq 配置是新格式"), "{pv}");
    assert!(e.read(DNS).ends_with("port=0\n"), "预览不能改动系统");

    e.save_ok("dns", body.clone()).await;
    let (_, st) = e.get("/api/dns/status").await;
    assert_eq!((st["unapplied_changes"].as_bool(), st["active"].as_bool()), (Some(true), Some(false)), "{st}");
    assert_eq!(st["router_ip"], "192.168.50.1");
    assert_eq!(st["upstream"]["source"], "off");

    assert_eq!(e.post("/api/dns/apply", json!({ "acknowledge_risk": false })).await.0, StatusCode::BAD_REQUEST);
    let (_, b) = e.apply("dns").await;
    assert_eq!(b["result"], "applied", "{b}");
    assert!(e.read(DNS).contains("port=53\n") && e.read(FALLBACK) == "nameserver 223.5.5.5\n");
    let (_, st) = e.get("/api/dns/status").await;
    assert_eq!(st["pending"]["module"], "dns", "{st}");
    assert_eq!(e.decide("dns", "confirm", &b["change_id"]).await.0, StatusCode::OK);

    let (_, st) = e.get("/api/dns/status").await;
    assert_eq!(st["last"]["kind"], "confirmed");
    assert_eq!((st["active"].as_bool(), st["unapplied_changes"].as_bool()), (Some(true), Some(false)), "{st}");
    // WAN 只保存没应用（磁盘上没有 WAN）：用备用
    assert_eq!(st["upstream"]["source"], "fallback", "{st}");
    assert_eq!(st["upstream"]["servers"], json!(["223.5.5.5"]));
    let (_, pv) = e.post("/api/dns/preview", body).await;
    assert!(pv["diff"].as_array().unwrap().is_empty(), "{pv}");
}

/// 双向交叉检查：
/// - LAN 选“路由器自己”要求 DNS 已生效；DNS 在用时 LAN 不能关 DHCP；
/// - 设备在用路由器 DNS 时，DNS 不能被关掉。
#[tokio::test]
async fn lan_and_dns_cross_checks_in_both_directions() {
    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    let (s, b) = e.post("/api/lan/save", lan_router_dns()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b["message"].as_str().unwrap().contains("DNS 页面启用并应用"), "{b}");

    e.save_ok("dns", dns(true, "wan", json!([]))).await;
    // 只保存没应用也不行：以实际生效的为准
    assert_eq!(e.post("/api/lan/save", lan_router_dns()).await.0, StatusCode::BAD_REQUEST);
    apply_confirm(&e, "dns").await;
    e.save_ok("lan", lan_router_dns()).await;
    apply_confirm(&e, "lan").await;
    assert!(e.read(LAN_CONF).contains("dhcp-option=option:dns-server,0.0.0.0\n"));
    assert!(e.read(DNS).contains("port=53\n"), "LAN 再应用不能动 DNS 文件");

    // 设备在用路由器 DNS：DNS 不能关
    let (s, b) = e.post("/api/dns/save", dns(false, "wan", json!([]))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b["message"].as_str().unwrap().contains("路由器自己"), "{b}");

    // DNS 在用：LAN 不能关 DHCP
    let mut off = lan50();
    off["dhcp"]["enabled"] = json!(false);
    let (s, b) = e.post("/api/lan/save", off).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b["message"].as_str().unwrap().contains("先到 DNS 页面关闭 DNS"), "{b}");

    // 按顺序退回：LAN 改回手动 DNS → 关 DNS → 关 DHCP
    e.save_ok("lan", lan50()).await;
    apply_confirm(&e, "lan").await;
    e.save_ok("dns", dns(false, "wan", json!([]))).await;
    apply_confirm(&e, "dns").await;
    let mut off = lan50();
    off["dhcp"]["enabled"] = json!(false);
    e.save_ok("lan", off).await;
}

/// PPPoE 没开“使用运营商 DNS”：跟随 WAN 时提醒（不阻止）。
#[tokio::test]
async fn pppoe_without_peer_dns_is_a_warning() {
    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    let ppp = json!({
        "mode": "pppoe", "iface": "eth0", "username": "u", "password": "p", "mtu": 1492,
        "service_name": null, "use_peer_dns": false
    });
    e.save_ok("wan", ppp).await;
    let (s, b) = e.post("/api/dns/save", dns(true, "wan", json!([]))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b["issues"].to_string().contains("使用运营商 DNS"), "{b}");
    let (s, b) = e.post("/api/dns/save", dns(true, "manual", json!([]))).await;
    assert!(s == StatusCode::OK && !b["issues"].to_string().contains("使用运营商 DNS"), "手动模式不提醒：{b}");
}

#[tokio::test]
async fn revision_mismatch_rejects_apply() {
    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    e.save_ok("dns", dns(true, "wan", json!([]))).await;
    let (_, cfg) = e.get("/api/dns/config").await;
    e.save_ok("dns", dns(true, "manual", json!([]))).await;
    let (s, _) = e.post("/api/dns/apply", json!({ "acknowledge_risk": true, "revision": cfg["revision"] })).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(e.read(DNS).ends_with("port=0\n"));
}

#[tokio::test]
async fn timeout_manual_rollback_and_health_failure_restore_dns_off() {
    let e = env(Duration::from_millis(300)).await;
    base(&e).await;
    let before = e.read(DNS);
    e.save_ok("dns", dns(true, "wan", nas())).await;
    let (_, b) = e.apply("dns").await;
    assert_eq!(b["result"], "applied", "{b}");
    tokio::time::sleep(Duration::from_millis(800)).await;
    let (_, st) = e.get("/api/dns/status").await;
    assert_eq!((st["last"]["kind"].as_str(), st["active"].as_bool()), (Some("rolled_back_timeout"), Some(false)), "{st}");
    assert_eq!(e.read(DNS), before);
    assert!(!e.agent_file(FALLBACK).exists());

    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    e.save_ok("dns", dns(true, "manual", json!([]))).await;
    let (_, b) = e.apply("dns").await;
    assert_eq!(e.decide("dns", "rollback-now", &b["change_id"]).await.0, StatusCode::OK);
    let (_, st) = e.get("/api/dns/status").await;
    assert_eq!(st["last"]["kind"], "rolled_back_manual");
    assert!(e.read(DNS).ends_with("port=0\n"));

    e.flag("fake-health-fail");
    let (_, b) = e.apply("dns").await;
    assert_eq!((b["stage"].as_str(), b["rolled_back"].as_bool()), (Some("health"), Some(true)), "{b}");
    assert!(e.read(DNS).ends_with("port=0\n"));
}

/// 和其他模块互斥：DNS 待确认时 LAN 不能应用，也不能在 LAN 页面确认 DNS 的变更。
#[tokio::test]
async fn dns_and_lan_pending_block_each_other() {
    let e = env(Duration::from_secs(30)).await;
    base(&e).await;
    e.save_ok("dns", dns(true, "wan", json!([]))).await;
    let (_, d) = e.apply("dns").await;
    assert_eq!(d["result"], "applied", "{d}");
    let (s, b) = e.apply("lan").await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert!(b["message"].as_str().unwrap().contains("DNS"), "{b}");
    assert_eq!(e.decide("lan", "confirm", &d["change_id"]).await.0, StatusCode::CONFLICT);
    let (_, ls) = e.get("/api/lan/status").await;
    assert_eq!(ls["other_pending"], "dns");
    assert_eq!(e.decide("dns", "confirm", &d["change_id"]).await.0, StatusCode::OK);
}

/// 契约：只要通过了 panel 的校验，生成的规格一定能通过 agent 的白名单（两边规则不会漂移）。
#[test]
fn panel_validated_spec_always_passes_agent_whitelist() {
    use ferrite_core::dns::{to_spec, validate};
    let ctx = DnsContext { lan_net: Some("192.168.50.1/24".parse().unwrap()), lan_dhcp: true, ..Default::default() };
    let rec = |n: &str, ip: &str| DnsRecord { name: n.into(), ip: ip.into() };
    let long = "a".repeat(63);
    let cfgs = [
        DnsConfig::default(),
        DnsConfig { enabled: true, fallback: vec![], ..Default::default() },
        DnsConfig {
            enabled: true,
            domain: "home.arpa".into(),
            router_name: "r-1".into(),
            upstream_mode: UpstreamMode::Manual,
            servers: vec!["1.1.1.1".into(), "2606:4700::1111".into(), "8.8.8.8".into(), "9.9.9.9".into()],
            records: vec![rec(&long, "192.168.50.254"), rec("v6", "2001:db8::1"), rec("v6", "192.168.50.3"), rec("x.y.z", "10.1.2.3")],
            ..Default::default()
        },
        DnsConfig {
            enabled: true,
            records: (0..256).map(|i| rec(&format!("h{i}"), &format!("192.168.50.{}", i % 250 + 2))).collect(),
            ..Default::default()
        },
    ];
    for cfg in cfgs {
        let cfg = cfg.normalized();
        let issues = validate(&cfg, &ctx);
        assert!(!ferrite_core::wan::has_errors(&issues), "{issues:?}\n{cfg:?}");
        let reload = ReloadAction::Dns { spec: to_spec(&cfg) };
        ferrite_agent::validate::build_request_plan(&[], &reload)
            .unwrap_or_else(|e| panic!("panel 校验通过但 agent 拒绝：{e}\n{cfg:?}"));
    }
}
