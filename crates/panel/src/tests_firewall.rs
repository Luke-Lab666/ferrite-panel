//! 防火墙全流程端到端测试：panel 的真实路由 + 进程内启动的真实 agent（假执行、临时目录）。
//! 覆盖：未登录 401、输入校验与跨模块交叉检查、版本号、完整流程、超时/手动回滚、
//! 防锁死预检、跨模块互斥，以及“panel 生成的规格一定能通过 agent 的白名单”。

use std::time::Duration;

use axum::http::StatusCode;
use ferrite_core::firewall::{FirewallConfig, ForwardProto, ForwardRule};
use ferrite_proto::ReloadAction;
use serde_json::{Value, json};

use crate::{
    config::Config,
    tests::{app_with, req, send},
    tests_lan::{Env, env, lan50, lan60, wan_dhcp},
};

const RULES: &str = "etc/ferrite/firewall.nft";
const UNIT: &str = "etc/systemd/system/ferrite-firewall.service";
const LIVE: &str = "fake-nft-live";

fn fw(trusted: &[&str], forwards: Value) -> Value {
    json!({ "trusted_ifaces": trusted, "allow_wan_ping": false, "forwards": forwards })
}

fn web_forward() -> Value {
    json!([{ "name": "网页", "proto": "tcp", "external_port": 8080, "internal_ip": "192.168.50.10", "internal_port": 80 }])
}

fn untouched(e: &Env) -> bool {
    [RULES, UNIT, LIVE].iter().all(|f| !e.agent_file(f).exists())
}

/// WAN 用 eth0（只保存），LAN 用 lan0 + 192.168.50.1/24（已应用并确认：转发目标以生效的 LAN 为准）
async fn base(e: &Env) {
    e.save_ok("wan", wan_dhcp("eth0")).await;
    e.apply_and_confirm_lan(lan50()).await;
}

#[tokio::test]
async fn every_firewall_endpoint_requires_login_and_finished_password_change() {
    let e = env(Duration::from_secs(5)).await;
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
    for (m, uri) in [
        ("GET", "/api/firewall/config"),
        ("GET", "/api/firewall/interfaces"),
        ("GET", "/api/firewall/status"),
        ("GET", "/api/firewall/rule-stats"),
        ("POST", "/api/firewall/preview"),
        ("POST", "/api/firewall/save"),
        ("POST", "/api/firewall/apply"),
        ("POST", "/api/firewall/confirm"),
        ("POST", "/api/firewall/rollback-now"),
    ] {
        let body = if uri.ends_with("/save") || uri.ends_with("/preview") {
            Some(fw(&[], json!([])))
        } else {
            (m == "POST").then(|| json!({ "acknowledge_risk": true, "revision": null, "change_id": 1 }))
        };
        let (s, _, _) = send(&e.app, req(m, uri, None, body.clone())).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "未登录 {m} {uri}");
        let (s, _, b) = send(&app2, req(m, uri, Some(&fresh), body)).await;
        assert_eq!((s, b["error"].as_str()), (StatusCode::FORBIDDEN, Some("password_change_required")), "{m} {uri}");
    }
    assert!(untouched(&e));
    assert!(!e.data_dir.path().join("config/firewall.toml").exists());
}

#[tokio::test]
async fn save_rejects_invalid_and_cross_module_conflicts() {
    let e = env(Duration::from_secs(5)).await;
    // 还没配 LAN：不能有端口转发；LAN 只保存没应用也不行（以实际生效的为准）
    let (s, b) = e.post("/api/firewall/save", fw(&[], web_forward())).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b["message"].as_str().unwrap().contains("还没有配置 LAN"), "{b}");
    e.save_ok("lan", lan50()).await;
    let (s, b) = e.post("/api/firewall/save", fw(&[], web_forward())).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "LAN 未生效时不能转发：{b}");

    base(&e).await;
    let cases: Vec<(&str, Value)> = vec![
        ("WAN 口", fw(&["eth0"], json!([]))),
        ("WAN 口", fw(&["pppoe-wan"], json!([]))),
        ("LAN 网桥成员", fw(&["lan0"], json!([]))),
        ("不合法", fw(&["eth0\" accept"], json!([]))),
        ("不在 LAN 网段", fw(&[], json!([{ "proto": "tcp", "external_port": 80, "internal_ip": "10.0.0.5", "internal_port": 80 }]))),
        ("路由器自己", fw(&[], json!([{ "proto": "tcp", "external_port": 80, "internal_ip": "192.168.50.1", "internal_port": 80 }]))),
        (
            "已被其他转发占用",
            fw(
                &[],
                json!([
                    { "proto": "both", "external_port": 53, "internal_ip": "192.168.50.10", "internal_port": 53 },
                    { "proto": "udp", "external_port": 53, "internal_ip": "192.168.50.11", "internal_port": 53 },
                ]),
            ),
        ),
    ];
    for (want, body) in cases {
        let (s, b) = e.post("/api/firewall/save", body.clone()).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{want}: {b}");
        assert!(b["message"].as_str().unwrap().contains(want), "{want}: {b}");
    }
    // 结构外的字段（想直接塞规则文本）在反序列化阶段就被拒
    let mut evil = fw(&[], json!([]));
    evil["forwards"] = json!([{ "proto": "tcp; flush ruleset", "external_port": 80, "internal_ip": "192.168.50.10", "internal_port": 80 }]);
    assert!(e.post("/api/firewall/save", evil).await.0.is_client_error());
    let evil = json!([{ "proto": "tcp", "external_port": 70000, "internal_ip": "192.168.50.10", "internal_port": 80 }]);
    assert!(e.post("/api/firewall/save", fw(&[], evil)).await.0.is_client_error());

    assert!(untouched(&e));
    assert!(!e.data_dir.path().join("config/firewall.toml").exists());
}

/// 反方向的交叉检查：WAN 不能改用信任网口；LAN 改网段不能让转发目标落到网段外；LAN 不能收编信任网口。
#[tokio::test]
async fn wan_and_lan_respect_saved_firewall() {
    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    e.save_ok("firewall", fw(&["mgmt0"], web_forward())).await;

    let (s, b) = e.post("/api/wan/save", wan_dhcp("mgmt0")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b["message"].as_str().unwrap().contains("信任网口"), "{b}");

    let (s, b) = e.post("/api/lan/save", lan60()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b["message"].as_str().unwrap().contains("网页"), "报错要指出是哪条转发：{b}");
    let (_, pv) = e.post("/api/lan/preview", lan60()).await;
    assert!(pv["issues"].to_string().contains("不在 LAN 网段"), "{pv}");

    let mut c = lan50();
    c["members"] = json!(["lan0", "mgmt0"]);
    let (s, b) = e.post("/api/lan/save", c).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");

    // 停用那条转发后，LAN 就可以改网段了
    let mut f = fw(&["mgmt0"], web_forward());
    f["forwards"][0]["enabled"] = json!(false);
    e.save_ok("firewall", f).await;
    e.save_ok("lan", lan60()).await;
}

#[tokio::test]
async fn full_flow_preview_apply_confirm() {
    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    let (_, cfg) = e.get("/api/firewall/config").await;
    assert!(cfg["config"].is_null());
    let (_, ifs) = e.get("/api/firewall/interfaces").await;
    assert_eq!(ifs["lan_net"], "192.168.50.1/24");
    assert!(ifs["wan_ifaces"].as_array().unwrap().contains(&json!("eth0")));

    let body = fw(&[], web_forward());
    let (_, pv) = e.post("/api/firewall/preview", body.clone()).await;
    assert_eq!((pv["agent_available"].as_bool(), pv["diff_base"].as_str()), (Some(true), Some("disk")), "{pv}");
    let d = pv["diff"][0]["diff"].as_str().unwrap();
    assert!(d.contains("+\t\tiifname != @trusted_ifs meta nfproto ipv4 fib daddr type local tcp dport 8080 dnat ip to 192.168.50.10:80"), "{d}");
    assert!(!d.contains("网页"), "名称不能进规则");
    assert!(!pv["checks"].as_array().unwrap().is_empty());
    assert!(untouched(&e), "预览不能改动系统");

    e.save_ok("firewall", body.clone()).await;
    let (_, st) = e.get("/api/firewall/status").await;
    assert_eq!((st["unapplied_changes"].as_bool(), st["active"].as_bool()), (Some(true), Some(false)), "{st}");

    assert_eq!(e.post("/api/firewall/apply", json!({ "acknowledge_risk": false })).await.0, StatusCode::BAD_REQUEST);
    let (s, b) = e.apply("firewall").await;
    assert_eq!((s, b["result"].as_str()), (StatusCode::OK, Some("applied")), "{b}");
    assert!(e.read(RULES).contains("dnat ip to 192.168.50.10:80"));
    let (_, st) = e.get("/api/firewall/status").await;
    assert_eq!(st["pending"]["module"], "firewall", "{st}");
    assert_eq!(e.apply("firewall").await.0, StatusCode::CONFLICT, "待确认期间不能再应用");

    assert_eq!(e.decide("firewall", "confirm", &b["change_id"]).await.0, StatusCode::OK);
    let (_, st) = e.get("/api/firewall/status").await;
    assert_eq!(st["last"]["kind"], "confirmed");
    assert_eq!(
        (st["has_applied"].as_bool(), st["active"].as_bool(), st["unapplied_changes"].as_bool()),
        (Some(true), Some(true), Some(false)),
        "{st}"
    );
    let (_, pv) = e.post("/api/firewall/preview", body).await;
    assert!(pv["diff"].as_array().unwrap().is_empty(), "{pv}");
}

#[tokio::test]
async fn revision_mismatch_rejects_apply() {
    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    e.save_ok("firewall", fw(&[], json!([]))).await;
    let (_, cfg) = e.get("/api/firewall/config").await;
    e.save_ok("firewall", fw(&[], web_forward())).await;
    let (s, _) = e.post("/api/firewall/apply", json!({ "acknowledge_risk": true, "revision": cfg["revision"] })).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(untouched(&e));
}

#[tokio::test]
async fn timeout_and_manual_rollback_remove_the_table() {
    let e = env(Duration::from_millis(300)).await;
    base(&e).await;
    e.save_ok("firewall", fw(&[], web_forward())).await;
    let (_, b) = e.apply("firewall").await;
    assert_eq!(b["result"], "applied", "{b}");
    assert!(e.agent_file(LIVE).exists());
    tokio::time::sleep(Duration::from_millis(800)).await;
    let (_, st) = e.get("/api/firewall/status").await;
    assert_eq!((st["last"]["kind"].as_str(), st["active"].as_bool()), (Some("rolled_back_timeout"), Some(false)), "{st}");
    assert!(untouched(&e), "第一次启用就回滚：文件、内核表都不能留下");

    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    e.save_ok("firewall", fw(&[], web_forward())).await;
    let (_, b) = e.apply("firewall").await;
    assert_eq!(e.decide("firewall", "rollback-now", &b["change_id"]).await.0, StatusCode::OK);
    let (_, st) = e.get("/api/firewall/status").await;
    assert_eq!(st["last"]["kind"], "rolled_back_manual");
    assert!(untouched(&e));
}

/// 防锁死：有人从某块不在信任区的网卡连着本机 → 预览就能看到失败项，应用被预检拦下。
#[tokio::test]
async fn lockout_preflight_blocks_apply() {
    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    std::fs::write(e.agent_file("fake-inbound-ifaces"), "mgmt0\n").unwrap();
    let body = fw(&[], json!([]));
    let (_, pv) = e.post("/api/firewall/preview", body.clone()).await;
    let checks = pv["checks"].to_string();
    assert!(checks.contains("防锁死") && checks.contains("mgmt0"), "{pv}");
    e.save_ok("firewall", body).await;
    let (_, b) = e.apply("firewall").await;
    assert_eq!((b["result"].as_str(), b["stage"].as_str()), (Some("failed"), Some("preflight")), "{b}");
    assert!(untouched(&e));

    e.save_ok("firewall", fw(&["mgmt0"], json!([]))).await;
    assert_eq!(e.apply("firewall").await.1["result"], "applied");
}

#[tokio::test]
async fn health_failure_rolls_back() {
    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    e.save_ok("firewall", fw(&[], json!([]))).await;
    e.flag("fake-health-fail");
    let (_, b) = e.apply("firewall").await;
    assert_eq!((b["stage"].as_str(), b["rolled_back"].as_bool()), (Some("health"), Some(true)), "{b}");
    assert!(untouched(&e));
}

/// 和 LAN 互斥：防火墙待确认时 LAN 不能应用，也不能在 LAN 页面把防火墙的变更确认掉；反过来一样。
#[tokio::test]
async fn firewall_and_lan_pending_block_each_other() {
    let e = env(Duration::from_secs(30)).await;
    base(&e).await;
    e.save_ok("firewall", fw(&[], json!([]))).await;

    let (_, f) = e.apply("firewall").await;
    assert_eq!(f["result"], "applied", "{f}");
    let (s, b) = e.apply("lan").await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert!(b["message"].as_str().unwrap().contains("防火墙"), "{b}");
    assert_eq!(e.decide("lan", "confirm", &f["change_id"]).await.0, StatusCode::CONFLICT);
    let (_, ls) = e.get("/api/lan/status").await;
    assert_eq!(ls["other_pending"], "firewall");
    assert_eq!(e.decide("firewall", "confirm", &f["change_id"]).await.0, StatusCode::OK);

    let (_, l) = e.apply("lan").await;
    assert_eq!(l["result"], "applied", "{l}");
    let rules_before = e.read(RULES);
    e.save_ok("firewall", fw(&[], web_forward())).await;
    let (s, b) = e.apply("firewall").await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert!(b["message"].as_str().unwrap().contains("LAN"), "{b}");
    assert_eq!(e.read(RULES), rules_before, "防火墙文件不能被动");
    let (_, fs) = e.get("/api/firewall/status").await;
    assert_eq!(fs["other_pending"], "lan");
    assert_eq!(e.decide("firewall", "rollback-now", &l["change_id"]).await.0, StatusCode::CONFLICT);
}

/// 契约：只要通过了 panel 的校验，生成的规格一定能通过 agent 的白名单（两边规则不会漂移）。
#[test]
fn panel_validated_spec_always_passes_agent_whitelist() {
    use ferrite_core::firewall::{FwContext, to_spec, validate};
    let known: Vec<String> = vec!["mgmt0".into(), "eth0".into()];
    let wan: Vec<String> = vec!["eth0".into(), "pppoe-wan".into()];
    let lan: Vec<String> = vec!["lan0".into()];
    let ctx = FwContext { known_ifaces: &known, wan_ifaces: &wan, lan_members: &lan, lan_net: Some("192.168.50.1/24".parse().unwrap()), panel_ports: &[8080], dns_module_on: true };
    let rule = |proto, ext: u16, ip: &str| ForwardRule {
        name: "x".repeat(32),
        proto,
        external_port: ext,
        internal_ip: ip.into(),
        internal_port: 65535,
        enabled: true,
    };
    let cfgs = [
        FirewallConfig::default(),
        FirewallConfig { trusted_ifaces: vec!["mgmt0".into(), "wg0".into(), "a.b-c_d:1".into()], allow_wan_ping: true, forwards: vec![], ..Default::default() },
        FirewallConfig {
            trusted_ifaces: vec![],
            allow_wan_ping: false,
            forwards: (1..=32).map(|p| rule(ForwardProto::Both, p, "192.168.50.254")).collect(),
            ..Default::default()
        },
        FirewallConfig { forwards: vec![rule(ForwardProto::Udp, 65535, "192.168.50.2")], ..Default::default() },
        // 开放端口刚好到上限（Both 算两个），且端口 65535 / 1 这样的边界值
        FirewallConfig {
            open_ports: (0..16u16)
                .map(|i| ferrite_core::firewall::OpenPortRule {
                    name: "x".repeat(32),
                    proto: ForwardProto::Both,
                    port: if i == 0 { 65535 } else { i },
                    enabled: true,
                })
                .collect(),
            ..Default::default()
        },
    ];
    for cfg in cfgs {
        // 这些都是“刚好合法”的边界情况：panel 必须接受，agent 也必须接受
        let issues = validate(&cfg, &ctx);
        assert!(!ferrite_core::wan::has_errors(&issues), "{issues:?}\n{cfg:?}");
        let reload = ReloadAction::Firewall { spec: to_spec(&cfg) };
        ferrite_agent::validate::build_firewall_plan(&[], &reload)
            .unwrap_or_else(|e| panic!("panel 校验通过但 agent 拒绝：{e}\n{cfg:?}"));
    }
}

/// 磁盘上实际生效的 WAN 网卡（哪怕面板里没保存过）也不能设为信任。
#[tokio::test]
async fn effective_wan_on_disk_cannot_be_trusted() {
    let e = env(Duration::from_secs(5)).await;
    let wan = e.agent_file("etc/systemd/network/10-ferrite-wan.network");
    std::fs::create_dir_all(wan.parent().unwrap()).unwrap();
    std::fs::write(&wan, "[Match]\nName=wanx\n\n[Network]\nDHCP=ipv4\n").unwrap();
    let (s, b) = e.post("/api/firewall/save", fw(&["wanx"], json!([]))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b["message"].as_str().unwrap().contains("WAN 口"), "{b}");
}

#[tokio::test]
async fn device_meter_uses_existing_firewall_preview_confirm_and_rollback() {
    let e = env(Duration::from_secs(15)).await;
    base(&e).await;
    let mut cfg = fw(&[], json!([]));
    cfg["traffic_wan"] = json!("lan0");
    assert_eq!(e.post("/api/firewall/save", cfg.clone()).await.0, 400);
    cfg["traffic_wan"] = json!("eth0");
    let (code, preview) = e.post("/api/firewall/preview", cfg.clone()).await;
    assert_eq!(code, 200);
    assert!(preview["diff"].to_string().contains("device_traffic"));
    e.save_ok("firewall", cfg).await;
    assert!(untouched(&e));
    let (_, applied) = e.apply("firewall").await;
    assert_eq!(applied["result"], "applied");
    assert!(e.read(LIVE).contains("update @traffic_down6"));
    assert_eq!(e.decide("firewall", "confirm", &applied["change_id"]).await.0, 200);
    let live = e.read(LIVE);
    e.save_ok("firewall", fw(&[], json!([]))).await;
    let (_, change) = e.apply("firewall").await;
    assert!(!e.read(LIVE).contains("device_traffic"));
    assert_eq!(e.decide("firewall", "rollback-now", &change["change_id"]).await.0, 200);
    assert_eq!(live, e.read(LIVE));
}

#[tokio::test]
async fn rule_stats_follow_confirmed_rules_not_the_draft() {
    let e = env(Duration::from_secs(15)).await;
    base(&e).await;
    let url = "/api/firewall/rule-stats";
    assert_eq!(e.get(url).await.1["enabled"], false);
    let mut cfg = fw(&[], web_forward());
    cfg["rule_stats"] = json!(true);
    cfg["open_ports"] = json!([{"proto":"both","port":40111},{"proto":"udp","port":125,"enabled":false}]);
    let (code, preview) = e.post("/api/firewall/preview", cfg.clone()).await;
    assert_eq!(code, 200);
    assert!(preview["diff"].to_string().contains("fr1:dnat tcp 8080"));
    e.save_ok("firewall", cfg).await;
    assert!(untouched(&e));
    assert_eq!(e.get(url).await.1["enabled"], false);
    let (_, change) = e.apply("firewall").await;
    assert_eq!(change["result"], "applied");
    assert_eq!(e.get(url).await.0, 409);
    assert_eq!(e.decide("firewall", "confirm", &change["change_id"]).await.0, 200);
    let (code, stats) = e.get(url).await;
    assert_eq!(code, 200);
    assert_eq!(stats["simulated"], true);
    let rows = stats["rows"].as_array().unwrap();
    assert_eq!(rows.iter().filter(|r| r["tag"].as_str().unwrap().starts_with("open ")).count(), 2);
    assert!(rows.iter().any(|r| r["tag"] == "dnat tcp 8080 192.168.50.10:80"));
    assert!(!stats.to_string().contains("网页"));
    let old = e.read(LIVE);
    e.save_ok("firewall", fw(&[], json!([]))).await;
    assert_eq!(e.get(url).await.1["enabled"], true);
    let (_, change) = e.apply("firewall").await;
    assert!(!e.read(LIVE).contains("fr1:"));
    assert_eq!(e.decide("firewall", "rollback-now", &change["change_id"]).await.0, 200);
    assert_eq!(old, e.read(LIVE));
    assert_eq!(e.get(url).await.1["enabled"], true);
    let (_, change) = e.apply("firewall").await;
    assert_eq!(e.decide("firewall", "confirm", &change["change_id"]).await.0, 200);
    assert_eq!(e.get(url).await.1["enabled"], false);
}
