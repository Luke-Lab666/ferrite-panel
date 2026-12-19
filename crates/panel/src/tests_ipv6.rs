//! IPv6 全流程端到端测试：panel 的真实路由 + 进程内启动的真实 agent（假执行、临时目录）。
//! 覆盖：未登录 401、输入校验、ULA 固定不变、和防火墙的双向一致（互相带上对方的部分）、
//! 完整流程、超时回滚（防火墙规则一起回去）。

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::tests_lan::{Env, env, lan50, wan_dhcp};

const RADVD: &str = "etc/ferrite/radvd.conf";
const LAN_DROPIN: &str = "etc/systemd/network/21-ferrite-lan-bridge.network.d/20-ferrite-ipv6.conf";
const RULES: &str = "etc/ferrite/firewall.nft";

fn v6(enabled: bool, devices: Value) -> Value {
    json!({ "enabled": enabled, "subnet_id": 0, "pd_prefix_len": null, "ula_prefix": "", "devices": devices })
}

fn nas() -> Value {
    json!([{ "name": "NAS", "enabled": true, "iid": "::211:32ff:fe00:1", "ports": [{ "proto": "tcp", "port": 443 }] }])
}

fn fw() -> Value {
    json!({ "trusted_ifaces": [], "allow_wan_ping": false, "forwards": [] })
}

async fn apply_confirm(e: &Env, module: &str) {
    let (_, b) = e.apply(module).await;
    assert_eq!(b["result"], "applied", "{module}: {b}");
    assert_eq!(e.decide(module, "confirm", &b["change_id"]).await.0, StatusCode::OK);
}

/// WAN、LAN、防火墙都已应用并确认：IPv6 建立在它们之上
async fn base(e: &Env) {
    e.save_ok("wan", wan_dhcp("eth0")).await;
    apply_confirm(e, "wan").await;
    e.apply_and_confirm_lan(lan50()).await;
    e.save_ok("firewall", fw()).await;
    apply_confirm(e, "firewall").await;
}

#[tokio::test]
async fn every_ipv6_endpoint_requires_login() {
    let e = env(Duration::from_secs(5)).await;
    for (m, uri) in [
        ("GET", "/api/ipv6/config"),
        ("GET", "/api/ipv6/status"),
        ("POST", "/api/ipv6/preview"),
        ("POST", "/api/ipv6/save"),
        ("POST", "/api/ipv6/apply"),
        ("POST", "/api/ipv6/confirm"),
        ("POST", "/api/ipv6/rollback-now"),
    ] {
        let body = (m == "POST").then(|| v6(true, json!([])));
        let (s, _, _) = crate::tests::send(&e.app, crate::tests::req(m, uri, None, body)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "未登录 {m} {uri}");
    }
    assert!(!e.data_dir.path().join("config/ipv6.toml").exists());
}

#[tokio::test]
async fn save_rejects_invalid_input() {
    let e = env(Duration::from_secs(5)).await;
    // WAN 还没保存：不能启用
    let (s, b) = e.post("/api/ipv6/save", v6(true, json!([]))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b["message"].as_str().unwrap().contains("WAN"), "{b}");
    // 关着可以保存
    e.save_ok("ipv6", v6(false, json!([]))).await;

    e.save_ok("wan", wan_dhcp("eth0")).await;
    let dev = |iid: &str, port: u16| {
        json!([{ "name": "x", "enabled": true, "iid": iid, "ports": [{ "proto": "tcp", "port": port }] }])
    };
    for (want, body) in [
        ("不合法", v6(true, dev("not-an-address", 80))),
        ("1~65535", v6(true, dev("::1", 0))),
        ("想要的前缀长度", json!({ "enabled": true, "pd_prefix_len": 8, "subnet_id": 0, "ula_prefix": "", "devices": [] })),
    ] {
        let (s, b) = e.post("/api/ipv6/save", body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{want}: {b}");
        assert!(b["message"].as_str().unwrap().contains(want), "{want}: {b}");
    }
    // 结构外的字段 / 类型不对，在反序列化阶段就被拒
    assert!(e.post("/api/ipv6/save", json!({ "enabled": true, "devices": "x" })).await.0.is_client_error());
}

#[tokio::test]
async fn ula_is_generated_once_and_changeable_until_applied() {
    let e = env(Duration::from_secs(5)).await;
    e.save_ok("wan", wan_dhcp("eth0")).await;
    let (s, first) = e.post("/api/ipv6/save", v6(true, json!([]))).await;
    assert_eq!(s, StatusCode::OK, "{first}");
    let ula = first["config"]["ula_prefix"].as_str().unwrap().to_string();
    assert!(ula.starts_with("fd") && ula.ends_with("::"), "{ula}");
    // 留空再保存：沿用第一次生成的
    let (_, again) = e.post("/api/ipv6/save", v6(true, nas())).await;
    assert_eq!(again["config"]["ula_prefix"], json!(ula));
    // 还没应用过：可以换成迁移前路由器用的网段
    let mut mine = v6(true, nas());
    mine["ula_prefix"] = json!("fd00:1:2:3::");
    let (_, second) = e.post("/api/ipv6/save", mine).await;
    assert_eq!(second["config"]["ula_prefix"], json!("fd00:1:2:3::"));
    let (_, cfg) = e.get("/api/ipv6/config").await;
    assert_eq!((cfg["config"]["ula_prefix"].as_str(), cfg["router_ula"].as_str()), (Some("fd00:1:2:3::"), Some("fd00:1:2:3::1")), "{cfg}");
    assert_eq!(cfg["ula_locked"], json!(false));
    // 带 /64、大写、不压缩的写法都统一成网段地址
    let mut with_len = v6(true, nas());
    with_len["ula_prefix"] = json!(" FDDD:8FD6:161B:0001:0:0:0:0/64 ");
    let (s, b) = e.post("/api/ipv6/save", with_len).await;
    assert_eq!((s, b["config"]["ula_prefix"].as_str()), (StatusCode::OK, Some("fddd:8fd6:161b:1::")), "{b}");
    let mut back = v6(true, nas());
    back["ula_prefix"] = json!("fd00:1:2:3::");
    assert_eq!(e.post("/api/ipv6/save", back).await.0, StatusCode::OK);
    // 不合法的直接拒绝，已保存的不变
    for bad in ["2001:db8::", "fd00:1:2:3::5", "abc", "fd00:1:2:3::/48"] {
        let mut b = v6(true, nas());
        b["ula_prefix"] = json!(bad);
        let (s, body) = e.post("/api/ipv6/save", b).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}：{body}");
    }
    assert_eq!(e.get("/api/ipv6/config").await.1["config"]["ula_prefix"], json!("fd00:1:2:3::"));
}

#[tokio::test]
async fn full_flow_applies_ipv6_and_firewall_together_and_firewall_page_keeps_it() {
    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    let rules_before = e.read(RULES);
    assert!(!rules_before.contains("ip6 daddr"), "IPv6 还没启用");

    let (_, saved) = e.post("/api/ipv6/save", v6(true, nas())).await;
    let ula = saved["config"]["ula_prefix"].as_str().unwrap().to_string();
    let (_, pv) = e.post("/api/ipv6/preview", v6(true, nas())).await;
    assert_eq!((pv["agent_available"].as_bool(), pv["diff_base"].as_str()), (Some(true), Some("disk")), "{pv}");
    let files: Vec<&str> = pv["diff"].as_array().unwrap().iter().map(|d| d["file"].as_str().unwrap()).collect();
    for f in ["wan_network", "lan_dropin", "radvd"] {
        assert!(files.contains(&f), "预览缺少 {f}：{pv}");
    }
    assert!(pv["diff"].to_string().contains("ffff:ffff:ffff:ffff"), "防火墙的设备规则也要在预览里：{pv}");
    assert!(pv["radvd_sample"].as_str().unwrap().contains("2001:db8"));
    assert!(!e.agent_file(RADVD).exists(), "预览不能改动系统");

    let (_, st) = e.get("/api/ipv6/status").await;
    assert_eq!(st["unapplied_changes"], json!(true), "{st}");
    let (s, b) = e.apply("ipv6").await;
    assert_eq!((s, b["result"].as_str()), (StatusCode::OK, Some("applied")), "{b}");
    assert!(e.read(RADVD).contains(&format!("prefix {ula}/64")));
    assert!(e.read(LAN_DROPIN).contains("DHCPPrefixDelegation=yes"));
    let rules = e.read(RULES);
    assert!(rules.contains("::211:32ff:fe00:1") && rules.contains("443"), "{rules}");
    assert_eq!(e.decide("ipv6", "confirm", &b["change_id"]).await.0, StatusCode::OK);
    // 应用过之后 ULA 固定：再保存别的网段也沿用已应用的
    let mut other = v6(true, nas());
    other["ula_prefix"] = json!("fd00:9:9:9::");
    let (_, kept) = e.post("/api/ipv6/save", other).await;
    assert_eq!(kept["config"]["ula_prefix"], json!(ula));
    assert_eq!(e.get("/api/ipv6/config").await.1["ula_locked"], json!(true));

    let (_, st) = e.get("/api/ipv6/status").await;
    assert_eq!((st["unapplied_changes"].as_bool(), st["has_applied"].as_bool()), (Some(false), Some(true)), "{st}");
    assert_eq!(st["ipv6"]["configured"], json!(true), "{st}");
    let (_, fst) = e.get("/api/firewall/status").await;
    assert_eq!(fst["unapplied_changes"], json!(false), "防火墙页面也要认得 IPv6 带来的规则：{fst}");

    // 防火墙页面再应用一次：IPv6 的规则不能被覆盖掉
    let mut f = fw();
    f["allow_wan_ping"] = json!(true);
    e.save_ok("firewall", f).await;
    apply_confirm(&e, "firewall").await;
    let rules = e.read(RULES);
    assert!(rules.contains("::211:32ff:fe00:1"), "防火墙应用后设备规则还在：{rules}");
    assert!(rules.contains("icmpv6 type echo-request"), "{rules}");
}

#[tokio::test]
async fn apply_is_refused_until_the_firewall_is_applied_and_in_sync() {
    let e = env(Duration::from_secs(5)).await;
    e.save_ok("wan", wan_dhcp("eth0")).await;
    apply_confirm(&e, "wan").await;
    e.apply_and_confirm_lan(lan50()).await;
    e.save_ok("ipv6", v6(true, json!([]))).await;
    // 防火墙还没有保存
    let (s, b) = e.apply("ipv6").await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b["message"].as_str().unwrap().contains("防火墙"), "{b}");
    // 防火墙保存了但没应用
    e.save_ok("firewall", fw()).await;
    assert_eq!(e.apply("ipv6").await.0, StatusCode::BAD_REQUEST);
    assert!(!e.agent_file(RADVD).exists());
    // 应用防火墙之后才行
    apply_confirm(&e, "firewall").await;
    let (s, b) = e.apply("ipv6").await;
    assert_eq!((s, b["result"].as_str()), (StatusCode::OK, Some("applied")), "{b}");
}

/// 超时不确认：radvd 配置、LAN / WAN 的 IPv6 文件、防火墙规则一起回到应用前
#[tokio::test]
async fn timeout_rolls_back_ipv6_and_firewall_rules_together() {
    let e = env(Duration::from_millis(600)).await;
    base(&e).await;
    let rules_before = e.read(RULES);
    e.save_ok("ipv6", v6(true, nas())).await;
    let (_, b) = e.apply("ipv6").await;
    assert_eq!(b["result"], "applied", "{b}");
    assert_ne!(e.read(RULES), rules_before, "应用后规则里有 IPv6 的部分");
    tokio::time::sleep(Duration::from_millis(1800)).await;

    assert_eq!(e.read(RULES), rules_before);
    assert!(!e.agent_file(RADVD).exists() && !e.agent_file(LAN_DROPIN).exists());
    let (_, st) = e.get("/api/ipv6/status").await;
    assert_eq!(st["last"]["kind"], json!("rolled_back_timeout"), "{st}");
    assert_eq!(st["has_applied"], json!(false), "{st}");
}

/// IPv6 应用后，DNS 页面带上 `ferrite.lan` 的 AAAA（指向 ULA 的 ::1），在重新应用之前显示“有未应用的修改”
#[tokio::test]
async fn dns_page_publishes_the_router_aaaa_after_ipv6_is_applied() {
    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    let dns = json!({
        "enabled": true, "domain": "lan", "router_name": "ferrite", "upstream_mode": "wan",
        "fallback": ["223.5.5.5"], "servers": [], "records": [],
    });
    e.save_ok("dns", dns).await;
    apply_confirm(&e, "dns").await;
    assert!(!e.read("etc/ferrite/dnsmasq-dns.conf").contains("address=/ferrite.lan/"), "IPv6 还没启用");

    let (_, saved) = e.post("/api/ipv6/save", v6(true, json!([]))).await;
    let ula = saved["config"]["ula_prefix"].as_str().unwrap().to_string();
    apply_confirm(&e, "ipv6").await;
    let (_, st) = e.get("/api/dns/status").await;
    assert_eq!(st["unapplied_changes"], json!(true), "{st}");
    apply_confirm(&e, "dns").await;
    let conf = e.read("etc/ferrite/dnsmasq-dns.conf");
    assert!(conf.contains(&format!("address=/ferrite.lan/{ula}1\n")), "{conf}");
    let (_, st) = e.get("/api/dns/status").await;
    assert_eq!(st["unapplied_changes"], json!(false), "{st}");
}

/// LAN 的 dnsmasq 还是旧的 bind-interfaces：不能启用 IPv6（它跟不上地址的变化）
#[tokio::test]
async fn old_lan_binding_blocks_enabling_ipv6() {
    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    let path = e.agent_file("etc/ferrite/dnsmasq-lan.conf");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("bind-dynamic"));
    std::fs::write(&path, text.replace("bind-dynamic", "bind-interfaces")).unwrap();

    let (_, pv) = e.post("/api/ipv6/preview", v6(true, json!([]))).await;
    assert!(pv["issues"].to_string().contains("bind-interfaces"), "{pv}");
    e.save_ok("ipv6", v6(true, json!([]))).await;
    let (s, b) = e.apply("ipv6").await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(!e.agent_file(RADVD).exists());
}

fn lan_device_entry(device: &str) -> Value {
    json!({ "name": "NAS", "enabled": true, "zone": "example.com", "host": "nas", "ipv4": false, "ipv6": true,
            "v4_source": "wan", "v6_source": "lan_device", "device": device,
            "provider": { "kind": "custom", "url": "https://ddns.example.com/u?h={domain}&myip={ip}&k={secret}",
                          "method": "GET", "body": "", "success_keyword": "good", "secret": "custom-Secret-555", "allow_http": false } })
}

fn ddns_cfg(entries: Vec<Value>) -> Value {
    json!({ "interval_min": 5, "v4_query": [], "v6_query": [], "entries": entries })
}

async fn preview_lan_device(e: &Env) -> Value {
    let (s, b) = e.post("/api/ddns/preview", ddns_cfg(vec![lan_device_entry("::211:32ff:fe00:1")])).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b["entries"][0]["items"][0].clone()
}

/// DDNS 新来源“局域网设备”：当前 LAN 前缀 + 设备地址的后 64 位；前缀变了地址跟着变；没有前缀时不更新
#[tokio::test]
async fn ddns_lan_device_source_follows_the_lan_prefix() {
    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    apply_confirm_ipv6_with_prefix(&e, "240e:1:2:3::1/64").await;

    let item = preview_lan_device(&e).await;
    assert_eq!(item["addr"], json!("240e:1:2:3:211:32ff:fe00:1"), "{item}");

    // 重拨换了前缀：地址跟着变
    std::fs::write(e.agent_file("fake-lan-prefixes"), "240e:9:8:7::1/64\n").unwrap();
    assert_eq!(preview_lan_device(&e).await["addr"], json!("240e:9:8:7:211:32ff:fe00:1"));
    // 拿不到前缀（降级）：没有地址，不会更新
    std::fs::write(e.agent_file("fake-lan-prefixes"), "").unwrap();
    let item = preview_lan_device(&e).await;
    assert_eq!((item["addr"].clone(), item["action"].clone()), (Value::Null, json!("no_addr")), "{item}");
    assert!(item["addr_note"].as_str().unwrap().contains("前缀"), "{item}");
}

#[tokio::test]
async fn ddns_lan_device_source_is_validated() {
    let e = env(Duration::from_secs(5)).await;
    for (device, want) in [("", "后 64 位"), ("not-an-address", "后 64 位")] {
        let (s, b) = e.post("/api/ddns/save", ddns_cfg(vec![lan_device_entry(device)])).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
        assert!(b["message"].as_str().unwrap().contains(want), "{b}");
    }
    // IPv4 没有这个来源
    let mut v4 = lan_device_entry("::1");
    v4["ipv4"] = json!(true);
    v4["v4_source"] = json!("lan_device");
    let (s, b) = e.post("/api/ddns/save", ddns_cfg(vec![v4])).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    assert!(b["message"].as_str().unwrap().contains("只能用于 IPv6"), "{b}");
    e.save_ok("ddns", ddns_cfg(vec![lan_device_entry("::211:32ff:fe00:1")])).await;
}

/// 先让 br-lan 上有这个前缀，再应用 IPv6（应用时 agent 会把前缀记进监视状态）
async fn apply_confirm_ipv6_with_prefix(e: &Env, addr: &str) {
    std::fs::write(e.agent_file("fake-lan-prefixes"), format!("{addr}\n")).unwrap();
    e.save_ok("ipv6", v6(true, json!([]))).await;
    apply_confirm(e, "ipv6").await;
}

/// 拿到前缀后 radvd.conf 里多了前缀块（agent 自动维护），这不算“未应用的改动”；预览也不该把它列成差异
#[tokio::test]
async fn isp_prefix_in_radvd_is_not_an_unapplied_change() {
    let e = env(Duration::from_secs(30)).await;
    base(&e).await;
    apply_confirm_ipv6_with_prefix(&e, "240e:9:8:7::1/64").await;
    assert!(e.read("etc/ferrite/radvd.conf").contains("prefix 240e:9:8:7::/64"), "agent 应已按前缀渲染");
    let (_, st) = e.get("/api/ipv6/status").await;
    assert_eq!(st["unapplied_changes"], json!(false), "{st}");
    let (_, pv) = e.post("/api/ipv6/preview", v6(true, json!([]))).await;
    assert!(!pv["diff"].as_array().unwrap().iter().any(|d| d["file"] == "radvd"), "{pv}");
}

/// 前缀变化：面板发现后记一条审计并唤醒 DDNS，同一次变化只记一次
#[tokio::test]
async fn prefix_change_is_audited_once() {
    let e = env(Duration::from_secs(5)).await;
    base(&e).await;
    // IPv6 还没启用：什么都不记
    assert!(!crate::ipv6_run::check(&e.state).await.unwrap());
    apply_confirm_ipv6_with_prefix(&e, "240e:1:2:3::1/64").await;
    assert!(crate::ipv6_run::check(&e.state).await.unwrap(), "拿到前缀算一次变化");
    assert!(!crate::ipv6_run::check(&e.state).await.unwrap(), "同一次变化不重复记");
    let n: i64 = e
        .state
        .db
        .call(|c| c.query_row("SELECT COUNT(*) FROM audit_log WHERE action = 'ipv6_prefix_changed'", [], |r| r.get(0)))
        .await
        .unwrap();
    assert_eq!(n, 1);
    assert_eq!(crate::audit_log::classify("ipv6_prefix_changed"), ("system", "ok", Some("ipv6")));
}

/// 只在临时目录里模拟 ISP 分配前缀和防火墙超时。验证后台入队，无需打开状态页。
#[tokio::test]
async fn bark_prefix_and_firewall_rollback_are_independent() {
    let e = env(Duration::from_secs(1)).await;
    base(&e).await;
    e.save_ok("bark", json!({"enabled":true,"devices":[
        {"name":"甲","server":"https://example.test","device_key":"phone-a","events":["ipv6"]},
        {"name":"乙","server":"https://example.test","device_key":"phone-b","events":["rollback"]}
    ]})).await;
    apply_confirm_ipv6_with_prefix(&e, "240e:1:2:3::1/64").await;
    assert!(crate::ipv6_run::check(&e.state).await.unwrap());
    assert!(!crate::ipv6_run::check(&e.state).await.unwrap());
    let before = e.read(RULES);
    let mut config = fw();
    config["allow_wan_ping"] = json!(true);
    e.save_ok("firewall", config).await;
    assert_eq!(e.apply("firewall").await.1["result"], "applied");
    assert_ne!(e.read(RULES), before);
    tokio::time::sleep(Duration::from_millis(1600)).await;
    crate::bark_events::check(&e.state).await.unwrap();
    assert_eq!(e.read(RULES), before);
    let (_, rows) = e.get("/api/bark/history").await;
    assert_eq!(rows.as_array().unwrap().len(), 2, "{rows}");
    assert_eq!(rows[0]["device"], "乙");
    assert!(rows[0]["summary"].as_str().unwrap().contains("防火墙"));
    assert_eq!(rows[1]["device"], "甲");
    assert_eq!(rows[1]["title"], "IPv6 前缀变化");
    assert!(!rows.to_string().contains("240e:"));
}
