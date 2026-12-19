//! 管理员按需核对已保存的网络意图和本机运行状态。无外部探测、写入、定时任务或新增 agent 权限。
use crate::{api_lan, api_wan, auth::AuthedUser, db::now_secs, error::ApiError, health::output, state::AppState};
use axum::{Json, extract::State};
use ferrite_core::{
    lan::LanConfig,
    wan::{ModemAccess, WanConfig},
};
use ferrite_proto::{LAN_BRIDGE, PPPOE_IFNAME, firewall::valid_iface_name};
use serde_json::{Value, json};
use std::{collections::BTreeSet, net::Ipv4Addr};
use tokio::sync::Semaphore;

const UNITS: &[&str] = &["ferrite-pppoe", "ferrite-dnsmasq", "nginx", "docker", "smbd", "ferrite-nas-smb"];
static READS: Semaphore = Semaphore::const_new(2);

fn units(raw: Option<&str>) -> Value {
    // systemctl 仅列出已加载的单元，未列出不能直接判断为未安装。
    let mut result = json!({});
    for &unit in UNITS {
        let name = format!("{unit}.service");
        let state = raw.and_then(|s| {
            s.lines().find_map(|line| {
                let mut fields = line.split_whitespace();
                if fields.next()? != name {
                    return None;
                }
                match fields.nth(1)? {
                    s @ ("active" | "inactive" | "activating" | "deactivating" | "reloading" | "failed") => Some(s),
                    _ => None,
                }
            })
        });
        result[unit] = json!(state);
    }
    result
}

fn primary(raw: &str) -> Option<&str> {
    // 多条同优先级出口及多路径路由不推测使用哪一条。
    let mut best = None;
    let mut chosen = None;
    for row in raw.lines() {
        let mut fields = row.split_whitespace();
        if fields.next()? != "default" {
            continue;
        }
        let words: Vec<_> = fields.collect();
        let value = |key| words.windows(2).find(|p| p[0] == key).map(|p| p[1]);
        let metric = value("metric").unwrap_or("0").parse::<u32>().ok()?;
        if best.is_none_or(|m| m > metric) {
            best = Some(metric);
            chosen = value("dev")
                .filter(|name| valid_iface_name(name) && !words.contains(&"nexthop") && !words.contains(&"linkdown"));
        } else if best == Some(metric) {
            chosen = None;
        }
    }
    chosen
}

fn queue(raw: &str) -> Option<Value> {
    let rows: Vec<Value> = serde_json::from_str(raw).ok()?;
    let root = rows.iter().find(|r| r["root"] == true)?;
    let kind = match root["kind"].as_str()? {
        "cake" => "cake",
        "noqueue" => "none",
        _ => "other",
    };
    let opts = &root["options"];
    let bytes = opts["bandwidth"].as_u64().or_else(|| opts["bandwidth64"].as_u64());
    let bps = bytes.filter(|v| kind == "cake" && *v > 0).and_then(|v| v.checked_mul(8));
    Some(json!({"kind":kind,"bps":bps}))
}

// 地址、网关、账号及网卡标识不写日志。只返回是否有地址、是否匹配和网桥成员数量。
fn has_address(rows: &[Value], name: &str, wanted: Option<&str>) -> Option<bool> {
    let Some(row) = rows.iter().find(|r| r["ifname"] == name) else { return Some(false) };
    let addresses = row["addr_info"].as_array()?;
    Some(addresses.iter().any(|a| {
        let Some(ip) = a["local"].as_str().and_then(|v| v.parse::<Ipv4Addr>().ok()) else { return false };
        a["family"] == "inet"
            && a["scope"] == "global"
            && !ip.is_unspecified()
            && !ip.is_loopback()
            && wanted.is_none_or(|w| a["prefixlen"].as_u64().is_some_and(|n| format!("{ip}/{n}") == w))
    }))
}

fn network(wan: Option<&WanConfig>, lan: Option<&LanConfig>, rows: Option<&[Value]>, exit: Option<&str>) -> Value {
    let internet = wan.map(|w| {
        let (mode, name, address, modem) = match w {
            WanConfig::Dhcp { iface, .. } => ("dhcp", iface.as_str(), None, None),
            WanConfig::Static { iface, address, .. } => ("static", iface.as_str(), Some(address.as_str()), None),
            WanConfig::Pppoe { modem, .. } => ("pppoe", PPPOE_IFNAME, None, modem.as_ref()),
        };
        let modem_address = modem.and_then(|m| {
            rows.and_then(|r| {
                has_address(
                    r,
                    w.iface(),
                    match m {
                        ModemAccess::Static { address } => Some(address.as_str()),
                        ModemAccess::Dhcp => None,
                    },
                )
            })
        });
        json!({
            "mode":mode, "default_matches":exit.map(|dev| dev==name),
            "address":rows.and_then(|r| has_address(r,name,address)),
            "modem":modem.map(|m| match m {ModemAccess::Static { .. } => "static", ModemAccess::Dhcp => "dhcp"}),
            "modem_address":modem_address
        })
    });
    let local = lan.map(|l| {
        let members = rows.map(|all| {
            all.iter()
                .filter(|v| v["master"] == LAN_BRIDGE)
                .filter_map(|v| v["ifname"].as_str())
                .collect::<BTreeSet<_>>()
        });
        let expected = l.members.iter().map(String::as_str).collect::<BTreeSet<_>>();
        json!({
            "address":rows.and_then(|r|has_address(r,LAN_BRIDGE,Some(&l.address))),
            "members":members.as_ref().map(BTreeSet::len),
            "members_match":members.map(|actual| actual==expected),
            "dhcp":l.dhcp.enabled
        })
    });
    json!({"wan":internet,"lan":local})
}

pub async fn read(State(st): State<AppState>, _: AuthedUser) -> Result<Json<Value>, ApiError> {
    let _permit = READS.try_acquire().map_err(|_| ApiError::TooManyRequests { retry_after: 3 })?;
    let (wan, lan) = tokio::join!(api_wan::load_saved(&st.cfg), api_lan::load_saved(&st.cfg));
    let (routes, addresses, services) = if cfg!(target_os = "linux") {
        let mut args = vec!["list-units", "--plain", "--all", "--no-legend", "--no-pager", "--type=service"];
        let names: Vec<_> = UNITS.iter().map(|s| format!("{s}.service")).collect();
        args.extend(names.iter().map(String::as_str));
        tokio::join!(
            output("/usr/sbin/ip", &["-o", "-4", "route", "show", "default"]),
            // 网桥成员通常没有自己的 IPv4 地址，不能只列有 IPv4 的接口。
            output("/usr/sbin/ip", &["-j", "addr", "show"]),
            output("/usr/bin/systemctl", &args)
        )
    } else {
        (None, None, None)
    };
    let exit = routes.as_deref().and_then(primary);
    let root_queue = if let Some(dev) = exit {
        output("/usr/sbin/tc", &["-j", "qdisc", "show", "dev", dev]).await.as_deref().and_then(queue)
    } else {
        None
    };
    let rows = addresses.and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok());
    let mut result = network(
        wan.as_ref().ok().and_then(Option::as_ref),
        lan.as_ref().ok().and_then(Option::as_ref),
        rows.as_deref(),
        exit,
    );
    result["services"] = units(services.as_deref());
    result["config_error"] = json!({"wan":wan.is_err(),"lan":lan.is_err()});
    result["route_read"] = json!(routes.is_some());
    result["exit"] = json!(exit);
    result["queue"] = json!(root_queue);
    if let Ok(policy) = crate::api_policy::read(&st).await {
        result["policy"] = json!({
            "active":policy.active, "rules":policy.config.rules.len(),
            "cake_mbps":policy.config.cake_mbps, "on_exit":exit.map(|n| n == policy.config.wan)
        });
    }
    {
        let notifications = st.bark.config.read().await;
        result["notifications"] = json!({"enabled":notifications.enabled, "devices":notifications.devices.len()});
    }
    result["traffic"] = st.traffic.book.lock().await.summary(now_secs());
    Ok(Json(result))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn default_must_be_unambiguous_and_safe() {
        assert_eq!(primary("default via 192.0.2.1 dev eth0 metric 60\ndefault dev pppoe-wan"), Some("pppoe-wan"));
        for v in [
            "",
            "default dev eth0\ndefault dev eth1",
            "default dev -help",
            "default dev wlan0 linkdown",
            "default nexthop via 192.0.2.1 dev eth0 nexthop via 192.0.2.2 dev eth1",
            "default dev eth0 metric xxx",
        ] {
            assert!(primary(v).is_none());
        }
    }

    #[test]
    fn service_and_bandwidth_summaries_only_include_allowlisted_values() {
        let result = units(Some(
            "docker.service loaded active running text\nsmbd.service loaded failed failed text\nunknown.service loaded active running text",
        ));
        assert_eq!(result["docker"], "active");
        assert_eq!(result["smbd"], "failed");
        assert!(result["nginx"].is_null() && result.get("unknown").is_none());
        let q = queue(r#"[{"kind":"cake","root":true,"options":{"bandwidth":5000000,"extra":"test"}}]"#).unwrap();
        assert_eq!(q, json!({"kind":"cake","bps":40000000}));
        assert!(queue("[]").is_none());
        assert!(
            queue(r#"[{"kind":"cake","root":true,"options":{"bandwidth":18446744073709551615}}]"#).unwrap()["bps"]
                .is_null()
        );
    }

    #[test]
    fn gateway_and_lan_are_checked_without_revealing_addresses_or_credentials() {
        let wan = WanConfig::Pppoe {
            iface: "wan0".into(),
            username: "fixture-user".into(),
            password: "fixture-secret".into(),
            mtu: 1492,
            service_name: None,
            use_peer_dns: true,
            modem: Some(ModemAccess::Dhcp),
        };
        let lan = LanConfig {
            members: vec!["lan1".into(), "lan0".into()],
            address: "192.0.2.1/24".into(),
            ..Default::default()
        };
        let addr = |iface, ip| json!({"ifname":iface,"addr_info":[{"family":"inet","scope":"global","local":ip,"prefixlen":24}]});
        let rows = [
            addr("br-lan", "192.0.2.1"),
            addr("wan0", "192.0.2.2"),
            addr(PPPOE_IFNAME, "198.51.100.5"),
            json!({"ifname":"lan0","master":"br-lan"}),
            json!({"ifname":"lan1","master":"br-lan"}),
        ];
        let v = network(Some(&wan), Some(&lan), Some(&rows), Some(PPPOE_IFNAME));
        assert_eq!(
            v["wan"],
            json!({"mode":"pppoe","default_matches":true,"address":true,"modem":"dhcp","modem_address":true})
        );
        assert_eq!(v["lan"]["members_match"], true);
        assert_eq!(v["lan"]["address"], true);
        for fragment in ["192.0.", "198.51.", "fixture", "wan0", "lan1"] {
            assert!(!v.to_string().contains(fragment));
        }
        let mismatch = network(Some(&wan), Some(&lan), Some(&rows[1..4]), Some("wan0"));
        assert_eq!(mismatch["wan"]["default_matches"], false);
        assert_eq!(mismatch["lan"]["members_match"], false);
        assert_eq!(mismatch["lan"]["address"], false);
        let unreadable = network(Some(&wan), Some(&lan), None, None);
        assert!(unreadable["wan"]["address"].is_null() && unreadable["lan"]["members_match"].is_null());
    }

    #[tokio::test]
    async fn read_does_not_modify_the_draft_or_return_device_details() {
        let e = crate::tests_lan::env(Duration::from_secs(30)).await;
        e.save_ok("lan", crate::tests_lan::lan50()).await;
        let (s, b) = e.get("/api/maintenance/router").await;
        assert_eq!(s, 200);
        assert_eq!(b["lan"]["dhcp"], true);
        assert!(b["traffic"].get("rows").is_none());
        assert!(b["wan"].is_null());
        assert!(!e.agent_file("fake-actions.log").exists());
        assert_eq!(e.get("/api/lan/status").await.1["has_applied"], false);
    }
}
