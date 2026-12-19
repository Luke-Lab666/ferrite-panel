//! 固定读取 br-lan 邻居和 FDB，按需读取 Ferrite 自有表。只返回计数器，不导出规则和连接。
use crate::{AgentConfig, executor::run, wan_ops::read_limited};
use ferrite_proto::{
    firewall::valid_iface_name,
    traffic::{Bytes, Counter, Neighbor, SETS, Snapshot, valid_mac},
};
use serde_json::Value;
use std::{collections::BTreeMap, net::IpAddr, path::Path, time::Duration};

type Result<T> = std::result::Result<T, &'static str>;

pub fn has_meter(text: &str) -> bool {
    text.contains("chain device_traffic {") && SETS.iter().all(|s| text.contains(&format!("set {s} {{")))
}

// 计数集合的元素是运行态，带有动态过期时间。快照只排除这四个集合中的元素，保留所有策略。
pub fn policy_only(text: &str) -> std::result::Result<String, String> {
    if !text.contains("chain device_traffic {") {
        return Ok(text.into());
    }
    let mut out = String::new();
    let mut meter = false;
    let mut skipping = false;
    for line in text.split_inclusive('\n') {
        let s = line.trim();
        if !meter {
            meter = SETS.iter().any(|n| s == format!("set {n} {{"));
        }
        if meter && (skipping || s.starts_with("elements = {")) {
            skipping = !s.contains('}');
            continue;
        }
        if s == "}" {
            meter = false;
        }
        out.push_str(line);
    }
    if meter || skipping {
        return Err("计数集合无法安全分离".into());
    }
    Ok(out)
}

fn rows(text: &str) -> Result<Vec<Value>> {
    serde_json::from_str(text).map_err(|_| "无法解析邻居信息")
}
fn neighbors(neigh: &str, bridge: &str, s: &mut Snapshot) -> Result<()> {
    let mut ports = BTreeMap::new();
    for f in rows(bridge)? {
        let (Some(mac), Some(port)) = (f["mac"].as_str(), f["ifname"].as_str().or_else(|| f["dev"].as_str())) else {
            continue;
        };
        if valid_mac(mac) && valid_iface_name(port) && port != "br-lan" && f["state"] != "permanent" {
            ports.insert(mac.to_ascii_lowercase(), port.to_owned());
        }
    }
    for item in rows(neigh)? {
        let (Some(ip), Some(mac), Some(states)) = (
            item["dst"].as_str().and_then(|v| v.parse::<IpAddr>().ok()),
            item["lladdr"].as_str(),
            item["state"].as_array(),
        ) else {
            continue;
        };
        if !valid_mac(mac) || ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() {
            continue;
        }
        if !states.iter().any(|v| matches!(v.as_str(), Some("REACHABLE" | "STALE" | "DELAY" | "PROBE" | "PERMANENT"))) {
            continue;
        }
        let mac = mac.to_ascii_lowercase();
        let reachable = states.iter().any(|v| v == "REACHABLE");
        if s.neighbors.len() >= 2048 {
            s.truncated = true;
            break;
        }
        s.neighbors.push(Neighbor { ip, port: ports.get(&mac).cloned(), mac, reachable });
    }
    Ok(())
}
fn counters(raw: &str, s: &mut Snapshot) -> Result<()> {
    let json: Value = serde_json::from_str(raw).map_err(|_| "计数器格式异常")?;
    let records = json["nftables"].as_array().ok_or("无统计表")?;
    let mut data = BTreeMap::<IpAddr, Bytes>::new();
    let mut found = [false; 4];
    for r in records {
        if r["table"]["name"] == "ferrite" {
            s.generation = r["table"]["handle"].as_u64().ok_or("缺少统计表版本")?;
        }
        let set = &r["set"];
        let Some(idx) = SETS.iter().position(|name| set["name"] == *name) else { continue };
        if set["table"] != "ferrite" || set["family"] != "inet" || found[idx] {
            return Err("计数集合异常");
        }
        found[idx] = true;
        if set["elem"].is_null() {
            continue;
        }
        let entries = set["elem"].as_array().ok_or("计数项异常")?;
        if entries.len() >= 1024 {
            s.truncated = true;
        }
        for row in entries.iter().take(1024) {
            let elem = &row["elem"];
            let ip = elem["val"].as_str().and_then(|i| i.parse::<IpAddr>().ok()).ok_or("计数地址错误")?;
            if ip.is_ipv4() != (idx < 2) {
                return Err("地址族错误");
            }
            let val = elem["counter"]["bytes"].as_u64().ok_or("缺少字节计数")?;
            let bytes = data.entry(ip).or_default();
            if idx % 2 == 0 { bytes.up = val } else { bytes.down = val }
        }
    }
    if !found.into_iter().all(|v| v) || s.generation == 0 {
        return Err("设备统计未就绪");
    }
    s.counters = data.into_iter().map(|(ip, bytes)| Counter { ip, bytes }).collect();
    Ok(())
}
async fn command(path: &str, args: &[&str]) -> Result<String> {
    let r = run(path, args, Duration::from_secs(3)).await;
    if !r.ok || r.stdout.len() > 2 * 1024 * 1024 {
        return Err("无法读取内核设备统计");
    }
    Ok(r.stdout)
}
pub async fn read(cfg: &AgentConfig) -> Result<Snapshot> {
    if cfg.fake.is_some() {
        let p = cfg.root.join("fake-traffic.json");
        return match read_limited(&p).await {
            Some(body) => serde_json::from_str(&body).map_err(|_| "模拟统计无效"),
            None => Ok(Snapshot::default()),
        };
    }
    if !cfg!(target_os = "linux") || cfg.root != Path::new("/") {
        return Err("当前系统不支持设备统计");
    }
    let mut s = Snapshot::default();
    let rules = read_limited(&cfg.fw_rules_path()).await.unwrap_or_default();
    if has_meter(&rules) {
        let wan = rules
            .lines()
            .find_map(|line| line.trim().strip_prefix("iifname \"br-lan\" oifname \"")?.split_once('"').map(|p| p.0))
            .filter(|n| valid_iface_name(n))
            .ok_or("统计网口未知")?;
        s.wan = Some(wan.to_string());
    }
    let (n, b) = tokio::join!(
        command("/usr/sbin/ip", &["-j", "neigh", "show", "dev", "br-lan"]),
        command("/usr/sbin/bridge", &["-j", "fdb", "show", "br", "br-lan"])
    );
    neighbors(&n?, b.as_deref().unwrap_or("[]"), &mut s)?;
    if s.wan.is_some() {
        counters(&command("/usr/sbin/nft", &["-j", "-a", "list", "table", "inet", "ferrite"]).await?, &mut s)?;
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn live_meter_members_do_not_enter_rollback() {
        let base = "table inet ferrite {\n set trusted_ifs {\n elements = { br-lan }\n }\n set traffic_down6 {\n type ipv6_addr\n }\n chain device_traffic {\n }\n}\n";
        let changing=base.replace("type ipv6_addr","type ipv6_addr\n elements = { 2001:db8::1 counter packets 2 bytes 64 expires 1m,\n 2001:db8::2 counter packets 3 bytes 88 expires 2m }");
        assert_eq!(policy_only(&changing).unwrap(), base);
        assert_eq!(policy_only(base).unwrap(), base);
    }
    #[test]
    fn fdb_neighbor_state_and_family() {
        let mut s = Snapshot::default();
        neighbors(r#"[{"dst":"192.0.2.1","lladdr":"02:00:00:00:00:01","state":["REACHABLE"]},{"dst":"2001:db8::2","lladdr":"02:00:00:00:00:01","state":["STALE"]},{"dst":"127.0.0.1","lladdr":"02:00:00:00:00:02","state":["REACHABLE"]}]"#, r#"[{"mac":"02:00:00:00:00:01","ifname":"lan0"}]"#,&mut s).unwrap();
        assert_eq!(s.neighbors.len(), 2);
        assert!(s.neighbors[0].reachable && !s.neighbors[1].reachable);
        assert_eq!(s.neighbors[1].port.as_deref(), Some("lan0"));
    }
    #[test]
    fn directional_counts_and_incomplete_samples() {
        let mut records = vec![json!({"table":{"name":"ferrite","handle":3}})];
        for (i, name) in SETS.iter().enumerate() {
            let addr = if i < 2 { "192.0.2.3" } else { "2001:db8::1" };
            records.push(json!({"set":{"family":"inet","table":"ferrite","name":name,"elem":[{"elem":{"val":addr,"counter":{"bytes":i+1}}}]}}));
        }
        let mut s = Snapshot::default();
        counters(&json!({"nftables":records}).to_string(), &mut s).unwrap();
        assert_eq!(s.counters.len(), 2);
        assert_eq!(s.counters[0].bytes, Bytes { up: 1, down: 2 });
        assert_eq!(s.counters[1].bytes, Bytes { up: 3, down: 4 });
        records.pop();
        assert!(counters(&json!({"nftables":records}).to_string(), &mut s).is_err());
    }
}
