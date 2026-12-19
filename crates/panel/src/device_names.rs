//! 设备显示名称的补充来源。只读已确认的 DHCP 记录和系统自带的离线 OUI 数据，不向外发送设备信息。
use crate::{
    changes::{LAN, load_json},
    db::Db,
};
use ferrite_core::lan::{LanRendered, valid_hostname};
use ferrite_proto::traffic::valid_mac;
use serde_json::Value;
use std::{collections::BTreeMap, fs::File, io::Read};
use tokio::sync::OnceCell;

const OUI: &str = "/usr/lib/udev/hwdb.d/20-OUI.hwdb";
const MAX_BYTES: u64 = 8 * 1024 * 1024;
static VENDORS: OnceCell<Vendors> = OnceCell::const_new();

#[derive(Default)]
struct Vendors(Vec<(u64, Box<str>)>);

// 以不同位数的前导 1 区分 24、28、36 位分配，保留前导零。
fn key(prefix: &str) -> Option<u64> {
    if !matches!(prefix.len(), 6 | 7 | 9) || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((1u64 << (4 * prefix.len())) | u64::from_str_radix(prefix, 16).ok()?)
}

impl Vendors {
    fn load() -> Self {
        let mut text = String::new();
        let Ok(file) = File::open(OUI) else { return Self::default() };
        if file.take(MAX_BYTES + 1).read_to_string(&mut text).is_err() || text.len() as u64 > MAX_BYTES {
            return Self::default();
        }
        Self::parse(&text)
    }

    fn parse(text: &str) -> Self {
        let mut rows = Vec::new();
        let mut prefix = None;
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("OUI:") {
                prefix = value.strip_suffix('*').and_then(key);
            } else if let Some(value) = line.strip_prefix(" ID_OUI_FROM_DATABASE=") {
                let name = value.trim();
                if let Some(k) = prefix.take()
                    && !name.is_empty()
                    && name.len() <= 160
                    && !name
                        .chars()
                        .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
                {
                    rows.push((k, Box::<str>::from(name)));
                }
            } else if line.trim().is_empty() || !line.starts_with(' ') {
                prefix = None;
            }
        }
        rows.sort_unstable_by_key(|v| v.0);
        Self(rows)
    }

    fn lookup(&self, mac: &str) -> Option<&str> {
        // 随机地址与其他本地管理地址不能可靠推断厂商。
        if !valid_mac(mac) || u8::from_str_radix(&mac[..2], 16).ok()? & 2 != 0 {
            return None;
        }
        let compact = mac.replace(':', "");
        [9, 7, 6].into_iter().find_map(|n| {
            let k = key(&compact[..n])?;
            let i = self.0.binary_search_by_key(&k, |v| v.0).ok()?;
            Some(self.0[i].1.as_ref())
        })
    }
}

// 仅使用已确认的静态分配，按 MAC 和本轮 IPv4 双重核对。不从草稿、其他设备或仅凭旧 IP 猜测。
fn reservations(text: &str) -> BTreeMap<String, (&str, &str)> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.strip_prefix("dhcp-host=")?.split(',');
            let (mac, ip, name) = (f.next()?, f.next()?, f.next()?);
            (f.next().is_none() && valid_mac(mac) && ip.parse::<std::net::Ipv4Addr>().is_ok() && valid_hostname(name))
                .then(|| (mac.to_ascii_lowercase(), (ip, name)))
        })
        .collect()
}

fn annotate(report: &mut Value, dhcp: &str, vendors: &Vendors) {
    let pins = reservations(dhcp);
    let fresh = report["fresh"] == true;
    let Some(rows) = report["rows"].as_array_mut() else { return };
    for row in rows {
        let Some(mac) = row["mac"].as_str() else { continue };
        if !valid_mac(mac) {
            continue;
        }
        let pin = pins.get(mac).filter(|(ip, _)| {
            fresh && row["addresses"].as_array().is_some_and(|v| v.iter().any(|a| a.as_str() == Some(ip)))
        });
        let vendor = vendors.lookup(mac);
        if let Some((ip, name)) = pin {
            row["reservation"] = serde_json::json!({"ip":ip,"hostname":name});
        }
        if let Some(name) = vendor {
            row["vendor"] = Value::String(name.to_owned());
        }
    }
}

pub(crate) async fn enrich(db: &Db, report: &mut Value) {
    if !report["rows"].as_array().is_some_and(|v| !v.is_empty()) {
        return;
    }
    let dhcp = load_json::<LanRendered>(db, LAN.applied_key).await.ok().flatten().and_then(|l| l.dnsmasq);
    // 首次请求在阻塞线程建立索引，后续仅内存查找。系统库不存在时不影响名称和流量显示。
    let vendors =
        VENDORS.get_or_init(|| async { tokio::task::spawn_blocking(Vendors::load).await.unwrap_or_default() }).await;
    annotate(report, dhcp.as_deref().unwrap_or_default(), vendors);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn longest_vendor_prefix_excludes_local_and_invalid_addresses() {
        let table = Vendors::parse(
            "OUI:001122*\n ID_OUI_FROM_DATABASE=Example\n\nOUI:001122A*\n ID_OUI_FROM_DATABASE=Smaller\nOUI:001122ABC*\n ID_OUI_FROM_DATABASE=Smallest\nOUI:021122*\n ID_OUI_FROM_DATABASE=Wrong\n",
        );
        assert_eq!(table.lookup("00:11:22:ab:cd:ef"), Some("Smallest"));
        assert_eq!(table.lookup("00:11:22:AC:00:00"), Some("Smaller"));
        assert_eq!(table.lookup("00:11:22:bb:00:00"), Some("Example"));
        for mac in ["02:11:22:ab:cd:ef", "01:11:22:ab:cd:ef", "unassigned", "00:11:22:??:??:??", ""] {
            assert_eq!(table.lookup(mac), None);
        }
    }
    #[test]
    fn reservation_needs_a_matching_fresh_address_and_mac() {
        let mut report = json!({"fresh":true,"rows":[
            {"mac":"00:11:22:33:44:55","addresses":["192.0.2.2"],"alias":"平板","hostname":"tablet_2"},
            {"mac":"00:11:22:33:44:56","addresses":["192.0.2.3"]},
            {"mac":"00:11:22:33:44:57","addresses":["192.0.2.2"]},
            {"mac":"unassigned","addresses":[]}
        ]});
        let cfg = "dhcp-host=00:11:22:33:44:55,192.0.2.2,desk\ndhcp-host=00:11:22:33:44:56,192.0.2.4,other\n";
        let mut stale = report.clone();
        let table = Vendors::parse("OUI:001122*\n ID_OUI_FROM_DATABASE=Example\n");
        annotate(&mut report, cfg, &table);
        assert_eq!(report["rows"][0]["reservation"]["hostname"], "desk");
        assert_eq!(report["rows"][0]["alias"], "平板");
        assert_eq!(report["rows"][0]["hostname"], "tablet_2");
        assert_eq!(report["rows"][1]["vendor"], "Example");
        for i in 1..=3 {
            assert!(report["rows"][i]["reservation"].is_null());
        }
        assert!(report["rows"][3]["vendor"].is_null());
        stale["fresh"] = json!(false);
        annotate(&mut stale, cfg, &table);
        assert!(stale["rows"][0]["reservation"].is_null());
    }
}
