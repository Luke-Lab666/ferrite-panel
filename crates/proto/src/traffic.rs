//! 统计范围限于一个 WAN 和 br-lan 间的转发。每个包只命中一个方向和地址族。
use serde::{Deserialize, Serialize};
use std::{fmt::Write, net::IpAddr};

pub const SETS: [&str; 4] = ["traffic_up4", "traffic_down4", "traffic_up6", "traffic_down6"];

pub(crate) fn rules(wan: &str) -> String {
    let mut out = String::new();
    for name in SETS {
        let ty = if name.ends_with('4') { "ipv4_addr" } else { "ipv6_addr" };
        let _ = writeln!(
            out,
            "\tset {name} {{\n\t\ttype {ty}\n\t\tflags dynamic,timeout\n\t\tsize 1024\n\t\ttimeout 30m\n\t}}"
        );
    }
    out.push_str("\tchain device_traffic {\n\t\ttype filter hook forward priority 100; policy accept;\n");
    for (proto, version) in [("ip", 4), ("ip6", 6)] {
        let _ = writeln!(
            out,
            "\t\tiifname \"br-lan\" oifname \"{wan}\" meta nfproto ipv{version} update @traffic_up{version} {{ {proto} saddr counter }}"
        );
        let _ = writeln!(
            out,
            "\t\tiifname \"{wan}\" oifname \"br-lan\" meta nfproto ipv{version} update @traffic_down{version} {{ {proto} daddr counter }}"
        );
    }
    out.push_str("\t}\n\n");
    out
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub wan: Option<String>,
    pub generation: u64,
    pub neighbors: Vec<Neighbor>,
    pub counters: Vec<Counter>,
    pub truncated: bool,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Neighbor {
    pub ip: IpAddr,
    pub mac: String,
    pub reachable: bool,
    pub port: Option<String>,
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Bytes {
    pub up: u64,
    pub down: u64,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Counter {
    pub ip: IpAddr,
    #[serde(flatten)]
    pub bytes: Bytes,
}
pub fn valid_mac(mac: &str) -> bool {
    mac.len() == 17
        && mac.split(':').all(|s| s.len() == 2 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        && mac != "00:00:00:00:00:00"
        && mac.get(..2).and_then(|s| u8::from_str_radix(s, 16).ok()).is_some_and(|v| v & 1 == 0)
}

#[cfg(test)]
mod tests {
    use crate::firewall::*;
    #[test]
    fn opt_in_only_no_verdict_or_untrusted_patterns() {
        let mut spec = FirewallSpec::default();
        let old = render(&spec);
        assert!(!old.contains("traffic_"));
        for bad in ["lo", "br-lan", "*", "wan*", "bad;", "a\n", "wan\""] {
            spec.traffic_wan = Some(bad.to_string());
            assert!(check_spec(&spec).is_err());
        }
        spec.traffic_wan = Some("pppoe-wan".into());
        check_spec(&spec).unwrap();
        let text = render(&spec);
        self_check(&text).unwrap();
        assert_eq!(text.matches("update @traffic_").count(), 4);
        assert_eq!(text.replace(&super::rules("pppoe-wan"), ""), old);
    }
}
