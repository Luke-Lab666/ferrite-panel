//! 地址筛选：从 `ip -j addr show dev <网卡>` 的输出里挑地址；判断外部查询返回的内容能不能用。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::Value;

use super::Family;

/// IPv4 是不是外网访问不到的地址（私网、运营商级 NAT、回环、链路本地等）
pub fn v4_is_private(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_unspecified()
        || a.is_broadcast()
        || a.is_documentation()
        || (o[0] == 100 && (64..128).contains(&o[1]))
        || o[0] >= 224
        || o[0] == 0
}

/// IPv6 是不是全局单播（2000::/3，且不是文档网段）
pub fn v6_is_global(a: Ipv6Addr) -> bool {
    let s = a.segments();
    (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
}

/// 能否作为面板外联的目标：只允许公网地址，拒绝回环、内网、链路本地、共享地址、组播和文档地址，
/// IPv4 映射的 IPv6 地址按 IPv4 判断。
pub fn is_public_destination(a: IpAddr) -> bool {
    match a.to_canonical() {
        IpAddr::V4(v4) => !v4_is_private(v4),
        IpAddr::V6(v6) => v6_is_global(v6),
    }
}

/// 外部查询返回的正文 → 地址。必须整段就是一个该类型的地址，并且是外网地址；否则不采用。
pub fn parse_query_body(body: &str, f: Family) -> Option<IpAddr> {
    let t = body.trim();
    if t.len() > 64 {
        return None;
    }
    match (f, t.parse::<IpAddr>().ok()?) {
        (Family::V4, IpAddr::V4(a)) if !v4_is_private(a) => Some(IpAddr::V4(a)),
        (Family::V6, IpAddr::V6(a)) if v6_is_global(a) => Some(IpAddr::V6(a)),
        _ => None,
    }
}

/// 从 `ip -j addr show dev X` 的输出里挑一个地址。
/// IPv4：第一个 scope global 的（私网也返回，由调用方提示）。
/// IPv6：全局单播、不是 deprecated / tentative / dadfailed；优先非临时地址。
pub fn pick_from_ip_json(json: &str, f: Family) -> Option<IpAddr> {
    let v: Value = serde_json::from_str(json).ok()?;
    let infos: Vec<&Value> = v.as_array()?.iter().filter_map(|i| i["addr_info"].as_array()).flatten().collect();
    let flag = |a: &Value, k: &str| a[k].as_bool().unwrap_or(false);
    match f {
        Family::V4 => infos
            .iter()
            .filter(|a| a["family"] == "inet" && a["scope"] == "global")
            .find_map(|a| a["local"].as_str()?.parse::<Ipv4Addr>().ok())
            .map(IpAddr::V4),
        Family::V6 => {
            let mut cands: Vec<(bool, Ipv6Addr)> = infos
                .iter()
                .filter(|a| a["family"] == "inet6" && a["scope"] == "global")
                .filter(|a| !flag(a, "deprecated") && !flag(a, "tentative") && !flag(a, "dadfailed"))
                .filter_map(|a| Some((flag(a, "temporary"), a["local"].as_str()?.parse::<Ipv6Addr>().ok()?)))
                .filter(|(_, ip)| v6_is_global(*ip))
                .collect();
            cands.sort_by_key(|(tmp, _)| *tmp);
            cands.first().map(|(_, ip)| IpAddr::V6(*ip))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_addresses() {
        for a in ["10.64.0.100", "192.168.1.2", "172.16.0.1", "100.64.3.4", "127.0.0.1", "169.254.1.1", "0.1.2.3"] {
            assert!(v4_is_private(a.parse().unwrap()), "{a}");
        }
        for a in ["1.2.3.4", "198.51.101.1", "100.128.0.1"] {
            assert!(!v4_is_private(a.parse().unwrap()), "{a}");
        }
        assert!(v6_is_global("240e:1::5".parse().unwrap()));
        assert!(!v6_is_global("fe80::1".parse().unwrap()));
        assert!(!v6_is_global("fd00::1".parse().unwrap()));
        assert!(!v6_is_global("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn query_body_must_be_exactly_an_address() {
        assert_eq!(parse_query_body(" 1.2.3.4\n", Family::V4), Some("1.2.3.4".parse().unwrap()));
        assert_eq!(parse_query_body("1.2.3.4", Family::V6), None);
        assert_eq!(parse_query_body("<html>502 Bad Gateway</html>", Family::V4), None);
        assert_eq!(parse_query_body("Your IP: 1.2.3.4", Family::V4), None);
        assert_eq!(parse_query_body("10.0.0.1", Family::V4), None);
        assert_eq!(parse_query_body("240e::1", Family::V6), Some("240e::1".parse().unwrap()));
    }

    #[test]
    fn picks_from_ip_json() {
        let j = r#"[{"ifname":"pppoe-wan","addr_info":[
            {"family":"inet","local":"10.64.0.100","prefixlen":32,"scope":"global"},
            {"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"},
            {"family":"inet6","local":"240e:1::aaaa","prefixlen":64,"scope":"global","temporary":true,"dynamic":true},
            {"family":"inet6","local":"240e:1::dead","prefixlen":64,"scope":"global","deprecated":true},
            {"family":"inet6","local":"240e:1::1","prefixlen":64,"scope":"global","dynamic":true}]}]"#;
        assert_eq!(pick_from_ip_json(j, Family::V4), Some("10.64.0.100".parse().unwrap()));
        assert_eq!(pick_from_ip_json(j, Family::V6), Some("240e:1::1".parse().unwrap()));
        assert_eq!(pick_from_ip_json("[]", Family::V4), None);
        assert_eq!(pick_from_ip_json("garbage", Family::V6), None);
    }
}
