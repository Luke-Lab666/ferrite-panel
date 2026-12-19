//! 主网经局域网网关访问下游 IPv4 私网。只接受结构化参数，表号和系统优先级由程序分配。
pub use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt::Write, net::Ipv4Addr};

pub const MAX_ROUTES: usize = 32;
pub const TABLE_BASE: u32 = 42000;
pub const PREF_BASE: u32 = 20000;
pub const STATIC: u32 = 1000;
pub const MARKER: &str = "ferrite-routing-v1";
pub const RULE_TAG: &str = "ferrite-routing-rule-v1";
pub const CHAIN: &str = "fr_routes";
pub const REDIRECT: &str = "fr_redirect";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub target: String,
    pub gateway: Ipv4Addr,
    /// 为空时为按目的网段匹配的静态路由。
    pub source: Option<String>,
    pub priority: Option<u16>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub routes: Vec<Route>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub lan: String,
    pub before: Config,
    pub after: Config,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub config: Config,
    pub lan: Option<String>,
    pub active: bool,
    pub simulated: bool,
}

type Result<T> = std::result::Result<T, &'static str>;

/// 单个 IPv4 地址与 /32 等效。网段必须规范，拒绝自动扩大用户输入的匹配范围。
pub fn network(value: &str) -> Result<Ipv4Net> {
    if let Ok(ip) = value.parse::<Ipv4Addr>() {
        return Ok(Ipv4Net::from(ip));
    }
    let net: Ipv4Net = value.parse().map_err(|_| "请输入 IPv4 地址或规范网段")?;
    if net.addr() != net.network() || net.to_string() != value {
        return Err("请填写网络地址及前缀长度，如 10.20.0.0/16");
    }
    Ok(net)
}

pub fn lan_address(value: &str) -> Result<Ipv4Net> {
    let net: Ipv4Net = value.parse().map_err(|_| "需要有效的主网 IPv4 地址")?;
    if net.prefix_len() < 8
        || net.prefix_len() > 30
        || net.addr() == net.network()
        || net.addr() == net.broadcast()
        || net.addr().is_loopback()
        || net.addr().is_multicast()
        || net.addr().is_unspecified()
        || net.to_string() != value
    {
        return Err("主网地址或掩码不受支持");
    }
    Ok(net)
}

pub fn overlaps(a: Ipv4Net, b: Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

fn private(net: Ipv4Net) -> bool {
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"].iter().any(|s| s.parse::<Ipv4Net>().unwrap().contains(&net))
}

impl Route {
    pub fn slot(&self) -> u32 {
        self.priority.map_or(STATIC, u32::from)
    }
    pub fn src(&self, lan: Ipv4Net) -> Result<Ipv4Net> {
        self.source.as_deref().map_or(Ok(lan.trunc()), network)
    }
}

impl Config {
    pub fn enabled(&self) -> bool {
        !self.routes.is_empty()
    }
    pub fn validate(&self) -> Result<()> {
        if self.routes.len() > MAX_ROUTES {
            return Err("最多设置 32 条路由");
        }
        let mut priorities = BTreeSet::new();
        let mut seen = BTreeSet::new();
        for r in &self.routes {
            let dst = network(&r.target)?;
            if !private(dst) {
                return Err("目标必须完全位于 IPv4 私网，不能设置默认路由");
            }
            let source = r.source.as_deref().map(network).transpose()?;
            if !seen.insert((source, dst)) {
                return Err("存在重复的来源和目标");
            }
            match (source, r.priority) {
                (None, None) => {}
                (Some(s), Some(p @ 1..=999)) if s.prefix_len() > 0 && priorities.insert(p) => {}
                _ => return Err("静态路由不填来源和优先级，策略路由需指定来源及唯一的 1～999 优先级"),
            }
        }
        Ok(())
    }

    pub fn validate_lan(&self, lan: Ipv4Net) -> Result<()> {
        self.validate()?;
        let usable = |ip| lan.contains(&ip) && ![lan.addr(), lan.network(), lan.broadcast()].contains(&ip);
        for r in &self.routes {
            if !usable(r.gateway) {
                return Err("网关必须是主网内另一台设备的单播地址");
            }
            let src = r.src(lan)?;
            if !lan.contains(&src) || (src.prefix_len() == 32 && !usable(src.addr())) {
                return Err("策略来源必须在主网内，不能使用本机、网络或广播地址");
            }
            if src.prefix_len() == 32 && src.addr() == r.gateway {
                return Err("单台来源设备不能同时作为自己的网关");
            }
            if overlaps(network(&r.target)?, lan) {
                return Err("目标网段与主网冲突");
            }
        }
        let routes = self.ordered()?;
        for (i, r) in routes.iter().enumerate() {
            if r.source.is_none() {
                continue;
            }
            for first in &routes[..i] {
                if first.src(lan)?.contains(&r.src(lan)?) && network(&first.target)?.contains(&network(&r.target)?) {
                    return Err("低优先级策略被完全覆盖，请调整来源、目标或优先级");
                }
            }
        }
        Ok(())
    }

    /// 策略优先，随后由静态表按最长前缀选择。
    pub fn ordered(&self) -> Result<Vec<&Route>> {
        self.validate()?;
        let mut list: Vec<_> = self.routes.iter().collect();
        list.sort_by_key(|r| (r.slot(), std::cmp::Reverse(network(&r.target).unwrap().prefix_len())));
        Ok(list)
    }
    pub fn lookup(&self, lan: Ipv4Net, source: Ipv4Addr, destination: Ipv4Addr) -> Result<Option<Ipv4Addr>> {
        self.validate_lan(lan)?;
        for r in self.ordered()? {
            if r.src(lan)?.contains(&source) && network(&r.target)?.contains(&destination) {
                return Ok(Some(r.gateway));
            }
        }
        Ok(None)
    }

    pub fn networkd(&self, lan: Ipv4Net) -> Result<String> {
        self.validate_lan(lan)?;
        let mut out = String::new();
        let mut static_rule = false;
        for r in self.ordered()? {
            let table = TABLE_BASE + r.slot();
            let priority = PREF_BASE + r.slot();
            let dst = network(&r.target)?;
            let _ =
                writeln!(out, "[Route]\nDestination={dst}\nGateway={}\nGatewayOnLink=yes\nTable={table}\n", r.gateway);
            if r.source.is_none() && std::mem::replace(&mut static_rule, true) {
                continue;
            }
            let _ = writeln!(out, "[RoutingPolicyRule]\nIncomingInterface=br-lan\nFrom={}", r.src(lan)?);
            if r.source.is_some() {
                let _ = writeln!(out, "To={dst}");
            }
            let _ = writeln!(out, "Priority={priority}\nTable={table}\n");
        }
        Ok(out)
    }
    /// 规则切换期间暂时阻断命中的目标，避免从错误出口转发。只放行预期下一跳。
    pub fn nft(&self, lan: Ipv4Net, guard: bool) -> Result<String> {
        self.validate_lan(lan)?;
        if !self.enabled() {
            return Ok(String::new());
        }
        let mut s = format!(
            "add chain inet ferrite {CHAIN} {{ comment \"{MARKER}\"; }}\nadd chain inet ferrite {REDIRECT} {{ type filter hook output priority -15; policy accept; comment \"{MARKER}\"; }}\n"
        );
        let _ = writeln!(
            s,
            "insert rule inet ferrite forward iifname \"br-lan\" meta nfproto ipv4 jump {CHAIN} comment \"{MARKER}\""
        );
        let mut gateways = BTreeSet::new();
        for r in self.ordered()? {
            let gw = r.gateway;
            let prefix =
                format!("add rule inet ferrite {CHAIN} ip saddr {} ip daddr {}", r.src(lan)?, network(&r.target)?);
            if !guard {
                let _ = writeln!(s, "{prefix} ct status dnat drop comment \"{RULE_TAG}\"");
                let _ = writeln!(
                    s,
                    "{prefix} oifname \"br-lan\" rt ip nexthop {gw} ct state {{ new, established, related }} accept comment \"{RULE_TAG}\""
                );
            }
            let _ = writeln!(s, "{prefix} drop comment \"{RULE_TAG}\"");
            if gateways.insert(gw) {
                // ICMP 重定向报头的第 32 位开始是建议网关，禁止客户端缓存这条旁路。
                let _ = writeln!(
                    s,
                    "add rule inet ferrite {REDIRECT} oifname \"br-lan\" ip daddr {} icmp type redirect @th,32,32 0x{:08x} drop comment \"{RULE_TAG}\"",
                    lan.trunc(),
                    u32::from(gw)
                );
            }
        }
        Ok(s)
    }
}

impl Plan {
    pub fn validate(&self) -> Result<()> {
        let lan = lan_address(&self.lan)?;
        self.before.validate_lan(lan)?;
        self.after.validate_lan(lan)?;
        if self.before.networkd(lan)? == self.after.networkd(lan)? {
            return Err("路由没有变化");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rule(target: &str, source: Option<&str>, priority: Option<u16>, last: u8) -> Route {
        Route {
            target: target.into(),
            source: source.map(str::to_owned),
            priority,
            gateway: Ipv4Addr::new(192, 168, 1, last),
        }
    }
    fn lan() -> Ipv4Net {
        lan_address("192.168.1.1/24").unwrap()
    }
    fn sample() -> Config {
        Config {
            routes: vec![
                rule("10.0.0.0/8", None, None, 2),
                rule("10.1.0.0/16", None, None, 3),
                rule("10.1.0.0/16", Some("192.168.1.0/25"), Some(20), 4),
                rule("10.1.2.0/24", Some("192.168.1.9"), Some(10), 5),
            ],
        }
    }
    #[test]
    fn priority_then_longest_prefix() {
        let c = sample();
        for (src, dst, last) in [(9, "10.1.2.4", 5), (8, "10.1.2.4", 4), (135, "10.1.2.4", 3), (135, "10.2.1.4", 2)] {
            assert_eq!(
                c.lookup(lan(), Ipv4Addr::new(192, 168, 1, src), dst.parse().unwrap()).unwrap(),
                Some(Ipv4Addr::new(192, 168, 1, last))
            );
        }
        assert_eq!(c.lookup(lan(), "192.168.1.9".parse().unwrap(), "1.1.1.1".parse().unwrap()).unwrap(), None);
    }
    #[test]
    fn rejects_invalid_inputs_and_shadowing() {
        for target in [
            "0.0.0.0/0",
            "10.0.0.0/7",
            "172.16.0.0/11",
            "192.168.1.20",
            "100.64.0.0/10",
            "10.2.3.1/24",
            "1.1.1.1",
            "10.0.0.1\n",
            "::/0",
        ] {
            assert!(Config { routes: vec![rule(target, None, None, 2)] }.validate_lan(lan()).is_err());
        }
        let mut c = sample();
        c.routes[3].priority = Some(30);
        assert!(c.validate_lan(lan()).is_err());
        for src in ["192.168.2.0/24", "192.168.1.5", "192.168.1.1", "192.168.1.255"] {
            let mut c = sample();
            c.routes[3].source = Some(src.into());
            assert!(c.validate_lan(lan()).is_err());
        }
        for p in [0, 1000, 20] {
            let mut c = sample();
            c.routes[3].priority = Some(p);
            assert!(c.validate_lan(lan()).is_err());
        }
        for g in [0, 1, 255] {
            assert!(Config { routes: vec![rule("10.0.0.0/8", None, None, g)] }.validate_lan(lan()).is_err())
        }
        let mut c = sample();
        c.routes.push(c.routes[1].clone());
        assert!(c.validate().is_err());
        assert!(Config { routes: vec![sample().routes[0].clone(); 33] }.validate().is_err());
    }
    #[test]
    fn scoped_templates() {
        let c = sample();
        let n = c.networkd(lan()).unwrap();
        assert_eq!(n.matches("IncomingInterface=br-lan").count(), 3);
        assert_eq!(n.matches("[Route]").count(), 4);
        assert!(n.contains("Priority=20010\nTable=42010") && !n.contains("Table=254") && !n.contains("0.0.0.0/0"));
        let nft = c.nft(lan(), false).unwrap();
        assert_eq!(nft.matches(" accept comment ").count(), 4);
        assert!(
            nft.contains("rt ip nexthop 192.168.1.5")
                && nft.contains("icmp type redirect")
                && !nft.contains("masquerade")
        );
        assert!(!c.nft(lan(), true).unwrap().contains(" accept comment "));
        assert_eq!(Config::default().nft(lan(), false).unwrap(), "");
    }
}
