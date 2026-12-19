//! 首版只接入一个 802.1Q 访客网。接口名、规则、服务路径均由执行端决定。
use crate::firewall::valid_iface_name;
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

pub const DEVICE: &str = "fg-guest";
// 特殊用途、私网、共享地址、组播及保留网段均不作为公网目的地。
const RESERVED: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub port: String,
    pub vlan: u16,
    pub wan: String,
    pub gateway: Ipv4Addr,
    pub prefix: u8,
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
    pub dns: Ipv4Addr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub before: Option<Config>,
    pub after: Option<Config>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub config: Option<Config>,
    pub ports: Vec<String>,
    pub wan: Option<String>,
    pub active: bool,
    pub simulated: bool,
}

impl Plan {
    pub fn validate(&self) -> Result<(), &'static str> {
        match (&self.before, &self.after) {
            (Some(c), None) | (None, Some(c)) => c.validate(),
            (None, None) => Err("访客网络已关闭"),
            _ => Err("更换访客网络参数前，请先停用并确认"),
        }
    }
}

impl Config {
    pub fn network(&self) -> Result<Ipv4Net, &'static str> {
        if !(24..=29).contains(&self.prefix) || !self.gateway.is_private() {
            return Err("网关必须位于 /24 至 /29 的 IPv4 私网");
        }
        Ipv4Net::new(self.gateway, self.prefix).map_err(|_| "网段无效")
    }

    pub fn overlaps(&self, route: &str) -> Result<bool, &'static str> {
        let own = self.network()?;
        let other: Ipv4Net =
            route.parse().or_else(|_| format!("{route}/32").parse()).map_err(|_| "无法识别已有网段")?;
        Ok(own.contains(&other.network()) || other.contains(&own.network()))
    }

    pub fn validate(&self) -> Result<(), &'static str> {
        for name in [&self.port, &self.wan] {
            if !valid_iface_name(name)
                || name.contains(':')
                || matches!(name.as_str(), DEVICE | "lo" | "br-lan" | "tailscale0" | "docker0" | "enp0s1")
            {
                return Err("请选择有效的 LAN 成员和 WAN，不能使用保留接口");
            }
        }
        if self.port == self.wan || self.port == "pppoe-wan" || !(2..=4094).contains(&self.vlan) {
            return Err("访客端口与出口不能相同，VLAN ID 范围为 2 至 4094");
        }
        let net = self.network()?;
        for ip in [self.gateway, self.start, self.end] {
            if !net.contains(&ip) || ip == net.network() || ip == net.broadcast() {
                return Err("网关和地址池必须是同一网段的可用地址");
            }
        }
        if self.start > self.end || (self.start..=self.end).contains(&self.gateway) {
            return Err("地址池顺序错误或包含网关");
        }
        if RESERVED.iter().any(|cidr| cidr.parse::<Ipv4Net>().unwrap().contains(&self.dns)) {
            return Err("请使用公网 IPv4 DNS");
        }
        Ok(())
    }

    pub fn dnsmasq(&self) -> String {
        format!(
            "port=0\ninterface={DEVICE}\nbind-dynamic\nexcept-interface=lo\nno-resolv\nno-hosts\ndhcp-authoritative\ndhcp-range={},{},{},4h\ndhcp-option=option:router,{}\ndhcp-option=option:dns-server,{}\n",
            self.start,
            self.end,
            self.gateway_mask(),
            self.gateway,
            self.dns
        )
    }

    fn gateway_mask(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::MAX.checked_shl(32u32.saturating_sub(self.prefix.into())).unwrap_or(0))
    }

    pub fn networkd(&self) -> String {
        format!(
            "[Match]\nName={DEVICE}\nKind=vlan\n\n[Link]\nRequiredForOnline=no\n\n[Network]\nAddress={}/{}\nDHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nIPv6SendRA=no\nConfigureWithoutCarrier=yes\n",
            self.gateway, self.prefix
        )
    }

    /// 先于普通 input/forward 过滤。仅对已通过过滤的访客 DHCP 和互联网连接放行主表。
    /// 选定端口上的 VLAN 子接口会在网桥接收前解标签，残留的同标签帧绝不能跨桥。
    pub fn rules(&self) -> Result<String, &'static str> {
        self.validate()?;
        let vlan = self.vlan;
        let net = self.network()?.trunc();
        let gateway = self.gateway;
        let wan = &self.wan;
        let reserved = RESERVED.join(", ");
        Ok(format!(
            r#"table bridge ferrite_guest {{
    comment "ferrite-guest-v1"
    chain tagged {{
        type filter hook prerouting priority -300; policy accept;
        meta ibrname "br-lan" ether type vlan vlan id {vlan} drop
    }}
}}
table inet ferrite_guest {{
    comment "ferrite-guest-v1"
    chain local_in {{
        type filter hook input priority -20; policy accept;
        iifname "{DEVICE}" meta nfproto ipv4 udp sport 68 udp dport 67 ip daddr {{ {gateway}, 255.255.255.255 }} accept
        iifname "{DEVICE}" drop
    }}
    chain local_out {{
        type filter hook output priority -20; policy accept;
        oifname "{DEVICE}" meta nfproto ipv4 udp sport 67 udp dport 68 accept
        oifname "{DEVICE}" drop
    }}
    chain transit {{
        type filter hook forward priority -20; policy accept;
        iifname "{DEVICE}" ct status dnat drop
        iifname "{DEVICE}" ip daddr {{ {reserved} }} drop
        iifname "{DEVICE}" ip saddr {gateway} drop
        iifname "{DEVICE}" ip saddr {{ {network}, {broadcast} }} drop
        iifname "{DEVICE}" oifname "{wan}" ip saddr {net} tcp flags syn tcp option maxseg size set rt mtu
        iifname "{DEVICE}" oifname "{wan}" ip saddr {net} ct state {{ new, established, related }} accept
        iifname "{DEVICE}" drop
        iifname "{wan}" oifname "{DEVICE}" ip daddr {net} ct direction reply ct state {{ established, related }} accept
        oifname "{DEVICE}" drop
    }}
    chain nat4 {{
        type nat hook postrouting priority 95; policy accept;
        iifname "{DEVICE}" oifname "{wan}" ip saddr {net} masquerade
    }}
}}
insert rule inet ferrite input iifname "{DEVICE}" meta nfproto ipv4 udp sport 68 udp dport 67 accept comment "ferrite-guest-v1-dhcp"
insert rule inet ferrite forward iifname "{DEVICE}" oifname "{wan}" ip saddr {net} accept comment "ferrite-guest-v1-wan"
"#,
            network = net.network(),
            broadcast = net.broadcast()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Config {
        serde_json::from_str(r#"{"port":"lan1","vlan":30,"wan":"wan0","gateway":"192.168.30.1","prefix":24,"start":"192.168.30.10","end":"192.168.30.90","dns":"1.1.1.1"}"#).unwrap()
    }

    #[test]
    fn rejects_unsafe_interfaces_and_tags() {
        let mut c = sample();
        for port in ["enp0s1", "br-lan", "lo", "wan0", "eth0\n", "a;stop", "a*", "a:b", "a%u", "docker0", DEVICE] {
            c.port = port.into();
            assert!(c.rules().is_err());
        }
        for vlan in [0, 1, 4095, 65535] {
            assert!(Config { vlan, ..sample() }.validate().is_err());
        }
        let mut v = serde_json::to_value(sample()).unwrap();
        v["args"] = true.into();
        assert!(serde_json::from_value::<Config>(v).is_err());
    }
    #[test]
    fn address_pool_and_conflicts() {
        let mut c = sample();
        c.validate().unwrap();
        for cidr in ["192.168.30.10", "192.168.0.0/16", "192.168.30.128/25"] {
            assert!(c.overlaps(cidr).unwrap());
        }
        assert!(!c.overlaps("192.168.31.0/24").unwrap());
        for ip in ["192.168.30.0", "192.168.30.1", "192.168.30.99", "192.168.31.2"] {
            c.start = ip.parse().unwrap();
            assert!(c.validate().is_err());
        }
        for ip in ["100.66.2.1", "127.1.2.3", "198.18.0.1", "224.0.0.1", "10.0.0.2", "255.255.255.255"] {
            assert!(Config { dns: ip.parse().unwrap(), ..sample() }.validate().is_err());
        }
    }
    #[test]
    fn limited_scope_and_no_in_place_switch() {
        let c = sample();
        let nft = c.rules().unwrap();
        assert!(!nft.contains("flush") && !nft.contains("ip6 ") && !nft.contains("delete"));
        assert!(nft.contains("vlan id 30 drop") && nft.contains("ct status dnat drop"));
        assert!(nft.contains("100.64.0.0/10") && nft.contains("ip saddr 192.168.30.0/24 masquerade"));
        assert!(nft.find("ct status dnat drop").unwrap() < nft.find("ip saddr 192.168.30.0/24 ct state").unwrap());
        assert!(c.dnsmasq().contains("255.255.255.0,4h") && c.dnsmasq().starts_with("port=0\n"));
        assert!(c.networkd().contains("IPv6AcceptRA=no"));
        assert!(Plan { before: Some(c.clone()), after: Some(c) }.validate().is_err());
    }
}
