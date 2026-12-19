//! LAN 配置：意图模型、输入校验、渲染成原生配置、diff。
//!
//! 形态（三个决定都已定）：
//! - LAN 始终是网桥 br-lan，挂 1 个或多个网口；地址、DHCP 都绑在 br-lan 上；
//! - DHCP 交给 dnsmasq（`dnsmasq-lan.conf`）；DNS 端口由 DNS 模块的 `dnsmasq-dns.conf` 决定，本文件不写 `port`；
//! - 本期不做 NAT，设备能拿到地址、能 ping 通路由器即可。
//!
//! 只生成文本、只做校验，不碰任何系统文件——真正写入和生效交给 agent，agent 还会按白名单再校验一遍。

use std::{fmt::Write as _, net::Ipv4Addr};

use ferrite_proto::{LAN_BRIDGE, MAX_LAN_MEMBERS, PPPOE_IFNAME};
pub use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use similar::TextDiff;

use crate::wan::{GENERATED_HEADER, Issue, error, valid_iface_name, warning};

/// 静态分配最多几条（给白名单和界面一个上限）
pub const MAX_STATIC_LEASES: usize = 256;
/// 发给设备的 DNS 服务器最多几个
pub const MAX_DNS_SERVERS: usize = 4;
/// 租期范围（分钟）：dnsmasq 最短 2 分钟；最长 7 天
pub const LEASE_MINUTES_RANGE: std::ops::RangeInclusive<u32> = 2..=10080;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanConfig {
    /// 挂到 br-lan 上的网口
    pub members: Vec<String>,
    /// 路由器在 LAN 上的地址，CIDR 形式，例如 192.168.50.1/24
    pub address: String,
    pub dhcp: DhcpConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DhcpConfig {
    pub enabled: bool,
    pub range_start: String,
    pub range_end: String,
    pub lease_minutes: u32,
    /// 发给设备的 DNS 用“路由器自己”（需要 DNS 模块已启用）；为 true 时忽略 dns_servers
    #[serde(default)]
    pub dns_router: bool,
    /// 通过 DHCP 发给设备的 DNS 服务器（dns_router 为 false 时使用）
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub static_leases: Vec<StaticLease>,
}

/// 给指定 MAC 固定分配一个 IP。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StaticLease {
    pub mac: String,
    pub ip: String,
    /// 可留空
    #[serde(default)]
    pub hostname: String,
}

impl Default for LanConfig {
    fn default() -> Self {
        LanConfig {
            members: Vec::new(),
            address: "192.168.50.1/24".into(),
            dhcp: DhcpConfig {
                enabled: true,
                range_start: "192.168.50.100".into(),
                range_end: "192.168.50.199".into(),
                lease_minutes: 720,
                dns_router: false,
                dns_servers: Vec::new(),
                static_leases: Vec::new(),
            },
        }
    }
}

impl LanConfig {
    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }

    pub fn from_toml(s: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(s)
    }

    /// 统一写法：去掉两边空白；MAC 统一成小写、冒号分隔（用户可能填 AA-BB-CC-…）。
    pub fn normalized(mut self) -> Self {
        for m in &mut self.members {
            *m = m.trim().to_string();
        }
        self.address = self.address.trim().to_string();
        let d = &mut self.dhcp;
        d.range_start = d.range_start.trim().to_string();
        d.range_end = d.range_end.trim().to_string();
        for s in &mut d.dns_servers {
            *s = s.trim().to_string();
        }
        d.dns_servers.retain(|s| !s.is_empty());
        for l in &mut d.static_leases {
            l.mac = l.mac.trim().to_ascii_lowercase().replace('-', ":");
            l.ip = l.ip.trim().to_string();
            l.hostname = l.hostname.trim().to_string();
        }
        self
    }
}

// ───────────── 校验 ─────────────

pub fn valid_mac(s: &str) -> bool {
    let groups: Vec<&str> = s.split(':').collect();
    groups.len() == 6
        && groups.iter().all(|g| g.len() == 2 && g.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

pub fn valid_hostname(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn overlaps(a: &Ipv4Net, b: &Ipv4Net) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

/// 用于校验的外部信息。
#[derive(Debug, Default, Clone)]
pub struct LanContext<'a> {
    /// 本机检测到的网卡（只用来提醒“网卡不存在”）
    pub known_ifaces: &'a [String],
    /// 当前 WAN 用的网卡（已保存的 WAN 配置），LAN 不能用它
    pub wan_iface: Option<&'a str>,
    /// WAN 的网段（静态配置的，加上 WAN 网卡当前实际拿到的），LAN 网段不能和它重叠
    pub wan_nets: &'a [Ipv4Net],
}

/// 校验 LAN 配置。调用前应先 [`LanConfig::normalized`]。
pub fn validate(cfg: &LanConfig, ctx: &LanContext) -> Vec<Issue> {
    let mut issues = Vec::new();
    validate_members(cfg, ctx, &mut issues);

    let net: Option<Ipv4Net> = cfg.address.parse().ok();
    let Some(net) = net else {
        issues.push(error(format!("LAN 地址 \"{}\" 不合法，应形如 192.168.50.1/24", cfg.address)));
        return issues;
    };
    let router = net.addr();
    if !(8..=30).contains(&net.prefix_len()) {
        issues.push(error("LAN 掩码长度应在 /8 到 /30 之间（常见是 /24）"));
        return issues;
    }
    if router == net.network() || router == net.broadcast() {
        issues.push(error("LAN 地址不能是网段的网络地址或广播地址，常见写法是 x.x.x.1/24"));
    }
    if !router.is_private() {
        issues.push(warning("LAN 地址不在私有地址范围（10.x、172.16~31.x、192.168.x）内，请确认这是你想要的"));
    }
    for w in ctx.wan_nets {
        if overlaps(&net.trunc(), &w.trunc()) {
            issues.push(error(format!(
                "LAN 网段 {} 和 WAN 网段 {} 重叠，路由器会分不清往哪边发",
                net.trunc(),
                w.trunc()
            )));
        }
    }

    if cfg.dhcp.enabled {
        validate_dhcp(&cfg.dhcp, &net, &mut issues);
    }
    issues
}

fn validate_members(cfg: &LanConfig, ctx: &LanContext, issues: &mut Vec<Issue>) {
    if cfg.members.is_empty() {
        issues.push(error("请至少选择一个 LAN 网口"));
    }
    if cfg.members.len() > MAX_LAN_MEMBERS {
        issues.push(error(format!("LAN 网桥最多挂 {MAX_LAN_MEMBERS} 个网口")));
    }
    for (i, m) in cfg.members.iter().enumerate() {
        if !valid_iface_name(m) {
            issues.push(error(format!("网卡名 \"{m}\" 不是合法的接口名")));
        } else if m == "lo" || m == PPPOE_IFNAME || m == LAN_BRIDGE {
            issues.push(error(format!("不能把 {m} 挂到 LAN 网桥上")));
        } else if ctx.wan_iface == Some(m.as_str()) {
            issues.push(error(format!("{m} 已经用作 WAN 网卡，LAN 和 WAN 不能用同一块网卡")));
        } else if !ctx.known_ifaces.iter().any(|k| k == m) {
            issues.push(warning(format!("当前没有检测到网卡 \"{m}\"，请确认网卡是否存在")));
        }
        if cfg.members[..i].contains(m) {
            issues.push(error(format!("网口 {m} 重复选择了")));
        }
    }
}

fn validate_dhcp(d: &DhcpConfig, net: &Ipv4Net, issues: &mut Vec<Issue>) {
    let router = net.addr();
    // 一个地址能不能发给设备：在网段内、不是网络地址/广播地址
    let usable = |ip: Ipv4Addr| net.contains(&ip) && ip != net.network() && ip != net.broadcast();

    let start: Option<Ipv4Addr> = d.range_start.parse().ok();
    let end: Option<Ipv4Addr> = d.range_end.parse().ok();
    match (start, end) {
        (Some(s), Some(e)) => {
            if !usable(s) || !usable(e) {
                issues.push(error(format!(
                    "DHCP 地址池 {s} ~ {e} 超出了 LAN 网段 {}（或用到了网络/广播地址）",
                    net.trunc()
                )));
            } else if s > e {
                issues.push(error("DHCP 地址池的起始地址不能大于结束地址"));
            } else if (s..=e).contains(&router) {
                issues.push(error(format!("DHCP 地址池包含了路由器自己的地址 {router}，会把它分给别的设备")));
            }
        }
        _ => issues.push(error("DHCP 地址池的起始、结束地址必须是合法的 IPv4 地址")),
    }

    if !LEASE_MINUTES_RANGE.contains(&d.lease_minutes) {
        issues.push(error(format!(
            "租期 {} 分钟超出合理范围（{}~{} 分钟，常见是 720 分钟即 12 小时）",
            d.lease_minutes,
            LEASE_MINUTES_RANGE.start(),
            LEASE_MINUTES_RANGE.end()
        )));
    }

    if d.dns_router {
        // 路由器自己：dns_servers 不下发，也不校验（切回手动时还在）
    } else if d.dns_servers.len() > MAX_DNS_SERVERS {
        issues.push(error(format!("最多填写 {MAX_DNS_SERVERS} 个 DNS 服务器")));
    }
    for s in d.dns_servers.iter().filter(|_| !d.dns_router) {
        if s.parse::<Ipv4Addr>().is_err() {
            issues.push(error(format!("DNS 服务器 \"{s}\" 不是合法的 IPv4 地址（DHCP 只能下发 IPv4 的 DNS）")));
        }
    }
    if !d.dns_router && d.dns_servers.is_empty() {
        issues.push(warning(
            "没有填写 DNS 服务器：设备能拿到地址，但无法解析域名（可选“路由器自己”，或填 223.5.5.5 等公共 DNS）",
        ));
    }

    if d.static_leases.len() > MAX_STATIC_LEASES {
        issues.push(error(format!("静态分配最多 {MAX_STATIC_LEASES} 条")));
    }
    for (i, l) in d.static_leases.iter().enumerate() {
        let n = i + 1;
        if !valid_mac(&l.mac) {
            issues.push(error(format!("第 {n} 条静态分配：MAC 地址 \"{}\" 格式不对，应形如 aa:bb:cc:dd:ee:ff", l.mac)));
        }
        match l.ip.parse::<Ipv4Addr>() {
            Err(_) => issues.push(error(format!("第 {n} 条静态分配：\"{}\" 不是合法的 IPv4 地址", l.ip))),
            Ok(ip) if !usable(ip) => {
                issues.push(error(format!("第 {n} 条静态分配：{ip} 不在 LAN 网段 {} 内", net.trunc())))
            }
            Ok(ip) if ip == router => issues.push(error(format!("第 {n} 条静态分配：{ip} 是路由器自己的地址"))),
            Ok(_) => {}
        }
        if !l.hostname.is_empty() && !valid_hostname(&l.hostname) {
            issues.push(error(format!(
                "第 {n} 条静态分配：主机名只能用字母、数字和连字符，最长 63 个字符，不能以连字符开头或结尾"
            )));
        }
        let earlier = &d.static_leases[..i];
        if earlier.iter().any(|e| e.mac == l.mac) {
            issues.push(error(format!("第 {n} 条静态分配：MAC 地址 {} 重复了", l.mac)));
        }
        if earlier.iter().any(|e| e.ip == l.ip) {
            issues.push(error(format!("第 {n} 条静态分配：IP {} 已经分给了别的设备", l.ip)));
        }
    }
}

// ───────────── 渲染 ─────────────

/// 渲染出的原生配置，对应 ferrite-proto 里 LAN 的 4 个受控文件。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanRendered {
    pub netdev: String,
    pub bridge_network: String,
    pub ports_network: String,
    /// 关闭 DHCP 时为 None
    pub dnsmasq: Option<String>,
}

pub fn render_netdev() -> String {
    format!("{GENERATED_HEADER}\n[NetDev]\nName={LAN_BRIDGE}\nKind=bridge\n")
}

/// br-lan 的地址配置。`addresses` 通常只有一个；改地址的过渡期是“新地址, 旧地址”两个。
pub fn render_bridge(addresses: &[&str]) -> String {
    let mut s = format!("{GENERATED_HEADER}\n[Match]\nName={LAN_BRIDGE}\n\n[Network]\n");
    for a in addresses {
        let _ = writeln!(s, "Address={a}");
    }
    // 没插网线时也把地址配上，否则 br-lan 一直处于“配置中”，DHCP 服务也起不来
    s.push_str("ConfigureWithoutCarrier=yes\n");
    // LAN 侧不接受别人的路由通告（IPv6 是后续阶段，先关掉）
    s.push_str("IPv6AcceptRA=no\n");
    s
}

pub fn render_ports(members: &[String]) -> String {
    format!(
        "{GENERATED_HEADER}\n[Match]\nName={}\n\n[Network]\nBridge={LAN_BRIDGE}\n# 网口只是网桥的一部分，自己不配地址\nLinkLocalAddressing=no\n",
        members.join(" ")
    )
}

pub fn render_dnsmasq(cfg: &LanConfig) -> Option<String> {
    let d = &cfg.dhcp;
    if !d.enabled {
        return None;
    }
    let net: Ipv4Net = cfg.address.parse().ok()?;
    let mut s = String::from(GENERATED_HEADER);
    s.push_str("# DHCP 部分；DNS 部分（含唯一的 port 行）在 dnsmasq-dns.conf，同一个 dnsmasq 进程\n");
    let _ = writeln!(s, "interface={LAN_BRIDGE}");
    // bind-dynamic：br-lan 上的 IPv6 地址（运营商前缀、ULA）会随拨号出现和消失，dnsmasq 要能自动跟上
    s.push_str("bind-dynamic\n");
    s.push_str("dhcp-authoritative\n");
    let _ = writeln!(s, "dhcp-range={},{},{},{}m", d.range_start, d.range_end, net.netmask(), d.lease_minutes);
    let _ = writeln!(s, "dhcp-option=option:router,{}", net.addr());
    if d.dns_router {
        // 0.0.0.0 在 dnsmasq 里表示“dnsmasq 所在机器在这个网段的地址”，LAN 改地址时也不用跟着改
        let _ = writeln!(s, "{}", crate::dns::ROUTER_DNS_LINE);
    } else if !d.dns_servers.is_empty() {
        let _ = writeln!(s, "dhcp-option=option:dns-server,{}", d.dns_servers.join(","));
    }
    for l in &d.static_leases {
        if l.hostname.is_empty() {
            let _ = writeln!(s, "dhcp-host={},{}", l.mac, l.ip);
        } else {
            let _ = writeln!(s, "dhcp-host={},{},{}", l.mac, l.ip, l.hostname);
        }
    }
    Some(s)
}

pub fn render(cfg: &LanConfig) -> LanRendered {
    LanRendered {
        netdev: render_netdev(),
        bridge_network: render_bridge(&[&cfg.address]),
        ports_network: render_ports(&cfg.members),
        dnsmasq: render_dnsmasq(cfg),
    }
}

/// br-lan 配置文件里的地址行。
pub fn addresses_in_bridge(text: &str) -> Vec<String> {
    text.lines().filter_map(|l| l.strip_prefix("Address=")).map(str::to_string).collect()
}

/// 改 LAN 地址时的过渡配置：磁盘上现在正好有一个旧地址、且和新地址不同，
/// 就让应用时的 br-lan 同时带着“新地址, 旧地址”，确认后再换成只有新地址的版本。
/// 返回过渡期要写入的 br-lan 配置；不需要过渡时返回 None。
pub fn transitional_bridge(cfg: &LanConfig, disk_bridge: Option<&str>) -> Option<String> {
    let old = addresses_in_bridge(disk_bridge?);
    match old.as_slice() {
        [only] if *only != cfg.address && only.parse::<Ipv4Net>().is_ok() => Some(render_bridge(&[&cfg.address, only])),
        _ => None,
    }
}

// ───────────── diff ─────────────

pub fn diff(old: &LanRendered, new: &LanRendered) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    let pairs = [
        ("netdev", old.netdev.as_str(), new.netdev.as_str()),
        ("bridge_network", &old.bridge_network, &new.bridge_network),
        ("ports_network", &old.ports_network, &new.ports_network),
        ("dnsmasq", old.dnsmasq.as_deref().unwrap_or(""), new.dnsmasq.as_deref().unwrap_or("")),
    ];
    for (name, a, b) in pairs {
        if a != b {
            out.push((name, TextDiff::from_lines(a, b).unified_diff().header(name, name).to_string()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wan::{IssueLevel, has_errors};

    fn known() -> Vec<String> {
        vec!["lan0".into(), "lan1".into(), "wan0".into()]
    }

    fn base() -> LanConfig {
        let mut c = LanConfig { members: vec!["lan0".into(), "lan1".into()], ..LanConfig::default() };
        c.dhcp.dns_servers = vec!["223.5.5.5".into()];
        c
    }

    fn check(cfg: &LanConfig) -> Vec<Issue> {
        let known = known();
        let wan: Vec<Ipv4Net> = vec!["192.0.2.0/24".parse().unwrap()];
        validate(cfg, &LanContext { known_ifaces: &known, wan_iface: Some("wan0"), wan_nets: &wan })
    }

    fn errors(cfg: &LanConfig) -> Vec<String> {
        check(cfg).into_iter().filter(|i| i.level == IssueLevel::Error).map(|i| i.message).collect()
    }

    #[test]
    fn default_style_config_is_valid() {
        assert!(check(&base()).is_empty(), "{:?}", check(&base()));
    }

    #[test]
    fn toml_roundtrip_with_static_leases() {
        let mut c = base();
        c.dhcp.static_leases =
            vec![StaticLease { mac: "02:00:00:00:50:10".into(), ip: "192.168.50.10".into(), hostname: "nas".into() }];
        assert_eq!(LanConfig::from_toml(&c.to_toml().unwrap()).unwrap(), c);
    }

    #[test]
    fn rejects_lan_on_the_wan_interface_and_bad_members() {
        let mut c = base();
        c.members = vec!["wan0".into()];
        assert!(errors(&c).iter().any(|m| m.contains("WAN")), "LAN 和 WAN 同一块网卡");
        for bad in [
            vec![],
            vec!["lo".into()],
            vec!["br-lan".into()],
            vec!["lan0".into(), "lan0".into()],
            vec!["lan0;reboot".into()],
        ] {
            c.members = bad.clone();
            assert!(has_errors(&check(&c)), "应拒绝 {bad:?}");
        }
        c.members = vec!["eth9".into()];
        let issues = check(&c);
        assert!(!has_errors(&issues) && issues.iter().any(|i| i.message.contains("eth9")), "不存在的网卡只是警告");
    }

    #[test]
    fn rejects_lan_subnet_overlapping_wan() {
        let mut c = base();
        c.address = "192.0.2.1/24".into();
        c.dhcp.range_start = "192.0.2.100".into();
        c.dhcp.range_end = "192.0.2.199".into();
        assert!(errors(&c).iter().any(|m| m.contains("重叠")), "{:?}", errors(&c));
        // 大网段包住 WAN 也算重叠
        c.address = "192.0.0.1/16".into();
        assert!(errors(&c).iter().any(|m| m.contains("重叠")));
    }

    #[test]
    fn rejects_bad_address() {
        let mut c = base();
        for bad in ["nope", "192.168.50.0/24", "192.168.50.255/24", "192.168.50.1/31", "192.168.50.1/4"] {
            c.address = bad.into();
            assert!(has_errors(&check(&c)), "应拒绝 {bad}");
        }
    }

    #[test]
    fn dhcp_pool_must_be_inside_subnet_and_exclude_router() {
        let mut c = base();
        c.dhcp.range_end = "192.168.51.10".into();
        assert!(errors(&c).iter().any(|m| m.contains("超出")), "地址池超出网段");
        c = base();
        c.dhcp.range_start = "192.168.50.1".into();
        assert!(errors(&c).iter().any(|m| m.contains("路由器自己")), "地址池包含路由器地址");
        c = base();
        c.dhcp.range_start = "192.168.50.200".into();
        assert!(errors(&c).iter().any(|m| m.contains("起始")), "起始大于结束");
        c = base();
        c.dhcp.range_end = "192.168.50.255".into();
        assert!(has_errors(&check(&c)), "广播地址");
        c = base();
        c.dhcp.range_start = "abc".into();
        assert!(has_errors(&check(&c)));
    }

    #[test]
    fn lease_time_must_be_reasonable() {
        let mut c = base();
        for bad in [0, 1, 10081, 999_999] {
            c.dhcp.lease_minutes = bad;
            assert!(errors(&c).iter().any(|m| m.contains("租期")), "应拒绝租期 {bad}");
        }
        c.dhcp.lease_minutes = 2;
        assert!(!has_errors(&check(&c)));
    }

    #[test]
    fn static_leases_reject_bad_mac_duplicates_and_injection() {
        let lease =
            |mac: &str, ip: &str, host: &str| StaticLease { mac: mac.into(), ip: ip.into(), hostname: host.into() };
        let mut c = base();
        c.dhcp.static_leases = vec![lease("02:00:00:00:50:1g", "192.168.50.10", "")];
        assert!(errors(&c).iter().any(|m| m.contains("MAC")), "MAC 格式");

        c.dhcp.static_leases =
            vec![lease("02:00:00:00:50:10", "192.168.50.10", ""), lease("02:00:00:00:50:10", "192.168.50.11", "")];
        assert!(errors(&c).iter().any(|m| m.contains("重复")), "MAC 重复");

        c.dhcp.static_leases =
            vec![lease("02:00:00:00:50:10", "192.168.50.10", ""), lease("02:00:00:00:50:11", "192.168.50.10", "")];
        assert!(errors(&c).iter().any(|m| m.contains("已经分给")), "IP 重复");

        for host in ["nas\ndhcp-script=/tmp/x", "nas,set:evil", "-nas", "nas name", &"a".repeat(64)] {
            c.dhcp.static_leases = vec![lease("02:00:00:00:50:10", "192.168.50.10", host)];
            assert!(errors(&c).iter().any(|m| m.contains("主机名")), "应拒绝主机名 {host:?}");
        }
        c.dhcp.static_leases = vec![lease("02:00:00:00:50:10", "10.0.0.5", "")];
        assert!(errors(&c).iter().any(|m| m.contains("不在 LAN 网段")));
        c.dhcp.static_leases = vec![lease("02:00:00:00:50:10", "192.168.50.1", "")];
        assert!(errors(&c).iter().any(|m| m.contains("路由器自己")));
    }

    #[test]
    fn dns_servers_must_be_ipv4_and_empty_is_a_warning() {
        let mut c = base();
        c.dhcp.dns_servers = vec!["2400:3200::1".into()];
        assert!(has_errors(&check(&c)), "DHCP 只能下发 IPv4 DNS");
        c.dhcp.dns_servers = vec!["1.1.1.1\nport=53".into()];
        assert!(has_errors(&check(&c)));
        c.dhcp.dns_servers = vec![];
        let issues = check(&c);
        assert!(!has_errors(&issues) && issues.iter().any(|i| i.message.contains("DNS")));
    }

    #[test]
    fn router_dns_mode_renders_0000_and_ignores_the_manual_list() {
        let mut c = base();
        c.dhcp.dns_router = true;
        c.dhcp.dns_servers = vec!["不合法".into()];
        let issues = check(&c);
        assert!(!has_errors(&issues) && !issues.iter().any(|i| i.message.contains("DNS")), "{issues:?}");
        let d = render(&c).dnsmasq.unwrap();
        assert!(d.contains("dhcp-option=option:dns-server,0.0.0.0\n"), "{d}");
        assert_eq!(d.matches("dns-server").count(), 1);
    }

    #[test]
    fn disabled_dhcp_skips_pool_checks_and_renders_no_dnsmasq() {
        let mut c = base();
        c.dhcp.enabled = false;
        c.dhcp.range_start = "garbage".into();
        assert!(!has_errors(&check(&c)));
        assert!(render(&c).dnsmasq.is_none());
    }

    #[test]
    fn normalization_fixes_mac_case_and_dashes() {
        let mut c = base();
        c.dhcp.static_leases = vec![StaticLease {
            mac: " AA-BB-CC-DD-EE-0F ".into(),
            ip: " 192.168.50.10".into(),
            hostname: " nas ".into(),
        }];
        let n = c.normalized();
        assert_eq!(n.dhcp.static_leases[0].mac, "aa:bb:cc:dd:ee:0f");
        assert_eq!(n.dhcp.static_leases[0].hostname, "nas");
        assert!(check(&n).is_empty());
    }

    #[test]
    fn render_produces_expected_files() {
        let mut c = base();
        c.dhcp.static_leases = vec![
            StaticLease { mac: "02:00:00:00:50:10".into(), ip: "192.168.50.10".into(), hostname: "nas".into() },
            StaticLease { mac: "02:00:00:00:50:11".into(), ip: "192.168.50.11".into(), hostname: String::new() },
        ];
        let r = render(&c);
        assert!(r.netdev.contains("Name=br-lan\nKind=bridge"));
        assert!(r.bridge_network.contains("Address=192.168.50.1/24\n"));
        assert!(r.ports_network.contains("Name=lan0 lan1\n") && r.ports_network.contains("Bridge=br-lan"));
        let d = r.dnsmasq.unwrap();
        assert!(!d.contains("port="), "LAN 文件不能有 port 行（dnsmasq 不允许关键字重复）");
        for line in [
            "interface=br-lan\n",
            "dhcp-range=192.168.50.100,192.168.50.199,255.255.255.0,720m\n",
            "dhcp-option=option:router,192.168.50.1\n",
            "dhcp-option=option:dns-server,223.5.5.5\n",
            "dhcp-host=02:00:00:00:50:10,192.168.50.10,nas\n",
            "dhcp-host=02:00:00:00:50:11,192.168.50.11\n",
        ] {
            assert!(d.contains(line), "缺少 {line:?}\n{d}");
        }
    }

    #[test]
    fn address_change_gets_a_transitional_bridge() {
        let mut c = base();
        let old = render_bridge(&["192.168.50.1/24"]);
        assert_eq!(transitional_bridge(&c, Some(&old)), None, "地址没变不需要过渡");
        assert_eq!(transitional_bridge(&c, None), None, "第一次配置没有旧地址");
        c.address = "192.168.60.1/24".into();
        let t = transitional_bridge(&c, Some(&old)).unwrap();
        assert_eq!(addresses_in_bridge(&t), vec!["192.168.60.1/24", "192.168.50.1/24"]);
    }

    #[test]
    fn diff_lists_only_changed_files() {
        let a = render(&base());
        assert!(diff(&a, &a).is_empty());
        let mut c = base();
        c.dhcp.lease_minutes = 60;
        let d = diff(&a, &render(&c));
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].0, "dnsmasq");
        assert!(d[0].1.contains("+dhcp-range=192.168.50.100,192.168.50.199,255.255.255.0,60m"));
    }
}
