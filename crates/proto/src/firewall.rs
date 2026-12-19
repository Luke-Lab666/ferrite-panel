//! 防火墙（nftables）：结构化描述 + 唯一的渲染器。
//!
//! panel 和 agent 共用这一份代码：panel 用它生成预览 diff，agent 用它生成真正加载的规则。
//! **agent 不接收任何规则文本**——用户输入只能以类型化字段进来（IPv4 地址、1~65535 的端口号、
//! 协议枚举、符合网卡名规则的字符串），由这里写死的模板渲染，从构造上杜绝注入。
//! 规则备注之类的自由文本只存在 panel 里，不会进规则文件。
//!
//! 模型（信任区）：`lo`、`br-lan` 和用户勾选的管理口是信任区，其余所有网卡默认拒绝入站；
//! 已建立/相关的连接放行；LAN 出到非信任区的流量做伪装（masquerade）；端口转发用 dnat。
//! 只操作自己的一张表 `inet ferrite`，绝不 `flush ruleset`、不碰系统里别的表。

use std::{
    fmt::Write as _,
    net::{Ipv4Addr, Ipv6Addr},
};

use serde::{Deserialize, Serialize};

use crate::{
    LAN_BRIDGE, PPPOE_IFNAME,
    ipv6::{DeviceRule, V6Proto, check_device_rules, ula_router, valid_ula_prefix},
};

/// Ferrite 自己的 nftables 表（family inet）
pub const FW_TABLE: &str = "ferrite";
/// 端口转发最多几条
pub const MAX_FORWARDS: usize = 64;
/// 除 lo、br-lan 外最多几个信任网口
pub const MAX_TRUSTED: usize = 8;
/// 允许转发的网口（可带通配）最多几个
pub const MAX_FORWARD_IFACES: usize = 8;
/// 对外开放的本机端口最多几个（TCP、UDP 分开算）
pub const MAX_OPEN_PORTS: usize = 32;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleSnapshot {
    pub simulated: bool,
    pub generation: u64,
    pub rules: Vec<RuleCounter>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleCounter {
    pub chain: String,
    pub tag: String,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum FwProto {
    Tcp,
    Udp,
}

impl FwProto {
    fn as_str(self) -> &'static str {
        match self {
            FwProto::Tcp => "tcp",
            FwProto::Udp => "udp",
        }
    }
}

/// 一条端口转发：从非信任区进来、目标端口是 `external_port` 的连接，转给 LAN 里的 `internal_ip:internal_port`。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PortForward {
    pub proto: FwProto,
    pub external_port: u16,
    pub internal_ip: Ipv4Addr,
    pub internal_port: u16,
}

/// 对外开放的路由器本机端口：从非信任区（外网等）进来、目标是路由器自己这个端口的新连接放行。
/// IPv4、IPv6 都适用（例如路由器上跑的代理服务、Tailscale 直连端口）。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OpenPort {
    pub proto: FwProto,
    pub port: u16,
}

/// 防火墙的全部意图。panel 发给 agent 的就是它（不是规则文本）。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FirewallSpec {
    #[serde(default, skip_serializing_if = "is_false")]
    pub rule_stats: bool,
    /// 仅统计 br-lan 与指定 WAN 之间已通过过滤的转发流量。默认不装统计链。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_wan: Option<String>,
    /// 除 lo、br-lan 之外的信任网口（管理口），这些网口进来的连接一律放行
    pub trusted_ifaces: Vec<String>,
    /// 是否允许从非信任区 ping 路由器
    pub allow_wan_ping: bool,
    pub forwards: Vec<PortForward>,
    /// IPv6 是否启用：启用后才放行 DHCPv6 回包、转发方向的 ICMPv6 错误报文，并打开 IPv6 转发。
    /// 默认 false：渲染结果和没有 IPv6 功能时逐字节一样。
    #[serde(default)]
    pub ipv6: bool,
    /// 按设备放行的 IPv6 入站规则（只在 `ipv6` 为 true 时生效）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub v6_devices: Vec<DeviceRule>,
    /// 对外开放的本机端口（默认没有）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_ports: Vec<OpenPort>,
    /// 普通转发口可上网并与主网互访。通配排除信任口，明确列出的信任口只与主网互访。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forward_ifaces: Vec<String>,
    /// 允许转发的网口里的设备（如容器）访问路由器本机的 DNS（53/udp、53/tcp）。只放行 53，不放行别的本机服务。
    /// 只在 `forward_ifaces` 不为空时允许为 true。
    #[serde(default, skip_serializing_if = "is_false")]
    pub forward_dns: bool,
    /// 强制局域网用路由器的 DNS：局域网设备发往别处的 53 端口查询，一律改送到路由器自己
    #[serde(default, skip_serializing_if = "is_false")]
    pub force_dns: bool,
    /// IPv6 的 DNS 查询改送到哪个地址：只能是路由器自己的 ULA 地址（网段 + ::1）。
    /// 只在 `force_dns` 和 `ipv6` 都开着时允许出现。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force_dns_v6: Option<Ipv6Addr>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// 是不是“路由器自己的 ULA 地址”（fd 开头的网段 + ::1）
fn is_router_ula(a: &Ipv6Addr) -> bool {
    let prefix = Ipv6Addr::from(u128::from(*a) & !u128::from(u64::MAX));
    valid_ula_prefix(&prefix) && ula_router(&prefix) == *a
}

/// 仅在所有匹配条件之后、动作之前插入匿名计数器。标记只来自固定模板和已校验字段。
fn rule(out: &mut String, stats: bool, condition: &str, action: &str, tag: &str) {
    if stats {
        let _ = writeln!(out, "\t\t{condition} counter {action} comment \"fr1:{tag}\"");
    } else {
        let _ = writeln!(out, "\t\t{condition} {action}");
    }
}

/// 唯一允许的 IPv6 地址转换，含计数的版本也必须与模板逐字一致。
fn dns_v6_rule(proto: &str, to: &Ipv6Addr, stats: bool) -> String {
    let mut s = String::new();
    rule(
        &mut s,
        stats,
        &format!("iifname \"{LAN_BRIDGE}\" meta nfproto ipv6 fib daddr type != local {proto} dport 53"),
        &format!("dnat ip6 to [{to}]:53"),
        &format!("dns6 {proto}"),
    );
    s
}

/// Linux 接口名规则：1~15 个字符，首字符字母或数字，其余允许字母数字和 `. : _ -`。
/// （不含引号、空白、分号、大括号，放进 nft 的双引号里是安全的）
pub fn valid_iface_name(s: &str) -> bool {
    let n = s.len();
    (1..=15).contains(&n)
        && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '_' | '-'))
}

/// 网口匹配写法：完整网卡名，或者“前缀 + 末尾一个 `*`”的通配（例如 `br-*`，nftables 原生支持）。
/// 前缀至少 1 个字符、首字符字母或数字；`*` 只能出现在末尾。
pub fn valid_iface_pattern(s: &str) -> bool {
    match s.strip_suffix('*') {
        Some(prefix) => !prefix.is_empty() && prefix.len() < 15 && !prefix.contains('*') && valid_iface_name(prefix),
        None => valid_iface_name(s),
    }
}

/// 网口匹配写法是否匹配某个网卡名（和 nftables 的规则一致：`*` 只在末尾，表示任意后缀，含空后缀）
pub fn iface_pattern_matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => pattern == name,
    }
}

/// 结构校验（agent 和 panel 都会调用）。和 LAN 网段有关的校验（转发目标是否在 LAN 里）由 panel 做。
pub fn check_spec(spec: &FirewallSpec) -> Result<(), String> {
    if let Some(wan) = &spec.traffic_wan
        && (!valid_iface_name(wan) || wan == "lo" || wan == LAN_BRIDGE || spec.trusted_ifaces.contains(wan))
    {
        return Err("流量统计需要指定一个非信任的 WAN 网口".into());
    }
    if spec.trusted_ifaces.len() > MAX_TRUSTED {
        return Err(format!("信任网口最多 {MAX_TRUSTED} 个"));
    }
    for (i, n) in spec.trusted_ifaces.iter().enumerate() {
        if !valid_iface_name(n) {
            return Err(format!("非法的网卡名: {n:?}"));
        }
        if n == "lo" || n == LAN_BRIDGE {
            return Err(format!("{n} 始终在信任区，不需要再加"));
        }
        if n == PPPOE_IFNAME {
            return Err(format!("{n} 是 WAN 拨号接口，不能设为信任网口"));
        }
        if spec.trusted_ifaces[..i].contains(n) {
            return Err(format!("信任网口 {n} 重复"));
        }
    }
    if !spec.v6_devices.is_empty() && !spec.ipv6 {
        return Err("没有启用 IPv6，不能带按设备放行的规则".into());
    }
    check_device_rules(&spec.v6_devices)?;
    if spec.forwards.len() > MAX_FORWARDS {
        return Err(format!("端口转发最多 {MAX_FORWARDS} 条"));
    }
    for (i, f) in spec.forwards.iter().enumerate() {
        if f.external_port == 0 || f.internal_port == 0 {
            return Err("端口必须在 1~65535 之间".into());
        }
        let ip = f.internal_ip;
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() || ip.is_link_local() {
            return Err(format!("端口转发目标 {ip} 不是普通的单播地址"));
        }
        if spec.forwards[..i].iter().any(|g| g.proto == f.proto && g.external_port == f.external_port) {
            return Err(format!("{} 外部端口 {} 重复", f.proto.as_str(), f.external_port));
        }
    }
    if let Some(a) = &spec.force_dns_v6 {
        if !spec.force_dns || !spec.ipv6 {
            return Err("只有开启强制局域网 DNS 且启用了 IPv6 时，才能带 IPv6 的 DNS 地址".into());
        }
        if !is_router_ula(a) {
            return Err(format!("IPv6 DNS 只能改送到路由器自己的 ULA 地址（网段 + ::1），{a} 不是"));
        }
    }
    if spec.forward_ifaces.len() > MAX_FORWARD_IFACES {
        return Err(format!("允许转发的网口最多 {MAX_FORWARD_IFACES} 个"));
    }
    if spec.forward_dns && spec.forward_ifaces.is_empty() {
        return Err("没有允许转发的网口，不能放行它们访问路由器的 DNS".into());
    }
    for (i, p) in spec.forward_ifaces.iter().enumerate() {
        if !valid_iface_pattern(p) {
            return Err(format!("非法的网口写法: {p:?}"));
        }
        // WAN 拨号口一旦能任意转发，外网就能直接进局域网
        if iface_pattern_matches(p, PPPOE_IFNAME) {
            return Err(format!("{p} 会匹配到 WAN 拨号接口 {PPPOE_IFNAME}，不能设为允许转发"));
        }
        if p == LAN_BRIDGE || p == "lo" {
            return Err(format!("{p} 不需要设为允许转发"));
        }
        if spec.forward_ifaces[..i].contains(p) {
            return Err(format!("允许转发的网口 {p} 重复"));
        }
    }
    if spec.open_ports.len() > MAX_OPEN_PORTS {
        return Err(format!("对外开放的本机端口最多 {MAX_OPEN_PORTS} 个"));
    }
    for (i, o) in spec.open_ports.iter().enumerate() {
        if o.port == 0 {
            return Err("端口必须在 1~65535 之间".into());
        }
        if spec.open_ports[..i].contains(o) {
            return Err(format!("开放端口 {}/{} 重复", o.port, o.proto.as_str()));
        }
        // 端口转发在 prerouting 就把目标改掉了，同一个端口再“开放给本机”永远不会生效，只会让人误解
        if spec.forwards.iter().any(|f| f.proto == o.proto && f.external_port == o.port) {
            return Err(format!("{}/{} 已经用于端口转发，不能同时开放给路由器本机", o.port, o.proto.as_str()));
        }
    }
    Ok(())
}

/// 规则文件开头：先确保表存在、再删掉、再整张重建。`nft -f` 把整个文件当成一个事务，
/// 要么全部生效、要么全部不生效，不会出现“改了一半”的规则。
pub fn replace_prelude() -> String {
    format!("table inet {FW_TABLE}\ndelete table inet {FW_TABLE}\n")
}

/// 渲染规则文件。调用前应先 [`check_spec`]。
pub fn render(spec: &FirewallSpec) -> String {
    let mut s = String::from("#!/usr/sbin/nft -f\n");
    s.push_str("# 由 Ferrite 生成，请勿手工修改——手工修改会在下次应用时被覆盖\n");
    s.push_str("# 只管理 inet ferrite 这一张表，不影响系统里的其他规则\n\n");
    s.push_str(&replace_prelude());
    s.push('\n');
    let mut trusted = vec!["\"lo\"".to_string(), format!("\"{LAN_BRIDGE}\"")];
    trusted.extend(spec.trusted_ifaces.iter().map(|n| format!("\"{n}\"")));
    let _ = writeln!(s, "table inet {FW_TABLE} {{");
    let _ = writeln!(s, "\tset trusted_ifs {{\n\t\ttype ifname\n\t\telements = {{ {} }}\n\t}}\n", trusted.join(", "));

    if let Some(wan) = &spec.traffic_wan {
        s.push_str(&crate::traffic::rules(wan));
    }

    let stats = spec.rule_stats;
    // 入站：信任区放行，其余默认拒绝
    s.push_str("\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n");
    rule(&mut s, stats, "ct state established,related", "accept", "established");
    rule(&mut s, stats, "ct state invalid", "drop", "invalid");
    rule(&mut s, stats, "iifname @trusted_ifs", "accept", "trusted");
    rule(
        &mut s,
        stats,
        "icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert }",
        "accept",
        "icmp6",
    );
    rule(&mut s, stats, "udp sport 67 udp dport 68", "accept", "dhcp");
    if spec.ipv6 {
        rule(&mut s, stats, "ip6 saddr fe80::/10 udp sport 547 udp dport 546", "accept", "dhcp6");
    }
    if spec.allow_wan_ping {
        rule(&mut s, stats, "icmp type echo-request limit rate 10/second", "accept", "ping");
        if spec.ipv6 {
            rule(&mut s, stats, "icmpv6 type echo-request limit rate 10/second", "accept", "ping6");
        }
    }
    // 只在统计时按端口拆开，关闭时保持原来的集合及顺序。
    for proto in [FwProto::Tcp, FwProto::Udp] {
        let list: Vec<String> =
            spec.open_ports.iter().filter(|o| o.proto == proto).map(|o| o.port.to_string()).collect();
        if stats {
            let p = proto.as_str();
            for port in list {
                rule(&mut s, stats, &format!("{p} dport {port}"), "accept", &format!("open {p} {port}"));
            }
        } else if !list.is_empty() {
            let _ = writeln!(s, "\t\t{} dport {{ {} }} accept", proto.as_str(), list.join(", "));
        }
    }
    if spec.forward_dns {
        for p in &spec.forward_ifaces {
            for proto in ["udp", "tcp"] {
                rule(
                    &mut s,
                    stats,
                    &format!("iifname \"{p}\" {proto} dport 53"),
                    "accept",
                    &format!("resolver {proto} {p}"),
                );
            }
        }
    }
    // 最后一条只计数，不改变默认策略、放行顺序和其他模块插入的规则。
    if stats {
        s.push_str("\t\tcounter comment \"fr1:default\"\n");
    }
    s.push_str("\t}\n\n");

    s.push_str("\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n");
    rule(&mut s, stats, "tcp flags syn", "tcp option maxseg size set rt mtu", "mss");
    rule(&mut s, stats, "ct state established,related", "accept", "established");
    rule(&mut s, stats, "ct state invalid", "drop", "invalid");
    // Docker 等程序加载 br_netfilter 并打开 bridge-nf-call-iptables 后，br-lan 内部的二层转发也会经过本链，
    // 进出都是 br-lan。br-lan 在信任集合里，下一条不放行它，必须单独放行，否则局域网设备之间互不相通。
    rule(&mut s, stats, &format!("iifname \"{LAN_BRIDGE}\" oifname \"{LAN_BRIDGE}\""), "accept", "bridge");
    rule(&mut s, stats, &format!("iifname \"{LAN_BRIDGE}\" oifname != @trusted_ifs"), "accept", "lan");
    // 通配不能越过信任区。仅当管理员在两个列表都写明了同一个完整网口名时，
    // 保留该口和主网的双向转发（如已发布主网的 tailscale0），不授予其他方向的转发权限。
    for p in &spec.forward_ifaces {
        if spec.trusted_ifaces.contains(p) && valid_iface_name(p) && p != LAN_BRIDGE && p != "lo" {
            rule(&mut s, stats, &format!("iifname \"{p}\" oifname \"{LAN_BRIDGE}\""), "accept", &format!("from {p}"));
            rule(&mut s, stats, &format!("iifname \"{LAN_BRIDGE}\" oifname \"{p}\""), "accept", &format!("to {p}"));
            continue;
        }
        rule(&mut s, stats, &format!("iifname \"{p}\" iifname != @trusted_ifs"), "accept", &format!("from {p}"));
        rule(
            &mut s,
            stats,
            &format!("iifname \"{LAN_BRIDGE}\" oifname \"{p}\" oifname != @trusted_ifs"),
            "accept",
            &format!("to {p}"),
        );
    }
    // 只放行已配置的 DNAT 目标，多条外部映射可共用一条目标放行规则。
    let mut seen: Vec<(FwProto, Ipv4Addr, u16)> = Vec::new();
    for f in &spec.forwards {
        let key = (f.proto, f.internal_ip, f.internal_port);
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        let (p, ip, port) = (f.proto.as_str(), f.internal_ip, f.internal_port);
        rule(
            &mut s,
            stats,
            &format!("ct status dnat meta nfproto ipv4 ip daddr {ip} {p} dport {port}"),
            "accept",
            &format!("target {p} {ip}:{port}"),
        );
    }
    if spec.ipv6 {
        rule(
            &mut s,
            stats,
            "icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem }",
            "accept",
            "icmp6",
        );
        // 每台设备的同协议端口沿用一个集合，规则标记随端口集合变化。
        for d in &spec.v6_devices {
            for (proto, name) in [(V6Proto::Tcp, "tcp"), (V6Proto::Udp, "udp")] {
                let list: Vec<_> = d.ports.iter().filter(|x| x.proto == proto).map(|x| x.port.to_string()).collect();
                if list.is_empty() {
                    continue;
                }
                let condition = format!(
                    "iifname != @trusted_ifs oifname \"{LAN_BRIDGE}\" ip6 daddr & ::ffff:ffff:ffff:ffff == {} {name} dport {{ {} }}",
                    d.iid,
                    list.join(", ")
                );
                let tag = format!("v6 {name} {:x} {}", u128::from(d.iid), list.join(","));
                rule(&mut s, stats, &condition, "accept", &tag);
            }
        }
    }
    if stats {
        s.push_str("\t\tcounter comment \"fr1:default\"\n");
    }
    s.push_str("\t}\n\n");

    s.push_str("\tchain prerouting {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n");
    if spec.force_dns {
        for p in ["udp", "tcp"] {
            rule(
                &mut s,
                stats,
                &format!("iifname \"{LAN_BRIDGE}\" meta nfproto ipv4 fib daddr type != local {p} dport 53"),
                "redirect to :53",
                &format!("dns4 {p}"),
            );
        }
        if let Some(a) = spec.force_dns_v6.filter(|_| spec.ipv6) {
            for p in ["udp", "tcp"] {
                s.push_str(&dns_v6_rule(p, &a, stats));
            }
        }
    }
    for f in &spec.forwards {
        let (p, ext, ip, port) = (f.proto.as_str(), f.external_port, f.internal_ip, f.internal_port);
        rule(
            &mut s,
            stats,
            // 只改写发往本机地址的连接，不劫持转发网口或访客访问外部同端口的流量
            &format!("iifname != @trusted_ifs meta nfproto ipv4 fib daddr type local {p} dport {ext}"),
            &format!("dnat ip to {ip}:{port}"),
            &format!("dnat {p} {ext} {ip}:{port}"),
        );
    }
    s.push_str("\t}\n\n");

    s.push_str("\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n");
    for p in std::iter::once(LAN_BRIDGE).chain(spec.forward_ifaces.iter().map(String::as_str)) {
        rule(
            &mut s,
            stats,
            &format!("iifname \"{p}\" oifname != @trusted_ifs meta nfproto ipv4"),
            "masquerade",
            &format!("masq {p}"),
        );
    }
    s.push_str("\t}\n}\n");
    s
}

/// 对渲染结果再做一次自检（防模板本身写错）：只能出现 `inet ferrite` 这一张表，
/// 不能有 flush / include / jump / goto / define，不能出现不认识的链。
pub fn self_check(text: &str) -> Result<(), String> {
    let forbidden = ["flush", "include", "jump", "goto", "define", "$", "`"];
    let mut depth = 0i32;
    for (n, line) in text.lines().enumerate() {
        let n = n + 1;
        let t = line.trim();
        if t.starts_with('#') || t.is_empty() {
            continue;
        }
        if let Some(w) = forbidden.iter().find(|w| t.contains(*w)) {
            return Err(format!("第 {n} 行含有不允许的内容 {w:?}"));
        }
        if t.starts_with("table") || t.starts_with("delete") {
            let ok = [
                format!("table inet {FW_TABLE}"),
                format!("delete table inet {FW_TABLE}"),
                format!("table inet {FW_TABLE} {{"),
            ];
            if depth != 0 || !ok.iter().any(|o| o == t) {
                return Err(format!("第 {n} 行：只允许操作 inet {FW_TABLE} 这一张表"));
            }
        }
        // 地址转换动作（不含 `ct status dnat` 这种只是判断连接状态的）必须限定 IPv4：inet 表的 nat 链同时管 IPv4 和 IPv6，
        // 不写明的话开了 IPv6 转发后局域网的 IPv6 也会被转换（NAT66）。本项目不做 NAT66。
        let nat_action = !t.starts_with("ct status") && t.split_whitespace().any(|w| matches!(w, "masquerade" | "snat" | "dnat" | "redirect"));
        // 唯一的例外：把局域网的 IPv6 DNS 查询改送到路由器自己的 ULA 地址（必须和模板逐字一致）
        let dns_v6 = t
            .split_once(" comment ")
            .map_or(t, |(rule, _)| rule)
            .rsplit(' ')
            .next()
            .and_then(|w| w.strip_prefix('[')?.strip_suffix("]:53")?.parse::<Ipv6Addr>().ok())
            .is_some_and(|a| {
                is_router_ula(&a)
                    && ["udp", "tcp"]
                        .iter()
                        .any(|p| dns_v6_rule(p, &a, false).trim() == t || dns_v6_rule(p, &a, true).trim() == t)
            });
        if nat_action && dns_v6 {
            // 放行，继续检查大括号等
        } else if nat_action && !t.contains("meta nfproto ipv4") {
            return Err(format!("第 {n} 行：地址转换必须限定 IPv4（meta nfproto ipv4），本项目不做 NAT66"));
        } else if nat_action && (t.contains("ip6") || t.contains("ipv6")) {
            return Err(format!("第 {n} 行：不允许 IPv6 地址转换（NAT66）"));
        }
        if t.starts_with("chain") {
            let ok = ["chain input {", "chain forward {", "chain prerouting {", "chain postrouting {", "chain device_traffic {"];
            if depth != 1 || !ok.contains(&t) {
                return Err(format!("第 {n} 行：不认识的链 {t:?}"));
            }
        }
        depth += t.matches('{').count() as i32 - t.matches('}').count() as i32;
        if depth < 0 {
            return Err(format!("第 {n} 行：大括号不配对"));
        }
    }
    if depth != 0 {
        return Err("大括号不配对".into());
    }
    Ok(())
}

/// sysctl 配置：IPv6 启用时打开 IPv6 转发
pub const SYSCTL_FORWARD6: &str = "# 由 Ferrite 生成：IPv6 启用后，LAN 设备经路由器访问 IPv6 网络需要打开 IPv6 转发\nnet.ipv6.conf.all.forwarding = 1\n";

/// sysctl 配置：开机时打开 IPv4 转发（运行中的系统由 agent 直接写 /proc）
pub const SYSCTL_FORWARD: &str = "# 由 Ferrite 生成：LAN 设备经路由器上网需要打开 IPv4 转发\nnet.ipv4.ip_forward = 1\n";

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> FirewallSpec {
        FirewallSpec {
            trusted_ifaces: vec!["enp0s1".into()],
            allow_wan_ping: false,
            forwards: vec![
                PortForward { proto: FwProto::Tcp, external_port: 8080, internal_ip: "192.168.50.10".parse().unwrap(), internal_port: 80 },
                PortForward { proto: FwProto::Udp, external_port: 5353, internal_ip: "192.168.50.10".parse().unwrap(), internal_port: 5353 },
            ],
            ipv6: false,
            v6_devices: vec![],
            ..Default::default()
        }
    }

    fn spec6() -> FirewallSpec {
        use crate::ipv6::{DevicePort, V6Proto};
        FirewallSpec {
            allow_wan_ping: true,
            ipv6: true,
            v6_devices: vec![DeviceRule {
                iid: "::211:32ff:fe00:1".parse().unwrap(),
                ports: vec![
                    DevicePort { proto: V6Proto::Tcp, port: 443 },
                    DevicePort { proto: V6Proto::Tcp, port: 8443 },
                    DevicePort { proto: V6Proto::Udp, port: 51820 },
                ],
            }],
            ..spec()
        }
    }

    #[test]
    fn ipv6_render_matches_golden_file_exactly() {
        assert_eq!(render(&spec6()), include_str!("firewall_golden_v6.nft"));
    }

    #[test]
    fn metering_preserves_actions_and_dns_exception() {
        let mut spec = spec6();
        spec.traffic_wan = Some("wan0".into());
        spec.forward_ifaces = vec!["br-*".into(), "docker0".into()];
        spec.forward_dns = true;
        spec.force_dns = true;
        spec.force_dns_v6 = Some("fd00:1:2:3::1".parse().unwrap());
        let plain = render(&spec);
        spec.rule_stats = true;
        check_spec(&spec).unwrap();
        let measured = render(&spec);
        self_check(&measured).unwrap();
        assert!(self_check(&measured.replace("fd00:1:2:3::1", "fd00:1:2:3::2")).is_err());
        assert_eq!(measured.matches("counter comment \"fr1:default\"").count(), 2);
        assert!(measured.contains("dport 8080 counter dnat ip to"));
        let stripped = measured
            .lines()
            .filter(|l| !l.contains("fr1:default"))
            .map(|l| l.split_once(" comment \"fr1:").map_or_else(|| l.into(), |(r, _)| r.replace(" counter ", " ")))
            .collect::<Vec<String>>()
            .join("\n");
        assert_eq!(stripped + "\n", plain);
    }

    #[test]
    fn largest_metered_template_fits_file_and_comment_limits() {
        use crate::ipv6::{DevicePort, V6Proto};
        let mut s = spec6();
        s.rule_stats = true;
        s.traffic_wan = Some("pppoe-wan".into());
        s.forward_ifaces = (0..MAX_FORWARD_IFACES).map(|i| format!("veth{i:011}")).collect();
        s.trusted_ifaces = (0..MAX_TRUSTED).map(|i| format!("mgmt{i:011}")).collect();
        s.force_dns = true;
        s.force_dns_v6 = Some("fddd:ffff:ffff:ffff::1".parse().unwrap());
        s.forward_dns = true;
        s.forwards = (0..MAX_FORWARDS as u16)
            .map(|i| PortForward {
                proto: FwProto::Tcp,
                external_port: 30000 + i,
                internal_ip: "192.168.100.101".parse().unwrap(),
                internal_port: 40000 + i,
            })
            .collect();
        s.open_ports = (0..MAX_OPEN_PORTS as u16).map(|i| OpenPort { proto: FwProto::Udp, port: 31000 + i }).collect();
        for split in [false, true] {
            s.v6_devices = (0..crate::ipv6::MAX_DEVICE_RULES)
                .map(|i| DeviceRule {
                    iid: Ipv6Addr::from((u64::MAX - i as u64) as u128),
                    ports: (0..crate::ipv6::MAX_DEVICE_PORTS as u16)
                        .map(|j| DevicePort {
                            proto: if split && j % 2 == 0 { V6Proto::Udp } else { V6Proto::Tcp },
                            port: 50000 + j,
                        })
                        .collect(),
                })
                .collect();
            check_spec(&s).unwrap();
            let text = render(&s);
            self_check(&text).unwrap();
            assert!(text.len() <= 65536, "规则文件 {} 字节", text.len());
            assert!(text.lines().filter_map(|l| l.split_once(" comment \"")).all(|(_, v)| v.len() <= 128));
        }
    }

    #[test]
    fn ipv6_rules_only_appear_when_enabled_and_never_nat66() {
        let off = render(&spec());
        assert!(!off.contains("sport 547") && !off.contains("ip6 daddr") && !off.contains("icmpv6 type echo-request"));
        let on = render(&spec6());
        assert!(on.contains("ip6 saddr fe80::/10 udp sport 547 udp dport 546 accept"));
        assert!(on.contains("icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept"));
        assert!(on.contains("ip6 daddr & ::ffff:ffff:ffff:ffff == ::211:32ff:fe00:1 tcp dport { 443, 8443 } accept"));
        assert!(on.contains("ip6 daddr & ::ffff:ffff:ffff:ffff == ::211:32ff:fe00:1 udp dport { 51820 } accept"));
        // 入站默认拒绝：按设备放行只出现在 forward 链里，且只放行去往 br-lan 的
        assert!(on.lines().filter(|l| l.contains("ip6 daddr")).all(|l| l.contains("oifname \"br-lan\"") && l.contains("iifname != @trusted_ifs")));
        // 所有地址转换都限定 IPv4
        assert!(on.lines().filter(|l| !l.contains("ct status") && (l.contains("masquerade") || l.contains("dnat"))).all(|l| l.contains("meta nfproto ipv4")));
        assert!(self_check(&on).is_ok(), "{:?}", self_check(&on));
    }

    #[test]
    fn self_check_rejects_nat66_and_unqualified_nat() {
        let good = render(&spec6());
        assert!(self_check(&good.replace("meta nfproto ipv4 masquerade", "masquerade")).is_err());
        assert!(self_check(&good.replace("meta nfproto ipv4 fib daddr type local tcp dport 8080", "fib daddr type local tcp dport 8080")).is_err());
        assert!(self_check(&good.replace("oifname != @trusted_ifs meta nfproto ipv4 masquerade", "oifname != @trusted_ifs ip6 saddr fd00::/8 masquerade")).is_err());
    }

    #[test]
    fn only_own_port_forwards_pass_forward_chain() {
        let r = render(&spec());
        // 不能笼统放行所有 DNAT（Docker 自己的 DNAT 也会被放行）
        assert!(!r.contains("ct status dnat accept"));
        assert!(r.contains("\t\tct status dnat meta nfproto ipv4 ip daddr 192.168.50.10 tcp dport 80 accept\n"));
        assert!(r.contains("\t\tct status dnat meta nfproto ipv4 ip daddr 192.168.50.10 udp dport 5353 accept\n"));
        // 两个外部端口转到同一个内部地址端口：放行规则只出现一次
        let mut s = spec();
        s.forwards.push(PortForward { proto: FwProto::Tcp, external_port: 8081, internal_ip: "192.168.50.10".parse().unwrap(), internal_port: 80 });
        assert_eq!(render(&s).matches("ip daddr 192.168.50.10 tcp dport 80 accept").count(), 1);
        // 没有端口转发：转发链里不放行任何 DNAT 连接
        s.forwards.clear();
        assert!(!render(&s).contains("ct status dnat"));
    }

    #[test]
    fn open_ports_render_in_input_chain() {
        let mut s = spec();
        assert!(!render(&s).contains("dport {"), "默认不开放任何本机端口");
        s.open_ports = vec![
            OpenPort { proto: FwProto::Tcp, port: 32123 },
            OpenPort { proto: FwProto::Udp, port: 32123 },
            OpenPort { proto: FwProto::Udp, port: 41641 },
        ];
        check_spec(&s).unwrap();
        let r = render(&s);
        let input = &r[r.find("chain input").unwrap()..r.find("chain forward").unwrap()];
        assert!(input.contains("\t\ttcp dport { 32123 } accept\n"), "{input}");
        assert!(input.contains("\t\tudp dport { 32123, 41641 } accept\n"), "{input}");
        self_check(&r).unwrap();

        let mut bad = s.clone();
        bad.open_ports.push(OpenPort { proto: FwProto::Udp, port: 41641 });
        assert!(check_spec(&bad).is_err(), "重复");
        let mut bad = s.clone();
        bad.open_ports.push(OpenPort { proto: FwProto::Tcp, port: 0 });
        assert!(check_spec(&bad).is_err(), "端口 0");
        let mut bad = s.clone();
        bad.open_ports.push(OpenPort { proto: FwProto::Tcp, port: 8080 });
        assert!(check_spec(&bad).is_err(), "和端口转发的外部端口冲突");
        let mut ok = s.clone();
        ok.open_ports.push(OpenPort { proto: FwProto::Udp, port: 8080 });
        assert!(check_spec(&ok).is_ok(), "协议不同不算冲突");
        let mut bad = s;
        bad.open_ports = (1..=MAX_OPEN_PORTS as u16 + 1).map(|port| OpenPort { proto: FwProto::Tcp, port: 10000 + port }).collect();
        assert!(check_spec(&bad).is_err(), "超过上限");
    }

    #[test]
    fn forward_ifaces_allow_wildcards_but_never_wan() {
        for ok in ["docker0", "br-*", "tailscale0", "veth*", "a*", "wg0.10"] {
            assert!(valid_iface_pattern(ok), "{ok}");
        }
        for bad in ["*", "**", "br*-", "br-**", "-br*", "br-\"*", "a b*", "abcdefghijklmno*", ""] {
            assert!(!valid_iface_pattern(bad), "{bad}");
        }
        assert!(iface_pattern_matches("br-*", "br-lan") && iface_pattern_matches("br-*", "br-") && !iface_pattern_matches("br-*", "bridge0"));
        assert!(iface_pattern_matches("docker0", "docker0") && !iface_pattern_matches("docker0", "docker01"));

        let mut s = spec();
        s.forward_ifaces = vec!["docker0".into(), "br-*".into(), "tailscale0".into()];
        check_spec(&s).unwrap();
        let r = render(&s);
        self_check(&r).unwrap();
        let fwd = &r[r.find("chain forward").unwrap()..r.find("chain prerouting").unwrap()];
        for n in ["docker0", "br-*", "tailscale0"] {
            assert!(fwd.contains(&format!("\t\tiifname \"{n}\" iifname != @trusted_ifs accept\n")), "{fwd}");
            assert!(fwd.contains(&format!("\t\tiifname \"br-lan\" oifname \"{n}\" oifname != @trusted_ifs accept\n")), "{fwd}");
            assert!(r.contains(&format!("\t\tiifname \"{n}\" oifname != @trusted_ifs meta nfproto ipv4 masquerade\n")), "{r}");
        }
        // 通配排除信任区后，br_netfilter 下 br-lan 内部互访只靠这条单独放行，且只放行进出都是 br-lan 的
        let bridge: Vec<_> = fwd.lines().filter(|l| l.contains("oifname \"br-lan\"")).collect();
        assert_eq!(bridge, ["\t\tiifname \"br-lan\" oifname \"br-lan\" accept"], "{fwd}");
        // 不进信任区：不影响入站
        assert!(r.contains("elements = { \"lo\", \"br-lan\", \"enp0s1\" }"));

        for bad in ["pppoe-wan", "ppp*", "p*", "pppoe-*", "br-lan", "lo", "x y"] {
            let mut b = spec();
            b.forward_ifaces = vec![bad.into()];
            assert!(check_spec(&b).is_err(), "应拒绝 {bad}");
        }
        // 不勾“用路由器的 DNS”时输入链里没有它们
        let input = &r[r.find("chain input").unwrap()..r.find("chain forward").unwrap()];
        assert!(!input.contains("docker0") && !input.contains("br-*"), "{input}");
        let mut b = spec();
        b.forward_ifaces = vec!["docker0".into(), "docker0".into()];
        assert!(check_spec(&b).is_err(), "重复");
        b.forward_ifaces = (0..=MAX_FORWARD_IFACES).map(|i| format!("veth{i}")).collect();
        assert!(check_spec(&b).is_err(), "超过上限");
    }

    #[test]
    fn explicit_trusted_forward_is_lan_only_and_a_wildcard_is_not_consent() {
        let mut s = spec();
        s.trusted_ifaces = vec!["tailscale0".into(), "br-admin".into()];
        s.forward_ifaces = vec!["tailscale0".into(), "br-*".into()];
        for stats in [false, true] {
            s.rule_stats = stats;
            let rules = render(&s);
            self_check(&rules).unwrap();
            let forward = rules.split("chain forward {").nth(1).unwrap().split('}').next().unwrap();
            assert!(forward.contains(r#"iifname "tailscale0" oifname "br-lan""#));
            assert!(forward.contains(r#"iifname "br-lan" oifname "tailscale0""#));
            assert_eq!(forward.matches("tailscale0").count(), if stats { 4 } else { 2 });
            assert!(!forward.contains("br-admin"));
            assert!(forward.contains(r#"iifname "br-*" iifname != @trusted_ifs"#));
            assert!(forward.contains(r#"oifname "br-*" oifname != @trusted_ifs"#));
        }
        s.forward_ifaces = vec!["tail*".into()];
        let rules = render(&s);
        assert!(!rules.contains(r#"oifname "tailscale0""#));
    }

    #[test]
    fn forward_dns_opens_only_port_53_on_forward_ifaces() {
        let mut s = spec();
        s.forward_ifaces = vec!["docker0".into(), "br-*".into()];
        let before = render(&s);
        s.forward_dns = true;
        check_spec(&s).unwrap();
        let r = render(&s);
        self_check(&r).unwrap();
        let input = &r[r.find("chain input").unwrap()..r.find("chain forward").unwrap()];
        for n in ["docker0", "br-*"] {
            for p in ["udp", "tcp"] {
                assert!(input.contains(&format!("\t\tiifname \"{n}\" {p} dport 53 accept\n")), "{input}");
            }
        }
        // 只多出这 4 行，别的一字不差
        let extra: Vec<&str> = r.lines().filter(|l| !before.lines().any(|b| b == *l)).collect();
        assert_eq!(extra.len(), 4, "{extra:?}");
        assert!(extra.iter().all(|l| l.ends_with("dport 53 accept") && !l.contains("pppoe-wan")), "{extra:?}");
        // 没有允许转发的网口时不能开
        let mut b = spec();
        b.forward_dns = true;
        assert!(check_spec(&b).is_err());
        // 序列化：不开时不出现这个字段（旧 agent 兼容）
        assert!(!serde_json::to_string(&spec()).unwrap().contains("forward_dns"));
    }

    #[test]
    fn force_dns_redirects_v4_and_v6_to_router_only() {
        let ula: Ipv6Addr = "fddd:8fd6:161b:1::1".parse().unwrap();
        let mut s = spec6();
        assert!(!render(&s).contains("dport 53 "), "默认不劫持");
        s.force_dns = true;
        check_spec(&s).unwrap();
        let r = render(&s);
        assert!(r.contains("\t\tiifname \"br-lan\" meta nfproto ipv4 fib daddr type != local udp dport 53 redirect to :53\n"), "{r}");
        assert!(r.contains("\t\tiifname \"br-lan\" meta nfproto ipv4 fib daddr type != local tcp dport 53 redirect to :53\n"));
        assert!(!r.contains("nfproto ipv6"), "没给 ULA 就不劫持 IPv6");
        self_check(&r).unwrap();

        s.force_dns_v6 = Some(ula);
        check_spec(&s).unwrap();
        let r = render(&s);
        assert!(r.contains("\t\tiifname \"br-lan\" meta nfproto ipv6 fib daddr type != local udp dport 53 dnat ip6 to [fddd:8fd6:161b:1::1]:53\n"), "{r}");
        assert!(r.contains("\t\tiifname \"br-lan\" meta nfproto ipv6 fib daddr type != local tcp dport 53 dnat ip6 to [fddd:8fd6:161b:1::1]:53\n"));
        self_check(&r).unwrap();
        // 劫持规则只在 prerouting 里
        let pre = &r[r.find("chain prerouting").unwrap()..r.find("chain postrouting").unwrap()];
        assert_eq!(pre.matches("dport 53 ").count(), 4);

        // 规格层面：没开 IPv6、没开劫持、不是路由器 ULA ::1 都拒绝
        for (force, v6, addr) in [(true, false, ula), (false, true, ula)] {
            let b = FirewallSpec { force_dns: force, ipv6: v6, force_dns_v6: Some(addr), v6_devices: vec![], ..spec() };
            assert!(check_spec(&b).is_err());
        }
        for bad in ["fddd:8fd6:161b:1::2", "2408:8215:6e11:f800::1", "fc00::1", "fddd:8fd6:161b:1::"] {
            let b = FirewallSpec { force_dns_v6: Some(bad.parse().unwrap()), ..s.clone() };
            assert!(check_spec(&b).is_err(), "应拒绝 {bad}");
        }

        // 自检：只放行和模板逐字一致的 IPv6 dnat，改目标端口、地址、网口、动作都拒绝
        for (from, to) in [
            ("dnat ip6 to [fddd:8fd6:161b:1::1]:53\n", "dnat ip6 to [fddd:8fd6:161b:1::1]:5353\n"),
            ("dnat ip6 to [fddd:8fd6:161b:1::1]:53\n", "dnat ip6 to [2001:db8::1]:53\n"),
            ("dnat ip6 to [fddd:8fd6:161b:1::1]:53\n", "dnat ip6 to [fddd:8fd6:161b:1::2]:53\n"),
            ("iifname \"br-lan\" meta nfproto ipv6", "iifname \"pppoe-wan\" meta nfproto ipv6"),
            ("udp dport 53 dnat ip6", "udp dport 80 dnat ip6"),
            ("fib daddr type != local udp dport 53 dnat", "udp dport 53 dnat"),
        ] {
            let bad = r.replacen(from, to, 1);
            assert_ne!(bad, r, "{from}");
            assert!(self_check(&bad).is_err(), "自检应拒绝：{to}");
        }
        let nat66 = r.replace(
            "iifname \"br-lan\" oifname != @trusted_ifs meta nfproto ipv4 masquerade",
            "iifname \"br-lan\" meta nfproto ipv6 fib daddr type != local udp dport 53 masquerade",
        );
        assert!(self_check(&nat66).is_err());
    }

    #[test]
    fn v6_device_rules_need_ipv6_enabled() {
        let mut s = spec6();
        assert!(check_spec(&s).is_ok());
        s.ipv6 = false;
        assert!(check_spec(&s).is_err());
    }

    #[test]
    fn render_contains_expected_rules_and_passes_self_check() {
        let r = render(&spec());
        assert!(r.contains("table inet ferrite\ndelete table inet ferrite\n"), "{r}");
        assert!(r.contains("elements = { \"lo\", \"br-lan\", \"enp0s1\" }"));
        assert!(r.contains("type filter hook input priority filter; policy drop;"));
        assert!(r.contains("iifname != @trusted_ifs meta nfproto ipv4 fib daddr type local tcp dport 8080 dnat ip to 192.168.50.10:80\n"));
        assert!(r.contains("iifname != @trusted_ifs meta nfproto ipv4 fib daddr type local udp dport 5353 dnat ip to 192.168.50.10:5353\n"));
        assert!(r.contains("iifname \"br-lan\" oifname != @trusted_ifs meta nfproto ipv4 masquerade"));
        assert!(r.contains("tcp option maxseg size set rt mtu"));
        assert!(!r.contains("echo-request"), "默认不允许 WAN ping");
        assert!(!r.contains("flush"));
        self_check(&r).unwrap();
        let mut s = spec();
        s.allow_wan_ping = true;
        assert!(render(&s).contains("icmp type echo-request"));
    }

    /// 逐字比对固定样例：模板的任何改动都必须同时更新样例文件（并在虚拟机里重新 nft -c 验证）。
    #[test]
    fn render_matches_golden_file_exactly() {
        let mut s = spec();
        s.allow_wan_ping = true;
        assert_eq!(render(&s), include_str!("firewall_golden.nft"));
    }

    #[test]
    fn check_spec_rejects_bad_input() {
        let bad_names = ["enp0s1\"; flush ruleset; \"", "a b", "x}", "eth0\n", "", "abcdefghijklmnop", "lo", "br-lan", "pppoe-wan"];
        for n in bad_names {
            let mut s = spec();
            s.trusted_ifaces = vec![n.into()];
            assert!(check_spec(&s).is_err(), "应拒绝网卡名 {n:?}");
        }
        let mut s = spec();
        s.trusted_ifaces = vec!["enp0s1".into(), "enp0s1".into()];
        assert!(check_spec(&s).is_err());

        for (ext, ip, int) in [(0, "192.168.50.10", 80), (80, "192.168.50.10", 0), (80, "0.0.0.0", 80), (80, "127.0.0.1", 80), (80, "224.0.0.1", 80), (80, "255.255.255.255", 80)] {
            let mut s = spec();
            s.forwards = vec![PortForward { proto: FwProto::Tcp, external_port: ext, internal_ip: ip.parse().unwrap(), internal_port: int }];
            assert!(check_spec(&s).is_err(), "应拒绝 {ext} {ip} {int}");
        }
        let mut s = spec();
        s.forwards.push(s.forwards[0].clone());
        assert!(check_spec(&s).is_err(), "同协议同外部端口重复");
        let mut s = spec();
        s.forwards[1].proto = FwProto::Tcp;
        s.forwards[1].external_port = 8081;
        assert!(check_spec(&s).is_ok());
        s.forwards = vec![s.forwards[0].clone(); MAX_FORWARDS + 1];
        assert!(check_spec(&s).is_err());
    }

    #[test]
    fn deserializing_rejects_unknown_fields_and_out_of_range_values() {
        let ok = r#"{"trusted_ifaces":[],"allow_wan_ping":false,"forwards":[{"proto":"tcp","external_port":80,"internal_ip":"192.168.50.10","internal_port":80}]}"#;
        assert!(serde_json::from_str::<FirewallSpec>(ok).is_ok());
        for bad in [
            ok.replace("\"allow_wan_ping\"", "\"raw_rules\":\"flush ruleset\",\"allow_wan_ping\""),
            ok.replace("\"proto\":\"tcp\"", "\"proto\":\"tcp; flush ruleset\""),
            ok.replace("\"external_port\":80", "\"external_port\":65536"),
            ok.replace("\"external_port\":80", "\"external_port\":\"80; drop\""),
            ok.replace("192.168.50.10", "192.168.50.10:22"),
            ok.replace("\"internal_port\":80", "\"internal_port\":80,\"comment\":\"x\""),
        ] {
            assert!(serde_json::from_str::<FirewallSpec>(&bad).is_err(), "应拒绝 {bad}");
        }
    }

    #[test]
    fn self_check_catches_template_mistakes() {
        let good = render(&spec());
        for bad in [
            good.replace("table inet ferrite {", "table ip filter {"),
            format!("{good}flush ruleset\n"),
            format!("{good}include \"/tmp/x\"\n"),
            good.replace("chain input {", "chain evil {"),
            good.replace("\t\tct status dnat meta nfproto ipv4 ip daddr 192.168.50.10 tcp dport 80 accept\n", "\t\tjump evil\n"),
            good.replace("delete table inet ferrite", "delete table inet filter"),
            good.trim_end().trim_end_matches('}').to_string(),
        ] {
            assert!(self_check(&bad).is_err(), "自检应拒绝：\n{bad}");
        }
    }
}
