//! IPv6 的结构化规格、固定模板渲染、渲染结果自检。panel（预览）和 agent（真正写入）共用这一份代码。
//!
//! 架构说明见 docs/ARCHITECTURE.md。
//! - WAN 侧：pppd 加 `+ipv6`，networkd 在 `pppoe-wan`（或 DHCP 网卡）上跑 DHCPv6-PD，前缀长度自动识别；
//! - LAN 侧：networkd 的 `DHCPPrefixDelegation` 从拿到的前缀里分一个 /64 给 `br-lan`，**不发 RA**；
//! - **只有 radvd 发 RA**：通告当前前缀、固定的 ULA、RDNSS（路由器的 ULA 地址）、MTU；
//!   换前缀时旧前缀以首选寿命 0 通告，终端立刻不再用它建新连接；
//! - panel 只发结构化的 [`Ipv6Spec`]，配置文本由 agent 用固定模板生成；radvd 配置依赖“此刻 br-lan 上有哪些前缀”，
//!   所以渲染函数多收一个 [`RaState`]（agent 读系统得到，不信任 panel）。

use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};

pub const GENERATED_HEADER: &str = "# 由 Ferrite 自动生成，请勿手工修改——手工修改会在下次应用时被覆盖\n";
/// 局域网里路由器的 ULA 地址固定用网段的 ::1（RDNSS 和 ferrite.lan 的 AAAA 都指向它）
pub const ULA_ROUTER_HOST: u128 = 1;
/// 旧前缀弃用后最多还保留多久（秒）：RFC 4862 规定终端最多把有效期缩短到 2 小时
pub const OLD_PREFIX_VALID_SECS: u32 = 7200;
/// 正常前缀的寿命（秒）：首选 1 小时，有效 1 天
pub const PREFERRED_SECS: u32 = 3600;
pub const VALID_SECS: u32 = 86400;
/// 按设备放行的规则最多几条
pub const MAX_DEVICE_RULES: usize = 64;
/// 每条设备规则最多放行几个端口
pub const MAX_DEVICE_PORTS: usize = 16;
/// RDNSS / 前缀路由的寿命（秒）
const RDNSS_LIFETIME: u32 = 1800;
/// radvd 发 RA 的间隔（秒）
const RA_MIN: u32 = 200;
const RA_MAX: u32 = 600;
/// 路由器自己的 IPv6 默认路由优先级：比虚拟机 / 管理网卡上别处来的默认路由更优先
const WAN_ROUTE_METRIC: u32 = 100;

/// 向运营商要多大的前缀（不指定 = 运营商给多少收多少，/56、/60、/64 都能识别）
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PdHint {
    pub prefix_len: u8,
}

/// 放行 IPv6 入站的协议
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum V6Proto {
    Tcp,
    Udp,
}

impl V6Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            V6Proto::Tcp => "tcp",
            V6Proto::Udp => "udp",
        }
    }
}

/// 一台设备放行的一个端口
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DevicePort {
    pub proto: V6Proto,
    pub port: u16,
}

/// 按设备放行（属于防火墙，放在 [`crate::firewall::FirewallSpec`] 里）：用地址的后 64 位（接口标识）匹配，前缀怎么变规则都不用改；只放行从非信任区进来、去往 LAN 的连接。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceRule {
    /// 后 64 位，写成 `::1234:56ff:fe78:9abc` 的形式（高 64 位必须为 0）
    pub iid: Ipv6Addr,
    pub ports: Vec<DevicePort>,
}

/// IPv6 的全部意图。panel 发给 agent 的就是它（不是配置文本）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ipv6Spec {
    /// WAN 网卡：PPPoE 时是 `pppoe-wan`，DHCP / 静态时是物理网卡名
    pub wan_iface: String,
    /// WAN 是不是 PPPoE（决定 MTU 和要不要给 pppd 加 `+ipv6`）
    pub pppoe: bool,
    /// 通告给局域网的 MTU（PPPoE 时 1492，其余 1500）
    pub mtu: u16,
    /// 局域网固定的 ULA 网段，形如 `fd12:3456:789a:1::/64`（第一次启用时随机生成并保存）
    pub ula_prefix: Ipv6Addr,
    /// 从拿到的前缀里取第几个 /64 给 br-lan（0 起）
    pub subnet_id: u8,
    /// 想要多大的前缀；None = 不指定
    pub pd_hint: Option<PdHint>,
}

/// IPv6 当前的实际状态（agent 读系统得到，给界面和概览用）
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ipv6Status {
    /// Ferrite 的 IPv6 配置是否已写在磁盘上（= 已启用）
    pub configured: bool,
    /// radvd 服务是否在运行
    pub radvd_running: bool,
    /// WAN 网卡（pppoe-wan 或物理网卡）上的全局 IPv6 地址（运营商直接给地址的情况）
    pub wan_addrs: Vec<String>,
    /// 运营商委派下来的前缀（带长度，如 `2001:db8:10:10::/60`）；拿不到为 None
    pub delegated: Option<String>,
    /// br-lan 上的全局 /64 前缀（不含 ULA），不带长度
    pub lan_prefixes: Vec<String>,
    /// 有没有指向 WAN 的 IPv6 默认路由
    pub default_route: bool,
    /// 刚被替换掉、radvd 还在以寿命 0 通告的旧前缀
    pub old_prefixes: Vec<String>,
    /// 最近一次前缀变化的时间（Unix 毫秒），没有为 None
    pub last_change_ms: Option<i64>,
}

/// 此刻 br-lan 上的前缀状态（agent 从系统读出来）。radvd 配置据此渲染。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RaState {
    /// 当前有效的公网 /64 前缀（拿到 PD 才有）
    pub current: Option<Ipv6Addr>,
    /// 刚被替换掉、还要以首选寿命 0 通告一段时间的旧前缀
    pub old: Vec<Ipv6Addr>,
}

/// ULA 网段本身：fd 开头（本地生成的 ULA），后 64 位全 0
pub fn valid_ula_prefix(a: &Ipv6Addr) -> bool {
    a.octets()[0] == 0xfd && u128::from(*a) as u64 == 0
}

/// 路由器在 ULA 里的地址（网段 + ::1）
pub fn ula_router(ula_prefix: &Ipv6Addr) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(*ula_prefix) | ULA_ROUTER_HOST)
}

/// 公网前缀只允许 2000::/3（全局单播），而且不能是文档前缀以外的保留段之外的东西；
/// 测试用的文档前缀 2001:db8::/32 也允许（虚拟机实测要用）。
pub fn valid_global_prefix(a: &Ipv6Addr) -> bool {
    a.octets()[0] & 0xe0 == 0x20 && u128::from(*a) as u64 == 0
}

fn valid_iface_name(s: &str) -> bool {
    let n = s.len();
    (1..=15).contains(&n)
        && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '_' | '-'))
}

/// 结构校验（agent 和 panel 都会调用）
pub fn check_spec(spec: &Ipv6Spec) -> Result<(), String> {
    if !valid_iface_name(&spec.wan_iface) {
        return Err(format!("WAN 网卡名 {:?} 不合法", spec.wan_iface));
    }
    if !(1280..=1500).contains(&spec.mtu) {
        return Err("MTU 应在 1280 到 1500 之间".into());
    }
    if !valid_ula_prefix(&spec.ula_prefix) {
        return Err("ULA 网段必须是 fd 开头、后 64 位为 0 的 /64".into());
    }
    if let Some(h) = &spec.pd_hint
        && !(48..=64).contains(&h.prefix_len)
    {
        return Err("想要的前缀长度应在 /48 到 /64 之间".into());
    }
    Ok(())
}

/// 按设备放行规则的结构校验（防火墙 `check_spec` 调用）
pub fn check_device_rules(rules: &[DeviceRule]) -> Result<(), String> {
    if rules.len() > MAX_DEVICE_RULES {
        return Err(format!("按设备放行最多 {MAX_DEVICE_RULES} 条"));
    }
    for (i, r) in rules.iter().enumerate() {
        if u128::from(r.iid) >> 64 != 0 || u128::from(r.iid) as u64 == 0 {
            return Err(format!("设备标识 {} 不合法：应形如 ::1234:56ff:fe78:9abc（只有后 64 位）", r.iid));
        }
        if rules[..i].iter().any(|o| o.iid == r.iid) {
            return Err(format!("设备 {} 重复，同一台设备的端口请写在同一条里", r.iid));
        }
        if r.ports.is_empty() || r.ports.len() > MAX_DEVICE_PORTS {
            return Err(format!("设备 {} 的端口数应在 1 到 {MAX_DEVICE_PORTS} 之间", r.iid));
        }
        if r.ports.iter().any(|p| p.port == 0) {
            return Err(format!("设备 {} 的端口不能是 0", r.iid));
        }
        for (j, p) in r.ports.iter().enumerate() {
            if r.ports[..j].contains(p) {
                return Err(format!("设备 {} 的 {} 端口 {} 重复", r.iid, p.proto.as_str(), p.port));
            }
        }
    }
    Ok(())
}

// ───────────── networkd ─────────────

/// WAN 侧的 DHCPv6-PD 配置。
/// - PPPoE：写成独立的 .network（匹配 `pppoe-wan`，文件名排在 WAN 模块那份前面）。IPv4 由 pppd 配好，
///   networkd 只管 IPv6，`KeepConfiguration=yes` 保证不动 pppd 的 IPv4。
/// - DHCP 网卡：写成 WAN 那份 .network 的 drop-in（`DHCP=yes` 覆盖原来的 `DHCP=ipv4`），不能另起一个同名匹配的文件，
///   否则 networkd 只认第一份，会把 WAN 原来的 DHCPv4 设置盖掉。agent 按 `spec.pppoe` 决定写到哪个路径。
///
/// `DHCPv6Client=yes` + `WithoutRA=solicit`：运营商的 RA 不一定带“要用 DHCPv6”的标志，也照样去要前缀。
/// `RouteMetric=100`：运营商 RA 给的默认路由比管理网卡等别处来的更优先。
pub fn render_wan_network(spec: &Ipv6Spec) -> String {
    let mut s = String::from(GENERATED_HEADER);
    if spec.pppoe {
        let _ = std::fmt::Write::write_fmt(&mut s, format_args!("\n[Match]\nName={}\n\n[Network]\n", spec.wan_iface));
        s.push_str("DHCP=ipv6\nIPv6AcceptRA=yes\nLinkLocalAddressing=ipv6\nKeepConfiguration=yes\n");
    } else {
        s.push_str("\n[Network]\nDHCP=yes\nIPv6AcceptRA=yes\nLinkLocalAddressing=ipv6\n");
    }
    s.push_str("\n[DHCPv6]\nWithoutRA=solicit\nUseDNS=no\n");
    if let Some(h) = &spec.pd_hint {
        let _ = std::fmt::Write::write_fmt(&mut s, format_args!("PrefixDelegationHint=::/{}\n", h.prefix_len));
    }
    let _ = std::fmt::Write::write_fmt(&mut s, format_args!("\n[IPv6AcceptRA]\nUseDNS=no\nDHCPv6Client=yes\nRouteMetric={WAN_ROUTE_METRIC}\n"));
    s
}

/// br-lan 的 IPv6 追加配置（networkd drop-in）：从 WAN 拿到的前缀里分一个 /64，路由器取 `::1`；
/// 另外固定配一个 ULA 地址。**不发 RA**（`IPv6SendRA=no`、`Announce=no`）：RA 只由 radvd 发。
pub fn render_lan_dropin(spec: &Ipv6Spec) -> String {
    format!(
        "{GENERATED_HEADER}\n[Network]\nDHCPPrefixDelegation=yes\nIPv6SendRA=no\nAddress={}/64\n\n\
         [DHCPPrefixDelegation]\nUplinkInterface={}\nSubnetId={}\nAnnounce=no\nAssign=yes\nToken=::1\n",
        ula_router(&spec.ula_prefix),
        spec.wan_iface,
        spec.subnet_id,
    )
}

/// pppd 的 IPv6 开关：写进 peer 文件末尾（`+ipv6` 让 pppd 协商 IPv6CP，拿到链路本地地址）
pub const PPPD_IPV6_OPTION: &str = "+ipv6";

// ───────────── radvd ─────────────

fn prefix_block(p: &Ipv6Addr, preferred: u32, valid: u32, autonomous: bool) -> String {
    format!(
        "  prefix {p}/64 {{\n    AdvOnLink on;\n    AdvAutonomous {};\n    AdvPreferredLifetime {preferred};\n    AdvValidLifetime {valid};\n  }};\n",
        if autonomous { "on" } else { "off" }
    )
}

/// br-lan 上的 radvd 配置。没有公网前缀（降级）时只通告 ULA，不通告默认路由给公网用。
/// 路由器寿命设成 1800 秒：radvd 停了以后终端最多再用半小时就会放弃它。
pub fn render_radvd(spec: &Ipv6Spec, state: &RaState) -> String {
    let mut s = format!("{GENERATED_HEADER}interface br-lan {{\n  AdvSendAdvert on;\n");
    let _ = std::fmt::Write::write_fmt(
        &mut s,
        format_args!(
            "  MinRtrAdvInterval {RA_MIN};\n  MaxRtrAdvInterval {RA_MAX};\n  AdvDefaultLifetime {RDNSS_LIFETIME};\n  AdvLinkMTU {};\n",
            spec.mtu
        ),
    );
    // 固定的 ULA：终端访问内网用，换前缀也不变；AdvAutonomous on 让终端自己生成地址
    s.push_str(&prefix_block(&spec.ula_prefix, PREFERRED_SECS, VALID_SECS, true));
    if let Some(cur) = &state.current {
        s.push_str(&prefix_block(cur, PREFERRED_SECS, VALID_SECS, true));
    }
    for old in &state.old {
        // 首选寿命 0：终端不再用它建新连接；有效寿命收短到 2 小时，已有连接还能维持一阵
        s.push_str(&prefix_block(old, 0, OLD_PREFIX_VALID_SECS, true));
    }
    let _ = std::fmt::Write::write_fmt(
        &mut s,
        format_args!("  RDNSS {} {{\n    AdvRDNSSLifetime {RDNSS_LIFETIME};\n  }};\n}};\n", ula_router(&spec.ula_prefix)),
    );
    s
}

/// radvd 配置自检：只允许固定模板里出现的指令，防止渲染被注入
pub fn self_check_radvd(text: &str) -> Result<(), String> {
    let allowed_starts = ["interface br-lan {", "AdvSendAdvert on;", "MinRtrAdvInterval ", "MaxRtrAdvInterval ", "AdvDefaultLifetime ",
        "AdvLinkMTU ", "prefix ", "AdvOnLink ", "AdvAutonomous ", "AdvPreferredLifetime ", "AdvValidLifetime ", "RDNSS ", "AdvRDNSSLifetime ", "};", "}"];
    let mut depth = 0i32;
    let mut interfaces = 0;
    for (n, line) in text.lines().enumerate() {
        let n = n + 1;
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if !allowed_starts.iter().any(|a| t.starts_with(a)) {
            return Err(format!("第 {n} 行含有不允许的指令：{t:?}"));
        }
        if t.starts_with("interface ") {
            interfaces += 1;
        }
        if t.starts_with("prefix ") {
            let body = t.trim_start_matches("prefix ").trim_end_matches('{').trim();
            let ok = body.strip_suffix("/64").and_then(|p| p.parse::<Ipv6Addr>().ok()).is_some();
            if !ok {
                return Err(format!("第 {n} 行：前缀不是合法的 /64：{body:?}"));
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
    if interfaces != 1 {
        return Err("必须刚好有一个 interface 段（只给 br-lan 发 RA）".into());
    }
    Ok(())
}

/// networkd 配置自检：确认没有悄悄开启 RA 发送、只写固定的几个段
pub fn self_check_networkd(text: &str) -> Result<(), String> {
    for (n, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with('[') {
            if !["[Match]", "[Network]", "[DHCPv6]", "[IPv6AcceptRA]", "[DHCPPrefixDelegation]"].contains(&t) {
                return Err(format!("第 {} 行：不允许的段 {t}", n + 1));
            }
            continue;
        }
        if t.starts_with("IPv6SendRA=") && t != "IPv6SendRA=no" {
            return Err(format!("第 {} 行：networkd 不允许发 RA（只能由 radvd 发）", n + 1));
        }
        if t.starts_with("Announce=") && t != "Announce=no" {
            return Err(format!("第 {} 行：networkd 不允许通告前缀（只能由 radvd 发）", n + 1));
        }
        if t.contains('`') || t.contains('$') {
            return Err(format!("第 {} 行含有不允许的字符", n + 1));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn spec() -> Ipv6Spec {
        Ipv6Spec {
            wan_iface: "pppoe-wan".into(),
            pppoe: true,
            mtu: 1492,
            ula_prefix: "fd12:3456:789a:1::".parse().unwrap(),
            subnet_id: 0,
            pd_hint: None,
        }
    }

    fn rule() -> DeviceRule {
        DeviceRule { iid: "::211:32ff:fe00:1".parse().unwrap(), ports: vec![DevicePort { proto: V6Proto::Tcp, port: 443 }] }
    }

    #[test]
    fn spec_validation() {
        assert!(check_spec(&spec()).is_ok());
        let bad = |f: &dyn Fn(&mut Ipv6Spec)| {
            let mut s = spec();
            f(&mut s);
            check_spec(&s).is_err()
        };
        assert!(bad(&|s| s.wan_iface = "pppoe wan\n".into()));
        assert!(bad(&|s| s.mtu = 1000));
        assert!(bad(&|s| s.ula_prefix = "2001:db8::".parse().unwrap()));
        assert!(bad(&|s| s.ula_prefix = "fd12::1".parse().unwrap()));
        assert!(bad(&|s| s.pd_hint = Some(PdHint { prefix_len: 32 })));
        assert!(!bad(&|s| s.pd_hint = Some(PdHint { prefix_len: 56 })));
    }

    #[test]
    fn device_rule_validation() {
        assert!(check_device_rules(&[rule()]).is_ok());
        let bad = |f: &dyn Fn(&mut DeviceRule)| {
            let mut r = rule();
            f(&mut r);
            check_device_rules(&[r]).is_err()
        };
        assert!(bad(&|r| r.iid = "2001:db8::1".parse().unwrap()));
        assert!(bad(&|r| r.iid = "::".parse().unwrap()));
        assert!(bad(&|r| r.ports.clear()));
        assert!(bad(&|r| r.ports[0].port = 0));
        assert!(bad(&|r| r.ports.push(r.ports[0])));
        assert!(check_device_rules(&[rule(), rule()]).is_err(), "同一台设备不能写两条");
        let many: Vec<DeviceRule> = (1..=MAX_DEVICE_RULES as u128 + 1).map(|i| DeviceRule { iid: Ipv6Addr::from(i), ..rule() }).collect();
        assert!(check_device_rules(&many).is_err());
    }

    #[test]
    fn ula_helpers() {
        let u: Ipv6Addr = "fd12:3456:789a:1::".parse().unwrap();
        assert!(valid_ula_prefix(&u));
        assert_eq!(ula_router(&u).to_string(), "fd12:3456:789a:1::1");
        assert!(valid_global_prefix(&"2001:db8:10:10::".parse().unwrap()));
        assert!(!valid_global_prefix(&"fd12::".parse().unwrap()));
        assert!(!valid_global_prefix(&"fe80::".parse().unwrap()));
    }

    #[test]
    fn networkd_files_match_the_verified_recipe() {
        let w = render_wan_network(&spec());
        for want in ["Name=pppoe-wan", "DHCP=ipv6", "KeepConfiguration=yes", "WithoutRA=solicit", "DHCPv6Client=yes", "RouteMetric=100", "LinkLocalAddressing=ipv6"] {
            assert!(w.contains(want), "缺 {want}\n{w}");
        }
        assert!(!w.contains("PrefixDelegationHint"));
        assert!(self_check_networkd(&w).is_ok());
        let mut hinted = spec();
        hinted.pd_hint = Some(PdHint { prefix_len: 56 });
        assert!(render_wan_network(&hinted).contains("PrefixDelegationHint=::/56"));
        let mut eth = spec();
        (eth.wan_iface, eth.pppoe) = ("eth0".into(), false);
        let d = render_wan_network(&eth);
        assert!(!d.contains("KeepConfiguration") && !d.contains("[Match]") && d.contains("DHCP=yes"), "DHCP 网卡写 drop-in：{d}");
        assert!(self_check_networkd(&d).is_ok());
        let l = render_lan_dropin(&spec());
        for want in ["DHCPPrefixDelegation=yes", "IPv6SendRA=no", "Address=fd12:3456:789a:1::1/64", "UplinkInterface=pppoe-wan", "SubnetId=0", "Announce=no", "Token=::1"] {
            assert!(l.contains(want), "缺 {want}\n{l}");
        }
        assert!(self_check_networkd(&l).is_ok());
    }

    #[test]
    fn networkd_self_check_rejects_router_advertisements() {
        assert!(self_check_networkd("[Network]\nIPv6SendRA=yes\n").is_err());
        assert!(self_check_networkd("[DHCPPrefixDelegation]\nAnnounce=yes\n").is_err());
        assert!(self_check_networkd("[Route]\nGateway=::1\n").is_err());
        assert!(self_check_networkd("[Network]\nAddress=fd00::1/64 `x`\n").is_err());
    }

    #[test]
    fn radvd_renders_current_and_old_prefixes() {
        let st = RaState { current: Some("2001:db8:10:20::".parse().unwrap()), old: vec!["2001:db8:10:10::".parse().unwrap()] };
        let r = render_radvd(&spec(), &st);
        assert!(r.contains("AdvLinkMTU 1492;") && r.contains("RDNSS fd12:3456:789a:1::1 {"));
        assert!(r.contains("prefix fd12:3456:789a:1::/64 {"));
        // 当前前缀正常寿命，旧前缀首选寿命 0
        let cur = r.split("prefix 2001:db8:10:20::/64 {").nth(1).unwrap().split("};").next().unwrap();
        assert!(cur.contains("AdvPreferredLifetime 3600;") && cur.contains("AdvValidLifetime 86400;"));
        let old = r.split("prefix 2001:db8:10:10::/64 {").nth(1).unwrap().split("};").next().unwrap();
        assert!(old.contains("AdvPreferredLifetime 0;") && old.contains("AdvValidLifetime 7200;"));
        assert!(self_check_radvd(&r).is_ok(), "{:?}", self_check_radvd(&r));
        // 降级（没拿到前缀）：只通告 ULA
        let d = render_radvd(&spec(), &RaState::default());
        assert!(d.contains("fd12:3456:789a:1::/64") && !d.contains("2001:db8"));
        assert!(self_check_radvd(&d).is_ok());
    }

    #[test]
    fn radvd_self_check_rejects_injection() {
        let ok = render_radvd(&spec(), &RaState::default());
        assert!(self_check_radvd(&format!("{ok}\nexec /bin/sh\n")).is_err());
        assert!(self_check_radvd(&ok.replace("interface br-lan {", "interface eth0 {")).is_err());
        assert!(self_check_radvd(&format!("{ok}{ok}")).is_err(), "只能有一个 interface 段");
        assert!(self_check_radvd(&ok.replace("fd12:3456:789a:1::/64", "fd12::1/48")).is_err());
        assert!(self_check_radvd(&ok.replace("};\n}", "}")).is_err() || self_check_radvd(&ok.replace("RDNSS", "AdvRASrcAddress")).is_err());
    }
}
