//! IPv6 配置：意图模型、输入校验、转成 agent 规格、预览渲染、diff。
//!
//! 形态（五项决定都已定）：
//! - WAN 自动 DHCPv6-PD（/56、/60、/64 都能识别），拿不到前缀就降级，IPv4 不受影响；
//! - LAN 以 SLAAC 为主，只有 radvd 发 RA（通告前缀 + RDNSS + MTU）；换前缀时旧前缀立刻弃用；
//! - 固定一个本地 ULA 网段，路由器取 `::1`，RDNSS 和 `ferrite.lan` 的 AAAA 都指向它（决定 1）；
//! - 防火墙默认拒绝入站、不做 NAT66；开放端口按设备用地址后 64 位匹配（决定 2）。
//!
//! 只生成文本、只做校验，不碰任何系统文件。radvd 配置依赖“此刻 br-lan 上有哪些前缀”，真正渲染由 agent 做；
//! 这里的预览按“当前没有前缀”渲染（只通告 ULA），并另外给出样例，让用户看到有前缀时的样子。

use std::net::Ipv6Addr;

use ferrite_proto::ipv6::{self as p6, DevicePort, DeviceRule, Ipv6Spec, PdHint, RaState, V6Proto};
use serde::{Deserialize, Serialize};
use similar::TextDiff;

use crate::wan::{Issue, WanConfig, error, warning};

/// 按设备放行最多几台
pub const MAX_DEVICES: usize = p6::MAX_DEVICE_RULES;
/// 设备名称最长多少个字符（只存在 panel 里，不进任何配置文件）
pub const MAX_NAME_CHARS: usize = 40;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ipv6Config {
    /// 总开关。关闭时 Ferrite 不碰任何 IPv6 配置（WAN 仍是只有 IPv4 的样子）
    pub enabled: bool,
    /// 从拿到的前缀里取第几个 /64 给 br-lan（0 起；运营商只给 /64 时只能是 0）
    pub subnet_id: u8,
    /// 想向运营商要多大的前缀；None = 不指定，给多少收多少
    pub pd_prefix_len: Option<u8>,
    /// 局域网固定的 ULA 网段（fd 开头的 /64，第一次启用时随机生成并保存，之后不再变）
    pub ula_prefix: String,
    /// 按设备放行的入站规则
    pub devices: Vec<DeviceCfg>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceCfg {
    /// 备注（比如“NAS”），只在 panel 里显示，不进配置文件
    pub name: String,
    pub enabled: bool,
    /// 设备地址的后 64 位。写成 `::211:32ff:fe00:1`；填完整地址也行，只取后 64 位
    pub iid: String,
    pub ports: Vec<PortCfg>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortCfg {
    pub proto: V6Proto,
    pub port: u16,
}

impl Ipv6Config {
    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }

    pub fn from_toml(s: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(s)
    }

    /// 统一写法：去掉空白；设备地址只留后 64 位、写成压缩形式
    pub fn normalized(mut self) -> Self {
        // ULA 允许带 /64 写（从旧路由器配置里直接抄过来），存的是网段地址本身，并统一成压缩形式
        let ula = self.ula_prefix.trim().to_ascii_lowercase();
        let ula = ula.strip_suffix("/64").unwrap_or(&ula).trim().to_string();
        self.ula_prefix = ula.parse::<Ipv6Addr>().map_or(ula, |a| a.to_string());
        for d in &mut self.devices {
            d.name = d.name.trim().to_string();
            if let Some(a) = parse_iid(&d.iid) {
                d.iid = a.to_string();
            } else {
                d.iid = d.iid.trim().to_string();
            }
        }
        self
    }
}

/// 解析设备地址：只取后 64 位。解析不了、或后 64 位全 0 返回 None
pub fn parse_iid(s: &str) -> Option<Ipv6Addr> {
    let a: Ipv6Addr = s.trim().parse().ok()?;
    let low = u128::from(a) as u64;
    (low != 0).then(|| Ipv6Addr::from(u128::from(low)))
}

/// 由 MAC 推出 EUI-64 形式的设备标识（有些设备的地址是这样来的；手机、电脑多半用隐私地址，不适用）
pub fn iid_from_mac(mac: &str) -> Option<Ipv6Addr> {
    let b: Vec<u8> = mac.trim().split([':', '-']).map(|x| u8::from_str_radix(x, 16)).collect::<Result<_, _>>().ok()?;
    if b.len() != 6 {
        return None;
    }
    let iid = [b[0] ^ 0x02, b[1], b[2], 0xff, 0xfe, b[3], b[4], b[5]];
    Some(Ipv6Addr::from(u128::from(u64::from_be_bytes(iid))))
}

/// 随机生成 ULA 网段：fd + 40 位随机全局标识 + 子网 0001（RFC 4193）。随机数由调用方给，这里不依赖随机数库。
pub fn ula_from_random(r: [u8; 5]) -> Ipv6Addr {
    let mut o = [0u8; 16];
    o[0] = 0xfd;
    o[1..6].copy_from_slice(&r);
    o[7] = 1;
    Ipv6Addr::from(o)
}

/// 设备地址后 64 位看起来像 EUI-64（中间是 ff:fe）还是别的（隐私地址 / 手动配置）
fn looks_like_eui64(a: &Ipv6Addr) -> bool {
    let o = a.octets();
    o[11] == 0xff && o[12] == 0xfe
}

// ───────────── 校验 ─────────────

pub struct Ipv6Context<'a> {
    /// 已保存的 WAN 配置；没有就没法启用 IPv6
    pub wan: Option<&'a WanConfig>,
}

/// 校验 IPv6 配置。调用前应先 [`Ipv6Config::normalized`]。
pub fn validate(cfg: &Ipv6Config, ctx: &Ipv6Context) -> Vec<Issue> {
    let mut issues = Vec::new();
    if cfg.enabled {
        match ctx.wan {
            None => issues.push(error("请先在 WAN 页面保存 WAN 配置，再启用 IPv6")),
            Some(w) if w.iface().is_empty() => issues.push(error("WAN 还没有选网卡，不能启用 IPv6")),
            Some(WanConfig::Static { .. }) => {
                issues.push(error("WAN 是静态 IP 时没有自动获取前缀的方式，暂不支持启用 IPv6（请用 DHCP 或 PPPoE）"))
            }
            Some(WanConfig::Dhcp { .. }) => {
                issues.push(warning("WAN 是 DHCP：能否拿到 IPv6 前缀取决于运营商或上级路由是否做前缀委派"));
            }
            Some(WanConfig::Pppoe { .. }) => {
                issues.push(warning("启用或关闭 IPv6 会重新拨号一次 PPPoE，IPv4 会断几秒；之后不会再因 IPv6 变化而断"));
            }
        }
        match cfg.ula_prefix.parse::<Ipv6Addr>() {
            Ok(a) if p6::valid_ula_prefix(&a) => {}
            _ => issues.push(error("本地 ULA 网段不合法（应是 fd 开头、后 64 位为 0 的 /64）")),
        }
    }
    if let Some(n) = cfg.pd_prefix_len
        && !(48..=64).contains(&n)
    {
        issues.push(error("想要的前缀长度应在 /48 到 /64 之间（不确定就留空，自动识别）"));
    }
    if cfg.subnet_id > 15 && cfg.pd_prefix_len.is_none_or(|n| 64 - n < 8) {
        issues.push(warning("子网编号较大：运营商给的前缀如果不够大（比如 /60 只有 16 个子网），拿不到 IPv6"));
    }
    validate_devices(cfg, &mut issues);
    issues
}

fn validate_devices(cfg: &Ipv6Config, issues: &mut Vec<Issue>) {
    if cfg.devices.len() > MAX_DEVICES {
        issues.push(error(format!("按设备放行最多 {MAX_DEVICES} 台")));
    }
    for (i, d) in cfg.devices.iter().enumerate() {
        let who = if d.name.is_empty() { format!("第 {} 台设备", i + 1) } else { format!("设备「{}」", d.name) };
        if d.name.chars().count() > MAX_NAME_CHARS || d.name.chars().any(char::is_control) {
            issues.push(error(format!("{who}：名称太长或含控制字符")));
        }
        let Some(iid) = parse_iid(&d.iid) else {
            issues.push(error(format!("{who}：设备地址 \"{}\" 不合法，应形如 ::211:32ff:fe00:1（地址的后 64 位）", d.iid)));
            continue;
        };
        if cfg.devices[..i].iter().any(|o| parse_iid(&o.iid) == Some(iid)) {
            issues.push(error(format!("{who}：和前面某台设备的地址相同，同一台设备的端口请写在同一条里")));
        }
        if d.ports.is_empty() || d.ports.len() > p6::MAX_DEVICE_PORTS {
            issues.push(error(format!("{who}：端口数应在 1 到 {} 之间", p6::MAX_DEVICE_PORTS)));
        }
        for (j, p) in d.ports.iter().enumerate() {
            if p.port == 0 {
                issues.push(error(format!("{who}：端口必须在 1~65535 之间")));
            }
            if d.ports[..j].contains(p) {
                issues.push(error(format!("{who}：{} 端口 {} 重复", p.proto.as_str(), p.port)));
            }
        }
        if d.enabled && !looks_like_eui64(&iid) {
            issues.push(warning(format!(
                "{who}：这个后 64 位不像由 MAC 生成的固定地址。手机、电脑常用会定期变化的隐私地址，变了以后这条规则就失效；\
                 NAS、服务器请在设备上固定 IPv6 地址（或使用 MAC 生成的地址）"
            )));
        }
    }
}

// ───────────── 转成 agent 规格 ─────────────

/// 停用的设备不进规格。调用前应先校验通过。没启用返回 None。
pub fn to_spec(cfg: &Ipv6Config, wan: &WanConfig) -> Option<Ipv6Spec> {
    if !cfg.enabled {
        return None;
    }
    Some(Ipv6Spec {
        wan_iface: if wan.is_pppoe() { ferrite_proto::PPPOE_IFNAME.to_string() } else { wan.iface().to_string() },
        pppoe: wan.is_pppoe(),
        mtu: if wan.is_pppoe() { 1492 } else { 1500 },
        ula_prefix: cfg.ula_prefix.parse().ok()?,
        subnet_id: cfg.subnet_id,
        pd_hint: cfg.pd_prefix_len.map(|prefix_len| PdHint { prefix_len }),
    })
}

/// 防火墙要的 IPv6 部分：是否启用、按设备放行的规则（同一台设备的 TCP / UDP 端口合并在一条里）、路由器 ULA 地址。
pub fn firewall_part(cfg: &Ipv6Config) -> crate::firewall::V6Part {
    if !cfg.enabled {
        return crate::firewall::V6Part::default();
    }
    let rules = cfg
        .devices
        .iter()
        .filter(|d| d.enabled)
        .filter_map(|d| Some(DeviceRule { iid: parse_iid(&d.iid)?, ports: d.ports.iter().map(|p| DevicePort { proto: p.proto, port: p.port }).collect() }))
        .collect();
    let router = cfg.ula_prefix.parse::<Ipv6Addr>().ok().filter(p6::valid_ula_prefix).map(|a| p6::ula_router(&a));
    crate::firewall::V6Part { enabled: true, devices: rules, router }
}

// ───────────── 渲染与 diff ─────────────

/// 渲染出的原生配置（预览用；真正写入时由 agent 用同一份代码渲染）
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ipv6Rendered {
    pub wan_network: String,
    pub lan_dropin: String,
    /// 没有公网前缀（降级）时的样子：只通告 ULA
    pub radvd: String,
}

pub fn render(spec: &Ipv6Spec) -> Ipv6Rendered {
    Ipv6Rendered {
        wan_network: p6::render_wan_network(spec),
        lan_dropin: p6::render_lan_dropin(spec),
        radvd: p6::render_radvd(spec, &RaState::default()),
    }
}

/// 有前缀时 radvd 的样子（给预览页的样例，用文档前缀，不会和真实网络混淆）
pub fn radvd_sample(spec: &Ipv6Spec) -> String {
    let st = RaState { current: Some("2001:db8:10:10::".parse().unwrap()), old: vec!["2001:db8:10:20::".parse().unwrap()] };
    p6::render_radvd(spec, &st)
}

/// 去掉 radvd 配置里随运营商前缀变化的部分（公网前缀块，当前的和以寿命 0 通告的旧前缀），只留配置决定的部分。
/// 磁盘上的 radvd.conf 由 agent 按 br-lan 此刻的前缀渲染，和面板按“没有前缀”渲染的比较前都要先过一遍，
/// 否则一拿到前缀页面就一直显示“有未应用的改动”。ULA（fd 开头）是固定的，保留。
pub fn radvd_static_part(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut skipping = false;
    for line in text.lines() {
        let t = line.trim();
        if skipping {
            if t == "};" {
                skipping = false;
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix("prefix ")
            && !rest.trim_start().to_ascii_lowercase().starts_with("fd")
        {
            skipping = true;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

pub fn diff(old: &Ipv6Rendered, new: &Ipv6Rendered) -> Vec<(&'static str, String)> {
    let pairs = [
        ("wan_network", old.wan_network.as_str(), new.wan_network.as_str()),
        ("lan_dropin", &old.lan_dropin, &new.lan_dropin),
        ("radvd", &old.radvd, &new.radvd),
    ];
    pairs
        .into_iter()
        .filter(|(_, a, b)| a != b)
        .map(|(name, a, b)| (name, TextDiff::from_lines(a, b).unified_diff().header(name, name).to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wan::{IssueLevel, has_errors};

    #[test]
    fn radvd_static_part_ignores_isp_prefixes_only() {
        let spec = Ipv6Spec {
            wan_iface: "pppoe-wan".into(),
            pppoe: true,
            mtu: 1492,
            ula_prefix: "fd12:3456:789a:1::".parse().unwrap(),
            subnet_id: 0,
            pd_hint: None,
        };
        let none = p6::render_radvd(&spec, &RaState::default());
        let with = radvd_sample(&spec);
        assert_ne!(none, with);
        assert_eq!(radvd_static_part(&with), radvd_static_part(&none));
        assert!(radvd_static_part(&with).contains("prefix fd12:3456:789a:1::/64") && !radvd_static_part(&with).contains("2001:db8"));
        // 配置本身变了（MTU）还是要看得出来
        let other = p6::render_radvd(&Ipv6Spec { mtu: 1480, ..spec.clone() }, &RaState::default());
        assert_ne!(radvd_static_part(&other), radvd_static_part(&with));
    }

    fn pppoe() -> WanConfig {
        WanConfig::Pppoe {
            iface: "eth0".into(),
            username: "u".into(),
            password: "p".into(),
            mtu: 1492,
            service_name: None,
            use_peer_dns: true,
            modem: None,
        }
    }

    fn cfg() -> Ipv6Config {
        Ipv6Config {
            enabled: true,
            ula_prefix: "fd12:3456:789a:1::".into(),
            devices: vec![DeviceCfg {
                name: "NAS".into(),
                enabled: true,
                iid: "::211:32ff:fe00:1".into(),
                ports: vec![PortCfg { proto: V6Proto::Tcp, port: 443 }, PortCfg { proto: V6Proto::Udp, port: 51820 }],
            }],
            ..Default::default()
        }
    }

    fn errors(c: &Ipv6Config, wan: Option<&WanConfig>) -> Vec<String> {
        validate(c, &Ipv6Context { wan }).into_iter().filter(|i| i.level == IssueLevel::Error).map(|i| i.message).collect()
    }

    #[test]
    fn valid_config_roundtrips_and_converts() {
        let w = pppoe();
        assert!(errors(&cfg(), Some(&w)).is_empty());
        assert_eq!(Ipv6Config::from_toml(&cfg().to_toml().unwrap()).unwrap(), cfg());
        let spec = to_spec(&cfg(), &w).unwrap();
        assert_eq!((spec.wan_iface.as_str(), spec.pppoe, spec.mtu), ("pppoe-wan", true, 1492));
        assert!(p6::check_spec(&spec).is_ok());
        let mut eth = WanConfig::Dhcp { iface: "eth0".into(), use_dns: true, send_hostname: true };
        let s2 = to_spec(&cfg(), &eth).unwrap();
        assert_eq!((s2.wan_iface.as_str(), s2.pppoe, s2.mtu), ("eth0", false, 1500));
        eth = WanConfig::Static { iface: "eth0".into(), address: "192.0.2.2/24".into(), gateway: "192.0.2.1".into(), dns: vec![] };
        assert!(!errors(&cfg(), Some(&eth)).is_empty(), "静态 IP 不支持");
        assert!(to_spec(&Ipv6Config { enabled: false, ..cfg() }, &w).is_none());
    }

    #[test]
    fn rejects_bad_input() {
        let w = pppoe();
        let bad = |f: &dyn Fn(&mut Ipv6Config)| {
            let mut c = cfg();
            f(&mut c);
            has_errors(&validate(&c, &Ipv6Context { wan: Some(&w) }))
        };
        assert!(bad(&|c| c.ula_prefix = "2001:db8::".into()));
        assert!(bad(&|c| c.ula_prefix = String::new()));
        assert!(bad(&|c| c.pd_prefix_len = Some(32)));
        assert!(bad(&|c| c.devices[0].iid = "nonsense".into()));
        assert!(bad(&|c| c.devices[0].iid = "::".into()));
        assert!(bad(&|c| c.devices[0].ports.clear()));
        assert!(bad(&|c| c.devices[0].ports[0].port = 0));
        assert!(bad(&|c| c.devices[0].ports.push(PortCfg { proto: V6Proto::Tcp, port: 443 })));
        assert!(bad(&|c| c.devices.push(c.devices[0].clone())));
        assert!(bad(&|c| c.devices[0].name = "x".repeat(41)));
        assert!(bad(&|c| c.devices[0].name = "a\nb".into()));
        assert!(has_errors(&validate(&cfg(), &Ipv6Context { wan: None })), "没有 WAN 不能启用");
        // 关闭时不要求 ULA 和 WAN
        let off = Ipv6Config { enabled: false, ula_prefix: String::new(), ..cfg() };
        assert!(!has_errors(&validate(&off, &Ipv6Context { wan: None })));
    }

    #[test]
    fn device_address_helpers() {
        assert_eq!(parse_iid("::211:32ff:fe00:1").unwrap().to_string(), "::211:32ff:fe00:1");
        // 填完整地址只取后 64 位
        assert_eq!(parse_iid("2001:db8:1:2:211:32ff:fe00:1").unwrap().to_string(), "::211:32ff:fe00:1");
        assert!(parse_iid("2001:db8:1:2::").is_none() && parse_iid("x").is_none());
        // MAC → EUI-64（翻转 U/L 位）
        assert_eq!(iid_from_mac("00:11:22:33:44:55").unwrap().to_string(), "::211:22ff:fe33:4455");
        assert_eq!(iid_from_mac("00-11-22-33-44-55"), iid_from_mac("00:11:22:33:44:55"));
        assert!(iid_from_mac("00:11:22").is_none());
        let n = Ipv6Config { devices: vec![DeviceCfg { iid: " 2001:db8:1:2:211:32ff:fe00:1 ".into(), ..cfg().devices[0].clone() }], ..cfg() }.normalized();
        assert_eq!(n.devices[0].iid, "::211:32ff:fe00:1");
    }

    #[test]
    fn ula_generation() {
        let a = ula_from_random([0x12, 0x34, 0x56, 0x78, 0x9a]);
        assert_eq!(a.to_string(), "fd12:3456:789a:1::");
        assert!(p6::valid_ula_prefix(&a));
    }

    #[test]
    fn privacy_style_addresses_get_a_warning() {
        let mut c = cfg();
        c.devices[0].iid = "::a1b2:c3d4:e5f6:1234".into();
        let issues = validate(&c, &Ipv6Context { wan: Some(&pppoe()) });
        assert!(issues.iter().any(|i| i.level == IssueLevel::Warning && i.message.contains("隐私地址")));
        assert!(!has_errors(&issues));
    }

    #[test]
    fn firewall_part_skips_disabled_and_merges_ports() {
        let mut c = cfg();
        c.devices.push(DeviceCfg { name: "停用".into(), enabled: false, iid: "::1:2:3:4".into(), ports: vec![PortCfg { proto: V6Proto::Tcp, port: 22 }] });
        let part = firewall_part(&c);
        assert!(part.enabled);
        assert_eq!(part.devices.len(), 1);
        assert_eq!(part.devices[0].ports.len(), 2);
        assert_eq!(part.router, Some("fd12:3456:789a:1::1".parse().unwrap()));
        assert_eq!(firewall_part(&Ipv6Config { enabled: false, ..c }), crate::firewall::V6Part::default());
    }

    #[test]
    fn render_and_diff() {
        let spec = to_spec(&cfg(), &pppoe()).unwrap();
        let r = render(&spec);
        assert!(r.radvd.contains("prefix fd12:3456:789a:1::/64") && !r.radvd.contains("2001:db8"));
        assert!(radvd_sample(&spec).contains("AdvPreferredLifetime 0;"));
        assert!(diff(&r, &r).is_empty());
        let mut hinted = spec.clone();
        hinted.pd_hint = Some(PdHint { prefix_len: 56 });
        let d = diff(&r, &render(&hinted));
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].0, "wan_network");
        assert!(d[0].1.contains("+PrefixDelegationHint=::/56"));
    }
}
