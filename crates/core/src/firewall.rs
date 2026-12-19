//! 防火墙配置：意图模型、输入校验（含与 WAN / LAN 的交叉检查）、转换成发给 agent 的结构化规格、diff。
//!
//! 形态（三个决定都已定）：
//! - 信任区 = lo、br-lan，加上用户选的管理网口；其余网卡入站一律默认拒绝，只放行已建立的连接；
//! - panel 只发结构化的 [`FirewallSpec`]，规则文本由 agent 用固定模板渲染（同一份代码在 proto 里），
//!   这里的 [`render`] 只是为了预览 diff；
//! - 规则名称只存在 panel 的 TOML 里，不进 nft——用户随便起名也注入不了。

use std::{collections::HashSet, net::Ipv4Addr};

use ferrite_proto::{
    LAN_BRIDGE, PPPOE_IFNAME,
    firewall::{self as fw, FirewallSpec, FwProto, MAX_FORWARD_IFACES, MAX_FORWARDS, MAX_OPEN_PORTS, MAX_TRUSTED, OpenPort, PortForward},
};
pub use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use similar::TextDiff;

use crate::wan::{Issue, error, valid_iface_name, warning};

/// 规则名称最长几个字符
pub const MAX_NAME_CHARS: usize = 32;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ForwardProto {
    #[default]
    Tcp,
    Udp,
    /// TCP 和 UDP 各一条
    Both,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FirewallConfig {
    /// 逐条命中统计独立于设备流量，关闭时保留旧配置格式。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rule_stats: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_wan: Option<String>,
    /// 除 lo、br-lan 外额外信任的网口（例如管理用的网卡）：从这些网卡进来的连接全部放行
    #[serde(default)]
    pub trusted_ifaces: Vec<String>,
    /// 是否允许从外网 ping 路由器
    #[serde(default)]
    pub allow_wan_ping: bool,
    #[serde(default)]
    pub forwards: Vec<ForwardRule>,
    /// 对外开放的路由器本机端口（例如路由器上跑的代理服务、Tailscale 直连端口）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_ports: Vec<OpenPortRule>,
    /// 允许转发的网口（如 docker0、`br-*`、tailscale0）：它们可以经路由器上网、访问局域网，局域网也能访问它们
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forward_ifaces: Vec<String>,
    /// 允许转发的网口里的设备（如容器）可以使用路由器的 DNS（只放行 53 端口）
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub forward_ifaces_dns: bool,
    /// 强制局域网用路由器的 DNS：局域网设备发往别处的 53 端口查询一律改送到路由器（IPv6 启用时也包括 IPv6）
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub force_lan_dns: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenPortRule {
    /// 只给人看的名字（不进 nft 规则）
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub proto: ForwardProto,
    pub port: u16,
    #[serde(default = "yes")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ForwardRule {
    /// 只给人看的名字（不进 nft 规则）
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub proto: ForwardProto,
    pub external_port: u16,
    /// LAN 里的目标设备
    pub internal_ip: String,
    pub internal_port: u16,
    /// 暂时停用但保留这条
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

impl FirewallConfig {
    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }

    pub fn from_toml(s: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(s)
    }

    pub fn normalized(mut self) -> Self {
        for i in &mut self.trusted_ifaces {
            *i = i.trim().to_string();
        }
        self.trusted_ifaces.retain(|i| !i.is_empty());
        for i in &mut self.forward_ifaces {
            *i = i.trim().to_string();
        }
        self.forward_ifaces.retain(|i| !i.is_empty());
        for f in &mut self.forwards {
            f.name = f.name.trim().to_string();
            f.internal_ip = f.internal_ip.trim().to_string();
        }
        for o in &mut self.open_ports {
            o.name = o.name.trim().to_string();
        }
        self
    }
}

// ───────────── 校验 ─────────────

/// 校验需要的外部信息（都来自磁盘上已保存 / 已生效的配置和本机网卡）。
#[derive(Debug, Default, Clone)]
pub struct FwContext<'a> {
    pub known_ifaces: &'a [String],
    /// WAN 用的网卡（已保存的 WAN 配置，PPPoE 时再加上 pppoe-wan），不能设为信任
    pub wan_ifaces: &'a [String],
    /// LAN 网桥成员：它们的流量从 br-lan 进来，已经被信任，不需要也不应该单独列
    pub lan_members: &'a [String],
    /// LAN 网段（含路由器地址）；None 表示还没配置 LAN
    pub lan_net: Option<Ipv4Net>,
    /// 面板自己监听的端口（HTTP、HTTPS）：对外开放它们等于把管理面板暴露到外网，要提醒
    pub panel_ports: &'a [u16],
    /// Ferrite 的 DNS 模块是否开着（强制局域网 DNS 时，路由器上必须有 DNS 服务在 53 端口）
    pub dns_module_on: bool,
}

pub fn validate(cfg: &FirewallConfig, ctx: &FwContext) -> Vec<Issue> {
    let mut issues = Vec::new();
    if let Some(wan) = &cfg.traffic_wan
        && (!ctx.wan_ifaces.contains(wan) || ctx.lan_members.contains(wan))
    {
        issues.push(error("流量统计接口必须是当前或已保存的 WAN 接口"));
    }
    validate_trusted(cfg, ctx, &mut issues);
    validate_forwards(cfg, ctx, &mut issues);
    validate_open_ports(cfg, ctx, &mut issues);
    validate_forward_ifaces(cfg, ctx, &mut issues);
    if cfg.forward_ifaces_dns && cfg.forward_ifaces.is_empty() {
        issues.push(warning("还没有允许转发的网口，“使用路由器的 DNS”暂时不起作用"));
    }
    if cfg.force_lan_dns && !ctx.dns_module_on {
        issues.push(warning(
            "Ferrite 的 DNS 模块没开：请确认路由器上另有 DNS 服务（如 AdGuard Home）在局域网地址的 53 端口监听，否则开启后局域网设备会无法解析域名",
        ));
    }
    // 最后用 agent 同一份规则兜底：panel 这边漏掉的，在这里也会拦下（而不是等 agent 报错）
    if !crate::wan::has_errors(&issues)
        && let Err(e) = fw::check_spec(&to_spec(cfg))
    {
        issues.push(error(e));
    }
    issues
}

fn validate_trusted(cfg: &FirewallConfig, ctx: &FwContext, issues: &mut Vec<Issue>) {
    if cfg.trusted_ifaces.len() > MAX_TRUSTED {
        issues.push(error(format!("信任网口最多 {MAX_TRUSTED} 个")));
    }
    let mut seen = HashSet::new();
    for i in &cfg.trusted_ifaces {
        if !valid_iface_name(i) {
            issues.push(error(format!("网卡名 \"{i}\" 不合法")));
            continue;
        }
        if !seen.insert(i.as_str()) {
            issues.push(error(format!("信任网口 {i} 重复了")));
        }
        if i == "lo" || i == LAN_BRIDGE {
            issues.push(error(format!("{i} 本来就是信任的，不用再选")));
        } else if i == PPPOE_IFNAME || ctx.wan_ifaces.iter().any(|w| w == i) {
            issues.push(error(format!("{i} 是 WAN 口，设为信任等于对外网敞开路由器的所有服务")));
        } else if ctx.lan_members.iter().any(|m| m == i) {
            issues.push(error(format!("{i} 已经是 LAN 网桥成员，它的流量走 br-lan，本来就被信任")));
        } else if !ctx.known_ifaces.is_empty() && !ctx.known_ifaces.iter().any(|k| k == i) {
            issues.push(warning(format!("本机现在没有网卡 {i}，规则仍会生效，等它出现时才有作用")));
        }
    }
}

fn validate_forwards(cfg: &FirewallConfig, ctx: &FwContext, issues: &mut Vec<Issue>) {
    let active: Vec<&ForwardRule> = cfg.forwards.iter().filter(|f| f.enabled).collect();
    if !active.is_empty() && ctx.lan_net.is_none() {
        issues.push(error("还没有配置 LAN，端口转发没有可以转发到的设备"));
    }
    let mut used: HashSet<(FwProto, u16)> = HashSet::new();
    let mut count = 0usize;
    for (n, f) in cfg.forwards.iter().enumerate() {
        let label = if f.name.is_empty() { format!("第 {} 条转发", n + 1) } else { format!("转发「{}」", f.name) };
        if f.name.chars().count() > MAX_NAME_CHARS || f.name.chars().any(char::is_control) {
            issues.push(error(format!("{label}：名称最多 {MAX_NAME_CHARS} 个字符，且不能含控制字符")));
        }
        if f.external_port == 0 || f.internal_port == 0 {
            issues.push(error(format!("{label}：端口应在 1～65535 之间")));
        }
        let ip: Option<Ipv4Addr> = f.internal_ip.parse().ok();
        let Some(ip) = ip else {
            issues.push(error(format!("{label}：目标地址 \"{}\" 不是合法的 IPv4 地址", f.internal_ip)));
            continue;
        };
        if let Some(net) = ctx.lan_net
            && let Some(why) = target_problem(ip, &net)
        {
            issues.push(error(format!("{label}：{why}")));
        }
        if !f.enabled {
            continue;
        }
        for p in protos(f.proto) {
            count += 1;
            if !used.insert((p, f.external_port)) {
                issues.push(error(format!(
                    "{label}：外部端口 {}/{} 已被其他转发占用",
                    f.external_port,
                    proto_name(p)
                )));
            }
        }
    }
    if count > MAX_FORWARDS {
        issues.push(error(format!("启用的转发（TCP、UDP 分开算）最多 {MAX_FORWARDS} 条，现在是 {count} 条")));
    }
}

fn validate_forward_ifaces(cfg: &FirewallConfig, ctx: &FwContext, issues: &mut Vec<Issue>) {
    if cfg.forward_ifaces.len() > MAX_FORWARD_IFACES {
        issues.push(error(format!("允许转发的网口最多 {MAX_FORWARD_IFACES} 个")));
    }
    let mut seen = HashSet::new();
    for p in &cfg.forward_ifaces {
        if !fw::valid_iface_pattern(p) {
            issues.push(error(format!("\"{p}\" 不是合法的网口写法：填完整网卡名，或者在末尾加一个 * 表示同一前缀的所有网卡（如 br-*）")));
            continue;
        }
        if !seen.insert(p.as_str()) {
            issues.push(error(format!("允许转发的网口 {p} 重复了")));
        }
        let wild = p.ends_with('*');
        if p == "lo" || p == LAN_BRIDGE {
            issues.push(error(format!("{p} 不需要设为允许转发")));
        } else if let Some(w) = std::iter::once(PPPOE_IFNAME).chain(ctx.wan_ifaces.iter().map(String::as_str)).find(|w| fw::iface_pattern_matches(p, w)) {
            issues.push(error(format!("{p} 会匹配到 WAN 口 {w}，允许转发等于让外网直接进入局域网")));
        } else if !wild && ctx.lan_members.iter().any(|m| m == p) {
            issues.push(error(format!("{p} 是 LAN 网桥成员，它的流量走 br-lan，不需要单独设置")));
        } else if !wild && !ctx.known_ifaces.is_empty() && !ctx.known_ifaces.iter().any(|k| k == p) {
            issues.push(warning(format!("本机现在没有网卡 {p}，规则仍会生效，等它出现时才有作用")));
        }
    }
}

fn validate_open_ports(cfg: &FirewallConfig, ctx: &FwContext, issues: &mut Vec<Issue>) {
    let forwarded: HashSet<(FwProto, u16)> =
        cfg.forwards.iter().filter(|f| f.enabled).flat_map(|f| protos(f.proto).into_iter().map(move |p| (p, f.external_port))).collect();
    let mut used: HashSet<(FwProto, u16)> = HashSet::new();
    let mut count = 0usize;
    for (n, o) in cfg.open_ports.iter().enumerate() {
        let label = if o.name.is_empty() { format!("第 {} 个开放端口", n + 1) } else { format!("开放端口「{}」", o.name) };
        if o.name.chars().count() > MAX_NAME_CHARS || o.name.chars().any(char::is_control) {
            issues.push(error(format!("{label}：名称最多 {MAX_NAME_CHARS} 个字符，且不能含控制字符")));
        }
        if o.port == 0 {
            issues.push(error(format!("{label}：端口应在 1～65535 之间")));
            continue;
        }
        if !o.enabled {
            continue;
        }
        for p in protos(o.proto) {
            count += 1;
            if !used.insert((p, o.port)) {
                issues.push(error(format!("{label}：{}/{} 重复开放了", o.port, proto_name(p))));
            }
            if forwarded.contains(&(p, o.port)) {
                issues.push(error(format!(
                    "{label}：{}/{} 已经用于端口转发（外部端口），外网来的连接会被转给局域网设备，开放给路由器本机不会生效",
                    o.port,
                    proto_name(p)
                )));
            }
        }
        if p_is_tcp(o.proto) && ctx.panel_ports.contains(&o.port) {
            issues.push(warning(format!("{label}：{} 是本面板的端口，开放后外网可以直接访问管理面板，除非确有需要请不要开放", o.port)));
        } else if p_is_tcp(o.proto) && o.port == 22 {
            issues.push(warning(format!("{label}：22 是 SSH 端口，开放后外网可以尝试登录路由器，请确认只用密钥登录")));
        }
    }
    if count > MAX_OPEN_PORTS {
        issues.push(error(format!("启用的开放端口（TCP、UDP 分开算）最多 {MAX_OPEN_PORTS} 个，现在是 {count} 个")));
    }
}

fn p_is_tcp(p: ForwardProto) -> bool {
    matches!(p, ForwardProto::Tcp | ForwardProto::Both)
}

/// 转发目标必须是 LAN 里的一台设备：在网段内、不是网络/广播地址、不是路由器自己。
fn target_problem(ip: Ipv4Addr, net: &Ipv4Net) -> Option<String> {
    let t = net.trunc();
    if !t.contains(&ip) {
        Some(format!("目标 {ip} 不在 LAN 网段 {t} 内"))
    } else if ip == t.network() || ip == t.broadcast() {
        Some(format!("目标 {ip} 是网段的网络地址或广播地址"))
    } else if ip == net.addr() {
        Some(format!("目标 {ip} 是路由器自己，端口转发只能转给 LAN 里的设备"))
    } else {
        None
    }
}

/// LAN 改网段时用：已保存的端口转发里，哪些目标会落到新网段之外（返回给用户看的说明）。
pub fn targets_outside(cfg: &FirewallConfig, new_lan: &Ipv4Net) -> Vec<String> {
    cfg.forwards
        .iter()
        .filter_map(|f| {
            let ip: Ipv4Addr = f.internal_ip.parse().ok()?;
            target_problem(ip, new_lan).map(|why| {
                let name = if f.name.is_empty() { format!("外部端口 {}", f.external_port) } else { f.name.clone() };
                format!("端口转发「{name}」：{why}")
            })
        })
        .collect()
}

fn protos(p: ForwardProto) -> Vec<FwProto> {
    match p {
        ForwardProto::Tcp => vec![FwProto::Tcp],
        ForwardProto::Udp => vec![FwProto::Udp],
        ForwardProto::Both => vec![FwProto::Tcp, FwProto::Udp],
    }
}

fn proto_name(p: FwProto) -> &'static str {
    match p {
        FwProto::Tcp => "TCP",
        FwProto::Udp => "UDP",
    }
}

// ───────────── 转换 / 渲染 / diff ─────────────

/// 转成发给 agent 的规格：去掉名称、跳过停用的、Both 拆成两条。调用前应先校验通过。
pub fn to_spec(cfg: &FirewallConfig) -> FirewallSpec {
    to_spec_with(cfg, V6Part::default())
}

/// 防火墙规格里由 IPv6 模块决定的部分（取自已应用的 IPv6 配置）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V6Part {
    /// IPv6 是否启用
    pub enabled: bool,
    /// 按设备放行的入站规则
    pub devices: Vec<ferrite_proto::ipv6::DeviceRule>,
    /// 路由器自己的 ULA 地址（网段 + ::1），强制局域网 DNS 时 IPv6 查询改送到这里
    pub router: Option<std::net::Ipv6Addr>,
}

/// 同 [`to_spec`]，另外带上 IPv6 模块决定的部分（是否启用 IPv6、按设备放行的规则、路由器 ULA 地址）。
/// 防火墙页面和 IPv6 页面发给 agent 的防火墙规格必须一致，否则后应用的会把先应用的覆盖掉。
pub fn to_spec_with(cfg: &FirewallConfig, v6: V6Part) -> FirewallSpec {
    let forwards = cfg
        .forwards
        .iter()
        .filter(|f| f.enabled)
        .filter_map(|f| f.internal_ip.parse().ok().map(|ip| (f, ip)))
        .flat_map(|(f, internal_ip)| {
            protos(f.proto).into_iter().map(move |proto| PortForward {
                proto,
                external_port: f.external_port,
                internal_ip,
                internal_port: f.internal_port,
            })
        })
        .collect();
    let open_ports = cfg
        .open_ports
        .iter()
        .filter(|o| o.enabled)
        .flat_map(|o| protos(o.proto).into_iter().map(move |proto| OpenPort { proto, port: o.port }))
        .collect();
    FirewallSpec {
        rule_stats: cfg.rule_stats,
        traffic_wan: cfg.traffic_wan.clone(),
        open_ports,
        forward_ifaces: cfg.forward_ifaces.clone(),
        forward_dns: cfg.forward_ifaces_dns && !cfg.forward_ifaces.is_empty(),
        trusted_ifaces: cfg.trusted_ifaces.clone(),
        allow_wan_ping: cfg.allow_wan_ping,
        forwards,
        force_dns: cfg.force_lan_dns,
        // IPv6 没启用时不劫持 IPv6 的 DNS（也没有 ULA 地址可以改送）
        force_dns_v6: if cfg.force_lan_dns && v6.enabled { v6.router } else { None },
        // IPv6 是否启用、按设备放行哪些端口由 IPv6 模块决定，防火墙页面自己的配置不涉及
        ipv6: v6.enabled,
        v6_devices: v6.devices,
    }
}

/// 预览用：和 agent 渲染的是同一份文本。
pub fn render(cfg: &FirewallConfig) -> String {
    fw::render(&to_spec(cfg))
}

pub fn render_with(cfg: &FirewallConfig, v6: V6Part) -> String {
    fw::render(&to_spec_with(cfg, v6))
}

pub fn diff(old: Option<&str>, new: &str) -> Vec<(&'static str, String)> {
    let old = old.unwrap_or("");
    if old == new {
        return Vec::new();
    }
    vec![("firewall", TextDiff::from_lines(old, new).unified_diff().header("firewall", "firewall").to_string())]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wan::has_errors;

    fn rule(name: &str, proto: ForwardProto, ext: u16, ip: &str, port: u16) -> ForwardRule {
        ForwardRule { name: name.into(), proto, external_port: ext, internal_ip: ip.into(), internal_port: port, enabled: true }
    }

    fn check(cfg: &FirewallConfig) -> Vec<Issue> {
        let known: Vec<String> = vec!["enp0s1".into(), "wan0".into(), "lan0".into()];
        let wan: Vec<String> = vec!["wan0".into(), "pppoe-wan".into()];
        let lan: Vec<String> = vec!["lan0".into()];
        validate(
            &cfg.clone().normalized(),
            &FwContext {
                known_ifaces: &known,
                wan_ifaces: &wan,
                lan_members: &lan,
                lan_net: Some("192.168.50.1/24".parse().unwrap()),
                panel_ports: &[8080, 8443],
                dns_module_on: true,
            },
        )
    }

    fn errs(cfg: &FirewallConfig) -> String {
        check(cfg).iter().map(|i| i.message.clone()).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn good_config_passes_and_expands_both() {
        let cfg = FirewallConfig {
            trusted_ifaces: vec![" enp0s1 ".into()],
            allow_wan_ping: true,
            forwards: vec![
                rule("网页", ForwardProto::Tcp, 8080, "192.168.50.10", 80),
                rule("游戏", ForwardProto::Both, 27015, "192.168.50.20", 27015),
                ForwardRule { enabled: false, ..rule("停用", ForwardProto::Tcp, 8080, "192.168.50.30", 80) },
            ],
            ..Default::default()
        };
        assert!(!has_errors(&check(&cfg)), "{}", errs(&cfg));
        let spec = to_spec(&cfg.clone().normalized());
        assert_eq!(spec.forwards.len(), 3, "Both 拆两条、停用的跳过");
        assert_eq!(spec.trusted_ifaces, vec!["enp0s1".to_string()]);
        let text = render(&cfg.normalized());
        assert!(text.contains("udp dport 27015 dnat ip to 192.168.50.20:27015"), "{text}");
        assert!(!text.contains("网页"), "名称不能进规则");
    }

    #[test]
    fn rejects_bad_trusted_ifaces() {
        for (iface, want) in [
            ("wan0", "WAN 口"),
            ("pppoe-wan", "WAN 口"),
            ("lan0", "LAN 网桥成员"),
            ("br-lan", "本来就是信任"),
            ("lo", "本来就是信任"),
            ("eth0\"", "不合法"),
        ] {
            let cfg = FirewallConfig { trusted_ifaces: vec![iface.into()], ..Default::default() };
            assert!(errs(&cfg).contains(want), "{iface}: {}", errs(&cfg));
            assert!(has_errors(&check(&cfg)), "{iface}");
        }
        let cfg = FirewallConfig { trusted_ifaces: vec!["wlan9".into()], ..Default::default() };
        assert!(!has_errors(&check(&cfg)) && errs(&cfg).contains("没有网卡"), "不存在的网卡只提醒");
    }

    #[test]
    fn rejects_bad_forward_targets_and_conflicts() {
        for (ip, want) in [
            ("10.0.0.5", "不在 LAN 网段"),
            ("192.168.50.1", "路由器自己"),
            ("192.168.50.255", "广播地址"),
            ("192.168.50.0", "网络地址"),
            ("192.168.50.x", "不是合法"),
        ] {
            let cfg = FirewallConfig { forwards: vec![rule("", ForwardProto::Tcp, 80, ip, 80)], ..Default::default() };
            assert!(errs(&cfg).contains(want), "{ip}: {}", errs(&cfg));
        }
        // Both 和单独的 UDP 撞了同一个外部端口
        let cfg = FirewallConfig {
            forwards: vec![
                rule("a", ForwardProto::Both, 53, "192.168.50.10", 53),
                rule("b", ForwardProto::Udp, 53, "192.168.50.11", 53),
            ],
            ..Default::default()
        };
        assert!(errs(&cfg).contains("已被其他转发占用"), "{}", errs(&cfg));
        // TCP 和 UDP 用同一个外部端口是允许的
        let cfg = FirewallConfig {
            forwards: vec![
                rule("a", ForwardProto::Tcp, 53, "192.168.50.10", 53),
                rule("b", ForwardProto::Udp, 53, "192.168.50.11", 53),
            ],
            ..Default::default()
        };
        assert!(!has_errors(&check(&cfg)), "{}", errs(&cfg));
        // 端口 0、超长名称
        let cfg = FirewallConfig {
            forwards: vec![rule(&"长".repeat(40), ForwardProto::Tcp, 0, "192.168.50.10", 80)],
            ..Default::default()
        };
        let e = errs(&cfg);
        assert!(e.contains("1～65535") && e.contains("名称最多"), "{e}");
        // 没有 LAN 就不能转发
        let cfg = FirewallConfig { forwards: vec![rule("", ForwardProto::Tcp, 80, "192.168.50.10", 80)], ..Default::default() };
        let issues = validate(&cfg, &FwContext::default());
        assert!(issues.iter().any(|i| i.message.contains("还没有配置 LAN")));
    }

    #[test]
    fn too_many_forwards_counts_both_as_two() {
        let forwards = (0..33).map(|i| rule("", ForwardProto::Both, 1000 + i, "192.168.50.10", 80)).collect();
        let cfg = FirewallConfig { forwards, ..Default::default() };
        assert!(errs(&cfg).contains("最多 64 条"), "{}", errs(&cfg));
    }

    #[test]
    fn lan_subnet_change_finds_stranded_targets() {
        let cfg = FirewallConfig {
            forwards: vec![
                rule("nas", ForwardProto::Tcp, 5000, "192.168.50.10", 5000),
                rule("", ForwardProto::Tcp, 8080, "192.168.60.10", 80),
            ],
            ..Default::default()
        };
        let out = targets_outside(&cfg, &"192.168.60.1/24".parse().unwrap());
        assert_eq!(out.len(), 1);
        assert!(out[0].contains("nas") && out[0].contains("不在 LAN 网段"), "{out:?}");
        // 新网段的路由器地址正好是某条转发的目标
        let out = targets_outside(&cfg, &"192.168.60.10/24".parse().unwrap());
        assert_eq!(out.len(), 2, "{out:?}");
    }

    fn open(name: &str, proto: ForwardProto, port: u16) -> OpenPortRule {
        OpenPortRule { name: name.into(), proto, port, enabled: true }
    }

    #[test]
    fn open_ports_validate_and_expand() {
        let mut cfg = FirewallConfig {
            open_ports: vec![open("example-service", ForwardProto::Both, 32123), open("tailscale", ForwardProto::Udp, 41641)],
            ..Default::default()
        };
        assert!(!has_errors(&check(&cfg)), "{}", errs(&cfg));
        let spec = to_spec(&cfg);
        assert_eq!(
            spec.open_ports,
            vec![
                OpenPort { proto: FwProto::Tcp, port: 32123 },
                OpenPort { proto: FwProto::Udp, port: 32123 },
                OpenPort { proto: FwProto::Udp, port: 41641 },
            ]
        );
        // 停用的不进规格
        cfg.open_ports[1].enabled = false;
        assert_eq!(to_spec(&cfg).open_ports.len(), 2);

        // 重复、端口 0、和端口转发冲突都是错误
        let dup = FirewallConfig { open_ports: vec![open("a", ForwardProto::Udp, 41641), open("b", ForwardProto::Both, 41641)], ..Default::default() };
        assert!(errs(&dup).contains("重复"), "{}", errs(&dup));
        let zero = FirewallConfig { open_ports: vec![open("a", ForwardProto::Tcp, 0)], ..Default::default() };
        assert!(has_errors(&check(&zero)));
        let clash = FirewallConfig {
            forwards: vec![rule("网页", ForwardProto::Tcp, 8000, "192.168.50.10", 80)],
            open_ports: vec![open("a", ForwardProto::Both, 8000)],
            ..Default::default()
        };
        assert!(errs(&clash).contains("端口转发"), "{}", errs(&clash));
        // 转发停用了就不冲突
        let mut off = clash.clone();
        off.forwards[0].enabled = false;
        assert!(!has_errors(&check(&off)), "{}", errs(&off));

        // 面板端口、SSH 只提醒不拦
        for port in [8443, 22] {
            let c = FirewallConfig { open_ports: vec![open("x", ForwardProto::Tcp, port)], ..Default::default() };
            let issues = check(&c);
            assert!(!has_errors(&issues) && issues.iter().any(|i| i.level == crate::wan::IssueLevel::Warning), "{issues:?}");
        }
        let udp = FirewallConfig { open_ports: vec![open("x", ForwardProto::Udp, 8443)], ..Default::default() };
        assert!(check(&udp).is_empty(), "面板只用 TCP，开放 UDP 同号端口不用提醒");

        let many = FirewallConfig { open_ports: (0..17).map(|i| open("x", ForwardProto::Both, 20000 + i)).collect(), ..Default::default() };
        assert!(errs(&many).contains("最多"), "{}", errs(&many));
    }

    #[test]
    fn forward_ifaces_validate() {
        let cfg = FirewallConfig { forward_ifaces: vec![" docker0 ".into(), "br-*".into(), "tailscale0".into()], ..Default::default() };
        let issues = check(&cfg);
        assert!(!has_errors(&issues), "{issues:?}");
        // docker0、tailscale0 本机现在没有：只提醒；通配不提醒
        assert_eq!(issues.len(), 2, "{issues:?}");
        assert_eq!(to_spec(&cfg.normalized()).forward_ifaces, vec!["docker0", "br-*", "tailscale0"]);

        for (bad, why) in [
            ("wan0", "WAN"),
            ("wan*", "WAN"),
            ("w*", "WAN"),
            ("ppp*", "WAN"),
            ("lan0", "LAN 网桥成员"),
            ("br-lan", "不需要"),
            ("*", "写法"),
            ("br-*x", "写法"),
        ] {
            let cfg = FirewallConfig { forward_ifaces: vec![bad.into()], ..Default::default() };
            assert!(errs(&cfg).contains(why), "{bad}: {}", errs(&cfg));
        }
        let dup = FirewallConfig { forward_ifaces: vec!["docker0".into(), "docker0".into()], ..Default::default() };
        assert!(errs(&dup).contains("重复"));
        let many = FirewallConfig { forward_ifaces: (0..9).map(|i| format!("veth{i}*")).collect(), ..Default::default() };
        assert!(errs(&many).contains("最多"));
    }

    #[test]
    fn forward_ifaces_dns_needs_forward_ifaces() {
        let cfg = FirewallConfig { forward_ifaces_dns: true, ..Default::default() };
        assert!(!to_spec(&cfg).forward_dns, "没有网口时不放行");
        assert!(validate(&cfg, &FwContext::default()).iter().any(|i| i.message.contains("使用路由器的 DNS")));
        let cfg = FirewallConfig { forward_ifaces: vec!["docker0".into(), "br-*".into()], forward_ifaces_dns: true, ..Default::default() };
        let spec = to_spec(&cfg);
        assert!(spec.forward_dns);
        assert!(validate(&cfg, &FwContext::default()).iter().all(|i| !i.message.contains("使用路由器的 DNS")));
    }

    #[test]
    fn force_lan_dns_uses_router_ula_only_when_ipv6_on() {
        let cfg = FirewallConfig { force_lan_dns: true, ..Default::default() };
        assert!(check(&cfg).is_empty(), "{:?}", check(&cfg));
        let ula: std::net::Ipv6Addr = "fddd:8fd6:161b:1::1".parse().unwrap();
        // 没开 IPv6：只劫持 IPv4
        let spec = to_spec_with(&cfg, V6Part { enabled: false, devices: vec![], router: Some(ula) });
        assert!(spec.force_dns && spec.force_dns_v6.is_none());
        fw::check_spec(&spec).unwrap();
        // 开了 IPv6：IPv6 改送到路由器 ULA
        let spec = to_spec_with(&cfg, V6Part { enabled: true, devices: vec![], router: Some(ula) });
        assert_eq!(spec.force_dns_v6, Some(ula));
        fw::check_spec(&spec).unwrap();
        assert!(fw::render(&spec).contains("dnat ip6 to [fddd:8fd6:161b:1::1]:53"));
        // 没开劫持：即使有 ULA 也不带
        let spec = to_spec_with(&FirewallConfig::default(), V6Part { enabled: true, devices: vec![], router: Some(ula) });
        assert!(!spec.force_dns && spec.force_dns_v6.is_none());

        // DNS 模块没开：提醒（不拦）
        let issues = validate(
            &cfg,
            &FwContext { lan_net: Some("192.168.50.1/24".parse().unwrap()), dns_module_on: false, ..Default::default() },
        );
        assert!(!has_errors(&issues) && issues.iter().any(|i| i.message.contains("AdGuard")), "{issues:?}");
    }

    #[test]
    fn toml_round_trip_and_defaults() {
        let cfg = FirewallConfig {
            rule_stats: true,
            traffic_wan: Some("pppoe-wan".into()),
            trusted_ifaces: vec!["enp0s1".into()],
            allow_wan_ping: false,
            forwards: vec![rule("网页", ForwardProto::Both, 8080, "192.168.50.10", 80)],
            open_ports: vec![OpenPortRule { name: "example-service".into(), proto: ForwardProto::Both, port: 32123, enabled: true }],
            forward_ifaces: vec!["br-*".into()],
            forward_ifaces_dns: true,
            force_lan_dns: true,
        };
        assert_eq!(FirewallConfig::from_toml(&cfg.to_toml().unwrap()).unwrap(), cfg);
        let minimal = FirewallConfig::from_toml(
            "[[forwards]]\nexternal_port = 80\ninternal_ip = \"192.168.50.10\"\ninternal_port = 80\n",
        )
        .unwrap();
        assert!(minimal.forwards[0].enabled && minimal.forwards[0].proto == ForwardProto::Tcp);
        assert!(!minimal.rule_stats && !minimal.to_toml().unwrap().contains("rule_stats"));
        assert!(to_spec(&cfg).rule_stats);
        assert!(diff(None, &render(&cfg)).len() == 1 && diff(Some("x"), "x").is_empty());
    }
}
