//! agent 自己对请求内容做的白名单校验——不信任 panel 送来的任何东西。
//!
//! 最关键的是 pppd 的 peer 文件：pppd 支持 `pty "命令"`、`connect "脚本"`、`init`
//! 之类的选项，会以 root 身份执行任意程序。如果 agent 照单全收 peer 内容，
//! 一个被攻破的 panel 就能借此拿到 root。所以这里逐行按严格语法校验，
//! 只放行 PPPoE 拨号真正需要的那几个选项，其余一律拒绝。

use std::net::Ipv4Addr;

use ferrite_proto::{ChangeModule, FileWrite, LAN_BRIDGE, MAX_LAN_MEMBERS, ManagedFile, PPPOE_IFNAME, ReloadAction};

/// 单个配置文件的大小上限
const MAX_CONTENT: usize = 64 * 1024;

/// Linux 接口名规则：1~15 个字符，首字符字母或数字，其余允许字母数字和 `. : _ -`。
pub use ferrite_proto::firewall::valid_iface_name;

/// 校验通过后的执行计划。
#[derive(Debug, Clone)]
pub struct WanPlan {
    pub iface: String,
    pub pppoe: bool,
    pub network: String,
    pub peer: Option<String>,
    /// 需要在所有输出里打码的秘密（PPPoE 密码）
    pub secrets: Vec<String>,
}

/// 一次请求校验通过后的执行计划，按模块区分。
#[derive(Debug, Clone)]
pub enum Plan {
    Wan(WanPlan),
    Lan(LanPlan),
    Firewall(FirewallPlan),
    Dns(DnsPlan),
    Journald(JournaldPlan),
    Ipv6(Ipv6Plan),
    Tailscale(ferrite_proto::tailscale::Plan),
    Policy(ferrite_proto::policy::Plan),
    Guest(ferrite_proto::guest::Plan),
    Routing(ferrite_proto::routing::Plan),
    Docker(Box<ferrite_proto::docker::Plan>),
    Nas(Box<ferrite_proto::nas::Plan>),
}

impl Plan {
    pub fn module(&self) -> ChangeModule {
        match self {
            Plan::Wan(_) => ChangeModule::Wan,
            Plan::Lan(_) => ChangeModule::Lan,
            Plan::Firewall(_) => ChangeModule::Firewall,
            Plan::Dns(_) => ChangeModule::Dns,
            Plan::Journald(_) => ChangeModule::Journald,
            Plan::Ipv6(_) => ChangeModule::Ipv6,
            Plan::Tailscale(_) => ChangeModule::Tailscale,
            Plan::Routing(_) => ChangeModule::Routing,
            Plan::Docker(_) => ChangeModule::Docker,
            Plan::Nas(_) => ChangeModule::Nas,
            Plan::Guest(_) => ChangeModule::Guest,
            Plan::Policy(_) => ChangeModule::Policy,
        }
    }
}

/// 防火墙的执行计划：规则文本由 agent 自己渲染（不用 panel 送来的任何文本）。
#[derive(Debug, Clone)]
pub struct FirewallPlan {
    pub spec: ferrite_proto::firewall::FirewallSpec,
    pub rules: String,
}

pub fn build_firewall_plan(writes: &[FileWrite], reload: &ReloadAction) -> Result<FirewallPlan, String> {
    use ferrite_proto::firewall::{check_spec, render, self_check};
    let ReloadAction::Firewall { spec } = reload else {
        return Err("这不是防火墙的动作".into());
    };
    if !writes.is_empty() {
        return Err("防火墙变更不接受任何文件内容，规则由 agent 自己渲染".into());
    }
    check_spec(spec)?;
    let rules = render(spec);
    self_check(&rules).map_err(|e| format!("渲染出的规则没通过自检（模板错误）：{e}"))?;
    Ok(FirewallPlan { spec: spec.clone(), rules })
}

/// DNS 的执行计划：dnsmasq-dns.conf 和备用上游文件都由 agent 自己渲染。
#[derive(Debug, Clone)]
pub struct DnsPlan {
    pub spec: ferrite_proto::dns::DnsSpec,
    pub conf: String,
    /// 跟随 WAN 且填了备用时才有；None 表示删掉备用文件
    pub fallback: Option<String>,
}

pub fn build_dns_plan(writes: &[FileWrite], reload: &ReloadAction) -> Result<DnsPlan, String> {
    use ferrite_proto::dns::{check_spec, render, render_fallback, self_check, self_check_fallback};
    let ReloadAction::Dns { spec } = reload else {
        return Err("这不是 DNS 的动作".into());
    };
    if !writes.is_empty() {
        return Err("DNS 变更不接受任何文件内容，配置由 agent 自己渲染".into());
    }
    check_spec(spec)?;
    let conf = render(spec);
    self_check(&conf).map_err(|e| format!("渲染出的配置没通过自检（模板错误）：{e}"))?;
    let fallback = render_fallback(spec);
    if let Some(f) = &fallback {
        self_check_fallback(f).map_err(|e| format!("渲染出的备用上游没通过自检（模板错误）：{e}"))?;
    }
    Ok(DnsPlan { spec: spec.clone(), conf, fallback })
}

/// journald 占用上限的执行计划：附加配置由 agent 自己渲染；None 表示删掉它（恢复系统默认）。
#[derive(Debug, Clone)]
pub struct JournaldPlan {
    pub spec: ferrite_proto::logs::JournaldSpec,
    pub conf: Option<String>,
}

pub fn build_journald_plan(writes: &[FileWrite], reload: &ReloadAction) -> Result<JournaldPlan, String> {
    use ferrite_proto::logs::{check_journald, render_journald, self_check_journald};
    let ReloadAction::Journald { spec } = reload else {
        return Err("这不是日志上限的动作".into());
    };
    if !writes.is_empty() {
        return Err("日志上限变更不接受任何文件内容，配置由 agent 自己渲染".into());
    }
    check_journald(spec)?;
    let conf = render_journald(spec);
    if let Some(c) = &conf {
        self_check_journald(c).map_err(|e| format!("渲染出的配置没通过自检（模板错误）：{e}"))?;
    }
    Ok(JournaldPlan { spec: *spec, conf })
}

/// IPv6 的执行计划：networkd、radvd 的文件和防火墙规则都由 agent 自己渲染。
/// `spec` 为 None 表示关闭 IPv6：Ferrite 的全部 IPv6 文件都删掉（对应字段为 None）。
#[derive(Debug, Clone)]
pub struct Ipv6Plan {
    pub spec: Option<ferrite_proto::ipv6::Ipv6Spec>,
    pub fw: FirewallPlan,
    pub wan_network: Option<String>,
    pub lan_dropin: Option<String>,
    /// 启用时的初始内容（只通告 ULA）；有前缀以后由 [`crate::ipv6_watch`] 按 br-lan 上的实际前缀更新
    pub radvd: Option<String>,
}

pub fn build_ipv6_plan(writes: &[FileWrite], reload: &ReloadAction) -> Result<Ipv6Plan, String> {
    use ferrite_proto::ipv6::{
        RaState, check_spec, render_lan_dropin, render_radvd, render_wan_network, self_check_networkd, self_check_radvd,
    };
    let ReloadAction::Ipv6 { spec, firewall } = reload else {
        return Err("这不是 IPv6 的动作".into());
    };
    if !writes.is_empty() {
        return Err("IPv6 变更不接受任何文件内容，配置由 agent 自己渲染".into());
    }
    // 防火墙规则一起换（要放行 DHCPv6 回包），走防火墙自己的校验和自检
    let fw = build_firewall_plan(&[], &ReloadAction::Firewall { spec: firewall.clone() })?;
    let Some(s) = spec else {
        if firewall.ipv6 || !firewall.v6_devices.is_empty() {
            return Err("关闭 IPv6 时，防火墙规格里不能带 IPv6".into());
        }
        return Ok(Ipv6Plan { spec: None, fw, wan_network: None, lan_dropin: None, radvd: None });
    };
    check_spec(s)?;
    if !firewall.ipv6 {
        return Err("启用 IPv6 时，防火墙规格里必须带 IPv6（否则收不到运营商的 DHCPv6 回包）".into());
    }
    let wan = render_wan_network(s);
    let lan = render_lan_dropin(s);
    let radvd = render_radvd(s, &RaState::default());
    self_check_networkd(&wan).map_err(|e| format!("渲染出的 WAN 配置没通过自检（模板错误）：{e}"))?;
    self_check_networkd(&lan).map_err(|e| format!("渲染出的 LAN 配置没通过自检（模板错误）：{e}"))?;
    self_check_radvd(&radvd).map_err(|e| format!("渲染出的 radvd 配置没通过自检（模板错误）：{e}"))?;
    Ok(Ipv6Plan { spec: Some(s.clone()), fw, wan_network: Some(wan), lan_dropin: Some(lan), radvd: Some(radvd) })
}

/// 按动作类型分派到各模块的白名单校验。
pub fn build_request_plan(writes: &[FileWrite], reload: &ReloadAction) -> Result<Plan, String> {
    match reload {
        ReloadAction::Wan { .. } => build_plan(writes, reload).map(Plan::Wan),
        ReloadAction::Lan { .. } => build_lan_plan(writes, reload).map(Plan::Lan),
        ReloadAction::Firewall { .. } => build_firewall_plan(writes, reload).map(Plan::Firewall),
        ReloadAction::Dns { .. } => build_dns_plan(writes, reload).map(Plan::Dns),
        ReloadAction::Journald { .. } => build_journald_plan(writes, reload).map(Plan::Journald),
        ReloadAction::Docker { plan } => {
            if !writes.is_empty() { return Err("应用管理不接受文件写入".into()); }
            plan.validate()?;
            Ok(Plan::Docker(plan.clone()))
        }
        ReloadAction::Nas { plan } => {
            if !writes.is_empty() { return Err("存储管理不接受文件写入".into()); }
            plan.validate()?;
            Ok(Plan::Nas(plan.clone()))
        }
        ReloadAction::Routing { plan } => {
            if !writes.is_empty() {
                return Err("路由变更不接受文件".into());
            }
            plan.validate()?;
            Ok(Plan::Routing(plan.clone()))
        }
        ReloadAction::Guest { plan } => {
            if !writes.is_empty() {
                return Err("访客网络不接受文件内容".into());
            }
            plan.validate()?;
            Ok(Plan::Guest(plan.clone()))
        }
        ReloadAction::Policy { plan } => {
            if !writes.is_empty() {
                return Err("设备策略不接受文件".into());
            }
            plan.validate()?;
            Ok(Plan::Policy(plan.clone()))
        }
        ReloadAction::Tailscale { plan } => {
            if !writes.is_empty() {
                return Err("Tailscale 操作不接受文件".into());
            }
            plan.validate()?;
            Ok(Plan::Tailscale(plan.clone()))
        }
        ReloadAction::Ipv6 { .. } => build_ipv6_plan(writes, reload).map(Plan::Ipv6),
    }
}

pub fn build_plan(writes: &[FileWrite], reload: &ReloadAction) -> Result<WanPlan, String> {
    let ReloadAction::Wan { iface, pppoe } = reload else {
        return Err("这不是 WAN 的动作".into());
    };
    if !valid_iface_name(iface) || iface == "lo" || iface == PPPOE_IFNAME || iface == LAN_BRIDGE {
        return Err(format!("非法的接口名: {iface}"));
    }

    let mut network = None;
    let mut peer = None;
    for w in writes {
        if w.content.len() > MAX_CONTENT {
            return Err(format!("{:?} 内容过大", w.file));
        }
        let slot = match w.file {
            ManagedFile::WanNetwork => &mut network,
            ManagedFile::WanPppPeer => &mut peer,
            other => return Err(format!("WAN 的变更里不能写 {other:?}")),
        };
        if slot.replace(w.content.clone()).is_some() {
            return Err(format!("{:?} 重复出现", w.file));
        }
    }

    let network = network.ok_or("缺少 WAN 的 networkd 配置")?;
    validate_network(&network, iface)?;

    let mut secrets = Vec::new();
    match (pppoe, peer.as_ref()) {
        (true, Some(p)) => {
            if let Some(pw) = validate_peer(p, iface)? {
                secrets.push(pw);
            }
        }
        (true, None) => return Err("PPPoE 模式缺少 pppd peer 配置".into()),
        (false, Some(_)) => return Err("非 PPPoE 模式不应携带 pppd peer 配置".into()),
        (false, None) => {}
    }

    Ok(WanPlan { iface: iface.clone(), pppoe: *pppoe, network, peer, secrets })
}

/// .network 文件严格白名单：只放行 Ferrite 自己会渲染出来的节、键和取值格式。
///
/// 只检查 `Name=` 前缀是不够的：systemd 的解析器允许 `Name = *`（等号两边有空格）、
/// 行首缩进、同一个节写两次，都能绕过前缀检查，让配置一下子匹配所有网卡（包括管理口）。
/// 另外 `[Route]`、`IPForward=` 之类的键虽然不能执行命令，也能悄悄改路由，一并拒绝。
pub fn validate_network(content: &str, iface: &str) -> Result<(), String> {
    if content.chars().any(|c| c.is_control() && c != '\n') {
        return Err("networkd 配置里有非法控制字符".into());
    }
    let mut section: Option<&str> = None;
    let mut seen_sections: Vec<&str> = Vec::new();
    let mut names = 0;
    for (no, line) in content.lines().enumerate() {
        let no = no + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            let s = match line {
                "[Match]" => "Match",
                "[Network]" => "Network",
                "[DHCPv4]" => "DHCPv4",
                _ => return Err(format!("networkd 配置第 {no} 行：不允许的节 {line}")),
            };
            if seen_sections.contains(&s) {
                return Err(format!("networkd 配置第 {no} 行：节 {line} 重复出现"));
            }
            if seen_sections.is_empty() && s != "Match" {
                return Err("networkd 配置的第一个节必须是 [Match]".into());
            }
            seen_sections.push(s);
            section = Some(s);
            continue;
        }
        let Some(section) = section else {
            return Err(format!("networkd 配置第 {no} 行：节外不允许写配置"));
        };
        let (key, value) = line.split_once('=').ok_or_else(|| format!("networkd 配置第 {no} 行：格式应为 键=值"))?;
        let ok = match (section, key) {
            ("Match", "Name") => {
                names += 1;
                value == iface
            }
            ("Network", "DHCP") => value == "ipv4",
            ("Network", "LinkLocalAddressing") => value == "no",
            ("Network", "Address") => is_ipv4_cidr(value),
            ("Network", "Gateway") => value.parse::<std::net::Ipv4Addr>().is_ok(),
            ("Network", "DNS") => value.parse::<std::net::IpAddr>().is_ok(),
            ("DHCPv4", "UseDNS" | "SendHostname") => matches!(value, "yes" | "no"),
            // 光猫管理通道：只关不开（不采纳光猫给的网关和路由）
            ("DHCPv4", "UseGateway" | "UseRoutes") => value == "no",
            _ => {
                return Err(format!("networkd 配置第 {no} 行：[{section}] 里不允许的键 \"{key}\""));
            }
        };
        if !ok {
            return Err(format!("networkd 配置第 {no} 行：{key} 的取值不合法或与目标网卡 {iface} 不一致"));
        }
    }
    if names != 1 {
        return Err("networkd 配置的 [Match] 里必须恰好有一个 Name=".into());
    }
    Ok(())
}

/// 形如 203.0.113.5/24，前缀 0~32，不允许多余空格。
fn is_ipv4_cidr(s: &str) -> bool {
    let Some((ip, prefix)) = s.split_once('/') else {
        return false;
    };
    ip.parse::<std::net::Ipv4Addr>().is_ok()
        && !prefix.is_empty()
        && prefix.len() <= 2
        && prefix.bytes().all(|b| b.is_ascii_digit())
        && prefix.parse::<u8>().is_ok_and(|p| p <= 32)
}

/// 没有参数的开关选项
const FLAGS: &[&str] =
    &["noauth", "hide-password", "defaultroute", "replacedefaultroute", "noipdefault", "persist", "usepeerdns"];
/// 带一个正整数参数的选项
const NUMERIC: &[&str] = &["mtu", "mru", "maxfail", "holdoff", "lcp-echo-interval", "lcp-echo-failure"];
/// 带一个双引号字符串参数的选项
const QUOTED: &[&str] = &["user", "password", "pppoe-service"];

/// 严格校验 pppd peer 文件，返回其中的密码（用于输出打码）。
/// 语法比 pppd 本身更窄：每行一个选项；字符串必须用双引号，内部只允许 `\\` 和 `\"` 两种转义；
/// 不允许 tab 等控制字符、不允许多余空格——凡是可能让 pppd 和我们理解不一致的写法都拒绝。
pub fn validate_peer(content: &str, iface: &str) -> Result<Option<String>, String> {
    let mut password = None;
    let (mut has_plugin, mut has_nic, mut has_ifname) = (false, false, false);

    for (no, line) in content.lines().enumerate() {
        let no = no + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.chars().any(char::is_control) {
            return Err(format!("pppd 配置第 {no} 行含有控制字符"));
        }
        let (opt, arg) = match line.split_once(' ') {
            Some((o, a)) => (o, Some(a)),
            None => (line, None),
        };
        match (opt, arg) {
            (o, None) if FLAGS.contains(&o) => {}
            ("plugin", Some("pppoe.so")) => has_plugin = true,
            ("ifname", Some(name)) if name == PPPOE_IFNAME => has_ifname = true,
            (o, None) if o.strip_prefix("nic-") == Some(iface) => has_nic = true,
            (o, Some(n)) if NUMERIC.contains(&o) => {
                if n.is_empty() || n.len() > 6 || !n.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("pppd 配置第 {no} 行：{o} 需要一个正整数"));
                }
            }
            (o, Some(q)) if QUOTED.contains(&o) => {
                let value =
                    parse_quoted(q).ok_or_else(|| format!("pppd 配置第 {no} 行：{o} 的引号字符串格式不合法"))?;
                if o == "password" {
                    password = Some(value);
                }
            }
            _ => return Err(format!("pppd 配置第 {no} 行：不允许的选项 \"{opt}\"")),
        }
    }

    if !has_plugin {
        return Err("pppd 配置缺少 plugin pppoe.so".into());
    }
    if !has_nic {
        return Err(format!("pppd 配置缺少 nic-{iface}"));
    }
    // 拨号接口名固定，防火墙和 IPv6 都按这个名字放行和过滤；缺了会变成 ppp0，绕开 WAN 规则
    if !has_ifname {
        return Err(format!("pppd 配置缺少 ifname {PPPOE_IFNAME}"));
    }
    Ok(password)
}

/// 解析 `"..."`：只认 `\\` 和 `\"` 两种转义，内部不允许裸双引号。
pub(crate) fn parse_quoted(s: &str) -> Option<String> {
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next()? {
                c @ ('\\' | '"') => out.push(c),
                _ => return None,
            },
            '"' => return None,
            c => out.push(c),
        }
    }
    Some(out)
}

// ═════════════ LAN ═════════════

/// LAN 校验通过后的执行计划。
#[derive(Debug, Clone)]
pub struct LanPlan {
    /// 挂到 br-lan 上的网口，按请求里的顺序
    pub members: Vec<String>,
    pub dhcp: bool,
    pub netdev: String,
    pub bridge_network: String,
    pub ports_network: String,
    /// dhcp 为 false 时为 None（届时删掉 dnsmasq 配置并停用服务）
    pub dnsmasq: Option<String>,
    /// 用户确认后再换上的 br-lan 配置（见 ReloadAction::Lan 的说明）
    pub final_bridge: Option<String>,
}

pub fn build_lan_plan(writes: &[FileWrite], reload: &ReloadAction) -> Result<LanPlan, String> {
    let ReloadAction::Lan { members, dhcp, final_bridge } = reload else {
        return Err("这不是 LAN 的动作".into());
    };
    validate_members(members)?;

    let (mut netdev, mut bridge, mut ports, mut dnsmasq) = (None, None, None, None);
    for w in writes {
        if w.content.len() > MAX_CONTENT {
            return Err(format!("{:?} 内容过大", w.file));
        }
        let slot = match w.file {
            ManagedFile::LanNetdev => &mut netdev,
            ManagedFile::LanBridgeNetwork => &mut bridge,
            ManagedFile::LanPortsNetwork => &mut ports,
            ManagedFile::LanDnsmasq => &mut dnsmasq,
            other => return Err(format!("LAN 的变更里不能写 {other:?}")),
        };
        if slot.replace(w.content.clone()).is_some() {
            return Err(format!("{:?} 重复出现", w.file));
        }
    }
    let netdev = netdev.ok_or("缺少创建网桥的 .netdev 配置")?;
    let bridge = bridge.ok_or("缺少网桥地址的 .network 配置")?;
    let ports = ports.ok_or("缺少网口挂网桥的 .network 配置")?;
    validate_lan_netdev(&netdev)?;
    let addresses = validate_lan_bridge(&bridge)?;
    validate_lan_ports(&ports, members)?;
    match (dhcp, &dnsmasq) {
        (true, Some(conf)) => validate_dnsmasq(conf)?,
        (true, None) => return Err("开启 DHCP 时缺少 dnsmasq 配置".into()),
        (false, Some(_)) => return Err("关闭 DHCP 时不应携带 dnsmasq 配置".into()),
        (false, None) => {}
    }
    if let Some(fin) = final_bridge {
        if fin.len() > MAX_CONTENT {
            return Err("final_bridge 内容过大".into());
        }
        let kept = validate_lan_bridge(fin)?;
        // 确认后换上的配置不经过健康检查，所以只允许“去掉某些地址行”，别的什么都不能变
        if !kept.iter().all(|a| addresses.contains(a)) || without_address_lines(fin) != without_address_lines(&bridge) {
            return Err("确认后的网桥配置只能比应用时少几个 Address= 行，不能有别的改动".into());
        }
        if kept.len() >= addresses.len() {
            return Err("确认后的网桥配置没有去掉任何地址，不需要 final_bridge".into());
        }
    }
    Ok(LanPlan {
        members: members.clone(),
        dhcp: *dhcp,
        netdev,
        bridge_network: bridge,
        ports_network: ports,
        dnsmasq,
        final_bridge: final_bridge.clone(),
    })
}

fn validate_members(members: &[String]) -> Result<(), String> {
    if members.is_empty() {
        return Err("LAN 网桥至少要有一个网口".into());
    }
    if members.len() > MAX_LAN_MEMBERS {
        return Err(format!("LAN 网桥最多 {MAX_LAN_MEMBERS} 个网口"));
    }
    for (i, m) in members.iter().enumerate() {
        if !valid_iface_name(m) || m == "lo" || m == PPPOE_IFNAME || m == LAN_BRIDGE {
            return Err(format!("非法的 LAN 网口名: {m}"));
        }
        if members[..i].contains(m) {
            return Err(format!("LAN 网口 {m} 重复出现"));
        }
    }
    Ok(())
}

fn without_address_lines(s: &str) -> Vec<&str> {
    s.lines().filter(|l| !l.starts_with("Address=")).collect()
}

/// systemd 风格配置文件的严格逐行解析：只认 Ferrite 自己会渲染出来的写法。
/// 拒绝：控制字符、行首空白、`;` 注释、行尾反斜杠（续行）、键值两边的空格、重复的节、节外的配置。
/// 返回 (节, 键, 值, 行号) 列表，由调用方逐个核对键和取值。
fn parse_strict_ini<'a>(
    content: &'a str,
    what: &str,
    sections: &[&'a str],
) -> Result<Vec<(&'a str, &'a str, &'a str, usize)>, String> {
    if content.chars().any(|c| c.is_control() && c != '\n') {
        return Err(format!("{what}里有非法控制字符"));
    }
    let mut out = Vec::new();
    let mut section: Option<&str> = None;
    let mut seen: Vec<&str> = Vec::new();
    for (no, line) in content.lines().enumerate() {
        let no = no + 1;
        if line.ends_with('\\') {
            return Err(format!("{what}第 {no} 行：不允许用反斜杠续行"));
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            let name = line
                .strip_prefix('[')
                .and_then(|l| l.strip_suffix(']'))
                .and_then(|n| sections.iter().find(|s| **s == n))
                .ok_or_else(|| format!("{what}第 {no} 行：不允许的节 {line}"))?;
            if seen.contains(name) {
                return Err(format!("{what}第 {no} 行：节 {line} 重复出现"));
            }
            if seen.is_empty() && *name != sections[0] {
                return Err(format!("{what}的第一个节必须是 [{}]", sections[0]));
            }
            seen.push(name);
            section = Some(name);
            continue;
        }
        let s = section.ok_or_else(|| format!("{what}第 {no} 行：节外不允许写配置"))?;
        let (k, v) = line.split_once('=').ok_or_else(|| format!("{what}第 {no} 行：格式应为 键=值"))?;
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(format!("{what}第 {no} 行：不合法的键 \"{k}\""));
        }
        if v.starts_with(char::is_whitespace) || v.ends_with(char::is_whitespace) {
            return Err(format!("{what}第 {no} 行：取值两边不能有空白"));
        }
        out.push((s, k, v, no));
    }
    Ok(out)
}

fn count_key(entries: &[(&str, &str, &str, usize)], section: &str, key: &str) -> usize {
    entries.iter().filter(|(s, k, _, _)| *s == section && *k == key).count()
}

/// `[NetDev] Name=br-lan Kind=bridge`，别的一概不行。
pub fn validate_lan_netdev(content: &str) -> Result<(), String> {
    let what = "网桥 .netdev 配置";
    let entries = parse_strict_ini(content, what, &["NetDev"])?;
    for (_, k, v, no) in &entries {
        let ok = match *k {
            "Name" => *v == LAN_BRIDGE,
            "Kind" => *v == "bridge",
            _ => return Err(format!("{what}第 {no} 行：不允许的键 \"{k}\"")),
        };
        if !ok {
            return Err(format!("{what}第 {no} 行：{k} 的取值不合法"));
        }
    }
    if count_key(&entries, "NetDev", "Name") != 1 || count_key(&entries, "NetDev", "Kind") != 1 {
        return Err(format!("{what}必须恰好各有一个 Name=、Kind="));
    }
    Ok(())
}

/// br-lan 的地址配置：只允许匹配 br-lan、1~2 个 IPv4 地址（第二个是改地址时的过渡地址）
/// 和几个固定开关。返回其中的地址。
pub fn validate_lan_bridge(content: &str) -> Result<Vec<String>, String> {
    let what = "网桥 .network 配置";
    let entries = parse_strict_ini(content, what, &["Match", "Network"])?;
    let mut addrs = Vec::new();
    for (s, k, v, no) in &entries {
        let ok = match (*s, *k) {
            ("Match", "Name") => *v == LAN_BRIDGE,
            ("Network", "Address") => {
                addrs.push(v.to_string());
                is_ipv4_cidr(v)
            }
            ("Network", "ConfigureWithoutCarrier") => *v == "yes",
            ("Network", "IPv6AcceptRA" | "LinkLocalAddressing") => *v == "no",
            _ => return Err(format!("{what}第 {no} 行：[{s}] 里不允许的键 \"{k}\"")),
        };
        if !ok {
            return Err(format!("{what}第 {no} 行：{k} 的取值不合法"));
        }
    }
    if count_key(&entries, "Match", "Name") != 1 {
        return Err(format!("{what}的 [Match] 里必须恰好有一个 Name={LAN_BRIDGE}"));
    }
    if addrs.is_empty() || addrs.len() > 2 {
        return Err(format!("{what}必须有 1~2 个 Address="));
    }
    if addrs.len() == 2 && addrs[0] == addrs[1] {
        return Err(format!("{what}的两个 Address= 相同"));
    }
    Ok(addrs)
}

/// 把网口挂到 br-lan：Name= 必须正好是这次的网口列表（空格分隔、顺序一致），
/// 不允许通配符，防止把管理口之类的网卡也拉进网桥。
pub fn validate_lan_ports(content: &str, members: &[String]) -> Result<(), String> {
    let what = "网口 .network 配置";
    let entries = parse_strict_ini(content, what, &["Match", "Network"])?;
    let expected = members.join(" ");
    for (s, k, v, no) in &entries {
        let ok = match (*s, *k) {
            ("Match", "Name") => *v == expected,
            ("Network", "Bridge") => *v == LAN_BRIDGE,
            ("Network", "LinkLocalAddressing") => *v == "no",
            _ => return Err(format!("{what}第 {no} 行：[{s}] 里不允许的键 \"{k}\"")),
        };
        if !ok {
            return Err(format!("{what}第 {no} 行：{k} 的取值不合法或与网口列表不一致"));
        }
    }
    if count_key(&entries, "Match", "Name") != 1 || count_key(&entries, "Network", "Bridge") != 1 {
        return Err(format!("{what}必须恰好各有一个 Name=、Bridge="));
    }
    Ok(())
}

/// dnsmasq 配置严格白名单。dnsmasq 有能以 root 执行任意程序的选项（`dhcp-script`），
/// 也有能把别的文件拉进来的选项（`conf-file`、`conf-dir`、`addn-hosts`），
/// 所以这里逐行只放行 Ferrite 渲染出来的那几种写法，取值也逐个按格式核对。
/// 只服务 br-lan；不允许出现 `port`——DNS 端口只由 DNS 模块的 dnsmasq-dns.conf 决定（dnsmasq 不允许关键字重复）。
pub fn validate_dnsmasq(content: &str) -> Result<(), String> {
    let what = "dnsmasq 配置";
    if content.chars().any(|c| c.is_control() && c != '\n') {
        return Err(format!("{what}里有非法控制字符"));
    }
    let (mut iface, mut ranges) = (0, 0);
    for (no, line) in content.lines().enumerate() {
        let no = no + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // dnsmasq 在行内也认 # 注释、认引号和反斜杠：这些字符一律不许出现在配置行里，
        // 也不许有任何空白，避免“我们看到的”和“dnsmasq 理解的”不一致
        if line.chars().any(|c| c.is_whitespace() || matches!(c, '#' | '"' | '\'' | '\\')) {
            return Err(format!("{what}第 {no} 行：含有不允许的字符"));
        }
        let (key, value) = match line.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (line, None),
        };
        let ok = match (key, value) {
            ("interface", Some(v)) => {
                iface += 1;
                v == LAN_BRIDGE
            }
            ("bind-interfaces" | "bind-dynamic" | "dhcp-authoritative", None) => true,
            ("dhcp-range", Some(v)) => {
                ranges += 1;
                valid_dhcp_range(v)
            }
            ("dhcp-option", Some(v)) => valid_dhcp_option(v),
            ("dhcp-host", Some(v)) => valid_dhcp_host(v),
            _ => return Err(format!("{what}第 {no} 行：不允许的选项 \"{key}\"")),
        };
        if !ok {
            return Err(format!("{what}第 {no} 行：{key} 的取值不合法"));
        }
    }
    if iface != 1 {
        return Err(format!("{what}必须恰好有一行 interface={LAN_BRIDGE}"));
    }
    if ranges != 1 {
        return Err(format!("{what}必须恰好有一行 dhcp-range"));
    }
    Ok(())
}

fn ipv4(s: &str) -> Option<Ipv4Addr> {
    // Rust 的解析器本身就拒绝前导零、空白等非常规写法
    s.parse().ok()
}

fn is_netmask(s: &str) -> bool {
    ipv4(s).is_some_and(|m| {
        let bits = u32::from(m);
        bits.leading_ones() + bits.trailing_zeros() == 32 && bits != 0
    })
}

/// `起始IP,结束IP,掩码,租期m`，租期 2~10080 分钟
fn valid_dhcp_range(v: &str) -> bool {
    let parts: Vec<&str> = v.split(',').collect();
    let [start, end, mask, lease] = parts.as_slice() else {
        return false;
    };
    let lease_ok = lease
        .strip_suffix('m')
        .filter(|n| !n.is_empty() && n.len() <= 5 && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse::<u32>().ok())
        .is_some_and(|n| (2..=10080).contains(&n));
    matches!((ipv4(start), ipv4(end)), (Some(a), Some(b)) if a <= b) && is_netmask(mask) && lease_ok
}

/// `option:router,IP` 或 `option:dns-server,IP[,IP…]`（最多 4 个）
fn valid_dhcp_option(v: &str) -> bool {
    let mut parts = v.split(',');
    match parts.next() {
        Some("option:router") => parts.next().and_then(ipv4).is_some() && parts.next().is_none(),
        Some("option:dns-server") => {
            let rest: Vec<&str> = parts.collect();
            // 0.0.0.0 = “路由器自己”（dnsmasq 换成本机在该网卡上的地址），只能单独出现
            rest == ["0.0.0.0"]
                || ((1..=4).contains(&rest.len())
                    && rest.iter().all(|s| ipv4(s).is_some_and(|ip| !ip.is_unspecified())))
        }
        _ => false,
    }
}

/// `MAC,IP` 或 `MAC,IP,主机名`；MAC 必须是小写冒号格式，主机名只允许字母数字和连字符
fn valid_dhcp_host(v: &str) -> bool {
    let parts: Vec<&str> = v.split(',').collect();
    let (mac, ip, host) = match parts.as_slice() {
        [m, i] => (*m, *i, None),
        [m, i, h] => (*m, *i, Some(*h)),
        _ => return false,
    };
    valid_mac(mac) && ipv4(ip).is_some() && host.is_none_or(valid_hostname)
}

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

/// 把输出里出现的秘密替换成 ******。
pub fn redact(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for s in secrets.iter().filter(|s| !s.is_empty()) {
        out = out.replace(s.as_str(), "******");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_PEER: &str = "# 注释\nplugin pppoe.so\nnic-eth0\nifname pppoe-wan\nuser \"u@isp\"\npassword \"p\\\"q\\\\r\"\nnoauth\nhide-password\ndefaultroute\nreplacedefaultroute\nnoipdefault\npersist\nmaxfail 0\nholdoff 5\nmtu 1492\nmru 1492\npppoe-service \"INTERNET\"\n";

    #[test]
    fn accepts_the_peer_file_core_renders() {
        assert_eq!(validate_peer(GOOD_PEER, "eth0").unwrap().as_deref(), Some("p\"q\\r"));
    }

    #[test]
    fn rejects_options_that_run_commands() {
        for evil in [
            "pty \"/bin/sh -c id\"",
            "connect \"/tmp/x\"",
            "init \"/tmp/x\"",
            "disconnect \"/tmp/x\"",
            "plugin /tmp/evil.so",
            "file /etc/shadow",
            "call other",
            "ip-up-script /tmp/x",
        ] {
            let content = format!("{GOOD_PEER}{evil}\n");
            assert!(validate_peer(&content, "eth0").is_err(), "应拒绝: {evil}");
        }
    }

    #[test]
    fn rejects_smuggling_a_second_option_through_quotes_or_whitespace() {
        // 想在 user 的值后面偷偷接一个 pty 选项
        let smuggle = GOOD_PEER.replace("user \"u@isp\"", "user \"u\" pty \"/bin/sh\"");
        assert!(validate_peer(&smuggle, "eth0").is_err());
        // 不认识的转义
        let bad_escape = GOOD_PEER.replace("user \"u@isp\"", "user \"u\\n\"");
        assert!(validate_peer(&bad_escape, "eth0").is_err());
        // tab 分隔
        let tab = GOOD_PEER.replace("mtu 1492", "mtu\t1492");
        assert!(validate_peer(&tab, "eth0").is_err());
        // 选项后多余内容
        assert!(validate_peer(&GOOD_PEER.replace("noauth", "noauth pty"), "eth0").is_err());
    }

    #[test]
    fn rejects_wrong_nic_or_missing_plugin() {
        assert!(validate_peer(GOOD_PEER, "eth1").is_err(), "nic 与目标网卡不一致");
        assert!(validate_peer(&GOOD_PEER.replace("plugin pppoe.so\n", ""), "eth0").is_err());
        assert!(validate_peer(&GOOD_PEER.replace("ifname pppoe-wan", "ifname eth0"), "eth0").is_err());
        assert!(validate_peer(&GOOD_PEER.replace("ifname pppoe-wan\n", ""), "eth0").is_err());
    }

    #[test]
    fn network_name_must_match_exactly() {
        assert!(validate_network("[Match]\nName=eth0\n", "eth0").is_ok());
        assert!(validate_network("[Match]\nName=*\n", "eth0").is_err());
        assert!(validate_network("[Match]\nName=eth0 eth1\n", "eth0").is_err());
        assert!(validate_network("[Network]\nDHCP=yes\n", "eth0").is_err());
    }

    #[test]
    fn plan_requires_peer_iff_pppoe() {
        let net = FileWrite { file: ManagedFile::WanNetwork, content: "[Match]\nName=eth0\n".into() };
        let peer = FileWrite { file: ManagedFile::WanPppPeer, content: GOOD_PEER.into() };
        let dhcp = ReloadAction::Wan { iface: "eth0".into(), pppoe: false };
        let ppp = ReloadAction::Wan { iface: "eth0".into(), pppoe: true };
        assert!(build_plan(std::slice::from_ref(&net), &dhcp).is_ok());
        assert!(build_plan(&[net.clone(), peer.clone()], &dhcp).is_err());
        assert!(build_plan(std::slice::from_ref(&net), &ppp).is_err());
        let plan = build_plan(&[net.clone(), peer], &ppp).unwrap();
        assert_eq!(plan.secrets, vec!["p\"q\\r".to_string()]);
        assert!(build_plan(&[net.clone(), net], &dhcp).is_err(), "重复的受控文件");
    }

    // ───────────── LAN ─────────────

    const NETDEV: &str = "# 注释\n\n[NetDev]\nName=br-lan\nKind=bridge\n";
    const BRIDGE: &str =
        "[Match]\nName=br-lan\n\n[Network]\nAddress=192.168.50.1/24\nConfigureWithoutCarrier=yes\nIPv6AcceptRA=no\n";
    const PORTS: &str = "[Match]\nName=lan0 lan1\n\n[Network]\nBridge=br-lan\nLinkLocalAddressing=no\n";
    const DNSMASQ: &str = "# 注释\ninterface=br-lan\nbind-interfaces\ndhcp-authoritative\n\
        dhcp-range=192.168.50.100,192.168.50.199,255.255.255.0,720m\ndhcp-option=option:router,192.168.50.1\n\
        dhcp-option=option:dns-server,223.5.5.5,119.29.29.29\ndhcp-host=02:00:00:00:50:10,192.168.50.10,nas\n\
        dhcp-host=02:00:00:00:50:11,192.168.50.11\n";

    fn lan_writes(dnsmasq: Option<&str>) -> Vec<FileWrite> {
        let mut w = vec![
            FileWrite { file: ManagedFile::LanNetdev, content: NETDEV.into() },
            FileWrite { file: ManagedFile::LanBridgeNetwork, content: BRIDGE.into() },
            FileWrite { file: ManagedFile::LanPortsNetwork, content: PORTS.into() },
        ];
        if let Some(d) = dnsmasq {
            w.push(FileWrite { file: ManagedFile::LanDnsmasq, content: d.into() });
        }
        w
    }

    fn lan_action(dhcp: bool, final_bridge: Option<&str>) -> ReloadAction {
        ReloadAction::Lan {
            members: vec!["lan0".into(), "lan1".into()],
            dhcp,
            final_bridge: final_bridge.map(Into::into),
        }
    }

    #[test]
    fn accepts_the_lan_files_core_renders() {
        let plan = build_lan_plan(&lan_writes(Some(DNSMASQ)), &lan_action(true, None)).unwrap();
        assert_eq!(plan.members, vec!["lan0", "lan1"]);
        assert!(build_lan_plan(&lan_writes(None), &lan_action(false, None)).is_ok());
    }

    /// dnsmasq 里能执行程序、能引入别的文件、能改租约文件位置的选项，一律拒绝。
    #[test]
    fn dnsmasq_rejects_options_that_run_commands_or_include_files() {
        for evil in [
            "dhcp-script=/tmp/x.sh",
            "dhcp-luascript=/tmp/x.lua",
            "conf-file=/tmp/evil.conf",
            "conf-dir=/tmp",
            "addn-hosts=/etc/shadow",
            "dhcp-leasefile=/etc/passwd",
            "dhcp-hostsfile=/tmp/h",
            "user=root",
            "port=53",
            "interface=enp0s1",
            "except-interface=br-lan",
            "dhcp-option=option:router,192.168.50.1 # 行内注释",
            " dhcp-script=/tmp/x.sh",
            "dhcp-host=02:00:00:00:50:12,192.168.50.12,set:evil",
            "dhcp-host=02:00:00:00:50:12,192.168.50.12,nas,infinite",
            "dhcp-option=option:dns-server,8.8.8.8,\"1.1.1.1\"",
            "dhcp-range=192.168.50.100,192.168.50.199,255.255.255.0,999999m",
        ] {
            let conf = format!("{DNSMASQ}{evil}\n");
            assert!(validate_dnsmasq(&conf).is_err(), "应拒绝: {evil}");
            assert!(build_lan_plan(&lan_writes(Some(&conf)), &lan_action(true, None)).is_err(), "应拒绝: {evil}");
        }
    }

    #[test]
    fn dnsmasq_requires_dhcp_only_mode_on_br_lan() {
        assert!(validate_dnsmasq(&format!("{DNSMASQ}port=0\n")).is_err(), "port 只能由 DNS 模块的文件决定");
        assert!(validate_dnsmasq(&format!("{DNSMASQ}port=53\n")).is_err());
        assert!(validate_dnsmasq(&DNSMASQ.replace("223.5.5.5,119.29.29.29", "0.0.0.0")).is_ok(), "路由器自己");
        assert!(validate_dnsmasq(&DNSMASQ.replace("223.5.5.5,119.29.29.29", "0.0.0.0,1.1.1.1")).is_err());
        assert!(validate_dnsmasq(&DNSMASQ.replace("interface=br-lan\n", "")).is_err(), "缺 interface 会服务所有网卡");
        let two_ranges = format!("{DNSMASQ}dhcp-range=10.0.0.1,10.0.0.9,255.255.255.0,60m\n");
        assert!(validate_dnsmasq(&two_ranges).is_err());
        assert!(validate_dnsmasq(&DNSMASQ.replace("255.255.255.0", "255.0.255.0")).is_err(), "不连续的掩码");
        assert!(validate_dnsmasq(&DNSMASQ.replace("02:00:00:00:50:10", "02:00:00:00:50:1G")).is_err(), "MAC 格式");
        assert!(validate_dnsmasq(&DNSMASQ.replace(",nas", ",-nas")).is_err(), "主机名格式");
    }

    #[test]
    fn lan_networkd_files_cannot_widen_the_match_or_add_keys() {
        let bad_ports = [
            "[Match]\nName=*\n[Network]\nBridge=br-lan\n",
            "[Match]\nName=lan0 lan1 enp0s1\n[Network]\nBridge=br-lan\n",
            "[Match]\nName=lan0 lan1\nName = *\n[Network]\nBridge=br-lan\n",
            "[Match]\nName=lan0 lan1\n[Network]\nBridge=br-lan\nIPForward=yes\n",
            "[Match]\nName=lan0 lan1\n[Network]\nBridge=br-lan\n[Match]\nName=*\n",
            "[Match]\nName=lan0 \\\nlan1\n[Network]\nBridge=br-lan\n",
            "[Match]\n Name=*\nName=lan0 lan1\n[Network]\nBridge=br-lan\n",
            "[Match]\nName=lan0 lan1\n[Network]\nBridge=wan0\n",
        ];
        for p in bad_ports {
            assert!(validate_lan_ports(p, &["lan0".into(), "lan1".into()]).is_err(), "应拒绝: {p:?}");
        }
        assert!(validate_lan_bridge(&BRIDGE.replace("Name=br-lan", "Name=enp0s1")).is_err());
        assert!(validate_lan_bridge(&format!("{BRIDGE}Gateway=192.168.50.254\n")).is_err(), "LAN 不该有网关");
        assert!(
            validate_lan_bridge(&format!("{BRIDGE}Address=10.0.0.1/8\nAddress=10.0.0.2/8\n")).is_err(),
            "最多 2 个地址"
        );
        assert!(validate_lan_netdev("[NetDev]\nName=br-lan\nKind=bond\n").is_err());
        assert!(validate_lan_netdev("[NetDev]\nName=eth0\nKind=bridge\n").is_err());
    }

    #[test]
    fn lan_members_and_file_set_are_checked() {
        let bad_members: [&[&str]; 5] = [&[], &["lo"], &["br-lan"], &["lan0", "lan0"], &["lan0; reboot"]];
        for m in bad_members {
            let a = ReloadAction::Lan {
                members: m.iter().map(|s| s.to_string()).collect(),
                dhcp: false,
                final_bridge: None,
            };
            assert!(build_lan_plan(&lan_writes(None), &a).is_err(), "应拒绝网口 {m:?}");
        }
        // 开 DHCP 却不给配置 / 关 DHCP 却给了配置
        assert!(build_lan_plan(&lan_writes(None), &lan_action(true, None)).is_err());
        assert!(build_lan_plan(&lan_writes(Some(DNSMASQ)), &lan_action(false, None)).is_err());
        // LAN 动作里夹带 WAN 文件
        let mut w = lan_writes(None);
        w.push(FileWrite { file: ManagedFile::WanNetwork, content: "[Match]\nName=eth0\n".into() });
        assert!(build_lan_plan(&w, &lan_action(false, None)).is_err());
        // WAN 动作里夹带 LAN 文件
        let w = vec![
            FileWrite { file: ManagedFile::WanNetwork, content: "[Match]\nName=eth0\n".into() },
            FileWrite { file: ManagedFile::LanNetdev, content: NETDEV.into() },
        ];
        assert!(build_plan(&w, &ReloadAction::Wan { iface: "eth0".into(), pppoe: false }).is_err());
    }

    /// 确认后才换上的配置不经过健康检查，只允许比应用时少几个地址行。
    #[test]
    fn final_bridge_may_only_drop_address_lines() {
        let transitional =
            BRIDGE.replace("Address=192.168.50.1/24\n", "Address=192.168.60.1/24\nAddress=192.168.50.1/24\n");
        let mut writes = lan_writes(None);
        writes[1].content = transitional.clone();
        let fin_ok = BRIDGE.replace("192.168.50.1", "192.168.60.1");
        assert!(build_lan_plan(&writes, &lan_action(false, Some(&fin_ok))).is_ok());
        for bad in [
            BRIDGE.replace("192.168.50.1", "10.9.9.1"),  // 换成了一个没检查过的地址
            format!("{fin_ok}LinkLocalAddressing=no\n"), // 夹带了别的改动
            transitional.clone(),                        // 什么都没去掉
        ] {
            assert!(build_lan_plan(&writes, &lan_action(false, Some(&bad))).is_err(), "应拒绝: {bad:?}");
        }
    }

    #[test]
    fn redact_hides_secrets() {
        assert_eq!(redact("password is hunter2!", &["hunter2".into()]), "password is ******!");
    }
}
