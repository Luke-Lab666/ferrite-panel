//! DNS 配置：意图模型、输入校验（含与 LAN / WAN 的交叉检查）、转换成发给 agent 的结构化规格、diff。
//!
//! 形态（三个决定都已定）：
//! - 和 DHCP 共用同一个 dnsmasq 进程，DNS 只管自己的 `dnsmasq-dns.conf`；
//! - LAN 的“发给设备的 DNS”可以选“路由器自己”，此时 DNS 必须已生效、且不能被关掉；
//! - panel 只发结构化的 [`DnsSpec`]，配置文本由 agent 用固定模板渲染（同一份代码在 proto 里），
//!   这里的 [`render`] 只是为了预览 diff。

use std::net::IpAddr;

use ferrite_proto::dns::{self as pdns, DnsSpec, DnsUpstream, HostRecord, MAX_RECORDS, MAX_UPSTREAM};
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use similar::TextDiff;

use crate::wan::{Issue, error, has_errors, warning};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamMode {
    /// 跟随 WAN 下发（PPPoE / DHCP 拿到的，或静态 WAN 里填的）
    #[default]
    Wan,
    /// 手动指定
    Manual,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsConfig {
    #[serde(default)]
    pub enabled: bool,
    /// 本地域，例如 lan：设备名.lan 解析到设备的地址
    #[serde(default = "default_domain")]
    pub domain: String,
    /// 路由器自己的名字：名字.本地域 指向路由器的 LAN 地址
    #[serde(default = "default_router_name")]
    pub router_name: String,
    #[serde(default)]
    pub upstream_mode: UpstreamMode,
    /// 跟随 WAN 时，WAN 没给 DNS 就用这些
    #[serde(default = "default_fallback")]
    pub fallback: Vec<String>,
    /// 手动模式的上游
    #[serde(default)]
    pub servers: Vec<String>,
    #[serde(default)]
    pub records: Vec<DnsRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsRecord {
    /// 单段名字（自动补上本地域）或完整域名
    pub name: String,
    pub ip: String,
}

fn default_domain() -> String {
    "lan".into()
}
fn default_router_name() -> String {
    "ferrite".into()
}
fn default_fallback() -> Vec<String> {
    vec!["223.5.5.5".into()]
}

impl Default for DnsConfig {
    fn default() -> Self {
        DnsConfig {
            enabled: false,
            domain: default_domain(),
            router_name: default_router_name(),
            upstream_mode: UpstreamMode::Wan,
            fallback: default_fallback(),
            servers: Vec::new(),
            records: Vec::new(),
        }
    }
}

impl DnsConfig {
    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }

    pub fn from_toml(s: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(s)
    }

    /// 去掉首尾空白、域名统一小写、去掉空行。
    pub fn normalized(mut self) -> Self {
        let clean = |s: &mut String| *s = s.trim().trim_end_matches('.').to_ascii_lowercase();
        clean(&mut self.domain);
        clean(&mut self.router_name);
        for list in [&mut self.fallback, &mut self.servers] {
            for s in list.iter_mut() {
                *s = s.trim().to_string();
            }
            list.retain(|s| !s.is_empty());
        }
        for r in &mut self.records {
            clean(&mut r.name);
            r.ip = r.ip.trim().to_string();
        }
        self.records.retain(|r| !(r.name.is_empty() && r.ip.is_empty()));
        self
    }

    /// 记录的完整域名：单段名字补上本地域。
    pub fn full_name(&self, name: &str) -> String {
        if name.contains('.') { name.to_string() } else { format!("{name}.{}", self.domain) }
    }
}

// ───────────── 校验 ─────────────

/// 校验需要的外部信息（来自已生效 / 已保存的 LAN、WAN 配置）。
#[derive(Debug, Default, Clone)]
pub struct DnsContext {
    /// LAN 网段（含路由器地址）；None 表示还没配置 LAN
    pub lan_net: Option<Ipv4Net>,
    /// LAN 的 DHCP 是否启用（DNS 和 DHCP 是同一个 dnsmasq 进程）
    pub lan_dhcp: bool,
    /// LAN 发给设备的 DNS 是否为“路由器自己”
    pub lan_uses_router_dns: bool,
    /// WAN 是 PPPoE 且关掉了“使用运营商 DNS”
    pub pppoe_without_peer_dns: bool,
}

pub fn validate(cfg: &DnsConfig, ctx: &DnsContext) -> Vec<Issue> {
    let mut issues = Vec::new();
    if !pdns::valid_domain(&cfg.domain) {
        issues.push(error(format!(
            "本地域 \"{}\" 不合法：只能用小写字母、数字、连字符，多段用点隔开（常用 lan 或 home.arpa）",
            cfg.domain
        )));
    } else if cfg.domain == "local" || cfg.domain.ends_with(".local") {
        issues.push(warning(".local 是 mDNS（苹果的 Bonjour 等）专用的，和它混用会出怪问题，建议改成 lan 或 home.arpa"));
    }
    if !pdns::valid_label(&cfg.router_name) {
        issues.push(error(format!("路由器名称 \"{}\" 不合法：只能用小写字母、数字、连字符，不能带点", cfg.router_name)));
    }
    validate_upstream(cfg, ctx, &mut issues);
    validate_records(cfg, ctx, &mut issues);

    if cfg.enabled && !ctx.lan_dhcp {
        issues.push(error("DNS 和 LAN 的 DHCP 是同一个服务，请先在 LAN 页面启用 DHCP 并应用"));
    }
    if !cfg.enabled && ctx.lan_uses_router_dns {
        issues.push(error("LAN 正在把“路由器自己”作为设备的 DNS，关掉 DNS 后设备将无法上网。请先到 LAN 页面改掉"));
    }
    // 最后用 agent 同一份规则兜底
    if !has_errors(&issues)
        && let Err(e) = pdns::check_spec(&to_spec(cfg))
    {
        issues.push(error(e));
    }
    issues
}

fn parse_ips(label: &str, list: &[String], issues: &mut Vec<Issue>) -> Vec<IpAddr> {
    if list.len() > MAX_UPSTREAM {
        issues.push(error(format!("{label}最多 {MAX_UPSTREAM} 个")));
    }
    let mut out = Vec::new();
    for s in list {
        match s.parse::<IpAddr>() {
            Ok(ip) if !pdns::usable_ip(&ip) => issues.push(error(format!("{label} {ip} 不能用（回环、组播、链路本地等）"))),
            Ok(ip) if out.contains(&ip) => issues.push(error(format!("{label} {ip} 重复了"))),
            Ok(ip) => out.push(ip),
            Err(_) => issues.push(error(format!("{label} \"{s}\" 不是合法的 IP 地址（不能带端口或域名）"))),
        }
    }
    out
}

fn validate_upstream(cfg: &DnsConfig, ctx: &DnsContext, issues: &mut Vec<Issue>) {
    let router = ctx.lan_net.map(|n| n.addr());
    match cfg.upstream_mode {
        UpstreamMode::Manual => {
            let ips = parse_ips("上游 DNS", &cfg.servers, issues);
            if cfg.servers.is_empty() {
                issues.push(error("手动模式至少要填一个上游 DNS"));
            }
            if let Some(r) = router
                && ips.contains(&IpAddr::V4(r))
            {
                issues.push(error(format!("{r} 是路由器自己，把自己当上游会形成查询死循环")));
            }
        }
        UpstreamMode::Wan => {
            parse_ips("备用 DNS", &cfg.fallback, issues);
            if cfg.enabled && ctx.pppoe_without_peer_dns {
                issues.push(warning("WAN 的 PPPoE 没有打开“使用运营商 DNS”，拿不到运营商的 DNS，将一直使用备用 DNS"));
            }
            if cfg.enabled && cfg.fallback.is_empty() {
                issues.push(warning("没有备用 DNS：WAN 断线或没下发 DNS 时，外部域名都解析不了（本地域名不受影响）"));
            }
        }
    }
}

fn validate_records(cfg: &DnsConfig, ctx: &DnsContext, issues: &mut Vec<Issue>) {
    if cfg.records.len() > MAX_RECORDS {
        issues.push(error(format!("自定义记录最多 {MAX_RECORDS} 条")));
    }
    for (i, r) in cfg.records.iter().enumerate() {
        let label = format!("第 {} 条记录", i + 1);
        let full = cfg.full_name(&r.name);
        if !pdns::valid_domain(&full) {
            issues.push(error(format!("{label}：名字 \"{}\" 不合法（小写字母、数字、连字符，多段用点隔开）", r.name)));
        }
        match r.ip.parse::<IpAddr>() {
            Ok(ip) if !pdns::usable_ip(&ip) => issues.push(error(format!("{label}：地址 {ip} 不能用"))),
            Ok(IpAddr::V4(a)) => {
                if let Some(net) = ctx.lan_net
                    && !net.trunc().contains(&a)
                {
                    issues.push(warning(format!("{label}：{a} 不在 LAN 网段 {} 内，请确认这是你想要的", net.trunc())));
                }
            }
            Ok(IpAddr::V6(_)) => {}
            Err(_) => issues.push(error(format!("{label}：\"{}\" 不是合法的 IP 地址", r.ip))),
        }
        if full == format!("{}.{}", cfg.router_name, cfg.domain) {
            issues.push(error(format!("{label}：{full} 是路由器自己的名字，会自动指向路由器，不用再加")));
        }
    }
}

// ───────────── 转换 / 渲染 / diff ─────────────

/// 别的模块带给 DNS 的内容
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extra {
    /// 路由器的 ULA 地址（IPv6 已应用时由 IPv6 模块提供），用来生成 `ferrite.lan` 的 AAAA
    pub router_v6: Option<std::net::Ipv6Addr>,
    /// 面板的 HTTPS 域名（HTTPS 设置里开了时），局域网里也解析到路由器
    pub panel_host: Option<String>,
}

/// 转成发给 agent 的规格（单段名字补上本地域）。地址解析不了的跳过——调用前应先校验通过。
pub fn to_spec(cfg: &DnsConfig) -> DnsSpec {
    to_spec_with(cfg, &Extra::default())
}

/// 同 [`to_spec`]，另外带上别的模块提供的内容（路由器 ULA、面板域名）
pub fn to_spec_with(cfg: &DnsConfig, extra: &Extra) -> DnsSpec {
    let ips = |l: &[String]| l.iter().filter_map(|s| s.parse().ok()).collect::<Vec<IpAddr>>();
    let upstream = match cfg.upstream_mode {
        UpstreamMode::Wan => DnsUpstream::Wan { fallback: ips(&cfg.fallback) },
        UpstreamMode::Manual => DnsUpstream::Manual { servers: ips(&cfg.servers) },
    };
    let records = cfg
        .records
        .iter()
        .filter_map(|r| Some(HostRecord { name: cfg.full_name(&r.name), ip: r.ip.parse().ok()? }))
        .collect();
    DnsSpec {
        enabled: cfg.enabled,
        domain: cfg.domain.clone(),
        router_name: cfg.router_name.clone(),
        upstream,
        records,
        router_v6: extra.router_v6,
        panel_host: extra.panel_host.clone(),
    }
}

/// 预览用：(dnsmasq-dns.conf, 备用上游文件)，和 agent 渲染的是同一份文本。
pub fn render(cfg: &DnsConfig) -> (String, Option<String>) {
    render_with(cfg, &Extra::default())
}

pub fn render_with(cfg: &DnsConfig, extra: &Extra) -> (String, Option<String>) {
    let spec = to_spec_with(cfg, extra);
    (pdns::render(&spec), pdns::render_fallback(&spec))
}

pub fn diff(old: (Option<&str>, Option<&str>), new: (&str, Option<&str>)) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for (name, a, b) in [("dns", old.0.unwrap_or(""), new.0), ("dns_fallback", old.1.unwrap_or(""), new.1.unwrap_or(""))]
    {
        if a != b {
            out.push((name, TextDiff::from_lines(a, b).unified_diff().header(name, name).to_string()));
        }
    }
    out
}

/// LAN 的 dnsmasq 配置里“发给设备的 DNS = 路由器自己”的那一行。
pub const ROUTER_DNS_LINE: &str = "dhcp-option=option:dns-server,0.0.0.0";

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> DnsContext {
        DnsContext { lan_net: Some("192.168.50.1/24".parse().unwrap()), lan_dhcp: true, ..Default::default() }
    }

    fn cfg() -> DnsConfig {
        DnsConfig {
            enabled: true,
            records: vec![
                DnsRecord { name: " NAS ".into(), ip: "192.168.50.20".into() },
                DnsRecord { name: "printer.office.lan".into(), ip: "192.168.50.30".into() },
            ],
            ..Default::default()
        }
        .normalized()
    }

    fn msgs(c: &DnsConfig, x: &DnsContext) -> String {
        validate(c, x).iter().map(|i| i.message.clone()).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn good_config_passes_and_appends_the_local_domain() {
        assert!(!has_errors(&validate(&cfg(), &ctx())), "{}", msgs(&cfg(), &ctx()));
        let spec = to_spec(&cfg());
        let names: Vec<&str> = spec.records.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["nas.lan", "printer.office.lan"]);
        let (conf, fallback) = render(&cfg());
        assert!(conf.contains("host-record=nas.lan,192.168.50.20\n") && conf.contains("resolv-file="));
        assert_eq!(fallback.as_deref(), Some("nameserver 223.5.5.5\n"));
        let off = DnsConfig { enabled: false, ..cfg() };
        assert!(render(&off).0.ends_with("port=0\n") && render(&off).1.is_none());
    }

    #[test]
    fn rejects_bad_input() {
        let cases: Vec<(DnsConfig, &str)> = vec![
            (DnsConfig { domain: "la n".into(), ..cfg() }, "本地域"),
            (DnsConfig { router_name: "a.b".into(), ..cfg() }, "路由器名称"),
            (DnsConfig { upstream_mode: UpstreamMode::Manual, ..cfg() }, "至少要填一个"),
            (DnsConfig { upstream_mode: UpstreamMode::Manual, servers: vec!["192.168.50.1".into()], ..cfg() }, "死循环"),
            (DnsConfig { upstream_mode: UpstreamMode::Manual, servers: vec!["1.1.1.1#53".into()], ..cfg() }, "不能带端口"),
            (DnsConfig { fallback: vec!["127.0.0.1".into()], ..cfg() }, "不能用"),
            (DnsConfig { fallback: vec!["1.1.1.1".into(), "1.1.1.1".into()], ..cfg() }, "重复"),
        ];
        for (c, want) in cases {
            let m = msgs(&c, &ctx());
            assert!(has_errors(&validate(&c, &ctx())) && m.contains(want), "应包含 {want}：{m}");
        }
        for (name, ip, want) in [
            ("nas\nserver=/x/1.1.1.1", "192.168.50.20", "不合法"),
            ("nas", "192.168.50.20,10.0.0.1", "不是合法的 IP"),
            ("ferrite", "192.168.50.2", "路由器自己的名字"),
            ("nas", "0.0.0.0", "不能用"),
        ] {
            let mut c = cfg();
            c.records[0] = DnsRecord { name: name.into(), ip: ip.into() };
            assert!(msgs(&c, &ctx()).contains(want), "{name}: {}", msgs(&c, &ctx()));
        }
        let mut c = cfg();
        c.records.push(DnsRecord { name: "nas".into(), ip: "192.168.50.21".into() });
        assert!(has_errors(&validate(&c, &ctx())), "同名同类型重复要拦下");
    }

    #[test]
    fn cross_checks_with_lan_and_wan() {
        let no_dhcp = DnsContext { lan_dhcp: false, ..ctx() };
        assert!(msgs(&cfg(), &no_dhcp).contains("先在 LAN 页面启用 DHCP"));
        let off = DnsConfig { enabled: false, ..cfg() };
        assert!(!has_errors(&validate(&off, &no_dhcp)), "关着的 DNS 不依赖 DHCP");
        let router = DnsContext { lan_uses_router_dns: true, ..ctx() };
        assert!(msgs(&off, &router).contains("路由器自己"));
        let ppp = DnsContext { pppoe_without_peer_dns: true, ..ctx() };
        let issues = validate(&cfg(), &ppp);
        assert!(!has_errors(&issues) && msgs(&cfg(), &ppp).contains("使用运营商 DNS"));
        let mut c = cfg();
        c.records[0].ip = "10.9.9.9".into();
        let issues = validate(&c, &ctx());
        assert!(!has_errors(&issues) && msgs(&c, &ctx()).contains("不在 LAN 网段"), "网段外的记录只提醒");
        assert!(msgs(&DnsConfig { domain: "local".into(), ..cfg() }, &ctx()).contains("mDNS"));
    }

    #[test]
    fn toml_round_trip_and_defaults() {
        let c = cfg();
        assert_eq!(DnsConfig::from_toml(&c.to_toml().unwrap()).unwrap(), c);
        let d = DnsConfig::from_toml("").unwrap();
        assert_eq!(d, DnsConfig::default());
        assert!(!d.enabled && d.domain == "lan" && d.fallback == ["223.5.5.5"]);
    }
}
