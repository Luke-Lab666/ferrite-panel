//! DNS 转发的结构化规格、固定模板渲染、渲染结果自检。panel（预览）和 agent（真正写入）共用这一份代码。
//!
//! 防注入和防火墙同一个思路：panel 只发结构化数据（域名、IP），dnsmasq 配置文本由 agent 用固定模板生成；
//! 生成后逐行自检，只允许白名单里的指令，再交给真实的 `dnsmasq --test`。
//!
//! 和 DHCP 共用同一个 dnsmasq 进程：LAN 管 `dnsmasq-lan.conf`，DNS 管 `dnsmasq-dns.conf`，服务两个都加载。
//! dnsmasq 不允许同一关键字出现两次，所以唯一的 `port` 行只在 DNS 文件里（关闭时 `port=0`）；
//! LAN 第一次启用 DHCP 时会补一个“DNS 关闭”的默认文件，缺了它 `dnsmasq --test` 就过不了，DNS 不会意外打开。

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Listener {
    AdguardHome,
    Dnsmasq,
    Other,
}

pub const MAX_RECORDS: usize = 256;
pub const MAX_UPSTREAM: usize = 4;
/// 跟随 WAN 时 dnsmasq 读取的上游列表（由 agent 的同步任务维护，dnsmasq 自己会发现文件变化）
/// 直接放在 /run 下而不是 /run/ferrite/ 里：/run 开机就在，/run/ferrite 要等 agent 起来才建。
/// dnsmasq 发现 resolv-file 所在目录不存在会拒绝启动（文件不存在则没关系，等它出现再读），
/// 放进 /run/ferrite 会让开机时 DHCP 和本地解析都要等 agent——虚拟机重启实测（D8）踩到过。
pub const UPSTREAM_FILE: &str = "/run/ferrite-dns-upstream.conf";
const CACHE_SIZE: u32 = 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum DnsUpstream {
    /// 跟随 WAN 下发；WAN 没给时用备用列表（可为空）
    Wan { fallback: Vec<IpAddr> },
    /// 手动指定，WAN 怎么变都不影响
    Manual { servers: Vec<IpAddr> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostRecord {
    /// 完整域名（panel 已经把单段名字补成 `名字.本地域`）
    pub name: String,
    pub ip: IpAddr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsSpec {
    /// 关闭时只渲染 `port=0`（DNS 关掉，DHCP 不受影响）
    pub enabled: bool,
    /// 本地域，例如 `lan`：这个域下的查询只在本机回答，绝不转发给上游
    pub domain: String,
    /// 路由器自己的名字，例如 `ferrite` → `ferrite.lan` 指向 br-lan 当前的地址
    pub router_name: String,
    pub upstream: DnsUpstream,
    pub records: Vec<HostRecord>,
    /// 路由器自己在 ULA 里的地址（IPv6 启用后才有）：`ferrite.lan` 的 AAAA 记录指向它。
    /// 用固定的 ULA 而不是运营商给的前缀，前缀变了这条记录也不用变。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router_v6: Option<std::net::Ipv6Addr>,
    /// 面板的 HTTPS 域名（和路由器自己的名字不同时才有，例如 Cloudflare 证书用的 `router.home.example.com`）：
    /// 局域网里同样指向路由器（A 跟着 br-lan，AAAA 指向 ULA），不用绕到公网
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub panel_host: Option<String>,
}

/// 小写字母、数字、连字符组成的一段，1~63 个字符，首尾不能是连字符。
pub fn valid_label(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// 点分的域名（不带结尾的点），每段合法，总长不超过 253。
pub fn valid_domain(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.split('.').all(valid_label)
}

/// 可以作为上游或解析结果的地址：不能是回环、未指定、组播、广播、链路本地（IPv6 链路本地需要指定网卡，不支持）。
pub fn usable_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || a.is_broadcast() || a.is_link_local())
        }
        IpAddr::V6(a) => {
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || (a.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

pub fn check_spec(spec: &DnsSpec) -> Result<(), String> {
    if !valid_domain(&spec.domain) {
        return Err(format!("本地域 \"{}\" 不合法（只允许小写字母、数字、连字符和点）", spec.domain));
    }
    if !valid_label(&spec.router_name) {
        return Err(format!("路由器名称 \"{}\" 不合法", spec.router_name));
    }
    let ips = match &spec.upstream {
        DnsUpstream::Wan { fallback } => fallback,
        DnsUpstream::Manual { servers } => {
            if servers.is_empty() {
                return Err("手动模式至少要填一个上游 DNS".into());
            }
            servers
        }
    };
    if ips.len() > MAX_UPSTREAM {
        return Err(format!("上游 DNS 最多 {MAX_UPSTREAM} 个"));
    }
    for (i, ip) in ips.iter().enumerate() {
        if !usable_ip(ip) {
            return Err(format!("上游 DNS {ip} 不可用"));
        }
        if ips[..i].contains(ip) {
            return Err(format!("上游 DNS {ip} 重复了"));
        }
    }
    if let Some(a) = &spec.router_v6
        && !(a.octets()[0] == 0xfd && usable_ip(&IpAddr::V6(*a)))
    {
        return Err(format!("路由器的 IPv6 地址 {a} 必须是 ULA（fd 开头）"));
    }
    if let Some(h) = &spec.panel_host
        && !(valid_domain(h) && h.contains('.'))
    {
        return Err(format!("面板域名 \"{h}\" 不合法"));
    }
    if spec.records.len() > MAX_RECORDS {
        return Err(format!("自定义记录最多 {MAX_RECORDS} 条"));
    }
    let router = format!("{}.{}", spec.router_name, spec.domain);
    for (i, r) in spec.records.iter().enumerate() {
        if !valid_domain(&r.name) {
            return Err(format!("记录名 \"{}\" 不合法", r.name));
        }
        if !usable_ip(&r.ip) {
            return Err(format!("记录 {} 的地址 {} 不可用", r.name, r.ip));
        }
        if r.name == router {
            return Err(format!("{router} 是路由器自己的名字，不能再自定义"));
        }
        let same_family = |o: &HostRecord| o.name == r.name && o.ip.is_ipv4() == r.ip.is_ipv4();
        if spec.records[..i].iter().any(same_family) {
            return Err(format!("记录 {} 重复了", r.name));
        }
    }
    Ok(())
}

/// 用固定模板渲染 dnsmasq-dns.conf。调用前应先 [`check_spec`]。
pub fn render(spec: &DnsSpec) -> String {
    let mut s = String::from("# 由 Ferrite 生成，请勿手工修改——手工修改会在下次应用时被覆盖\n");
    s.push_str("# DNS 部分；DHCP 部分在 dnsmasq-lan.conf（同一个 dnsmasq 进程，先加载 LAN、后加载本文件）\n");
    if !spec.enabled {
        s.push_str("port=0\n");
        return s;
    }
    s.push_str("port=53\n");
    for flag in ["domain-needed", "bogus-priv", "no-hosts", "stop-dns-rebind", "rebind-localhost-ok"] {
        s.push_str(flag);
        s.push('\n');
    }
    s.push_str(&format!("cache-size={CACHE_SIZE}\n"));
    s.push_str(&format!("domain={}\n", spec.domain));
    s.push_str(&format!("local=/{}/\n", spec.domain));
    s.push_str(&format!("interface-name={}.{},br-lan/4\n", spec.router_name, spec.domain));
    if let Some(a) = &spec.router_v6 {
        // 不能用 host-record：同名的 interface-name 会把它盖住，AAAA 查询只回空（dnsmasq 2.91 实测）。
        // address=/名字/地址 不受影响；它也会匹配子域名，这里只给 IPv6 地址，影响仅限 AAAA
        s.push_str(&format!("address=/{}.{}/{a}\n", spec.router_name, spec.domain));
    }
    if let Some(h) = spec.panel_host.as_ref().filter(|h| **h != format!("{}.{}", spec.router_name, spec.domain)) {
        s.push_str(&format!("interface-name={h},br-lan/4\n"));
        if let Some(a) = &spec.router_v6 {
            s.push_str(&format!("address=/{h}/{a}\n"));
        }
    }
    for r in &spec.records {
        s.push_str(&format!("host-record={},{}\n", r.name, r.ip));
    }
    match &spec.upstream {
        DnsUpstream::Wan { .. } => s.push_str(&format!("resolv-file={UPSTREAM_FILE}\n")),
        DnsUpstream::Manual { servers } => {
            s.push_str("no-resolv\n");
            for ip in servers {
                s.push_str(&format!("server={ip}\n"));
            }
        }
    }
    s
}

/// DNS 关闭时的文件内容（LAN 第一次启用 DHCP 时补上，保证 dnsmasq 总有唯一的一行 port）。
pub fn render_off() -> String {
    render(&DnsSpec {
        enabled: false,
        domain: "lan".into(),
        router_name: "ferrite".into(),
        upstream: DnsUpstream::Manual { servers: vec![] },
        records: vec![],
        router_v6: None,
        panel_host: None,
    })
}

/// 跟随 WAN 时的备用上游（agent 的同步任务在 WAN 没下发 DNS 时使用）。手动模式或没有备用时为 None。
pub fn render_fallback(spec: &DnsSpec) -> Option<String> {
    match &spec.upstream {
        DnsUpstream::Wan { fallback } if spec.enabled && !fallback.is_empty() => {
            Some(fallback.iter().map(|ip| format!("nameserver {ip}\n")).collect())
        }
        _ => None,
    }
}

/// 渲染结果自检：每一行都必须是白名单里的指令、参数格式正确。防的是模板本身写错。
pub fn self_check(text: &str) -> Result<(), String> {
    let mut port = None;
    let mut directives = 0;
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = || Err(format!("第 {} 行不在白名单里：{line}", n + 1));
        let (key, val) = line.split_once('=').unwrap_or((line, ""));
        let ok = match key {
            "port" => {
                port = Some(val.to_string());
                val == "0" || val == "53"
            }
            "domain-needed" | "bogus-priv" | "no-hosts" | "stop-dns-rebind" | "rebind-localhost-ok" | "no-resolv" => {
                !line.contains('=')
            }
            "cache-size" => val.parse::<u32>().is_ok_and(|v| v <= 10000),
            "domain" => valid_domain(val),
            "local" => val.strip_prefix('/').and_then(|v| v.strip_suffix('/')).is_some_and(valid_domain),
            "interface-name" => val.strip_suffix(",br-lan/4").is_some_and(valid_domain),
            // 只用于路由器自己名字的 AAAA：/名字/本地 ULA 地址（fd00::/8），别的形式一律不收
            "address" => val
                .strip_prefix('/')
                .and_then(|v| v.split_once('/'))
                .is_some_and(|(name, ip)| valid_domain(name) && ip.parse::<std::net::Ipv6Addr>().is_ok_and(|a| a.octets()[0] == 0xfd)),
            "host-record" => val
                .split_once(',')
                .is_some_and(|(name, ip)| valid_domain(name) && ip.parse::<IpAddr>().is_ok_and(|i| usable_ip(&i))),
            "server" => val.parse::<IpAddr>().is_ok_and(|i| usable_ip(&i)),
            "resolv-file" => val == UPSTREAM_FILE,
            _ => false,
        };
        if !ok {
            return bad();
        }
        directives += 1;
    }
    match port.as_deref() {
        Some("0") if directives == 1 => Ok(()),
        Some("53") => Ok(()),
        Some("0") => Err("DNS 关闭时不应有其他指令".into()),
        _ => Err("缺少 port 指令".into()),
    }
}

/// 备用上游文件的自检：只允许 `nameserver IP`。
pub fn self_check_fallback(text: &str) -> Result<(), String> {
    for line in text.lines() {
        let ok =
            line.strip_prefix("nameserver ").and_then(|ip| ip.parse::<IpAddr>().ok()).is_some_and(|i| usable_ip(&i));
        if !ok {
            return Err(format!("备用上游文件里有非法行：{line}"));
        }
    }
    Ok(())
}

/// 从 dnsmasq-dns.conf 文本判断 DNS 是否启用（agent 交叉检查、panel 显示都用它）。
pub fn conf_enabled(text: &str) -> bool {
    text.lines().any(|l| l.trim() == "port=53")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> DnsSpec {
        DnsSpec {
            enabled: true,
            domain: "lan".into(),
            router_name: "ferrite".into(),
            upstream: DnsUpstream::Wan { fallback: vec!["223.5.5.5".parse().unwrap()] },
            records: vec![
                HostRecord { name: "nas.lan".into(), ip: "192.168.50.20".parse().unwrap() },
                HostRecord { name: "nas.lan".into(), ip: "2001:db8::20".parse().unwrap() },
            ],
            router_v6: None,
            panel_host: None,
        }
    }

    #[test]
    fn panel_host_points_at_the_router() {
        let mut s = spec();
        s.router_v6 = Some("fd12:3456:789a:1::1".parse().unwrap());
        s.panel_host = Some("router.home.example.com".into());
        assert!(check_spec(&s).is_ok());
        let text = render(&s);
        assert!(
            text.contains("interface-name=router.home.example.com,br-lan/4\naddress=/router.home.example.com/fd12:3456:789a:1::1\n"),
            "{text}"
        );
        assert!(self_check(&text).is_ok());
        // 和路由器自己的名字相同就不重复写
        s.panel_host = Some("ferrite.lan".into());
        assert_eq!(render(&s).matches("interface-name=").count(), 1);
        for bad in ["router", "Router.example.com", "a/b.com", "x.com\nserver=1.1.1.1"] {
            s.panel_host = Some(bad.into());
            assert!(check_spec(&s).is_err(), "{bad}");
        }
    }

    #[test]
    fn router_aaaa_points_at_the_ula_and_must_be_a_ula() {
        let mut s = spec();
        s.router_v6 = Some("fd12:3456:789a:1::1".parse().unwrap());
        assert!(check_spec(&s).is_ok());
        let text = render(&s);
        assert!(text.contains("interface-name=ferrite.lan,br-lan/4\naddress=/ferrite.lan/fd12:3456:789a:1::1\n"), "{text}");
        assert!(self_check(&text).is_ok());
        for bad in ["2001:db8::1", "fe80::1", "::1", "ff02::1"] {
            s.router_v6 = Some(bad.parse().unwrap());
            assert!(check_spec(&s).is_err(), "{bad}");
        }
        // 没有 router_v6 时和以前逐字节一样
        assert!(!render(&spec()).contains("fd12"));
    }

    #[test]
    fn render_matches_golden_file_exactly() {
        let mut manual = spec();
        manual.upstream =
            DnsUpstream::Manual { servers: vec!["1.1.1.1".parse().unwrap(), "2606:4700::1111".parse().unwrap()] };
        let both = format!("{}----\n{}", render(&spec()), render(&manual));
        assert_eq!(both, include_str!("dns_golden.conf"));
        self_check(&render(&spec())).unwrap();
        self_check(&render(&manual)).unwrap();
        assert_eq!(render_fallback(&spec()).as_deref(), Some("nameserver 223.5.5.5\n"));
        assert_eq!(render_fallback(&manual), None);
        let off = DnsSpec { enabled: false, ..spec() };
        assert!(render(&off).ends_with("port=0\n"));
        self_check(&render(&off)).unwrap();
        assert!(conf_enabled(&render(&spec())) && !conf_enabled(&render(&off)));
    }

    #[test]
    fn check_spec_rejects_bad_input() {
        let bad_names = [
            "nas.lan\naddress=/x/1.2.3.4",
            "nas lan",
            "nas/lan",
            "nas#lan",
            "NAS.lan",
            "-a.lan",
            "a..lan",
            "",
            "a.lan.",
        ];
        for n in bad_names {
            let mut s = spec();
            s.records[0].name = n.into();
            assert!(check_spec(&s).is_err(), "应拒绝记录名 {n:?}");
        }
        for d in ["lan/", "la n", "lan\nconf-file=/x", ""] {
            let s = DnsSpec { domain: d.into(), ..spec() };
            assert!(check_spec(&s).is_err(), "应拒绝本地域 {d:?}");
        }
        assert!(check_spec(&DnsSpec { router_name: "a.b".into(), ..spec() }).is_err());
        for ip in ["127.0.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "fe80::1"] {
            let mut s = spec();
            s.records[0].ip = ip.parse().unwrap();
            assert!(check_spec(&s).is_err(), "应拒绝地址 {ip}");
            let s = DnsSpec { upstream: DnsUpstream::Manual { servers: vec![ip.parse().unwrap()] }, ..spec() };
            assert!(check_spec(&s).is_err(), "应拒绝上游 {ip}");
        }
        assert!(check_spec(&DnsSpec { upstream: DnsUpstream::Manual { servers: vec![] }, ..spec() }).is_err());
        let five = (1..=5).map(|i| format!("1.1.1.{i}").parse().unwrap()).collect();
        assert!(check_spec(&DnsSpec { upstream: DnsUpstream::Manual { servers: five }, ..spec() }).is_err());
        let mut s = spec();
        s.records.push(HostRecord { name: "nas.lan".into(), ip: "192.168.50.21".parse().unwrap() });
        assert!(check_spec(&s).is_err(), "同名同类型重复");
        let mut s = spec();
        s.records[0].name = "ferrite.lan".into();
        assert!(check_spec(&s).is_err(), "不能覆盖路由器自己的名字");
        check_spec(&spec()).unwrap();
    }

    #[test]
    fn deserializing_rejects_unknown_fields_and_raw_text() {
        let ok = r#"{"enabled":true,"domain":"lan","router_name":"ferrite","upstream":{"mode":"manual","servers":["1.1.1.1"]},"records":[{"name":"a.lan","ip":"192.168.50.2"}]}"#;
        assert!(serde_json::from_str::<DnsSpec>(ok).is_ok());
        for bad in [
            ok.replace("\"records\"", "\"raw\":\"conf-file=/x\",\"records\""),
            ok.replace("\"1.1.1.1\"", "\"1.1.1.1#5353\""),
            ok.replace("\"1.1.1.1\"", "\"/evil/1.1.1.1\""),
            ok.replace("192.168.50.2", "192.168.50.2,10.0.0.1"),
            ok.replace("\"mode\":\"manual\"", "\"mode\":\"manual\",\"extra\":1"),
        ] {
            assert!(serde_json::from_str::<DnsSpec>(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn self_check_catches_template_mistakes() {
        for evil in [
            "port=53\nconf-file=/tmp/x\n",
            "port=53\nserver=/corp/10.0.0.1\n",
            "port=53\nserver=1.1.1.1#5353\n",
            "port=53\naddn-hosts=/etc/passwd\n",
            "port=53\ndhcp-script=/tmp/x.sh\n",
            "port=53\nresolv-file=/etc/shadow\n",
            "port=53\nhost-record=a.lan,1.2.3.4,evil\n",
            "port=0\nserver=1.1.1.1\n",
            "server=1.1.1.1\n",
            "port=5353\n",
        ] {
            assert!(self_check(evil).is_err(), "{evil}");
        }
        assert!(self_check_fallback("nameserver 1.1.1.1\nnameserver 2001:db8::1\n").is_ok());
        assert!(self_check_fallback("nameserver 127.0.0.1\n").is_err());
        assert!(self_check_fallback("options rotate\n").is_err());
    }

    #[test]
    fn upstream_file_lives_directly_in_run() {
        // 见 UPSTREAM_FILE 的说明：目录必须开机即有，dnsmasq 才不依赖 agent 启动
        assert_eq!(std::path::Path::new(UPSTREAM_FILE).parent(), Some(std::path::Path::new("/run")));
    }
}
