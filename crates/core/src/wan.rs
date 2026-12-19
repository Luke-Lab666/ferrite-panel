//! WAN 配置：意图模型、渲染成原生配置、语义预检、与“已生效配置”做 diff。
//!
//! 只生成文本、只做校验，不碰任何系统文件——真正写入和 reload 交给 agent。
//!
//! 预检分两层：
//! 1. 这里的语义校验（字段格式、取值范围、网段是否自洽），panel 侧随时可跑；
//! 2. agent 侧的真实工具校验：PPPoE 用 `pppd dryrun`，拨号服务用 `systemd-analyze verify`。
//!    systemd-networkd 目前没有官方的 .network 离线校验命令（`networkctl verify` 仍是
//!    未合并的上游 PR），所以静态 IP / DHCP 只能在应用后由 agent 检查 networkd 日志和
//!    接口实际状态，不对就立即回滚。

use std::fmt::Write as _;

use ferrite_proto::PPPOE_IFNAME;
use serde::{Deserialize, Serialize};
use similar::TextDiff;

/// WAN 意图配置：三种拨号方式之一。v1 只支持单条 WAN、只配 IPv4
/// （IPv6 是独立的后续阶段；多拨是第二期）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum WanConfig {
    Dhcp {
        /// 物理网卡名，例如 eth0 / enp1s0
        iface: String,
        /// 是否采纳 DHCP 下发的 DNS
        use_dns: bool,
        /// 是否向 DHCP 服务器上报主机名
        send_hostname: bool,
    },
    Static {
        iface: String,
        /// CIDR 形式，例如 203.0.113.5/24
        address: String,
        gateway: String,
        /// 可以为空（届时不下发 DNS=，依赖后续 DNS 模块配置）
        dns: Vec<String>,
    },
    Pppoe {
        /// 拨号使用的底层物理网卡
        iface: String,
        username: String,
        password: String,
        /// 常见默认 1492（以太网 1500 减去 PPPoE 8 字节开销）
        mtu: u16,
        /// 部分运营商要求指定 Service-Name，留空则不限制
        service_name: Option<String>,
        /// 使用运营商下发的 DNS（pppd 的 usepeerdns；DNS 模块“跟随 WAN”时用它）。
        /// 副作用：Debian 的 ip-up 脚本会把它们并入路由器自己的 /etc/resolv.conf
        #[serde(default = "yes")]
        use_peer_dns: bool,
        /// 光猫管理通道：拨号网卡同时拿一个光猫网段的地址（只用来访问光猫管理页，不用它的网关、DNS、路由）。
        /// 默认不开。局域网访问光猫时由防火墙现有的“LAN 出非信任区做伪装”规则自动伪装。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        modem: Option<ModemAccess>,
    },
}

/// 光猫管理通道的地址获取方式
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ModemAccess {
    /// 向光猫 DHCP 要地址（光猫开着 DHCP 时用）
    Dhcp,
    /// 手工指定光猫网段里的一个地址，CIDR 形式，例如 192.168.1.2/24
    Static { address: String },
}

impl Default for WanConfig {
    fn default() -> Self {
        WanConfig::Dhcp { iface: String::new(), use_dns: true, send_hostname: true }
    }
}

impl WanConfig {
    pub fn iface(&self) -> &str {
        match self {
            WanConfig::Dhcp { iface, .. } | WanConfig::Static { iface, .. } | WanConfig::Pppoe { iface, .. } => iface,
        }
    }

    pub fn is_pppoe(&self) -> bool {
        matches!(self, WanConfig::Pppoe { .. })
    }

    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }

    pub fn from_toml(s: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(s)
    }
}

fn yes() -> bool {
    true
}

// ───────────── 语义预检 ─────────────

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IssueLevel {
    /// 阻止保存/应用
    Error,
    /// 不阻止，但要提醒用户
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Issue {
    pub level: IssueLevel,
    pub message: String,
}

pub(crate) fn error(message: impl Into<String>) -> Issue {
    Issue { level: IssueLevel::Error, message: message.into() }
}
pub(crate) fn warning(message: impl Into<String>) -> Issue {
    Issue { level: IssueLevel::Warning, message: message.into() }
}

/// Linux 接口名规则：1~15 个字符，首字符字母或数字，其余允许字母数字和 `. : _ -`。
/// agent 里有一份同样的规则（agent 不信任上游，自己再校验一次）。
pub fn valid_iface_name(s: &str) -> bool {
    let n = s.len();
    (1..=15).contains(&n)
        && s.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | ':' | '_' | '-'))
}

/// pppd 字符串字段：pppd 名字/密码上限是 255 字节；不允许控制字符（换行等会破坏配置文件结构）。
fn check_ppp_text(field: &str, value: &str, issues: &mut Vec<Issue>) {
    if value.len() > 255 {
        issues.push(error(format!("{field}太长（最多 255 字节）")));
    }
    if value.chars().any(char::is_control) {
        issues.push(error(format!("{field}里不能包含换行、制表符等控制字符")));
    }
}

/// 校验意图配置。`known_ifaces` 是当前机器上检测到的网卡名，仅用来给出提醒，
/// 网卡当前不存在不算错误（agent 的预检会再查一次）。
pub fn validate(cfg: &WanConfig, known_ifaces: &[String]) -> Vec<Issue> {
    let mut issues = Vec::new();

    let iface = cfg.iface();
    if iface.is_empty() {
        issues.push(error("请选择 WAN 使用的网卡"));
    } else if !valid_iface_name(iface) {
        issues.push(error(format!("网卡名 \"{iface}\" 不是合法的接口名")));
    } else if iface == "lo" || iface == PPPOE_IFNAME {
        issues.push(error(format!("不能把 {iface} 设为 WAN 物理网卡")));
    } else if !known_ifaces.iter().any(|n| n == iface) {
        issues.push(warning(format!("当前没有检测到网卡 \"{iface}\"，请确认网卡是否存在")));
    }

    match cfg {
        WanConfig::Dhcp { .. } => {}
        WanConfig::Static { address, gateway, dns, .. } => {
            let net: Option<ipnet::Ipv4Net> = address.parse().ok();
            if net.is_none() {
                issues.push(error(format!("\"{address}\" 不是合法的 IPv4 地址/掩码，应形如 203.0.113.5/24")));
            }
            let gw: Option<std::net::Ipv4Addr> = gateway.parse().ok();
            if gw.is_none() {
                issues.push(error(format!("\"{gateway}\" 不是合法的网关地址")));
            }
            if let (Some(net), Some(gw)) = (net, gw) {
                if net.prefix_len() >= 31 {
                    issues.push(warning("掩码 /31、/32 下网关通常不在网段内，请确认运营商给的参数"));
                } else if !net.contains(&gw) {
                    issues.push(warning("网关地址不在该网段内，大多数情况下这是配置错误"));
                } else if net.addr() == gw {
                    issues.push(error("本机地址和网关不能相同"));
                } else if net.addr() == net.network() || net.addr() == net.broadcast() {
                    issues.push(error("本机地址不能是网段的网络地址或广播地址"));
                }
            }
            for d in dns {
                if d.parse::<std::net::IpAddr>().is_err() {
                    issues.push(error(format!("DNS 地址 \"{d}\" 不是合法的 IP 地址")));
                }
            }
            if dns.is_empty() {
                issues.push(warning("没有填写 DNS，应用后可能无法解析域名（可以之后在 DNS 模块里配置）"));
            }
        }
        WanConfig::Pppoe { username, password, mtu, service_name, modem, .. } => {
            if let Some(ModemAccess::Static { address }) = modem {
                match address.parse::<ipnet::Ipv4Net>() {
                    Err(_) => issues.push(error(format!("光猫管理地址 \"{address}\" 不是合法的 IPv4 地址/掩码，应形如 192.168.1.2/24"))),
                    Ok(net) if net.prefix_len() > 30 || net.prefix_len() < 8 => {
                        issues.push(error("光猫管理地址的掩码应在 /8～/30 之间（常见是 /24）"));
                    }
                    Ok(net) if net.addr() == net.network() || net.addr() == net.broadcast() => {
                        issues.push(error("光猫管理地址不能是网段的网络地址或广播地址"));
                    }
                    Ok(_) => {}
                }
            }
            if username.trim().is_empty() {
                issues.push(error("PPPoE 用户名不能为空"));
            }
            if password.is_empty() {
                issues.push(error("PPPoE 密码不能为空"));
            }
            check_ppp_text("PPPoE 用户名", username, &mut issues);
            check_ppp_text("PPPoE 密码", password, &mut issues);
            if let Some(svc) = service_name {
                check_ppp_text("Service-Name ", svc, &mut issues);
            }
            if !(576..=1492).contains(mtu) {
                issues.push(error(format!("MTU {mtu} 超出合理范围（576~1492），常见运营商默认值是 1492")));
            }
        }
    }

    issues
}

pub fn has_errors(issues: &[Issue]) -> bool {
    issues.iter().any(|i| i.level == IssueLevel::Error)
}

pub fn first_error(issues: &[Issue]) -> Option<&str> {
    issues.iter().find(|i| i.level == IssueLevel::Error).map(|i| i.message.as_str())
}

// ───────────── 渲染 ─────────────

/// 渲染出的原生配置文本，按受控文件分类（对应 ferrite-proto::ManagedFile）。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rendered {
    /// systemd-networkd 的 .network 文件内容
    pub network: String,
    /// pppd 的 peer 文件内容（含账号密码）；非 PPPoE 模式下为 None
    pub ppp_peer: Option<String>,
}

impl Rendered {
    /// 去掉 peer 文件里的密码，面板数据库只保存这种形式。
    /// 密码只存在 `wan.toml` 和系统 peer 文件里，不能因为记账多出一份明文副本。
    pub fn without_password(&self) -> Rendered {
        Rendered { network: self.network.clone(), ppp_peer: self.ppp_peer.as_deref().map(|p| redact_password_lines(p, "")) }
    }

    /// peer 文件里是否还有未打码的密码行
    pub fn has_plain_password(&self) -> bool {
        self.ppp_peer.as_deref().and_then(password_line).is_some_and(|l| l.trim() != "password \"******\"")
    }
}

pub(crate) const GENERATED_HEADER: &str = "# 由 Ferrite 自动生成，请勿手工修改——手工修改会在下次应用时被覆盖\n";

/// pppd 配置文件里字符串的写法：双引号包住，只转义 `\` 和 `"`。
/// （pppd options 文件自己的规则，不是 shell 转义；agent 端按同样规则严格校验。）
pub fn pppd_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '\\' || c == '"' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

fn yn(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

pub fn render(cfg: &WanConfig) -> Rendered {
    match cfg {
        WanConfig::Dhcp { iface, use_dns, send_hostname } => {
            let mut s = String::from(GENERATED_HEADER);
            let _ = writeln!(s, "\n[Match]\nName={iface}\n\n[Network]\nDHCP=ipv4\n");
            let _ = writeln!(s, "[DHCPv4]\nUseDNS={}\nSendHostname={}", yn(*use_dns), yn(*send_hostname));
            Rendered { network: s, ppp_peer: None }
        }
        WanConfig::Static { iface, address, gateway, dns } => {
            let mut s = String::from(GENERATED_HEADER);
            let _ = writeln!(s, "\n[Match]\nName={iface}\n\n[Network]");
            let _ = writeln!(s, "Address={address}");
            let _ = writeln!(s, "Gateway={gateway}");
            for d in dns {
                let _ = writeln!(s, "DNS={d}");
            }
            Rendered { network: s, ppp_peer: None }
        }
        WanConfig::Pppoe { iface, username, password, mtu, service_name, use_peer_dns, modem } => {
            let network = match modem {
                None => format!(
                    "{GENERATED_HEADER}\n[Match]\nName={iface}\n\n[Network]\n\
                     # 这块网卡直接交给 PPPoE 拨号使用，这里只把链路拉起来，不配置 IP\n\
                     LinkLocalAddressing=no\n"
                ),
                Some(m) => {
                    let mut s = format!(
                        "{GENERATED_HEADER}\n[Match]\nName={iface}\n\n[Network]\n\
                         # 这块网卡交给 PPPoE 拨号使用；另外拿一个光猫网段的地址，只用来访问光猫管理页\n\
                         LinkLocalAddressing=no\n"
                    );
                    match m {
                        ModemAccess::Static { address } => {
                            // 不写 Gateway=：默认路由始终走 PPPoE
                            let _ = writeln!(s, "Address={address}");
                        }
                        ModemAccess::Dhcp => {
                            // 只要地址：光猫给的网关、DNS、路由一概不用，默认路由始终走 PPPoE
                            s.push_str("DHCP=ipv4\n\n[DHCPv4]\nUseGateway=no\nUseRoutes=no\nUseDNS=no\nSendHostname=no\n");
                        }
                    }
                    s
                }
            };

            // 密码直接写在 Ferrite 自己的 peer 文件里（agent 以 0600 权限写入），
            // 而不是改写系统共用的 /etc/ppp/pap-secrets、chap-secrets，避免覆盖别人的账号。
            let mut peer = String::from(GENERATED_HEADER);
            let _ = writeln!(peer, "plugin pppoe.so");
            let _ = writeln!(peer, "nic-{iface}");
            let _ = writeln!(peer, "ifname {PPPOE_IFNAME}");
            let _ = writeln!(peer, "user {}", pppd_quote(username));
            let _ = writeln!(peer, "password {}", pppd_quote(password));
            if let Some(svc) = service_name.as_deref().filter(|s| !s.is_empty()) {
                let _ = writeln!(peer, "pppoe-service {}", pppd_quote(svc));
            }
            for opt in ["noauth", "hide-password", "defaultroute", "replacedefaultroute", "noipdefault", "persist"] {
                let _ = writeln!(peer, "{opt}");
            }
            if *use_peer_dns {
                let _ = writeln!(peer, "usepeerdns");
            }
            let _ = writeln!(peer, "maxfail 0");
            let _ = writeln!(peer, "holdoff 5");
            let _ = writeln!(peer, "lcp-echo-interval 10");
            let _ = writeln!(peer, "lcp-echo-failure 3");
            let _ = writeln!(peer, "mtu {mtu}");
            let _ = writeln!(peer, "mru {mtu}");

            Rendered { network, ppp_peer: Some(peer) }
        }
    }
}

// ───────────── diff ─────────────

/// 把文本里的 `password "..."` 行换成掩码，预览里绝不出现明文密码。
fn redact_password_lines(text: &str, marker: &str) -> String {
    text.lines()
        .map(|l| {
            if l.split_whitespace().next() == Some("password") { format!("password \"******\"{marker}") } else { l.to_string() }
        })
        .collect::<Vec<_>>()
        .join("\n")
        + if text.ends_with('\n') { "\n" } else { "" }
}

fn password_line(text: &str) -> Option<&str> {
    text.lines().find(|l| l.split_whitespace().next() == Some("password"))
}

/// 把“当前已生效”和“即将应用”的渲染结果做成统一 diff，按文件分类，密码已打码。
/// 文件此前不存在时显示为整段新增；密码变了会显示一行“已修改”的掩码变更。
pub fn diff(old: &Rendered, new: &Rendered) -> Vec<(&'static str, String)> {
    let (old_peer, new_peer) = (old.ppp_peer.as_deref().unwrap_or(""), new.ppp_peer.as_deref().unwrap_or(""));
    let changed = password_line(old_peer).is_some()
        && password_line(new_peer).is_some()
        && password_line(old_peer) != password_line(new_peer);
    diff_inner(&old.network, old_peer, new, changed)
}

/// 和磁盘上的真实文件比。`current` 由 agent 读取、密码行已打码，
/// 所以密码有没有变不能靠比较文本，而是由 agent 告诉我们（`password_changed`）。
pub fn diff_against_disk(current: &Rendered, new: &Rendered, password_changed: bool) -> Vec<(&'static str, String)> {
    let old_peer = current.ppp_peer.as_deref().unwrap_or("");
    let changed = password_changed && password_line(old_peer).is_some() && new.ppp_peer.as_deref().and_then(password_line).is_some();
    diff_inner(&current.network, old_peer, new, changed)
}

fn diff_inner(old_network: &str, old_peer: &str, new: &Rendered, password_changed: bool) -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    push_diff(&mut out, "network", Some(old_network), Some(&new.network));
    let new_peer = new.ppp_peer.as_deref().unwrap_or("");
    let old_r = redact_password_lines(old_peer, "");
    let new_r = redact_password_lines(new_peer, if password_changed { "  # 密码已修改" } else { "" });
    push_diff(&mut out, "ppp_peer", Some(&old_r), Some(&new_r));
    out
}

/// 去掉密码后，两份 peer 文本是否一致（判断“已保存的配置是否就是磁盘上的现状”用）。
pub fn same_ignoring_password(a: &str, b: &str) -> bool {
    redact_password_lines(a, "") == redact_password_lines(b, "")
}

fn push_diff(out: &mut Vec<(&'static str, String)>, name: &'static str, old: Option<&str>, new: Option<&str>) {
    let (old, new) = (old.unwrap_or(""), new.unwrap_or(""));
    if old == new {
        return;
    }
    let text = TextDiff::from_lines(old, new).unified_diff().header(name, name).to_string();
    out.push((name, text));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dhcp(iface: &str) -> WanConfig {
        WanConfig::Dhcp { iface: iface.into(), use_dns: true, send_hostname: true }
    }

    fn pppoe(password: &str) -> WanConfig {
        WanConfig::Pppoe {
            iface: "eth0".into(),
            username: "user@isp".into(),
            password: password.into(),
            mtu: 1492,
            service_name: None,
            use_peer_dns: true,
            modem: None,
        }
    }

    #[test]
    fn pppoe_modem_access_renders_address_without_gateway() {
        let with = |modem| match pppoe("pass") {
            WanConfig::Pppoe { iface, username, password, mtu, service_name, use_peer_dns, .. } => {
                WanConfig::Pppoe { iface, username, password, mtu, service_name, use_peer_dns, modem }
            }
            _ => unreachable!(),
        };
        // 不开：和以前逐字一样
        let off = render(&pppoe("pass")).network;
        assert!(off.contains("LinkLocalAddressing=no\n") && !off.contains("DHCP") && !off.contains("\nAddress="));

        let dhcp = render(&with(Some(ModemAccess::Dhcp)));
        let n = &dhcp.network;
        for want in ["Name=eth0\n", "LinkLocalAddressing=no\n", "DHCP=ipv4\n", "[DHCPv4]\n", "UseGateway=no\n", "UseRoutes=no\n", "UseDNS=no\n", "SendHostname=no\n"] {
            assert!(n.contains(want), "缺少 {want}：\n{n}");
        }
        assert!(!n.contains("Gateway=1") && !n.contains("\nAddress="));
        assert!(dhcp.ppp_peer.as_deref().unwrap().contains("defaultroute"), "默认路由仍由 PPPoE 负责");

        let st = render(&with(Some(ModemAccess::Static { address: "192.168.100.2/24".into() }))).network;
        assert!(st.contains("Address=192.168.100.2/24\n") && !st.contains("Gateway") && !st.contains("DHCP"), "{st}");

        let known = vec!["eth0".to_string()];
        assert!(validate(&with(Some(ModemAccess::Static { address: "192.168.100.2/24".into() })), &known).is_empty());
        for bad in ["192.168.100.2", "192.168.100.0/24", "192.168.100.255/24", "192.168.100.2/31", "10.0.0.2/7", "abc"] {
            let issues = validate(&with(Some(ModemAccess::Static { address: bad.into() })), &known);
            assert!(has_errors(&issues), "应拒绝 {bad}");
        }

        // TOML：不开时不写 modem；开了能来回转换
        assert!(!pppoe("pass").to_toml().unwrap().contains("modem"));
        for m in [ModemAccess::Dhcp, ModemAccess::Static { address: "192.168.1.2/24".into() }] {
            let c = with(Some(m));
            assert_eq!(WanConfig::from_toml(&c.to_toml().unwrap()).unwrap(), c);
        }
    }

    #[test]
    fn toml_roundtrip_for_all_modes() {
        let cfgs = [
            dhcp("eth0"),
            WanConfig::Static {
                iface: "eth0".into(),
                address: "203.0.113.5/24".into(),
                gateway: "203.0.113.1".into(),
                dns: vec!["1.1.1.1".into()],
            },
            pppoe("p@ss\"w\\ord"),
        ];
        for cfg in cfgs {
            let s = cfg.to_toml().unwrap();
            assert_eq!(WanConfig::from_toml(&s).unwrap(), cfg);
        }
    }

    #[test]
    fn empty_iface_is_error_unknown_iface_is_warning() {
        let known = vec!["eth0".to_string()];
        assert!(has_errors(&validate(&dhcp(""), &known)));
        let issues = validate(&dhcp("eth1"), &known);
        assert!(!has_errors(&issues));
        assert!(issues.iter().any(|i| i.level == IssueLevel::Warning));
    }

    #[test]
    fn rejects_malformed_iface_name_loopback_and_ppp_iface() {
        assert!(has_errors(&validate(&dhcp("lo"), &[])));
        assert!(has_errors(&validate(&dhcp(PPPOE_IFNAME), &[])));
        assert!(has_errors(&validate(&dhcp("eth0; rm -rf /"), &[])));
        assert!(has_errors(&validate(&dhcp(&"a".repeat(20)), &[])));
    }

    #[test]
    fn static_validates_cidr_gateway_and_dns() {
        let known = vec!["eth0".to_string()];
        let st = |address: &str, gateway: &str, dns: &[&str]| WanConfig::Static {
            iface: "eth0".into(),
            address: address.into(),
            gateway: gateway.into(),
            dns: dns.iter().map(|s| s.to_string()).collect(),
        };
        let issues = validate(&st("not-an-ip", "also-not", &["nope"]), &known);
        assert_eq!(issues.iter().filter(|i| i.level == IssueLevel::Error).count(), 3);

        let issues = validate(&st("203.0.113.5/24", "10.0.0.1", &["1.1.1.1"]), &known);
        assert!(!has_errors(&issues), "网关在网段外只是警告");
        assert!(issues.iter().any(|i| i.message.contains("网段")));

        assert!(has_errors(&validate(&st("203.0.113.1/24", "203.0.113.1", &["1.1.1.1"]), &known)), "地址等于网关");
        assert!(has_errors(&validate(&st("203.0.113.0/24", "203.0.113.1", &["1.1.1.1"]), &known)), "网络地址");
        assert!(has_errors(&validate(&st("203.0.113.255/24", "203.0.113.1", &["1.1.1.1"]), &known)), "广播地址");
        assert!(validate(&st("203.0.113.5/24", "203.0.113.1", &["1.1.1.1", "8.8.8.8"]), &known).is_empty());
    }

    #[test]
    fn pppoe_validates_credentials_mtu_and_control_chars() {
        let known = vec!["eth0".to_string()];
        let bad = WanConfig::Pppoe {
            iface: "eth0".into(),
            username: "".into(),
            password: "".into(),
            mtu: 9000,
            service_name: None,
            use_peer_dns: true,
            modem: None,
        };
        assert_eq!(validate(&bad, &known).len(), 3);
        assert!(validate(&pppoe("pass"), &known).is_empty());
        // 换行会破坏配置文件结构（比如偷偷多塞一个选项），必须拒绝
        assert!(has_errors(&validate(&pppoe("pass\npty \"/bin/sh\""), &known)));
    }

    #[test]
    fn render_dhcp_contains_expected_keys() {
        let r = render(&dhcp("eth0"));
        assert!(r.network.contains("Name=eth0"));
        assert!(r.network.contains("DHCP=ipv4"));
        assert!(r.network.contains("UseDNS=yes"));
        assert!(r.ppp_peer.is_none());
    }

    #[test]
    fn render_pppoe_uses_debian13_plugin_names_and_escapes_quotes() {
        let cfg = WanConfig::Pppoe {
            iface: "eth0".into(),
            username: "a\"b".into(),
            password: "p\\q".into(),
            mtu: 1400,
            service_name: Some("INTERNET".into()),
            use_peer_dns: true,
            modem: None,
        };
        let r = render(&cfg);
        assert!(r.network.contains("Name=eth0") && !r.network.contains("Address="));
        let peer = r.ppp_peer.unwrap();
        // Debian 13（ppp 2.5.x）的插件名是 pppoe.so，网卡用 nic- 前缀，服务名选项是 pppoe-service
        assert!(peer.contains("plugin pppoe.so\n"));
        assert!(peer.contains("nic-eth0\n"));
        assert!(peer.contains(&format!("ifname {PPPOE_IFNAME}\n")));
        assert!(peer.contains("pppoe-service \"INTERNET\"\n"));
        assert!(peer.contains(r#"user "a\"b""#));
        assert!(peer.contains(r#"password "p\\q""#));
        assert!(peer.contains("mtu 1400") && peer.contains("mru 1400"));
        assert!(peer.contains("usepeerdns\n"), "默认使用运营商 DNS");
        let WanConfig::Pppoe { iface, username, password, mtu, service_name, .. } = cfg else { unreachable!() };
        let off = WanConfig::Pppoe { iface, username, password, mtu, service_name, use_peer_dns: false, modem: None };
        assert!(!render(&off).ppp_peer.unwrap().contains("usepeerdns"));
        // 旧版本保存的配置没有这个字段：默认打开
        let old = "mode = \"pppoe\"\niface = \"eth0\"\nusername = \"u\"\npassword = \"p\"\nmtu = 1492\n";
        assert!(matches!(WanConfig::from_toml(old).unwrap(), WanConfig::Pppoe { use_peer_dns: true, .. }));
    }

    #[test]
    fn diff_is_empty_when_nothing_changed_and_shows_changes_otherwise() {
        let r = render(&dhcp("eth0"));
        assert!(diff(&r, &r).is_empty());
        let d = diff(&r, &render(&dhcp("eth1")));
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].0, "network");
        assert!(d[0].1.contains("-Name=eth0") && d[0].1.contains("+Name=eth1"));
    }

    #[test]
    fn diff_never_contains_plaintext_password() {
        let empty = Rendered::default();
        let d = diff(&empty, &render(&pppoe("SuperSecret123")));
        assert_eq!(d.len(), 2, "network 和 ppp_peer 都是从无到有");
        let all: String = d.iter().map(|(_, t)| t.as_str()).collect();
        assert!(!all.contains("SuperSecret123"), "预览里出现了明文密码: {all}");
        assert!(all.contains("password \"******\""));
    }

    #[test]
    fn password_change_is_visible_but_masked() {
        let d = diff(&render(&pppoe("old-secret")), &render(&pppoe("new-secret")));
        assert_eq!(d.len(), 1);
        let text = &d[0].1;
        assert!(!text.contains("old-secret") && !text.contains("new-secret"));
        assert!(text.contains("密码已修改"), "密码变了应能看出来: {text}");
    }
}
