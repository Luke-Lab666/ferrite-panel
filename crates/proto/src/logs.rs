//! 日志：系统日志查询（agent 白名单操作）、journald 占用上限、脱敏规则。panel 和 agent 共用这一份代码。
//!
//! - 系统日志只能按固定的几个来源（[`LogSource`]）查，每个来源在 agent 里对应写死的 journalctl 匹配条件；
//!   panel 送来的只有结构化参数，关键字**不交给 journalctl**，由 agent 在脱敏之后自己逐行比对
//!   （先脱敏再比对：否则可以拿关键字一位一位地试出密码）。
//! - journald 占用上限同防火墙 / DNS：panel 只送一个数字，配置文本由 agent 用固定模板渲染。
//! - [`redact`]：已知秘密原文替换 + 常见“键=值”写法打码，agent 读日志时用一遍，panel 显示和导出前再用一遍。

use serde::{Deserialize, Serialize};

/// 系统日志的来源（封闭枚举，协议里不能带任意 unit 名）。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum LogSource {
    /// 面板进程
    Panel,
    /// agent 进程
    Agent,
    /// LAN 的 DHCP / DNS（dnsmasq）
    Dnsmasq,
    /// PPPoE 拨号（pppd）
    Pppoe,
    /// 网络（systemd-networkd）
    Network,
    /// 开机加载防火墙规则的服务
    Firewall,
    /// IPv6 路由通告（radvd）。前缀委派（DHCPv6）的日志在“网络”里
    Ipv6,
    /// 内核
    Kernel,
}

impl LogSource {
    pub const ALL: [LogSource; 8] = [
        LogSource::Panel,
        LogSource::Agent,
        LogSource::Dnsmasq,
        LogSource::Pppoe,
        LogSource::Network,
        LogSource::Firewall,
        LogSource::Ipv6,
        LogSource::Kernel,
    ];

    /// journalctl 的匹配条件（写死的固定参数）。服务用 `--unit=`：除了进程自己的输出，
    /// 还包括 systemd 记的启动 / 停止 / 失败（防火墙这种一次性服务自己几乎不输出，只有这些）。
    pub fn journal_match(self) -> &'static str {
        match self {
            LogSource::Panel => "--unit=ferrite-panel.service",
            LogSource::Agent => "--unit=ferrite-agent.service",
            LogSource::Dnsmasq => "--unit=ferrite-dnsmasq.service",
            LogSource::Pppoe => "--unit=ferrite-pppoe.service",
            LogSource::Network => "--unit=systemd-networkd.service",
            LogSource::Firewall => "--unit=ferrite-firewall.service",
            LogSource::Ipv6 => "--unit=ferrite-radvd.service",
            LogSource::Kernel => "_TRANSPORT=kernel",
        }
    }
}

/// 一页最多多少条
pub const MAX_JOURNAL_LIMIT: u32 = 1000;
/// 关键字最长多少字符
pub const MAX_KEYWORD: usize = 64;
/// 单条消息最多返回多少字节（超出截断）
pub const MAX_MESSAGE: usize = 2048;
/// 截断后接在消息末尾的标记
pub const TRUNCATED_MARK: &str = "…（已截断）";

/// 把过长的消息截到 [`MAX_MESSAGE`] 字节并加上截断标记。
/// 必须在脱敏**之后**调用：先截断的话，横跨截断位置的秘密只剩前半截，整串替换就认不出来了。
pub fn truncate_message(msg: &mut String) {
    if msg.len() > MAX_MESSAGE {
        let mut cut = MAX_MESSAGE;
        while !msg.is_char_boundary(cut) {
            cut -= 1;
        }
        msg.truncate(cut);
        msg.push_str(TRUNCATED_MARK);
    }
}

/// 系统日志查询。时间都是 Unix 微秒。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JournalQuery {
    pub source: LogSource,
    /// 只要这个时间及以后的
    #[serde(default)]
    pub since_us: Option<u64>,
    /// 只要这个时间及以前的（往前翻页时填上一页最旧那条的时间 - 1）
    #[serde(default)]
    pub until_us: Option<u64>,
    /// 级别上限 0～7（数字越小越严重；填 7 = 全部，填 3 = 只看错误及以上）
    pub max_priority: u8,
    /// 纯文本关键字，不区分大小写；在脱敏后的内容里找
    #[serde(default)]
    pub keyword: Option<String>,
    /// 最多返回几条（1～[`MAX_JOURNAL_LIMIT`]）
    pub limit: u32,
    /// 实时跟随：只要这条之后的新日志（按时间正序）。不填 = 从最新往前（倒序）
    #[serde(default)]
    pub after_cursor: Option<String>,
}

/// 一条系统日志（已脱敏）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JournalEntry {
    pub ts_us: u64,
    pub priority: u8,
    /// 进程标识（SYSLOG_IDENTIFIER，没有就用进程名）
    pub ident: String,
    pub pid: Option<u32>,
    pub message: String,
    /// journald 的游标，用于实时跟随
    pub cursor: String,
}

/// journald 的游标只由字母数字和 `=`、`;` 组成；限制字符集和长度，防止借它塞别的参数。
pub fn valid_cursor(c: &str) -> bool {
    !c.is_empty() && c.len() <= 256 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'=' || b == b';')
}

pub fn check_query(q: &JournalQuery) -> Result<(), String> {
    if q.max_priority > 7 {
        return Err(format!("级别上限必须是 0～7，收到 {}", q.max_priority));
    }
    if q.limit == 0 || q.limit > MAX_JOURNAL_LIMIT {
        return Err(format!("条数必须是 1～{MAX_JOURNAL_LIMIT}，收到 {}", q.limit));
    }
    if let Some(k) = &q.keyword {
        if k.chars().count() > MAX_KEYWORD {
            return Err(format!("关键字最长 {MAX_KEYWORD} 个字符"));
        }
        if k.chars().any(char::is_control) {
            return Err("关键字不能包含换行等控制字符".into());
        }
    }
    if let Some(c) = &q.after_cursor
        && !valid_cursor(c)
    {
        return Err("游标格式不对".into());
    }
    if let (Some(a), Some(b)) = (q.since_us, q.until_us)
        && a > b
    {
        return Err("开始时间晚于结束时间".into());
    }
    Ok(())
}

// ───────────── journald 占用上限 ─────────────

/// Ferrite 写的 journald 附加配置（文件名排在 Debian 自带配置之后）
pub const JOURNALD_DROPIN: &str = "/etc/systemd/journald.conf.d/90-ferrite.conf";
pub const JOURNALD_MIN_MB: u32 = 50;
pub const JOURNALD_MAX_MB: u32 = 4096;
pub const JOURNALD_DEFAULT_MB: u32 = 200;

/// journald 占用上限。`max_use_mb` 为 None = 不设（删掉 Ferrite 的附加配置，恢复系统默认）。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JournaldSpec {
    pub max_use_mb: Option<u32>,
}

pub fn check_journald(spec: &JournaldSpec) -> Result<(), String> {
    match spec.max_use_mb {
        Some(n) if !(JOURNALD_MIN_MB..=JOURNALD_MAX_MB).contains(&n) => {
            Err(format!("日志占用上限必须是 {JOURNALD_MIN_MB}～{JOURNALD_MAX_MB} MB，收到 {n}"))
        }
        _ => Ok(()),
    }
}

/// 渲染附加配置；None 表示删掉文件。磁盘（持久日志）和内存（/run 里的临时日志）用同一个上限。
pub fn render_journald(spec: &JournaldSpec) -> Option<String> {
    let n = spec.max_use_mb?;
    Some(format!(
        "# 由 Ferrite 生成，请勿手工修改——手工修改会在下次应用时被覆盖\n\
         # 系统日志（journald）占用上限：超出后 journald 自动删除最旧的日志\n\
         [Journal]\n\
         SystemMaxUse={n}M\n\
         RuntimeMaxUse={n}M\n"
    ))
}

/// 渲染结果自检：只允许注释、`[Journal]` 和两条上限。
pub fn self_check_journald(text: &str) -> Result<(), String> {
    for (i, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l == "[Journal]" {
            continue;
        }
        let ok = ["SystemMaxUse=", "RuntimeMaxUse="].iter().any(|k| {
            l.strip_prefix(k)
                .and_then(|v| v.strip_suffix('M'))
                .and_then(|n| n.parse::<u32>().ok())
                .is_some_and(|n| (JOURNALD_MIN_MB..=JOURNALD_MAX_MB).contains(&n))
        });
        if !ok {
            return Err(format!("第 {} 行不在白名单内：{l}", i + 1));
        }
    }
    Ok(())
}

// ───────────── 脱敏 ─────────────

pub const MASK: &str = "******";

/// 这些词后面跟着 `=`、`:` 或引号时，把后面的值打码（不区分大小写，词后可以接字母数字，如 `password_hash`）。
const SECRET_KEYS: [&str; 16] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "psk",
    "privatekey",
    "private_key",
    "private-key",
    "apikey",
    "api_key",
    "device_key",
    "encryption_key",
    "preshared",
    // 面板首次启动时打印的初始密码（“密码: xxx”）、恢复码
    "密码",
    "恢复码",
];
/// 这些词后面整行剩余部分都打码（值里常有空格和分号）
const SECRET_REST_OF_LINE: [&str; 3] = ["authorization", "cookie", "set-cookie"];

/// 脱敏：先把已知秘密的原文全部换成掩码，再把常见“键=值”写法的值打码。
pub fn redact(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for s in secrets.iter().filter(|s| !s.is_empty()) {
        if out.contains(s.as_str()) {
            out = out.replace(s.as_str(), MASK);
        }
    }
    let out = out.lines().map(mask_line).collect::<Vec<_>>().join("\n") + if out.ends_with('\n') { "\n" } else { "" };
    mask_cut_tail(out, secrets)
}

/// 已被截断的消息：末尾如果是某个秘密的前半截（至少 3 个字节），也打码。
/// agent 是先脱敏再截断，它知道的秘密不会被截；这里防的是只有 panel 知道的秘密（已保存、未应用的密码）。
fn mask_cut_tail(text: String, secrets: &[String]) -> String {
    let Some(body) = text.strip_suffix(TRUNCATED_MARK) else {
        return text;
    };
    for s in secrets.iter().filter(|s| !s.is_empty()) {
        let cut = s.char_indices().map(|(k, _)| k).filter(|&k| k >= 3).rev().find(|&k| body.ends_with(&s[..k]));
        if let Some(k) = cut {
            return format!("{}{MASK}{TRUNCATED_MARK}", &body[..body.len() - k]);
        }
    }
    text
}

fn mask_line(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let b = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < b.len() {
        if let Some(key) = SECRET_REST_OF_LINE.iter().find(|k| lower[i..].starts_with(*k)) {
            let mut j = i + key.len();
            if let Some(v) = value_start(b, j, false) {
                j = v;
                if j < b.len() {
                    out.push_str(&line[i..j]);
                    out.push_str(MASK);
                    return out;
                }
            }
        }
        if let Some(key) = SECRET_KEYS.iter().find(|k| lower[i..].starts_with(*k)) {
            let mut j = i + key.len();
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_' || b[j] == b'-') {
                j += 1;
            }
            if let Some(v) = value_start(b, j, true) {
                let end = value_end(b, v);
                if end > v {
                    out.push_str(&line[i..v]);
                    out.push_str(MASK);
                    i = end;
                    continue;
                }
            }
            out.push_str(&line[i..j]);
            i = j;
            continue;
        }
        // 按字符推进（保持 UTF-8 边界）
        let ch = line[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// 键后面的分隔：可选的右引号（JSON 键）+ 空格 + `=`/`:` + 空格；或者（`quoted_ok`）空格后直接是引号（pppd 的 `password "x"`）。
/// 返回值开始的位置。
fn value_start(b: &[u8], mut j: usize, quoted_ok: bool) -> Option<usize> {
    if j < b.len() && (b[j] == b'"' || b[j] == b'\'') {
        j += 1;
    }
    let mut k = j;
    while k < b.len() && b[k] == b' ' {
        k += 1;
    }
    // 全角冒号“：”（UTF-8 三个字节）也算分隔
    let colon_len = if k < b.len() && (b[k] == b'=' || b[k] == b':') {
        1
    } else if b[k..].starts_with("：".as_bytes()) {
        "：".len()
    } else {
        0
    };
    if colon_len > 0 {
        k += colon_len;
        while k < b.len() && b[k] == b' ' {
            k += 1;
        }
        return Some(k);
    }
    (quoted_ok && k > j && k < b.len() && (b[k] == b'"' || b[k] == b'\'')).then_some(k)
}

/// 值的结束位置：引号包着的到配对的引号（含）；否则到空白或 `,;&)}]` 之前。
fn value_end(b: &[u8], v: usize) -> usize {
    if v >= b.len() {
        return v;
    }
    let q = b[v];
    if q == b'"' || q == b'\'' {
        let mut k = v + 1;
        while k < b.len() {
            if b[k] == b'\\' {
                k += 2;
                continue;
            }
            if b[k] == q {
                return k + 1;
            }
            k += 1;
        }
        return b.len();
    }
    let mut k = v;
    while k < b.len() && !b[k].is_ascii_whitespace() && !b",;&)}]".contains(&b[k]) {
        k += 1;
    }
    k
}

// ───────────── 导出时的额外脱敏 ─────────────

/// 导出用的掩码：和 [`MASK`] 区分开，一眼看出是“地址被隐藏了”而不是“密码被打码”
pub const ADDR_MASK: &str = "[已隐藏的地址]";

/// 公网 IPv4：不是私网、回环、链路本地、运营商级 NAT（100.64.0.0/10）、组播、未指定
fn v4_is_public(a: std::net::Ipv4Addr) -> bool {
    let o = a.octets();
    !(a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_unspecified()
        || a.is_broadcast()
        || a.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (64..128).contains(&o[1])))
}

/// 公网 IPv6：全局单播 2000::/3（包括文档前缀 2001:db8::/32，导出时宁可多隐藏）
fn v6_is_public(a: std::net::Ipv6Addr) -> bool {
    (a.segments()[0] & 0xe000) == 0x2000
}

/// 一段由十六进制数字、`:`、`.` 组成的文字，如果是公网地址就返回 true
fn is_public_addr(tok: &str) -> bool {
    match tok.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => v4_is_public(a),
        Ok(std::net::IpAddr::V6(a)) => v6_is_public(a),
        Err(_) => false,
    }
}

/// 导出系统日志 / 审计日志时的额外脱敏：公网 IPv6（地址或前缀）、公网 IPv4、DHCPv6 的 DUID。
/// 页面上看到的不脱敏（用户自己排查需要），只有导出（会发给别人）才隐藏。
/// 带前缀长度的写法（`2001:db8:10::/60`）保留 `/60`，看得出前缀有多大。
pub fn redact_export(text: &str) -> String {
    mask_duids(&mask_public_addrs(text))
}

fn mask_public_addrs(text: &str) -> String {
    let is_tok = |c: char| c.is_ascii_hexdigit() || c == ':' || c == '.';
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find(is_tok) {
        out.push_str(&rest[..start]);
        let tail = &rest[start..];
        let end = tail.find(|c: char| !is_tok(c)).unwrap_or(tail.len());
        let tok = &tail[..end];
        // 句末的 `.` `:` 不属于地址
        let trimmed = tok.trim_end_matches(['.', ':']);
        let core = if tok.parse::<std::net::IpAddr>().is_ok() { tok } else { trimmed };
        if !core.is_empty() && is_public_addr(core) {
            out.push_str(ADDR_MASK);
            out.push_str(&tok[core.len()..]);
        } else {
            out.push_str(tok);
        }
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// `DUID` 后面跟着的那串十六进制（可带 `:` `-`，至少 8 位）整串隐藏；`DUID-LLT` 之类的后缀保留
fn mask_duids(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if !lower[i..].starts_with("duid") {
            let ch = text[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let mut j = i + 4;
        // 可选的 -LLT / -EN / -LL / -UUID
        if b.get(j) == Some(&b'-') {
            let k = j + 1 + b[j + 1..].iter().take_while(|c| c.is_ascii_alphabetic()).count();
            if k > j + 1 {
                j = k;
            }
        }
        let mut k = j;
        while k < b.len() && matches!(b[k], b' ' | b'\t' | b':' | b'=') {
            k += 1;
        }
        let hex_len = b[k..].iter().take_while(|c| c.is_ascii_hexdigit() || **c == b':' || **c == b'-').count();
        let digits = b[k..k + hex_len].iter().filter(|c| c.is_ascii_hexdigit()).count();
        out.push_str(&text[i..k]);
        if digits >= 8 {
            out.push_str(ADDR_MASK);
            i = k + hex_len;
        } else {
            i = k;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q() -> JournalQuery {
        JournalQuery {
            source: LogSource::Pppoe,
            since_us: None,
            until_us: None,
            max_priority: 7,
            keyword: None,
            limit: 100,
            after_cursor: None,
        }
    }

    #[test]
    fn query_bounds() {
        assert!(check_query(&q()).is_ok());
        assert!(check_query(&JournalQuery { max_priority: 8, ..q() }).is_err());
        assert!(check_query(&JournalQuery { limit: 0, ..q() }).is_err());
        assert!(check_query(&JournalQuery { limit: MAX_JOURNAL_LIMIT + 1, ..q() }).is_err());
        assert!(check_query(&JournalQuery { keyword: Some("a\nb".into()), ..q() }).is_err());
        assert!(check_query(&JournalQuery { keyword: Some("x".repeat(65)), ..q() }).is_err());
        assert!(check_query(&JournalQuery { keyword: Some("--since=yesterday; rm -rf /".into()), ..q() }).is_ok());
        assert!(check_query(&JournalQuery { after_cursor: Some("s=ab;i=1;b=cd".into()), ..q() }).is_ok());
        assert!(check_query(&JournalQuery { after_cursor: Some("s=1 --flush".into()), ..q() }).is_err());
        assert!(check_query(&JournalQuery { since_us: Some(5), until_us: Some(4), ..q() }).is_err());
    }

    #[test]
    fn source_is_a_closed_enum() {
        assert!(serde_json::from_str::<LogSource>(r#""ssh""#).is_err());
        assert!(serde_json::from_str::<JournalQuery>(r#"{"source":"kernel","max_priority":7,"limit":1,"unit":"ssh"}"#).is_err());
    }

    #[test]
    fn journald_render_and_check() {
        assert_eq!(render_journald(&JournaldSpec { max_use_mb: None }), None);
        let t = render_journald(&JournaldSpec { max_use_mb: Some(200) }).unwrap();
        assert!(t.contains("SystemMaxUse=200M\n") && t.contains("RuntimeMaxUse=200M\n"));
        assert!(self_check_journald(&t).is_ok());
        assert!(self_check_journald("[Journal]\nStorage=none\n").is_err());
        assert!(self_check_journald("SystemMaxUse=1M\n").is_err());
        assert!(check_journald(&JournaldSpec { max_use_mb: Some(10) }).is_err());
        assert!(check_journald(&JournaldSpec { max_use_mb: Some(JOURNALD_MAX_MB + 1) }).is_err());
        assert!(check_journald(&JournaldSpec { max_use_mb: Some(200) }).is_ok());
    }

    #[test]
    fn redact_known_secrets_and_key_values() {
        let s = vec!["hunter2!".to_string()];
        assert_eq!(redact(r#"{"encryption_key":"fixture"}"#, &[]), r#"{"encryption_key":******}"#);
        assert_eq!(redact("got hunter2! from peer", &s), "got ****** from peer");
        assert_eq!(redact("password \"a b\\\"c\" noauth", &[]), "password ****** noauth");
        assert_eq!(redact("user=x password=abc&x=1", &[]), "user=x password=******&x=1");
        assert_eq!(redact(r#"{"password":"p@ss","user":"u"}"#, &[]), r#"{"password":******,"user":"u"}"#);
        assert_eq!(redact("PrivateKey = AAAA/BBB=", &[]), "PrivateKey = ******");
        assert_eq!(redact("Authorization: Bearer abc.def", &[]), "Authorization: ******");
        assert_eq!(redact("Cookie: ferrite_session=xyz; other=1", &[]), "Cookie: ******");
        assert_eq!(redact("TOKEN: 12345 ok", &[]), "TOKEN: ****** ok");
        assert_eq!(redact("password_hash=$argon2id$v=19", &[]), "password_hash=******");
        // 不是“键 + 分隔符 + 值”的写法不动
        assert_eq!(redact("Failed password for root from 1.2.3.4", &[]), "Failed password for root from 1.2.3.4");
        assert_eq!(redact("PAP authentication failed", &[]), "PAP authentication failed");
        assert_eq!(redact("  密码: Ab3xYz9Q", &[]), "  密码: ******");
        assert_eq!(redact("新密码：Ab3xYz9Q 已生效", &[]), "新密码：****** 已生效");
        assert_eq!(redact("修改密码", &[]), "修改密码");
        // 多行、中文、末尾换行都保留
        assert_eq!(redact("第一行 secret=甲乙\n第二行\n", &[]), "第一行 secret=******\n第二行\n");
    }

    #[test]
    fn export_hides_public_addresses_and_duids_but_keeps_private_ones() {
        let r = redact_export;
        assert_eq!(r("wan 203.0.113.9 up"), format!("wan {ADDR_MASK} up"));
        assert_eq!(r("lease 192.168.50.20 gw 10.64.0.1 cgnat 100.100.1.1 lo 127.0.0.1"), "lease 192.168.50.20 gw 10.64.0.1 cgnat 100.100.1.1 lo 127.0.0.1");
        // IPv6：全局地址和前缀隐藏，ULA、链路本地保留；前缀长度保留
        assert_eq!(r("got prefix 240e:1:2:3::/60 on pppoe-wan"), format!("got prefix {ADDR_MASK}/60 on pppoe-wan"));
        assert_eq!(r("addr 2001:db8:10:10:211:32ff:fe00:1."), format!("addr {ADDR_MASK}."));
        assert_eq!(r("ula fd12:3456:789a:1::1 ll fe80::1%eth0"), "ula fd12:3456:789a:1::1 ll fe80::1%eth0");
        assert_eq!(r("[240e::5]:443"), format!("[{ADDR_MASK}]:443"));
        // 不是地址的东西不动：MAC、版本号、普通单词
        assert_eq!(r("mac aa:bb:cc:dd:ee:ff systemd 257.1 pppd 2.5.2 added dead"), "mac aa:bb:cc:dd:ee:ff systemd 257.1 pppd 2.5.2 added dead");
        // DUID
        assert_eq!(r("DHCPv6 DUID: 00:03:00:01:aa:bb:cc:dd:ee:ff sent"), format!("DHCPv6 DUID: {ADDR_MASK} sent"));
        assert_eq!(r("duid=0001000123456789aabbccddeeff"), format!("duid={ADDR_MASK}"));
        assert_eq!(r("DUID-LL 00:03:00:01:aa:bb:cc:dd:ee:ff"), format!("DUID-LL {ADDR_MASK}"));
        assert_eq!(r("no duid configured"), "no duid configured");
        // 中文、多行不被破坏
        assert_eq!(r("前缀 240e::1 已变化\n旧 192.168.1.1"), format!("前缀 {ADDR_MASK} 已变化\n旧 192.168.1.1"));
    }
}
