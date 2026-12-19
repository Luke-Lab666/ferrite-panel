//! DDNS（动态域名）的意图配置与校验。
//!
//! DDNS 改的是服务商那边的域名记录，不动本机系统，所以由 panel 直接调用服务商的 HTTPS 接口完成。
//! 这里只放纯逻辑：配置模型、校验、各服务商的请求构造与签名（[`provider`]、[`sign`]）、地址筛选（[`addr`]）。

pub mod addr;
pub mod provider;
pub mod sign;

use serde::{Deserialize, Serialize};

use crate::wan::{Issue, error, warning};

/// 最多几条
pub const MAX_ENTRIES: usize = 8;
/// 外部查询间隔（分钟）
pub const MIN_INTERVAL_MIN: u32 = 1;
pub const MAX_INTERVAL_MIN: u32 = 60;
pub const DEFAULT_INTERVAL_MIN: u32 = 5;
/// 自定义查询地址最多几个
pub const MAX_QUERY_URLS: usize = 6;

/// 内置的外部查询地址（国内、国外各两个；IPv4 / IPv6 分开问，返回纯文本地址）
pub const DEFAULT_V4_QUERY: [&str; 4] =
    ["https://4.ipw.cn", "https://ipv4.ddnspod.com", "https://api.ipify.org", "https://ipv4.icanhazip.com"];
pub const DEFAULT_V6_QUERY: [&str; 4] =
    ["https://6.ipw.cn", "https://ipv6.ddnspod.com", "https://api6.ipify.org", "https://ipv6.icanhazip.com"];

/// 意图配置（ddns.toml）。含密钥，文件权限 0600，接口永远不返回密钥原文。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DdnsConfig {
    /// 外部查询的间隔（分钟）
    pub interval_min: u32,
    /// 自定义外部查询地址；空 = 用内置列表
    #[serde(default)]
    pub v4_query: Vec<String>,
    #[serde(default)]
    pub v6_query: Vec<String>,
    #[serde(default)]
    pub entries: Vec<Entry>,
}

impl Default for DdnsConfig {
    fn default() -> Self {
        Self { interval_min: DEFAULT_INTERVAL_MIN, v4_query: Vec::new(), v6_query: Vec::new(), entries: Vec::new() }
    }
}

impl DdnsConfig {
    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        toml::to_string(self)
    }
    pub fn from_toml(s: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(s)
    }
    pub fn v4_query_urls(&self) -> Vec<String> {
        if self.v4_query.is_empty() { DEFAULT_V4_QUERY.iter().map(|s| s.to_string()).collect() } else { self.v4_query.clone() }
    }
    pub fn v6_query_urls(&self) -> Vec<String> {
        if self.v6_query.is_empty() { DEFAULT_V6_QUERY.iter().map(|s| s.to_string()).collect() } else { self.v6_query.clone() }
    }
    /// 所有密钥（脱敏用）：原文，以及放进网址（百分号编码）、放进 JSON（转义）后的样子。
    /// 服务商的报错页常常回显请求网址，里面的密钥是编码过的，只按原文匹配会漏掉。
    pub fn secrets(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let embedded = self.entries.iter().filter_map(|e| match &e.provider {
            Provider::Custom(c) => Some(c.embedded_secrets()),
            _ => None,
        });
        let all = self.entries.iter().map(|e| e.provider.secrets()).chain(embedded).flatten();
        for s in all.filter(|s| !s.is_empty()) {
            let json = serde_json::to_string(&s).map(|j| j[1..j.len() - 1].to_string()).unwrap_or_default();
            for v in [sign::percent_encode(&s), json, s] {
                if !v.is_empty() && !out.contains(&v) {
                    out.push(v);
                }
            }
        }
        out
    }
}

/// 两个 URL 是否同一站点（协议 + 主机 + 端口）；解析不了按不同处理
fn same_origin(a: &str, b: &str) -> bool {
    match (url::Url::parse(a.trim()), url::Url::parse(b.trim())) {
        (Ok(x), Ok(y)) => x.origin().is_tuple() && x.origin() == y.origin(),
        _ => false,
    }
}

/// 地址从哪来
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddrSource {
    /// 读 WAN 网卡上的地址
    Wan,
    /// 向外部查询网站问
    External,
    /// 局域网里某台设备：当前 LAN 前缀 + 设备地址的后 64 位（只用于 IPv6，见 [`Entry::device`]）
    LanDevice,
}

/// IPv4 / IPv6
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    V4,
    V6,
}

impl Family {
    /// DNS 记录类型
    pub fn record_type(self) -> &'static str {
        match self {
            Family::V4 => "A",
            Family::V6 => "AAAA",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Family::V4 => "v4",
            Family::V6 => "v6",
        }
    }
}

/// 一条 DDNS
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// 显示名（唯一）
    pub name: String,
    pub enabled: bool,
    /// 根域名，比如 example.com（DuckDNS 固定 duckdns.org，自定义 URL 可留空）
    #[serde(default)]
    pub zone: String,
    /// 主机记录，比如 home；`@` 表示根域名本身（DuckDNS 填子域名）
    #[serde(default)]
    pub host: String,
    pub ipv4: bool,
    pub ipv6: bool,
    pub v4_source: AddrSource,
    pub v6_source: AddrSource,
    /// IPv6 来源是“局域网设备”时，设备地址的后 64 位（形如 `::211:32ff:fe00:1`，填完整地址也行，只取后 64 位）。
    /// 记录的 AAAA 就是“LAN 当前的公网前缀 + 这 64 位”，运营商换前缀后跟着变。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub device: String,
    pub provider: Provider,
}

impl Entry {
    /// 完整域名
    pub fn fqdn(&self) -> String {
        if let Provider::Duckdns { .. } = self.provider {
            return format!("{}.duckdns.org", self.host);
        }
        if self.host.is_empty() || self.host == "@" { self.zone.clone() } else { format!("{}.{}", self.host, self.zone) }
    }

    pub fn families(&self) -> Vec<Family> {
        let mut v = Vec::new();
        if self.ipv4 {
            v.push(Family::V4);
        }
        if self.ipv6 {
            v.push(Family::V6);
        }
        v
    }

    pub fn source(&self, f: Family) -> AddrSource {
        match f {
            Family::V4 => self.v4_source,
            Family::V6 => self.v6_source,
        }
    }

    /// 这条“指向哪里”的标识：服务商 + 域名。改了它，以前的更新记录就不算数了（会重新核对一次）。
    /// 自定义 URL 没填域名时用更新地址模板的摘要区分（模板里可能直接写着密钥，所以不存原文）。
    pub fn target_key(&self) -> String {
        match &self.provider {
            Provider::Custom(c) if self.fqdn().is_empty() => format!("custom:#{}", &sign::sha256_hex(c.url.trim().as_bytes())[..16]),
            _ => format!("{}:{}", self.provider.kind(), self.fqdn()),
        }
    }
}

/// 服务商。密钥字段名只用 token / secret（审计摘要据此只写“已设置 / 已修改”）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Provider {
    /// API Token（只给 Zone.DNS 编辑权限）
    Cloudflare { token: String },
    /// 阿里云 AccessKey ID / Secret
    Aliyun { key_id: String, secret: String },
    /// 腾讯云 API 3.0 SecretId / SecretKey
    Dnspod { key_id: String, secret: String },
    Duckdns { token: String },
    Custom(CustomProvider),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomProvider {
    /// 地址模板，可用 {ip} {ipv4} {ipv6} {domain} {secret}
    pub url: String,
    pub method: HttpMethod,
    /// POST 的请求体模板（同样可用占位符）；GET 时忽略
    #[serde(default)]
    pub body: String,
    /// 响应里必须包含的关键字；空 = 只看 2xx
    #[serde(default)]
    pub success_keyword: String,
    /// 填进 {secret} 的密钥（这样它会被脱敏）
    #[serde(default)]
    pub secret: String,
    /// 允许 http（密钥会明文传输）
    #[serde(default)]
    pub allow_http: bool,
}

/// 查询参数名里出现这些片段就当作密钥（不区分大小写）
const SECRET_PARAM_HINTS: [&str; 7] = ["key", "token", "secret", "pass", "pwd", "auth", "sign"];

/// 回传前端时替换内嵌密钥用的掩码
pub const MASK: &str = "******";

impl CustomProvider {
    /// 地址里直接写的密钥的位置（字节区间）：`用户:口令@` 的口令，以及名字像密钥、
    /// 值里没有占位符的查询参数。这些值不经 `{secret}`，原本不会被脱敏。
    fn embedded_spans(&self) -> Vec<std::ops::Range<usize>> {
        let u = &self.url;
        let mut out = Vec::new();
        let Some(scheme_end) = u.find("://").map(|i| i + 3) else { return out };
        let auth_end = u[scheme_end..].find(['/', '?', '#']).map_or(u.len(), |i| scheme_end + i);
        if let Some(at) = u[scheme_end..auth_end].rfind('@').map(|i| scheme_end + i)
            && let Some(colon) = u[scheme_end..at].find(':').map(|i| scheme_end + i)
            && colon + 1 < at
        {
            out.push(colon + 1..at);
        }
        let Some(q) = u.find('?') else { return out };
        let end = u[q..].find('#').map_or(u.len(), |i| q + i);
        let mut pos = q + 1;
        for part in u[q + 1..end].split('&') {
            if let Some(eq) = part.find('=') {
                let (name, value) = (part[..eq].to_ascii_lowercase(), &part[eq + 1..]);
                if !value.is_empty() && !value.contains('{') && SECRET_PARAM_HINTS.iter().any(|h| name.contains(h)) {
                    out.push(pos + eq + 1..pos + part.len());
                }
            }
            pos += part.len() + 1;
        }
        out
    }

    pub fn embedded_secrets(&self) -> Vec<String> {
        self.embedded_spans().into_iter().map(|r| self.url[r].to_string()).filter(|v| v != MASK).collect()
    }

    /// 把地址里直接写的密钥换成掩码（返回给前端前用）
    pub fn mask_embedded(&mut self) {
        for r in self.embedded_spans().into_iter().rev() {
            self.url.replace_range(r, MASK);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
}

impl Provider {
    pub fn kind(&self) -> &'static str {
        match self {
            Provider::Cloudflare { .. } => "cloudflare",
            Provider::Aliyun { .. } => "aliyun",
            Provider::Dnspod { .. } => "dnspod",
            Provider::Duckdns { .. } => "duckdns",
            Provider::Custom(_) => "custom",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Provider::Cloudflare { .. } => "Cloudflare",
            Provider::Aliyun { .. } => "阿里云",
            Provider::Dnspod { .. } => "DNSPod",
            Provider::Duckdns { .. } => "DuckDNS",
            Provider::Custom(_) => "自定义 URL",
        }
    }

    pub fn secrets(&self) -> Vec<String> {
        match self {
            Provider::Cloudflare { token } | Provider::Duckdns { token } => vec![token.clone()],
            Provider::Aliyun { secret, .. } | Provider::Dnspod { secret, .. } => vec![secret.clone()],
            Provider::Custom(c) => vec![c.secret.clone()],
        }
    }

    /// 能不能先查询记录当前的值（DuckDNS 和自定义 URL 只能直接写）
    pub fn can_query(&self) -> bool {
        matches!(self, Provider::Cloudflare { .. } | Provider::Aliyun { .. } | Provider::Dnspod { .. })
    }

    /// 把“留空 = 不改”的密钥用旧配置补上（同一条、同一服务商时）
    pub fn keep_secrets_from(&mut self, old: &Provider) {
        match (self, old) {
            (Provider::Cloudflare { token: t }, Provider::Cloudflare { token: o })
            | (Provider::Duckdns { token: t }, Provider::Duckdns { token: o })
                if t.is_empty() =>
            {
                t.clone_from(o)
            }
            // 换了密钥 ID 就必须重新填密钥，不把旧密钥配给新 ID
            (Provider::Aliyun { key_id: k, secret: s }, Provider::Aliyun { key_id: ok, secret: o })
            | (Provider::Dnspod { key_id: k, secret: s }, Provider::Dnspod { key_id: ok, secret: o })
                if s.is_empty() && k == ok =>
            {
                s.clone_from(o)
            }
            // 更新地址换了站点（协议、主机、端口任一不同）就必须重新填，旧密钥不会发到新站点
            (Provider::Custom(c), Provider::Custom(o)) if c.secret.is_empty() && same_origin(&c.url, &o.url) => {
                c.secret.clone_from(&o.secret)
            }
            _ => {}
        }
    }

    /// 把密钥换成空串（返回给前端时用）
    pub fn without_secrets(&self) -> Provider {
        let mut p = self.clone();
        match &mut p {
            Provider::Cloudflare { token } | Provider::Duckdns { token } => token.clear(),
            Provider::Aliyun { secret, .. } | Provider::Dnspod { secret, .. } => secret.clear(),
            Provider::Custom(c) => c.secret.clear(),
        }
        p
    }
}

// ───────────── 校验 ─────────────

/// 自定义 URL 里允许的占位符
pub const PLACEHOLDERS: [&str; 5] = ["{ip}", "{ipv4}", "{ipv6}", "{domain}", "{secret}"];

fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// 域名的一段：1～63 个字符，字母数字和 `-`，不以 `-` 开头结尾
fn valid_label(l: &str) -> bool {
    (1..=63).contains(&l.len())
        && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !l.starts_with('-')
        && !l.ends_with('-')
}

/// 根域名：至少两段，总长 ≤ 253，小写
pub fn valid_zone(z: &str) -> bool {
    z.len() <= 253 && z.split('.').count() >= 2 && z.split('.').all(valid_label)
}

/// 主机记录：`@`，或一段或多段，第一段可以是 `*`（泛解析）
pub fn valid_host(h: &str) -> bool {
    if h == "@" {
        return true;
    }
    h.len() <= 200 && h.split('.').enumerate().all(|(i, l)| (i == 0 && l == "*") || valid_label(l))
}

/// 密钥类字段：非空、不超过 256、没有空白和控制字符
fn valid_secret(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn valid_key_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// 查询地址：https，能解析，不超过 200 个字符
fn valid_query_url(u: &str) -> bool {
    u.len() <= 200 && !has_control(u) && u.starts_with("https://") && url::Url::parse(u).is_ok_and(|x| x.host_str().is_some())
}

/// 模板里出现的 `{...}` 都得是认识的占位符
/// 形如 `{字母数字下划线}` 的才算占位符，必须是认识的（防止 {ip4} 这种笔误）；
/// 其他花括号（比如 JSON 请求体自己的 `{"a":1}`）原样保留。
fn unknown_placeholder(t: &str) -> Option<String> {
    let mut rest = t;
    while let Some(i) = rest.find('{') {
        let after = &rest[i + 1..];
        let name_len = after.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(after.len());
        if name_len > 0 && after[name_len..].starts_with('}') {
            let ph = &rest[i..i + name_len + 2];
            if !PLACEHOLDERS.contains(&ph) {
                return Some(ph.to_string());
            }
        }
        rest = after;
    }
    None
}

pub fn validate(cfg: &DdnsConfig) -> Vec<Issue> {
    let mut out = Vec::new();
    if !(MIN_INTERVAL_MIN..=MAX_INTERVAL_MIN).contains(&cfg.interval_min) {
        out.push(error(format!("外部查询间隔必须是 {MIN_INTERVAL_MIN}～{MAX_INTERVAL_MIN} 分钟")));
    }
    for (what, list) in [("IPv4", &cfg.v4_query), ("IPv6", &cfg.v6_query)] {
        if list.len() > MAX_QUERY_URLS {
            out.push(error(format!("{what} 外部查询地址最多 {MAX_QUERY_URLS} 个")));
        }
        for u in list {
            if !valid_query_url(u) {
                out.push(error(format!("{what} 外部查询地址不对（必须是 https:// 开头的完整网址）：{}", u.chars().take(60).collect::<String>())));
            }
        }
    }
    if cfg.entries.len() > MAX_ENTRIES {
        out.push(error(format!("最多 {MAX_ENTRIES} 条")));
    }
    let mut names = std::collections::HashSet::new();
    let mut targets = std::collections::HashSet::new();
    for e in &cfg.entries {
        let n = if e.name.trim().is_empty() { "（未命名）".to_string() } else { e.name.clone() };
        let err = |m: String| error(format!("「{n}」：{m}"));
        if e.name.trim().is_empty() || e.name.chars().count() > 32 || has_control(&e.name) {
            out.push(err("名称不能为空，最长 32 个字符".into()));
        } else if !names.insert(e.name.clone()) {
            out.push(err("名称重复".into()));
        }
        if !e.ipv4 && !e.ipv6 {
            out.push(err("IPv4 和 IPv6 至少选一个".into()));
        }
        if e.ipv4 && e.v4_source == AddrSource::LanDevice {
            out.push(err("“局域网设备”只能用于 IPv6：IPv4 的设备在 NAT 后面，没有自己的公网地址".into()));
        }
        if e.ipv6 && e.v6_source == AddrSource::LanDevice && crate::ipv6::parse_iid(&e.device).is_none() {
            out.push(err("IPv6 来源选了“局域网设备”，请填设备地址的后 64 位，形如 ::211:32ff:fe00:1".into()));
        }
        match &e.provider {
            Provider::Duckdns { token } => {
                if !(e.zone.is_empty() || e.zone == "duckdns.org") {
                    out.push(err("DuckDNS 不用填根域名".into()));
                }
                if !e.host.split('.').all(valid_label) || e.host.is_empty() {
                    out.push(err("DuckDNS 子域名只能用小写字母、数字和 -（填 myhome，不要带 .duckdns.org）".into()));
                }
                if !valid_secret(token) {
                    out.push(err("请填写 DuckDNS Token".into()));
                }
                if e.ipv6 && !e.ipv4 {
                    out.push(warning(format!(
                        "「{n}」：DuckDNS 只更新 IPv6 时，它会顺便把 IPv4 记录改成请求来源的地址（这是 DuckDNS 的行为）"
                    )));
                }
            }
            Provider::Custom(c) => {
                if !e.zone.is_empty() && !valid_zone(&e.zone) {
                    out.push(err("根域名格式不对".into()));
                }
                if !e.host.is_empty() && !valid_host(&e.host) {
                    out.push(err("主机记录格式不对".into()));
                }
                validate_custom(c, &err, &mut out, &n);
            }
            p => {
                if !valid_zone(&e.zone) {
                    out.push(err("根域名格式不对（比如 example.com，只能用小写字母、数字、- 和 .）".into()));
                }
                if !valid_host(&e.host) {
                    out.push(err("主机记录格式不对（比如 home；@ 表示根域名本身；* 表示泛解析）".into()));
                }
                match p {
                    Provider::Cloudflare { token } if !valid_secret(token) => out.push(err("请填写 Cloudflare API Token".into())),
                    Provider::Aliyun { key_id, secret } | Provider::Dnspod { key_id, secret } => {
                        if !valid_key_id(key_id) {
                            out.push(err("AccessKey ID / SecretId 格式不对".into()));
                        }
                        if !valid_secret(secret) {
                            out.push(err("请填写 AccessKey Secret / SecretKey".into()));
                        }
                    }
                    _ => {}
                }
            }
        }
        if e.enabled && !targets.insert(e.target_key()) {
            out.push(err("和另一条启用的配置更新的是同一个域名，会互相覆盖".into()));
        }
    }
    out
}

fn validate_custom(c: &CustomProvider, err: &dyn Fn(String) -> Issue, out: &mut Vec<Issue>, n: &str) {
    let lower = c.url.to_ascii_lowercase();
    if c.url.len() > 1000 || has_control(&c.url) {
        out.push(err("更新地址太长或含有换行等控制字符".into()));
        return;
    }
    if lower.starts_with("http://") {
        if !c.allow_http {
            out.push(err("更新地址是 http://，密钥会明文传输；确实要用请勾选「允许 http」".into()));
        } else {
            out.push(warning(format!("「{n}」：更新地址是 http://，密钥会明文传输")));
        }
    } else if !lower.starts_with("https://") {
        out.push(err("更新地址必须以 https:// 开头".into()));
    }
    if !c.embedded_spans().is_empty() {
        out.push(err("更新地址里直接写了密钥或口令，请把它填进「密钥」栏，地址里改写 {secret}".into()));
    }
    // 占位符换成样例值后必须是合法网址
    let sample = provider::fill_template(&c.url, &provider::TemplateVars::sample(), provider::Escape::Url);
    if !url::Url::parse(&sample).is_ok_and(|u| u.host_str().is_some()) {
        out.push(err("更新地址格式不对".into()));
    }
    if c.body.len() > 2000 || has_control(&c.body.replace(['\n', '\r', '\t'], "")) {
        out.push(err("请求体太长或含有控制字符".into()));
    }
    for t in [&c.url, &c.body] {
        if let Some(ph) = unknown_placeholder(t) {
            out.push(err(format!("不认识的占位符 {ph}（只能用 {}）", PLACEHOLDERS.join(" "))));
        }
    }
    let all = format!("{}{}", c.url, if c.method == HttpMethod::Post { c.body.as_str() } else { "" });
    if all.contains("{secret}") && !valid_secret(&c.secret) {
        out.push(err("模板里用了 {secret}，请填写密钥".into()));
    }
    if !c.secret.is_empty() && !all.contains("{secret}") {
        out.push(warning(format!("「{n}」：填了密钥但模板里没有用 {{secret}}")));
    }
    if !(all.contains("{ip}") || all.contains("{ipv4}") || all.contains("{ipv6}")) {
        out.push(warning(format!("「{n}」：模板里没有 {{ip}}，服务商只能按请求来源判断地址")));
    }
    if c.success_keyword.chars().count() > 64 || has_control(&c.success_keyword) {
        out.push(err("成功关键字最长 64 个字符".into()));
    }
}

#[cfg(test)]
mod tests;
