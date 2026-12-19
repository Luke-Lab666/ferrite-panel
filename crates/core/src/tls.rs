//! 面板 HTTPS 的配置：模式（关 / 本地 CA / Cloudflare ACME）、域名、端口，以及校验。
//!
//! HTTPS 只和 panel 自己有关（证书放在 panel 的数据目录，panel 自己监听），不经过 agent。
//! Passkey 依赖它：RP ID 就是这里的域名，来源（origin）就是 `https://域名:端口`。

use serde::{Deserialize, Serialize};

use crate::wan::{Issue, error, warning};

/// 默认的 HTTPS 端口：普通用户能监听（不需要 root）。正式部署时面板有绑低端口的权限，建议用 443（见 [`suggested_port`]）
pub const DEFAULT_PORT: u16 = 8443;
/// 本地 CA 模式的默认域名（DNS 模块里已经有 ferrite.lan 的 A / AAAA 记录）
pub const DEFAULT_LOCAL_DOMAIN: &str = "ferrite.lan";

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    /// 只用 HTTP（Passkey 不可用）
    #[default]
    Off,
    /// 路由器自己生成一个只能给本域名签证书的 CA，各设备手动信任它
    LocalCa,
    /// 用 Cloudflare 托管的域名，通过 ACME DNS 验证向 Let's Encrypt 申请证书
    AcmeCloudflare,
}

impl TlsMode {
    pub fn label(self) -> &'static str {
        match self {
            TlsMode::Off => "关闭",
            TlsMode::LocalCa => "本地 CA",
            TlsMode::AcmeCloudflare => "Cloudflare 域名证书",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AcmeCfg {
    /// 联系邮箱（证书快到期时 Let's Encrypt 会发提醒）；可以留空
    #[serde(default)]
    pub email: String,
    /// Cloudflare API 令牌（只需要这个域名的“DNS 编辑”权限）。密钥，读取配置时不返回
    #[serde(default)]
    pub token: String,
    /// 申请通配符证书 `*.上一级域名`：证书透明日志里看不到具体主机名
    #[serde(default = "yes")]
    pub wildcard: bool,
}

fn yes() -> bool {
    true
}

impl Default for AcmeCfg {
    fn default() -> Self {
        Self { email: String::new(), token: String::new(), wildcard: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub mode: TlsMode,
    /// 访问面板用的域名（Passkey 的 RP ID）。关闭时可以留空
    #[serde(default)]
    pub domain: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub acme: AcmeCfg,
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self { mode: TlsMode::Off, domain: DEFAULT_LOCAL_DOMAIN.into(), port: DEFAULT_PORT, acme: AcmeCfg::default() }
    }
}

impl TlsConfig {
    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }

    pub fn from_toml(s: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(s)
    }

    /// 统一写法：域名小写、去掉首尾空白和末尾的点
    pub fn normalized(mut self) -> Self {
        self.domain = self.domain.trim().trim_end_matches('.').to_ascii_lowercase();
        self.acme.email = self.acme.email.trim().to_string();
        self.acme.token = self.acme.token.trim().to_string();
        self
    }

    pub fn enabled(&self) -> bool {
        self.mode != TlsMode::Off
    }

    /// 浏览器地址栏里的来源：`https://域名`，端口不是 443 时带上端口
    pub fn origin(&self) -> String {
        if self.port == 443 { format!("https://{}", self.domain) } else { format!("https://{}:{}", self.domain, self.port) }
    }

    /// 证书里要写的域名
    pub fn cert_names(&self) -> Vec<String> {
        match self.mode {
            TlsMode::AcmeCloudflare if self.acme.wildcard => vec![format!("*.{}", parent(&self.domain))],
            _ => vec![self.domain.clone()],
        }
    }

    /// ACME DNS 验证要加 TXT 记录的名字（通配符证书验证的是上一级域名）
    pub fn challenge_name(&self) -> String {
        let base = if self.acme.wildcard { parent(&self.domain) } else { self.domain.as_str() };
        format!("_acme-challenge.{base}")
    }

    pub fn secrets(&self) -> Vec<String> {
        if self.acme.token.is_empty() { Vec::new() } else { vec![self.acme.token.clone()] }
    }

    /// 返回给前端的样子：去掉令牌
    pub fn without_secrets(&self) -> TlsConfig {
        let mut c = self.clone();
        c.acme.token.clear();
        c
    }

    /// 保存时令牌留空 = 沿用已保存的
    pub fn keep_secrets_from(&mut self, old: &TlsConfig) {
        if self.acme.token.is_empty() {
            self.acme.token = old.acme.token.clone();
        }
    }
}

/// 去掉第一段（`router.home.example.com` → `home.example.com`）
pub fn parent(domain: &str) -> &str {
    domain.split_once('.').map_or(domain, |(_, rest)| rest)
}

/// 域名的一段：1～63 个字符，小写字母数字和 `-`，不以 `-` 开头结尾
fn valid_label(l: &str) -> bool {
    (1..=63).contains(&l.len())
        && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !l.starts_with('-')
        && !l.ends_with('-')
}

/// 至少两段的域名，总长 ≤ 253，最后一段不能全是数字（防止把 IP 当域名）
pub fn valid_domain(d: &str) -> bool {
    d.len() <= 253
        && d.split('.').count() >= 2
        && d.split('.').all(valid_label)
        && !d.rsplit('.').next().is_some_and(|t| t.bytes().all(|b| b.is_ascii_digit()))
}

/// 只在局域网里有效的后缀：公共 CA 不会给它们签证书
pub fn is_private_suffix(d: &str) -> bool {
    [".lan", ".local", ".home.arpa", ".internal", ".localhost", ".home", ".corp", ".test", ".invalid"]
        .iter()
        .any(|s| d.ends_with(s) || d == &s[1..])
}

fn valid_email(e: &str) -> bool {
    e.len() <= 254
        && !e.chars().any(|c| c.is_whitespace() || c.is_control())
        && e.split_once('@').is_some_and(|(u, d)| !u.is_empty() && valid_domain(&d.to_ascii_lowercase()))
}

fn valid_token(t: &str) -> bool {
    (20..=256).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// 建议的 HTTPS 端口：面板能监听 1024 以下端口（正式部署，systemd 给了 CAP_NET_BIND_SERVICE）时用 443
pub fn suggested_port(low_ports: bool) -> u16 {
    if low_ports { 443 } else { DEFAULT_PORT }
}

/// 校验。`http_port` 是面板 HTTP 监听的端口（不能和它撞）；
/// `low_ports` 表示面板进程能不能监听 1024 以下的端口
pub fn validate(cfg: &TlsConfig, http_port: u16, low_ports: bool) -> Vec<Issue> {
    let mut out = Vec::new();
    if cfg.mode == TlsMode::Off {
        return out;
    }
    if !valid_domain(&cfg.domain) {
        out.push(error("域名不对：至少两段，只能用小写字母、数字和 -（例如 ferrite.lan 或 router.home.example.com）"));
    }
    if cfg.port == 0 {
        out.push(error("端口不能是 0"));
    } else if cfg.port < 1024 && !low_ports {
        out.push(error("端口必须是 1024～65535：面板没有监听 1024 以下端口的权限（用安装器正式部署后才能用 443）"));
    } else if cfg.port == http_port {
        out.push(error(format!("HTTPS 端口不能和 HTTP 端口（{http_port}）相同")));
    }
    match cfg.mode {
        TlsMode::Off => {}
        TlsMode::LocalCa => {
            if !is_private_suffix(&cfg.domain) {
                out.push(warning("本地 CA 建议用只在局域网有效的域名（例如 ferrite.lan），用公网域名会和真实的网站冲突"));
            }
        }
        TlsMode::AcmeCloudflare => {
            if is_private_suffix(&cfg.domain) {
                out.push(error("Cloudflare 证书要用你在 Cloudflare 上托管的公网域名，.lan / .local 这类域名申请不了"));
            }
            if cfg.acme.wildcard && cfg.domain.split('.').count() < 3 {
                out.push(error("通配符证书要求域名至少三段（例如 router.home.example.com，证书是 *.home.example.com）"));
            }
            if !valid_token(&cfg.acme.token) {
                out.push(error("请填写 Cloudflare API 令牌（只需要这个域名的「DNS 编辑」权限）"));
            }
            if !cfg.acme.email.is_empty() && !valid_email(&cfg.acme.email) {
                out.push(error("邮箱格式不对（可以留空）"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wan::has_errors;

    fn acme(domain: &str) -> TlsConfig {
        TlsConfig {
            mode: TlsMode::AcmeCloudflare,
            domain: domain.into(),
            port: 8443,
            acme: AcmeCfg { email: String::new(), token: "a".repeat(40), wildcard: true },
        }
    }

    #[test]
    fn local_ca_defaults_are_valid() {
        let c = TlsConfig { mode: TlsMode::LocalCa, ..Default::default() };
        assert!(validate(&c, 8080, false).is_empty(), "{:?}", validate(&c, 8080, false));
        assert_eq!(c.origin(), "https://ferrite.lan:8443");
        assert_eq!(c.cert_names(), vec!["ferrite.lan"]);
        assert_eq!(TlsConfig { port: 443, ..c }.origin(), "https://ferrite.lan");
    }

    #[test]
    fn rejects_bad_domain_and_port() {
        for d in ["ferrite", "Ferrite.lan", "a..lan", "-a.lan", "192.168.50.1", "a b.lan", "a.lan\nx"] {
            let c = TlsConfig { mode: TlsMode::LocalCa, domain: d.into(), ..Default::default() };
            assert!(has_errors(&validate(&c, 8080, false)), "{d}");
        }
        for p in [80, 443, 1023, 8080] {
            let c = TlsConfig { mode: TlsMode::LocalCa, port: p, ..Default::default() };
            assert!(has_errors(&validate(&c, 8080, false)), "{p}");
        }
        // 有低端口权限时 443 可以，但仍不能和 HTTP 端口撞、不能是 0
        let c = TlsConfig { mode: TlsMode::LocalCa, port: 443, ..Default::default() };
        assert!(!has_errors(&validate(&c, 80, true)));
        for p in [0, 80] {
            let c = TlsConfig { mode: TlsMode::LocalCa, port: p, ..Default::default() };
            assert!(has_errors(&validate(&c, 80, true)), "{p}");
        }
        assert_eq!((suggested_port(true), suggested_port(false)), (443, 8443));
        // 关闭时什么都不查
        assert!(validate(&TlsConfig { domain: "bad".into(), ..Default::default() }, 8080, false).is_empty());
    }

    #[test]
    fn acme_rules() {
        let c = acme("router.home.example.com");
        assert!(validate(&c, 8080, false).is_empty());
        assert_eq!(c.cert_names(), vec!["*.home.example.com"]);
        assert_eq!(c.challenge_name(), "_acme-challenge.home.example.com");
        let single = TlsConfig { acme: AcmeCfg { wildcard: false, ..c.acme.clone() }, ..c.clone() };
        assert_eq!(single.cert_names(), vec!["router.home.example.com"]);
        assert_eq!(single.challenge_name(), "_acme-challenge.router.home.example.com");
        assert!(has_errors(&validate(&acme("router.lan"), 8080, false)), "私有后缀不能申请公网证书");
        assert!(has_errors(&validate(&acme("example.com"), 8080, false)), "通配符需要三段");
        let no_token = TlsConfig { acme: AcmeCfg { token: String::new(), ..c.acme.clone() }, ..c.clone() };
        assert!(has_errors(&validate(&no_token, 8080, false)));
        let bad_token = TlsConfig { acme: AcmeCfg { token: format!("{}\nx", "a".repeat(30)), ..c.acme.clone() }, ..c.clone() };
        assert!(has_errors(&validate(&bad_token, 8080, false)));
        let bad_mail = TlsConfig { acme: AcmeCfg { email: "x@".into(), ..c.acme.clone() }, ..c.clone() };
        assert!(has_errors(&validate(&bad_mail, 8080, false)));
        let good_mail = TlsConfig { acme: AcmeCfg { email: "me@example.com".into(), ..c.acme.clone() }, ..c };
        assert!(!has_errors(&validate(&good_mail, 8080, false)));
    }

    #[test]
    fn secrets_are_kept_and_hidden() {
        let old = acme("router.home.example.com");
        assert_eq!(old.without_secrets().acme.token, "");
        let mut new = old.without_secrets();
        new.keep_secrets_from(&old);
        assert_eq!(new, old);
        assert_eq!(old.secrets(), vec!["a".repeat(40)]);
    }

    #[test]
    fn toml_roundtrip_and_unknown_fields() {
        let c = acme("router.home.example.com");
        assert_eq!(TlsConfig::from_toml(&c.to_toml().unwrap()).unwrap(), c);
        assert!(TlsConfig::from_toml("mode = \"local_ca\"\nevil = 1\n").is_err());
        let min = TlsConfig::from_toml("mode = \"local_ca\"\ndomain = \"ferrite.lan\"\n").unwrap();
        assert_eq!((min.port, min.acme.wildcard), (8443, true));
    }

    #[test]
    fn normalizes_input() {
        let c = TlsConfig { mode: TlsMode::LocalCa, domain: " Ferrite.LAN. ".into(), ..Default::default() }.normalized();
        assert_eq!(c.domain, "ferrite.lan");
    }
}
