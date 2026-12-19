//! 运行配置：全部来自环境变量，带安全的默认值。

use std::{net::SocketAddr, path::PathBuf};

#[derive(Debug, Clone)]
pub struct Config {
    /// 监听地址。默认仅本机回环，不对局域网暴露。
    pub listen: SocketAddr,
    /// 显式配置的本机 HTTPS 反向代理。未配置时沿用原生 HTTP/HTTPS。
    pub proxy: Option<std::sync::Arc<crate::proxy::TrustedProxy>>,
    /// 数据目录（SQLite 数据库放这里）。
    pub data_dir: PathBuf,
    /// HTTP 监听下发的会话 cookie 是否也带 Secure（`FERRITE_COOKIE_SECURE=1`，默认否）。
    /// 走 HTTPS 的响应总是带 Secure；HTTPS 确认后 HTTP 只做跳转，不会再在 HTTP 上登录。
    /// 默认不带，是为了开 HTTPS 之前还能用 http://路由器IP 登录进来设置。
    pub cookie_secure: bool,
    /// agent 监听的 Unix socket 路径。agent 不在（没启动，或没在这台机器上）时，
    /// 所有“应用变更”类接口都会明确报错，而不是假装成功。
    pub agent_socket: PathBuf,
    /// DDNS 的运行参数（正式使用都是默认值；测试时可以指向假服务商）
    pub ddns: DdnsEnv,
}

/// DDNS 的运行参数。
#[derive(Debug, Clone)]
pub struct DdnsEnv {
    /// 各服务商接口地址。`FERRITE_DDNS_ENDPOINTS=cloudflare=https://…,aliyun=…`（只用于实验环境的假服务商）
    pub endpoints: ferrite_core::ddns::provider::Endpoints,
    /// 额外信任的根证书（PEM）。`FERRITE_DDNS_CA_FILE`，同样只用于实验环境
    pub extra_ca: Option<PathBuf>,
    /// 测试用：从 `<目录>/<网卡>.json` 读 `ip -j addr` 的输出，不真的执行 ip 命令
    pub fake_ip_dir: Option<PathBuf>,
    /// 后台检查的节拍
    pub tick: std::time::Duration,
}

impl Default for DdnsEnv {
    fn default() -> Self {
        Self {
            endpoints: Default::default(),
            extra_ca: None,
            fake_ip_dir: None,
            tick: std::time::Duration::from_secs(30),
        }
    }
}

impl DdnsEnv {
    fn from_env() -> Self {
        let mut d = Self::default();
        if let Ok(v) = std::env::var("FERRITE_DDNS_ENDPOINTS") {
            for kv in v.split(',') {
                let Some((k, url)) = kv.split_once('=') else { continue };
                let url = url.trim().trim_end_matches('/').to_string();
                match k.trim() {
                    "cloudflare" => d.endpoints.cloudflare = url,
                    "aliyun" => d.endpoints.aliyun = url,
                    "dnspod" => d.endpoints.dnspod = url,
                    "duckdns" => d.endpoints.duckdns = url,
                    _ => {}
                }
            }
        }
        d.extra_ca = std::env::var("FERRITE_DDNS_CA_FILE").ok().map(PathBuf::from);
        d
    }

    /// 不是正式服务商地址时启动日志要提醒
    pub fn is_overridden(&self) -> bool {
        self.endpoints != ferrite_core::ddns::provider::Endpoints::default() || self.extra_ca.is_some()
    }
}

impl Config {
    pub fn from_env() -> Self {
        let listen = std::env::var("FERRITE_LISTEN")
            .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
            .parse()
            .expect("FERRITE_LISTEN 格式应为 IP:端口，例如 127.0.0.1:8080");
        let data_dir = std::env::var("FERRITE_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("data"));
        let cookie_secure = std::env::var("FERRITE_COOKIE_SECURE").is_ok_and(|v| v == "1");
        let agent_socket = std::env::var("FERRITE_AGENT_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(ferrite_proto::DEFAULT_AGENT_SOCKET));
        let proxy = crate::proxy::TrustedProxy::from_env(listen).expect("可信反向代理配置无效");
        Self { listen, proxy, data_dir, cookie_secure, agent_socket, ddns: DdnsEnv::from_env() }
    }
}

/// 面板进程能不能监听 1024 以下的端口（root，或者 systemd 给了 CAP_NET_BIND_SERVICE）。
/// 只在第一次调用时读 /proc/self/status，之后用缓存。非 Linux（开发机）一律视为不能。
pub fn low_ports() -> bool {
    static CACHE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *CACHE.get_or_init(|| std::fs::read_to_string("/proc/self/status").is_ok_and(|s| has_bind_cap(&s)))
}

/// 从 /proc/self/status 的 CapEff 行判断有没有 CAP_NET_BIND_SERVICE（第 10 位）
fn has_bind_cap(status: &str) -> bool {
    const CAP_NET_BIND_SERVICE: u32 = 10;
    status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .is_some_and(|bits| bits >> CAP_NET_BIND_SERVICE & 1 == 1)
}

#[cfg(test)]
mod tests {
    use super::has_bind_cap;

    #[test]
    fn reads_bind_capability() {
        assert!(has_bind_cap("Name:\tx\nCapEff:\t0000000000000400\n"));
        assert!(has_bind_cap("CapEff:\t000001ffffffffff\n"), "root 有全部能力");
        assert!(!has_bind_cap("CapEff:\t0000000000000000\n"));
        assert!(!has_bind_cap("CapEff:\tzz\n"));
        assert!(!has_bind_cap("Name:\tx\n"));
    }
}
