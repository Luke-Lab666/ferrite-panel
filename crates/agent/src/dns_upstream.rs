//! “跟随 WAN”时的上游 DNS 同步。
//!
//! dnsmasq 用 `resolv-file=/run/ferrite-dns-upstream.conf` 读上游列表，文件变了它自己会重新读，**不用重启**。
//! 这里定时（默认 3 秒）根据磁盘上 / 内核里的现状算出应有的列表，有变化才原子写入：
//! - PPPoE（存在 Ferrite 的 ppp peer 文件）：拨号成功（pppoe-wan 网卡存在）时读 pppd 写的 `/etc/ppp/resolv.conf`
//!   （需要 WAN 打开“使用运营商 DNS”，即 `usepeerdns`）；
//! - DHCP（WAN 的 .network 里有 `DHCP=`）：读 networkd 的运行时状态 `/run/systemd/netif/links/<ifindex>` 的 `DNS=`；
//! - 静态：WAN .network 里的 `DNS=`。
//!
//! 过滤掉回环、链路本地等不可用地址和路由器自己的 LAN 地址（防止查询死循环），最多 4 个；
//! WAN 一个都没给时用 DNS 页面填的备用列表；备用也没有就写空文件（本地域名照样能解析，外部域名查询失败）。
//!
//! 这是运行时状态，不进 30 秒回滚。所有路径都经过 `cfg.root`，测试里可以完整模拟。

use std::net::IpAddr;

use ferrite_proto::{
    ManagedFile, PPPOE_IFNAME,
    dns::{MAX_UPSTREAM, conf_enabled, usable_ip},
};

use crate::{
    config::AgentConfig,
    executor,
    validate::valid_iface_name,
    wan_ops::{names_in, read_limited},
};

pub const HEADER: &str = "# 由 Ferrite agent 自动维护（跟随 WAN 的上游 DNS），请勿手工修改\n";

/// 同步一次。返回 (来源, 上游列表)。来源：
/// off（DNS 没启用）/ manual（手动上游，不需要同步）/ pppoe / dhcp / static / fallback（用备用）/ none（一个都没有）。
pub async fn sync_once(cfg: &AgentConfig) -> (String, Vec<IpAddr>) {
    let conf = read_limited(&cfg.dns_conf_path()).await.unwrap_or_default();
    if !conf_enabled(&conf) {
        return ("off".into(), vec![]);
    }
    if !conf.lines().any(|l| l.starts_with("resolv-file=")) {
        let servers = conf.lines().filter_map(|l| l.strip_prefix("server=")?.parse().ok()).collect();
        return ("manual".into(), servers);
    }
    let (mut source, raw) = from_wan(cfg).await;
    let lan = crate::dns_ops::lan_addresses(cfg).await;
    let mut servers = clean(raw, &lan);
    if servers.is_empty() {
        let fallback = read_limited(&cfg.dns_fallback_path()).await.unwrap_or_default();
        servers = clean(nameservers_in(&fallback), &lan);
        source = if servers.is_empty() { "none" } else { "fallback" }.into();
    }
    let content: String =
        std::iter::once(HEADER.to_string()).chain(servers.iter().map(|ip| format!("nameserver {ip}\n"))).collect();
    let path = cfg.dns_upstream_path();
    if read_limited(&path).await.as_deref() != Some(content.as_str()) {
        match executor::write_or_remove(&path, Some(&content), 0o644).await {
            Ok(()) => tracing::info!("上游 DNS 已更新（{source}）：{servers:?}"),
            Err(e) => tracing::warn!("写入 {} 失败: {e}", path.display()),
        }
    }
    (source, servers)
}

/// WAN 现在给的 DNS：(来源, 原始列表)。
async fn from_wan(cfg: &AgentConfig) -> (String, Vec<IpAddr>) {
    let (peer, _) = cfg.managed_path(ManagedFile::WanPppPeer);
    if peer.exists() {
        // 没拨上号时 /etc/ppp/resolv.conf 可能是上一次拨号留下的，不能用
        let up = cfg.join(&format!("/sys/class/net/{PPPOE_IFNAME}")).exists();
        let text =
            if up { read_limited(&cfg.join("/etc/ppp/resolv.conf")).await.unwrap_or_default() } else { String::new() };
        return ("pppoe".into(), nameservers_in(&text));
    }
    let (net, _) = cfg.managed_path(ManagedFile::WanNetwork);
    let Some(text) = read_limited(&net).await else {
        return ("none".into(), vec![]);
    };
    let dhcp = text.lines().filter_map(|l| l.trim().strip_prefix("DHCP=")).any(|v| v.trim() != "no");
    if dhcp {
        let Some(iface) = names_in(&text).next().filter(|n| valid_iface_name(n)) else {
            return ("dhcp".into(), vec![]);
        };
        let index = read_limited(&cfg.join(&format!("/sys/class/net/{iface}/ifindex"))).await.unwrap_or_default();
        let Ok(index) = index.trim().parse::<u32>() else {
            return ("dhcp".into(), vec![]);
        };
        let state = read_limited(&cfg.join(&format!("/run/systemd/netif/links/{index}"))).await.unwrap_or_default();
        return ("dhcp".into(), dns_line_ips(&state));
    }
    ("static".into(), dns_line_ips(&text))
}

/// `nameserver X` 行里的地址。
pub fn nameservers_in(text: &str) -> Vec<IpAddr> {
    text.lines().filter_map(|l| l.trim().strip_prefix("nameserver")?.trim().parse().ok()).collect()
}

/// `DNS=a b c` 行里的地址（networkd 状态文件里可能带 `%网卡` / `#SNI` 后缀，去掉）。
pub fn dns_line_ips(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("DNS="))
        .flat_map(str::split_whitespace)
        .filter_map(|w| w.split(['%', '#']).next()?.parse().ok())
        .collect()
}

/// 去掉不可用的、路由器自己的、重复的地址，最多保留 4 个。
fn clean(raw: Vec<IpAddr>, lan: &[std::net::Ipv4Addr]) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for ip in raw {
        let own = matches!(ip, IpAddr::V4(a) if lan.contains(&a));
        if usable_ip(&ip) && !own && !out.contains(&ip) && out.len() < MAX_UPSTREAM {
            out.push(ip);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_resolv_and_networkd_state() {
        assert_eq!(nameservers_in("# x\nnameserver 198.51.100.53\nnameserver  1.1.1.1 \noptions rotate\n").len(), 2);
        let state = "ADMIN_STATE=configured\nDNS=198.51.100.54 fe80::1%3 1.1.1.1#cloudflare-dns.com\nNTP=\n";
        let ips = dns_line_ips(state);
        assert_eq!(ips.len(), 3);
        let lan = ["192.168.50.1".parse().unwrap()];
        let cleaned = clean(
            [
                "127.0.0.1",
                "192.168.50.1",
                "198.51.100.54",
                "198.51.100.54",
                "fe80::1",
                "1.1.1.1",
                "1.0.0.1",
                "8.8.8.8",
                "9.9.9.9",
            ]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect(),
            &lan,
        );
        let s: Vec<String> = cleaned.iter().map(ToString::to_string).collect();
        assert_eq!(s, ["198.51.100.54", "1.1.1.1", "1.0.0.1", "8.8.8.8"]);
    }
}
