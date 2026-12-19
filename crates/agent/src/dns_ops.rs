//! DNS 变更的具体动作：预检、备份、生效、健康检查、回滚。
//!
//! - 配置文本由 agent 自己用 `ferrite_proto::dns::render` 渲染，panel 只能送结构化的 [`DnsSpec`]；
//! - DNS 和 DHCP 是同一个 dnsmasq 进程（unit 归 LAN 管），DNS 只改自己的 `dnsmasq-dns.conf`
//!   和备用上游文件，然后重启这个进程；
//! - 跟随 WAN 时的上游列表 `/run/ferrite-dns-upstream.conf` 是运行时状态，由 [`crate::dns_upstream`]
//!   维护，不进 30 秒回滚（回滚后同步任务会按恢复出来的配置自己调整）。
//!
//! [`DnsSpec`]: ferrite_proto::dns::DnsSpec

use std::{
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    time::{Duration, Instant},
};

use ferrite_proto::{AgentResponse, Check, LAN_BRIDGE, ManagedFile, dns::{DnsUpstream, Listener}};
use serde::{Deserialize, Serialize};

use crate::{
    config::{AgentConfig, DNSMASQ_UNIT_NAME},
    dns_upstream,
    executor::{self, fake_log, run},
    validate::DnsPlan,
    wan_ops::{CMD_TIMEOUT, FileBackup, fail, pass, read_limited, skipped},
};

/// DNS 回滚所需的全部信息（持久化到磁盘）。
/// `dnsmasq_was_running` 是必填字段：反序列化时靠它和其他模块的备份区分开。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsSnapshot {
    pub files: Vec<FileBackup>,
    pub dnsmasq_was_running: bool,
}

pub fn targets(cfg: &AgentConfig, plan: &DnsPlan) -> Vec<(PathBuf, u32, Option<String>)> {
    vec![(cfg.dns_conf_path(), 0o644, Some(plan.conf.clone())), (cfg.dns_fallback_path(), 0o644, plan.fallback.clone())]
}

pub async fn capture(cfg: &AgentConfig, plan: &DnsPlan) -> std::io::Result<DnsSnapshot> {
    let mut files = Vec::new();
    for (path, mode, _) in targets(cfg, plan) {
        let previous = executor::read_if_exists(&path).await?;
        files.push(FileBackup { path, mode, previous });
    }
    let (_, dnsmasq_was_running) =
        crate::wan_ops::unit_snapshot(cfg, DNSMASQ_UNIT_NAME, &cfg.dnsmasq_unit_path()).await;
    Ok(DnsSnapshot { files, dnsmasq_was_running })
}

/// 磁盘上 (dnsmasq-dns.conf, 备用上游文件) 的内容（没有秘密，原样返回）。
pub async fn read_current(cfg: &AgentConfig) -> (Option<String>, Option<String>) {
    (read_limited(&cfg.dns_conf_path()).await, read_limited(&cfg.dns_fallback_path()).await)
}

/// br-lan 的 IPv4 地址：读磁盘上 Ferrite 的网桥配置（`Address=` 行），开发模式下同样可用。
/// LAN 改地址待确认期间会有新旧两个地址。
pub async fn lan_addresses(cfg: &AgentConfig) -> Vec<Ipv4Addr> {
    let (path, _) = cfg.managed_path(ManagedFile::LanBridgeNetwork);
    let text = read_limited(&path).await.unwrap_or_default();
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("Address="))
        .filter_map(|a| a.split('/').next()?.parse().ok())
        .collect()
}

// ───────────── 预检 ─────────────

pub async fn preflight(cfg: &AgentConfig, plan: &DnsPlan) -> Vec<Check> {
    let (lan_path, _) = cfg.managed_path(ManagedFile::LanDnsmasq);
    let lan_conf = read_limited(&lan_path).await;
    let lan_addrs = lan_addresses(cfg).await;
    // 只读磁盘的检查，开发模式下也真做
    let mut checks = disk_checks(cfg, plan, lan_conf.as_deref(), &lan_addrs).await;
    let blocked = checks.iter().any(Check::is_fail);

    if cfg.fake.is_some() {
        fake_log(
            &cfg.root,
            &format!("preflight dns enabled={} records={}", plan.spec.enabled, plan.spec.records.len()),
        )
        .await;
        let note = "开发模式：未执行真实工具";
        checks.push(skipped("dnsmasq --test 校验", note));
        if plan.spec.enabled {
            checks.push(skipped("53 端口没有被别的程序占用", note));
        }
        if cfg.fake_flag("fake-preflight-fail") {
            checks.push(fail("（开发模式模拟）预检失败", "存在哨兵文件 fake-preflight-fail"));
        }
        return checks;
    }
    if blocked {
        return checks;
    }
    if let Some(lan) = &lan_conf {
        checks.extend(crate::lan_ops::dnsmasq_preflight(cfg, lan, &plan.conf).await);
    }
    if plan.spec.enabled {
        checks.push(port53_check().await);
    }
    checks
}

/// 和 LAN 的交叉检查（都读磁盘上已生效的配置）。
async fn disk_checks(cfg: &AgentConfig, plan: &DnsPlan, lan_conf: Option<&str>, lan_addrs: &[Ipv4Addr]) -> Vec<Check> {
    let mut out = Vec::new();
    let enabled = plan.spec.enabled;
    match lan_conf {
        None if enabled => out.push(fail(
            "LAN 的 DHCP 服务已启用",
            "DNS 和 DHCP 用的是同一个 dnsmasq 进程，请先在 LAN 页面启用 DHCP 并应用",
        )),
        None => {}
        Some(lan) => {
            let unit = read_limited(&cfg.dnsmasq_unit_path()).await.unwrap_or_default();
            let old =
                lan.lines().any(|l| l.trim_start().starts_with("port=")) || !unit.contains(crate::config::DNS_CONF);
            if old {
                out.push(fail(
                    "LAN 的 dnsmasq 配置是新格式",
                    "LAN 的 dnsmasq 配置是旧格式，请先到 LAN 页面重新应用一次（内容不用改），再来启用 DNS",
                ));
            } else {
                out.push(pass("LAN 的 dnsmasq 配置是新格式", ""));
            }
            let router_dns = lan.lines().any(|l| l.trim() == "dhcp-option=option:dns-server,0.0.0.0");
            if router_dns && !enabled {
                out.push(fail(
                    "没有设备依赖路由器 DNS",
                    "LAN 发给设备的 DNS 是“路由器自己”，关闭 DNS 后设备将无法解析域名。请先到 LAN 页面改掉，再关闭 DNS",
                ));
            }
        }
    }
    if let DnsUpstream::Manual { servers } = &plan.spec.upstream
        && let Some(ip) = servers.iter().find(|ip| matches!(ip, IpAddr::V4(a) if lan_addrs.contains(a)))
    {
        out.push(fail("上游 DNS 不是路由器自己", format!("{ip} 是路由器的 LAN 地址，把自己当上游会形成查询死循环")));
    }
    out
}

/// 53 端口上除了我们自己的 dnsmasq 之外，不能有别的程序在监听（比如 systemd-resolved 监听 0.0.0.0:53、
/// 另装的 bind9）。systemd-resolved 默认的 127.0.0.53 / 127.0.0.54 不冲突。
async fn port53_check() -> Check {
    let name = "53 端口没有被别的程序占用";
    let ours = run("systemctl", &["show", "-p", "MainPID", "--value", DNSMASQ_UNIT_NAME], CMD_TIMEOUT).await;
    let ours = ours.stdout.trim().to_string();
    let mut others = Vec::new();
    for args in [["-Hlnup"], ["-Hlntp"]] {
        let r = run("ss", &args, CMD_TIMEOUT).await;
        if !r.ok {
            return fail(name, format!("ss 执行失败：{}", r.tail(3)));
        }
        others.extend(port53_conflicts(&r.stdout, &ours));
    }
    others.dedup();
    if others.is_empty() {
        pass(name, "")
    } else {
        fail(name, format!("已有程序监听 53 端口。若已有 DNS 服务，请保留它并关闭 dnsmasq 解析。\n{}", others.join("\n")))
    }
}

/// 按需查看已有监听，复用启用前的端口判断。仅读本机套接字，不访问 DNS 或管理接口。
pub(crate) async fn listeners(cfg: &AgentConfig) -> AgentResponse {
    let simulated = cfg.fake.is_some();
    let mut results = [Vec::new(), Vec::new()];
    for (i, arg) in ["-Hlnup", "-Hlntp"].into_iter().enumerate() {
        let text = if simulated {
            let name = if i == 0 { "fake-dns-udp" } else { "fake-dns-tcp" };
            read_limited(&cfg.root.join(name)).await.unwrap_or_default()
        } else if cfg.root == std::path::Path::new("/") && cfg!(target_os = "linux") {
            let r = run("ss", &[arg, "sport", "=", ":53"], Duration::from_secs(3)).await;
            if !r.ok {
                return AgentResponse::Error { message: "无法核实本机 53 端口监听".into() };
            }
            r.stdout
        } else {
            return AgentResponse::Error { message: "当前环境不支持读取监听状态".into() };
        };
        results[i] = listener_types(&text);
    }
    let [udp, tcp] = results;
    AgentResponse::DnsListeners { udp, tcp, simulated }
}

fn listener_types(text: &str) -> Vec<Listener> {
    let mut services = Vec::new();
    for (_, name) in port53_entries(text, "") {
        let service = match name {
            "AdGuardHome" | "adguardhome" => Listener::AdguardHome,
            "dnsmasq" => Listener::Dnsmasq,
            _ => Listener::Other,
        };
        if !services.contains(&service) {
            services.push(service);
        }
    }
    services
}

/// `ss -Hlnup` 每行：状态 Recv-Q Send-Q 本地地址:端口 对端 users:(("名字",pid=N,fd=M))。
/// 返回监听 53 端口、又不是 `our_pid` 进程的条目（“地址 名字”）。
pub fn port53_conflicts(ss_out: &str, our_pid: &str) -> Vec<String> {
    port53_entries(ss_out, our_pid).map(|(local, prog)| format!("{local} {prog}")).collect()
}

fn port53_entries<'a>(ss_out: &'a str, our_pid: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> {
    ss_out
        .lines()
        .filter_map(move |l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let local = *f.get(3)?;
            let (host, port) = local.rsplit_once(':')?;
            if port != "53" {
                return None;
            }
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let host = host.split('%').next().unwrap_or(host);
            if host == "127.0.0.53" || host == "127.0.0.54" {
                return None;
            }
            let users = f.get(5).copied().unwrap_or("");
            let pid_ours = !our_pid.is_empty() && our_pid != "0" && users.contains(&format!("pid={our_pid},"));
            if pid_ours {
                return None;
            }
            let prog = users.split('"').nth(1).unwrap_or("未知程序");
            Some((local, prog))
        })
}

// ───────────── 生效 / 健康检查 ─────────────

async fn step(cfg: &AgentConfig, prefix: &str, args: &[&str]) -> Result<(), String> {
    if cfg.fake.is_some() {
        fake_log(&cfg.root, &format!("{prefix}{}", args.join(" "))).await;
        return Ok(());
    }
    let r = run(args[0], &args[1..], CMD_TIMEOUT).await;
    if r.ok { Ok(()) } else { Err(format!("`{}` 执行失败：{}", args.join(" "), r.tail(10))) }
}

pub async fn activate(cfg: &AgentConfig, _plan: &DnsPlan) -> Result<(), String> {
    // 先同步一次上游列表，dnsmasq 启动时就能读到（不必等同步任务的下一轮）
    dns_upstream::sync_once(cfg).await;
    step(cfg, "", &["systemctl", "restart", DNSMASQ_UNIT_NAME]).await
}

pub async fn health(cfg: &AgentConfig, plan: &DnsPlan, since_unix_secs: i64) -> Vec<Check> {
    if cfg.fake.is_some() {
        fake_log(&cfg.root, "health-check dns").await;
        if let Ok(s) = std::fs::read_to_string(cfg.root.join("fake-health-slow")) {
            let ms = s.trim().parse().unwrap_or(1000);
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
        if cfg.fake_flag("fake-health-fail") {
            return vec![fail("（开发模式模拟）路由器能回答 DNS 查询", "存在哨兵文件 fake-health-fail")];
        }
        return vec![pass("健康检查", "开发模式：未检查真实服务")];
    }
    let mut checks = vec![crate::lan_ops::dnsmasq_stays_running(&format!("@{since_unix_secs}")).await];
    if checks[0].is_fail() || !plan.spec.enabled {
        return checks;
    }
    let lan = lan_addresses(cfg).await;
    let Some(&server) = lan.first() else {
        checks.push(fail("路由器能回答 DNS 查询", format!("读不到 {LAN_BRIDGE} 的地址")));
        return checks;
    };
    let fqdn = format!("{}.{}.", plan.spec.router_name, plan.spec.domain);
    checks.push(query_check(server, &fqdn, &lan).await);
    checks
}

/// 向 br-lan 地址的 53 端口查询路由器自己的名字，应该答出 br-lan 的地址。最多重试 5 秒。
async fn query_check(server: Ipv4Addr, fqdn: &str, expect: &[Ipv4Addr]) -> Check {
    let name = "路由器能回答 DNS 查询";
    let start = Instant::now();
    let mut last = String::new();
    while start.elapsed() < Duration::from_secs(5) {
        match lookup_a(server, fqdn).await {
            Ok(ips) if ips.iter().any(|ip| expect.contains(ip)) => {
                let got: Vec<String> = ips.iter().map(ToString::to_string).collect();
                return pass(name, format!("{server}:53 回答 {fqdn} → {}", got.join(", ")));
            }
            Ok(ips) => last = format!("回答是 {ips:?}，不含 {LAN_BRIDGE} 的地址"),
            Err(e) => last = e,
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    fail(name, format!("向 {server}:53 查询 {fqdn} 失败：{last}"))
}

/// 用 hickory-resolver 直接向指定服务器查 A 记录（不读 /etc/hosts、不缓存、不用系统的 resolv.conf）。
pub async fn lookup_a(server: Ipv4Addr, fqdn: &str) -> Result<Vec<Ipv4Addr>, String> {
    use hickory_resolver::{
        Resolver,
        config::{LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts},
        net::runtime::TokioRuntimeProvider,
    };
    let config = ResolverConfig::from_name_servers(vec![NameServerConfig::udp_and_tcp(IpAddr::V4(server))]);
    let mut opts = ResolverOpts::default();
    opts.timeout = Duration::from_secs(2);
    opts.attempts = 1;
    opts.cache_size = 0;
    opts.use_hosts_file = ResolveHosts::Never;
    opts.ndots = 0;
    opts.ip_strategy = LookupIpStrategy::Ipv4Only;
    let resolver = Resolver::builder_with_config(config, TokioRuntimeProvider::default())
        .with_options(opts)
        .build()
        .map_err(|e| e.to_string())?;
    let r = resolver.lookup_ip(fqdn).await.map_err(|e| e.to_string())?;
    Ok(r.iter().filter_map(|ip| match ip {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(_) => None,
    })
    .collect())
}

// ───────────── 回滚 ─────────────

pub async fn rollback(cfg: &AgentConfig, snap: &DnsSnapshot) -> (bool, Vec<String>) {
    let mut problems = Vec::new();
    let mut files_ok = true;
    for f in &snap.files {
        if let Err(e) = executor::write_or_remove(&f.path, f.previous.as_deref(), f.mode).await {
            files_ok = false;
            problems.push(format!("恢复 {} 失败: {e}", f.path.display()));
        }
    }
    dns_upstream::sync_once(cfg).await;
    // 恢复成原来的状态：原来在运行就按旧配置重启，原来没运行就停掉
    let action = if snap.dnsmasq_was_running { "restart" } else { "stop" };
    if cfg.dnsmasq_unit_path().exists()
        && let Err(e) = step(cfg, "rollback: ", &["systemctl", action, DNSMASQ_UNIT_NAME]).await
    {
        problems.push(e);
    }
    (files_ok, problems)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_service_categories_are_exposed() {
        let text = r#"UNCONN 0 0 127.0.0.1:53 0.0.0.0:* users:(("AdGuardHome",pid=45,fd=1))
UNCONN 0 0 [::]:53 [::]:* users:(("AdGuardHome",pid=45,fd=2))
UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("systemd-resolve",pid=75,fd=1))
UNCONN 0 0 192.0.2.1:67 0.0.0.0:* users:(("dnsmasq",pid=23,fd=1))
UNCONN 0 0 192.0.2.2:53 0.0.0.0:* users:(("private",pid=67,fd=1))"#;
        assert_eq!(listener_types(text), [Listener::AdguardHome, Listener::Other]);
        assert_eq!(listener_types(r#"LISTEN 0 32 *:53 *:* users:(("dnsmasq",pid=5,fd=3))"#), [Listener::Dnsmasq]);
        assert!(listener_types("LISTEN 0 32 *:5353 *:*").is_empty());
    }

    #[test]
    fn finds_port_53_conflicts_but_not_ours_or_resolved() {
        let out = "UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"named\",pid=900,fd=5))\n\
                   UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=300,fd=13))\n\
                   UNCONN 0 0 192.168.50.1:53 0.0.0.0:* users:((\"dnsmasq\",pid=1234,fd=6))\n\
                   UNCONN 0 0 0.0.0.0:67 0.0.0.0:* users:((\"dnsmasq\",pid=1234,fd=4))\n\
                   UNCONN 0 0 [::]:53 [::]:* users:((\"unbound\",pid=77,fd=3))\n";
        let v = port53_conflicts(out, "1234");
        assert_eq!(v, vec!["0.0.0.0:53 named", "[::]:53 unbound"]);
        assert_eq!(port53_conflicts(out, "0").len(), 3, "没有自己的进程时 dnsmasq 也算冲突");
        assert_eq!(port53_conflicts("UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"x\",pid=12345,fd=1))", "1234").len(), 1);
    }
}
