//! LAN 变更的具体动作：预检、备份、生效、健康检查、回滚，以及确认后的收尾。
//!
//! LAN = 网桥 br-lan（.netdev）+ br-lan 的地址（.network）+ 把网口挂上网桥（.network）
//! + 可选的 DHCP 服务（dnsmasq；DNS 部分在 DNS 模块的 dnsmasq-dns.conf 里，同一个进程）。
//!
//! 能做到的校验程度：
//! - 运行环境、每个网口：networkd 在跑、NetworkManager 没跑、ifupdown 没接管、网口存在、
//!   网口不是 Ferrite 的 WAN 网卡、网口上没有别人配的 IPv4 地址（挂进网桥会让那个地址失效，
//!   多半就是你正在用的管理口）；
//! - dnsmasq 配置：应用前用真实的 `dnsmasq --test` 解析；unit 用 `systemd-analyze verify`；
//! - .network/.netdev：同 WAN，没有离线校验命令，应用后看 networkd 日志和接口状态；
//! - 应用后：br-lan 进入 configured、每个网口确实挂在 br-lan 上、dnsmasq 启动后持续运行
//!   （端口被占用之类的错误会让它启动即退出）。

use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use ferrite_proto::{Check, DhcpLease, LAN_BRIDGE, ManagedFile};
use serde::{Deserialize, Serialize};

use crate::{
    config::{AgentConfig, DNSMASQ_UNIT, DNSMASQ_UNIT_NAME},
    executor::{self, fake_log, run},
    validate::{LanPlan, valid_iface_name},
    wan_ops::{
        CMD_TIMEOUT, FileBackup, NETWORKD_SYNTAX, NETWORKD_SYNTAX_NOTE, POLL_INTERVAL, PreflightDir, env_checks, fail,
        iface_exists_check, ifupdown_check, journal_warnings_for, names_in, pass, read_limited, skipped,
        wait_link_configured,
    },
};

const LAN_FILES: [&str; 3] = ["20-ferrite-lan.netdev", "21-ferrite-lan-bridge.network", "22-ferrite-lan-ports.network"];

// ───────────── 备份 ─────────────

/// LAN 回滚所需的全部信息（持久化到磁盘，agent 重启后也能回滚）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanSnapshot {
    pub files: Vec<FileBackup>,
    pub dnsmasq_was_enabled: bool,
    pub dnsmasq_was_active: bool,
    /// 变更前 br-lan 是否由 Ferrite 的 .netdev 定义（没有的话回滚时要把新建的网桥删掉）
    pub bridge_existed: bool,
    /// 变更前挂在网桥上的网口
    pub old_members: Vec<String>,
    /// 这次变更要挂上去的网口
    pub new_members: Vec<String>,
}

/// 本次变更要写成的样子：(路径, 权限, 新内容；None 表示删除)。
pub fn targets(cfg: &AgentConfig, plan: &LanPlan) -> Vec<(PathBuf, u32, Option<String>)> {
    let p = |f| cfg.managed_path(f);
    let (netdev, m1) = p(ManagedFile::LanNetdev);
    let (bridge, m2) = p(ManagedFile::LanBridgeNetwork);
    let (ports, m3) = p(ManagedFile::LanPortsNetwork);
    let (conf, m4) = p(ManagedFile::LanDnsmasq);
    vec![
        (netdev, m1, Some(plan.netdev.clone())),
        (bridge, m2, Some(plan.bridge_network.clone())),
        (ports, m3, Some(plan.ports_network.clone())),
        // 关闭 DHCP 时删掉配置和服务
        (conf, m4, plan.dnsmasq.clone()),
        (cfg.dnsmasq_unit_path(), 0o644, plan.dhcp.then(|| DNSMASQ_UNIT.to_string())),
        // DNS 模块的文件：dnsmasq 必须同时加载它（唯一的 port 行在里面）。还没有时补一个“DNS 关闭”的默认文件，
        // 已有就原样保留（内容归 DNS 模块管）。计入 LAN 的备份，回滚时一起恢复。
        (cfg.dns_conf_path(), 0o644, dns_conf_for_lan(cfg, plan)),
    ]
}

/// LAN 应用后 dnsmasq-dns.conf 应有的内容（见 [`targets`]）。
fn dns_conf_for_lan(cfg: &AgentConfig, plan: &LanPlan) -> Option<String> {
    let now = std::fs::read_to_string(cfg.dns_conf_path()).ok();
    if plan.dhcp { Some(now.unwrap_or_else(ferrite_proto::dns::render_off)) } else { now }
}

/// 磁盘上 Ferrite 的 LAN 网口配置里列出的网口（WAN 预检也用它防止 WAN、LAN 抢同一块网卡）。
pub async fn members_on_disk(cfg: &AgentConfig) -> Vec<String> {
    let (ports, _) = cfg.managed_path(ManagedFile::LanPortsNetwork);
    let text = read_limited(&ports).await.unwrap_or_default();
    members_in(&text)
}

fn members_in(ports_network: &str) -> Vec<String> {
    names_in(ports_network)
        .flat_map(str::split_whitespace)
        .filter(|n| valid_iface_name(n))
        .map(str::to_string)
        .collect()
}

pub async fn capture(cfg: &AgentConfig, plan: &LanPlan) -> std::io::Result<LanSnapshot> {
    let mut files = Vec::new();
    let (ports_path, _) = cfg.managed_path(ManagedFile::LanPortsNetwork);
    let (netdev_path, _) = cfg.managed_path(ManagedFile::LanNetdev);
    let (mut old_members, mut bridge_existed) = (Vec::new(), false);
    for (path, mode, _) in targets(cfg, plan) {
        let previous = executor::read_if_exists(&path).await?;
        if path == ports_path {
            old_members = members_in(previous.as_deref().unwrap_or(""));
        }
        if path == netdev_path {
            bridge_existed = previous.is_some();
        }
        files.push(FileBackup { path, mode, previous });
    }
    let (dnsmasq_was_enabled, dnsmasq_was_active) =
        crate::wan_ops::unit_snapshot(cfg, DNSMASQ_UNIT_NAME, &cfg.dnsmasq_unit_path()).await;
    Ok(LanSnapshot {
        files,
        dnsmasq_was_enabled,
        dnsmasq_was_active,
        bridge_existed,
        old_members,
        new_members: plan.members.clone(),
    })
}

// ───────────── 读取现状 ─────────────

/// (netdev, 网桥 network, 网口 network, dnsmasq 配置)：LAN 的文件里没有秘密，原样返回。
pub async fn read_current(cfg: &AgentConfig) -> [Option<String>; 4] {
    let r = |f| read_limited_owned(cfg.managed_path(f).0);
    [
        r(ManagedFile::LanNetdev).await,
        r(ManagedFile::LanBridgeNetwork).await,
        r(ManagedFile::LanPortsNetwork).await,
        r(ManagedFile::LanDnsmasq).await,
    ]
}

async fn read_limited_owned(path: PathBuf) -> Option<String> {
    read_limited(&path).await
}

/// 终端上报的名称仅供显示。静态分配仍走严格的 valid_hostname 校验。
fn lease_name(value: &str) -> Option<String> {
    let name = value.strip_suffix('.').unwrap_or(value);
    (name.len() <= 253 && name.split('.').all(|part| {
        (1..=63).contains(&part.len())
            && part.chars().any(char::is_alphanumeric)
            && part.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
    })).then(|| name.to_owned())
}

/// 解析 dnsmasq 租约文件。每行：`到期时间 MAC IP 主机名 客户端ID`，主机名为 `*` 表示没上报。
/// 文件是 dnsmasq 写的，但照样不信任：格式不对的行直接跳过。
pub fn parse_leases(text: &str) -> Vec<DhcpLease> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 {
                return None;
            }
            let expires_unix = f[0].parse().ok()?;
            let mac = f[1].to_ascii_lowercase();
            if !crate::validate::valid_mac(&mac) || f[2].parse::<std::net::Ipv4Addr>().is_err() {
                return None;
            }
            let hostname = lease_name(f[3]);
            Some(DhcpLease { expires_unix, mac, ip: f[2].to_string(), hostname })
        })
        .take(1024)
        .collect()
}

pub async fn read_leases(cfg: &AgentConfig) -> Vec<DhcpLease> {
    parse_leases(&read_limited(&cfg.leases_path()).await.unwrap_or_default())
}

// ───────────── 预检 ─────────────

pub async fn preflight(cfg: &AgentConfig, plan: &LanPlan) -> Vec<Check> {
    let mut checks = Vec::new();
    // 只读磁盘的检查，开发模式下也真做
    checks.extend(not_wan_iface_checks(cfg, plan).await);
    checks.extend(dns_cross_checks(cfg, plan).await);
    if cfg.fake.is_some() {
        checks.extend(fake_preflight(cfg, plan).await);
        return checks;
    }

    checks.extend(env_checks().await);
    for m in &plan.members {
        checks.push(named(ifupdown_check(m).await, m));
        checks.push(named(iface_exists_check(m).await, m));
        checks.push(no_foreign_address_check(m).await);
    }
    checks.push(skipped(NETWORKD_SYNTAX, NETWORKD_SYNTAX_NOTE));
    if let Some(conf) = &plan.dnsmasq {
        let dns = dns_conf_for_lan(cfg, plan).unwrap_or_else(ferrite_proto::dns::render_off);
        checks.extend(dnsmasq_preflight(cfg, conf, &dns).await);
    }
    checks
}

/// 和 DNS 模块的交叉检查（读磁盘上已生效的 DNS 配置）：
/// - DNS 正在提供服务时不能关掉 DHCP（同一个 dnsmasq 进程，DHCP 关了服务就停了）；
/// - 发给设备的 DNS 选“路由器自己”时，DNS 必须已经生效，否则设备会拿到一个不应答的 DNS。
async fn dns_cross_checks(cfg: &AgentConfig, plan: &LanPlan) -> Vec<Check> {
    let dns_on = read_limited(&cfg.dns_conf_path()).await.is_some_and(|t| ferrite_proto::dns::conf_enabled(&t));
    let mut out = Vec::new();
    if dns_on && !plan.dhcp {
        out.push(fail("DNS 仍依赖 DHCP 服务", "DNS 正在使用同一个 dnsmasq 进程，请先到 DNS 页面关闭 DNS，再关闭 DHCP"));
    }
    let router_dns =
        plan.dnsmasq.as_deref().is_some_and(|c| c.lines().any(|l| l == "dhcp-option=option:dns-server,0.0.0.0"));
    if router_dns && !dns_on {
        out.push(fail("路由器 DNS 已生效", "发给设备的 DNS 选了“路由器自己”，但 DNS 还没有启用，请先到 DNS 页面应用"));
    }
    out
}

/// 给通用检查项的名字加上网口名，多个网口时分得清是哪一个。
fn named(mut c: Check, iface: &str) -> Check {
    c.name = format!("{}（{iface}）", c.name);
    c
}

/// LAN 网口不能是 Ferrite 的 WAN 网卡。只在冲突时报告（不冲突时不添一行“通过”，保持输出简洁）。
async fn not_wan_iface_checks(cfg: &AgentConfig, plan: &LanPlan) -> Vec<Check> {
    let (wan, _) = cfg.managed_path(ManagedFile::WanNetwork);
    let text = read_limited(&wan).await.unwrap_or_default();
    let wan_ifaces: Vec<&str> = names_in(&text).collect();
    plan.members
        .iter()
        .filter(|m| wan_ifaces.contains(&m.as_str()))
        .map(|m| fail("不是 WAN 网卡", format!("{m} 正被 Ferrite 用作 WAN 网卡，不能同时挂到 LAN 网桥上")))
        .collect()
}

/// 网口上已经有 IPv4 地址（不是 Ferrite 配的）：挂进网桥后这个地址会失效，
/// 如果你正通过它访问面板，连接会断。已经挂在 br-lan 上的网口没有自己的地址，不受影响。
async fn no_foreign_address_check(iface: &str) -> Check {
    let name = format!("网口上没有别的 IPv4 地址（{iface}）");
    let r = run("ip", &["-4", "-o", "addr", "show", "dev", iface], CMD_TIMEOUT).await;
    let addrs: Vec<&str> =
        r.stdout.lines().filter_map(|l| l.split_whitespace().skip_while(|w| *w != "inet").nth(1)).collect();
    if addrs.is_empty() {
        pass(&name, "")
    } else {
        fail(
            &name,
            format!(
                "{iface} 上现在有地址 {}。挂进网桥后这个地址会失效；如果你正在通过它访问这台机器，连接会断开。\
                 请换一个网口，或先把这个地址去掉",
                addrs.join(", ")
            ),
        )
    }
}

/// 用真实的 `dnsmasq --test` 解析 LAN + DNS 两个文件（和服务启动时的加载方式一样）。DNS 模块也用它。
pub(crate) async fn dnsmasq_preflight(cfg: &AgentConfig, conf: &str, dns_conf: &str) -> Vec<Check> {
    let mut checks = Vec::new();
    if !Path::new("/usr/sbin/dnsmasq").exists() {
        checks.push(fail("dnsmasq 已安装", "没有找到 /usr/sbin/dnsmasq，请先安装：apt install dnsmasq-base"));
        return checks;
    }
    checks.push(pass("dnsmasq 已安装", ""));
    let work = match PreflightDir::create(&cfg.run_dir).await {
        Ok(w) => w,
        Err(e) => {
            checks.push(fail("dnsmasq --test 校验", format!("无法创建临时目录: {e}")));
            return checks;
        }
    };
    let conf_tmp = work.path.join("dnsmasq.conf");
    let dns_tmp = work.path.join("dnsmasq-dns.conf");
    let written = match executor::write_or_remove(&conf_tmp, Some(conf), 0o600).await {
        Ok(()) => executor::write_or_remove(&dns_tmp, Some(dns_conf), 0o600).await,
        Err(e) => Err(e),
    };
    match written {
        Err(e) => checks.push(fail("dnsmasq --test 校验", format!("写临时文件失败: {e}"))),
        Ok(()) => {
            let arg = format!("--conf-file={}", conf_tmp.to_string_lossy());
            let arg2 = format!("--conf-file={}", dns_tmp.to_string_lossy());
            let r = run("/usr/sbin/dnsmasq", &["--test", &arg, &arg2], CMD_TIMEOUT).await;
            checks.push(if r.ok {
                pass("dnsmasq --test 校验", "dnsmasq 成功解析了配置")
            } else {
                fail("dnsmasq --test 校验", format!("dnsmasq 退出码 {:?}：\n{}", r.code, r.tail(15)))
            });
        }
    }
    let unit_tmp = work.path.join(DNSMASQ_UNIT_NAME);
    match executor::write_or_remove(&unit_tmp, Some(DNSMASQ_UNIT), 0o644).await {
        Err(e) => checks.push(fail("systemd-analyze verify", format!("写临时文件失败: {e}"))),
        Ok(()) => {
            let path = unit_tmp.to_string_lossy().into_owned();
            let r = run("systemd-analyze", &["verify", &path], CMD_TIMEOUT).await;
            checks.push(if r.ok {
                pass("systemd-analyze verify", DNSMASQ_UNIT_NAME)
            } else {
                fail("systemd-analyze verify", r.tail(15))
            });
        }
    }
    work.remove().await;
    checks
}

async fn fake_preflight(cfg: &AgentConfig, plan: &LanPlan) -> Vec<Check> {
    fake_log(&cfg.root, &format!("preflight lan members={} dhcp={}", plan.members.join(","), plan.dhcp)).await;
    let note = "开发模式：未执行真实工具";
    let mut checks = vec![
        skipped("systemd-networkd 正在运行", note),
        skipped("NetworkManager 未运行", note),
        skipped("网口存在、未被 ifupdown 接管、没有别的地址", note),
        skipped(NETWORKD_SYNTAX, NETWORKD_SYNTAX_NOTE),
    ];
    if plan.dhcp {
        checks.push(skipped("dnsmasq --test 校验", note));
        checks.push(skipped("systemd-analyze verify", note));
    }
    if cfg.fake_flag("fake-preflight-fail") {
        checks.push(fail("（开发模式模拟）预检失败", "存在哨兵文件 fake-preflight-fail"));
    }
    checks
}

// ───────────── 生效 ─────────────

async fn step(cfg: &AgentConfig, prefix: &str, args: &[&str]) -> Result<(), String> {
    if cfg.fake.is_some() {
        fake_log(&cfg.root, &format!("{prefix}{}", args.join(" "))).await;
        return Ok(());
    }
    let r = run(args[0], &args[1..], CMD_TIMEOUT).await;
    if r.ok { Ok(()) } else { Err(format!("`{}` 执行失败：{}", args.join(" "), r.tail(10))) }
}

/// 写文件之前：关闭 DHCP 时，必须在删掉 unit 文件之前先停用服务。
pub async fn before_write(cfg: &AgentConfig, plan: &LanPlan, snap: &LanSnapshot) {
    let unit_exists = snap.files.iter().any(|f| f.path == cfg.dnsmasq_unit_path() && f.previous.is_some());
    if !plan.dhcp && unit_exists {
        let _ = step(cfg, "", &["systemctl", "disable", "--now", DNSMASQ_UNIT_NAME]).await;
    }
}

/// 等 br-lan 出现（networkd reload 之后异步创建），最多等 timeout。
async fn wait_bridge_exists(cfg: &AgentConfig, timeout: Duration) {
    if cfg.fake.is_some() {
        return;
    }
    let start = Instant::now();
    while !run("ip", &["link", "show", "dev", LAN_BRIDGE], CMD_TIMEOUT).await.ok && start.elapsed() < timeout {
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

pub async fn activate(cfg: &AgentConfig, plan: &LanPlan, snap: &LanSnapshot) -> Result<(), String> {
    step(cfg, "", &["systemctl", "daemon-reload"]).await?;
    step(cfg, "", &["networkctl", "reload"]).await?;
    // 不再属于网桥的网口：networkd 不会主动把它摘下来，这里显式摘掉
    for m in snap.old_members.iter().filter(|m| !plan.members.contains(m)) {
        step(cfg, "", &["ip", "link", "set", "dev", m, "nomaster"]).await?;
    }
    wait_bridge_exists(cfg, cfg.link_timeout).await;
    let mut reconf = vec!["networkctl", "reconfigure", LAN_BRIDGE];
    reconf.extend(plan.members.iter().map(String::as_str));
    step(cfg, "", &reconf).await?;
    if plan.dhcp {
        step(cfg, "", &["systemctl", "enable", DNSMASQ_UNIT_NAME]).await?;
        step(cfg, "", &["systemctl", "restart", DNSMASQ_UNIT_NAME]).await?;
    }
    Ok(())
}

// ───────────── 健康检查 ─────────────

/// 网口是否挂在 br-lan 上：`ip -o link show dev X` 里有 `master br-lan`。
pub fn has_master(ip_link_output: &str, master: &str) -> bool {
    let words: Vec<&str> = ip_link_output.split_whitespace().collect();
    words.windows(2).any(|w| w[0] == "master" && w[1] == master)
}

async fn wait_member_enslaved(iface: &str, timeout: Duration) -> Check {
    let name = format!("网口已挂到 {LAN_BRIDGE}（{iface}）");
    let start = Instant::now();
    loop {
        let r = run("ip", &["-o", "link", "show", "dev", iface], CMD_TIMEOUT).await;
        if has_master(&r.stdout, LAN_BRIDGE) {
            return pass(&name, "");
        }
        if start.elapsed() >= timeout {
            return fail(&name, format!("{} 秒内 {iface} 没有挂到 {LAN_BRIDGE} 上：{}", timeout.as_secs(), r.tail(2)));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

/// dnsmasq 启动后要“持续运行”才算数：端口被占用、权限不对之类的错误会让它启动后立刻退出，
/// 然后 systemd 过几秒再拉起来，单看一次 is-active 可能恰好看到“正在运行”。
/// 所以隔一段时间看两次，两次都在运行、而且是同一个进程，才算通过。
pub(crate) async fn dnsmasq_stays_running(since: &str) -> Check {
    let name = "DHCP 服务（dnsmasq）持续运行";
    let show = || run("systemctl", &["show", "-p", "ActiveState,SubState,MainPID", DNSMASQ_UNIT_NAME], CMD_TIMEOUT);
    let running = |out: &str| out.contains("ActiveState=active") && out.contains("SubState=running");
    let pid = |out: &str| out.lines().find_map(|l| l.strip_prefix("MainPID=")).unwrap_or("0").to_string();

    tokio::time::sleep(Duration::from_millis(1500)).await;
    let first = show().await.stdout;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let second = show().await.stdout;
    if running(&first) && running(&second) && pid(&first) == pid(&second) && pid(&first) != "0" {
        return pass(name, format!("MainPID={}", pid(&second)));
    }
    let log = run(
        "journalctl",
        &["-u", DNSMASQ_UNIT_NAME, "--since", since, "--no-pager", "-o", "cat", "-n", "20"],
        CMD_TIMEOUT,
    )
    .await;
    fail(
        name,
        format!(
            "dnsmasq 没能稳定运行（常见原因：67 端口被别的 DHCP 服务占用）。状态：{}。日志：\n{}",
            second.split_whitespace().collect::<Vec<_>>().join(" "),
            log.tail(20)
        ),
    )
}

pub async fn health(cfg: &AgentConfig, plan: &LanPlan, since_unix_secs: i64) -> Vec<Check> {
    if cfg.fake.is_some() {
        fake_log(&cfg.root, "health-check lan").await;
        if let Ok(s) = std::fs::read_to_string(cfg.root.join("fake-health-slow")) {
            let ms = s.trim().parse().unwrap_or(1000);
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
        if cfg.fake_flag("fake-health-fail") {
            return vec![fail("（开发模式模拟）DHCP 服务持续运行", "存在哨兵文件 fake-health-fail")];
        }
        return vec![pass("健康检查", "开发模式：未检查真实接口")];
    }

    let mut checks = Vec::new();
    let since = format!("@{since_unix_secs}");
    let j =
        run("journalctl", &["-u", "systemd-networkd", "--since", &since, "--no-pager", "-o", "cat"], CMD_TIMEOUT).await;
    if !j.ok {
        checks.push(skipped("networkd 解析警告", format!("无法读取日志：{}", j.tail(3))));
    } else {
        let warnings = journal_warnings_for(&j.stdout, &LAN_FILES);
        if !warnings.is_empty() {
            checks.push(fail("networkd 解析警告", warnings.join("\n")));
            return checks;
        }
        checks.push(pass("networkd 解析警告", "没有针对 LAN 配置文件的警告"));
    }

    let bridge = wait_link_configured(LAN_BRIDGE, cfg.link_timeout).await;
    let bridge_failed = bridge.is_fail();
    checks.push(Check { name: format!("{LAN_BRIDGE} 进入 configured 状态"), ..bridge });
    if bridge_failed {
        return checks;
    }
    for m in &plan.members {
        let c = wait_member_enslaved(m, cfg.link_timeout).await;
        let failed = c.is_fail();
        checks.push(c);
        if failed {
            return checks;
        }
    }
    if plan.dhcp {
        checks.push(dnsmasq_stays_running(&since).await);
    }
    checks
}

// ───────────── 回滚 ─────────────

pub async fn rollback(cfg: &AgentConfig, snap: &LanSnapshot) -> (bool, Vec<String>) {
    let mut problems = Vec::new();
    let mut note = |r: Result<(), String>| {
        if let Err(e) = r {
            problems.push(e);
        }
    };

    // 1. 先停掉（可能正在运行的）新 DHCP 服务；unit 文件可能马上要被删
    if cfg.dnsmasq_unit_path().exists() {
        note(step(cfg, "rollback: ", &["systemctl", "disable", "--now", DNSMASQ_UNIT_NAME]).await);
    }

    // 2. 恢复文件（这一步失败才算“没回滚成功”）
    let mut files_ok = true;
    let mut file_problems = Vec::new();
    for f in &snap.files {
        if let Err(e) = executor::write_or_remove(&f.path, f.previous.as_deref(), f.mode).await {
            files_ok = false;
            file_problems.push(format!("恢复 {} 失败: {e}", f.path.display()));
        }
    }

    // 3. 让恢复后的配置生效
    note(step(cfg, "rollback: ", &["systemctl", "daemon-reload"]).await);
    note(step(cfg, "rollback: ", &["networkctl", "reload"]).await);
    if !snap.bridge_existed {
        // 网桥是这次新建的：networkd 不会因为删了 .netdev 就删掉网桥，要显式删
        let _ = step(cfg, "rollback: ", &["ip", "link", "delete", "dev", LAN_BRIDGE]).await;
    }
    for m in snap.new_members.iter().filter(|m| !snap.old_members.contains(m)) {
        let _ = step(cfg, "rollback: ", &["ip", "link", "set", "dev", m, "nomaster"]).await;
    }
    let mut reconf: Vec<&str> = vec!["networkctl", "reconfigure"];
    if snap.bridge_existed {
        reconf.push(LAN_BRIDGE);
    }
    // 新挂上去又摘下来的网口也重配一次，让它回到“没有 Ferrite 配置”的样子
    for m in snap.old_members.iter().chain(snap.new_members.iter()) {
        if !reconf.contains(&m.as_str()) {
            reconf.push(m.as_str());
        }
    }
    if reconf.len() > 2 {
        // 网口可能已经不存在（比如虚拟网卡被删），这里的失败只记录不中断
        note(step(cfg, "rollback: ", &reconf).await);
    }
    if snap.dnsmasq_was_enabled {
        note(step(cfg, "rollback: ", &["systemctl", "enable", DNSMASQ_UNIT_NAME]).await);
    }
    if snap.dnsmasq_was_active {
        note(step(cfg, "rollback: ", &["systemctl", "restart", DNSMASQ_UNIT_NAME]).await);
    }
    file_problems.extend(problems);
    (files_ok, file_problems)
}

// ───────────── 确认后的收尾 ─────────────

/// 用户确认后，把带着新旧两个地址的 br-lan 配置换成只有新地址的版本，并让它生效。
/// 失败不影响“已确认”的结论（最多是旧地址多留一会儿），只返回问题描述。
pub async fn finalize(cfg: &AgentConfig, files: &[FileBackup]) -> Vec<String> {
    let mut problems = Vec::new();
    for f in files {
        if let Err(e) = executor::write_or_remove(&f.path, f.previous.as_deref(), f.mode).await {
            problems.push(format!("写入 {} 失败: {e}", f.path.display()));
        }
    }
    if problems.is_empty() {
        for args in [&["networkctl", "reload"][..], &["networkctl", "reconfigure", LAN_BRIDGE][..]] {
            if let Err(e) = step(cfg, "finalize: ", args).await {
                problems.push(e);
            }
        }
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn members_are_read_from_the_ports_file() {
        assert_eq!(members_in("[Match]\nName=lan0 lan1\n[Network]\nBridge=br-lan\n"), vec!["lan0", "lan1"]);
        assert!(members_in("").is_empty());
    }

    #[test]
    fn detects_bridge_membership_from_ip_link_output() {
        let out =
            "5: lan0@if6: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue master br-lan state UP mode DEFAULT";
        assert!(has_master(out, "br-lan"));
        assert!(!has_master("5: lan0: <BROADCAST> mtu 1500 state DOWN", "br-lan"));
        assert!(!has_master("5: lan0: master br-lan2 state UP", "br-lan"));
    }

    #[test]
    fn display_names_do_not_relax_static_dhcp_validation() {
        for name in ["Kitchen_TV", "书房_平板", "desk-1.home.arpa"] {
            assert_eq!(lease_name(name).as_deref(), Some(name));
            assert!(!crate::validate::valid_hostname(name));
        }
        assert_eq!(lease_name("host.local.").as_deref(), Some("host.local"));
        for value in ["*", "", "a..b", ".a", "_", "a,b", "x\\nname", "a\u{202e}b", "<name>", &"x".repeat(64)] {
            assert!(lease_name(value).is_none());
        }
    }

    #[test]
    fn lease_file_parsing_skips_garbage() {
        let text = "1797340000 02:00:00:00:50:10 192.168.50.10 nas 01:02:00:00:00:50:10\n\
                    0 02:00:00:00:50:11 192.168.50.11 * *\n\
                    garbage line\n\
                    1797340000 not-a-mac 192.168.50.12 x *\n\
                    1797340000 02:00:00:00:50:13 192.168.50.13 bad\\nname *\n";
        let l = parse_leases(text);
        assert_eq!(l.len(), 3);
        assert_eq!(l[0].hostname.as_deref(), Some("nas"));
        assert_eq!(l[1].hostname, None);
        assert_eq!(l[1].expires_unix, 0);
        assert_eq!(l[2].hostname, None, "主机名格式不对就不显示");
    }
}
