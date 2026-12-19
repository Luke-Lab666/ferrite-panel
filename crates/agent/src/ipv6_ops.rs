//! IPv6 变更的具体动作：预检、备份、生效、健康检查、回滚。
//!
//! - 配置文本全部由 agent 用 `ferrite_proto::ipv6` 渲染，panel 只能送结构化的 [`Ipv6Spec`]；
//! - 一次应用同时换防火墙规则（要放行 DHCPv6 回包），两部分一起备份、一起回滚；
//! - **局域网里只有 radvd 发 RA**：预检发现系统自带的 radvd、dnsmasq 的 `enable-ra`、networkd 的 `IPv6SendRA` 就拒绝；
//! - 健康检查的原则：IPv4 必须完好；IPv6 没拿到前缀不算失败（降级），因为运营商不给前缀不是路由器的错；
//! - 前缀变化由 [`crate::ipv6_watch`] 跟随，不进 30 秒回滚。
//!
//! [`Ipv6Spec`]: ferrite_proto::ipv6::Ipv6Spec

use std::{path::PathBuf, time::Duration};

use ferrite_proto::{
    Check, LAN_BRIDGE, ManagedFile, PPPOE_IFNAME,
    ipv6::{Ipv6Spec, Ipv6Status},
};
use serde::{Deserialize, Serialize};

use crate::{
    config::{
        AgentConfig, IPV6_LAN_DROPIN, IPV6_PPPOE_DROPIN, IPV6_PPPOE_DROPIN_TEXT, IPV6_WAN_DROPIN, IPV6_WAN_NETWORK, RADVD_UNIT,
        RADVD_UNIT_NAME, UNIT_NAME,
    },
    executor::{self, fake_log, run},
    fw_ops::{self, FwSnapshot},
    ipv6_watch,
    validate::Ipv6Plan,
    wan_ops::{CMD_TIMEOUT, FileBackup, PreflightDir, fail, pass, read_limited, skipped, unit_snapshot},
};

const RADVD: &str = "/usr/sbin/radvd";

/// IPv6 回滚所需的全部信息（持久化到磁盘）。`radvd_was_running` 是必填字段：反序列化时靠它和其他模块的备份区分开。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ipv6Snapshot {
    pub files: Vec<FileBackup>,
    pub fw: FwSnapshot,
    pub radvd_was_running: bool,
    pub radvd_unit_was_enabled: bool,
    /// 应用前 PPPoE 拨号服务是否在运行
    pub pppoe_was_running: bool,
    /// 这次变更会让 pppd 的 `+ipv6` 有无发生变化（变了就要重新拨号；回滚时也要重拨一次换回来）
    #[serde(default)]
    pub pppoe_redial: bool,
}

/// 本模块自己的文件（不含防火墙的）。内容为 None 的会被删除。
pub fn own_targets(cfg: &AgentConfig, plan: &Ipv6Plan) -> Vec<(PathBuf, u32, Option<String>)> {
    let pppoe = plan.spec.as_ref().map(|s| s.pppoe);
    let enabled = plan.spec.is_some();
    let mut v = vec![
        (cfg.join(IPV6_WAN_NETWORK), 0o644, if pppoe == Some(true) { plan.wan_network.clone() } else { None }),
        (cfg.join(IPV6_WAN_DROPIN), 0o644, if pppoe == Some(false) { plan.wan_network.clone() } else { None }),
        (cfg.join(IPV6_LAN_DROPIN), 0o644, plan.lan_dropin.clone()),
        (cfg.radvd_conf_path(), 0o644, plan.radvd.clone()),
        (cfg.join(IPV6_PPPOE_DROPIN), 0o644, (pppoe == Some(true)).then(|| IPV6_PPPOE_DROPIN_TEXT.to_string())),
        (cfg.ipv6_spec_file(), 0o600, plan.spec.as_ref().map(ipv6_watch::encode_spec)),
    ];
    // 关闭时 radvd 的 unit 文件留着（已停用）：回滚前要先 disable，unit 文件没了 disable 会失败，留下悬空的开机链接
    if enabled {
        v.push((cfg.radvd_unit_path(), 0o644, Some(RADVD_UNIT.to_string())));
    }
    v
}

/// 全部要写的文件：本模块的 + 防火墙的
pub fn targets(cfg: &AgentConfig, plan: &Ipv6Plan) -> Vec<(PathBuf, u32, Option<String>)> {
    let mut v = own_targets(cfg, plan);
    v.extend(fw_ops::targets(cfg, &plan.fw));
    v
}

pub async fn capture(cfg: &AgentConfig, plan: &Ipv6Plan) -> std::io::Result<Ipv6Snapshot> {
    let mut files = Vec::new();
    for (path, mode, _) in own_targets(cfg, plan) {
        let previous = executor::read_if_exists(&path).await?;
        files.push(FileBackup { path, mode, previous });
    }
    // 关闭时 targets 里没有 unit 文件，但回滚要能把它删掉或还原：单独记一份
    let unit = cfg.radvd_unit_path();
    if !files.iter().any(|f| f.path == unit) {
        files.push(FileBackup { previous: executor::read_if_exists(&unit).await?, path: unit, mode: 0o644 });
    }
    let fw = fw_ops::capture(cfg, &plan.fw).await?;
    let (radvd_unit_was_enabled, radvd_was_running) = unit_snapshot(cfg, RADVD_UNIT_NAME, &cfg.radvd_unit_path()).await;
    let (_, pppoe_was_running) = unit_snapshot(cfg, UNIT_NAME, &cfg.unit_path()).await;
    let dropin = cfg.join(IPV6_PPPOE_DROPIN);
    let before = files.iter().any(|f| f.path == dropin && f.previous.is_some());
    let after = plan.spec.as_ref().is_some_and(|s| s.pppoe);
    Ok(Ipv6Snapshot { files, fw, radvd_was_running, radvd_unit_was_enabled, pppoe_was_running, pppoe_redial: before != after })
}

// ───────────── 只能有一个 RA 来源 ─────────────

/// dnsmasq 配置里有没有打开 RA（`enable-ra`）
pub fn dnsmasq_enables_ra(text: &str) -> bool {
    text.lines().any(|l| l.trim().split(['=', ' ']).next() == Some("enable-ra"))
}

/// networkd 配置里有没有让 networkd 发 RA（`IPv6SendRA=yes`）
pub fn networkd_sends_ra(text: &str) -> bool {
    text.lines().any(|l| {
        let t = l.trim();
        t.strip_prefix("IPv6SendRA=").is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "yes" | "true" | "1" | "on"))
    })
}

/// 简单通配：`*` 任意串、`?` 单个字符（networkd `[Match] Name=` 用的就是这种 shell 通配）
fn glob_match(pat: &[u8], s: &[u8]) -> bool {
    match (pat.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => glob_match(&pat[1..], s) || (!s.is_empty() && glob_match(pat, &s[1..])),
        (Some(b'?'), Some(_)) => glob_match(&pat[1..], &s[1..]),
        (Some(a), Some(b)) if a == b => glob_match(&pat[1..], &s[1..]),
        _ => false,
    }
}

/// 这份 .network 会不会用在 br-lan 上：看 `[Match]` 里的 `Name=`。
/// 没写 `Name=` 的保守地算“会”（可能按别的条件匹配上）；`Name=!…` 是取反。
/// Debian 自带的 80-container-ve.network（Name=ve-*）、80-vm-vt.network（Name=vt-*）这类只管容器 / 虚拟机网卡，不算。
pub fn network_matches_lan(text: &str) -> bool {
    let mut in_match = false;
    let mut names: Vec<String> = Vec::new();
    for l in text.lines() {
        let t = l.trim();
        if t.starts_with('[') {
            in_match = t.eq_ignore_ascii_case("[Match]");
            continue;
        }
        if in_match && let Some(v) = t.strip_prefix("Name=") {
            if v.trim().is_empty() {
                names.clear(); // 空值 = 清掉前面的
            } else {
                names.extend(v.split_whitespace().map(str::to_string));
            }
        }
    }
    if names.is_empty() {
        return true;
    }
    let invert = names[0].starts_with('!');
    let hit = names.iter().any(|n| glob_match(n.trim_start_matches('!').as_bytes(), LAN_BRIDGE.as_bytes()));
    hit != invert
}

/// `/proc/<pid>/cgroup` 的内容是否表示这个进程属于某个 systemd 服务
pub fn in_unit_cgroup(cgroup: &str, unit: &str) -> bool {
    cgroup.lines().any(|l| l.rsplit(':').next().is_some_and(|path| path.split('/').any(|seg| seg == unit)))
}

/// 读目录下的文本文件（不递归；目录不存在就是空）
async fn read_dir_texts(dir: PathBuf, suffix: &str) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let Ok(mut rd) = tokio::fs::read_dir(&dir).await else { return out };
    while let Ok(Some(e)) = rd.next_entry().await {
        let p = e.path();
        if p.extension().and_then(|x| x.to_str()) == Some(suffix.trim_start_matches('.'))
            && let Some(t) = read_limited(&p).await
        {
            out.push((p, t));
        }
    }
    out
}

/// 找出别的会发 RA 的东西，返回人能看懂的说明
pub async fn other_ra_sources(cfg: &AgentConfig) -> Vec<String> {
    let mut found = Vec::new();
    // 1. dnsmasq：系统的和 Ferrite 的配置
    let mut dnsmasq = vec![cfg.join("/etc/dnsmasq.conf"), cfg.join("/etc/ferrite/dnsmasq-lan.conf"), cfg.dns_conf_path()];
    dnsmasq.extend(read_dir_texts(cfg.join("/etc/dnsmasq.d"), ".conf").await.into_iter().map(|(p, _)| p));
    for p in dnsmasq {
        if read_limited(&p).await.is_some_and(|t| dnsmasq_enables_ra(&t)) {
            found.push(format!("dnsmasq 配置 {} 里有 enable-ra", p.display()));
        }
    }
    // 2. networkd：各目录里的 .network 和 .network.d/*.conf
    for base in ["/etc/systemd/network", "/run/systemd/network", "/usr/lib/systemd/network"] {
        let dir = cfg.join(base);
        // (文件, 内容, 决定“管不管 br-lan”的那份 .network 内容)
        let mut files: Vec<(PathBuf, String, Option<String>)> =
            read_dir_texts(dir.clone(), ".network").await.into_iter().map(|(p, t)| (p, t.clone(), Some(t))).collect();
        if let Ok(mut rd) = tokio::fs::read_dir(&dir).await {
            while let Ok(Some(e)) = rd.next_entry().await {
                let name = e.file_name().to_string_lossy().to_string();
                if let Some(parent) = name.strip_suffix(".d") {
                    // drop-in 跟着它的主文件走：主文件可能在三个目录里的任何一个
                    let mut main = None;
                    for b in ["/etc/systemd/network", "/run/systemd/network", "/usr/lib/systemd/network"] {
                        if let Some(t) = read_limited(&cfg.join(b).join(parent)).await {
                            main = Some(t);
                            break;
                        }
                    }
                    if parent.ends_with(".network") {
                        files.extend(read_dir_texts(e.path(), ".conf").await.into_iter().map(|(p, t)| (p, t, main.clone())));
                    }
                }
            }
        }
        for (p, t, main) in files {
            // 找不到主文件的 drop-in 保守地算“会用在 br-lan 上”
            if networkd_sends_ra(&t) && main.as_deref().is_none_or(network_matches_lan) {
                found.push(format!("networkd 配置 {} 里有 IPv6SendRA=yes", p.display()));
            }
        }
    }
    // 3. 系统自带的 radvd 服务
    let sys_conf = cfg.join("/etc/radvd.conf");
    if cfg.fake.is_some() {
        if sys_conf.exists() {
            found.push("系统自带的 radvd 有配置文件 /etc/radvd.conf".into());
        }
    } else {
        if run("systemctl", &["is-active", "--quiet", "radvd.service"], CMD_TIMEOUT).await.ok {
            found.push("系统自带的 radvd.service 正在运行（请先 systemctl disable --now radvd）".into());
        } else if sys_conf.exists() && run("systemctl", &["is-enabled", "--quiet", "radvd.service"], CMD_TIMEOUT).await.ok {
            found.push("系统自带的 radvd.service 已设为开机启动并有 /etc/radvd.conf，重启后会和 Ferrite 同时发 RA".into());
        }
        // 4. 别的 radvd 进程（不是 Ferrite 的）
        let r = run("pgrep", &["-x", "radvd"], CMD_TIMEOUT).await;
        // 只算和 agent 在同一个网络命名空间里的（别的命名空间里的 radvd 碰不到 br-lan，比如容器或实验用的假运营商）
        let my_ns = tokio::fs::read_link("/proc/self/ns/net").await.ok();
        let mut others: Vec<&str> = Vec::new();
        for pid in r.stdout.split_whitespace() {
            // Ferrite 自己的 radvd 有两个进程（主进程 + 权限分离的子进程），按 cgroup 认，不按 MainPID
            if read_limited(&PathBuf::from(format!("/proc/{pid}/cgroup"))).await.is_some_and(|c| in_unit_cgroup(&c, RADVD_UNIT_NAME)) {
                continue;
            }
            let ns = tokio::fs::read_link(format!("/proc/{pid}/ns/net")).await.ok();
            if my_ns.is_none() || ns.is_none() || ns == my_ns {
                others.push(pid);
            }
        }
        if !others.is_empty() {
            found.push(format!("有别的 radvd 进程在运行（pid {}）", others.join(", ")));
        }
    }
    found
}

// ───────────── 预检 ─────────────

pub async fn preflight(cfg: &AgentConfig, plan: &Ipv6Plan) -> Vec<Check> {
    // 防火墙那部分：nft -c 语法检查、不会把管理口锁在外面
    let mut checks = fw_ops::preflight(cfg, &plan.fw).await;
    let Some(spec) = &plan.spec else {
        return checks;
    };
    // 只读磁盘的检查，开发模式下也真做
    checks.extend(disk_checks(cfg, spec).await);
    let conflicts = other_ra_sources(cfg).await;
    checks.push(if conflicts.is_empty() {
        pass("局域网里只有 Ferrite 一个 RA 来源", "")
    } else {
        fail("局域网里只有 Ferrite 一个 RA 来源", format!("发现别的会发路由通告的东西，两个同时发会让终端地址和路由乱掉：\n{}", conflicts.join("\n")))
    });
    if spec.pppoe {
        checks.push(pass("启用 / 关闭 IPv6 会让 PPPoE 重新拨号一次", "IPv4 会断几秒，之后不会再因 IPv6 变化而断"));
    }

    if cfg.fake.is_some() {
        fake_log(&cfg.root, &format!("preflight ipv6 enabled=true pppoe={}", spec.pppoe)).await;
        checks.push(skipped("radvd --configtest 校验", "开发模式：未执行真实工具"));
        if cfg.fake_flag("fake-preflight-fail") {
            checks.push(fail("（开发模式模拟）预检失败", "存在哨兵文件 fake-preflight-fail"));
        }
        return checks;
    }
    if checks.iter().any(Check::is_fail) {
        return checks;
    }
    checks.push(real_checks(cfg, plan).await);
    checks
}

/// 和 WAN / LAN 的交叉检查：IPv6 建立在它们已经配好的基础上
async fn disk_checks(cfg: &AgentConfig, spec: &Ipv6Spec) -> Vec<Check> {
    let mut out = Vec::new();
    let wan_ok = if spec.pppoe {
        cfg.unit_path().exists() && cfg.managed_path(ManagedFile::WanPppPeer).0.exists()
    } else {
        cfg.managed_path(ManagedFile::WanNetwork).0.exists()
    };
    out.push(if wan_ok {
        pass("WAN 已配置并应用", "")
    } else {
        fail("WAN 已配置并应用", "请先在 WAN 页面保存并应用 WAN 配置，再启用 IPv6")
    });
    // IPv6 的 WAN 口必须就是已应用的 WAN：PPPoE 时是拨号接口，否则是 .network 里的物理网卡
    let (wan, pppoe) = crate::wan_ops::applied_ifaces(cfg).await;
    let expected = if pppoe { Some(ferrite_proto::PPPOE_IFNAME.to_string()) } else { wan.first().cloned() };
    let name = "IPv6 使用的就是已应用的 WAN";
    out.push(match expected {
        Some(w) if w == spec.wan_iface && pppoe == spec.pppoe => pass(name, ""),
        Some(w) => fail(name, format!("已应用的 WAN 是 {w}，IPv6 设置里是 {}，请刷新页面重新保存", spec.wan_iface)),
        None if !wan_ok => pass(name, "WAN 未应用，见上一项"),
        None => fail(name, "无法读出已应用的 WAN 网卡"),
    });
    let lan_ok = cfg.managed_path(ManagedFile::LanBridgeNetwork).0.exists();
    out.push(if lan_ok {
        pass("LAN 已配置并应用", "")
    } else {
        fail("LAN 已配置并应用", "请先在 LAN 页面保存并应用 LAN 配置（br-lan），再启用 IPv6")
    });
    out
}

/// 需要真实系统的检查：networkd、radvd 程序、radvd 配置语法
async fn real_checks(cfg: &AgentConfig, plan: &Ipv6Plan) -> Check {
    let name = "radvd --configtest 校验";
    if !run("systemctl", &["is-active", "--quiet", "systemd-networkd.service"], CMD_TIMEOUT).await.ok {
        return fail("systemd-networkd 在运行", "networkd 没有运行，IPv6 前缀委派靠它");
    }
    if !cfg.join(RADVD).exists() {
        return fail("radvd 已安装", "没有找到 /usr/sbin/radvd，请先安装：apt install radvd（装好后关掉系统自带的服务：systemctl disable --now radvd）");
    }
    let Some(conf) = &plan.radvd else { return skipped(name, "") };
    let work = match PreflightDir::create(&cfg.run_dir).await {
        Ok(w) => w,
        Err(e) => return fail(name, format!("创建临时目录失败: {e}")),
    };
    let path = work.path.join("radvd.conf");
    let check = match executor::write_or_remove(&path, Some(conf), 0o644).await {
        Err(e) => fail(name, format!("写临时文件失败: {e}")),
        Ok(()) => {
            let r = run(RADVD, &["--configtest", "-C", &path.to_string_lossy()], CMD_TIMEOUT).await;
            if r.ok { pass(name, "radvd 成功解析了配置") } else { fail(name, format!("radvd 退出码 {:?}：\n{}", r.code, r.tail(10))) }
        }
    };
    work.remove().await;
    check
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

/// 让 networkd 重新读配置，并重配 br-lan（和物理 WAN 网卡）。PPPoE 的 ppp 网卡靠重新拨号重建。
async fn reload_networkd(cfg: &AgentConfig, prefix: &str, wan_iface: Option<&str>) -> Result<(), String> {
    step(cfg, prefix, &["networkctl", "reload"]).await?;
    step(cfg, prefix, &["networkctl", "reconfigure", ferrite_proto::LAN_BRIDGE]).await?;
    if let Some(w) = wan_iface {
        step(cfg, prefix, &["networkctl", "reconfigure", w]).await?;
    }
    Ok(())
}

pub async fn activate(cfg: &AgentConfig, plan: &Ipv6Plan, snap: &Ipv6Snapshot) -> Result<(), String> {
    fw_ops::activate(cfg, &plan.fw).await?;
    step(cfg, "", &["systemctl", "daemon-reload"]).await?;
    match &plan.spec {
        Some(spec) => {
            step(cfg, "", &["systemctl", "enable", RADVD_UNIT_NAME]).await?;
            reload_networkd(cfg, "", (!spec.pppoe).then_some(spec.wan_iface.as_str())).await?;
            if spec.pppoe && snap.pppoe_redial {
                // pppd 要带上 +ipv6 重新拨号才会协商 IPv6CP
                step(cfg, "", &["systemctl", "restart", UNIT_NAME]).await?;
            }
            step(cfg, "", &["systemctl", "restart", RADVD_UNIT_NAME]).await?;
            // 把 radvd 配置对齐到 br-lan 上此刻的前缀（拨号刚完成时可能还没有，监视任务会接着跟）
            ipv6_watch::sync_once(cfg).await;
        }
        None => {
            if cfg.radvd_unit_path().exists() {
                step(cfg, "", &["systemctl", "disable", "--now", RADVD_UNIT_NAME]).await?;
            }
            fw_ops::write_ip6_forward(cfg, "0").await?;
            let wan = read_wan_iface_non_pppoe(cfg).await;
            reload_networkd(cfg, "", wan.as_deref()).await?;
            if snap.pppoe_redial && cfg.unit_path().exists() {
                step(cfg, "", &["systemctl", "restart", UNIT_NAME]).await?;
            }
            // networkd 偶尔没收走前缀派生的地址：主动清掉，否则要等寿命到期（最多 2 小时）
            ipv6_watch::remove_router_addrs(cfg).await;
            ipv6_watch::clear(cfg).await;
        }
    }
    Ok(())
}

/// 关闭时要重配的物理 WAN 网卡：WAN 的 .network 里 `Name=` 那一行（PPPoE 时那是拨号的物理口，不用重配）
async fn read_wan_iface_non_pppoe(cfg: &AgentConfig) -> Option<String> {
    if cfg.unit_path().exists() {
        return None;
    }
    let text = read_limited(&cfg.managed_path(ManagedFile::WanNetwork).0).await?;
    text.lines().find_map(|l| l.trim().strip_prefix("Name=").map(str::to_string))
}

// ───────────── 健康检查 ─────────────

async fn is_active(cfg: &AgentConfig, unit: &str) -> bool {
    if cfg.fake.is_some() {
        return true;
    }
    run("systemctl", &["is-active", "--quiet", unit], CMD_TIMEOUT).await.ok
}

/// IPv4 是否完好：有默认路由；PPPoE 时 pppoe-wan 上有 IPv4 地址。最多等 `wait`（重拨需要时间）。
async fn ipv4_intact(pppoe: bool, wait: Duration) -> Check {
    let name = "IPv4 仍然完好";
    let start = std::time::Instant::now();
    loop {
        let route = run("ip", &["-4", "route", "show", "default"], CMD_TIMEOUT).await.stdout;
        let addr_ok = !pppoe || run("ip", &["-4", "-o", "addr", "show", "dev", PPPOE_IFNAME], CMD_TIMEOUT).await.stdout.contains("inet ");
        if !route.trim().is_empty() && addr_ok {
            return pass(name, route.lines().next().unwrap_or("").trim());
        }
        if start.elapsed() >= wait {
            return fail(name, format!("IPv4 没有恢复：默认路由 {:?}，{PPPOE_IFNAME} 有 IPv4 地址：{addr_ok}", route.trim()));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

pub async fn health(cfg: &AgentConfig, plan: &Ipv6Plan) -> Vec<Check> {
    let mut checks = fw_ops::health(cfg, &plan.fw).await;
    if plan.spec.is_none() {
        // 关闭 IPv6 后 br-lan 上不能再有路由器地址（开发模式也检查：读的是模拟的地址文件）
        let left = ipv6_watch::leftover_router_addrs(cfg).await;
        checks.push(if left.is_empty() {
            pass("br-lan 上没有残留的 IPv6 地址", "")
        } else {
            fail("br-lan 上没有残留的 IPv6 地址", format!("关闭 IPv6 后 br-lan 上还有 {}", left.join(", ")))
        });
    }
    if cfg.fake.is_some() {
        fake_log(&cfg.root, "health-check ipv6").await;
        if cfg.fake_flag("fake-health-fail") {
            checks.push(fail("（开发模式模拟）IPv6 配置已生效", "存在哨兵文件 fake-health-fail"));
        }
        return checks;
    }
    let Some(spec) = &plan.spec else {
        checks.push(if is_active(cfg, RADVD_UNIT_NAME).await {
            fail("radvd 已停止", "关闭 IPv6 后 radvd 还在运行")
        } else {
            pass("radvd 已停止", "")
        });
        checks.push(ipv4_intact(cfg.unit_path().exists(), cfg.pppoe_timeout).await);
        return checks;
    };
    checks.push(ipv4_intact(spec.pppoe, cfg.pppoe_timeout).await);
    checks.push(if is_active(cfg, "systemd-networkd.service").await {
        pass("networkd 在运行", "")
    } else {
        fail("networkd 在运行", "networkd 没有运行")
    });
    // radvd 要稳定运行：等几秒再看一次，配置错误会导致它反复退出
    tokio::time::sleep(Duration::from_secs(2)).await;
    checks.push(if is_active(cfg, RADVD_UNIT_NAME).await {
        pass("radvd 在运行并稳定", "")
    } else {
        fail("radvd 在运行并稳定", format!("{RADVD_UNIT_NAME} 没有在运行：{}", run("journalctl", &["-u", RADVD_UNIT_NAME, "-n", "5", "--no-pager", "-o", "cat"], CMD_TIMEOUT).await.tail(5)))
    });
    if spec.pppoe {
        checks.push(link_local_check(cfg).await);
    }
    // 前缀：只提示，不算失败（运营商不给前缀是降级，不是路由器的错）
    let st = read_status(cfg).await;
    checks.push(if st.lan_prefixes.is_empty() {
        pass("IPv6 前缀", "暂时没有从运营商拿到前缀：IPv6 降级，局域网只有本地 ULA 地址，IPv4 不受影响（拿到后会自动通告）")
    } else {
        pass("IPv6 前缀", format!("br-lan 已有前缀 {}", st.lan_prefixes.join(", ")))
    });
    checks
}

/// PPPoE：pppoe-wan 上应有 IPv6 链路本地地址（IPv6CP 协商成功）
async fn link_local_check(cfg: &AgentConfig) -> Check {
    let name = "PPPoE 协商了 IPv6（有链路本地地址）";
    let start = std::time::Instant::now();
    while start.elapsed() < cfg.pppoe_timeout {
        let r = run("ip", &["-6", "-o", "addr", "show", "dev", PPPOE_IFNAME, "scope", "link"], CMD_TIMEOUT).await;
        if r.stdout.contains("inet6 fe80") {
            return pass(name, "");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    fail(name, "运营商的拨号服务器没有协商 IPv6（IPv6CP）：对端可能不支持 IPv6")
}

// ───────────── 回滚 ─────────────

pub async fn rollback(cfg: &AgentConfig, snap: &Ipv6Snapshot) -> (bool, Vec<String>) {
    let mut problems = Vec::new();
    // 0. 先停掉并 disable radvd：unit 文件马上可能被删，删了以后 disable 会失败
    if cfg.radvd_unit_path().exists() {
        let _ = step(cfg, "rollback: ", &["systemctl", "disable", "--now", RADVD_UNIT_NAME]).await;
    }
    // 1. 防火墙（内核里的表、转发开关、规则文件、unit）
    let (fw_ok, fw_problems) = fw_ops::rollback(cfg, &snap.fw).await;
    problems.extend(fw_problems);
    // 2. 本模块的文件
    let mut files_ok = fw_ok;
    for f in &snap.files {
        if let Err(e) = executor::write_or_remove(&f.path, f.previous.as_deref(), f.mode).await {
            files_ok = false;
            problems.push(format!("恢复 {} 失败: {e}", f.path.display()));
        }
    }
    // 3. 让 networkd 按恢复后的文件重配；PPPoE 的 `+ipv6` 变了要重拨
    let _ = step(cfg, "rollback: ", &["systemctl", "daemon-reload"]).await;
    let wan = read_wan_iface_non_pppoe(cfg).await;
    if let Err(e) = reload_networkd(cfg, "rollback: ", wan.as_deref()).await {
        problems.push(e);
    }
    if snap.pppoe_redial
        && snap.pppoe_was_running
        && cfg.unit_path().exists()
        && let Err(e) = step(cfg, "rollback: ", &["systemctl", "restart", UNIT_NAME]).await
    {
        problems.push(e);
    }
    // 4. radvd 恢复成原来的状态
    if cfg.radvd_unit_path().exists() {
        if snap.radvd_unit_was_enabled {
            let _ = step(cfg, "rollback: ", &["systemctl", "enable", RADVD_UNIT_NAME]).await;
        }
        let action = if snap.radvd_was_running { "restart" } else { "stop" };
        if let Err(e) = step(cfg, "rollback: ", &[ "systemctl", action, RADVD_UNIT_NAME]).await {
            problems.push(e);
        }
    }
    if ipv6_watch::load_spec(cfg).await.is_none() {
        // 回滚到“没启用 IPv6”：和关闭时一样，清掉前缀派生的残留地址
        ipv6_watch::remove_router_addrs(cfg).await;
        ipv6_watch::clear(cfg).await;
    }
    (files_ok, problems)
}

// ───────────── 读当前状态 ─────────────

/// 从 `ip -6 route show type unreachable` 的输出里取运营商委派下来的前缀（`proto dhcp` 的那条）
pub fn parse_delegated(out: &str) -> Option<String> {
    out.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        (it.next()? == "unreachable").then_some(())?;
        let dst = it.next()?;
        (l.contains("proto dhcp") && dst.contains('/')).then(|| dst.to_string())
    })
}

/// 从 `networkctl status <wan> --json=short` 里取 DHCPv6 租约里的前缀（/64 时 networkd 不加不可达路由，只能从这里看）
pub fn parse_delegated_json(out: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(out).ok()?;
    let p = v.get("DHCPv6Client")?.get("Prefixes")?.as_array()?.first()?;
    let bytes: Vec<u8> = p.get("Prefix")?.as_array()?.iter().map(|b| b.as_u64().and_then(|b| u8::try_from(b).ok())).collect::<Option<_>>()?;
    let octets: [u8; 16] = bytes.try_into().ok()?;
    let len = p.get("PrefixLength")?.as_u64().filter(|l| (1..=128).contains(l))?;
    Some(format!("{}/{len}", std::net::Ipv6Addr::from(octets)))
}

pub async fn read_status(cfg: &AgentConfig) -> Ipv6Status {
    let spec = ipv6_watch::load_spec(cfg).await;
    let mut st = Ipv6Status { configured: spec.is_some() && cfg.radvd_conf_path().exists(), ..Default::default() };
    ipv6_watch::fill_status(&ipv6_watch::load(cfg).await, &mut st);
    if cfg.fake.is_some() {
        st.radvd_running = st.configured;
        st.lan_prefixes = ipv6_watch::lan_prefixes(cfg).await.iter().map(ToString::to_string).collect();
        return st;
    }
    st.radvd_running = is_active(cfg, RADVD_UNIT_NAME).await;
    if let Some(spec) = spec {
        let r = run("ip", &["-6", "-o", "addr", "show", "dev", &spec.wan_iface, "scope", "global"], CMD_TIMEOUT).await;
        st.wan_addrs = r.stdout.lines().filter_map(|l| l.split_whitespace().skip_while(|w| *w != "inet6").nth(1).map(str::to_string)).collect();
        let r = run("ip", &["-6", "route", "show", "default", "dev", &spec.wan_iface], CMD_TIMEOUT).await;
        st.default_route = !r.stdout.trim().is_empty();
        let r = run("networkctl", &["status", &spec.wan_iface, "--json=short"], CMD_TIMEOUT).await;
        st.delegated = parse_delegated_json(&r.stdout);
        if st.delegated.is_none() {
            // 老版本 networkctl 没有 JSON 里的前缀：退回看不可达路由（只有比 /64 大的前缀才有）
            let r = run("ip", &["-6", "route", "show", "type", "unreachable"], CMD_TIMEOUT).await;
            st.delegated = parse_delegated(&r.stdout);
        }
        st.lan_prefixes = ipv6_watch::lan_prefixes(cfg).await.iter().map(ToString::to_string).collect();
    }
    st
}

/// (WAN 的 IPv6 配置, br-lan 的 IPv6 配置, radvd 配置) 在磁盘上的内容；WAN 的取独立文件或 drop-in 里存在的那份
pub async fn read_current(cfg: &AgentConfig) -> ([Option<String>; 3], Ipv6Status) {
    let wan = match read_limited(&cfg.join(IPV6_WAN_NETWORK)).await {
        Some(t) => Some(t),
        None => read_limited(&cfg.join(IPV6_WAN_DROPIN)).await,
    };
    let lan = read_limited(&cfg.join(IPV6_LAN_DROPIN)).await;
    let radvd = read_limited(&cfg.radvd_conf_path()).await;
    ([wan, lan, radvd], read_status(cfg).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_other_ra_sources_in_text() {
        assert!(dnsmasq_enables_ra("interface=br-lan\nenable-ra\n"));
        assert!(dnsmasq_enables_ra("  enable-ra  \n"));
        assert!(!dnsmasq_enables_ra("# enable-ra\nno-ra-here=1\ndhcp-range=::1,constructor:br-lan,ra-stateless\n"));
        assert!(networkd_sends_ra("[Network]\nIPv6SendRA=yes\n"));
        assert!(networkd_sends_ra("IPv6SendRA = true\n".replace(" = ", "=").as_str()));
        assert!(!networkd_sends_ra("[Network]\nIPv6SendRA=no\n# IPv6SendRA=yes\n"));
        assert!(!networkd_sends_ra("IPv6AcceptRA=yes\n"));
        // 只管 br-lan 的才算；Debian 自带的容器 / 虚拟机网卡配置不算
        assert!(network_matches_lan("[Match]\nName=br-lan\n"));
        assert!(network_matches_lan("[Match]\nName=br-*\n"));
        assert!(network_matches_lan("[Match]\nType=bridge\n"));
        assert!(network_matches_lan("[Match]\nName=!ve-*\n"));
        assert!(!network_matches_lan("[Match]\nName=ve-* vz-*\n"));
        assert!(!network_matches_lan("[Match]\nName=vt-*\n\n[Network]\nIPv6SendRA=yes\n"));
        assert!(!network_matches_lan("[Match]\nName=!br-*\n"));
        assert!(in_unit_cgroup("0::/system.slice/ferrite-radvd.service\n", "ferrite-radvd.service"));
        assert!(!in_unit_cgroup("0::/system.slice/radvd.service\n", "ferrite-radvd.service"));
        assert!(!in_unit_cgroup("0::/user.slice/user-1000.slice/session-3.scope\n", "ferrite-radvd.service"));
    }

    #[test]
    fn finds_delegated_prefix_in_route_output() {
        let out = "unreachable 2001:db8:10:10::/60 dev lo proto dhcp metric 1024 pref medium\nunreachable ::/96 dev lo metric 1024\n";
        assert_eq!(parse_delegated(out).as_deref(), Some("2001:db8:10:10::/60"));
        assert_eq!(parse_delegated(""), None);
        // networkctl 的 JSON（systemd 257 实测格式）：/64 时只有这里有
        let j = r#"{"DHCPv6Client":{"Prefixes":[{"Prefix":[32,1,13,184,0,16,48,0,0,0,0,0,0,0,0,0],"PrefixLength":64}]}}"#;
        assert_eq!(parse_delegated_json(j).as_deref(), Some("2001:db8:10:3000::/64"));
        assert_eq!(parse_delegated_json(r#"{"DHCPv6Client":{"Lease":{}}}"#), None);
        assert_eq!(parse_delegated_json(r#"{"DHCPv6Client":{"Prefixes":[{"Prefix":[1,2],"PrefixLength":64}]}}"#), None);
        assert_eq!(parse_delegated_json("not json"), None);
        assert_eq!(parse_delegated("unreachable fe80::/64 dev lo metric 1\n"), None);
    }
}
