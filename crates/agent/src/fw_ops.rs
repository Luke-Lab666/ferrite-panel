//! 防火墙变更的具体动作：预检、备份、生效、健康检查、回滚。
//!
//! - 规则由 agent 自己用 `ferrite_proto::firewall::render` 渲染，panel 送不进任何规则文本；
//! - 只操作 `inet ferrite` 一张表：规则文件开头是“建表 → 删表 → 重建”，`nft -f` 一个事务原子替换；
//! - 备份的是**内核里实际生效的表**（`nft list table`），不只是磁盘文件——有人手工改过也能原样恢复；
//! - 回滚后再读一次内核里的表和快照比对，不一致就如实报告“没有完全恢复”。

use std::path::{Path, PathBuf};

use ferrite_proto::{
    Check, LAN_BRIDGE,
    firewall::{FW_TABLE, SYSCTL_FORWARD, SYSCTL_FORWARD6, replace_prelude},
};
use serde::{Deserialize, Serialize};

use crate::{
    config::{AgentConfig, FIREWALL_UNIT, FIREWALL_UNIT_NAME},
    executor::{self, fake_log, run},
    validate::FirewallPlan,
    wan_ops::{CMD_TIMEOUT, FileBackup, PreflightDir, fail, pass, read_limited, skipped},
};

const NFT: &str = "/usr/sbin/nft";

/// 防火墙回滚所需的全部信息（持久化到磁盘）。
/// `ip_forward_was` 是必填字段：反序列化时靠它和 WAN / LAN 的备份区分开。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FwSnapshot {
    pub files: Vec<FileBackup>,
    /// 应用前内核里的 `inet ferrite` 表（`nft list table` 的输出）；None 表示原来没有这张表
    pub live_table: Option<String>,
    pub ip_forward_was: String,
    /// 应用前的 IPv6 转发开关（旧版本落盘的备份没有这个字段，按 "0" 处理）
    #[serde(default = "zero")]
    pub ip6_forward_was: String,
    pub unit_was_enabled: bool,
}

fn zero() -> String {
    "0".into()
}

pub fn targets(cfg: &AgentConfig, plan: &FirewallPlan) -> Vec<(PathBuf, u32, Option<String>)> {
    vec![
        (cfg.fw_rules_path(), 0o644, Some(plan.rules.clone())),
        (
            cfg.fw_sysctl_path(),
            0o644,
            Some(if plan.spec.ipv6 { format!("{SYSCTL_FORWARD}{SYSCTL_FORWARD6}") } else { SYSCTL_FORWARD.to_string() }),
        ),
        (cfg.fw_unit_path(), 0o644, Some(FIREWALL_UNIT.to_string())),
    ]
}

// ───────────── 内核里的表、转发开关 ─────────────

/// 读内核里实际生效的 `inet ferrite` 表。Ok(None) 表示没有这张表。
/// 假执行模式下读 `<root>/fake-nft-live`。
pub async fn live_table(cfg: &AgentConfig) -> Result<Option<String>, String> {
    if cfg.fake.is_some() {
        return Ok(read_limited(&cfg.root.join("fake-nft-live")).await);
    }
    let r = run(NFT, &["list", "table", "inet", FW_TABLE], CMD_TIMEOUT).await;
    if r.ok {
        return crate::traffic::policy_only(&r.stdout).map(Some);
    }
    if r.stderr.contains("No such file or directory") {
        return Ok(None);
    }
    Err(format!("读取当前防火墙规则失败：{}", r.tail(5)))
}

/// 规则文本里 `table inet ferrite {` 开始到结尾的部分（`nft list table` 输出的就是这个形状）。
fn table_body(rules: &str) -> &str {
    let head = format!("table inet {FW_TABLE} {{");
    rules.find(&head).map_or(rules, |i| &rules[i..])
}

/// 用“建表 → 删表 → 重建”的方式原子加载一张表的内容。
async fn load_table(cfg: &AgentConfig, body: &str, prefix: &str) -> Result<(), String> {
    if cfg.fake.is_some() {
        fake_log(&cfg.root, &format!("{prefix}nft -f <inet {FW_TABLE}>")).await;
        if !prefix.is_empty() && cfg.fake_flag("fake-nft-rollback-fail") {
            return Err("（开发模式模拟）恢复防火墙规则失败".into());
        }
        return executor::write_or_remove(&cfg.root.join("fake-nft-live"), Some(body), 0o600)
            .await
            .map_err(|e| e.to_string());
    }
    let work = PreflightDir::create(&cfg.run_dir).await.map_err(|e| format!("无法创建临时目录: {e}"))?;
    let file = work.path.join("restore.nft");
    let text = format!("{}{body}", replace_prelude());
    let result = match executor::write_or_remove(&file, Some(&text), 0o600).await {
        Err(e) => Err(format!("写临时文件失败: {e}")),
        Ok(()) => {
            let r = run(NFT, &["-f", &file.to_string_lossy()], CMD_TIMEOUT).await;
            if r.ok { Ok(()) } else { Err(format!("nft -f 失败：{}", r.tail(10))) }
        }
    };
    work.remove().await;
    result
}

async fn delete_table(cfg: &AgentConfig, prefix: &str) -> Result<(), String> {
    if cfg.fake.is_some() {
        fake_log(&cfg.root, &format!("{prefix}nft delete table inet {FW_TABLE}")).await;
        let _ = executor::write_or_remove(&cfg.root.join("fake-nft-live"), None, 0o600).await;
        return Ok(());
    }
    let r = run(NFT, &["delete", "table", "inet", FW_TABLE], CMD_TIMEOUT).await;
    if r.ok || r.stderr.contains("No such file or directory") {
        Ok(())
    } else {
        Err(format!("删除防火墙表失败：{}", r.tail(5)))
    }
}

async fn read_ip_forward(cfg: &AgentConfig) -> String {
    tokio::fs::read_to_string(cfg.ip_forward_path()).await.map(|s| s.trim().to_string()).unwrap_or_else(|_| "0".into())
}

/// 直接写内核开关（/proc 下的文件不能用“临时文件 + rename”）。只接受 "0" / "1"。
async fn write_ip_forward(cfg: &AgentConfig, value: &str) -> Result<(), String> {
    let v = if value == "1" { "1" } else { "0" };
    let path = cfg.ip_forward_path();
    if cfg.fake.is_some() {
        if let Some(dir) = path.parent() {
            let _ = tokio::fs::create_dir_all(dir).await;
        }
        fake_log(&cfg.root, &format!("ip_forward={v}")).await;
    }
    tokio::fs::write(&path, format!("{v}\n")).await.map_err(|e| format!("设置 IPv4 转发失败: {e}"))
}

pub async fn read_ip6_forward(cfg: &AgentConfig) -> String {
    tokio::fs::read_to_string(cfg.ip6_forward_path()).await.map(|s| s.trim().to_string()).unwrap_or_else(|_| "0".into())
}

/// 同 [`write_ip_forward`]，写 IPv6 转发开关
pub async fn write_ip6_forward(cfg: &AgentConfig, value: &str) -> Result<(), String> {
    let v = if value == "1" { "1" } else { "0" };
    let path = cfg.ip6_forward_path();
    if cfg.fake.is_some() {
        if let Some(dir) = path.parent() {
            let _ = tokio::fs::create_dir_all(dir).await;
        }
        fake_log(&cfg.root, &format!("ip6_forward={v}")).await;
    }
    tokio::fs::write(&path, format!("{v}\n")).await.map_err(|e| format!("设置 IPv6 转发失败: {e}"))
}

async fn step(cfg: &AgentConfig, prefix: &str, args: &[&str]) -> Result<(), String> {
    if cfg.fake.is_some() {
        fake_log(&cfg.root, &format!("{prefix}{}", args.join(" "))).await;
        return Ok(());
    }
    let r = run(args[0], &args[1..], CMD_TIMEOUT).await;
    if r.ok { Ok(()) } else { Err(format!("`{}` 执行失败：{}", args.join(" "), r.tail(10))) }
}

// ───────────── 备份 / 读取现状 ─────────────

pub async fn capture(cfg: &AgentConfig, plan: &FirewallPlan) -> std::io::Result<FwSnapshot> {
    let mut files = Vec::new();
    for (path, mode, _) in targets(cfg, plan) {
        let previous = executor::read_if_exists(&path).await?;
        files.push(FileBackup { path, mode, previous });
    }
    let live_table = live_table(cfg).await.map_err(std::io::Error::other)?;
    let (unit_was_enabled, _) = crate::wan_ops::unit_snapshot(cfg, FIREWALL_UNIT_NAME, &cfg.fw_unit_path()).await;
    Ok(FwSnapshot {
        files,
        live_table,
        ip_forward_was: read_ip_forward(cfg).await,
        ip6_forward_was: read_ip6_forward(cfg).await,
        unit_was_enabled,
    })
}

/// (规则文件, 内核里实际生效的表)
pub async fn read_current(cfg: &AgentConfig) -> (Option<String>, Option<String>) {
    (read_limited(&cfg.fw_rules_path()).await, live_table(cfg).await.ok().flatten())
}

// ───────────── 预检 ─────────────

fn trusted_set(plan: &FirewallPlan) -> Vec<String> {
    let mut v = vec!["lo".to_string(), LAN_BRIDGE.to_string()];
    v.extend(plan.spec.trusted_ifaces.iter().cloned());
    v
}

/// 信任口、允许转发的网口不能是已应用的 WAN 接口（含物理网卡），否则外网可直达本机或局域网
async fn wan_overlap_check(cfg: &AgentConfig, spec: &ferrite_proto::firewall::FirewallSpec) -> Check {
    let name = "信任与转发网口不含 WAN";
    let (wan, _) = crate::wan_ops::applied_ifaces(cfg).await;
    let hit = wan.iter().find_map(|w| {
        spec.trusted_ifaces.iter().find(|t| *t == w).map(|t| format!("信任网口 {t} 是 WAN 接口"))
            .or_else(|| spec.forward_ifaces.iter().find(|p| ferrite_proto::firewall::iface_pattern_matches(p, w))
                .map(|p| format!("允许转发的 {p} 会匹配 WAN 接口 {w}")))
    });
    match hit {
        Some(why) => fail(name, why),
        None => pass(name, ""),
    }
}

pub async fn preflight(cfg: &AgentConfig, plan: &FirewallPlan) -> Vec<Check> {
    let mut checks = vec![lockout_check(cfg, plan).await, wan_overlap_check(cfg, &plan.spec).await];
    match crate::policy_ops::saved(cfg).await {
        Ok(c) if c.enabled() && plan.spec.traffic_wan.as_ref() != Some(&c.wan) => {
            checks.push(fail("设备策略依赖", "请先关闭设备策略和 CAKE，再切换或停用计数出口"));
        }
        Err(_) => checks.push(fail("设备策略依赖", "无法核对已应用的设备策略")),
        _ => {}
    }
    if cfg.fake.is_some() {
        fake_log(&cfg.root, &format!("preflight firewall forwards={}", plan.spec.forwards.len())).await;
        let note = "开发模式：未执行真实工具";
        checks.push(skipped("nft -c 校验规则", note));
        checks.push(skipped("systemd-analyze verify", note));
        if cfg.fake_flag("fake-preflight-fail") {
            checks.push(fail("（开发模式模拟）预检失败", "存在哨兵文件 fake-preflight-fail"));
        }
        return checks;
    }
    if !Path::new(NFT).exists() {
        checks.push(fail("nftables 已安装", "没有找到 /usr/sbin/nft，请先安装：apt install nftables"));
        return checks;
    }
    let work = match PreflightDir::create(&cfg.run_dir).await {
        Ok(w) => w,
        Err(e) => {
            checks.push(fail("nft -c 校验规则", format!("无法创建临时目录: {e}")));
            return checks;
        }
    };
    let rules_tmp = work.path.join("firewall.nft");
    match executor::write_or_remove(&rules_tmp, Some(&plan.rules), 0o600).await {
        Err(e) => checks.push(fail("nft -c 校验规则", format!("写临时文件失败: {e}"))),
        Ok(()) => {
            // -c：内核走一遍完整的事务检查，但不提交
            let r = run(NFT, &["-c", "-f", &rules_tmp.to_string_lossy()], CMD_TIMEOUT).await;
            checks.push(if r.ok {
                pass("nft -c 校验规则", "内核检查通过（只检查、未生效）")
            } else {
                fail("nft -c 校验规则", r.tail(15))
            });
        }
    }
    let unit_tmp = work.path.join(FIREWALL_UNIT_NAME);
    match executor::write_or_remove(&unit_tmp, Some(FIREWALL_UNIT), 0o644).await {
        Err(e) => checks.push(fail("systemd-analyze verify", format!("写临时文件失败: {e}"))),
        Ok(()) => {
            let r = run("systemd-analyze", &["verify", &unit_tmp.to_string_lossy()], CMD_TIMEOUT).await;
            checks.push(if r.ok { pass("systemd-analyze verify", FIREWALL_UNIT_NAME) } else { fail("systemd-analyze verify", r.tail(15)) });
        }
    }
    work.remove().await;
    checks
}

/// 防锁死：当前有入站连接（SSH、面板……）的网卡如果不在信任区，应用后新连接会被拒绝，
/// 可能把自己锁在外面。已建立的连接本身不会断（规则放行 established），所以 30 秒确认发现不了这个问题，
/// 必须在应用前拦下。
async fn lockout_check(cfg: &AgentConfig, plan: &FirewallPlan) -> Check {
    let name = "防锁死：有入站连接的网卡都在信任区";
    let trusted = trusted_set(plan);
    let inbound: Vec<(String, String)> = if cfg.fake.is_some() {
        read_limited(&cfg.root.join("fake-inbound-ifaces"))
            .await
            .unwrap_or_default()
            .lines()
            .map(|l| (l.trim().to_string(), "（模拟）".to_string()))
            .filter(|(i, _)| !i.is_empty())
            .collect()
    } else {
        match inbound_connections().await {
            Ok(v) => v,
            Err(e) => return fail(name, format!("无法确定当前的入站连接：{e}")),
        }
    };
    let bad: Vec<String> =
        inbound.iter().filter(|(i, _)| !trusted.contains(i)).map(|(i, d)| format!("{i}：{d}")).collect();
    if bad.is_empty() {
        pass(name, format!("信任区：{}", trusted.join(", ")))
    } else {
        fail(
            name,
            format!(
                "下面这些网卡上有人正连着本机，但它们不在信任区，应用后新的连接会被拒绝（可能把自己锁在外面）。\
                 请把它们加进信任网口：\n{}",
                bad.join("\n")
            ),
        )
    }
}

/// 当前所有入站 TCP 连接所在的网卡：(网卡, 说明)。
async fn inbound_connections() -> Result<Vec<(String, String)>, String> {
    let listen = run("ss", &["-Hltn"], CMD_TIMEOUT).await;
    let est = run("ss", &["-Htn", "state", "established"], CMD_TIMEOUT).await;
    if !listen.ok || !est.ok {
        return Err(format!("ss 执行失败：{}{}", listen.tail(3), est.tail(3)));
    }
    let listening: Vec<String> =
        listen.stdout.lines().filter_map(|l| l.split_whitespace().nth(3)).filter_map(port_of).collect();
    let mut out: Vec<(String, String)> = Vec::new();
    for (local, peer) in parse_established(&est.stdout) {
        let Some(lport) = port_of(&local) else { continue };
        if !listening.contains(&lport) {
            continue; // 本机主动连出去的，不是入站
        }
        let Some(pip) = ip_of(&peer) else { continue };
        let dev = if pip.starts_with("127.") || pip == "::1" {
            "lo".to_string()
        } else {
            let r = run("ip", &["-o", "route", "get", &pip], CMD_TIMEOUT).await;
            match route_dev(&r.stdout) {
                Some(d) => d,
                None => continue,
            }
        };
        let desc = format!("来自 {pip} 到本机 {lport} 端口");
        if !out.iter().any(|(d, _)| *d == dev) {
            out.push((dev, desc));
        }
    }
    Ok(out)
}

/// `ss -Htn state established` 每行：Recv-Q Send-Q 本地地址:端口 对端地址:端口 [进程]
pub fn parse_established(out: &str) -> Vec<(String, String)> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 4).then(|| (f[2].to_string(), f[3].to_string()))
        })
        .collect()
}

fn port_of(addr: &str) -> Option<String> {
    addr.rsplit_once(':').map(|(_, p)| p.to_string()).filter(|p| p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty())
}

/// "192.0.2.1:53412" / "[::ffff:192.0.2.1]:53412" / "[fe80::1%enp0s1]:22" → IP
pub fn ip_of(addr: &str) -> Option<String> {
    let (host, _) = addr.rsplit_once(':')?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let host = host.split('%').next()?;
    let host = host.strip_prefix("::ffff:").unwrap_or(host);
    host.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string())
}

/// `ip -o route get X` 输出里 `dev` 后面的网卡名
pub fn route_dev(out: &str) -> Option<String> {
    let mut it = out.split_whitespace();
    while let Some(w) = it.next() {
        if w == "dev" {
            return it.next().map(str::to_string);
        }
    }
    None
}

// ───────────── 生效 / 健康检查 ─────────────

pub async fn activate(cfg: &AgentConfig, plan: &FirewallPlan) -> Result<(), String> {
    if cfg.fake.is_some() {
        load_table(cfg, table_body(&plan.rules), "").await?;
    } else {
        // 直接加载刚写好的规则文件（开头自带“建表 → 删表 → 重建”，一个事务）
        step(cfg, "", &[NFT, "-f", &cfg.fw_rules_path().to_string_lossy()]).await?;
    }
    write_ip_forward(cfg, "1").await?;
    // IPv6 转发：启用 IPv6 时打开；没启用就不去动它（别的软件可能也在用）
    if plan.spec.ipv6 {
        write_ip6_forward(cfg, "1").await?;
    }
    step(cfg, "", &["systemctl", "daemon-reload"]).await?;
    step(cfg, "", &["systemctl", "enable", FIREWALL_UNIT_NAME]).await
}

pub async fn health(cfg: &AgentConfig, plan: &FirewallPlan) -> Vec<Check> {
    let mut checks = Vec::new();
    if cfg.fake.is_some() {
        fake_log(&cfg.root, "health-check firewall").await;
        if let Ok(s) = std::fs::read_to_string(cfg.root.join("fake-health-slow")) {
            let ms = s.trim().parse().unwrap_or(1000);
            tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
        }
    }
    if cfg.fake_flag("fake-health-fail") {
        checks.push(fail("（开发模式模拟）防火墙规则已生效", "存在哨兵文件 fake-health-fail"));
        return checks;
    }
    let name = "防火墙规则已在内核中生效";
    match live_table(cfg).await {
        Ok(Some(t)) => {
            let chains = ["chain input", "chain forward", "chain prerouting", "chain postrouting"];
            let missing: Vec<&str> = chains.iter().copied().filter(|c| !t.contains(c)).collect();
            let dnat = t.lines().filter(|l| l.contains("dnat ip to")).count();
            if plan.spec.rule_stats && !crate::rule_stats::matches_plan(&plan.rules, &t) {
                checks.push(fail(name, "规则计数器标记缺失或不一致"));
            } else if plan.spec.traffic_wan.is_some() && !crate::traffic::has_meter(&t) {
                checks.push(fail(name, "设备统计链或计数集合缺失"));
            } else if !missing.is_empty() {
                checks.push(fail(name, format!("内核里的表缺少：{}", missing.join(", "))));
            } else if dnat != plan.spec.forwards.len() || !t.contains("masquerade") {
                checks.push(fail(name, format!("端口转发应有 {} 条，内核里是 {dnat} 条", plan.spec.forwards.len())));
            } else {
                checks.push(pass(name, format!("inet {FW_TABLE}：{} 条链，{dnat} 条端口转发，伪装已启用", if plan.spec.traffic_wan.is_some() { 5 } else { 4 })));
            }
        }
        Ok(None) => checks.push(fail(name, "内核里没有 inet ferrite 表")),
        Err(e) => checks.push(fail(name, e)),
    }
    let fwd = read_ip_forward(cfg).await;
    checks.push(if fwd == "1" {
        pass("IPv4 转发已打开", "net.ipv4.ip_forward = 1")
    } else {
        fail("IPv4 转发已打开", format!("net.ipv4.ip_forward = {fwd}"))
    });
    checks
}

// ───────────── 回滚 ─────────────

pub async fn rollback(cfg: &AgentConfig, snap: &FwSnapshot) -> (bool, Vec<String>) {
    let mut problems = Vec::new();

    // 0. 先 disable：unit 文件马上可能被删，删了以后 disable 会失败，留下悬空的开机链接。
    //    原来是启用的，后面恢复文件后再 enable 回去。
    if cfg.fw_unit_path().exists() {
        let _ = step(cfg, "rollback: ", &["systemctl", "disable", FIREWALL_UNIT_NAME]).await;
    }

    // 1. 恢复文件
    let mut files_ok = true;
    for f in &snap.files {
        if let Err(e) = executor::write_or_remove(&f.path, f.previous.as_deref(), f.mode).await {
            files_ok = false;
            problems.push(format!("恢复 {} 失败: {e}", f.path.display()));
        }
    }

    // 2. 恢复内核里的表：原来有 → 原样加载快照；原来没有 → 删掉
    let restored = match &snap.live_table {
        Some(body) => load_table(cfg, body, "rollback: ").await,
        None => delete_table(cfg, "rollback: ").await,
    };
    if let Err(e) = restored {
        problems.push(e);
    }

    // 3. 转发开关、开机服务
    if let Err(e) = write_ip_forward(cfg, &snap.ip_forward_was).await {
        problems.push(e);
    }
    if let Err(e) = write_ip6_forward(cfg, &snap.ip6_forward_was).await {
        problems.push(e);
    }
    let _ = step(cfg, "rollback: ", &["systemctl", "daemon-reload"]).await;
    if snap.unit_was_enabled
        && let Err(e) = step(cfg, "rollback: ", &["systemctl", "enable", FIREWALL_UNIT_NAME]).await
    {
        problems.push(e);
    }

    // 4. 只允许恢复后正常流量引起的规则计数增长。
    match live_table(cfg).await {
        Ok(now) if now == snap.live_table => {}
        Ok(Some(now)) if snap.live_table.as_deref().is_some_and(|old| crate::rule_stats::restored(old, &now)) => {}
        Ok(_) => problems.push("回滚后内核里的防火墙规则和应用前不一致".into()),
        Err(e) => problems.push(e),
    }
    let fwd = read_ip_forward(cfg).await;
    if fwd != snap.ip_forward_was {
        problems.push(format!("回滚后 IPv4 转发是 {fwd}，应用前是 {}", snap.ip_forward_was));
    }
    (files_ok, problems)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ss_and_ip_route_output() {
        let est = "0      0      192.0.2.5:22    192.0.2.1:53412\n0 0 127.0.0.1:8080 127.0.0.1:40000\n0 0 [::ffff:192.168.50.1]:8080 [::ffff:192.168.50.10]:5000\n";
        let v = parse_established(est);
        assert_eq!(v.len(), 3);
        assert_eq!(ip_of(&v[0].1).as_deref(), Some("192.0.2.1"));
        assert_eq!(port_of(&v[0].0).as_deref(), Some("22"));
        assert_eq!(ip_of(&v[2].1).as_deref(), Some("192.168.50.10"));
        assert_eq!(ip_of("[fe80::1%enp0s1]:22").as_deref(), Some("fe80::1"));
        assert_eq!(route_dev("192.0.2.1 dev enp0s1 src 192.0.2.5 uid 0 \\    cache").as_deref(), Some("enp0s1"));
        assert_eq!(route_dev("local 127.0.0.1 dev lo table local src 127.0.0.1").as_deref(), Some("lo"));
    }

    #[test]
    fn table_body_starts_at_the_table_block() {
        let r = "#!/usr/sbin/nft -f\ntable inet ferrite\ndelete table inet ferrite\n\ntable inet ferrite {\n}\n";
        assert_eq!(table_body(r), "table inet ferrite {\n}\n");
    }
}
