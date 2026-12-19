//! IPv6 前缀监视：运营商换前缀（重拨、续租失败后重新分配）时，让局域网跟着换，旧前缀立刻弃用。
//!
//! 做法：定时看 br-lan 上有哪些全局 /64 前缀（networkd 的 `DHCPPrefixDelegation` 会按拿到的前缀自动增删地址），
//! 和上次记下的比：
//! - 多了新前缀 → 加进 radvd 配置，终端用 SLAAC 生成新地址；
//! - 旧前缀没了 → 仍然在 radvd 里以“首选寿命 0、有效寿命 2 小时”通告（终端立刻不再用它建新连接，
//!   已有连接最多再维持 2 小时，这是 RFC 4862 允许的下限），到期后从配置里去掉；
//! - 配置有变化才原子写入，然后让 radvd 重新读（`systemctl reload`，不重启，不断 RA）。
//!
//! 这是运行时状态，跟随运营商自动变化，不进 30 秒回滚（应用时存下的规格和状态文件由回滚恢复）。
//! 两个状态文件：`agent-ipv6-spec.json`（应用时存下的规格：MTU、ULA 等，参与回滚）和
//! `agent-ipv6-run.json`（当前前缀、旧前缀及到期时间、最近一次变化的时间，只有这里改）。

use std::net::Ipv6Addr;

use ferrite_proto::ipv6::{Ipv6Spec, Ipv6Status, OLD_PREFIX_VALID_SECS, RaState, render_radvd, self_check_radvd, valid_global_prefix};
use serde::{Deserialize, Serialize};

use crate::{
    config::{AgentConfig, RADVD_UNIT_NAME},
    executor::{self, fake_log, run},
    wan_ops::{CMD_TIMEOUT, read_limited},
};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WatchState {
    /// 当前 br-lan 上的全局 /64 前缀（上次看到的）
    pub current: Vec<Ipv6Addr>,
    /// 旧前缀：(前缀, 到期的 Unix 毫秒)
    pub old: Vec<(Ipv6Addr, i64)>,
    pub last_change_ms: Option<i64>,
}

pub async fn load(cfg: &AgentConfig) -> WatchState {
    read_limited(&cfg.ipv6_run_file()).await.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// 应用时存下的规格；None = IPv6 没启用
pub async fn load_spec(cfg: &AgentConfig) -> Option<Ipv6Spec> {
    read_limited(&cfg.ipv6_spec_file()).await.and_then(|s| serde_json::from_str(&s).ok())
}

pub fn encode_spec(spec: &Ipv6Spec) -> String {
    serde_json::to_string_pretty(spec).unwrap_or_default()
}

async fn save(cfg: &AgentConfig, st: &WatchState) -> std::io::Result<()> {
    let text = serde_json::to_string_pretty(st).unwrap_or_default();
    executor::write_or_remove(&cfg.ipv6_run_file(), Some(&text), 0o600).await
}

/// IPv6 关闭后清掉运行状态
pub async fn clear(cfg: &AgentConfig) {
    let _ = executor::write_or_remove(&cfg.ipv6_run_file(), None, 0o600).await;
}

/// 从 `ip -6 -o addr show dev br-lan scope global` 的输出里取全局 /64 前缀（ULA、非 /64 的不要）
pub fn parse_lan_prefixes(out: &str) -> Vec<Ipv6Addr> {
    let mut v: Vec<Ipv6Addr> = out
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            it.find(|w| *w == "inet6")?;
            let (addr, len) = it.next()?.split_once('/')?;
            if len != "64" {
                return None;
            }
            let prefix = Ipv6Addr::from(u128::from(addr.parse::<Ipv6Addr>().ok()?) & (u128::MAX << 64));
            valid_global_prefix(&prefix).then_some(prefix)
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

/// br-lan 上现在有哪些全局前缀。开发模式读 `<root>/fake-lan-prefixes`（每行一个地址，如 `2001:db8:10:10::1/64`）。
pub async fn lan_prefixes(cfg: &AgentConfig) -> Vec<Ipv6Addr> {
    if cfg.fake.is_some() {
        let text = read_limited(&cfg.root.join("fake-lan-prefixes")).await.unwrap_or_default();
        return parse_lan_prefixes(&text.lines().map(|l| format!("inet6 {l}")).collect::<Vec<_>>().join("\n"));
    }
    let r = run("ip", &["-6", "-o", "addr", "show", "dev", ferrite_proto::LAN_BRIDGE, "scope", "global"], CMD_TIMEOUT).await;
    if r.ok { parse_lan_prefixes(&r.stdout) } else { Vec::new() }
}

/// 从 `ip -6 -o addr show dev br-lan scope global` 的输出里取路由器自己的地址（/64 网段 + `::1`，公网前缀和 ULA 都算）。
/// IPv6 关闭后 br-lan 上不该再有这些地址（br-lan 的 .network 写了 `IPv6AcceptRA=no`，别的程序也不会配 `::1`）。
pub fn parse_router_addrs(out: &str) -> Vec<String> {
    let mut v: Vec<String> = out
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            it.find(|w| *w == "inet6")?;
            let (addr, len) = it.next()?.split_once('/')?;
            let a: Ipv6Addr = addr.parse().ok()?;
            (len == "64" && u128::from(a) & u128::from(u64::MAX) == 1 && !a.is_loopback()).then(|| format!("{a}/64"))
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

async fn router_addrs(cfg: &AgentConfig) -> Vec<String> {
    if cfg.fake.is_some() {
        let text = read_limited(&cfg.root.join("fake-lan-prefixes")).await.unwrap_or_default();
        return parse_router_addrs(&text.lines().map(|l| format!("inet6 {l}")).collect::<Vec<_>>().join("\n"));
    }
    let r = run("ip", &["-6", "-o", "addr", "show", "dev", ferrite_proto::LAN_BRIDGE, "scope", "global"], CMD_TIMEOUT).await;
    if r.ok { parse_router_addrs(&r.stdout) } else { Vec::new() }
}

/// 关闭 IPv6 后清掉 br-lan 上残留的路由器地址，返回删掉的地址。
///
/// networkd 的 `DHCPPrefixDelegation` 分到 br-lan 上的地址带寿命；关闭时偶尔没被收走（drop-in 删了、上游重拨，
/// 几件事的先后不定），就会一直留到寿命到期（最多 2 小时）。这里删掉，并多看几秒：networkd 若晚一步又配回来，接着删。
pub async fn remove_router_addrs(cfg: &AgentConfig) -> Vec<String> {
    let mut removed = Vec::new();
    if cfg.fake.is_some() {
        let left = router_addrs(cfg).await;
        for a in &left {
            fake_log(&cfg.root, &format!("ip -6 addr del {a} dev {}", ferrite_proto::LAN_BRIDGE)).await;
        }
        if !left.is_empty() {
            let path = cfg.root.join("fake-lan-prefixes");
            let text = read_limited(&path).await.unwrap_or_default();
            let keep: String = text.lines().filter(|l| !left.iter().any(|a| a == l.trim())).map(|l| format!("{l}\n")).collect();
            let _ = executor::write_or_remove(&path, Some(&keep), 0o644).await;
        }
        return left;
    }
    let mut quiet = 0;
    for _ in 0..15 {
        let left = router_addrs(cfg).await;
        if left.is_empty() {
            quiet += 1;
            if quiet >= 3 {
                break;
            }
        } else {
            quiet = 0;
            for a in left {
                if run("ip", &["-6", "addr", "del", &a, "dev", ferrite_proto::LAN_BRIDGE], CMD_TIMEOUT).await.ok && !removed.contains(&a) {
                    removed.push(a);
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    removed
}

/// br-lan 上现在还剩哪些路由器地址（健康检查用）
pub async fn leftover_router_addrs(cfg: &AgentConfig) -> Vec<String> {
    router_addrs(cfg).await
}

/// 按新旧前缀算出新状态。`now` 是 Unix 毫秒。返回 (新状态, 前缀是否有变化)。
pub fn advance(prev: &WatchState, now_prefixes: &[Ipv6Addr], now: i64) -> (WatchState, bool) {
    let mut next = prev.clone();
    next.current = now_prefixes.to_vec();
    // 旧前缀：上次有、这次没了的，进入“弃用”；已经在旧列表里的保持原来的到期时间；重新出现的从旧列表里拿掉；到期的丢掉
    for p in &prev.current {
        if !now_prefixes.contains(p) && !next.old.iter().any(|(o, _)| o == p) {
            next.old.push((*p, now + i64::from(OLD_PREFIX_VALID_SECS) * 1000));
        }
    }
    next.old.retain(|(p, until)| *until > now && !now_prefixes.contains(p));
    let changed = prev.current != next.current;
    if changed {
        next.last_change_ms = Some(now);
    }
    (next, changed)
}

pub fn ra_state(st: &WatchState) -> RaState {
    RaState { current: st.current.first().copied(), old: st.old.iter().map(|(p, _)| *p).collect() }
}

/// 同步一次：读系统里的前缀，状态有变化或配置内容不对就重写 radvd 配置并让 radvd 重新读。返回当前状态。
pub async fn sync_once(cfg: &AgentConfig) -> WatchState {
    // 后台监视和应用流程都会调用：串行执行，免得两边同时读旧状态、各自写回，把旧前缀记录弄丢或重复 reload
    static SYNC: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _g = SYNC.lock().await;
    let prev = load(cfg).await;
    let Some(spec) = load_spec(cfg).await else { return prev };
    // 磁盘上没有 radvd 配置（被用户手工删了、或正在回滚）就不动
    let Some(disk) = read_limited(&cfg.radvd_conf_path()).await else { return prev };
    let now = crate::state::now_ms();
    let found = lan_prefixes(cfg).await;
    let (next, _) = advance(&prev, &found, now);
    let want = render_radvd(&spec, &ra_state(&next));
    if self_check_radvd(&want).is_err() {
        return prev;
    }
    if next != prev {
        let _ = save(cfg, &next).await;
    }
    if want != disk && executor::write_or_remove(&cfg.radvd_conf_path(), Some(&want), 0o644).await.is_ok() {
        if cfg.fake.is_some() {
            fake_log(&cfg.root, &format!("reload {RADVD_UNIT_NAME}")).await;
        } else {
            let _ = run("systemctl", &["reload", RADVD_UNIT_NAME], CMD_TIMEOUT).await;
        }
        tracing::info!("IPv6 前缀有变化，已更新 radvd 配置：当前 {:?}，旧 {:?}", next.current, next.old);
    }
    next
}

/// 界面用的状态摘要里由监视状态决定的部分
pub fn fill_status(st: &WatchState, status: &mut Ipv6Status) {
    status.lan_prefixes = st.current.iter().map(ToString::to_string).collect();
    status.old_prefixes = st.old.iter().map(|(p, _)| p.to_string()).collect();
    status.last_change_ms = st.last_change_ms;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_router_addresses_on_lan() {
        let out = "3: br-lan    inet6 2001:db8:10:10::1/64 metric 256 scope global dynamic mngtmpaddr \\       valid_lft 7164sec\n\
                   3: br-lan    inet6 fd12:3456:789a:1::1/64 scope global \\       valid_lft forever\n\
                   3: br-lan    inet6 2001:db8:10:10:a1b2:c3ff:fed4:e5f6/64 scope global dynamic mngtmpaddr\n\
                   3: br-lan    inet6 2001:db8:10:20::1/56 scope global\n\
                   3: br-lan    inet6 2001:db8:10:30::2/64 scope global\n";
        assert_eq!(parse_router_addrs(out), vec!["2001:db8:10:10::1/64".to_string(), "fd12:3456:789a:1::1/64".to_string()]);
        assert!(parse_router_addrs("").is_empty());
    }

    fn a(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_global_slash64_prefixes_only() {
        let out = "3: br-lan    inet6 2001:db8:10:10::1/64 scope global \\       valid_lft forever\n\
                   3: br-lan    inet6 fd12:3456:789a:1::1/64 scope global \\       valid_lft forever\n\
                   3: br-lan    inet6 2001:db8:10:10:a1b2:c3ff:fed4:e5f6/64 scope global dynamic mngtmpaddr\n\
                   3: br-lan    inet6 2001:db8:99::1/128 scope global\n\
                   3: br-lan    inet6 fe80::1/64 scope link\n";
        assert_eq!(parse_lan_prefixes(out), vec![a("2001:db8:10:10::")]);
        assert!(parse_lan_prefixes("").is_empty());
    }

    #[test]
    fn prefix_change_deprecates_the_old_one_then_drops_it() {
        let t0 = 1_000_000;
        let first = WatchState::default();
        let (s1, changed) = advance(&first, &[a("2001:db8:10:10::")], t0);
        assert!(changed && s1.old.is_empty() && s1.last_change_ms == Some(t0));
        // 没变：不算变化
        let (s1b, changed) = advance(&s1, &[a("2001:db8:10:10::")], t0 + 5000);
        assert!(!changed && s1b == s1);
        // 换前缀：旧的进入弃用，2 小时后到期
        let (s2, changed) = advance(&s1, &[a("2001:db8:10:20::")], t0 + 10_000);
        assert!(changed);
        assert_eq!(s2.old, vec![(a("2001:db8:10:10::"), t0 + 10_000 + 7_200_000)]);
        assert_eq!(ra_state(&s2).current, Some(a("2001:db8:10:20::")));
        assert_eq!(ra_state(&s2).old, vec![a("2001:db8:10:10::")]);
        // 到期前保持，到期后去掉
        let (s3, _) = advance(&s2, &[a("2001:db8:10:20::")], t0 + 3_600_000);
        assert_eq!(s3.old.len(), 1);
        let (s4, changed) = advance(&s3, &[a("2001:db8:10:20::")], t0 + 8_000_000);
        assert!(s4.old.is_empty() && !changed);
        // 旧前缀又回来了：从旧列表里拿掉
        let (s5, _) = advance(&s2, &[a("2001:db8:10:10::")], t0 + 20_000);
        assert_eq!(s5.current, vec![a("2001:db8:10:10::")]);
        assert_eq!(s5.old, vec![(a("2001:db8:10:20::"), t0 + 20_000 + 7_200_000)]);
        // 前缀全没了（降级）：没有当前前缀，旧的进入弃用
        let (s6, changed) = advance(&s1, &[], t0 + 30_000);
        assert!(changed && ra_state(&s6).current.is_none() && s6.old.len() == 1);
    }
}
