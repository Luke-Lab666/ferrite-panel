//! 只约束 br-lan 与已计数出口间的转发。独立表、短期地址绑定、固定队列句柄。
//! 不读取面板传入的 IP 或命令。所有地址取自实时邻居，歧义、设备离线或采样中断时不沿用旧绑定。
use crate::{
    AgentConfig,
    executor::{fake_log, read_if_exists, run, write_or_remove},
    state::now_ms,
    traffic,
    wan_ops::{PreflightDir, fail, pass},
};
use ferrite_proto::{
    Check,
    policy::{Config, Plan, Status},
    traffic::Neighbor,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    net::IpAddr,
    path::Path,
    time::Duration,
};
const TABLE: &str = "ferrite_qos";
const OWNER: &str = "ferrite-device-policy-v1";
const NFT: &str = "/usr/sbin/nft";
const TC: &str = "/usr/sbin/tc";
const HANDLE: &str = "f384:";
const TIMEOUT: Duration = Duration::from_secs(4);
type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    policy_before: Config,
    policy_attempt: Config,
    previous_exceeded: Vec<String>,
}
fn allowed(cfg: &AgentConfig) -> Result<()> {
    if cfg.fake.is_some() && cfg.root != Path::new("/")
        || cfg.fake.is_none() && cfg.root == Path::new("/") && cfg!(target_os = "linux")
    {
        Ok(())
    } else {
        Err("当前环境不允许运行设备策略".into())
    }
}
pub(crate) async fn saved(cfg: &AgentConfig) -> Result<Config> {
    let path = cfg.state_dir.join("agent-policy.json");
    let Some(raw) = read_if_exists(&path).await.map_err(|_| "无法读取设备策略")? else {
        return Ok(Config::default());
    };
    let config: Config = serde_json::from_str(&raw).map_err(|_| "设备策略记录损坏")?;
    config.validate()?;
    Ok(config)
}
async fn save(cfg: &AgentConfig, c: &Config) -> Result<()> {
    let body = serde_json::to_string(c).map_err(|_| "无法生成策略")?;
    write_or_remove(&cfg.state_dir.join("agent-policy.json"), c.enabled().then_some(&body), 0o600)
        .await
        .map_err(|_| "无法保存策略".into())
}
fn bindings(neighbors: &[Neighbor]) -> BTreeMap<IpAddr, &str> {
    let mut map = BTreeMap::new();
    let mut ambiguous = BTreeSet::new();
    for n in neighbors {
        if map.insert(n.ip, n.mac.as_str()).is_some_and(|old| old != n.mac) {
            ambiguous.insert(n.ip);
        }
    }
    map.retain(|ip, _| !ambiguous.contains(ip));
    map
}
fn build(c: &Config, over: &[String], neighbors: &[Neighbor], now: i64) -> Result<String> {
    c.validate()?;
    c.check_usage(over)?;
    let ips = bindings(neighbors);
    let mut decl = String::new();
    let mut forward = String::new();
    for (i, r) in c.rules.iter().enumerate() {
        let effect = r.effective(now, over.contains(&r.mac));
        if !effect.blocked && effect.up == 0 && effect.down == 0 {
            continue;
        }
        for up in [true, false] {
            let rate = if up { effect.up } else { effect.down };
            if !effect.blocked && rate == 0 {
                continue;
            }
            let name = format!("{}{}", if up { "u" } else { "d" }, i);
            let statement = if effect.blocked {
                "counter drop".into()
            } else {
                format!("limit rate over {} bytes/second burst 64 kbytes counter drop", rate * 125000)
            };
            // 同一设备两个地址族都跳入同一条限速链，共享一个令牌桶。
            let _ = writeln!(decl, " chain {name} {{ {statement}; }}");
            let (src, dst) = if up { ("br-lan", c.wan.as_str()) } else { (c.wan.as_str(), "br-lan") };
            let mut add = |suffix: &str, ty: &str, key: &str, values: Vec<String>| {
                let set = format!("s{name}{suffix}");
                let _ = writeln!(decl, " set {set} {{ type {ty}; flags timeout; timeout 60s; size 64;");
                if !values.is_empty() {
                    let _ = writeln!(decl, "  elements = {{ {} }}", values.join(", "));
                }
                decl.push_str(" }\n");
                let _ = writeln!(forward, "  iifname \"{src}\" oifname \"{dst}\" {key} @{set} jump {name}");
            };
            if up {
                add("m", "ether_addr", "ether saddr", vec![r.mac.clone()]);
            } else {
                for (ipv4, id, ty, key) in
                    [(true, "v4", "ipv4_addr", "ip daddr"), (false, "v6", "ipv6_addr", "ip6 daddr")]
                {
                    let addresses = ips
                        .iter()
                        .filter(|(ip, mac)| ip.is_ipv4() == ipv4 && **mac == r.mac)
                        .map(|(ip, _)| ip.to_string())
                        .collect::<Vec<_>>();
                    if addresses.len() > 64 {
                        return Err("单设备地址数超过安全上限".into());
                    }
                    add(id, ty, key, addresses);
                }
            }
        }
    }
    Ok(format!(
        "table inet {TABLE} {{\n comment \"{OWNER}\"\n{decl} chain control {{\n  type filter hook forward priority 50; policy accept;\n{forward} }}\n}}\n"
    ))
}
async fn inspect_table(cfg: &AgentConfig) -> Result<bool> {
    if cfg.fake.is_some() {
        if cfg.fake_flag("fake-policy-foreign") {
            return Err("策略表已被其他服务占用".into());
        }
        return Ok(cfg.fake_flag("fake-policy.nft"));
    }
    let r = run(NFT, &["-j", "-t", "list", "table", "inet", TABLE], TIMEOUT).await;
    if !r.ok {
        return if r.stderr.contains("No such file or directory") {
            Ok(false)
        } else {
            Err("无法核对策略表".into())
        };
    }
    let data: Value = serde_json::from_str(&r.stdout).map_err(|_| "无法解析策略表")?;
    let rows = data["nftables"].as_array().ok_or("无法识别策略表")?;
    if !rows.iter().any(|o| o["table"]["name"] == TABLE && o["table"]["comment"] == OWNER)
        || !rows
            .iter()
            .any(|o| o["chain"]["name"] == "control" && o["chain"]["hook"] == "forward" && o["chain"]["prio"] == 50)
    {
        return Err("同名表不属于 Ferrite，已保留原表".into());
    }
    Ok(true)
}
async fn install(cfg: &AgentConfig, body: Option<&str>, dry: bool) -> Result<()> {
    let exists = inspect_table(cfg).await?;
    if body.is_none() && !exists {
        return Ok(());
    }
    if cfg.fake.is_some() {
        if !dry {
            write_or_remove(&cfg.root.join("fake-policy.nft"), body, 0o600).await.map_err(|_| "模拟表写入失败")?;
            fake_log(&cfg.root, "policy: update owned table").await;
        }
        return Ok(());
    }
    let mut text = if exists { format!("delete table inet {TABLE}\n") } else { String::new() };
    if let Some(t) = body {
        text.push_str(&t.replacen("table inet ", "create table inet ", 1));
    }
    let tmp = PreflightDir::create(&cfg.run_dir).await.map_err(|_| "无法准备策略事务")?;
    let file = tmp.path.join("policy.nft");
    let res = async {
        write_or_remove(&file, Some(&text), 0o600).await.map_err(|_| "无法暂存策略")?;
        let path = file.to_str().ok_or("无效的暂存路径")?;
        let check = run(NFT, &["-c", "-f", path], TIMEOUT).await;
        if !check.ok {
            return Err("内核不支持当前策略或语法检查失败".into());
        }
        if !dry && !run(NFT, &["-f", path], TIMEOUT).await.ok {
            return Err("设备策略原子加载失败".into());
        }
        Ok(())
    }
    .await;
    tmp.remove().await;
    res
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Queue {
    Unmanaged,
    Free,
    Owned(u32),
    Other,
}
impl Queue {
    fn label(self) -> String {
        match self {
            Self::Free => "可用".into(),
            Self::Unmanaged => "未接管".into(),
            Self::Owned(m) => format!("CAKE · {m} Mbps"),
            Self::Other => "外部队列".into(),
        }
    }
}
fn parse_queue(raw: &str) -> Result<Queue> {
    let values: Vec<Value> = serde_json::from_str(raw).map_err(|_| "无法读取队列")?;
    let Some(root) = values.iter().find(|v| v["root"] == true) else { return Err("未找到出口根队列".into()) };
    if root["handle"] == "0:" && root["kind"] == "noqueue" {
        return Ok(Queue::Free);
    }
    if root["kind"] == "cake" && root["handle"] == HANDLE {
        let speed =
            root["options"]["bandwidth"].as_u64().or_else(|| root["options"]["bandwidth64"].as_u64()).unwrap_or(0);
        if speed > 0 && speed <= 1_250_000_000 && speed.is_multiple_of(125000) {
            return Ok(Queue::Owned((speed / 125000) as u32));
        }
    }
    Ok(Queue::Other)
}
async fn queue(cfg: &AgentConfig, wan: &str) -> Result<Queue> {
    if wan.is_empty() {
        return Ok(Queue::Unmanaged);
    }
    if cfg.fake.is_some() {
        if cfg.fake_flag("fake-cake-foreign") {
            return Ok(Queue::Other);
        }
        let n = read_if_exists(&cfg.root.join("fake-cake")).await.map_err(|_| "读取模拟队列失败")?;
        return match n {
            None => Ok(Queue::Free),
            Some(v) => Ok(Queue::Owned(v.parse().map_err(|_| "模拟队列错误")?)),
        };
    }
    let r = run(TC, &["-j", "qdisc", "show", "dev", wan], TIMEOUT).await;
    if !r.ok {
        return Err("无法读取出口队列或出口尚未就绪".into());
    }
    parse_queue(&r.stdout)
}
fn check_queue(current: Queue, before: u32, after: u32) -> Result<()> {
    if before == 0 && after == 0 || current == Queue::Free || before > 0 && current == Queue::Owned(before) {
        return Ok(());
    }
    Err("出口已有外部队列或原队列已变化，拒绝覆盖".into())
}
async fn set_queue(cfg: &AgentConfig, wan: &str, before: u32, after: u32, restoring: bool) -> Result<()> {
    if before == 0 && after == 0 {
        return Ok(());
    }
    let q = queue(cfg, wan).await?;
    if restoring && after != 0 && q == Queue::Owned(after) {
        return Ok(());
    }
    check_queue(q, before, after)?;
    if q == Queue::Owned(after) || (after == 0 && q == Queue::Free) {
        return Ok(());
    }
    if cfg.fake.is_some() {
        let value = after.to_string();
        write_or_remove(&cfg.root.join("fake-cake"), (after != 0).then_some(&value), 0o600)
            .await
            .map_err(|_| "模拟队列写入失败")?;
        fake_log(&cfg.root, "policy: change managed CAKE").await;
        return Ok(());
    }
    let result = if after == 0 {
        run(TC, &["qdisc", "del", "dev", wan, "root", "handle", HANDLE], TIMEOUT).await
    } else {
        let op = if q == Queue::Free { "add" } else { "change" };
        run(
            TC,
            &[
                "qdisc",
                op,
                "dev",
                wan,
                "root",
                "handle",
                HANDLE,
                "cake",
                "bandwidth",
                &format!("{after}mbit"),
                "diffserv4",
                "dual-srchost",
                "nat",
            ],
            TIMEOUT,
        )
        .await
    };
    if !result.ok {
        return Err("CAKE 操作未完成，请核对内核模块与队列状态".into());
    }
    Ok(())
}
// 开启新策略时只在实际默认出口挂载，拒绝把管理侧接口当作 WAN。
async fn verify_wan(cfg: &AgentConfig, c: &Config) -> Result<()> {
    if cfg.fake.is_some() {
        return Ok(());
    }
    let result = run("/usr/sbin/ip", &["-j", "-4", "route", "show", "default"], TIMEOUT).await;
    let routes: Vec<Value> = serde_json::from_str(&result.stdout).map_err(|_| "无法核实默认出口")?;
    if !result.ok
        || routes.len() != 1
        || routes[0]["dev"] != c.wan
        || Path::new("/sys/class/net/br-lan/brif").join(&c.wan).exists()
    {
        return Err("策略仅支持单一 IPv4 默认出口，不能选择网桥成员".into());
    }
    Ok(())
}

async fn inputs(cfg: &AgentConfig, c: &Config, over: &[String]) -> Result<Option<String>> {
    if !c.enabled() {
        return Ok(None);
    }
    verify_wan(cfg, c).await?;
    let s = traffic::read(cfg).await.map_err(str::to_owned)?;
    if s.wan.as_ref() != Some(&c.wan) || s.truncated || s.generation == 0 {
        return Err("请先启用对应 WAN 设备统计并检查采样完整性".into());
    }
    if c.rules.is_empty() {
        return Ok(None);
    }
    Ok(Some(build(c, over, &s.neighbors, now_ms() / 1000)?))
}
fn interface<'a>(before: &'a Config, after: &'a Config) -> &'a str {
    if after.enabled() { &after.wan } else { &before.wan }
}
async fn validate(cfg: &AgentConfig, p: &Plan) -> Result<()> {
    allowed(cfg)?;
    p.validate()?;
    if saved(cfg).await? != p.before {
        return Err("执行侧策略已变化，请重新预览".into());
    }
    if p.before.cake_mbps != 0 || p.after.cake_mbps != 0 {
        let q = queue(cfg, interface(&p.before, &p.after)).await?;
        check_queue(q, p.before.cake_mbps, p.after.cake_mbps)?;
    }
    if p.before.rules.is_empty() && inspect_table(cfg).await? {
        return Err("检测到尚未核实的遗留策略表，已停止".into());
    }
    let body = inputs(cfg, &p.after, &p.exceeded).await?;
    install(cfg, body.as_deref(), true).await
}
pub async fn preflight(cfg: &AgentConfig, p: &Plan) -> Vec<Check> {
    let label = "设备策略、出口计数与队列归属";
    match validate(cfg, p).await {
        Err(e) => vec![fail(label, e)],
        Ok(()) => vec![pass(
            label,
            if cfg.fake.is_some() {
                "模拟执行，未操作 Linux 网络"
            } else {
                "预检通过，CAKE 支持在应用时核实"
            },
        )],
    }
}
fn overpath(cfg: &AgentConfig) -> std::path::PathBuf {
    cfg.run_dir.join("policy-usage.json")
}
async fn cache(cfg: &AgentConfig, over: &[String]) -> Result<()> {
    let value = serde_json::to_string(over).map_err(|_| "无法生成用量状态")?;
    let path = overpath(cfg);
    if read_if_exists(&path).await.ok().flatten().as_ref() != Some(&value) {
        write_or_remove(&path, Some(&value), 0o600).await.map_err(|_| "用量状态无法保存")?;
    }
    Ok(())
}
pub async fn capture(cfg: &AgentConfig, p: &Plan) -> std::io::Result<Snapshot> {
    let over =
        read_if_exists(&overpath(cfg)).await?.and_then(|raw| serde_json::from_str(&raw).ok()).unwrap_or_default();
    Ok(Snapshot { policy_before: p.before.clone(), policy_attempt: p.after.clone(), previous_exceeded: over })
}
async fn change(cfg: &AgentConfig, before: &Config, after: &Config, over: &[String], rollback: bool) -> Result<()> {
    allowed(cfg)?;
    before.validate()?;
    after.validate()?;
    let body = inputs(cfg, after, over).await?;
    install(cfg, body.as_deref(), false).await?;
    set_queue(cfg, interface(before, after), before.cake_mbps, after.cake_mbps, rollback).await?;
    cache(cfg, over).await?;
    save(cfg, after).await
}
pub async fn activate(cfg: &AgentConfig, p: &Plan) -> Result<()> {
    change(cfg, &p.before, &p.after, &p.exceeded, false).await
}
pub async fn status(cfg: &AgentConfig) -> Result<Status> {
    allowed(cfg)?;
    let c = saved(cfg).await?;
    let present = if c.enabled() { inspect_table(cfg).await? } else { false };
    let q = queue(cfg, &c.wan).await.unwrap_or(Queue::Unmanaged);
    let active = c.enabled() && (present != c.rules.is_empty()) && (c.cake_mbps == 0 || q == Queue::Owned(c.cake_mbps));
    Ok(Status { config: c, queue: q.label(), active, simulated: cfg.fake.is_some() })
}
pub async fn health(cfg: &AgentConfig, p: &Plan) -> Vec<Check> {
    let label = "设备策略与 CAKE 健康检查";
    let removed = if p.before.cake_mbps > 0 && p.after.cake_mbps == 0 {
        matches!(queue(cfg, &p.before.wan).await, Ok(Queue::Free))
    } else {
        true
    };
    if let Ok(s) = status(cfg).await
        && removed
        && (!p.after.rules.is_empty() || matches!(inspect_table(cfg).await, Ok(false)))
        && s.config == p.after
        && s.active == p.after.enabled()
        && !cfg.fake_flag("fake-policy-health-fail")
    {
        return vec![pass(label, "执行记录与目标一致")];
    }
    vec![fail(label, "策略执行状态与预期不一致")]
}
pub async fn rollback(cfg: &AgentConfig, s: &Snapshot) -> (bool, Vec<String>) {
    let r = change(cfg, &s.policy_attempt, &s.policy_before, &s.previous_exceeded, true).await;
    if let Err(e) = r {
        return (false, vec![e]);
    }
    match status(cfg).await {
        Ok(current) if current.config == s.policy_before && current.active == s.policy_before.enabled() => {
            (true, vec![])
        }
        _ => (false, vec!["原策略恢复后检查失败".into()]),
    }
}
pub async fn sync(cfg: &AgentConfig, c: Config, exceeded: Vec<String>) -> Result<Status> {
    allowed(cfg)?;
    c.validate()?;
    c.check_usage(&exceeded)?;
    if !c.enabled() || saved(cfg).await? != c {
        return Err("已启用的策略已变化".into());
    }
    let body = inputs(cfg, &c, &exceeded).await?;
    if let Some(body) = body.as_deref() {
        // 每次只替换独立统计策略表，系统主表及统计计数不会被重置。
        install(cfg, Some(body), false).await?;
    }
    set_queue(cfg, &c.wan, c.cake_mbps, c.cake_mbps, false).await?;
    cache(cfg, &exceeded).await?;
    status(cfg).await
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::test_config, state::SharedState, validate::Plan as Operation};
    use ferrite_proto::{
        AgentResponse,
        policy::{Action, Quota, Rule, Window},
        traffic::Snapshot as Traffic,
    };
    use serde_json::json;
    const MAC: &str = "02:00:00:00:00:21";
    fn fixture(dir: &Path) -> (AgentConfig, Plan) {
        let mut cfg = test_config(dir);
        cfg.rollback_after = Duration::from_secs(5);
        let s = Traffic { wan: Some("wan0".into()), generation: 2, ..Default::default() };
        std::fs::write(dir.join("fake-traffic.json"), serde_json::to_string(&s).unwrap()).unwrap();
        let r = Rule {
            mac: MAC.into(),
            up: 5,
            down: 10,
            quota: Some(Quota { monthly: true, mib: 2, action: Action::Block }),
            window: None,
        };
        let after = Config { wan: "wan0".into(), cake_mbps: 50, rules: vec![r] };
        (cfg, Plan { before: Config::default(), after, exceeded: vec![] })
    }
    #[test]
    fn restricted_to_counted_forward_path_and_unambiguous_neighbors() {
        let d = tempfile::tempdir().unwrap();
        let (_, p) = fixture(d.path());
        let n =
            |mac: &str, ip: &str| Neighbor { mac: mac.into(), ip: ip.parse().unwrap(), port: None, reachable: true };
        let ns = [n(MAC, "192.0.2.2"), n(MAC, "2001:db8::2"), n(MAC, "192.0.2.4"), n("02:00:00:00:00:22", "192.0.2.4")];
        let s = build(&p.after, &[], &ns, 0).unwrap();
        assert!(s.contains("192.0.2.2") && s.contains("2001:db8::2") && !s.contains("192.0.2.4"));
        assert!(s.contains("ether saddr") && s.contains("timeout 60s") && s.contains("priority 50"));
        assert_eq!(s.matches("jump d0").count(), 2);
        assert!(
            s.contains("limit rate over 625000 bytes/second") && s.contains("limit rate over 1250000 bytes/second")
        );
        for token in ["hook input", "hook output", "flush ruleset", "masquerade", "enp0s1"] {
            assert!(!s.contains(token));
        }
        let block = build(&p.after, &[MAC.into()], &ns, 0).unwrap();
        assert!(!block.contains("limit rate"));
        let mut c = p.after.clone();
        c.rules[0].window = Some(Window { days: 127, start: 420, end: 540 });
        assert_eq!(block, build(&c, &[], &ns, 0).unwrap());
        assert_eq!(s, build(&c, &[], &ns, 7200).unwrap());
    }
    #[test]
    fn root_queues_are_never_taken_over() {
        for kind in ["cake", "htb", "mq", "fq_codel"] {
            let q = parse_queue(&json!([{"kind":kind,"handle":"1:","root":true}]).to_string()).unwrap();
            assert!(check_queue(q, 0, 100).is_err());
            assert!(check_queue(q, 100, 0).is_err());
            assert!(check_queue(q, 0, 0).is_ok());
        }
        let ours =
            parse_queue(r#"[{"root":true,"kind":"cake","handle":"f384:","options":{"bandwidth":12500000}}]"#).unwrap();
        assert!(check_queue(ours, 100, 200).is_ok());
        assert!(check_queue(ours, 0, 200).is_err());
        assert!(check_queue(ours, 101, 200).is_err());
    }
    #[tokio::test]
    async fn foreign_queue_and_unmanaged_table_are_preserved() {
        let d = tempfile::tempdir().unwrap();
        let (cfg, p) = fixture(d.path());
        for marker in ["fake-cake-foreign", "fake-policy-foreign"] {
            std::fs::write(d.path().join(marker), "").unwrap();
            assert!(preflight(&cfg, &p).await[0].is_fail());
            assert!(!d.path().join("fake-actions.log").exists());
            std::fs::remove_file(d.path().join(marker)).unwrap();
        }
    }
    #[tokio::test]
    async fn valid_plan_confirm_sync_and_rollback_restore_old_policy() {
        let d = tempfile::tempdir().unwrap();
        let (cfg, p) = fixture(d.path());
        let state = SharedState::load(cfg.clone()).await;
        assert!(sync(&cfg, p.after.clone(), vec![]).await.is_err());
        let AgentResponse::Applied { change_id, .. } = state.apply(Operation::Policy(p.clone()), 10).await else {
            panic!()
        };
        state.confirm(change_id, None).await.unwrap();
        assert!(status(&cfg).await.unwrap().active);
        assert!(sync(&cfg, p.after.clone(), vec!["02:00:00:00:00:33".into()]).await.is_err());
        sync(&cfg, p.after.clone(), vec![MAC.into()]).await.unwrap();
        let rules = d.path().join("fake-policy.nft");
        assert!(!std::fs::read_to_string(&rules).unwrap().contains("limit rate"));
        let off = Plan { before: p.after.clone(), after: Config::default(), exceeded: vec![] };
        let AgentResponse::Applied { change_id, .. } = state.apply(Operation::Policy(off), 11).await else { panic!() };
        assert!(!rules.exists());
        state.rollback_now(change_id, None).await.unwrap();
        assert_eq!(saved(&cfg).await.unwrap(), p.after);
        assert!(!std::fs::read_to_string(&rules).unwrap().contains("limit rate"));
        assert!(state.status().await.1.unwrap().clean);
    }
    #[tokio::test]
    async fn timeout_and_health_failure_remove_new_objects() {
        let d = tempfile::tempdir().unwrap();
        let (mut cfg, p) = fixture(d.path());
        cfg.rollback_after = Duration::from_millis(250);
        let state = SharedState::load(cfg.clone()).await;
        assert!(matches!(state.apply(Operation::Policy(p.clone()), 21).await, AgentResponse::Applied { .. }));
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let (pending, _, busy) = state.status().await;
                if !busy && pending.is_none() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert!(!d.path().join("fake-policy.nft").exists() && !d.path().join("fake-cake").exists());
        std::fs::write(d.path().join("fake-policy-health-fail"), "").unwrap();
        assert!(matches!(
            state.apply(Operation::Policy(p), 22).await,
            AgentResponse::ApplyFailed { rolled_back: true, .. }
        ));
        assert_eq!(saved(&cfg).await.unwrap(), Config::default());
        assert!(!d.path().join("fake-policy.nft").exists() && !d.path().join("fake-cake").exists());
    }

    #[tokio::test]
    async fn restart_recovers_interrupted_policy_and_retains_counting_firewall() {
        use ferrite_proto::{OutcomeKind, ReloadAction, firewall::FirewallSpec};
        let d = tempfile::tempdir().unwrap();
        let (cfg, p) = fixture(d.path());
        let state = SharedState::load(cfg.clone()).await;
        let AgentResponse::Applied { change_id, .. } = state.apply(Operation::Policy(p.clone()), 60).await else {
            panic!()
        };
        state.confirm(change_id, None).await.unwrap();
        let fw = |wan: Option<String>| {
            crate::validate::build_request_plan(
                &[],
                &ReloadAction::Firewall { spec: FirewallSpec { traffic_wan: wan, ..Default::default() } },
            )
            .unwrap()
        };
        assert!(state.preflight(&fw(None)).await.iter().any(Check::is_fail));
        assert!(state.preflight(&fw(Some("wan1".into()))).await.iter().any(Check::is_fail));
        assert!(!state.preflight(&fw(Some("wan0".into()))).await.iter().any(Check::is_fail));
        let off = Plan { before: p.after.clone(), after: Config::default(), exceeded: vec![] };
        let snapshot = capture(&cfg, &off).await.unwrap();
        activate(&cfg, &off).await.unwrap();
        assert!(!d.path().join("fake-policy.nft").exists());
        let interrupted = json!({"phase":"applying","request_id":61,"change_id":change_id+1,
            "module":"policy","applied_at_ms":0,"deadline_ms":0,"snapshot":snapshot});
        std::fs::write(cfg.pending_file(), interrupted.to_string()).unwrap();
        let again = SharedState::load(cfg.clone()).await;
        let last = again.status().await.1.unwrap();
        assert_eq!(last.kind, OutcomeKind::RolledBackInterrupted);
        assert!(last.clean && !cfg.pending_file().exists());
        assert_eq!(saved(&cfg).await.unwrap(), p.after);
        assert!(status(&cfg).await.unwrap().active);
    }
}
