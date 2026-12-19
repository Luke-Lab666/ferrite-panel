//! 只管理 br-lan 的 networkd 附加配置和两条专用 nft 链。不替换主表或外部规则。
use crate::{
    AgentConfig,
    config::FIREWALL_UNIT,
    executor::{fake_log, read_if_exists, run, write_or_remove},
    guest_ops,
    wan_ops::{PreflightDir, fail, pass, skipped},
};
use ferrite_proto::{
    Check, ManagedFile,
    routing::{
        CHAIN, Config, Ipv4Net, MARKER, PREF_BASE, Plan, REDIRECT, RULE_TAG, STATIC, Status, TABLE_BASE, lan_address,
        network, overlaps,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeSet, path::Path, time::Duration};

type Result<T> = std::result::Result<T, String>;
const NETWORK: &str = "/etc/systemd/network/21-ferrite-lan-bridge.network.d/40-ferrite-routing.conf";
const RULES: &str = "/etc/ferrite/routing.nft";
const DROPIN: &str = "/etc/systemd/system/ferrite-firewall.service.d/40-ferrite-routing.conf";
const BOOT: &str = "[Service]\nExecStartPost=/usr/sbin/nft -f /etc/ferrite/routing.nft\n";
const FAKE_NFT: &str = "/fake-routing.nft";
const STATE: &str = "agent-routing.json";
const IP: &str = "/usr/sbin/ip";
const NFT: &str = "/usr/sbin/nft";
const TIMEOUT: Duration = Duration::from_secs(6);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    routing_change: Plan,
    default_route: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    lan: String,
    config: Config,
}

fn allowed(cfg: &AgentConfig) -> Result<()> {
    if cfg.fake.is_some() && cfg.root != Path::new("/")
        || cfg.fake.is_none() && cfg.root == Path::new("/") && cfg!(target_os = "linux")
    {
        return Ok(());
    }
    Err("不允许在当前环境变更路由".into())
}
async fn read(path: &Path) -> Result<Option<String>> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(m) if m.is_file() => read_if_exists(path).await.map_err(|_| "无法读取路由配置".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err("路由文件路径冲突".into()),
    }
}
async fn cmd(bin: &str, args: &[&str]) -> Result<String> {
    let r = run(bin, args, TIMEOUT).await;
    if !r.ok || r.stdout.len() > 4 * 1024 * 1024 {
        return Err(format!("{} {} 执行失败或输出过长", bin, args[0]));
    }
    Ok(r.stdout)
}
async fn saved(cfg: &AgentConfig) -> Result<Option<Record>> {
    let Some(text) = read(&cfg.state_dir.join(STATE)).await? else { return Ok(None) };
    let r: Record = serde_json::from_str(&text).map_err(|_| "路由状态损坏")?;
    r.config.validate_lan(lan_address(&r.lan)?)?;
    if !r.config.enabled() {
        return Err("路由状态为空，需检查".into());
    }
    Ok(Some(r))
}
pub async fn dependency(cfg: &AgentConfig) -> Option<Check> {
    for path in [cfg.state_dir.join(STATE), cfg.join(NETWORK), cfg.join(RULES), cfg.join(DROPIN)] {
        if !matches!(read(&path).await, Ok(None)) {
            return Some(fail("静态与策略路由依赖", "请先停用主网路由，再应用 LAN、WAN、防火墙或 IPv6 变更"));
        }
    }
    None
}
pub(crate) async fn lan(cfg: &AgentConfig) -> Result<String> {
    let path = cfg.managed_path(ManagedFile::LanBridgeNetwork).0;
    let mut body = read(&path).await?;
    if body.is_none() && cfg.fake.is_some() {
        body = Some("Address=192.0.2.1/24".into())
    }
    let body = body.ok_or("请先应用主网配置")?;
    let ips: Vec<_> = body.lines().filter_map(|l| l.strip_prefix("Address=")).filter(|v| !v.contains(':')).collect();
    let [address] = ips.as_slice() else { return Err("需要单一主网 IPv4 网关地址".into()) };
    lan_address(address)?;
    if cfg.fake.is_none() {
        let output = cmd(IP, &["-o", "-4", "addr", "show", "dev", "br-lan", "scope", "global"]).await?;
        if output.lines().count() != 1 || !output.split_whitespace().any(|v| v == *address) {
            return Err("主网实际地址与配置不一致".into());
        }
    }
    Ok(address.to_string())
}

// 只保存默认路由摘要所需的接口、地址与优先级，不写入动态租期。
async fn default_route(cfg: &AgentConfig) -> Result<String> {
    if cfg.fake.is_some() {
        return Ok("wan0".into());
    }
    let routes: Vec<Value> = serde_json::from_str(&cmd(IP, &["-j", "-4", "route", "show", "default"]).await?)
        .map_err(|_| "无法检查默认路由")?;
    let [route] = routes.as_slice() else { return Err("需要单一 IPv4 默认出口".into()) };
    let dev = route["dev"].as_str().ok_or("缺少默认出口")?;
    if matches!(dev, "br-lan" | "lo" | "fg-guest" | "tailscale0") {
        return Err("默认出口与受保护接口冲突".into());
    }
    Ok(format!("{dev} {} {}", route["gateway"], route["metric"]))
}
fn files(c: &Config, net: Ipv4Net) -> Result<Vec<(&'static str, Option<String>)>> {
    let on = c.enabled();
    Ok(vec![
        (RULES, on.then_some(c.nft(net, false)?)),
        (DROPIN, on.then(|| BOOT.to_owned())),
        (NETWORK, on.then_some(c.networkd(net)?)),
    ])
}
async fn matches_files(cfg: &AgentConfig, c: &Config, net: Ipv4Net) -> Result<()> {
    for (name, body) in files(c, net)? {
        if read(&cfg.join(name)).await? != body {
            return Err(format!("受管文件缺失或被外部修改，拒绝覆盖 {name}"));
        }
    }
    Ok(())
}
fn field<'a>(parts: &[&'a str], key: &str) -> Option<&'a str> {
    parts.windows(2).find_map(|pair| (pair[0] == key).then_some(pair[1]))
}
fn reserved(n: u32, base: u32) -> bool {
    n > base && n <= base + STATIC
}
fn dest(s: &str) -> Result<Ipv4Net> {
    let value = if s == "default" || s == "all" { "0.0.0.0/0" } else { s };
    Ok(network(value)?)
}

#[derive(Default, Debug, PartialEq, Eq)]
struct Owned {
    paths: BTreeSet<(u32, Ipv4Net, String)>,
    rules: BTreeSet<(u32, Ipv4Net, Ipv4Net, u32)>,
}
impl Owned {
    fn expected(c: &Config, net: Ipv4Net) -> Result<Self> {
        let mut expected = Self::default();
        for r in &c.routes {
            let table = TABLE_BASE + r.slot();
            expected.paths.insert((table, network(&r.target)?, r.gateway.to_string()));
            let dst = if r.source.is_none() { dest("all")? } else { network(&r.target)? };
            expected.rules.insert((PREF_BASE + r.slot(), r.src(net)?, dst, table));
        }
        Ok(expected)
    }
    fn parse(routes: &str, rules: &str, candidate: &Config) -> Result<Self> {
        let mut seen = Self::default();
        for l in routes.lines() {
            let words: Vec<_> = l.split_whitespace().collect();
            if words.is_empty() {
                continue;
            }
            let table = field(&words, "table").and_then(|v| v.parse::<u32>().ok()).unwrap_or(254);
            let first = usize::from(
                words[0].parse::<u8>().is_ok()
                    || matches!(
                        words[0],
                        "local"
                            | "broadcast"
                            | "unreachable"
                            | "prohibit"
                            | "blackhole"
                            | "throw"
                            | "unicast"
                            | "anycast"
                            | "multicast"
                            | "nat"
                    ),
            );
            let dst = dest(words.get(first).ok_or("路由缺少目的地址")?)?;
            if reserved(table, TABLE_BASE) {
                let gateway = field(&words, "via").ok_or("专用表已被其他路由占用")?;
                if first != 0
                    || field(&words, "dev") != Some("br-lan")
                    || !matches!(field(&words, "proto"), Some("4" | "static"))
                    || words.contains(&"nexthop")
                    || !seen.paths.insert((table, dst, gateway.into()))
                {
                    return Err("专用表存在外部路由".into());
                }
            } else if dst.prefix_len() != 0 {
                for r in &candidate.routes {
                    if overlaps(network(&r.target)?, dst) {
                        return Err("目标与现有接口、直连网段或其他路由冲突".into());
                    }
                }
            }
        }
        for l in rules.lines() {
            let words: Vec<_> = l.split_whitespace().collect();
            let pref =
                words.first().and_then(|v| v.trim_end_matches(':').parse::<u32>().ok()).ok_or("无法检查规则优先级")?;
            let table = field(&words, "lookup")
                .or_else(|| field(&words, "table"))
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            if !reserved(pref, PREF_BASE) && !reserved(table, TABLE_BASE) {
                continue;
            }
            let src = dest(field(&words, "from").ok_or("策略缺少来源")?)?;
            let dst = dest(field(&words, "to").unwrap_or("all"))?;
            if field(&words, "iif") != Some("br-lan")
                || words.iter().any(|k| {
                    matches!(
                        *k,
                        "not"
                            | "fwmark"
                            | "tos"
                            | "oif"
                            | "uidrange"
                            | "ipproto"
                            | "sport"
                            | "dport"
                            | "goto"
                            | "suppress_prefixlength"
                            | "l3mdev"
                            | "tun_id"
                    )
                })
                || !seen.rules.insert((pref, src, dst, table))
            {
                return Err("策略优先级或专用表被外部规则占用".into());
            }
        }
        Ok(seen)
    }
}
async fn inspect(cfg: &AgentConfig, current: &Config, candidate: &Config, net: Ipv4Net) -> Result<()> {
    let (routes, rules) = if cfg.fake.is_some() {
        let Some(data) = read(&cfg.join("/fake-routing-conflicts")).await? else { return Ok(()) };
        (data, String::new())
    } else {
        (cmd(IP, &["-4", "-N", "route", "show", "table", "all"]).await?, cmd(IP, &["-4", "-N", "rule", "show"]).await?)
    };
    if Owned::parse(&routes, &rules, candidate)? != Owned::expected(current, net)? {
        return Err("专用路由表或策略优先级与记录不一致".into());
    }
    Ok(())
}

fn removal(raw: &Value) -> Result<Option<String>> {
    let mut deletes = String::new();
    let mut chains = BTreeSet::new();
    let mut handle = None;
    for item in raw["nftables"].as_array().ok_or("无法核对防火墙")? {
        let chain = &item["chain"];
        if let Some(name @ (CHAIN | REDIRECT)) = chain["name"].as_str()
            && (chain["comment"] != MARKER || !chains.insert(name))
        {
            return Err("路由链归属冲突".into());
        }
        let r = &item["rule"];
        if let Some(name @ (CHAIN | REDIRECT)) = r["chain"].as_str() {
            if r["comment"] != RULE_TAG {
                return Err("专用链存在外部规则，拒绝移除".into());
            }
            let id = r["handle"].as_u64().ok_or("专用规则缺少句柄")?;
            deletes.push_str(&format!("delete rule inet ferrite {name} handle {id}\n"));
        }
        if r["comment"] == MARKER {
            if r["chain"] != "forward"
                || handle.is_some()
                || !r["expr"].as_array().is_some_and(|xs| xs.iter().any(|x| x["jump"]["target"] == CHAIN))
            {
                return Err("主表路由入口不匹配".into());
            }
            handle = Some(r["handle"].as_u64().ok_or("路由规则句柄缺失")?)
        }
    }
    if chains.is_empty() && handle.is_none() && deletes.is_empty() {
        return Ok(None);
    }
    if chains.len() != 2 || handle.is_none() {
        return Err("路由规则不完整".into());
    }
    Ok(Some(format!(
        "delete rule inet ferrite forward handle {}\n{deletes}delete chain inet ferrite {CHAIN}\ndelete chain inet ferrite {REDIRECT}\n",
        handle.unwrap()
    )))
}
async fn live() -> Result<Option<String>> {
    let output = cmd(NFT, &["-j", "-a", "list", "table", "inet", "ferrite"]).await?;
    removal(&serde_json::from_str(&output).map_err(|_| "无法解析主表")?)
}
async fn nft(cfg: &AgentConfig, body: &str, dry: bool) -> Result<()> {
    if cfg.fake.is_some() {
        if !dry {
            write_or_remove(&cfg.join(FAKE_NFT), (!body.is_empty()).then_some(body), 0o600)
                .await
                .map_err(|_| "写入模拟规则失败")?
        }
        return Ok(());
    }
    let mut batch = live().await?.unwrap_or_default();
    batch.push_str(body);
    if batch.is_empty() {
        return Ok(());
    }
    let dir = PreflightDir::create(&cfg.run_dir).await.map_err(|_| "无法准备校验目录")?;
    let res = async {
        let file = dir.path.join("routes.nft");
        write_or_remove(&file, Some(&batch), 0o600).await.map_err(|_| "无法写入规则候选")?;
        cmd(NFT, &[if dry { "-c" } else { "-n" }, "-f", &file.to_string_lossy()]).await?;
        Ok(())
    }
    .await;
    dir.remove().await;
    res
}

async fn verify(cfg: &AgentConfig, c: &Config, net: Ipv4Net) -> Result<()> {
    matches_files(cfg, c, net).await?;
    if lan(cfg).await? != net.to_string() {
        return Err("主网地址已变化".into());
    }
    inspect(cfg, c, c, net).await?;
    if cfg.fake.is_some() {
        if read(&cfg.join(FAKE_NFT)).await? != c.enabled().then_some(c.nft(net, false)?) {
            return Err("模拟防火墙不匹配".into());
        }
    } else if live().await?.is_some() != c.enabled() {
        return Err("防火墙路由入口与记录不一致".into());
    }
    Ok(())
}

async fn validate(cfg: &AgentConfig, p: &Plan) -> Result<()> {
    allowed(cfg)?;
    p.validate()?;
    let net = lan_address(&p.lan)?;
    if let Some(old) = saved(cfg).await? {
        if old.lan != p.lan || old.config != p.before {
            return Err("执行侧路由已变化，请重新预览".into());
        }
    } else if p.before.enabled() {
        return Err("执行侧路由记录已变化".into());
    }
    verify(cfg, &p.before, net).await?;
    inspect(cfg, &p.before, &p.after, net).await?;
    if let Some(g) = guest_ops::saved(cfg).await? {
        for r in &p.after.routes {
            if overlaps(g.network()?, network(&r.target)?) {
                return Err("目标与访客网络重叠".into());
            }
        }
    }
    default_route(cfg).await?;
    if cfg.fake_flag("fake-preflight-fail") {
        return Err("模拟路由预检失败".into());
    }
    if cfg.fake.is_none() {
        if read(&cfg.fw_unit_path()).await?.as_deref() != Some(FIREWALL_UNIT)
            || read(&cfg.ip_forward_path()).await?.as_deref().map(str::trim) != Some("1")
            || !read(&cfg.fw_rules_path()).await?.is_some_and(|s| s.contains("table inet ferrite {"))
        {
            return Err("需要已托管的防火墙和 IPv4 转发".into());
        }
        cmd("systemctl", &["is-enabled", "ferrite-firewall.service"]).await?;
        cmd("systemctl", &["is-active", "systemd-networkd.service"]).await?;
        if cmd("systemctl", &["is-active", "NetworkManager.service"]).await.is_ok() {
            return Err("其他网络管理器正在运行".into());
        }
        let status = cmd("networkctl", &["status", "--no-pager", "br-lan"]).await?;
        if !status.contains("21-ferrite-lan-bridge.network") {
            return Err("主网未使用 Ferrite 的 networkd 配置".into());
        }
    }
    nft(cfg, &guard(p, net)?, true).await?;
    nft(cfg, &p.after.nft(net, false)?, true).await
}
pub async fn preflight(cfg: &AgentConfig, p: &Plan) -> Vec<Check> {
    let label = "主网、网关、目标冲突和路由表归属";
    match validate(cfg, p).await {
        Err(e) => vec![fail(label, e)],
        Ok(()) => vec![
            pass(
                label,
                if cfg.fake.is_some() {
                    "仅模拟校验"
                } else {
                    "已核对内核路由、策略和 nft 候选规则"
                },
            ),
            skipped("下游连通性", "不主动探测下游。应用后请检查目标设备和返回路径，超时将退回。"),
        ],
    }
}
pub async fn capture(cfg: &AgentConfig, p: &Plan) -> std::io::Result<Snapshot> {
    Ok(Snapshot { routing_change: p.clone(), default_route: default_route(cfg).await.map_err(std::io::Error::other)? })
}
async fn wait_routes(cfg: &AgentConfig, c: &Config, net: Ipv4Net) -> Result<()> {
    for i in 0..24 {
        match inspect(cfg, c, c, net).await {
            Ok(()) => return Ok(()),
            Err(e) if i == 23 || cfg.fake.is_some() => return Err(e),
            _ => tokio::time::sleep(Duration::from_millis(250)).await,
        }
    }
    Err("等待路由生效超时".into())
}

// 同一 nft 事务暂时封住新旧命中范围；networkd 完成并核对默认出口后才按新路径放行。
fn guard(p: &Plan, net: Ipv4Net) -> Result<String> {
    let mut s = p.before.nft(net, true)?;
    let after = p.after.nft(net, true)?;
    if s.is_empty() {
        return Ok(after);
    }
    for line in after.lines().filter(|l| l.starts_with("add rule ")) {
        s.push_str(line);
        s.push('\n');
    }
    Ok(s)
}
async fn change(cfg: &AgentConfig, snap: &Snapshot, rollback: bool) -> Result<()> {
    allowed(cfg)?;
    let p = &snap.routing_change;
    p.validate()?;
    let net = lan_address(&p.lan)?;
    let (prev, next) = if rollback { (&p.after, &p.before) } else { (&p.before, &p.after) };
    let old = files(prev, net)?;
    let new = files(next, net)?;
    for ((path, a), (_, b)) in old.iter().zip(&new) {
        let cur = read(&cfg.join(path)).await?;
        if cur != *a && !(rollback && cur == *b) {
            return Err("路由文件发生外部变化，停止覆盖".into());
        }
    }
    if !rollback && default_route(cfg).await? != snap.default_route {
        return Err("默认出口已变化".into());
    }
    nft(cfg, &guard(p, net)?, false).await?;
    for (path, body) in new {
        write_or_remove(&cfg.join(path), body.as_deref(), 0o644).await.map_err(|_| "写入路由文件失败")?;
    }
    if cfg.fake.is_some() {
        fake_log(&cfg.root, if rollback { "routing: restore" } else { "routing: reload" }).await;
        if !rollback && cfg.fake_flag("fake-routing-fail") {
            return Err("模拟路由重载失败".into());
        }
    } else {
        cmd("systemctl", &["daemon-reload"]).await?;
        cmd("networkctl", &["reload"]).await?;
    }
    wait_routes(cfg, next, net).await?;
    if !rollback && default_route(cfg).await? != snap.default_route {
        return Err("默认出口意外变化".into());
    }
    nft(cfg, &next.nft(net, false)?, false).await?;
    let body =
        serde_json::to_string(&Record { lan: p.lan.clone(), config: next.clone() }).map_err(|_| "无法生成路由状态")?;
    write_or_remove(&cfg.state_dir.join(STATE), next.enabled().then_some(&body), 0o600)
        .await
        .map_err(|_| "保存路由状态失败")?;
    Ok(())
}
pub async fn activate(cfg: &AgentConfig, s: &Snapshot) -> Result<()> {
    change(cfg, s, false).await
}
pub async fn health(cfg: &AgentConfig, p: &Plan) -> Vec<Check> {
    let label = "主网地址、路由、策略和防火墙";
    if cfg.fake_flag("fake-health-fail") {
        return vec![fail(label, "模拟健康检查失败")];
    }
    let Ok(net) = lan_address(&p.lan) else { return vec![fail(label, "主网地址无效")] };
    match verify(cfg, &p.after, net).await {
        Err(e) => vec![fail(label, e)],
        Ok(()) => vec![pass(label, if cfg.fake.is_some() { "模拟检查通过" } else { "运行状态与目标一致" })],
    }
}
pub async fn rollback(cfg: &AgentConfig, s: &Snapshot) -> (bool, Vec<String>) {
    let result = async {
        change(cfg, s, true).await?;
        let p = &s.routing_change;
        verify(cfg, &p.before, lan_address(&p.lan)?).await?;
        if default_route(cfg).await? != s.default_route {
            return Err("默认出口与原基线不同，请检查".to_string());
        }
        Ok(())
    }
    .await;
    match result {
        Ok(()) => (true, vec![]),
        Err(e) => (false, vec![e]),
    }
}
pub async fn status(cfg: &AgentConfig) -> Result<Status> {
    allowed(cfg)?;
    let lan = lan(cfg).await.ok();
    let mut active = false;
    let mut config = Config::default();
    if let Some(old) = saved(cfg).await? {
        active = lan.as_ref() == Some(&old.lan) && verify(cfg, &old.config, lan_address(&old.lan)?).await.is_ok();
        config = old.config;
    }
    Ok(Status { config, lan, active, simulated: cfg.fake.is_some() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::test_config,
        state::SharedState,
        validate::{Plan as Action, build_request_plan},
    };
    use ferrite_proto::{AgentResponse, FileWrite, OutcomeKind, ReloadAction};
    use serde_json::json;
    fn plan() -> Plan {
        let after = serde_json::from_value(json!({"routes":[
            {"target":"10.60.0.0/16","gateway":"192.0.2.2"},
            {"target":"10.60.1.0/24","gateway":"192.0.2.3","priority":10,"source":"192.0.2.10"}
        ]}))
        .unwrap();
        Plan { lan: "192.0.2.1/24".into(), before: Config::default(), after }
    }
    #[test]
    fn exact_tables_and_no_foreign_routes() {
        let p = plan();
        let net = lan_address(&p.lan).unwrap();
        let routes = "10.60.0.0/16 via 192.0.2.2 dev br-lan table 43000 proto static onlink\n10.60.1.0/24 via 192.0.2.3 dev br-lan table 42010 proto 4 onlink\ndefault via 198.51.100.2 dev wan0\n192.0.2.0/24 dev br-lan proto kernel scope link src 192.0.2.1\nlocal 192.0.2.1 dev br-lan table local proto kernel\n";
        let rules = "0: from all lookup local\n5270: from all lookup 52\n20010: from 192.0.2.10 to 10.60.1.0/24 iif br-lan lookup 42010\n21000: from 192.0.2.0/24 iif br-lan lookup 43000\n32766: from all lookup main";
        let owned = Owned::expected(&p.after, net).unwrap();
        assert_eq!(Owned::parse(routes, rules, &p.after).unwrap(), owned);
        assert!(Owned::parse(&format!("{routes}10.60.0.1 dev tailscale0 table 52"), rules, &p.after).is_err());
        assert!(Owned::parse(routes, &format!("{rules}\n20088: from all lookup 44"), &p.after).is_err());
        assert!(Owned::parse(routes, &format!("{rules}\n20999: from all lookup 42010"), &p.after).is_err());
        assert!(Owned::parse(routes, &rules.replace("iif br-lan", "iif fg-guest"), &p.after).is_err());
        assert_ne!(Owned::parse(&routes.replace("192.0.2.2 ", "192.0.2.200 "), rules, &p.after).unwrap(), owned);
        assert!(Owned::parse(&routes.replace("proto static", "proto boot"), rules, &p.after).is_err());
    }
    #[test]
    fn only_own_chains_and_no_file_payload() {
        let write = FileWrite { file: ManagedFile::LanBridgeNetwork, content: String::new() };
        assert!(build_request_plan(&[write], &ReloadAction::Routing { plan: plan() }).is_err());
        let mut raw = json!({"nftables":[{"chain":{"name":CHAIN,"comment":MARKER}},{"chain":{"name":REDIRECT,"comment":MARKER}},
            {"rule":{"chain":"forward","handle":88,"expr":[{"jump":{"target":CHAIN}}],"comment":MARKER}},
            {"rule":{"chain":"input","handle":99,"comment":"ferrite-guest-v1-dhcp"}}]});
        let remove = removal(&raw).unwrap().unwrap();
        assert!(remove.contains("forward handle 88") && !remove.contains("99") && !remove.contains("flush table"));
        raw["nftables"].as_array_mut().unwrap().push(json!({"rule":{"chain":CHAIN,"comment":RULE_TAG,"handle":77}}));
        let owned = removal(&raw).unwrap().unwrap();
        assert!(owned.contains("fr_routes handle 77") && !owned.contains("flush"));
        raw["nftables"][4]["rule"]["comment"] = json!("external");
        assert!(removal(&raw).is_err());
        raw["nftables"].as_array_mut().unwrap().pop();
        raw["nftables"][0]["chain"]["comment"] = json!("external");
        assert!(removal(&raw).is_err());
    }
    #[tokio::test]
    async fn collision_preflight_leaves_original_files() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        let p = plan();
        std::fs::write(cfg.join("/fake-routing-conflicts"), "10.60.0.0/24 dev docker0").unwrap();
        assert!(validate(&cfg, &p).await.is_err());
        std::fs::remove_file(cfg.join("/fake-routing-conflicts")).unwrap();
        write_or_remove(&cfg.join(NETWORK), Some("external"), 0o600).await.unwrap();
        assert!(validate(&cfg, &p).await.is_err());
        assert_eq!(read(&cfg.join(NETWORK)).await.unwrap().as_deref(), Some("external"));
        assert!(!cfg.join(RULES).exists());
    }
    #[tokio::test]
    async fn update_timeout_and_interrupt_restore_confirmed_config() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.rollback_after = Duration::from_secs(5);
        let p = plan();
        let state = SharedState::load(cfg.clone()).await;
        let AgentResponse::Applied { change_id, .. } = state.apply(Action::Routing(p.clone()), 1).await else {
            panic!()
        };
        assert!(state.confirm(change_id + 1, None).await.is_err());
        state.confirm(change_id, None).await.unwrap();
        assert!(status(&cfg).await.unwrap().active);
        assert!(dependency(&cfg).await.is_some());
        assert!(validate(&cfg, &p).await.is_err());
        let fw = build_request_plan(&[], &ReloadAction::Firewall { spec: Default::default() }).unwrap();
        assert!(state.preflight(&fw).await.iter().any(Check::is_fail));
        let mut update = Plan { lan: p.lan.clone(), before: p.after.clone(), after: p.after.clone() };
        update.after.routes[0].gateway = "192.0.2.44".parse().unwrap();
        let snap = capture(&cfg, &update).await.unwrap();
        activate(&cfg, &snap).await.unwrap();
        let journal = json!({"phase":"applying","request_id":2,"change_id":change_id+1,"module":"routing","applied_at_ms":0,"deadline_ms":0,"snapshot":snap});
        std::fs::write(cfg.pending_file(), journal.to_string()).unwrap();
        cfg.rollback_after = Duration::from_millis(180);
        let again = SharedState::load(cfg.clone()).await;
        let last = again.status().await.1.unwrap();
        assert!(last.kind == OutcomeKind::RolledBackInterrupted && last.clean);
        assert_eq!(status(&cfg).await.unwrap().config, p.after);
        assert!(matches!(again.apply(Action::Routing(update), 3).await, AgentResponse::Applied { .. }));
        for _ in 0..100 {
            if again.status().await.1.is_some_and(|r| r.request_id == 3) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await
        }
        let last = again.status().await.1.unwrap();
        assert!(last.kind == OutcomeKind::RolledBackTimeout && last.clean);
        assert_eq!(status(&cfg).await.unwrap().config, p.after);
        let off = Plan { lan: p.lan, before: p.after, after: Config::default() };
        let AgentResponse::Applied { change_id, .. } = again.apply(Action::Routing(off), 4).await else { panic!() };
        again.confirm(change_id, None).await.unwrap();
        assert!(dependency(&cfg).await.is_none());
    }
    #[tokio::test]
    async fn reload_failure_and_health_failure_preserve_dependencies() {
        for flag in ["fake-routing-fail", "fake-health-fail"] {
            let dir = tempfile::tempdir().unwrap();
            let cfg = test_config(dir.path());
            let state = SharedState::load(cfg.clone()).await;
            for name in [flag, "fake-nft-live", "fake-cake", "fake-guest.nft"] {
                std::fs::write(dir.path().join(name), "before").unwrap()
            }
            assert!(matches!(
                state.apply(Action::Routing(plan()), 99).await,
                AgentResponse::ApplyFailed { rolled_back: true, .. }
            ));
            assert!(dependency(&cfg).await.is_none() && !cfg.join(FAKE_NFT).exists());
            for name in ["fake-nft-live", "fake-cake", "fake-guest.nft"] {
                assert_eq!(std::fs::read_to_string(dir.path().join(name)).unwrap(), "before")
            }
        }
    }
}
