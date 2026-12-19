//! 仅在已托管 LAN 成员上创建一个有归属标记的 VLAN 子接口。
//! 先装隔离规则，最后开放接口。停用反序执行，不重建主表或重启主网服务。
use crate::{
    AgentConfig,
    config::FIREWALL_UNIT,
    executor::{fake_log, read_if_exists, run, write_or_remove},
    lan_ops,
    wan_ops::{PreflightDir, fail, names_in, pass, skipped},
};
use ferrite_proto::{
    Check, ManagedFile,
    guest::{Config, DEVICE, Plan, Status},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{fmt::Write, path::Path, time::Duration};

type Result<T> = std::result::Result<T, String>;
const NFT: &str = "/usr/sbin/nft";
const IP: &str = "/usr/sbin/ip";
const DHCP: &str = "ferrite-guest.service";
const LINK: &str = "ferrite-guest-link.service";
const OWNER: &str = "ferrite-guest-v1";
const RULES: &str = "/etc/ferrite/guest.nft";
const DROPIN: &str = "/etc/systemd/system/ferrite-firewall.service.d/30-ferrite-guest.conf";
const NETWORK: &str = "/etc/systemd/network/09-ferrite-guest.network";
const DHCP_CONF: &str = "/etc/ferrite/guest-dhcp.conf";
const DHCP_UNIT: &str = "/etc/systemd/system/ferrite-guest.service";
const LINK_UNIT: &str = "/etc/systemd/system/ferrite-guest-link.service";
const TIMEOUT: Duration = Duration::from_secs(6);
const DROPIN_BODY: &str = "[Service]\nExecStartPost=/usr/sbin/nft -f /etc/ferrite/guest.nft\n";
const DHCP_BODY: &str = "[Unit]
Description=Ferrite 访客 DHCP
Requires=ferrite-guest-link.service
After=ferrite-guest-link.service

[Service]
Type=simple
ExecStartPre=/usr/sbin/dnsmasq --test --conf-file=/etc/ferrite/guest-dhcp.conf
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/ferrite/guest-dhcp.conf --dhcp-leasefile=/run/ferrite-guest.leases --pid-file=/run/ferrite-guest.pid
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
";

fn files(c: &Config) -> Result<Vec<(&'static str, String)>> {
    c.validate()?;
    // 不重配物理口。开机等防火墙先安装两层隔离，networkd 仅为新接口分配地址。
    let link = format!(
        "[Unit]
Description=Ferrite 访客 VLAN
After=ferrite-firewall.service systemd-networkd.service network-online.target
Wants=network-online.target
Requires=systemd-networkd.service

[Service]
Type=oneshot
RemainAfterExit=yes
StandardOutput=null
ExecStartPre=/usr/sbin/nft list table bridge ferrite_guest
ExecStartPre=/usr/sbin/nft list table inet ferrite_guest
ExecStart=/usr/sbin/ip link add link {} name {DEVICE} type vlan id {}
ExecStart=/usr/sbin/ip link set dev {DEVICE} alias {OWNER}
",
        c.port, c.vlan
    );
    Ok(vec![
        (RULES, c.rules()?),
        (DROPIN, DROPIN_BODY.into()),
        (NETWORK, c.networkd()),
        (DHCP_CONF, c.dnsmasq()),
        (LINK_UNIT, link),
        (DHCP_UNIT, DHCP_BODY.into()),
    ])
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    guest_change: Plan,
}

fn allowed(cfg: &AgentConfig) -> Result<()> {
    if cfg.fake.is_some() && cfg.root != Path::new("/")
        || cfg.fake.is_none() && cfg.root == Path::new("/") && cfg!(target_os = "linux")
    {
        return Ok(());
    }
    Err("访客网络仅支持 Linux 系统根目录或独立模拟环境".into())
}

async fn read(p: &Path) -> Result<Option<String>> {
    if let Ok(m) = tokio::fs::symlink_metadata(p).await
        && !m.is_file()
    {
        return Err("访客网络路径存在冲突".into());
    }
    read_if_exists(p).await.map_err(|_| "无法读取访客网络文件".into())
}
async fn write(p: &Path, body: Option<&str>, mode: u32) -> Result<()> {
    write_or_remove(p, body, mode).await.map_err(|_| "无法更新访客网络文件".into())
}
pub(crate) async fn saved(cfg: &AgentConfig) -> Result<Option<Config>> {
    let Some(raw) = read(&cfg.state_dir.join("agent-guest.json")).await? else { return Ok(None) };
    let c: Config = serde_json::from_str(&raw).map_err(|_| "访客网络状态损坏")?;
    c.validate()?;
    Ok(Some(c))
}
pub async fn dependency(cfg: &AgentConfig) -> Option<Check> {
    if matches!(saved(cfg).await, Ok(None)) && matches!(read(&cfg.join(RULES)).await, Ok(None)) {
        return None;
    }
    Some(fail("访客网络依赖", "请先停用访客网络并确认，再变更 LAN、WAN、防火墙或 IPv6"))
}

async fn command(bin: &str, args: &[&str]) -> Result<String> {
    let r = run(bin, args, TIMEOUT).await;
    if r.ok { Ok(r.stdout) } else { Err(format!("{} {} 执行失败", bin, args.first().unwrap_or(&""))) }
}
async fn ip(args: &[&str]) -> Result<Vec<Value>> {
    serde_json::from_str(&command(IP, args).await?).map_err(|_| "无法核对网口与路由".into())
}
async fn wan(cfg: &AgentConfig) -> Result<Option<String>> {
    if cfg.fake.is_some() {
        return Ok(Some("wan0".into()));
    }
    let rows = ip(&["-j", "-4", "route", "show", "default"]).await?;
    let [route] = rows.as_slice() else { return Ok(None) };
    let Some(name) = route["dev"].as_str() else { return Ok(None) };
    let body = read(&cfg.managed_path(ManagedFile::WanNetwork).0).await?.unwrap_or_default();
    if (name == "pppoe-wan" && cfg.unit_path().is_file()) || names_in(&body).any(|n| n == name) {
        return Ok(Some(name.to_owned()));
    }
    Ok(None)
}
async fn ports(cfg: &AgentConfig) -> Vec<String> {
    let mut items = lan_ops::members_on_disk(cfg).await;
    if cfg.fake.is_some() && items.is_empty() {
        items = vec!["lan0".into(), "lan1".into()]
    }
    items.retain(|n| n != "enp0s1" && (cfg.fake.is_some() || Path::new("/sys/class/net/br-lan/brif").join(n).exists()));
    items
}
fn check_links(rows: &[Value], c: &Config, alias: Option<&str>) -> Result<bool> {
    let mut exists = false;
    for row in rows {
        let info = &row["linkinfo"];
        let tag = info["info_kind"] == "vlan" && info["info_data"]["id"] == c.vlan;
        if row["ifname"] == DEVICE {
            if !tag || row["link"] != c.port || alias != Some(OWNER) || !row["master"].is_null() {
                return Err("访客接口不属于 Ferrite，已停止".into());
            }
            exists = true;
        } else if tag {
            return Err("VLAN ID 已被其他接口使用".into());
        }
    }
    Ok(exists)
}
async fn link(c: &Config) -> Result<bool> {
    // iproute2 的 JSON 不保证提供 ifalias，必须从内核核实归属。
    let rows = ip(&["-j", "-d", "link", "show"]).await?;
    let alias = read(Path::new("/sys/class/net/fg-guest/ifalias")).await?;
    check_links(&rows, c, alias.as_deref().map(str::trim_end))
}

async fn environment(cfg: &AgentConfig, c: &Config) -> Result<()> {
    let ports = ports(cfg).await;
    if !ports.contains(&c.port) || ports.contains(&c.wan) || wan(cfg).await?.as_ref() != Some(&c.wan) {
        return Err("请确认 LAN 成员、受管 WAN 和单一 IPv4 默认出口".into());
    }
    let lan = read(&cfg.managed_path(ManagedFile::LanBridgeNetwork).0).await?;
    for a in
        lan.as_deref().unwrap_or("").lines().filter_map(|l| l.strip_prefix("Address=")).filter(|a| !a.contains(':'))
    {
        if c.overlaps(a)? {
            return Err("访客网段与主网重叠".into());
        }
    }
    if cfg.fake.is_some() {
        return Ok(());
    }
    if lan.is_none()
        || read(&cfg.fw_unit_path()).await?.as_deref() != Some(FIREWALL_UNIT)
        || read(&cfg.ip_forward_path()).await?.as_deref().map(str::trim) != Some("1")
        || !read(&cfg.fw_rules_path()).await?.is_some_and(|s| s.contains("table inet ferrite {"))
    {
        return Err("需要已托管的 LAN、防火墙与 IPv4 转发".into());
    }
    command("systemctl", &["is-enabled", "ferrite-firewall.service"]).await?;
    command("systemctl", &["is-active", "systemd-networkd.service"]).await?;
    if command("systemctl", &["is-active", "NetworkManager.service"]).await.is_ok()
        || read(Path::new("/sys/class/net/br-lan/bridge/vlan_filtering")).await?.as_deref().map(str::trim) != Some("0")
    {
        return Err("存在其他网络管理器或网桥已启用 VLAN 过滤".into());
    }
    for row in ip(&["-j", "-4", "route", "show", "table", "all"]).await? {
        let Some(dst) = row["dst"].as_str() else { return Err("无法核实已有路由".into()) };
        if dst != "default" && row["dev"] != DEVICE && c.overlaps(dst)? {
            return Err("访客网段与已有地址或路由重叠".into());
        }
    }
    Ok(())
}

// 只按已核实的主表链、唯一注释及内核句柄移除两条入口，不重新加载主表。
fn removal(main: &Value) -> Result<String> {
    let mut body = String::new();
    let mut found = Vec::new();
    for item in main["nftables"].as_array().ok_or("无法读取主表")? {
        let rule = &item["rule"];
        let Some(mark) = rule["comment"].as_str().filter(|s| s.starts_with(OWNER)) else { continue };
        let chain = match mark {
            "ferrite-guest-v1-dhcp" => "input",
            "ferrite-guest-v1-wan" => "forward",
            _ => return Err("主表访客标记冲突".into()),
        };
        if rule["chain"] != chain || found.contains(&chain) || !rule["expr"].to_string().contains("\"fg-guest\"") {
            return Err("主表访客规则不匹配".into());
        }
        found.push(chain);
        let id = rule["handle"].as_u64().ok_or("无法确认访客规则句柄")?;
        let _ = writeln!(body, "delete rule inet ferrite {chain} handle {id}");
    }
    if found.len() == 1 {
        return Err("访客规则不完整".into());
    }
    if !found.is_empty() {
        body.push_str("delete table inet ferrite_guest\ndelete table bridge ferrite_guest\n");
    }
    Ok(body)
}
async fn installed() -> Result<Option<String>> {
    let raw = command(NFT, &["-j", "-a", "list", "table", "inet", "ferrite"]).await?;
    let body = removal(&serde_json::from_str(&raw).map_err(|_| "无法解析主表")?)?;
    for (family, chains) in [("bridge", &["tagged"][..]), ("inet", &["local_in", "local_out", "transit", "nat4"][..])] {
        let r = run(NFT, &["list", "table", family, "ferrite_guest"], TIMEOUT).await;
        if !r.ok && r.stderr.contains("No such file or directory") && body.is_empty() {
            continue;
        }
        if body.is_empty()
            || !r.ok
            || !r.stdout.contains("comment \"ferrite-guest-v1\"")
            || chains.iter().any(|ch| !r.stdout.contains(&format!("chain {ch} {{")))
        {
            return Err("访客规则表存在冲突或缺失".into());
        }
    }
    Ok((!body.is_empty()).then_some(body))
}

async fn nft(cfg: &AgentConfig, body: &str, dry: bool) -> Result<()> {
    let dir = PreflightDir::create(&cfg.run_dir).await.map_err(|_| "无法创建预检目录")?;
    let result = async {
        let path = dir.path.join("guest.nft");
        write(&path, Some(body), 0o600).await?;
        command(NFT, &[if dry { "-c" } else { "-n" }, "-f", &path.to_string_lossy()]).await?;
        Ok(())
    }
    .await;
    dir.remove().await;
    result
}

async fn check_files(cfg: &AgentConfig, c: &Config, enabled: bool) -> Result<()> {
    for (path, body) in files(c)? {
        if read(&cfg.join(path)).await?.as_deref() != enabled.then_some(body.as_str()) {
            return Err(format!("受管文件缺失或冲突，拒绝覆盖 {path}"));
        }
    }
    Ok(())
}
async fn validate(cfg: &AgentConfig, p: &Plan) -> Result<()> {
    allowed(cfg)?;
    p.validate()?;
    if saved(cfg).await? != p.before {
        return Err("访客配置已变化，请重新预览".into());
    }
    let c = p.after.as_ref().or(p.before.as_ref()).ok_or("缺少访客配置")?;
    check_files(cfg, c, p.before.is_some()).await?;
    if p.after.is_some() {
        environment(cfg, c).await?
    }
    if cfg.fake.is_some() {
        if cfg.fake_flag("fake-preflight-fail") {
            return Err("模拟预检失败".into());
        }
        if read(&cfg.root.join("fake-guest.nft")).await? != p.before.as_ref().map(Config::rules).transpose()? {
            return Err("模拟访客表冲突".into());
        }
        return Ok(());
    }
    let existing = installed().await?;
    if p.after.is_none() {
        link(c).await?;
        if let Some(body) = existing {
            nft(cfg, &body, true).await?
        }
        return Ok(());
    }
    if existing.is_some() || link(c).await? {
        return Err("访客接口或规则已被占用".into());
    }
    for path in ["/run/ferrite-guest.leases", "/run/ferrite-guest.pid"] {
        if let Ok(m) = tokio::fs::symlink_metadata(path).await
            && !m.is_file()
        {
            return Err("访客 DHCP 运行目录冲突".into());
        }
    }
    for unit in [LINK, DHCP] {
        let state = command("systemctl", &["show", "-p", "LoadState", "--value", unit]).await?;
        if state.trim() != "not-found" || cfg.join(&format!("/etc/systemd/system/{unit}.d")).exists() {
            return Err("存在同名服务或服务覆盖配置".into());
        }
    }
    nft(cfg, &c.rules()?, true).await?;
    let dir = PreflightDir::create(&cfg.run_dir).await.map_err(|_| "无法创建预检目录")?;
    let result = async {
        for (path, content) in files(c)? {
            let dest = dir.path.join(Path::new(path).file_name().unwrap());
            write(&dest, Some(&content), 0o600).await?;
        }
        command(
            "/usr/sbin/dnsmasq",
            &["--test", &format!("--conf-file={}", dir.path.join("guest-dhcp.conf").display())],
        )
        .await?;
        command(
            "systemd-analyze",
            &["verify", &dir.path.join(LINK).to_string_lossy(), &dir.path.join(DHCP).to_string_lossy()],
        )
        .await?;
        Ok(())
    }
    .await;
    dir.remove().await;
    result
}

pub async fn preflight(cfg: &AgentConfig, p: &Plan) -> Vec<Check> {
    let label = "端口、地址池、出口及隔离规则";
    match validate(cfg, p).await {
        Err(e) => vec![fail(label, e)],
        Ok(()) if cfg.fake.is_some() => vec![pass(label, "模拟校验通过"), skipped("Linux 工具", "未改动系统")],
        Ok(()) if p.after.is_some() => vec![
            pass(label, "nft -c、dnsmasq 和服务单元校验通过"),
            skipped("networkd 离线检查", "应用后核实接口与网关"),
        ],
        Ok(()) => vec![pass(label, "仅停用已核实的访客网络")],
    }
}
pub fn capture(p: &Plan) -> Snapshot {
    Snapshot { guest_change: p.clone() }
}

async fn update_files(cfg: &AgentConfig, c: &Config, enabled: bool) -> Result<()> {
    let mut targets = files(c)?;
    if !enabled {
        targets.reverse()
    }
    for (path, body) in targets {
        let path = cfg.join(path);
        if let Some(old) = read(&path).await?
            && old != body
        {
            return Err("访客文件已被外部修改，拒绝覆盖".into());
        }
        write(&path, enabled.then_some(body.as_str()), 0o644).await?;
    }
    Ok(())
}

async fn start(cfg: &AgentConfig, c: &Config) -> Result<()> {
    environment(cfg, c).await?;
    update_files(cfg, c, true).await?;
    if cfg.fake.is_some() {
        write(&cfg.root.join("fake-guest.nft"), Some(&c.rules()?), 0o600).await?;
        fake_log(&cfg.root, "guest: isolate, link, dhcp").await;
        return Ok(());
    }
    if installed().await?.is_none() {
        nft(cfg, &c.rules()?, false).await?
    }
    command("systemctl", &["daemon-reload"]).await?;
    command("networkctl", &["reload"]).await?;
    command("systemctl", &["enable", DHCP]).await?;
    command("systemctl", &["start", DHCP]).await?;
    for _ in 0..24 {
        if address(c).await? {
            tokio::time::sleep(Duration::from_millis(500)).await;
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Err("networkd 未在访客接口配置网关".into())
}

async fn stop(cfg: &AgentConfig, c: &Config) -> Result<()> {
    if cfg.fake.is_some() {
        let path = cfg.root.join("fake-guest.nft");
        if let Some(text) = read(&path).await?
            && text != c.rules()?
        {
            return Err("模拟访客表已被替换".into());
        }
        write(&path, None, 0o600).await?;
        fake_log(&cfg.root, "guest: stop dhcp, link, remove isolation").await;
    } else {
        link(c).await?;
        for (unit, path) in [(DHCP, DHCP_UNIT), (LINK, LINK_UNIT)] {
            if let Some(old) = read(&cfg.join(path)).await? {
                if !files(c)?.iter().any(|(p, text)| *p == path && text == &old) {
                    return Err("访客服务配置冲突".into());
                }
                if command("systemctl", &["show", "-p", "LoadState", "--value", unit]).await?.trim() != "not-found" {
                    command("systemctl", &["stop", unit]).await?;
                    if unit == DHCP {
                        command("systemctl", &["disable", unit]).await?;
                    }
                }
            }
        }
        if link(c).await? {
            command(IP, &["link", "delete", "dev", DEVICE]).await?;
        }
        if link(c).await? {
            return Err("访客接口仍在使用，保留隔离规则".into());
        }
        if let Some(body) = installed().await? {
            nft(cfg, &body, false).await?
        }
    }
    update_files(cfg, c, false).await?;
    if cfg.fake.is_none() {
        command("systemctl", &["daemon-reload"]).await?;
        command("networkctl", &["reload"]).await?;
    }
    Ok(())
}

async fn address(c: &Config) -> Result<bool> {
    let rows = ip(&["-j", "-4", "addr", "show", "dev", DEVICE]).await?;
    Ok(rows.iter().any(|d| {
        d["addr_info"]
            .as_array()
            .is_some_and(|a| a.len() == 1 && a[0]["local"] == c.gateway.to_string() && a[0]["prefixlen"] == c.prefix)
    }))
}

async fn change(cfg: &AgentConfig, p: &Plan, reverse: bool) -> Result<()> {
    allowed(cfg)?;
    p.validate()?;
    let (desired, other) = if reverse { (&p.before, &p.after) } else { (&p.after, &p.before) };
    if let Some(c) = desired {
        start(cfg, c).await?
    } else if let Some(c) = other {
        stop(cfg, c).await?
    }
    let json = desired.as_ref().map(serde_json::to_string).transpose().map_err(|_| "无法编码访客网络")?;
    write(&cfg.state_dir.join("agent-guest.json"), json.as_deref(), 0o600).await
}

pub async fn activate(cfg: &AgentConfig, p: &Plan) -> Result<()> {
    change(cfg, p, false).await
}

async fn verify(cfg: &AgentConfig, c: &Config, enabled: bool) -> Result<()> {
    check_files(cfg, c, enabled).await?;
    if cfg.fake.is_some() {
        if read(&cfg.root.join("fake-guest.nft")).await? != enabled.then_some(c.rules()?) {
            return Err("模拟规则不一致".into());
        }
        return Ok(());
    }
    if link(c).await? != enabled || installed().await?.is_some() != enabled {
        return Err("访客接口或过滤规则状态不一致".into());
    }
    if enabled {
        environment(cfg, c).await?;
        if !address(c).await? {
            return Err("访客网关未生效".into());
        }
        command("systemctl", &["is-enabled", DHCP]).await?;
        command("systemctl", &["is-active", DHCP]).await?;
        command("systemctl", &["is-active", LINK]).await?;
    }
    Ok(())
}

pub async fn status(cfg: &AgentConfig) -> Result<Status> {
    allowed(cfg)?;
    let config = saved(cfg).await?;
    let active = match &config {
        Some(c) => verify(cfg, c, true).await.is_ok(),
        None => false,
    };
    Ok(Status {
        config,
        active,
        ports: ports(cfg).await,
        wan: wan(cfg).await.unwrap_or_default(),
        simulated: cfg.fake.is_some(),
    })
}
pub async fn health(cfg: &AgentConfig, p: &Plan) -> Vec<Check> {
    let label = "访客接口、网关、隔离与 DHCP";
    if cfg.fake_flag("fake-health-fail") {
        return vec![fail(label, "模拟健康检查失败")];
    }
    let Some(c) = p.after.as_ref().or(p.before.as_ref()) else { return vec![fail(label, "缺少配置")] };
    match verify(cfg, c, p.after.is_some()).await {
        Err(e) => vec![fail(label, e)],
        Ok(()) => vec![pass(
            label,
            if cfg.fake.is_some() {
                "模拟检查通过"
            } else if p.after.is_some() {
                "已启动，请核对下游标签和分址"
            } else {
                "已停用"
            },
        )],
    }
}

pub async fn rollback(cfg: &AgentConfig, s: &Snapshot) -> (bool, Vec<String>) {
    let p = &s.guest_change;
    let result = async {
        change(cfg, p, true).await?;
        let c = p.before.as_ref().or(p.after.as_ref()).ok_or("缺少访客配置")?;
        verify(cfg, c, p.before.is_some()).await
    }
    .await;
    match result {
        Ok(()) => (true, vec![]),
        Err(e) => (false, vec![e]),
    }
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

    fn on() -> Plan {
        let c =
            serde_json::from_value(json!({"port":"lan1","wan":"wan0","vlan":33,"gateway":"192.168.77.1","prefix":24,
            "start":"192.168.77.20","end":"192.168.77.50","dns":"1.1.1.1"}))
            .unwrap();
        Plan { before: None, after: Some(c) }
    }
    fn off() -> Plan {
        Plan { before: on().after, after: None }
    }

    #[test]
    fn protocol_refuses_file_writes_and_foreign_links() {
        let w = FileWrite { file: ManagedFile::LanNetdev, content: String::new() };
        assert!(build_request_plan(&[w], &ReloadAction::Guest { plan: on() }).is_err());
        let c = on().after.unwrap();
        let mut row = json!({"ifname":DEVICE,"link":"lan1","linkinfo":{"info_kind":"vlan","info_data":{"id":33}}});
        assert!(check_links(&[row.clone()], &c, Some(OWNER)).unwrap());
        assert!(check_links(&[row.clone()], &c, None).is_err());
        assert!(check_links(&[row.clone()], &c, Some("external")).is_err());
        row["link"] = "lan0".into();
        assert!(check_links(&[row.clone()], &c, Some(OWNER)).is_err());
        row["ifname"] = "other".into();
        assert!(check_links(&[row], &c, Some(OWNER)).is_err());
    }

    #[test]
    fn removal_only_uses_original_handles() {
        let main = json!({"nftables":[{"rule":{"chain":"input","handle":7}},
            {"rule":{"chain":"input","handle":30,"comment":"ferrite-guest-v1-dhcp","expr":[{"match":{"right":DEVICE}}]}},
            {"rule":{"chain":"forward","handle":44,"comment":"ferrite-guest-v1-wan","expr":[{"match":{"right":DEVICE}}]}}]});
        let r = removal(&main).unwrap();
        assert!(r.contains("input handle 30") && r.contains("forward handle 44") && !r.contains("handle 7"));
        let mut broken = main.clone();
        broken["nftables"][2]["rule"]["chain"] = "input".into();
        assert!(removal(&broken).is_err());
        broken["nftables"].as_array_mut().unwrap().pop();
        assert!(removal(&broken).is_err());
    }

    #[tokio::test]
    async fn conflicts_leave_state_untouched() {
        let d = tempfile::tempdir().unwrap();
        let cfg = test_config(d.path());
        let lan = cfg.managed_path(ManagedFile::LanBridgeNetwork).0;
        write(&lan, Some("Address=192.168.77.99/25"), 0o644).await.unwrap();
        assert!(validate(&cfg, &on()).await.unwrap_err().contains("重叠"));
        write(&lan, None, 0o644).await.unwrap();
        write(&cfg.join(NETWORK), Some("other"), 0o600).await.unwrap();
        assert!(validate(&cfg, &on()).await.is_err());
        assert_eq!(read(&cfg.join(NETWORK)).await.unwrap().unwrap(), "other");
        assert!(!cfg.join(RULES).exists());
    }

    #[tokio::test]
    async fn pending_and_recovery_are_independent_of_lan_and_queue() {
        let d = tempfile::tempdir().unwrap();
        let mut cfg = test_config(d.path());
        cfg.rollback_after = Duration::from_secs(30);
        let state = SharedState::load(cfg.clone()).await;
        for f in ["fake-cake", "fake-nft-live", "etc/ferrite/dnsmasq-lan.conf"] {
            write(&cfg.join(f), Some("unchanged"), 0o600).await.unwrap()
        }
        let AgentResponse::Applied { change_id, .. } = state.apply(Action::Guest(on()), 1).await else { panic!() };
        assert!(status(&cfg).await.unwrap().active);
        assert!(matches!(state.apply(Action::Guest(off()), 2).await, AgentResponse::Error { .. }));
        assert!(state.confirm(change_id + 1, None).await.is_err());
        state.confirm(change_id, None).await.unwrap();
        let fw = build_request_plan(&[], &ReloadAction::Firewall { spec: Default::default() }).unwrap();
        assert!(state.preflight(&fw).await.iter().any(Check::is_fail));
        let AgentResponse::Applied { change_id, .. } = state.apply(Action::Guest(off()), 3).await else { panic!() };
        state.rollback_now(change_id, None).await.unwrap();
        assert!(status(&cfg).await.unwrap().active);
        let snapshot = capture(&off());
        activate(&cfg, &off()).await.unwrap();
        let journal = json!({"phase":"applying","request_id":4,"change_id":change_id+1,"module":"guest","applied_at_ms":0,"deadline_ms":0,"snapshot":snapshot});
        std::fs::write(cfg.pending_file(), journal.to_string()).unwrap();
        let recovered = SharedState::load(cfg.clone()).await;
        let last = recovered.status().await.1.unwrap();
        assert!(last.clean && last.kind == OutcomeKind::RolledBackInterrupted);
        assert!(status(&cfg).await.unwrap().active);
        let AgentResponse::Applied { change_id, .. } = recovered.apply(Action::Guest(off()), 5).await else { panic!() };
        recovered.confirm(change_id, None).await.unwrap();
        assert!(dependency(&cfg).await.is_none());
        for f in ["fake-cake", "fake-nft-live", "etc/ferrite/dnsmasq-lan.conf"] {
            assert_eq!(read(&cfg.join(f)).await.unwrap().unwrap(), "unchanged")
        }
    }
    #[tokio::test]
    async fn timeout_and_failed_health_remove_only_guest() {
        let d = tempfile::tempdir().unwrap();
        let cfg = test_config(d.path());
        let state = SharedState::load(cfg.clone()).await;
        assert!(matches!(state.apply(Action::Guest(on()), 11).await, AgentResponse::Applied { .. }));
        for _ in 0..100 {
            if state.status().await.1.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await
        }
        let last = state.status().await.1.unwrap();
        assert!(last.kind == OutcomeKind::RolledBackTimeout && last.clean);
        std::fs::write(cfg.root.join("fake-health-fail"), "").unwrap();
        assert!(matches!(
            state.apply(Action::Guest(on()), 12).await,
            AgentResponse::ApplyFailed { rolled_back: true, .. }
        ));
        assert!(saved(&cfg).await.unwrap().is_none());
        check_files(&cfg, on().after.as_ref().unwrap(), false).await.unwrap();
        assert!(!cfg.root.join("fake-guest.nft").exists());
    }
}
