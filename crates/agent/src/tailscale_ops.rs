//! 仅调用 Debian 安装的官方客户端和固定 systemd 单元。外部命令的原文不写日志或发给 panel。
use crate::wan_ops::{fail, pass, skipped};
use ferrite_proto::{
    Check,
    tailscale::{Account, Plan, ServiceAction},
};
use serde::{Deserialize, Serialize};

use crate::{AgentConfig, executor};
use ferrite_proto::tailscale::{Link, Peer, Prefs, Service, Status};
use serde_json::Value;
use std::{net::IpAddr, time::Duration};

const CLI: &str = "/usr/bin/tailscale";
const UNIT: &str = "tailscaled.service";
const READ: Duration = Duration::from_secs(4);
// systemd 的 active 早于控制面重连。健康检查与回滚共用这个上限，和用户确认倒计时分开。
const HEALTH_TIMEOUT: Duration = Duration::from_secs(15);
const HEALTH_POLL: Duration = Duration::from_millis(500);

fn field<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_default()
}
fn text(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(160).collect()
}

fn peer(v: &Value) -> Peer {
    let online = v["Online"].as_bool();
    let link = if online == Some(false) {
        Link::Offline
    } else if !v["Active"].as_bool().unwrap_or_default() {
        Link::Unknown
    } else if !field(v, "CurAddr").is_empty() {
        Link::Direct
    } else if !field(v, "PeerRelay").is_empty() {
        Link::PeerRelay
    } else if !field(v, "Relay").is_empty() {
        Link::Derp
    } else {
        Link::Unknown
    };
    let mut name = field(v, "HostName");
    if name.is_empty() {
        name = field(v, "DNSName").trim_end_matches('.');
    }
    Peer {
        name: text(name),
        os: text(field(v, "OS")),
        ips: v["TailscaleIPs"].as_array().into_iter().flatten().filter_map(|a| a.as_str()?.parse().ok()).collect(),
        online,
        last_seen: v["LastSeen"].as_str().filter(|s| !s.starts_with("0001-") && !s.is_empty()).map(text),
        link,
        exit_option: v["ExitNodeOption"] == true,
        selected: v["ExitNode"] == true,
    }
}

fn prefs(p: &Value, st: &Value) -> Option<Prefs> {
    // 自动选择出口等未知模式无法无损还原，只读展示，避免应用时覆盖。
    if !matches!(p.get("AutoExitNode"), None | Some(Value::Null)) && p["AutoExitNode"] != ""
        || p.get("AdvertiseRoutes").is_none()
        || ["ExitNodeID", "ExitNodeIP"].iter().any(|k| !p[*k].is_null() && !p[*k].is_string())
    {
        return None;
    }
    let mut routes = Vec::new();
    let (mut v4, mut v6) = (false, false);
    if !p["AdvertiseRoutes"].is_null() {
        for route in p["AdvertiseRoutes"].as_array()? {
            match route.as_str()? {
                "0.0.0.0/0" => v4 = true,
                "::/0" => v6 = true,
                other => routes.push(other.to_owned()),
            }
        }
    }
    if v4 != v6 {
        return None;
    }
    routes.sort();
    let id = field(p, "ExitNodeID");
    let ip = field(p, "ExitNodeIP");
    let exit_node = if !id.is_empty() {
        let v = st["Peer"].as_object()?.values().find(|v| field(v, "ID") == id)?;
        let ips = peer(v).ips;
        Some(ips.iter().find(|a| a.is_ipv4()).or(ips.first()).copied()?)
    } else if !ip.is_empty() {
        Some(ip.parse::<IpAddr>().ok()?)
    } else {
        None
    };
    let result = Prefs {
        accept_dns: p["CorpDNS"].as_bool()?,
        accept_routes: p["RouteAll"].as_bool()?,
        routes,
        advertise_exit: v4,
        exit_node,
        allow_lan: p["ExitNodeAllowLANAccess"].as_bool()?,
    };
    result.validate().ok()?;
    Some(result)
}

fn project(out: &mut Status, st: &Value, p: Option<&Value>) {
    out.backend = match field(st, "BackendState") {
        s @ ("Running" | "NeedsLogin" | "NeedsMachineAuth" | "Stopped" | "Starting" | "NoState" | "InUseOtherUser") => {
            s
        }
        _ => "Unknown",
    }
    .into();
    out.version = text(field(st, "Version"));
    if let Some(p) = p {
        out.prefs = prefs(p, st);
    }
    if st["Self"].is_object() {
        let me = &st["Self"];
        out.local = Some(peer(me));
        out.exit_approved = me["ExitNodeOption"].as_bool().filter(|_| me["InNetworkMap"] != false);
        // 只以控制面明确返回的 AllowedIPs 判断批准，缺失时保留未知。
        if let Some(list) = me["AllowedIPs"].as_array().filter(|_| me["InNetworkMap"] != false) {
            out.approved = Some(list.iter().filter_map(Value::as_str).map(text).collect());
        }
    }
    if let Some(peers) = st["Peer"].as_object() {
        out.peers = peers.values().filter(|v| v.is_object()).map(peer).collect();
        out.peers.sort_by(|a, b| a.name.cmp(&b.name).then(a.ips.cmp(&b.ips)));
    }
}

fn parse_service(s: &str) -> Option<Service> {
    let value = |k: &str| s.lines().find_map(|line| line.strip_prefix(k));
    if value("LoadState=")? != "loaded" {
        return None;
    }
    let running = match value("ActiveState=")? {
        "active" => true,
        "inactive" | "failed" => false,
        _ => return None,
    };
    let enabled = match value("UnitFileState=")? {
        "enabled" => true,
        "disabled" => false,
        _ => return None,
    };
    Some(Service { running, enabled })
}

async fn cli_json(args: &[&str]) -> Option<Value> {
    let r = executor::run(CLI, args, READ).await;
    if !r.ok || r.stdout.len() > 8 * 1024 * 1024 {
        return None;
    }
    serde_json::from_str(&r.stdout).ok()
}

pub async fn read(cfg: &AgentConfig, detail: bool) -> Status {
    if cfg.fake.is_some() {
        return match tokio::fs::read(cfg.root.join("fake-tailscale.json")).await {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(_) => Status::default(),
        };
    }
    if !std::path::Path::new(CLI).is_file() {
        return Status::default();
    }
    let service =
        executor::run("/usr/bin/systemctl", &["show", UNIT, "-p", "LoadState,ActiveState,UnitFileState"], READ).await;
    let mut out = Status {
        installed: true,
        service: parse_service(&service.stdout),
        backend: "Unavailable".into(),
        ..Default::default()
    };
    if !out.service.is_some_and(|s| s.running) {
        if detail {
            let ver = executor::run(CLI, &["version"], READ).await;
            if ver.ok {
                out.version = text(ver.stdout.lines().next().unwrap_or_default());
            }
        }
        return out;
    }
    let args: &[&str] = if detail { &["status", "--json"] } else { &["status", "--json", "--peers=false"] };
    if let Some(st) = cli_json(args).await {
        let p = if detail { cli_json(&["debug", "prefs"]).await } else { None };
        project(&mut out, &st, p.as_ref());
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    // 独有字段，重启时能和其他模块的快照区分。不保存完整 prefs 和状态文件。
    tailscale_change: Plan,
    #[serde(default)]
    was_connected: bool,
}

fn baseline(st: &Status, plan: &Plan) -> Result<(), &'static str> {
    if !st.installed {
        return Err("未安装官方 Tailscale 客户端");
    }
    let service = st.service.ok_or("无法确认 tailscaled 的服务状态或自启模式")?;
    plan.validate()?;
    match plan {
        Plan::Settings { before, after } => {
            if !service.running || st.backend != "Running" {
                return Err("请先启动服务并完成登录");
            }
            if st.prefs.as_ref() != Some(before) {
                return Err("客户端偏好已变化或无法完整读取，请刷新后重新预览");
            }
            if let Some(ip) = after.exit_node
                && before.exit_node != Some(ip)
                && !st.peers.iter().any(|p| {
                    p.exit_option
                        && p.online == Some(true)
                        && p.ips.iter().find(|a| a.is_ipv4()).or(p.ips.first()) == Some(&ip)
                })
            {
                return Err("所选出口不是已批准的在线设备，请重新选择");
            }
        }
        Plan::Service { before, .. } if *before != service => return Err("服务状态已变化，请重新预览"),
        _ => {}
    }
    Ok(())
}

pub async fn preflight(cfg: &AgentConfig, plan: &Plan) -> Vec<Check> {
    let st = read(cfg, true).await;
    if let Err(e) = baseline(&st, plan) {
        return vec![fail("Tailscale 预检", e)];
    }
    let mut checks = vec![pass("客户端与当前状态", "已核对变更前的状态")];
    if let Plan::Settings { before, after } = plan {
        if cfg.fake.is_none() {
            let help = executor::run(CLI, &["set", "--help"], READ).await;
            let flags = format!("{}{}", help.stdout, help.stderr);
            if !before
                .delta(after)
                .unwrap_or_default()
                .iter()
                .all(|arg| flags.contains(arg.split('=').next().unwrap_or_default()))
            {
                checks.push(fail("增量设置", "客户端未列出所需的 tailscale set 选项，请核实已安装的版本"));
            }
            for (family, path, ipv6) in [("IPv4", cfg.ip_forward_path(), false), ("IPv6", cfg.ip6_forward_path(), true)]
            {
                let new_route = after.routes.iter().any(|r| !before.routes.contains(r) && r.contains(':') == ipv6);
                if (new_route || after.advertise_exit && !before.advertise_exit)
                    && !tokio::fs::read_to_string(path).await.is_ok_and(|s| s.trim() == "1")
                {
                    checks.push(fail("转发前提", format!("{family} 转发未开启或无法读取，Ferrite 不会代为调整")));
                }
            }
        }
        checks.push(skipped("远端审批", "本机仅提交发布请求，请在 Tailscale 管理后台核实批准状态"));
    }
    checks
}

pub async fn capture(cfg: &AgentConfig, plan: &Plan) -> std::io::Result<Snapshot> {
    let st = read(cfg, true).await;
    baseline(&st, plan).map_err(std::io::Error::other)?;
    Ok(Snapshot { tailscale_change: plan.clone(), was_connected: st.backend == "Running" })
}

async fn fake_write(cfg: &AgentConfig, st: &Status) -> Result<(), String> {
    let data = serde_json::to_string(st).map_err(|_| "模拟状态无法序列化")?;
    executor::write_or_remove(&cfg.root.join("fake-tailscale.json"), Some(&data), 0o600)
        .await
        .map_err(|_| "模拟状态写入失败".into())
}

async fn execute(cfg: &AgentConfig, plan: &Plan, undo: bool) -> Result<(), String> {
    let mut fake = if cfg.fake.is_some() { Some(read(cfg, true).await) } else { None };
    let (program, args) = match plan {
        Plan::Settings { before, after } => {
            let (src, dst) = if undo { (after, before) } else { (before, after) };
            let mut args = vec!["set".into()];
            args.extend(src.delta(dst)?);
            if let Some(st) = &mut fake {
                st.prefs = Some(dst.clone());
            }
            (CLI, args)
        }
        Plan::Service { before, action } => {
            use ServiceAction::*;
            let action = if !undo {
                *action
            } else {
                match action {
                    Start | Stop | Restart => {
                        if before.running {
                            Start
                        } else {
                            Stop
                        }
                    }
                    Enable | Disable => {
                        if before.enabled {
                            Enable
                        } else {
                            Disable
                        }
                    }
                }
            };
            if let Some(st) = &mut fake {
                st.service = Some(if undo { *before } else { before.after(action) });
            }
            ("/usr/bin/systemctl", vec![action.verb().into(), UNIT.into()])
        }
    };
    if let Some(st) = fake {
        executor::fake_log(&cfg.root, if undo { "tailscale rollback" } else { "tailscale apply" }).await;
        return fake_write(cfg, &st).await;
    }
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    if !executor::run(program, &args, Duration::from_secs(15)).await.ok {
        return Err("官方客户端或服务管理操作失败，请检查本机服务和客户端版本".into());
    }
    Ok(())
}

pub async fn activate(cfg: &AgentConfig, plan: &Plan) -> Result<(), String> {
    execute(cfg, plan, false).await
}

fn at_target(st: &Status, plan: &Plan, undo: bool, was_connected: bool) -> bool {
    match plan {
        Plan::Settings { before, after } => {
            st.backend == "Running" && st.prefs.as_ref() == Some(if undo { before } else { after })
        }
        Plan::Service { before, action } => {
            let expected = if undo { *before } else { before.after(*action) };
            if st.service != Some(expected) {
                return false;
            }
            if !expected.running {
                return true;
            }
            // 之前已登录且在线时必须恢复连接。初次启动则允许稳定的待登录状态。
            match st.backend.as_str() {
                "Running" => !st.local.as_ref().is_some_and(|me| me.online == Some(false)),
                "NeedsLogin" | "NeedsMachineAuth" | "Stopped" => !was_connected,
                _ => false,
            }
        }
    }
}

async fn matches_target(cfg: &AgentConfig, plan: &Plan, undo: bool, was_connected: bool) -> bool {
    // 将读取状态的命令耗时也算入上限，达到目标就立即返回。
    tokio::time::timeout(HEALTH_TIMEOUT, async {
        loop {
            let st = read(cfg, matches!(plan, Plan::Settings { .. })).await;
            if at_target(&st, plan, undo, was_connected) {
                return;
            }
            tokio::time::sleep(HEALTH_POLL).await;
        }
    })
    .await
    .is_ok()
}

pub async fn health(cfg: &AgentConfig, plan: &Plan, snapshot: &Snapshot) -> Vec<Check> {
    if !cfg.fake_flag("fake-tailscale-health-fail") && matches_target(cfg, plan, false, snapshot.was_connected).await {
        vec![pass("Tailscale 生效检查", "已回读客户端状态并核对变更")]
    } else {
        vec![fail("Tailscale 生效检查", "未能在检查时限内确认客户端达到目标状态")]
    }
}

pub async fn rollback(cfg: &AgentConfig, s: &Snapshot) -> (bool, Vec<String>) {
    let plan = &s.tailscale_change;
    // 断电恢复时 agent 可能早于 tailscaled 启动，只等待原本运行中的客户端，不擅自启动它。
    if cfg.fake.is_none() && matches!(plan, Plan::Settings { .. }) {
        for _ in 0..10 {
            if matches!(cli_json(&["status", "--json", "--peers=false"]).await,Some(v) if field(&v,"BackendState")=="Running")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    if plan.validate().is_ok()
        && execute(cfg, plan, true).await.is_ok()
        && matches_target(cfg, plan, true, s.was_connected).await
    {
        (true, vec![])
    } else {
        (false, vec!["Tailscale 原状态未能完整恢复，请在本地核对".into()])
    }
}

// 只允许官方单次登录页，禁止自定义跳转。链接只在显式登录请求中返回。
fn login_link(s: &str) -> Option<String> {
    let id = s.strip_prefix("https://login.tailscale.com/a/")?;
    (id.len() >= 6 && id.len() <= 256 && id.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')))
        .then(|| s.to_string())
}

pub async fn account(cfg: &AgentConfig, action: Account) -> Result<Option<String>, String> {
    let mut st = read(cfg, false).await;
    if !st.service.is_some_and(|s| s.running) {
        return Err("请先启动 tailscaled".into());
    }
    match action {
        Account::Logout => {
            if cfg.fake.is_some() {
                st.backend = "NeedsLogin".into();
                fake_write(cfg, &st).await?;
            } else if !executor::run(CLI, &["logout"], Duration::from_secs(12)).await.ok {
                return Err("注销失败，请核对客户端状态".into());
            }
            Ok(None)
        }
        Account::Login => {
            if !matches!(st.backend.as_str(), "NeedsLogin" | "Stopped" | "NoState") {
                return Err("当前状态无需登录或暂不可登录，请刷新".into());
            }
            if cfg.fake.is_some() {
                return Ok(Some("https://login.tailscale.com/a/test-only".into()));
            }
            // 不带偏好参数的 up 沿用原设置。超时或取得链接后终止等待进程，不记录其输出。
            let mut child = tokio::process::Command::new(CLI)
                .arg("up")
                .env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .map_err(|_| "启动登录失败")?;
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(400)).await;
                if let Some(v) = cli_json(&["status", "--json", "--peers=false"]).await {
                    if matches!(field(&v, "BackendState"), "Running" | "NeedsMachineAuth") {
                        return Ok(None);
                    }
                    if let Some(url) = login_link(field(&v, "AuthURL")) {
                        return Ok(Some(url));
                    }
                }
                if child.try_wait().ok().flatten().is_some() {
                    break;
                }
            }
            Err("未获得官方登录链接，请检查客户端与控制服务连接".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn status_only_exports_required_fields() {
        let mut out = Status::default();
        let st = json!({"BackendState":"Running","AuthURL":"never-emit","Self":{"HostName":"home","AllowedIPs":["192.168.50.0/24"]},
            "Peer":{"never-emit":{"ID":"n1","OS":"linux","Online":true,"Active":true,"CurAddr":"never-emit","Relay":"abc","ExitNodeOption":true,"TailscaleIPs":["100.64.1.7"]}}});
        let p = json!({"CorpDNS":false,"RouteAll":true,"AdvertiseRoutes":["192.168.50.0/24"],"ExitNodeID":"n1","ExitNodeAllowLANAccess":true,"Config":{"PrivateNodeKey":"never-emit"}});
        project(&mut out, &st, Some(&p));
        assert_eq!(out.peers[0].link, Link::Direct);
        assert_eq!(out.prefs.as_ref().unwrap().exit_node, Some("100.64.1.7".parse().unwrap()));
        assert_eq!(out.approved.as_ref().unwrap(), &["192.168.50.0/24"]);
        assert!(!serde_json::to_string(&out).unwrap().contains("never-emit"));
        assert!(prefs(&json!({}), &st).is_none());
        let mut unknown = p.clone();
        unknown["AutoExitNode"] = json!("any");
        assert!(prefs(&unknown, &st).is_none());
        unknown["AutoExitNode"] = json!({"mode":"new"});
        assert!(prefs(&unknown, &st).is_none());
        let mut defaults = p.clone();
        defaults["ExitNodeID"] = json!("");
        defaults["ExitNodeAllowLANAccess"] = json!(false);
        defaults["AdvertiseRoutes"] = json!(["::/0", "0.0.0.0/0", "192.168.50.0/24"]);
        let current = prefs(&defaults, &st).unwrap();
        assert!(current.advertise_exit);
        assert_eq!(current.routes, ["192.168.50.0/24"]);
    }

    #[test]
    fn idle_relay_is_not_an_active_connection() {
        let mut v = json!({"Relay":"nyc","Online":true,"LastSeen":"0001-01-01T00:00:00Z"});
        assert_eq!(peer(&v).link, Link::Unknown);
        assert!(peer(&v).last_seen.is_none());
        v["Active"] = json!(true);
        assert_eq!(peer(&v).link, Link::Derp);
        v["PeerRelay"] = json!("relay");
        assert_eq!(peer(&v).link, Link::PeerRelay);
        v["Online"] = json!(false);
        assert_eq!(peer(&v).link, Link::Offline);
        assert_eq!(
            parse_service("LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled\n"),
            Some(Service { running: false, enabled: true })
        );
        assert!(parse_service("LoadState=not-found").is_none());
    }
    #[test]
    fn account_url_is_restricted() {
        assert!(login_link("https://login.tailscale.com/a/abcdef0123").is_some());
        for bad in [
            "http://login.tailscale.com/a/abcdef",
            "https://other.example/a/abcdef",
            "https://login.tailscale.com/a/abcdef?next=bad",
        ] {
            assert!(login_link(bad).is_none());
        }
    }

    #[test]
    fn tailscale_service_readiness_distinguishes_login_and_reconnect() {
        let up = Service { running: true, enabled: true };
        let down = Service { running: false, ..up };
        let start = Plan::Service { before: down, action: ServiceAction::Start };
        let restart = Plan::Service { before: up, action: ServiceAction::Restart };
        let mut st = Status { service: Some(up), ..Default::default() };
        for backend in ["NoState", "Starting", "Unavailable", "Unknown"] {
            st.backend = backend.into();
            assert!(!at_target(&st, &start, false, false));
            assert!(!at_target(&st, &restart, false, true));
        }
        st.backend = "NeedsLogin".into();
        assert!(at_target(&st, &start, false, false));
        assert!(!at_target(&st, &restart, false, true));
        st.backend = "Running".into();
        st.local = Some(peer(&json!({"Online":false})));
        assert!(!at_target(&st, &restart, false, true));
        st.local = Some(peer(&json!({"Online":true})));
        assert!(at_target(&st, &restart, false, true));
        st.service = Some(down);
        assert!(!at_target(&st, &restart, false, true));
        assert!(at_target(&st, &start, true, false));
    }

    #[tokio::test]
    async fn tailscale_waits_for_delayed_reconnect_on_restart_and_restore() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = crate::config::test_config(dir.path());
        let before = Service { running: true, enabled: true };
        let restarting = Plan::Service { before, action: ServiceAction::Restart };
        let stopping = Plan::Service { before, action: ServiceAction::Stop };
        let starting = Status {
            installed: true,
            service: Some(before),
            backend: "Starting".into(),
            ..Default::default()
        };
        fake_write(&cfg, &starting).await.unwrap();
        // 复现官方客户端在 systemd 报 active 约 6 秒后才进入 Running 的情况。
        let reconnect = async {
            tokio::time::sleep(Duration::from_secs(6)).await;
            fake_write(&cfg, &Status { backend: "Running".into(), ..starting }).await.unwrap();
        };
        let (restarted, restored, ()) = tokio::join!(
            matches_target(&cfg, &restarting, false, true),
            matches_target(&cfg, &stopping, true, true),
            reconnect
        );
        assert!(restarted, "重启不应在客户端连接完成前误报失败");
        assert!(restored, "回滚停止操作时也要等待重连");
    }

    #[tokio::test]
    async fn isolated_apply_recovery_and_exclusion() {
        use crate::{config::test_config, state::SharedState, validate::Plan as AgentPlan};
        use ferrite_proto::{AgentResponse, ApplyStage, ChangeModule, OutcomeKind};
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = test_config(dir.path());
        cfg.rollback_after = Duration::from_secs(20);
        let svc = Service { running: true, enabled: true };
        let before = Prefs { accept_dns: true, ..Default::default() };
        let after = Prefs { accept_dns: false, routes: vec!["192.168.50.0/24".into()], ..Default::default() };
        let st = Status {
            installed: true,
            service: Some(svc),
            backend: "Running".into(),
            prefs: Some(before.clone()),
            ..Default::default()
        };
        fake_write(&cfg, &st).await.unwrap();
        let state = SharedState::load(cfg.clone()).await;
        let service = AgentPlan::Tailscale(Plan::Service { before: svc, action: ServiceAction::Stop });
        let plan = AgentPlan::Tailscale(Plan::Settings { before: before.clone(), after: after.clone() });
        assert!(matches!(state.apply(plan.clone(), 1).await, AgentResponse::Applied { .. }));
        assert_eq!(read(&cfg, true).await.prefs, Some(after));
        assert!(matches!(state.apply(service.clone(), 2).await, AgentResponse::Error { .. }));
        assert!(matches!(state.tailscale_account(Account::Logout).await, AgentResponse::Error { .. }));
        // 模拟中断后从落盘的备份恢复，不依赖原有的连接。
        let mut saved: Value = serde_json::from_slice(&std::fs::read(cfg.pending_file()).unwrap()).unwrap();
        saved["phase"] = json!("applying");
        std::fs::write(cfg.pending_file(), saved.to_string()).unwrap();
        let recovered = SharedState::load(cfg.clone()).await;
        assert_eq!(read(&cfg, true).await, st);
        let last = recovered.status().await.1.unwrap();
        assert_eq!(
            (last.module, last.kind, last.clean),
            (ChangeModule::Tailscale, OutcomeKind::RolledBackInterrupted, true)
        );
        let AgentResponse::Applied { change_id, .. } = recovered.apply(service, 3).await else { panic!() };
        assert!(!read(&cfg, true).await.service.unwrap().running);
        recovered.rollback_now(change_id, None).await.unwrap();
        assert_eq!(read(&cfg, true).await, st);
        std::fs::write(dir.path().join("fake-tailscale-health-fail"), "").unwrap();
        assert!(matches!(
            recovered.apply(plan, 4).await,
            AgentResponse::ApplyFailed { stage: ApplyStage::Health, rolled_back: true, .. }
        ));
        assert_eq!(read(&cfg, true).await, st);
    }

    #[test]
    fn rejects_missing_exit_and_file_payload() {
        use ferrite_proto::{FileWrite, ManagedFile, ReloadAction};
        let prefs = Prefs::default();
        let plan = Plan::Settings {
            before: prefs.clone(),
            after: Prefs { exit_node: Some("100.64.0.10".parse().unwrap()), ..prefs.clone() },
        };
        let st = Status {
            installed: true,
            service: Some(Service { running: true, enabled: true }),
            backend: "Running".into(),
            prefs: Some(prefs),
            ..Default::default()
        };
        assert!(baseline(&st, &plan).is_err());
        assert!(
            crate::validate::build_request_plan(
                &[FileWrite { file: ManagedFile::WanNetwork, content: String::new() }],
                &ReloadAction::Tailscale { plan }
            )
            .is_err()
        );
    }
}
