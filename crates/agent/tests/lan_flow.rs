//! LAN 的 agent 集成测试：真实的 socket 服务、真实的原子写文件和状态机，
//! 受控路径指向临时目录、命令走假执行（记日志），不需要 root、不碰真实网络。
//! 重点是失败路径：任何一步失败，LAN 的几个文件都要整体恢复原样。

use std::{os::unix::fs::PermissionsExt, path::Path, time::Duration};

use ferrite_agent::{
    config::{AgentConfig, test_config},
    server,
};
use ferrite_proto::{
    AgentRequest, AgentResponse, ApplyStage, ChangeModule, FileWrite, ManagedFile, OutcomeKind, ReloadAction,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

const NETDEV: &str = "etc/systemd/network/20-ferrite-lan.netdev";
const BRIDGE: &str = "etc/systemd/network/21-ferrite-lan-bridge.network";
const PORTS: &str = "etc/systemd/network/22-ferrite-lan-ports.network";
const CONF: &str = "etc/ferrite/dnsmasq-lan.conf";
const UNIT: &str = "etc/systemd/system/ferrite-dnsmasq.service";
const WAN_NET: &str = "etc/systemd/network/10-ferrite-wan.network";
const ALL: [&str; 5] = [NETDEV, BRIDGE, PORTS, CONF, UNIT];

async fn spawn_with(cfg: AgentConfig) -> std::path::PathBuf {
    let socket = cfg.socket_path.clone();
    let listener = server::listen(&cfg).await.unwrap();
    tokio::spawn(server::run(listener, cfg));
    assert_eq!(request(&socket, &AgentRequest::Ping).await, AgentResponse::Pong);
    socket
}

async fn spawn_agent(rollback: Duration) -> (TempDir, std::path::PathBuf) {
    let dir = TempDir::new().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.rollback_after = rollback;
    let socket = spawn_with(cfg).await;
    (dir, socket)
}

async fn request(socket: &Path, req: &AgentRequest) -> AgentResponse {
    let mut stream = UnixStream::connect(socket).await.expect("连接 agent 失败");
    let mut line = serde_json::to_string(req).unwrap();
    line.push('\n');
    stream.write_all(line.as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut resp = String::new();
    BufReader::new(stream).read_line(&mut resp).await.unwrap();
    serde_json::from_str(resp.trim_end()).unwrap()
}

fn bridge_net(addrs: &[&str]) -> String {
    let a: String = addrs.iter().map(|a| format!("Address={a}\n")).collect();
    format!("[Match]\nName=br-lan\n\n[Network]\n{a}ConfigureWithoutCarrier=yes\nIPv6AcceptRA=no\n")
}

fn ports_net(members: &[&str]) -> String {
    format!("[Match]\nName={}\n\n[Network]\nBridge=br-lan\nLinkLocalAddressing=no\n", members.join(" "))
}

fn dnsmasq(extra: &str) -> String {
    format!(
        "interface=br-lan\nbind-interfaces\ndhcp-authoritative\n\
         dhcp-range=192.168.50.100,192.168.50.199,255.255.255.0,720m\ndhcp-option=option:router,192.168.50.1\n{extra}"
    )
}

struct Lan<'a> {
    members: &'a [&'a str],
    addrs: &'a [&'a str],
    dnsmasq: Option<String>,
    final_bridge: Option<String>,
}

impl Lan<'_> {
    fn req(&self) -> AgentRequest {
        let mut writes = vec![
            FileWrite { file: ManagedFile::LanNetdev, content: "[NetDev]\nName=br-lan\nKind=bridge\n".into() },
            FileWrite { file: ManagedFile::LanBridgeNetwork, content: bridge_net(self.addrs) },
            FileWrite { file: ManagedFile::LanPortsNetwork, content: ports_net(self.members) },
        ];
        if let Some(d) = &self.dnsmasq {
            writes.push(FileWrite { file: ManagedFile::LanDnsmasq, content: d.clone() });
        }
        AgentRequest::Apply {
            writes,
            reload: ReloadAction::Lan {
                members: self.members.iter().map(|s| s.to_string()).collect(),
                dhcp: self.dnsmasq.is_some(),
                final_bridge: self.final_bridge.clone(),
            },
            request_id: 7,
        }
    }
}

fn basic() -> AgentRequest {
    Lan { members: &["lan0", "lan1"], addrs: &["192.168.50.1/24"], dnsmasq: Some(dnsmasq("")), final_bridge: None }
        .req()
}

fn read(dir: &Path, rel: &str) -> Option<String> {
    std::fs::read_to_string(dir.join(rel)).ok()
}

fn log(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("fake-actions.log")).unwrap_or_default()
}

/// 预先放一套“原来的”LAN 文件，用来检查回滚是否逐个恢复。
fn write_originals(dir: &Path) {
    for rel in [NETDEV, BRIDGE, PORTS] {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, format!("# ORIGINAL {rel}\n")).unwrap();
    }
}

fn assert_originals_back(dir: &Path) {
    for rel in [NETDEV, BRIDGE, PORTS] {
        assert_eq!(read(dir, rel).as_deref(), Some(format!("# ORIGINAL {rel}\n").as_str()), "{rel} 没有恢复原样");
    }
    assert!(read(dir, CONF).is_none() && read(dir, UNIT).is_none(), "原来没有 DHCP 服务，回滚后不应留下");
}

async fn status(socket: &Path) -> (Option<ferrite_proto::PendingInfo>, Option<ferrite_proto::LastOutcome>) {
    match request(socket, &AgentRequest::Status).await {
        AgentResponse::Status { pending, last, .. } => (pending, last),
        other => panic!("{other:?}"),
    }
}

/// 回滚开始时 pending 就会消失，等本次变更的结局落定后再检查文件。
async fn wait_lan_timeout(socket: &Path, change_id: i64) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (pending, last) = status(socket).await;
            if let Some(last) = last.filter(|l| l.change_id == change_id) {
                assert!(pending.is_none());
                assert_eq!((last.kind, last.module, last.clean), (OutcomeKind::RolledBackTimeout, ChangeModule::Lan, true));
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("LAN 变更 {change_id} 未在 5 秒内完成超时回滚"));
}

#[tokio::test]
async fn lan_apply_writes_all_files_and_runs_actions_in_order() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let resp = request(&socket, &basic()).await;
    assert!(matches!(resp, AgentResponse::Applied { .. }), "{resp:?}");
    for rel in ALL {
        let p = dir.path().join(rel);
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o644, "{rel}");
    }
    let unit = read(dir.path(), UNIT).unwrap();
    assert!(unit.contains("--conf-file=/etc/ferrite/dnsmasq-lan.conf") && unit.contains("--dhcp-leasefile="));

    let log = log(dir.path());
    let order = [
        "preflight lan members=lan0,lan1 dhcp=true",
        "systemctl daemon-reload",
        "networkctl reload",
        "networkctl reconfigure br-lan lan0 lan1",
        "systemctl enable ferrite-dnsmasq.service",
        "systemctl restart ferrite-dnsmasq.service",
        "health-check lan",
    ];
    let mut pos = 0;
    for step in order {
        pos += log[pos..].find(step).unwrap_or_else(|| panic!("缺少或顺序错误: {step}\n{log}"));
    }
    let (pending, _) = status(&socket).await;
    assert_eq!(pending.unwrap().module, ChangeModule::Lan, "待确认的应标明是 LAN");
}

/// 危险的 dnsmasq 行（能以 root 执行脚本、能引入别的文件）必须被拒绝，而且系统文件一个都不能动。
#[tokio::test]
async fn dangerous_dnsmasq_lines_are_rejected_and_nothing_is_written() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    for evil in
        ["dhcp-script=/tmp/x.sh\n", "conf-file=/tmp/evil.conf\n", "conf-dir=/tmp\n", "dhcp-leasefile=/etc/passwd\n"]
    {
        let req =
            Lan { members: &["lan0"], addrs: &["192.168.50.1/24"], dnsmasq: Some(dnsmasq(evil)), final_bridge: None }
                .req();
        let resp = request(&socket, &req).await;
        assert!(matches!(resp, AgentResponse::Error { ref message } if message.contains("不允许")), "{evil}: {resp:?}");
    }
    for rel in ALL {
        assert!(!dir.path().join(rel).exists(), "被拒绝的配置不能落盘: {rel}");
    }
    assert!(!log(dir.path()).contains("networkctl"), "被拒绝时不应执行任何动作");
}

/// 写到第 4 个文件（dnsmasq 配置）时失败：前面已经写好的 3 个网络文件必须恢复原样。
#[tokio::test]
async fn failure_writing_a_later_file_restores_the_earlier_ones() {
    if ferrite_agent::config::current_euid() == 0 {
        return; // root 无视目录权限，无法模拟写入失败
    }
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    write_originals(dir.path());
    let conf_dir = dir.path().join("etc/ferrite");
    std::fs::create_dir_all(&conf_dir).unwrap();
    std::fs::set_permissions(&conf_dir, std::fs::Permissions::from_mode(0o555)).unwrap();

    let resp = request(&socket, &basic()).await;
    std::fs::set_permissions(&conf_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let AgentResponse::ApplyFailed { stage, rolled_back, message, .. } = resp else { panic!("{resp:?}") };
    assert_eq!(stage, ApplyStage::Write, "{message}");
    assert!(rolled_back, "{message}");
    assert_originals_back(dir.path());
    assert!(status(&socket).await.0.is_none(), "失败的变更不应进入待确认");
}

#[tokio::test]
async fn health_failure_restores_every_lan_file_and_removes_the_new_bridge() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    // 原来没有 Ferrite 的网桥
    std::fs::write(dir.path().join("fake-health-fail"), "").unwrap();
    let resp = request(&socket, &basic()).await;
    let AgentResponse::ApplyFailed { stage, rolled_back, .. } = resp else { panic!("{resp:?}") };
    assert_eq!((stage, rolled_back), (ApplyStage::Health, true));
    for rel in ALL {
        assert!(!dir.path().join(rel).exists(), "{rel} 原来不存在，回滚后也不应存在");
    }
    let log = log(dir.path());
    assert!(log.contains("rollback: systemctl disable --now ferrite-dnsmasq.service"), "{log}");
    assert!(log.contains("rollback: ip link delete dev br-lan"), "新建的网桥要删掉: {log}");
    assert!(
        log.contains("rollback: ip link set dev lan0 nomaster")
            && log.contains("rollback: ip link set dev lan1 nomaster"),
        "{log}"
    );
}

#[tokio::test]
async fn unconfirmed_lan_change_times_out_and_restores_originals() {
    let (dir, socket) = spawn_agent(Duration::from_millis(200)).await;
    write_originals(dir.path());
    let AgentResponse::Applied { change_id, .. } = request(&socket, &basic()).await else { panic!() };
    assert!(read(dir.path(), CONF).is_some());
    wait_lan_timeout(&socket, change_id).await;
    assert_originals_back(dir.path());
}

/// 去掉一个网口、关掉 DHCP，再立即回滚：网口要重新挂回去，DHCP 服务要重新启用。
#[tokio::test]
async fn manual_rollback_reattaches_removed_ports_and_restarts_dhcp() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &basic()).await else { panic!() };
    assert_eq!(request(&socket, &AgentRequest::Confirm { change_id, module: None }).await, AgentResponse::Confirmed);
    let before: Vec<Option<String>> = ALL.iter().map(|r| read(dir.path(), r)).collect();

    let shrink = Lan { members: &["lan0"], addrs: &["192.168.50.1/24"], dnsmasq: None, final_bridge: None }.req();
    let AgentResponse::Applied { change_id, .. } = request(&socket, &shrink).await else { panic!() };
    assert!(log(dir.path()).contains("ip link set dev lan1 nomaster"), "移出网桥的网口要显式摘下");
    assert!(read(dir.path(), UNIT).is_none(), "关闭 DHCP 后不应留着 unit");

    std::fs::write(dir.path().join("fake-actions.log"), "").unwrap();
    assert_eq!(request(&socket, &AgentRequest::RollbackNow { change_id, module: None }).await, AgentResponse::RolledBack);
    let after: Vec<Option<String>> = ALL.iter().map(|r| read(dir.path(), r)).collect();
    assert_eq!(before, after, "回滚后 5 个文件应和变更前完全一致");
    let log = log(dir.path());
    assert!(log.contains("rollback: networkctl reconfigure br-lan lan0 lan1"), "{log}");
    assert!(!log.contains("ip link delete dev br-lan"), "网桥原来就有，回滚不能删: {log}");
    assert!(log.contains("rollback: systemctl enable ferrite-dnsmasq.service"), "{log}");
    assert!(log.contains("rollback: systemctl restart ferrite-dnsmasq.service"), "{log}");
    assert_eq!(status(&socket).await.1.unwrap().kind, OutcomeKind::RolledBackManual);
}

/// 改 LAN 地址：待确认期间新旧地址并存；确认后只剩新地址；不确认则整体恢复旧配置。
#[tokio::test]
async fn address_change_keeps_old_address_until_confirmed() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &basic()).await else { panic!() };
    request(&socket, &AgentRequest::Confirm { change_id, module: None }).await;

    let change = Lan {
        members: &["lan0", "lan1"],
        addrs: &["192.168.60.1/24", "192.168.50.1/24"],
        dnsmasq: Some(dnsmasq("")),
        final_bridge: Some(bridge_net(&["192.168.60.1/24"])),
    };
    let AgentResponse::Applied { change_id, .. } = request(&socket, &change.req()).await else { panic!() };
    let during = read(dir.path(), BRIDGE).unwrap();
    assert!(during.contains("Address=192.168.60.1/24") && during.contains("Address=192.168.50.1/24"), "{during}");

    assert_eq!(request(&socket, &AgentRequest::Confirm { change_id, module: None }).await, AgentResponse::Confirmed);
    let after = read(dir.path(), BRIDGE).unwrap();
    assert_eq!(after, bridge_net(&["192.168.60.1/24"]), "确认后应只剩新地址");
    assert!(log(dir.path()).contains("finalize: networkctl reconfigure br-lan"));
}

#[tokio::test]
async fn address_change_rolled_back_restores_only_the_old_address() {
    let (dir, socket) = spawn_agent(Duration::from_millis(250)).await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &basic()).await else { panic!() };
    assert_eq!(request(&socket, &AgentRequest::Confirm { change_id, module: None }).await, AgentResponse::Confirmed);
    let original = read(dir.path(), BRIDGE).unwrap();

    let change = Lan {
        members: &["lan0", "lan1"],
        addrs: &["192.168.60.1/24", "192.168.50.1/24"],
        dnsmasq: Some(dnsmasq("")),
        final_bridge: Some(bridge_net(&["192.168.60.1/24"])),
    };
    let AgentResponse::Applied { change_id, .. } = request(&socket, &change.req()).await else { panic!() };
    wait_lan_timeout(&socket, change_id).await;
    assert_eq!(read(dir.path(), BRIDGE).unwrap(), original, "超时回滚应恢复成只有旧地址的配置");
    assert!(!log(dir.path()).contains("finalize:"), "没确认就不能收尾");
}

/// 同一时间只能有一个待确认变更，不分模块：LAN 待确认时 WAN 不能应用，反过来也一样。
#[tokio::test]
async fn only_one_pending_change_across_modules() {
    let wan = AgentRequest::Apply {
        writes: vec![FileWrite { file: ManagedFile::WanNetwork, content: "[Match]\nName=eth0\n".into() }],
        reload: ReloadAction::Wan { iface: "eth0".into(), pppoe: false },
        request_id: 1,
    };
    let (_dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &basic()).await else { panic!() };
    let r = request(&socket, &wan).await;
    assert!(matches!(r, AgentResponse::Error { ref message } if message.contains("LAN")), "{r:?}");
    request(&socket, &AgentRequest::RollbackNow { change_id, module: None }).await;

    let AgentResponse::Applied { .. } = request(&socket, &wan).await else { panic!() };
    let r = request(&socket, &basic()).await;
    assert!(matches!(r, AgentResponse::Error { ref message } if message.contains("WAN")), "{r:?}");
    assert_eq!(status(&socket).await.0.unwrap().module, ChangeModule::Wan);
}

/// WAN 和 LAN 不能抢同一块网卡：agent 读磁盘上对方的配置，预检就拦下。
#[tokio::test]
async fn wan_and_lan_cannot_claim_the_same_interface() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    // 已有 WAN 用 lan0
    let wan = dir.path().join(WAN_NET);
    std::fs::create_dir_all(wan.parent().unwrap()).unwrap();
    std::fs::write(&wan, "[Match]\nName=lan0\n").unwrap();
    let resp = request(&socket, &basic()).await;
    let AgentResponse::ApplyFailed { stage, checks, .. } = resp else { panic!("{resp:?}") };
    assert_eq!(stage, ApplyStage::Preflight);
    assert!(checks.iter().any(|c| c.is_fail() && c.detail.contains("WAN")), "{checks:?}");
    assert!(!dir.path().join(NETDEV).exists());
    std::fs::remove_file(&wan).unwrap();

    // 已有 LAN 用 lan0、lan1，WAN 想用 lan1
    let AgentResponse::Applied { change_id, .. } = request(&socket, &basic()).await else { panic!() };
    request(&socket, &AgentRequest::Confirm { change_id, module: None }).await;
    let wan_req = AgentRequest::Apply {
        writes: vec![FileWrite { file: ManagedFile::WanNetwork, content: "[Match]\nName=lan1\n".into() }],
        reload: ReloadAction::Wan { iface: "lan1".into(), pppoe: false },
        request_id: 2,
    };
    let resp = request(&socket, &wan_req).await;
    let AgentResponse::ApplyFailed { stage, checks, .. } = resp else { panic!("{resp:?}") };
    assert_eq!(stage, ApplyStage::Preflight);
    assert!(checks.iter().any(|c| c.is_fail() && c.detail.contains("LAN 网桥")), "{checks:?}");
    assert!(!dir.path().join(WAN_NET).exists());
}

/// LAN 应用到一半 agent 被杀：重启后要能读回 LAN 的备份并回滚。
#[tokio::test]
async fn crash_during_lan_apply_is_rolled_back_on_restart() {
    let dir = TempDir::new().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.rollback_after = Duration::from_secs(60);
    cfg.socket_path = dir.path().join("old.sock");
    let old = spawn_with(cfg).await;
    write_originals(dir.path());
    std::fs::write(dir.path().join("fake-health-slow"), "3000").unwrap();
    let old2 = old.clone();
    tokio::spawn(async move { request(&old2, &basic()).await });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(read(dir.path(), CONF).is_some(), "前提：新文件已写入，正在健康检查");

    let mut cfg = test_config(dir.path());
    cfg.rollback_after = Duration::from_secs(60);
    cfg.socket_path = dir.path().join("new.sock");
    let new = spawn_with(cfg).await;
    assert_originals_back(dir.path());
    let last = status(&new).await.1.unwrap();
    assert_eq!((last.kind, last.module), (OutcomeKind::RolledBackInterrupted, ChangeModule::Lan));
}

#[tokio::test]
async fn read_current_lan_and_leases() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let empty = request(&socket, &AgentRequest::ReadCurrentLan).await;
    assert_eq!(
        empty,
        AgentResponse::CurrentLan { netdev: None, bridge_network: None, ports_network: None, dnsmasq: None }
    );
    let AgentResponse::Applied { change_id, .. } = request(&socket, &basic()).await else { panic!() };
    request(&socket, &AgentRequest::Confirm { change_id, module: None }).await;
    let AgentResponse::CurrentLan { ports_network, dnsmasq, .. } =
        request(&socket, &AgentRequest::ReadCurrentLan).await
    else {
        panic!()
    };
    assert_eq!(ports_network.as_deref(), Some(ports_net(&["lan0", "lan1"]).as_str()));
    assert!(!dnsmasq.unwrap().contains("port="), "port 只由 DNS 模块的文件决定");
    let dns = std::fs::read_to_string(dir.path().join("etc/ferrite/dnsmasq-dns.conf")).unwrap();
    assert!(dns.ends_with("port=0\n"), "第一次启用 DHCP 时补上默认的 DNS 关闭文件：{dns}");

    let leases = dir.path().join("var/lib/misc/ferrite-dnsmasq.leases");
    std::fs::create_dir_all(leases.parent().unwrap()).unwrap();
    std::fs::write(&leases, "1797340000 02:00:00:00:50:10 192.168.50.10 nas *\n").unwrap();
    let AgentResponse::Leases { leases } = request(&socket, &AgentRequest::ReadLeases).await else { panic!() };
    assert_eq!(leases.len(), 1);
    assert_eq!((leases[0].ip.as_str(), leases[0].hostname.as_deref()), ("192.168.50.10", Some("nas")));
}

/// 虚拟机 P 节实测复现：67 端口被占，dnsmasq 处于“启动失败、等 5 秒重试”（activating）时再应用一次，
/// 健康检查失败回滚——回滚后 dnsmasq 必须重新拉起（之前会被停掉，端口释放后 DHCP 也不会恢复）。
#[tokio::test]
async fn dhcp_that_was_retrying_is_restarted_by_rollback() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &basic()).await else { panic!() };
    assert_eq!(request(&socket, &AgentRequest::Confirm { change_id, module: None }).await, AgentResponse::Confirmed);

    std::fs::write(dir.path().join("fake-state-ferrite-dnsmasq.service"), "activating\n").unwrap();
    std::fs::write(dir.path().join("fake-health-fail"), "").unwrap();
    std::fs::write(dir.path().join("fake-actions.log"), "").unwrap();
    let lease60 = Lan {
        members: &["lan0", "lan1"],
        addrs: &["192.168.50.1/24"],
        dnsmasq: Some(dnsmasq("").replace(",720m", ",60m")),
        final_bridge: None,
    };
    let AgentResponse::ApplyFailed { stage, rolled_back, .. } = request(&socket, &lease60.req()).await else {
        panic!()
    };
    assert_eq!((stage, rolled_back), (ApplyStage::Health, true));
    let log = log(dir.path());
    assert!(log.contains("rollback: systemctl enable ferrite-dnsmasq.service"), "{log}");
    assert!(log.contains("rollback: systemctl restart ferrite-dnsmasq.service"), "回滚后应重新拉起 DHCP 服务: {log}");
    assert!(read(dir.path(), CONF).unwrap().contains(",720m"));
}
