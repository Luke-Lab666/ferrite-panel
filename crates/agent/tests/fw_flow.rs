//! 防火墙的 agent 集成测试：真实的 socket 服务、真实的原子写文件和状态机；
//! 内核里的表用 `fake-nft-live` 文件模拟，转发开关写在临时目录里，不需要 root、不碰真实网络。
//! 重点：回滚后“内核里的表、转发开关、三个文件、开机服务”全部回到应用前。

use std::{net::Ipv4Addr, path::Path, time::Duration};

use ferrite_agent::{
    config::{AgentConfig, test_config},
    server,
};
use ferrite_proto::{
    AgentRequest, AgentResponse, ApplyStage, ChangeModule, FileWrite, ManagedFile, OutcomeKind, ReloadAction,
    firewall::{FirewallSpec, FwProto, PortForward},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

const RULES: &str = "etc/ferrite/firewall.nft";
const SYSCTL: &str = "etc/sysctl.d/90-ferrite-forward.conf";
const UNIT: &str = "etc/systemd/system/ferrite-firewall.service";
const FWD: &str = "proc/sys/net/ipv4/ip_forward";
const LIVE: &str = "fake-nft-live";
const FILES: [&str; 3] = [RULES, SYSCTL, UNIT];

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

fn fwd(ext: u16, ip: [u8; 4], port: u16) -> PortForward {
    PortForward { proto: FwProto::Tcp, external_port: ext, internal_ip: Ipv4Addr::from(ip), internal_port: port }
}

fn spec(forwards: Vec<PortForward>) -> FirewallSpec {
    FirewallSpec { trusted_ifaces: vec!["enp0s1".into()], allow_wan_ping: false, forwards, ipv6: false, v6_devices: vec![], ..Default::default() }
}

fn apply_req(spec: FirewallSpec) -> AgentRequest {
    AgentRequest::Apply { writes: vec![], reload: ReloadAction::Firewall { spec }, request_id: 9 }
}

fn read(dir: &Path, rel: &str) -> Option<String> {
    std::fs::read_to_string(dir.join(rel)).ok()
}

fn put(dir: &Path, rel: &str, content: &str) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

fn log(dir: &Path) -> String {
    read(dir, "fake-actions.log").unwrap_or_default()
}

/// 系统现状的指纹：三个文件 + 内核里的表 + 转发开关
fn fingerprint(dir: &Path) -> Vec<Option<String>> {
    let mut v: Vec<Option<String>> = FILES.iter().map(|r| read(dir, r)).collect();
    v.push(read(dir, LIVE));
    v.push(read(dir, FWD).map(|s| s.trim().to_string()));
    v
}

async fn status(socket: &Path) -> (Option<ferrite_proto::PendingInfo>, Option<ferrite_proto::LastOutcome>) {
    match request(socket, &AgentRequest::Status).await {
        AgentResponse::Status { pending, last, .. } => (pending, last),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn firewall_apply_writes_files_loads_table_and_enables_forwarding() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    put(dir.path(), FWD, "0\n");
    let resp = request(&socket, &apply_req(spec(vec![fwd(8080, [192, 168, 50, 10], 80)]))).await;
    assert!(matches!(resp, AgentResponse::Applied { .. }), "{resp:?}");

    let rules = read(dir.path(), RULES).unwrap();
    assert!(rules.starts_with("#!/usr/sbin/nft -f") && rules.contains("delete table inet ferrite"));
    assert!(rules.contains("tcp dport 8080 dnat ip to 192.168.50.10:80"), "{rules}");
    assert!(read(dir.path(), UNIT).unwrap().contains("ExecStart=/usr/sbin/nft -f /etc/ferrite/firewall.nft"));
    assert!(read(dir.path(), SYSCTL).unwrap().contains("net.ipv4.ip_forward = 1"));
    let live = read(dir.path(), LIVE).unwrap();
    assert!(live.starts_with("table inet ferrite {") && live.contains("masquerade"), "{live}");
    assert_eq!(read(dir.path(), FWD).unwrap().trim(), "1");

    let log = log(dir.path());
    let order = [
        "preflight firewall forwards=1",
        "nft -f <inet ferrite>",
        "ip_forward=1",
        "systemctl daemon-reload",
        "systemctl enable ferrite-firewall.service",
        "health-check firewall",
    ];
    let mut pos = 0;
    for step in order {
        pos += log[pos..].find(step).unwrap_or_else(|| panic!("缺少或顺序错误: {step}\n{log}"));
    }
    assert_eq!(status(&socket).await.0.unwrap().module, ChangeModule::Firewall);
}

/// 第一次启用就回滚：表要删掉、转发开关回到 0、三个文件都不能留下、开机服务关掉。
#[tokio::test]
async fn first_enable_times_out_and_leaves_no_trace() {
    let (dir, socket) = spawn_agent(Duration::from_millis(200)).await;
    put(dir.path(), FWD, "0\n");
    let before = fingerprint(dir.path());
    assert!(matches!(request(&socket, &apply_req(spec(vec![]))).await, AgentResponse::Applied { .. }));
    assert!(read(dir.path(), LIVE).is_some());
    tokio::time::sleep(Duration::from_millis(600)).await;

    assert_eq!(fingerprint(dir.path()), before, "超时回滚后应和应用前完全一致");
    assert!(log(dir.path()).contains("rollback: nft delete table inet ferrite"));
    let log = log(dir.path());
    let (disable, reload) = (
        log.find("rollback: systemctl disable ferrite-firewall.service"),
        log.find("rollback: systemctl daemon-reload"),
    );
    assert!(disable.is_some() && disable < reload, "必须趁 unit 文件还在先 disable，否则会留下悬空的开机链接：{log}");
    let last = status(&socket).await.1.unwrap();
    assert_eq!((last.kind, last.module, last.clean), (OutcomeKind::RolledBackTimeout, ChangeModule::Firewall, true));
}

/// 已经有一套确认过的规则，再改端口转发后手动回滚：内核里的表必须原样回来（不是“重新渲染”的近似）。
#[tokio::test]
async fn modify_then_manual_rollback_restores_the_exact_live_table() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    put(dir.path(), FWD, "0\n");
    let first = spec(vec![fwd(8080, [192, 168, 50, 10], 80)]);
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply_req(first)).await else { panic!() };
    assert_eq!(request(&socket, &AgentRequest::Confirm { change_id, module: None }).await, AgentResponse::Confirmed);
    // 模拟有人手工往内核表里加了一行：回滚要恢复“实际在跑的”，包括这一行
    let mut live = read(dir.path(), LIVE).unwrap();
    live.push_str("# 手工改动\n");
    put(dir.path(), LIVE, &live);
    let before = fingerprint(dir.path());

    let second = spec(vec![fwd(2222, [192, 168, 50, 20], 22), fwd(8443, [192, 168, 50, 10], 443)]);
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply_req(second)).await else { panic!() };
    assert!(read(dir.path(), LIVE).unwrap().contains("dport 2222"));
    assert_eq!(request(&socket, &AgentRequest::RollbackNow { change_id, module: None }).await, AgentResponse::RolledBack);

    assert_eq!(fingerprint(dir.path()), before, "回滚后文件、内核表、转发开关都应和变更前一致");
    assert!(
        log(dir.path()).contains("rollback: systemctl enable ferrite-firewall.service"),
        "原来启用的服务要保持启用"
    );
    let last = status(&socket).await.1.unwrap();
    assert_eq!((last.kind, last.clean), (OutcomeKind::RolledBackManual, true));
}

#[tokio::test]
async fn health_failure_rolls_everything_back() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    put(dir.path(), FWD, "0\n");
    let before = fingerprint(dir.path());
    std::fs::write(dir.path().join("fake-health-fail"), "").unwrap();
    let resp = request(&socket, &apply_req(spec(vec![]))).await;
    let AgentResponse::ApplyFailed { stage, rolled_back, .. } = resp else { panic!("{resp:?}") };
    assert_eq!((stage, rolled_back), (ApplyStage::Health, true));
    assert_eq!(fingerprint(dir.path()), before);
    assert!(status(&socket).await.0.is_none());
}

/// 恢复内核规则失败时不能假装成功：结局要标成“没有完全恢复”。
#[tokio::test]
async fn failed_restore_is_reported_as_unclean() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    put(dir.path(), FWD, "0\n");
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply_req(spec(vec![]))).await else { panic!() };
    assert_eq!(request(&socket, &AgentRequest::Confirm { change_id, module: None }).await, AgentResponse::Confirmed);

    let AgentResponse::Applied { change_id, .. } =
        request(&socket, &apply_req(spec(vec![fwd(8080, [192, 168, 50, 10], 80)]))).await
    else {
        panic!()
    };
    std::fs::write(dir.path().join("fake-nft-rollback-fail"), "").unwrap();
    request(&socket, &AgentRequest::RollbackNow { change_id, module: None }).await;
    let last = status(&socket).await.1.unwrap();
    assert_eq!(last.kind, OutcomeKind::RolledBackManual);
    assert!(!last.clean, "恢复失败必须如实报告");
}

/// 防注入：panel 送不进任何规则文本；越界的字段、额外的文件、危险的网卡名都会被拒，且什么都不写。
#[tokio::test]
async fn injection_attempts_are_rejected_and_nothing_is_written() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    // 1. 想顺带写一个文件
    let mut req = apply_req(spec(vec![]));
    if let AgentRequest::Apply { writes, .. } = &mut req {
        writes.push(FileWrite { file: ManagedFile::WanNetwork, content: "[Match]\nName=eth0\n".into() });
    }
    assert!(matches!(request(&socket, &req).await, AgentResponse::Error { .. }));

    // 2. 网卡名里夹带规则
    for bad in ["eth0\" accept", "eth0;flush ruleset", "lo", "br-lan", "pppoe-wan", "a b"] {
        let s = FirewallSpec { trusted_ifaces: vec![bad.into()], ..spec(vec![]) };
        let r = request(&socket, &apply_req(s)).await;
        assert!(matches!(r, AgentResponse::Error { .. }), "{bad}: {r:?}");
    }
    // 3. 端口 0、回环/组播目标、重复的外部端口
    for f in [
        vec![fwd(0, [192, 168, 50, 10], 80)],
        vec![fwd(80, [127, 0, 0, 1], 80)],
        vec![fwd(80, [224, 0, 0, 1], 80)],
        vec![fwd(80, [192, 168, 50, 10], 80), fwd(80, [192, 168, 50, 11], 81)],
    ] {
        let r = request(&socket, &apply_req(spec(f))).await;
        assert!(matches!(r, AgentResponse::Error { .. }), "{r:?}");
    }
    // 4. 原始 JSON 里多塞一个“rules”字段
    //    先确认合法请求的 JSON 形状，再塞字段——保证被拒是因为多余字段，而不是格式写错
    let mut v = serde_json::to_value(apply_req(spec(vec![]))).unwrap();
    assert!(v["reload"]["spec"].is_object(), "{v}");
    v["reload"]["spec"]["rules"] = "flush ruleset".into();
    let raw = v.to_string();
    let mut stream = UnixStream::connect(&socket).await.unwrap();
    stream.write_all(format!("{raw}\n").as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut resp = String::new();
    BufReader::new(stream).read_line(&mut resp).await.unwrap();
    assert!(resp.contains(r#""status":"error""#), "多余字段必须被拒: {resp}");

    for rel in FILES.iter().chain([&LIVE]) {
        assert!(!dir.path().join(rel).exists(), "被拒绝的请求不能落盘: {rel}");
    }
    assert!(!log(dir.path()).contains("nft"), "被拒绝时不应执行任何动作");
}

/// 防锁死：有入站连接的网卡不在信任区 → 预检拦下，什么都不改。
#[tokio::test]
async fn lockout_is_caught_by_preflight() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    std::fs::write(dir.path().join("fake-inbound-ifaces"), "enp0s1\nlo\nwlan0\n").unwrap();
    let resp = request(&socket, &apply_req(spec(vec![]))).await;
    let AgentResponse::ApplyFailed { stage, checks, .. } = resp else { panic!("{resp:?}") };
    assert_eq!(stage, ApplyStage::Preflight);
    let c = checks.iter().find(|c| c.is_fail()).unwrap();
    assert!(c.detail.contains("wlan0") && !c.detail.contains("enp0s1："), "{c:?}");
    assert!(!dir.path().join(RULES).exists() && !dir.path().join(LIVE).exists());

    // 把 wlan0 加进信任区就能过
    let s = FirewallSpec { trusted_ifaces: vec!["enp0s1".into(), "wlan0".into()], ..spec(vec![]) };
    assert!(matches!(request(&socket, &apply_req(s)).await, AgentResponse::Applied { .. }));
}

/// 已应用的 WAN 物理网卡不能进信任区，允许转发的通配也不能命中它
#[tokio::test]
async fn wan_interface_cannot_be_trusted_or_forwarded() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    put(dir.path(), "etc/systemd/network/10-ferrite-wan.network", "[Match]\nName=eth1\n\n[Network]\nDHCP=ipv4\n");
    for s in [
        FirewallSpec { trusted_ifaces: vec!["enp0s1".into(), "eth1".into()], ..spec(vec![]) },
        FirewallSpec { forward_ifaces: vec!["eth*".into()], ..spec(vec![]) },
    ] {
        let resp = request(&socket, &apply_req(s)).await;
        let AgentResponse::ApplyFailed { stage, checks, .. } = resp else { panic!("{resp:?}") };
        assert_eq!(stage, ApplyStage::Preflight);
        assert!(checks.iter().any(|c| c.is_fail() && c.detail.contains("eth1")), "{checks:?}");
        assert!(!dir.path().join(RULES).exists());
    }
    let ok = FirewallSpec { forward_ifaces: vec!["docker0".into()], ..spec(vec![]) };
    assert!(matches!(request(&socket, &apply_req(ok)).await, AgentResponse::Applied { .. }));
}

/// 防火墙和 WAN / LAN 共用“同一时间只有一个待确认变更”。
#[tokio::test]
async fn only_one_pending_change_across_firewall_and_wan() {
    let wan = AgentRequest::Apply {
        writes: vec![FileWrite { file: ManagedFile::WanNetwork, content: "[Match]\nName=eth0\n".into() }],
        reload: ReloadAction::Wan { iface: "eth0".into(), pppoe: false },
        request_id: 1,
    };
    let (_dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply_req(spec(vec![]))).await else { panic!() };
    let r = request(&socket, &wan).await;
    assert!(matches!(r, AgentResponse::Error { ref message } if message.contains("防火墙")), "{r:?}");
    request(&socket, &AgentRequest::RollbackNow { change_id, module: None }).await;

    let AgentResponse::Applied { .. } = request(&socket, &wan).await else { panic!() };
    let r = request(&socket, &apply_req(spec(vec![]))).await;
    assert!(matches!(r, AgentResponse::Error { ref message } if message.contains("WAN")), "{r:?}");
}

/// 应用到一半 agent 被杀：重启后读回防火墙备份并回滚。
#[tokio::test]
async fn crash_during_firewall_apply_is_rolled_back_on_restart() {
    let dir = TempDir::new().unwrap();
    put(dir.path(), FWD, "0\n");
    let before = fingerprint(dir.path());
    let mut cfg = test_config(dir.path());
    cfg.rollback_after = Duration::from_secs(60);
    cfg.socket_path = dir.path().join("old.sock");
    let old = spawn_with(cfg).await;
    std::fs::write(dir.path().join("fake-health-slow"), "3000").unwrap();
    let old2 = old.clone();
    tokio::spawn(async move { request(&old2, &apply_req(spec(vec![]))).await });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(read(dir.path(), LIVE).is_some(), "前提：规则已加载，正在健康检查");
    std::fs::remove_file(dir.path().join("fake-health-slow")).unwrap();

    let mut cfg = test_config(dir.path());
    cfg.rollback_after = Duration::from_secs(60);
    cfg.socket_path = dir.path().join("new.sock");
    let new = spawn_with(cfg).await;
    assert_eq!(fingerprint(dir.path()), before);
    let last = status(&new).await.1.unwrap();
    assert_eq!((last.kind, last.module), (OutcomeKind::RolledBackInterrupted, ChangeModule::Firewall));
}

#[tokio::test]
async fn read_current_firewall_returns_file_and_live_table() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    assert_eq!(
        request(&socket, &AgentRequest::ReadCurrentFirewall).await,
        AgentResponse::CurrentFirewall { rules: None, live: None }
    );
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply_req(spec(vec![]))).await else { panic!() };
    request(&socket, &AgentRequest::Confirm { change_id, module: None }).await;
    let AgentResponse::CurrentFirewall { rules, live } = request(&socket, &AgentRequest::ReadCurrentFirewall).await
    else {
        panic!()
    };
    assert_eq!(rules, read(dir.path(), RULES));
    assert_eq!(live, read(dir.path(), LIVE));
}
