//! DNS 的 agent 集成测试：真实的 socket 服务、真实的原子写文件和状态机，dnsmasq 的启停只记日志，
//! 不需要 root、不碰真实网络。重点：
//! - 回滚后 DNS 的两个文件回到应用前，LAN（DHCP）的文件一个字节都不变；
//! - panel 只能送结构化数据，任何夹带的文本都被拒、什么都不写；
//! - 和 LAN 的交叉检查（DNS 依赖 DHCP；设备用路由器 DNS 时不能关 DNS）；
//! - 上游同步：PPPoE / DHCP / 静态 / 备用 / 都没有，没变化时不重写文件。

use std::{os::unix::fs::MetadataExt, path::Path, time::Duration};

use ferrite_agent::{
    config::{AgentConfig, DNSMASQ_UNIT, test_config},
    server,
};
use ferrite_proto::{
    AgentRequest, AgentResponse, ApplyStage, ChangeModule, FileWrite, ManagedFile, OutcomeKind, ReloadAction,
    dns::{DnsSpec, DnsUpstream, HostRecord, render_off},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

const DNS: &str = "etc/ferrite/dnsmasq-dns.conf";
const FALLBACK: &str = "etc/ferrite/dns-fallback.conf";
const UPSTREAM: &str = "run/ferrite-dns-upstream.conf";
const LAN_CONF: &str = "etc/ferrite/dnsmasq-lan.conf";
const LAN_UNIT: &str = "etc/systemd/system/ferrite-dnsmasq.service";
const BRIDGE: &str = "etc/systemd/network/21-ferrite-lan-bridge.network";
const WAN_NET: &str = "etc/systemd/network/10-ferrite-wan.network";
const PEER: &str = "etc/ppp/peers/ferrite-wan";
const LAN_DHCP: &str = "interface=br-lan\nbind-interfaces\ndhcp-authoritative\n\
     dhcp-range=192.168.50.100,192.168.50.199,255.255.255.0,720m\ndhcp-option=option:router,192.168.50.1\n";

async fn spawn_with(cfg: AgentConfig) -> std::path::PathBuf {
    let socket = cfg.socket_path.clone();
    let listener = server::listen(&cfg).await.unwrap();
    tokio::spawn(server::run(listener, cfg));
    assert_eq!(request(&socket, &AgentRequest::Ping).await, AgentResponse::Pong);
    socket
}

/// 起一个 agent，并预先放好“LAN 已启用 DHCP（新格式）、DNS 关闭”的现场。
async fn spawn_agent(rollback: Duration) -> (TempDir, std::path::PathBuf) {
    let dir = TempDir::new().unwrap();
    lan_ready(dir.path(), "");
    let mut cfg = test_config(dir.path());
    cfg.rollback_after = rollback;
    let socket = spawn_with(cfg).await;
    (dir, socket)
}

fn lan_ready(dir: &Path, extra: &str) {
    put(dir, LAN_CONF, &format!("{LAN_DHCP}{extra}"));
    put(dir, LAN_UNIT, DNSMASQ_UNIT);
    put(dir, DNS, &render_off());
    put(dir, BRIDGE, "[Match]\nName=br-lan\n\n[Network]\nAddress=192.168.50.1/24\n");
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

fn spec(upstream: DnsUpstream) -> DnsSpec {
    DnsSpec {
        enabled: true,
        domain: "lan".into(),
        router_name: "ferrite".into(),
        upstream,
        records: vec![HostRecord { name: "nas.lan".into(), ip: "192.168.50.20".parse().unwrap() }],
        router_v6: None,
        panel_host: None,
    }
}

fn wan_mode(fallback: &[&str]) -> DnsSpec {
    spec(DnsUpstream::Wan { fallback: fallback.iter().map(|s| s.parse().unwrap()).collect() })
}

fn manual(servers: &[&str]) -> DnsSpec {
    spec(DnsUpstream::Manual { servers: servers.iter().map(|s| s.parse().unwrap()).collect() })
}

fn apply_req(spec: DnsSpec) -> AgentRequest {
    AgentRequest::Apply { writes: vec![], reload: ReloadAction::Dns { spec }, request_id: 11 }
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

/// DNS 的两个文件 + LAN 的两个文件（上游列表是运行时状态，不在指纹里）
fn fingerprint(dir: &Path) -> Vec<Option<String>> {
    [DNS, FALLBACK, LAN_CONF, LAN_UNIT].iter().map(|r| read(dir, r)).collect()
}

async fn status(socket: &Path) -> (Option<ferrite_proto::PendingInfo>, Option<ferrite_proto::LastOutcome>) {
    match request(socket, &AgentRequest::Status).await {
        AgentResponse::Status { pending, last, .. } => (pending, last),
        other => panic!("{other:?}"),
    }
}

async fn current(socket: &Path) -> (Option<String>, String, Vec<String>) {
    match request(socket, &AgentRequest::ReadCurrentDns).await {
        AgentResponse::CurrentDns { conf, upstream, .. } => (conf, upstream.source, upstream.servers),
        other => panic!("{other:?}"),
    }
}

fn preflight_fail(resp: &AgentResponse) -> String {
    let AgentResponse::ApplyFailed { stage: ApplyStage::Preflight, checks, rolled_back: false, .. } = resp else {
        panic!("应在预检被拦下：{resp:?}")
    };
    checks.iter().filter(|c| c.is_fail()).map(|c| c.detail.clone()).collect::<Vec<_>>().join("\n")
}

#[tokio::test]
async fn dns_apply_writes_its_files_restarts_dnsmasq_and_leaves_dhcp_alone() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let lan_before = (read(dir.path(), LAN_CONF), read(dir.path(), LAN_UNIT));
    let resp = request(&socket, &apply_req(wan_mode(&["223.5.5.5"]))).await;
    assert!(matches!(resp, AgentResponse::Applied { .. }), "{resp:?}");

    let conf = read(dir.path(), DNS).unwrap();
    for line in
        ["port=53\n", "local=/lan/\n", "interface-name=ferrite.lan,br-lan/4\n", "host-record=nas.lan,192.168.50.20\n"]
    {
        assert!(conf.contains(line), "缺少 {line:?}\n{conf}");
    }
    assert!(conf.contains("resolv-file=/run/ferrite-dns-upstream.conf\n"));
    assert_eq!(read(dir.path(), FALLBACK).as_deref(), Some("nameserver 223.5.5.5\n"));
    // 没有 WAN：生效前已经同步过一次，用的是备用
    assert!(read(dir.path(), UPSTREAM).unwrap().ends_with("nameserver 223.5.5.5\n"));
    assert_eq!((read(dir.path(), LAN_CONF), read(dir.path(), LAN_UNIT)), lan_before, "DNS 不能动 LAN 的文件");

    let log = log(dir.path());
    let mut pos = 0;
    for step in
        ["preflight dns enabled=true records=1", "systemctl restart ferrite-dnsmasq.service", "health-check dns"]
    {
        pos += log[pos..].find(step).unwrap_or_else(|| panic!("缺少或顺序错误: {step}\n{log}"));
    }
    assert!(
        !log.contains("systemctl enable") && !log.contains("systemctl disable"),
        "unit 归 LAN 管，DNS 不 enable / disable：{log}"
    );
    assert_eq!(status(&socket).await.0.unwrap().module, ChangeModule::Dns);
}

/// 第一次启用就超时：DNS 文件回到“关闭”，备用文件删掉，LAN 文件不变，dnsmasq 按旧配置重启。
#[tokio::test]
async fn first_enable_times_out_and_restores_the_off_state() {
    let (dir, socket) = spawn_agent(Duration::from_millis(200)).await;
    let before = fingerprint(dir.path());
    assert!(matches!(request(&socket, &apply_req(wan_mode(&["223.5.5.5"]))).await, AgentResponse::Applied { .. }));
    tokio::time::sleep(Duration::from_millis(600)).await;

    assert_eq!(fingerprint(dir.path()), before, "超时回滚后应和应用前完全一致");
    assert!(log(dir.path()).contains("rollback: systemctl restart ferrite-dnsmasq.service"));
    let last = status(&socket).await.1.unwrap();
    assert_eq!((last.kind, last.module, last.clean), (OutcomeKind::RolledBackTimeout, ChangeModule::Dns, true));
    assert_eq!(current(&socket).await.1, "off", "回滚后同步任务看到 DNS 关闭");
}

#[tokio::test]
async fn modify_then_manual_rollback_restores_previous_dns_files() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply_req(wan_mode(&["223.5.5.5"]))).await else {
        panic!()
    };
    assert_eq!(request(&socket, &AgentRequest::Confirm { change_id, module: None }).await, AgentResponse::Confirmed);
    let before = fingerprint(dir.path());

    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply_req(manual(&["1.1.1.1"]))).await else {
        panic!()
    };
    assert!(read(dir.path(), DNS).unwrap().contains("server=1.1.1.1\n"));
    assert!(read(dir.path(), FALLBACK).is_none(), "手动模式不需要备用文件");
    assert_eq!(request(&socket, &AgentRequest::RollbackNow { change_id, module: None }).await, AgentResponse::RolledBack);

    assert_eq!(fingerprint(dir.path()), before);
    let last = status(&socket).await.1.unwrap();
    assert_eq!((last.kind, last.clean), (OutcomeKind::RolledBackManual, true));
}

#[tokio::test]
async fn health_failure_rolls_back() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let before = fingerprint(dir.path());
    std::fs::write(dir.path().join("fake-health-fail"), "").unwrap();
    let resp = request(&socket, &apply_req(manual(&["1.1.1.1"]))).await;
    let AgentResponse::ApplyFailed { stage, rolled_back, .. } = resp else { panic!("{resp:?}") };
    assert_eq!((stage, rolled_back), (ApplyStage::Health, true));
    assert_eq!(fingerprint(dir.path()), before);
    assert!(status(&socket).await.0.is_none());
}

/// dnsmasq 原来没在运行（比如被手工停了）：回滚后也不该被拉起来。
#[tokio::test]
async fn rollback_keeps_a_stopped_dnsmasq_stopped() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    std::fs::write(dir.path().join("fake-state-ferrite-dnsmasq.service"), "inactive").unwrap();
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply_req(manual(&["1.1.1.1"]))).await else {
        panic!()
    };
    request(&socket, &AgentRequest::RollbackNow { change_id, module: None }).await;
    let log = log(dir.path());
    assert!(log.contains("rollback: systemctl stop ferrite-dnsmasq.service"), "{log}");
}

/// 防注入：panel 送不进任何配置文本；夹带的文件、多余字段、带换行的域名都被拒，且什么都不写、什么都不执行。
#[tokio::test]
async fn injection_attempts_are_rejected_and_nothing_is_written() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let before = fingerprint(dir.path());
    // 1. 想顺带写一个文件
    let mut req = apply_req(manual(&["1.1.1.1"]));
    if let AgentRequest::Apply { writes, .. } = &mut req {
        writes.push(FileWrite { file: ManagedFile::LanDnsmasq, content: format!("{LAN_DHCP}dhcp-script=/tmp/x\n") });
    }
    assert!(matches!(request(&socket, &req).await, AgentResponse::Error { .. }));

    // 2. 域名、记录名里夹带指令
    let mut evil = Vec::new();
    evil.push(DnsSpec { domain: "lan\nconf-file=/tmp/x".into(), ..manual(&["1.1.1.1"]) });
    evil.push(DnsSpec { router_name: "ferrite,eth0/4\naddn-hosts=/etc/shadow".into(), ..manual(&["1.1.1.1"]) });
    let mut s = manual(&["1.1.1.1"]);
    s.records[0].name = "nas.lan\nserver=/corp/10.0.0.1".into();
    evil.push(s);
    evil.push(manual(&["127.0.0.1"]));
    evil.push(manual(&[]));
    for s in evil {
        let r = request(&socket, &apply_req(s.clone())).await;
        assert!(matches!(r, AgentResponse::Error { .. }), "{s:?}: {r:?}");
    }

    // 3. 原始 JSON 里多塞字段 / 把 IP 换成带端口或路径的字符串
    let v = serde_json::to_value(apply_req(manual(&["1.1.1.1"]))).unwrap();
    assert!(v["reload"]["spec"]["upstream"]["servers"].is_array(), "{v}");
    let mut extra = v.clone();
    extra["reload"]["spec"]["raw"] = "conf-file=/tmp/x".into();
    let mut port = v.clone();
    port["reload"]["spec"]["upstream"]["servers"][0] = "1.1.1.1#5353".into();
    let mut path = v.clone();
    path["reload"]["spec"]["upstream"]["servers"][0] = "/corp/10.0.0.1".into();
    for raw in [extra, port, path] {
        let mut stream = UnixStream::connect(&socket).await.unwrap();
        stream.write_all(format!("{raw}\n").as_bytes()).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut resp = String::new();
        BufReader::new(stream).read_line(&mut resp).await.unwrap();
        assert!(resp.contains(r#""status":"error""#), "必须被拒: {resp}");
    }

    assert_eq!(fingerprint(dir.path()), before, "被拒绝的请求不能落盘");
    assert!(log(dir.path()).is_empty(), "被拒绝时不应执行任何动作：{}", log(dir.path()));
}

/// 和 LAN 的交叉检查，都在预检阶段拦下，什么都不改。
#[tokio::test]
async fn cross_checks_with_lan_are_enforced_in_preflight() {
    // 1. LAN 没开 DHCP
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    std::fs::remove_file(dir.path().join(LAN_CONF)).unwrap();
    let msg = preflight_fail(&request(&socket, &apply_req(manual(&["1.1.1.1"]))).await);
    assert!(msg.contains("先在 LAN 页面启用 DHCP"), "{msg}");

    // 2. LAN 配置还是旧格式（带 port=0），或 unit 还是只加载一个文件的旧版本
    lan_ready(dir.path(), "port=0\n");
    let msg = preflight_fail(&request(&socket, &apply_req(manual(&["1.1.1.1"]))).await);
    assert!(msg.contains("旧格式"), "{msg}");
    lan_ready(dir.path(), "");
    put(dir.path(), LAN_UNIT, "[Service]\nExecStart=/usr/sbin/dnsmasq --conf-file=/etc/ferrite/dnsmasq-lan.conf\n");
    let msg = preflight_fail(&request(&socket, &apply_req(manual(&["1.1.1.1"]))).await);
    assert!(msg.contains("旧格式"), "{msg}");

    // 3. 手动上游填了路由器自己
    lan_ready(dir.path(), "");
    let msg = preflight_fail(&request(&socket, &apply_req(manual(&["192.168.50.1"]))).await);
    assert!(msg.contains("死循环"), "{msg}");

    // 4. 设备正在用路由器 DNS 时不能关 DNS
    lan_ready(dir.path(), "dhcp-option=option:dns-server,0.0.0.0\n");
    let off = DnsSpec { enabled: false, ..manual(&["1.1.1.1"]) };
    let msg = preflight_fail(&request(&socket, &apply_req(off.clone())).await);
    assert!(msg.contains("路由器自己"), "{msg}");
    assert_eq!(read(dir.path(), DNS).as_deref(), Some(render_off().as_str()));
    assert!(!log(dir.path()).contains("systemctl"), "预检失败不能执行任何动作");

    // 都满足时能过
    lan_ready(dir.path(), "");
    assert!(matches!(request(&socket, &apply_req(off)).await, AgentResponse::Applied { .. }));
}

/// LAN 一侧的交叉检查：DNS 在用时不能关 DHCP；选“路由器自己”时 DNS 必须已生效。
#[tokio::test]
async fn lan_side_cross_checks() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let lan = |dhcp: Option<&str>| {
        let mut writes = vec![
            FileWrite { file: ManagedFile::LanNetdev, content: "[NetDev]\nName=br-lan\nKind=bridge\n".into() },
            FileWrite { file: ManagedFile::LanBridgeNetwork, content: read(dir.path(), BRIDGE).unwrap() },
            FileWrite {
                file: ManagedFile::LanPortsNetwork,
                content: "[Match]\nName=lan0\n\n[Network]\nBridge=br-lan\nLinkLocalAddressing=no\n".into(),
            },
        ];
        if let Some(d) = dhcp {
            writes.push(FileWrite { file: ManagedFile::LanDnsmasq, content: d.into() });
        }
        AgentRequest::Apply {
            writes,
            reload: ReloadAction::Lan { members: vec!["lan0".into()], dhcp: dhcp.is_some(), final_bridge: None },
            request_id: 3,
        }
    };
    let router = format!("{LAN_DHCP}dhcp-option=option:dns-server,0.0.0.0\n");
    let msg = preflight_fail(&request(&socket, &lan(Some(&router))).await);
    assert!(msg.contains("DNS 还没有启用"), "{msg}");

    // 启用 DNS 并确认
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply_req(manual(&["1.1.1.1"]))).await else {
        panic!()
    };
    request(&socket, &AgentRequest::Confirm { change_id, module: None }).await;
    let msg = preflight_fail(&request(&socket, &lan(None)).await);
    assert!(msg.contains("先到 DNS 页面关闭 DNS"), "{msg}");

    // DNS 在用时，LAN 再应用要原样保留 DNS 文件
    let dns_now = read(dir.path(), DNS);
    let AgentResponse::Applied { .. } = request(&socket, &lan(Some(&router))).await else { panic!() };
    assert_eq!(read(dir.path(), DNS), dns_now);
}

#[tokio::test]
async fn only_one_pending_change_across_dns_and_firewall() {
    let (_dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply_req(manual(&["1.1.1.1"]))).await else {
        panic!()
    };
    let fw = AgentRequest::Apply {
        writes: vec![],
        reload: ReloadAction::Firewall {
            spec: ferrite_proto::firewall::FirewallSpec {
                trusted_ifaces: vec![],
                allow_wan_ping: false,
                forwards: vec![],
                ipv6: false,
                v6_devices: vec![],
                ..Default::default()
            },
        },
        request_id: 2,
    };
    let r = request(&socket, &fw).await;
    assert!(matches!(r, AgentResponse::Error { ref message } if message.contains("DNS")), "{r:?}");
    request(&socket, &AgentRequest::RollbackNow { change_id, module: None }).await;
    let AgentResponse::Applied { .. } = request(&socket, &fw).await else { panic!() };
    let r = request(&socket, &apply_req(manual(&["1.1.1.1"]))).await;
    assert!(matches!(r, AgentResponse::Error { ref message } if message.contains("防火墙")), "{r:?}");
}

/// 应用到一半 agent 被杀：重启后读回 DNS 备份并回滚。
#[tokio::test]
async fn crash_during_dns_apply_is_rolled_back_on_restart() {
    let dir = TempDir::new().unwrap();
    lan_ready(dir.path(), "");
    let before = fingerprint(dir.path());
    let mut cfg = test_config(dir.path());
    cfg.rollback_after = Duration::from_secs(60);
    cfg.socket_path = dir.path().join("old.sock");
    let old = spawn_with(cfg).await;
    std::fs::write(dir.path().join("fake-health-slow"), "3000").unwrap();
    let old2 = old.clone();
    tokio::spawn(async move { request(&old2, &apply_req(manual(&["1.1.1.1"]))).await });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(read(dir.path(), DNS).unwrap().contains("port=53"), "前提：已写入，正在健康检查");
    std::fs::remove_file(dir.path().join("fake-health-slow")).unwrap();

    let mut cfg = test_config(dir.path());
    cfg.rollback_after = Duration::from_secs(60);
    cfg.socket_path = dir.path().join("new.sock");
    let new = spawn_with(cfg).await;
    assert_eq!(fingerprint(dir.path()), before);
    let last = status(&new).await.1.unwrap();
    assert_eq!((last.kind, last.module), (OutcomeKind::RolledBackInterrupted, ChangeModule::Dns));
}

/// 上游同步：各种 WAN 形态下算出的列表；没有变化时不重写文件（dnsmasq 不会无谓地重读）。
#[tokio::test]
async fn upstream_follows_wan_and_falls_back() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let d = dir.path();
    assert_eq!(current(&socket).await.1, "off");

    // 手动模式：不需要同步，报告配置里的上游
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply_req(manual(&["1.1.1.1"]))).await else {
        panic!()
    };
    request(&socket, &AgentRequest::Confirm { change_id, module: None }).await;
    let (conf, source, servers) = current(&socket).await;
    assert!(conf.unwrap().contains("no-resolv"));
    assert_eq!((source.as_str(), servers), ("manual", vec!["1.1.1.1".to_string()]));

    // 跟随 WAN，WAN 还没配：用备用
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply_req(wan_mode(&["223.5.5.5"]))).await else {
        panic!()
    };
    request(&socket, &AgentRequest::Confirm { change_id, module: None }).await;
    assert_eq!(current(&socket).await.1, "fallback");

    // 静态 WAN：DNS= 行，回环地址被过滤
    put(d, WAN_NET, "[Match]\nName=eth9\n\n[Network]\nAddress=203.0.113.2/24\nDNS=9.9.9.9\nDNS=127.0.0.1\n");
    let (_, source, servers) = current(&socket).await;
    assert_eq!((source.as_str(), servers), ("static", vec!["9.9.9.9".to_string()]));

    // DHCP WAN：读 networkd 的运行时状态；路由器自己的 LAN 地址被过滤
    put(d, WAN_NET, "[Match]\nName=eth9\n\n[Network]\nDHCP=ipv4\n");
    put(d, "sys/class/net/eth9/ifindex", "7\n");
    put(d, "run/systemd/netif/links/7", "ADMIN_STATE=configured\nDNS=198.51.100.54 192.168.50.1\n");
    let (_, source, servers) = current(&socket).await;
    assert_eq!((source.as_str(), servers), ("dhcp", vec!["198.51.100.54".to_string()]));
    assert!(read(d, UPSTREAM).unwrap().ends_with("nameserver 198.51.100.54\n"));

    // 没变化时不重写（看 inode：原子写入一定换 inode）
    let ino = std::fs::metadata(d.join(UPSTREAM)).unwrap().ino();
    tokio::time::sleep(Duration::from_millis(200)).await;
    current(&socket).await;
    assert_eq!(std::fs::metadata(d.join(UPSTREAM)).unwrap().ino(), ino, "内容没变不应重写");

    // PPPoE：没拨上号时不用残留的 /etc/ppp/resolv.conf，退回备用
    put(d, PEER, "plugin pppoe.so\n");
    put(d, "etc/ppp/resolv.conf", "nameserver 198.51.100.53\n");
    assert_eq!(current(&socket).await.1, "fallback");
    put(d, "sys/class/net/pppoe-wan/ifindex", "9\n");
    let (_, source, servers) = current(&socket).await;
    assert_eq!((source.as_str(), servers), ("pppoe", vec!["198.51.100.53".to_string()]));

    // 后台同步任务会自己跟上（不靠 ReadCurrentDns 触发）
    put(d, "etc/ppp/resolv.conf", "nameserver 198.51.100.99\n");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(read(d, UPSTREAM).unwrap().ends_with("nameserver 198.51.100.99\n"));

    // 断线、也没有备用：写空列表（只有注释），本地域名照样能解析
    std::fs::remove_dir_all(d.join("sys/class/net/pppoe-wan")).unwrap();
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply_req(wan_mode(&[]))).await else { panic!() };
    request(&socket, &AgentRequest::Confirm { change_id, module: None }).await;
    assert!(read(d, FALLBACK).is_none());
    let (_, source, servers) = current(&socket).await;
    assert_eq!((source.as_str(), servers.len()), ("none", 0));
    assert!(!read(d, UPSTREAM).unwrap().contains("nameserver"));
}
