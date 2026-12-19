//! IPv6 的 agent 集成测试：真实的 socket 服务、真实的原子写文件和状态机，radvd / networkd / nft 只记日志，
//! 不需要 root、不碰真实网络。重点：
//! - 应用后 WAN / LAN 的 IPv6 文件、radvd 配置、防火墙规则一起落盘，回滚后一起回到应用前；
//! - 同一个局域网里只能有一个 RA 来源（dnsmasq enable-ra、系统 radvd、networkd IPv6SendRA 都要拦下）；
//! - panel 只能送结构化数据，夹带文件、前后不一致的防火墙开关、非法 ULA 都被拒；
//! - 前缀监视：br-lan 前缀变了，新前缀通告、旧前缀以首选寿命 0 通告。

use std::{net::Ipv6Addr, path::Path, time::Duration};

use ferrite_agent::{
    config::{AgentConfig, test_config},
    ipv6_watch, server,
};
use ferrite_proto::{
    AgentRequest, AgentResponse, ApplyStage, ChangeModule, FileWrite, ManagedFile, OutcomeKind, ReloadAction,
    firewall::FirewallSpec,
    ipv6::{DevicePort, DeviceRule, Ipv6Spec, V6Proto},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

const WAN_NET: &str = "etc/systemd/network/10-ferrite-wan.network";
const BRIDGE: &str = "etc/systemd/network/21-ferrite-lan-bridge.network";
const WAN_DROPIN: &str = "etc/systemd/network/10-ferrite-wan.network.d/20-ferrite-ipv6.conf";
const LAN_DROPIN: &str = "etc/systemd/network/21-ferrite-lan-bridge.network.d/20-ferrite-ipv6.conf";
const RADVD: &str = "etc/ferrite/radvd.conf";
const RADVD_UNIT: &str = "etc/systemd/system/ferrite-radvd.service";
const RULES: &str = "etc/ferrite/firewall.nft";
const IP6_FORWARD: &str = "proc/sys/net/ipv6/conf/all/forwarding";
const ULA: &str = "fd12:3456:789a:1::";

async fn spawn_agent(rollback: Duration) -> (TempDir, AgentConfig, std::path::PathBuf) {
    let dir = TempDir::new().unwrap();
    // 先放好“WAN（DHCP）和 LAN 都已应用”的现场
    put(dir.path(), WAN_NET, "[Match]\nName=eth0\n\n[Network]\nDHCP=yes\n");
    put(dir.path(), BRIDGE, "[Match]\nName=br-lan\n\n[Network]\nAddress=192.168.50.1/24\n");
    // 真实系统的 /proc 里这个开关一直存在，默认关
    put(dir.path(), IP6_FORWARD, "0\n");
    let mut cfg = test_config(dir.path());
    cfg.rollback_after = rollback;
    let socket = cfg.socket_path.clone();
    let listener = server::listen(&cfg).await.unwrap();
    tokio::spawn(server::run(listener, cfg.clone()));
    assert_eq!(request(&socket, &AgentRequest::Ping).await, AgentResponse::Pong);
    (dir, cfg, socket)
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

fn ula() -> Ipv6Addr {
    ULA.parse().unwrap()
}

fn v6_spec() -> Ipv6Spec {
    Ipv6Spec { wan_iface: "eth0".into(), pppoe: false, mtu: 1500, ula_prefix: ula(), subnet_id: 0, pd_hint: None }
}

fn fw(ipv6: bool, devices: Vec<DeviceRule>) -> FirewallSpec {
    FirewallSpec {
        trusted_ifaces: vec!["enp0s1".into()],
        allow_wan_ping: false,
        forwards: vec![],
        ipv6,
        v6_devices: devices,
        ..Default::default()
    }
}

fn device() -> DeviceRule {
    DeviceRule {
        iid: "::1234:56ff:fe78:9abc".parse().unwrap(),
        ports: vec![DevicePort { proto: V6Proto::Tcp, port: 443 }],
    }
}

fn enable_req(spec: Ipv6Spec, firewall: FirewallSpec) -> AgentRequest {
    AgentRequest::Apply { writes: vec![], reload: ReloadAction::Ipv6 { spec: Some(spec), firewall }, request_id: 21 }
}

fn disable_req() -> AgentRequest {
    AgentRequest::Apply { writes: vec![], reload: ReloadAction::Ipv6 { spec: None, firewall: fw(false, vec![]) }, request_id: 22 }
}

/// 受 IPv6 管理的全部文件
fn fingerprint(dir: &Path) -> Vec<Option<String>> {
    [WAN_NET, BRIDGE, WAN_DROPIN, LAN_DROPIN, RADVD, RADVD_UNIT, RULES, IP6_FORWARD].iter().map(|r| read(dir, r)).collect()
}

async fn status(socket: &Path) -> (Option<ferrite_proto::PendingInfo>, Option<ferrite_proto::LastOutcome>) {
    match request(socket, &AgentRequest::Status).await {
        AgentResponse::Status { pending, last, .. } => (pending, last),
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
async fn enable_writes_everything_and_confirm_keeps_it() {
    let (dir, _cfg, socket) = spawn_agent(Duration::from_secs(30)).await;
    let resp = request(&socket, &enable_req(v6_spec(), fw(true, vec![device()]))).await;
    let AgentResponse::Applied { change_id, .. } = resp else { panic!("{resp:?}") };

    let radvd = read(dir.path(), RADVD).expect("radvd 配置应已写入");
    assert!(radvd.contains(&format!("prefix {ULA}/64")), "{radvd}");
    assert!(read(dir.path(), LAN_DROPIN).unwrap().contains("DHCPPrefixDelegation=yes"));
    assert!(read(dir.path(), WAN_DROPIN).is_some(), "非 PPPoE 的 WAN 用 drop-in");
    assert!(read(dir.path(), RADVD_UNIT).is_some());
    let rules = read(dir.path(), RULES).unwrap();
    assert!(rules.contains("meta nfproto ipv4"), "NAT 只能对 IPv4：{rules}");
    assert!(rules.contains("::ffff:ffff:ffff:ffff == ::1234:56ff:fe78:9abc"), "按设备放行用 IID 匹配：{rules}");
    assert_eq!(read(dir.path(), IP6_FORWARD).as_deref().map(str::trim), Some("1"));

    let log = log(dir.path());
    for step in ["systemctl enable ferrite-radvd.service", "systemctl restart ferrite-radvd.service"] {
        assert!(log.contains(step), "缺少 {step}\n{log}");
    }
    assert_eq!(status(&socket).await.0.unwrap().module, ChangeModule::Ipv6);
    assert_eq!(request(&socket, &AgentRequest::Confirm { change_id, module: None }).await, AgentResponse::Confirmed);
    assert!(read(dir.path(), RADVD).is_some(), "确认后文件保留");
}

/// 超时不确认：所有文件、防火墙规则、IPv6 转发开关都回到应用前
#[tokio::test]
async fn timeout_rolls_everything_back_together() {
    let (dir, _cfg, socket) = spawn_agent(Duration::from_millis(200)).await;
    let before = fingerprint(dir.path());
    assert!(matches!(request(&socket, &enable_req(v6_spec(), fw(true, vec![]))).await, AgentResponse::Applied { .. }));
    tokio::time::sleep(Duration::from_millis(700)).await;

    assert_eq!(fingerprint(dir.path()), before, "超时回滚后应和应用前完全一致");
    let last = status(&socket).await.1.unwrap();
    assert_eq!((last.kind, last.module, last.clean), (OutcomeKind::RolledBackTimeout, ChangeModule::Ipv6, true));
}

#[tokio::test]
async fn manual_rollback_restores_previous_state() {
    let (dir, _cfg, socket) = spawn_agent(Duration::from_secs(30)).await;
    let before = fingerprint(dir.path());
    let AgentResponse::Applied { change_id, .. } = request(&socket, &enable_req(v6_spec(), fw(true, vec![]))).await
    else {
        panic!()
    };
    assert_eq!(request(&socket, &AgentRequest::RollbackNow { change_id, module: None }).await, AgentResponse::RolledBack);
    assert_eq!(fingerprint(dir.path()), before);
    let last = status(&socket).await.1.unwrap();
    assert_eq!((last.kind, last.clean), (OutcomeKind::RolledBackManual, true));
}

#[tokio::test]
async fn health_failure_rolls_back() {
    let (dir, _cfg, socket) = spawn_agent(Duration::from_secs(30)).await;
    let before = fingerprint(dir.path());
    std::fs::write(dir.path().join("fake-health-fail"), "").unwrap();
    let resp = request(&socket, &enable_req(v6_spec(), fw(true, vec![]))).await;
    let AgentResponse::ApplyFailed { stage, rolled_back, .. } = resp else { panic!("{resp:?}") };
    assert_eq!((stage, rolled_back), (ApplyStage::Health, true));
    assert_eq!(fingerprint(dir.path()), before);
}

/// 别的 RA 来源：dnsmasq 的 enable-ra、系统 radvd 配置、networkd 的 IPv6SendRA=yes 都要被预检拦下，什么都不写
#[tokio::test]
async fn other_ra_sources_block_the_apply() {
    let cases: [(&str, &str, &str); 3] = [
        ("etc/dnsmasq.d/ra.conf", "enable-ra\n", "enable-ra"),
        ("etc/radvd.conf", "interface br-lan {};\n", "radvd"),
        ("etc/systemd/network/30-other.network", "[Network]\nIPv6SendRA=yes\n", "IPv6SendRA"),
    ];
    for (rel, text, needle) in cases {
        let (dir, _cfg, socket) = spawn_agent(Duration::from_secs(30)).await;
        put(dir.path(), rel, text);
        let before = fingerprint(dir.path());
        let resp = request(&socket, &enable_req(v6_spec(), fw(true, vec![]))).await;
        let detail = preflight_fail(&resp);
        assert!(detail.contains(needle), "{rel}: {detail}");
        assert_eq!(fingerprint(dir.path()), before, "{rel}: 被拦下就不能写任何东西");
        assert!(status(&socket).await.0.is_none());
    }
}

#[tokio::test]
async fn missing_wan_or_lan_is_refused() {
    let (dir, _cfg, socket) = spawn_agent(Duration::from_secs(30)).await;
    std::fs::remove_file(dir.path().join(WAN_NET)).unwrap();
    let detail = preflight_fail(&request(&socket, &enable_req(v6_spec(), fw(true, vec![]))).await);
    assert!(detail.contains("WAN"), "{detail}");
    assert!(read(dir.path(), RADVD).is_none());
}

#[tokio::test]
async fn disable_removes_files_and_rollback_brings_them_back() {
    let (dir, _cfg, socket) = spawn_agent(Duration::from_secs(30)).await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &enable_req(v6_spec(), fw(true, vec![]))).await
    else {
        panic!()
    };
    request(&socket, &AgentRequest::Confirm { change_id, module: None }).await;
    let enabled = fingerprint(dir.path());

    let AgentResponse::Applied { change_id, .. } = request(&socket, &disable_req()).await else { panic!() };
    for rel in [RADVD, LAN_DROPIN, WAN_DROPIN] {
        assert!(read(dir.path(), rel).is_none(), "{rel} 关闭后应删除");
    }
    assert!(read(dir.path(), RADVD_UNIT).is_some(), "unit 文件关闭后保留（已停用），回滚前要靠它 disable");
    assert_eq!(read(dir.path(), IP6_FORWARD).as_deref().map(str::trim), Some("0"));
    assert!(log(dir.path()).contains("systemctl disable --now ferrite-radvd.service"));

    assert_eq!(request(&socket, &AgentRequest::RollbackNow { change_id, module: None }).await, AgentResponse::RolledBack);
    assert_eq!(fingerprint(dir.path()), enabled, "回滚后回到已启用的状态");
}

/// 回归：关闭 IPv6 时 networkd 偶尔没收走 br-lan 上前缀派生的地址（会一直留到寿命到期），agent 要主动删掉，
/// 只删路由器自己的 `::1`（公网前缀和 ULA），别的地址不碰；健康检查确认没有残留。
#[tokio::test]
async fn disable_removes_leftover_router_addresses_on_lan() {
    let (dir, _cfg, socket) = spawn_agent(Duration::from_secs(30)).await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &enable_req(v6_spec(), fw(true, vec![]))).await
    else {
        panic!()
    };
    request(&socket, &AgentRequest::Confirm { change_id, module: None }).await;
    put(dir.path(), "fake-lan-prefixes", "2001:db8:10:10::1/64\nfd12:3456:789a:1::1/64\n2001:db8:10:10::abcd/64\n");

    let AgentResponse::Applied { checks, .. } = request(&socket, &disable_req()).await else { panic!() };
    let l = log(dir.path());
    assert!(l.contains("ip -6 addr del 2001:db8:10:10::1/64 dev br-lan"), "{l}");
    assert!(l.contains("ip -6 addr del fd12:3456:789a:1::1/64 dev br-lan"), "{l}");
    assert!(!l.contains("2001:db8:10:10::abcd"), "不是路由器自己的地址，不碰");
    assert_eq!(read(dir.path(), "fake-lan-prefixes").as_deref(), Some("2001:db8:10:10::abcd/64\n"));
    let c = checks.iter().find(|c| c.name == "br-lan 上没有残留的 IPv6 地址").expect("应有残留地址检查");
    assert_eq!(c.outcome, ferrite_proto::CheckOutcome::Pass, "{c:?}");
}

/// 防注入：不接受任何配置文本；防火墙开关必须和 IPv6 开关一致；ULA 必须合法
#[tokio::test]
async fn injection_and_inconsistent_requests_are_rejected() {
    let (dir, _cfg, socket) = spawn_agent(Duration::from_secs(30)).await;
    let before = fingerprint(dir.path());
    let with_file = AgentRequest::Apply {
        writes: vec![FileWrite { file: ManagedFile::WanNetwork, content: "[Match]\nName=eth0\n".into() }],
        reload: ReloadAction::Ipv6 { spec: Some(v6_spec()), firewall: fw(true, vec![]) },
        request_id: 1,
    };
    let bad_ula = Ipv6Spec { ula_prefix: "2001:db8::".parse().unwrap(), ..v6_spec() };
    let bad_iface = Ipv6Spec { wan_iface: "eth0\nIPv6SendRA=yes".into(), ..v6_spec() };
    let bad_mtu = Ipv6Spec { mtu: 100, ..v6_spec() };
    let reqs = [
        with_file,
        enable_req(v6_spec(), fw(false, vec![])), // 启用 IPv6 但防火墙没开 IPv6
        enable_req(bad_ula, fw(true, vec![])),
        enable_req(bad_iface, fw(true, vec![])),
        enable_req(bad_mtu, fw(true, vec![])),
        AgentRequest::Apply {
            writes: vec![],
            reload: ReloadAction::Ipv6 { spec: None, firewall: fw(true, vec![]) }, // 关闭 IPv6 但防火墙还带 IPv6
            request_id: 2,
        },
    ];
    for (i, r) in reqs.iter().enumerate() {
        let resp = request(&socket, r).await;
        assert!(matches!(resp, AgentResponse::Error { .. }), "第 {i} 个请求应被拒：{resp:?}");
    }
    assert_eq!(fingerprint(dir.path()), before, "被拒的请求什么都不能写");
    assert!(!log(dir.path()).contains("systemctl"), "也不能执行任何命令");
}

#[tokio::test]
async fn read_current_reports_configured_state() {
    let (_dir, _cfg, socket) = spawn_agent(Duration::from_secs(30)).await;
    let AgentResponse::CurrentIpv6 { files, state } = request(&socket, &AgentRequest::ReadCurrentIpv6).await else {
        panic!()
    };
    assert!(files.iter().all(Option::is_none) && !state.configured);

    let AgentResponse::Applied { change_id, .. } = request(&socket, &enable_req(v6_spec(), fw(true, vec![]))).await
    else {
        panic!()
    };
    request(&socket, &AgentRequest::Confirm { change_id, module: None }).await;
    let AgentResponse::CurrentIpv6 { files, state } = request(&socket, &AgentRequest::ReadCurrentIpv6).await else {
        panic!()
    };
    assert!(state.configured, "{state:?}");
    assert!(files[1].as_deref().is_some_and(|t| t.contains("DHCPPrefixDelegation")));
    assert!(files[2].as_deref().is_some_and(|t| t.contains("prefix ")));
}

/// 前缀监视：br-lan 上出现新前缀就通告；再换一个，旧的以首选寿命 0 通告；旧前缀过期后从配置里消失
#[tokio::test]
async fn watcher_advertises_new_prefix_and_deprecates_the_old_one() {
    let (dir, cfg, socket) = spawn_agent(Duration::from_secs(30)).await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &enable_req(v6_spec(), fw(true, vec![]))).await
    else {
        panic!()
    };
    request(&socket, &AgentRequest::Confirm { change_id, module: None }).await;
    assert!(!read(dir.path(), RADVD).unwrap().contains("2001:db8"), "没有 PD 时只通告 ULA（降级）");

    put(dir.path(), "fake-lan-prefixes", "2001:db8:10:10::1/64\n");
    ipv6_watch::sync_once(&cfg).await;
    let conf = read(dir.path(), RADVD).unwrap();
    assert!(conf.contains("prefix 2001:db8:10:10::/64") && conf.contains("AdvPreferredLifetime 3600;"), "{conf}");
    assert!(log(dir.path()).contains("reload ferrite-radvd.service"));

    // 重拨换了前缀
    put(dir.path(), "fake-lan-prefixes", "2001:db8:20:20::1/64\n");
    ipv6_watch::sync_once(&cfg).await;
    let conf = read(dir.path(), RADVD).unwrap();
    assert!(conf.contains("prefix 2001:db8:20:20::/64"), "{conf}");
    let old = conf.split("prefix 2001:db8:10:10::/64").nth(1).expect("旧前缀还要继续通告");
    assert!(old.contains("AdvPreferredLifetime 0;") && old.contains("AdvValidLifetime 7200;"), "{conf}");

    // 没变化就不重写、不重复 reload
    let reloads = log(dir.path()).matches("reload ferrite-radvd.service").count();
    ipv6_watch::sync_once(&cfg).await;
    assert_eq!(log(dir.path()).matches("reload ferrite-radvd.service").count(), reloads);
}

/// IPv6 的 WAN 口必须是已应用的 WAN，不能借机指向局域网或管理口
#[tokio::test]
async fn wan_iface_must_match_applied_wan() {
    let (dir, _cfg, socket) = spawn_agent(Duration::from_secs(30)).await;
    for (iface, pppoe) in [("enp0s1", false), ("br-lan", false), ("pppoe-wan", true)] {
        let spec = Ipv6Spec { wan_iface: iface.into(), pppoe, ..v6_spec() };
        let why = preflight_fail(&request(&socket, &enable_req(spec, fw(true, vec![]))).await);
        assert!(why.contains("eth0"), "{iface}: {why}");
    }
    assert!(read(dir.path(), RADVD).is_none());
    assert!(matches!(request(&socket, &enable_req(v6_spec(), fw(true, vec![]))).await, AgentResponse::Applied { .. }));
}
