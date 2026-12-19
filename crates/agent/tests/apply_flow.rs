//! agent 集成测试：真的启动 Unix socket 服务、真的原子写文件，
//! 只是受控路径指向临时目录、命令换成假执行（记日志），不需要 root、不碰真实系统，
//! 但状态机、白名单校验、权限位、回滚计时器走的都是真实代码路径。

use std::{os::unix::fs::PermissionsExt, path::Path, time::Duration};

use ferrite_agent::{
    config::{AgentConfig, test_config},
    server,
};
use ferrite_proto::{
    AgentRequest, AgentResponse, ApplyStage, CheckOutcome, FileWrite, ManagedFile, OutcomeKind, ReloadAction,
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

const NET: &str = "etc/systemd/network/10-ferrite-wan.network";
const PEER: &str = "etc/ppp/peers/ferrite-wan";
const UNIT: &str = "etc/systemd/system/ferrite-pppoe.service";

async fn spawn_with(cfg: AgentConfig) {
    let listener = server::listen(&cfg).await.unwrap();
    tokio::spawn(server::run(listener, cfg));
    tokio::time::sleep(Duration::from_millis(20)).await;
}

async fn spawn_agent() -> (TempDir, std::path::PathBuf) {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(dir.path());
    let socket = cfg.socket_path.clone();
    spawn_with(cfg).await;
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

fn dhcp(iface: &str) -> AgentRequest {
    AgentRequest::Apply {
        writes: vec![FileWrite {
            file: ManagedFile::WanNetwork,
            content: format!("[Match]\nName={iface}\n\n[Network]\nDHCP=ipv4\n"),
        }],
        reload: ReloadAction::Wan { iface: iface.into(), pppoe: false },
        request_id: 1,
    }
}

fn peer_content(extra: &str) -> String {
    format!(
        "plugin pppoe.so\nnic-eth0\nifname pppoe-wan\nuser \"u\"\npassword \"TopSecret9\"\nnoauth\npersist\nmtu 1492\n{extra}"
    )
}

fn pppoe_with(peer: String) -> AgentRequest {
    AgentRequest::Apply {
        writes: vec![
            FileWrite { file: ManagedFile::WanNetwork, content: "[Match]\nName=eth0\n".into() },
            FileWrite { file: ManagedFile::WanPppPeer, content: peer },
        ],
        reload: ReloadAction::Wan { iface: "eth0".into(), pppoe: true },
        request_id: 1,
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

async fn status(socket: &Path) -> (Option<ferrite_proto::PendingInfo>, Option<ferrite_proto::LastOutcome>) {
    match request(socket, &AgentRequest::Status).await {
        AgentResponse::Status { pending, last, .. } => (pending, last),
        other => panic!("期望 Status，得到 {other:?}"),
    }
}

#[tokio::test]
async fn ping_pong() {
    let (_dir, socket) = spawn_agent().await;
    assert_eq!(request(&socket, &AgentRequest::Ping).await, AgentResponse::Pong);
}

#[tokio::test]
async fn rejects_connections_from_uids_not_on_the_allowlist() {
    let dir = TempDir::new().unwrap();
    let mut cfg = test_config(dir.path());
    // 当前用户不在白名单里（除非测试本身以 root 运行，root 永远放行）
    cfg.allowed_uids = vec![];
    let socket = cfg.socket_path.clone();
    spawn_with(cfg).await;
    let resp = request(&socket, &AgentRequest::Ping).await;
    if ferrite_agent::config::current_euid() == 0 {
        assert_eq!(resp, AgentResponse::Pong);
    } else {
        assert!(matches!(resp, AgentResponse::Error { ref message } if message.contains("无权")), "{resp:?}");
    }
}

#[tokio::test]
async fn preflight_does_not_touch_any_file() {
    let (dir, socket) = spawn_agent().await;
    let AgentRequest::Apply { writes, reload, .. } = dhcp("eth0") else { unreachable!() };
    let resp = request(&socket, &AgentRequest::Preflight { writes, reload }).await;
    let AgentResponse::Preflight { checks } = resp else { panic!("{resp:?}") };
    assert!(!checks.is_empty());
    // 开发模式下真实工具都标记为“跳过”，并写明了原因
    assert!(checks.iter().all(|c| c.outcome == CheckOutcome::Skipped && !c.detail.is_empty()));
    assert!(!dir.path().join(NET).exists());
}

#[tokio::test]
async fn apply_writes_files_with_correct_modes_and_logs_actions_in_order() {
    let (dir, socket) = spawn_agent().await;
    let resp = request(&socket, &pppoe_with(peer_content(""))).await;
    assert!(matches!(resp, AgentResponse::Applied { .. }), "{resp:?}");

    assert_eq!(mode(&dir.path().join(NET)), 0o644);
    assert_eq!(mode(&dir.path().join(PEER)), 0o600, "peer 文件含密码，必须 0600");
    let unit = std::fs::read_to_string(dir.path().join(UNIT)).unwrap();
    assert!(unit.contains("ExecStart=/usr/sbin/pppd call ferrite-wan nodetach"));

    let log = std::fs::read_to_string(dir.path().join("fake-actions.log")).unwrap();
    let order = ["preflight", "daemon-reload", "networkctl reload", "reconfigure eth0", "enable", "restart", "health-check"];
    let mut pos = 0;
    for step in order {
        let found = log[pos..].find(step).unwrap_or_else(|| panic!("缺少或顺序错误: {step}\n{log}"));
        pos += found;
    }
}

#[tokio::test]
async fn rejects_peer_file_with_command_execution_options() {
    let (dir, socket) = spawn_agent().await;
    for evil in ["pty \"/bin/sh\"\n", "connect \"/tmp/x\"\n", "plugin /tmp/evil.so\n"] {
        let resp = request(&socket, &pppoe_with(peer_content(evil))).await;
        assert!(matches!(resp, AgentResponse::Error { ref message } if message.contains("不允许")), "{evil}: {resp:?}");
    }
    assert!(!dir.path().join(PEER).exists(), "被拒绝的配置不能落盘");
}

#[tokio::test]
async fn rejects_wildcard_network_match() {
    let (_dir, socket) = spawn_agent().await;
    let req = AgentRequest::Apply {
        writes: vec![FileWrite { file: ManagedFile::WanNetwork, content: "[Match]\nName=*\n".into() }],
        reload: ReloadAction::Wan { iface: "eth0".into(), pppoe: false },
        request_id: 1,
    };
    assert!(matches!(request(&socket, &req).await, AgentResponse::Error { .. }));
}

#[tokio::test]
async fn second_apply_is_rejected_while_one_is_pending() {
    let (_dir, socket) = spawn_agent().await;
    assert!(matches!(request(&socket, &dhcp("eth0")).await, AgentResponse::Applied { .. }));
    assert!(matches!(request(&socket, &dhcp("eth0")).await, AgentResponse::Error { .. }));
}

#[tokio::test]
async fn confirm_keeps_change_and_records_outcome() {
    let (dir, socket) = spawn_agent().await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &dhcp("eth0")).await else { panic!() };
    assert_eq!(request(&socket, &AgentRequest::Confirm { change_id, module: None }).await, AgentResponse::Confirmed);

    tokio::time::sleep(Duration::from_millis(400)).await; // 超过回滚时限
    assert!(dir.path().join(NET).exists(), "确认后不应回滚");
    let (pending, last) = status(&socket).await;
    assert!(pending.is_none());
    let last = last.unwrap();
    assert_eq!((last.change_id, last.kind), (change_id, OutcomeKind::Confirmed));
}

#[tokio::test]
async fn confirm_and_rollback_from_another_module_are_rejected() {
    use ferrite_proto::ChangeModule;
    let (_dir, socket) = spawn_agent().await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &dhcp("eth0")).await else { panic!() };
    // 换成别的模块名：确认、回滚都被拒，待确认状态不变
    for req in [
        AgentRequest::Confirm { change_id, module: Some(ChangeModule::Firewall) },
        AgentRequest::RollbackNow { change_id, module: Some(ChangeModule::Lan) },
    ] {
        assert!(matches!(request(&socket, &req).await, AgentResponse::Error { .. }), "{req:?}");
        assert_eq!(status(&socket).await.0.map(|p| p.change_id), Some(change_id));
    }
    let ok = AgentRequest::Confirm { change_id, module: Some(ChangeModule::Wan) };
    assert_eq!(request(&socket, &ok).await, AgentResponse::Confirmed);
}

#[tokio::test]
async fn rollback_now_restores_previous_content() {
    let (dir, socket) = spawn_agent().await;
    let path = dir.path().join(NET);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "[Match]\nName=eth9\n# ORIGINAL\n").unwrap();

    let AgentResponse::Applied { change_id, .. } = request(&socket, &dhcp("eth0")).await else { panic!() };
    assert_eq!(request(&socket, &AgentRequest::RollbackNow { change_id, module: None }).await, AgentResponse::RolledBack);
    assert!(std::fs::read_to_string(&path).unwrap().contains("ORIGINAL"));
    assert_eq!(status(&socket).await.1.unwrap().kind, OutcomeKind::RolledBackManual);

    // 回滚时也重配了原配置里的网卡 eth9
    let log = std::fs::read_to_string(dir.path().join("fake-actions.log")).unwrap();
    assert!(log.contains("rollback: networkctl reconfigure eth9"), "{log}");
}

#[tokio::test]
async fn switching_pppoe_to_dhcp_removes_secrets_and_rollback_restores_them() {
    let (dir, socket) = spawn_agent().await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &pppoe_with(peer_content(""))).await else { panic!() };
    assert_eq!(request(&socket, &AgentRequest::Confirm { change_id, module: None }).await, AgentResponse::Confirmed);

    let AgentResponse::Applied { change_id, .. } = request(&socket, &dhcp("eth0")).await else { panic!() };
    assert!(!dir.path().join(PEER).exists(), "切到 DHCP 后不应再留着含密码的 peer 文件");
    assert!(!dir.path().join(UNIT).exists());

    assert_eq!(request(&socket, &AgentRequest::RollbackNow { change_id, module: None }).await, AgentResponse::RolledBack);
    assert!(dir.path().join(PEER).exists() && dir.path().join(UNIT).exists());
    assert_eq!(mode(&dir.path().join(PEER)), 0o600, "回滚恢复后权限仍是 0600");

    // 拨号服务在切换前是开着的，回滚后必须重新启用并启动，否则文件回来了但不会拨号
    let log = std::fs::read_to_string(dir.path().join("fake-actions.log")).unwrap();
    let rb = log.find("rollback:").expect("应有回滚动作");
    let tail = &log[rb..];
    assert!(tail.contains("rollback: systemctl enable ferrite-pppoe.service"), "{log}");
    assert!(tail.contains("rollback: systemctl restart ferrite-pppoe.service"), "{log}");
}

#[tokio::test]
async fn unconfirmed_change_auto_rolls_back_without_any_client() {
    let (dir, socket) = spawn_agent().await;
    assert!(matches!(request(&socket, &dhcp("eth0")).await, AgentResponse::Applied { .. }));
    assert!(dir.path().join(NET).exists());

    tokio::time::sleep(Duration::from_millis(500)).await; // 测试配置的时限是 200ms
    assert!(!dir.path().join(NET).exists(), "超时未确认应自动回滚（原本没有这个文件）");
    assert_eq!(status(&socket).await.1.unwrap().kind, OutcomeKind::RolledBackTimeout);
}

// ───────────── 重启 / 断电 ─────────────
//
// “重启”的模拟方式：同一个状态目录上再起一个新实例（换一个 socket），让它从磁盘加载状态。
// 旧实例还活在同一个进程里，所以旧实例的回滚时限一律设成 60 秒——测试窗口内它绝不会出手，
// 断言里看到的回滚只可能来自新实例。（之前的版本两个实例时限相同，回滚其实是旧实例做的，属于假通过。）

const LONG: Duration = Duration::from_secs(60);

/// 在 dir 上起一个实例，socket 用 dir/<sock>。
async fn instance(dir: &Path, sock: &str, rollback: Duration) -> std::path::PathBuf {
    let mut cfg = test_config(dir);
    cfg.rollback_after = rollback;
    cfg.socket_path = dir.join(sock);
    let socket = cfg.socket_path.clone();
    spawn_with(cfg).await;
    // agent 先加载状态（必要时当场回滚）再开始处理请求；Ping 有回应 = 启动流程已走完
    assert_eq!(request(&socket, &AgentRequest::Ping).await, AgentResponse::Pong);
    socket
}

fn pending_file(dir: &Path) -> std::path::PathBuf {
    dir.join("var/lib/ferrite/agent-pending.json")
}

/// 直接改磁盘上的待确认状态（模拟时间流逝、时钟跳变）。
fn edit_pending(dir: &Path, f: impl FnOnce(&mut serde_json::Value)) {
    let path = pending_file(dir);
    let mut v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    f(&mut v);
    std::fs::write(&path, v.to_string()).unwrap();
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

fn write_original(dir: &Path) -> std::path::PathBuf {
    let path = dir.join(NET);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "[Match]\nName=eth0\n# ORIGINAL\n").unwrap();
    path
}

fn last_json(resp: &(Option<ferrite_proto::PendingInfo>, Option<ferrite_proto::LastOutcome>)) -> serde_json::Value {
    serde_json::to_value(resp.1).unwrap()
}

#[tokio::test]
async fn restarted_agent_keeps_counting_and_rolls_back_by_itself() {
    let dir = TempDir::new().unwrap();
    let old = instance(dir.path(), "old.sock", LONG).await;
    let net = write_original(dir.path());
    assert!(matches!(request(&old, &dhcp("eth0")).await, AgentResponse::Applied { .. }));

    // 假装已经过去了大半个窗口：剩 300ms 到期
    edit_pending(dir.path(), |v| v["deadline_ms"] = (now_ms() + 300).into());
    let new = instance(dir.path(), "new.sock", LONG).await;
    assert!(status(&new).await.0.is_some(), "新实例应接管待确认状态");
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(std::fs::read_to_string(&net).unwrap().contains("ORIGINAL"), "新实例应按原定时限回滚");
    assert_eq!(status(&new).await.1.unwrap().kind, OutcomeKind::RolledBackTimeout);
}

#[tokio::test]
async fn already_expired_change_is_rolled_back_at_startup() {
    let dir = TempDir::new().unwrap();
    let old = instance(dir.path(), "old.sock", LONG).await;
    let net = write_original(dir.path());
    assert!(matches!(request(&old, &dhcp("eth0")).await, AgentResponse::Applied { .. }));

    edit_pending(dir.path(), |v| v["deadline_ms"] = (now_ms() - 1000).into());
    let new = instance(dir.path(), "new.sock", LONG).await;
    assert!(std::fs::read_to_string(&net).unwrap().contains("ORIGINAL"), "启动时就应回滚");
    assert!(status(&new).await.0.is_none());
    assert!(!pending_file(dir.path()).exists(), "回滚后待确认文件应删除");
}

/// 断电重启后系统时钟可能是错的（没有 RTC 电池、NTP 还没同步），截止时间看起来在很久以后。
/// 不能因此无限期推迟回滚：重启后最多再等一个完整的回滚窗口。
#[tokio::test]
async fn clock_jump_after_reboot_cannot_postpone_rollback() {
    let dir = TempDir::new().unwrap();
    let old = instance(dir.path(), "old.sock", LONG).await;
    let net = write_original(dir.path());
    assert!(matches!(request(&old, &dhcp("eth0")).await, AgentResponse::Applied { .. }));

    edit_pending(dir.path(), |v| v["deadline_ms"] = (now_ms() + 10 * 24 * 3600 * 1000).into());
    let _new = instance(dir.path(), "new.sock", Duration::from_millis(300)).await;
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert!(std::fs::read_to_string(&net).unwrap().contains("ORIGINAL"), "时钟跳变不能让回滚推迟到 10 天后");
}

/// 应用进行到一半（文件已写、还在等健康检查）时断电或 agent 被杀，
/// 重启后必须把系统恢复原样——否则一份没验证过、没确认过的配置会永久留下。
#[tokio::test]
async fn crash_in_the_middle_of_apply_is_rolled_back_on_restart() {
    let dir = TempDir::new().unwrap();
    let old = instance(dir.path(), "old.sock", LONG).await;
    let net = write_original(dir.path());
    std::fs::write(dir.path().join("fake-health-slow"), "3000").unwrap();

    let old2 = old.clone();
    tokio::spawn(async move { request(&old2, &dhcp("eth0")).await });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!std::fs::read_to_string(&net).unwrap().contains("ORIGINAL"), "前提：新文件已经写入，正在健康检查");

    // 这时“断电”：旧实例不再算数，新实例从磁盘启动
    let new = instance(dir.path(), "new.sock", LONG).await;
    assert!(std::fs::read_to_string(&net).unwrap().contains("ORIGINAL"), "重启后应立即恢复应用前的配置");
    let st = status(&new).await;
    assert!(st.0.is_none());
    assert_eq!(last_json(&st)["kind"], "rolled_back_interrupted");
}

/// 确认时先记结局、再删待确认文件。如果恰好在两步之间断电，重启后看到两份文件，
/// 必须以“已确认”为准，不能把用户已经确认的配置回滚掉。
#[tokio::test]
async fn confirmed_outcome_wins_over_leftover_pending_file() {
    let dir = TempDir::new().unwrap();
    let old = instance(dir.path(), "old.sock", LONG).await;
    let net = write_original(dir.path());
    let AgentResponse::Applied { change_id, .. } = request(&old, &dhcp("eth0")).await else { panic!() };
    let leftover = std::fs::read_to_string(pending_file(dir.path())).unwrap();
    assert_eq!(
        request_raw(&old, &format!(r#"{{"op":"confirm","change_id":{change_id}}}"#)).await["status"],
        "confirmed"
    );

    std::fs::write(pending_file(dir.path()), leftover).unwrap();
    edit_pending(dir.path(), |v| v["deadline_ms"] = (now_ms() - 1000).into());
    let new = instance(dir.path(), "new.sock", LONG).await;
    assert!(!std::fs::read_to_string(&net).unwrap().contains("ORIGINAL"), "已确认的配置不能被回滚");
    assert_eq!(status(&new).await.1.unwrap().kind, OutcomeKind::Confirmed);
    assert!(!pending_file(dir.path()).exists(), "残留的待确认文件应被清理");
}

/// 回滚时文件没能恢复（磁盘只读、权限问题），结局里必须如实标出来，不能说“已回滚”了事。
#[tokio::test]
async fn failed_restore_is_reported_not_claimed_as_clean_rollback() {
    if ferrite_agent::config::current_euid() == 0 {
        return; // root 无视目录权限，无法模拟
    }
    let dir = TempDir::new().unwrap();
    let socket = instance(dir.path(), "a.sock", Duration::from_millis(200)).await;
    let net = write_original(dir.path());
    assert!(matches!(request(&socket, &dhcp("eth0")).await, AgentResponse::Applied { .. }));

    let net_dir = net.parent().unwrap().to_path_buf();
    std::fs::set_permissions(&net_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    std::fs::set_permissions(&net_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    let st = status(&socket).await;
    assert_eq!(st.1.unwrap().kind, OutcomeKind::RolledBackTimeout);
    assert_eq!(last_json(&st)["clean"], false, "文件没恢复成功，必须标记为不干净: {}", last_json(&st));
}

// ───────────── 确认 / 回滚必须指明是哪一次变更 ─────────────

async fn request_raw(socket: &Path, line: &str) -> serde_json::Value {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    stream.write_all(format!("{line}\n").as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut resp = String::new();
    BufReader::new(stream).read_line(&mut resp).await.unwrap();
    serde_json::from_str(resp.trim_end()).unwrap()
}

/// 一个迟到的“确认”（比如针对上一次、早已超时回滚的变更）不能确认掉后来的另一次变更。
#[tokio::test]
async fn confirm_and_rollback_must_name_the_pending_change() {
    let dir = TempDir::new().unwrap();
    let socket = instance(dir.path(), "a.sock", LONG).await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &dhcp("eth0")).await else { panic!() };

    let wrong = change_id - 1;
    let r = request_raw(&socket, &format!(r#"{{"op":"confirm","change_id":{wrong}}}"#)).await;
    assert_eq!(r["status"], "error", "{r}");
    let r = request_raw(&socket, &format!(r#"{{"op":"rollback_now","change_id":{wrong}}}"#)).await;
    assert_eq!(r["status"], "error", "{r}");
    assert!(status(&socket).await.0.is_some(), "错误的 change_id 不应影响待确认状态");

    let r = request_raw(&socket, &format!(r#"{{"op":"confirm","change_id":{change_id}}}"#)).await;
    assert_eq!(r["status"], "confirmed", "{r}");
}

// ───────────── .network 白名单 ─────────────

fn network_req(content: &str) -> AgentRequest {
    AgentRequest::Apply {
        writes: vec![FileWrite { file: ManagedFile::WanNetwork, content: content.into() }],
        reload: ReloadAction::Wan { iface: "eth0".into(), pppoe: false },
        request_id: 1,
    }
}

/// systemd 的配置解析允许 `Key = Value`（等号两边有空格），`Name = *` 会匹配所有网卡（包括管理口）。
/// agent 只按 `Name=` 前缀检查就会被绕过。
#[tokio::test]
async fn network_file_cannot_sneak_in_extra_matches_or_unknown_keys() {
    let (dir, socket) = spawn_agent().await;
    let bad = [
        "[Match]\nName=eth0\nName = *\n[Network]\nDHCP=ipv4\n",
        "[Match]\nName=eth0\n Name=*\n[Network]\nDHCP=ipv4\n",
        "[Match]\nName=eth0\n[Network]\nDHCP=ipv4\n[Match]\nName=*\n",
        "[Match]\nName=eth0\n[Network]\nDHCP=ipv4\n[Route]\nGateway=10.0.0.1\n",
        "[Match]\nName=eth0\n[Network]\nDHCP=ipv4\nIPForward=yes\n",
        "[Match]\nName=eth0\n[Network]\nAddress=10.0.0.1/24 \n",
    ];
    for content in bad {
        let r = request(&socket, &network_req(content)).await;
        assert!(matches!(r, AgentResponse::Error { .. }), "应拒绝：{content:?} → {r:?}");
    }
    assert!(!dir.path().join(NET).exists());
}

#[tokio::test]
async fn preflight_failure_blocks_apply_and_writes_nothing() {
    let (dir, socket) = spawn_agent().await;
    std::fs::write(dir.path().join("fake-preflight-fail"), "").unwrap();
    let resp = request(&socket, &dhcp("eth0")).await;
    let AgentResponse::ApplyFailed { stage, rolled_back, .. } = resp else { panic!("{resp:?}") };
    assert_eq!(stage, ApplyStage::Preflight);
    assert!(!rolled_back, "预检失败时什么都没改，不存在回滚");
    assert!(!dir.path().join(NET).exists());
    assert!(status(&socket).await.0.is_none());
}

#[tokio::test]
async fn health_failure_rolls_back_immediately_and_reports() {
    let (dir, socket) = spawn_agent().await;
    let path = dir.path().join(NET);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, "[Match]\nName=eth0\n# ORIGINAL\n").unwrap();
    std::fs::write(dir.path().join("fake-health-fail"), "").unwrap();

    let resp = request(&socket, &dhcp("eth0")).await;
    let AgentResponse::ApplyFailed { stage, rolled_back, checks, .. } = resp else { panic!("{resp:?}") };
    assert_eq!(stage, ApplyStage::Health);
    assert!(rolled_back);
    assert!(checks.iter().any(|c| c.outcome == CheckOutcome::Fail));
    assert!(std::fs::read_to_string(&path).unwrap().contains("ORIGINAL"), "应立即恢复原配置");
    assert!(status(&socket).await.0.is_none(), "失败的变更不应进入待确认");
}

#[tokio::test]
async fn password_never_appears_in_responses() {
    let (dir, socket) = spawn_agent().await;
    std::fs::write(dir.path().join("fake-health-fail"), "").unwrap();
    let resp = request(&socket, &pppoe_with(peer_content(""))).await;
    let json = serde_json::to_string(&resp).unwrap();
    assert!(!json.contains("TopSecret9"), "响应里出现了密码: {json}");
}

// ───────────── 只读：读取现状 ─────────────

/// 读现状给 panel 做 diff：内容要真实，但磁盘上的密码绝不能原样交出去。
#[tokio::test]
async fn read_current_returns_real_files_but_never_the_password() {
    let (dir, socket) = spawn_agent().await;
    let empty = request(&socket, &AgentRequest::ReadCurrent { candidate_password: None }).await;
    assert_eq!(empty, AgentResponse::Current { network: None, ppp_peer: None, password_matches: None });

    let AgentResponse::Applied { change_id, .. } = request(&socket, &pppoe_with(peer_content(""))).await else { panic!() };
    request(&socket, &AgentRequest::Confirm { change_id, module: None }).await;
    // 有人手工在 peer 文件里写了含密码的注释
    let peer = dir.path().join(PEER);
    let mut text = std::fs::read_to_string(&peer).unwrap();
    text.push_str("# 宽带密码 TopSecret9\n");
    std::fs::write(&peer, text).unwrap();

    for (candidate, expect) in [("TopSecret9", Some(true)), ("Different1", Some(false))] {
        let resp = request(&socket, &AgentRequest::ReadCurrent { candidate_password: Some(candidate.into()) }).await;
        let json = serde_json::to_string(&resp).unwrap();
        assert!(!json.contains("TopSecret9") && !json.contains("Different1"), "响应里出现了密码: {json}");
        let AgentResponse::Current { network, ppp_peer, password_matches } = resp else { panic!("{json}") };
        assert_eq!(network.as_deref(), Some("[Match]\nName=eth0\n"));
        assert!(ppp_peer.unwrap().contains("password \"******\""));
        assert_eq!(password_matches, expect, "候选密码 {candidate}");
    }
}

/// 虚拟机 P 节实测发现的问题（WAN 同理）：服务在应用前正处于“启动失败、等 5 秒重试”
/// （ActiveState=activating），快照把它当成“没在运行”，回滚就把它停掉了，systemd 的自动重试也随之中断——
/// 原因消除后（比如占端口的程序退出、拨号恢复）服务再也不会自己起来。
/// 应用前在重试中的服务，回滚后必须重新拉起。
#[tokio::test]
async fn service_that_was_retrying_is_restarted_by_rollback() {
    let (dir, socket) = spawn_agent().await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &pppoe_with(peer_content(""))).await else { panic!() };
    assert_eq!(request(&socket, &AgentRequest::Confirm { change_id, module: None }).await, AgentResponse::Confirmed);

    // 拨号服务正在“失败 → 等待重试”
    std::fs::write(dir.path().join("fake-state-ferrite-pppoe.service"), "activating\n").unwrap();
    std::fs::write(dir.path().join("fake-actions.log"), "").unwrap();
    let AgentResponse::Applied { change_id, .. } = request(&socket, &dhcp("eth0")).await else { panic!() };
    assert_eq!(request(&socket, &AgentRequest::RollbackNow { change_id, module: None }).await, AgentResponse::RolledBack);
    let log = std::fs::read_to_string(dir.path().join("fake-actions.log")).unwrap();
    assert!(log.contains("rollback: systemctl restart ferrite-pppoe.service"), "回滚后应重新拉起拨号服务: {log}");
}

/// 应用前服务是用户手工停掉的（inactive），回滚后不能擅自启动它。
#[tokio::test]
async fn service_that_was_stopped_stays_stopped_after_rollback() {
    let (dir, socket) = spawn_agent().await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &pppoe_with(peer_content(""))).await else { panic!() };
    assert_eq!(request(&socket, &AgentRequest::Confirm { change_id, module: None }).await, AgentResponse::Confirmed);

    std::fs::write(dir.path().join("fake-state-ferrite-pppoe.service"), "inactive\n").unwrap();
    std::fs::write(dir.path().join("fake-actions.log"), "").unwrap();
    let AgentResponse::Applied { change_id, .. } = request(&socket, &dhcp("eth0")).await else { panic!() };
    assert_eq!(request(&socket, &AgentRequest::RollbackNow { change_id, module: None }).await, AgentResponse::RolledBack);
    let log = std::fs::read_to_string(dir.path().join("fake-actions.log")).unwrap();
    assert!(log.contains("rollback: systemctl enable ferrite-pppoe.service"), "{log}");
    assert!(!log.contains("rollback: systemctl restart ferrite-pppoe.service"), "原来是停着的，回滚不应启动: {log}");
}

/// 正式部署：socket 属组设为面板用户的组、权限 0660；`ferrite-agent ping` 能确认 agent 正常
#[tokio::test]
async fn socket_group_and_ping() {
    let dir = TempDir::new().unwrap();
    let mut cfg = test_config(dir.path());
    // SAFETY: getegid 没有前置条件
    let gid = unsafe { libc::getegid() };
    cfg.socket_gid = Some(gid);
    let sock = cfg.socket_path.clone();
    assert!(server::ping(&sock).await.is_err(), "agent 没起来时 ping 应失败");
    spawn_with(cfg).await;
    let meta = std::fs::metadata(&sock).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o660);
    assert_eq!(std::os::unix::fs::MetadataExt::gid(&meta), gid);
    server::ping(&sock).await.unwrap();
}

/// 挂起的半行连接不能把 agent 拖死：超出上限的新连接被立即关闭，挂起的连接在读超时后释放。
#[tokio::test]
async fn stalled_connections_are_bounded_and_time_out() {
    use tokio::io::AsyncReadExt;
    let (_dir, socket) = spawn_agent().await;
    let mut stalled = Vec::new();
    for _ in 0..40 {
        let mut s = UnixStream::connect(&socket).await.unwrap();
        // 超出上限的连接会被立即关闭，写入可能失败
        let _ = s.write_all(b"{\"op\":\"ping\"").await;
        stalled.push(s);
    }
    tokio::time::sleep(Duration::from_secs(11)).await;
    // 每条挂起的连接都已被 agent 关闭（超时或超出上限），没有一直占着
    for s in &mut stalled {
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(1), s.read(&mut buf)).await.expect("连接仍被挂着").unwrap_or(0);
        assert_eq!(n, 0);
    }
    assert!(matches!(request(&socket, &AgentRequest::Ping).await, AgentResponse::Pong));
}
