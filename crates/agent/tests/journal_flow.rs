//! 系统日志与 journald 占用上限的 agent 集成测试：真实 socket、真实原子写文件和状态机，
//! journalctl / systemctl 只记日志（假执行模式从 `fake-journal.jsonl` 读日志）。重点：
//! - 查询只认封闭的来源枚举和有上限的参数，关键字不进 journalctl 的参数；
//! - 返回前脱敏：磁盘上的 PPPoE 密码原文、“键=值”写法都打码，关键字也试不出密码；
//! - 占用上限走标准流程：应用 / 确认 / 超时回滚 / 立即回滚 / 健康检查失败回滚，和别的模块互斥。

use std::{path::Path, time::Duration};

use ferrite_agent::{
    config::{AgentConfig, test_config},
    server,
};
use ferrite_proto::{
    AgentRequest, AgentResponse, ApplyStage, ChangeModule, OutcomeKind, ReloadAction,
    logs::{JOURNALD_DROPIN, JournalQuery, JournaldSpec, LogSource},
};
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

const PEER: &str = "etc/ppp/peers/ferrite-wan";

fn dropin() -> &'static str {
    JOURNALD_DROPIN.trim_start_matches('/')
}

async fn spawn_with(cfg: AgentConfig) -> std::path::PathBuf {
    let socket = cfg.socket_path.clone();
    let listener = server::listen(&cfg).await.unwrap();
    tokio::spawn(server::run(listener, cfg));
    socket
}

async fn spawn_agent(rollback: Duration) -> (TempDir, std::path::PathBuf) {
    let dir = TempDir::new().unwrap();
    let mut cfg = test_config(dir.path());
    cfg.rollback_after = rollback;
    let socket = spawn_with(cfg).await;
    (dir, socket)
}

async fn raw(socket: &Path, line: &str) -> String {
    let mut stream = UnixStream::connect(socket).await.expect("连接 agent 失败");
    stream.write_all(format!("{line}\n").as_bytes()).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut resp = String::new();
    BufReader::new(stream).read_line(&mut resp).await.unwrap();
    resp
}

async fn request(socket: &Path, req: &AgentRequest) -> AgentResponse {
    let resp = raw(socket, &serde_json::to_string(req).unwrap()).await;
    serde_json::from_str(resp.trim_end()).unwrap()
}

fn put(dir: &Path, rel: &str, content: &str) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

fn read(dir: &Path, rel: &str) -> Option<String> {
    std::fs::read_to_string(dir.join(rel)).ok()
}

fn log(dir: &Path) -> String {
    read(dir, "fake-actions.log").unwrap_or_default()
}

/// 造一条假日志（时间正序追加）
fn entry(source: &str, ts_s: u64, prio: u8, ident: &str, msg: &str) -> String {
    serde_json::json!({
        "_FAKE_SOURCE": source,
        "__REALTIME_TIMESTAMP": (ts_s * 1_000_000).to_string(),
        "__CURSOR": format!("s=fake;i={ts_s}"),
        "PRIORITY": prio.to_string(),
        "SYSLOG_IDENTIFIER": ident,
        "_PID": "100",
        "MESSAGE": msg,
    })
    .to_string()
}

fn journal(dir: &Path, lines: &[String]) {
    put(dir, "fake-journal.jsonl", &(lines.join("\n") + "\n"));
}

fn q(source: LogSource) -> JournalQuery {
    JournalQuery { source, since_us: None, until_us: None, max_priority: 7, keyword: None, limit: 100, after_cursor: None }
}

async fn query(socket: &Path, query: JournalQuery) -> (Vec<ferrite_proto::logs::JournalEntry>, bool) {
    match request(socket, &AgentRequest::ReadJournal { query }).await {
        AgentResponse::Journal { entries, truncated, .. } => (entries, truncated),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn journal_query_filters_by_source_time_priority_keyword_and_follows_cursor() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    journal(
        dir.path(),
        &[
            entry("pppoe", 1000, 6, "pppd", "Plugin pppoe.so loaded."),
            entry("dnsmasq", 1001, 6, "dnsmasq-dhcp", "DHCPACK(br-lan) 192.168.50.10 lab-pc"),
            entry("pppoe", 1002, 3, "pppd", "PAP authentication failed"),
            entry("pppoe", 1003, 6, "pppd", "local  IP address 10.64.0.100"),
            entry("pppoe", 1004, 4, "pppd", "LCP: timeout sending Config-Requests"),
        ],
    );
    // 来源：只有 pppd 的四条，最新的在前
    let (e, truncated) = query(&socket, q(LogSource::Pppoe)).await;
    assert!(!truncated);
    assert_eq!(e.iter().map(|x| x.ts_us / 1_000_000).collect::<Vec<_>>(), vec![1004, 1003, 1002, 1000]);
    // 级别：只要警告及以上
    let (e, _) = query(&socket, JournalQuery { max_priority: 4, ..q(LogSource::Pppoe) }).await;
    assert_eq!(e.len(), 2);
    // 时间窗口（微秒精确边界）+ 条数
    let (e, _) = query(
        &socket,
        JournalQuery { since_us: Some(1_001_000_000), until_us: Some(1_003_000_000), limit: 1, ..q(LogSource::Pppoe) },
    )
    .await;
    assert_eq!(e.iter().map(|x| x.ts_us / 1_000_000).collect::<Vec<_>>(), vec![1003]);
    // 关键字不区分大小写
    let (e, _) = query(&socket, JournalQuery { keyword: Some("pap AUTH".into()), ..q(LogSource::Pppoe) }).await;
    assert_eq!(e.len(), 1);
    // 实时跟随：游标之后的，按时间正序
    let (e, _) =
        query(&socket, JournalQuery { after_cursor: Some("s=fake;i=1002".into()), ..q(LogSource::Pppoe) }).await;
    assert_eq!(e.iter().map(|x| x.ts_us / 1_000_000).collect::<Vec<_>>(), vec![1003, 1004]);
    // 关键字不会出现在 journalctl 的参数里，来源是写死的匹配条件
    let l = log(dir.path());
    assert!(l.contains("--unit=ferrite-pppoe.service"), "{l}");
    assert!(!l.contains("pap AUTH"), "{l}");
}

#[tokio::test]
async fn journal_is_redacted_before_it_leaves_the_agent() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    put(dir.path(), PEER, "plugin pppoe.so\nuser \"u@isp\"\npassword \"S3cr3t-Marker\"\n");
    journal(
        dir.path(),
        &[
            entry("pppoe", 1, 7, "pppd", "sent [PAP AuthReq id=0x1 user=\"u@isp\" password=\"S3cr3t-Marker\"]"),
            entry("pppoe", 2, 6, "pppd", "debug dump: S3cr3t-Marker appears raw"),
            entry("panel", 3, 6, "ferrite-panel", r#"{"username":"admin","password":"hunter2","token":"abc"}"#),
        ],
    );
    let (e, _) = query(&socket, q(LogSource::Pppoe)).await;
    let all: String = e.iter().map(|x| x.message.clone()).collect::<Vec<_>>().join("\n");
    assert!(!all.contains("S3cr3t"), "{all}");
    assert!(all.contains("******"), "{all}");
    let (e, _) = query(&socket, q(LogSource::Panel)).await;
    assert!(!e[0].message.contains("hunter2") && !e[0].message.contains("abc"), "{}", e[0].message);
    // 关键字试不出密码（在脱敏后的内容里找）
    for k in ["S3cr3t", "s3cr3t-m", "hunter2"] {
        let (e, _) = query(&socket, JournalQuery { keyword: Some(k.into()), ..q(LogSource::Pppoe) }).await;
        assert!(e.is_empty(), "关键字 {k} 不应命中：{e:?}");
    }
}

#[tokio::test]
async fn journal_query_rejects_anything_outside_the_whitelist() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let bad = [
        r#"{"op":"read_journal","query":{"source":"ssh","max_priority":7,"limit":10}}"#,
        r#"{"op":"read_journal","query":{"source":"kernel","max_priority":7,"limit":10,"unit":"ssh.service"}}"#,
        r#"{"op":"read_journal","query":{"source":"kernel","max_priority":7,"limit":5000}}"#,
        r#"{"op":"read_journal","query":{"source":"kernel","max_priority":9,"limit":10}}"#,
        r#"{"op":"read_journal","query":{"source":"kernel","max_priority":7,"limit":10,"after_cursor":"x --flush"}}"#,
        r#"{"op":"read_journal","query":{"source":"kernel","max_priority":7,"limit":10,"keyword":"a\nb"}}"#,
    ];
    for line in bad {
        let resp = raw(&socket, line).await;
        assert!(resp.contains(r#""status":"error""#), "{line} → {resp}");
    }
    assert!(!log(dir.path()).contains("journalctl"), "被拒的查询不应执行 journalctl");
}

fn apply(mb: Option<u32>) -> AgentRequest {
    AgentRequest::Apply {
        writes: vec![],
        reload: ReloadAction::Journald { spec: JournaldSpec { max_use_mb: mb } },
        request_id: 21,
    }
}

async fn status(socket: &Path) -> (Option<ferrite_proto::PendingInfo>, Option<ferrite_proto::LastOutcome>) {
    match request(socket, &AgentRequest::Status).await {
        AgentResponse::Status { pending, last, .. } => (pending, last),
        other => panic!("{other:?}"),
    }
}

async fn wait_outcome(socket: &Path) -> ferrite_proto::LastOutcome {
    for _ in 0..100 {
        if let (None, Some(last)) = status(socket).await {
            return last;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("等不到结局");
}

#[tokio::test]
async fn journald_cap_apply_confirm_and_current() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    put(dir.path(), "fake-journal-usage", "52428800\n");
    std::fs::create_dir_all(dir.path().join("var/log/journal")).unwrap();
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply(Some(200))).await else { panic!() };
    let conf = read(dir.path(), dropin()).unwrap();
    assert!(conf.contains("SystemMaxUse=200M") && conf.contains("RuntimeMaxUse=200M"), "{conf}");
    assert!(log(dir.path()).contains("systemctl restart systemd-journald.service"));
    let (p, _) = status(&socket).await;
    assert_eq!(p.unwrap().module, ChangeModule::Journald);
    assert_eq!(request(&socket, &AgentRequest::Confirm { change_id, module: None }).await, AgentResponse::Confirmed);
    match request(&socket, &AgentRequest::ReadCurrentJournald).await {
        AgentResponse::CurrentJournald { conf: Some(c), usage_bytes: Some(52_428_800), persistent: true } => {
            assert_eq!(c, conf)
        }
        other => panic!("{other:?}"),
    }
    // 不设上限 = 删掉附加配置
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply(None)).await else { panic!() };
    assert!(read(dir.path(), dropin()).is_none());
    request(&socket, &AgentRequest::Confirm { change_id, module: None }).await;
}

#[tokio::test]
async fn journald_cap_rolls_back_on_timeout_manual_and_health_failure() {
    let (dir, socket) = spawn_agent(Duration::from_millis(300)).await;
    let before = "# 别人之前的内容\n[Journal]\nSystemMaxUse=500M\n";
    put(dir.path(), dropin(), before);

    // 超时
    assert!(matches!(request(&socket, &apply(Some(100))).await, AgentResponse::Applied { .. }));
    let last = wait_outcome(&socket).await;
    assert_eq!((last.kind, last.clean, last.module), (OutcomeKind::RolledBackTimeout, true, ChangeModule::Journald));
    assert_eq!(read(dir.path(), dropin()).as_deref(), Some(before));
    assert!(log(dir.path()).contains("rollback: systemctl restart systemd-journald.service"));

    // 立即回滚
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply(Some(100))).await else { panic!() };
    assert_eq!(request(&socket, &AgentRequest::RollbackNow { change_id, module: None }).await, AgentResponse::RolledBack);
    assert_eq!(read(dir.path(), dropin()).as_deref(), Some(before));

    // 健康检查失败
    put(dir.path(), "fake-health-fail", "");
    let resp = request(&socket, &apply(Some(100))).await;
    assert!(matches!(resp, AgentResponse::ApplyFailed { stage: ApplyStage::Health, rolled_back: true, .. }), "{resp:?}");
    assert_eq!(read(dir.path(), dropin()).as_deref(), Some(before));
}

#[tokio::test]
async fn journald_cap_preflight_and_whitelist() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    // 排在后面的别的附加配置也设了上限 → 我们的设置不会生效，预检拦下
    put(dir.path(), "etc/systemd/journald.conf.d/95-other.conf", "[Journal]\nSystemMaxUse=4G\n");
    let resp = request(&socket, &apply(Some(200))).await;
    let AgentResponse::ApplyFailed { stage: ApplyStage::Preflight, checks, .. } = resp else { panic!("{resp:?}") };
    assert!(checks.iter().any(|c| c.is_fail() && c.detail.contains("95-other.conf")));
    assert!(read(dir.path(), dropin()).is_none());
    std::fs::remove_file(dir.path().join("etc/systemd/journald.conf.d/95-other.conf")).unwrap();

    // 超出范围、夹带文件内容都被拒
    for line in [
        r#"{"op":"apply","writes":[],"reload":{"kind":"journald","spec":{"max_use_mb":10}},"request_id":1}"#,
        r#"{"op":"apply","writes":[],"reload":{"kind":"journald","spec":{"max_use_mb":200,"storage":"none"}},"request_id":1}"#,
        r#"{"op":"apply","writes":[{"file":"wan_network","content":"x"}],"reload":{"kind":"journald","spec":{"max_use_mb":200}},"request_id":1}"#,
    ] {
        let resp = raw(&socket, line).await;
        assert!(resp.contains(r#""status":"error""#), "{line} → {resp}");
    }
    assert!(read(dir.path(), dropin()).is_none());
}

#[tokio::test]
async fn journald_cap_is_mutually_exclusive_with_other_pending_changes() {
    let (dir, socket) = spawn_agent(Duration::from_secs(30)).await;
    let AgentResponse::Applied { change_id, .. } = request(&socket, &apply(Some(200))).await else { panic!() };
    // 别的模块（这里用防火墙）在日志上限待确认期间不能应用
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
        request_id: 22,
    };
    match request(&socket, &fw).await {
        AgentResponse::Error { message } => assert!(message.contains("日志上限"), "{message}"),
        other => panic!("{other:?}"),
    }
    request(&socket, &AgentRequest::Confirm { change_id, module: None }).await;
    let _ = dir;
}
