//! WAN 变更的具体动作：预检、备份、生效、健康检查、回滚。
//!
//! 每种拨号方式能做到的校验程度（写在这里也写进 README，避免夸大）：
//! - 运行环境（三种方式都查）：systemd-networkd 在运行、NetworkManager 没运行、
//!   ifupdown 没有接管这块网卡、网卡确实存在——这些都是调用真实命令查的。
//! - .network 文件：systemd 257（Debian 13）没有离线校验命令，应用前只能做语义校验；
//!   应用后检查 networkd 日志里有没有针对这个文件的解析警告，再看接口是否进入 configured。
//! - PPPoE：应用前用 `pppd file <候选文件> dryrun` 让真实 pppd 解析全部选项并加载插件；
//!   拨号服务的 unit 用 `systemd-analyze verify` 校验；应用后等 ppp 接口真正拿到 IPv4 地址。
//!   账号密码是否正确只有真的拨号才知道，所以密码错误会表现为“健康检查超时 → 自动回滚”。

use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use ferrite_proto::{Check, CheckOutcome, PPPOE_IFNAME};
use serde::{Deserialize, Serialize};

use crate::{
    config::{AgentConfig, PPPOE_UNIT, UNIT_NAME},
    executor::{self, fake_log, run},
    validate::{WanPlan, redact},
};

pub(crate) const CMD_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(500);
const NETWORK_FILE_NAME: &str = "10-ferrite-wan.network";

fn check(name: &str, outcome: CheckOutcome, detail: impl Into<String>) -> Check {
    Check { name: name.to_string(), outcome, detail: detail.into() }
}
pub(crate) fn pass(name: &str, detail: impl Into<String>) -> Check {
    check(name, CheckOutcome::Pass, detail)
}
pub(crate) fn fail(name: &str, detail: impl Into<String>) -> Check {
    check(name, CheckOutcome::Fail, detail)
}
pub(crate) fn skipped(name: &str, detail: impl Into<String>) -> Check {
    check(name, CheckOutcome::Skipped, detail)
}

// ───────────── 备份 ─────────────

/// 一个受控路径在变更前的样子。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileBackup {
    pub path: PathBuf,
    pub mode: u32,
    /// None 表示变更前这个文件不存在（回滚时删除它）
    pub previous: Option<String>,
}

/// 回滚所需的全部信息，会持久化到磁盘（0600），agent 重启后也能回滚。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub files: Vec<FileBackup>,
    pub unit_was_enabled: bool,
    pub unit_was_active: bool,
    /// 回滚时需要重新配置的网卡：新网卡 + 原配置里的网卡
    pub ifaces: Vec<String>,
    /// 输出打码用（新旧 PPPoE 密码）
    pub secrets: Vec<String>,
}

/// 本次变更要写成的样子：(路径, 权限, 新内容；None 表示删除)。
pub fn targets(cfg: &AgentConfig, plan: &WanPlan) -> Vec<(PathBuf, u32, Option<String>)> {
    let (net_path, net_mode) = cfg.managed_path(ferrite_proto::ManagedFile::WanNetwork);
    let (peer_path, peer_mode) = cfg.managed_path(ferrite_proto::ManagedFile::WanPppPeer);
    vec![
        (net_path, net_mode, Some(plan.network.clone())),
        // 非 PPPoE 时删掉 peer 文件（里面有密码，没用了就别留着）和拨号服务
        (peer_path, peer_mode, plan.peer.clone()),
        (cfg.unit_path(), 0o644, plan.pppoe.then(|| PPPOE_UNIT.to_string())),
    ]
}

pub(crate) fn names_in(network: &str) -> impl Iterator<Item = &str> {
    network.lines().filter_map(|l| l.trim().strip_prefix("Name="))
}

fn password_in(peer: &str) -> Option<String> {
    let line = peer.lines().find_map(|l| l.strip_prefix("password "))?;
    let inner = line.strip_prefix('"')?.strip_suffix('"')?;
    Some(inner.replace("\\\"", "\"").replace("\\\\", "\\"))
}

pub async fn capture(cfg: &AgentConfig, plan: &WanPlan) -> std::io::Result<Snapshot> {
    let mut files = Vec::new();
    let mut ifaces = vec![plan.iface.clone()];
    let mut secrets = plan.secrets.clone();
    for (path, mode, _) in targets(cfg, plan) {
        let previous = executor::read_if_exists(&path).await?;
        if let Some(prev) = &previous {
            for n in names_in(prev) {
                if !ifaces.iter().any(|i| i == n) && crate::validate::valid_iface_name(n) {
                    ifaces.push(n.to_string());
                }
            }
            secrets.extend(password_in(prev));
        }
        files.push(FileBackup { path, mode, previous });
    }
    let (unit_was_enabled, unit_was_active) = unit_snapshot(cfg, UNIT_NAME, &cfg.unit_path()).await;
    Ok(Snapshot { files, unit_was_enabled, unit_was_active, ifaces, secrets })
}

/// 应用前记下服务状态：(是否 enable, 回滚后是否应该让它运行)。
/// 假执行模式：应用时一定会 enable + restart，所以用 unit 文件是否存在来模拟；
/// 另外可以放哨兵文件 `fake-state-<unit>`（内容是 ActiveState，比如 activating）模拟别的状态。
pub(crate) async fn unit_snapshot(cfg: &AgentConfig, unit: &str, unit_path: &Path) -> (bool, bool) {
    if cfg.fake.is_some() {
        let exists = unit_path.exists();
        let state = match std::fs::read_to_string(cfg.root.join(format!("fake-state-{unit}"))) {
            Ok(s) => s.trim().to_string(),
            Err(_) => (if exists { "active" } else { "inactive" }).to_string(),
        };
        return (exists, should_be_running(&state));
    }
    let enabled = run("systemctl", &["is-enabled", "--quiet", unit], CMD_TIMEOUT).await.ok;
    let state = run("systemctl", &["show", "-p", "ActiveState", "--value", unit], CMD_TIMEOUT).await;
    (enabled, should_be_running(state.stdout.trim()))
}

/// 应用前服务处于这个 ActiveState 时，回滚后是否应该让它运行。
/// activating 也算：Restart=on-failure 的服务启动失败后会处在“等几秒重试”（activating / auto-restart），
/// 它本来就是要运行的。如果当成“没在运行”，回滚会把它停掉、打断 systemd 的自动重试，
/// 导致原因消除后（端口释放、拨号恢复）服务再也不会自己起来——虚拟机 P 节实测发现。
pub(crate) fn should_be_running(active_state: &str) -> bool {
    matches!(active_state, "active" | "activating" | "reloading" | "refreshing")
}

// ───────────── 读取现状（预览 diff 的对比基准） ─────────────

/// 读文件的大小上限：受控文件正常只有几百字节，被人塞了大文件也不至于撑爆内存
const MAX_READ: u64 = 64 * 1024;

pub(crate) async fn read_limited(path: &Path) -> Option<String> {
    let meta = tokio::fs::metadata(path).await.ok()?;
    if meta.len() > MAX_READ {
        return Some(format!("# （文件有 {} 字节，过大，不显示内容）\n", meta.len()));
    }
    let bytes = tokio::fs::read(path).await.ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// 从 peer 文件里取密码。手工改过的文件格式可能不规范（多空格、不加引号），尽量宽松地认。
fn disk_password(peer: &str) -> Option<String> {
    peer.lines().find_map(|l| {
        let mut parts = l.trim().splitn(2, char::is_whitespace);
        (parts.next()? == "password").then_some(())?;
        let v = parts.next()?.trim();
        Some(crate::validate::parse_quoted(v).unwrap_or_else(|| v.to_string()))
    })
}

/// 已应用的 WAN 接口：物理网卡（.network 的 `Name=`、peer 文件的 `nic-…`），PPPoE 时再加拨号接口。
/// 防火墙和 IPv6 据此交叉核对，panel 被攻破也不能把 WAN 设成信任口或 IPv6 的 WAN 换成局域网口。
pub(crate) async fn applied_ifaces(cfg: &AgentConfig) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    if let Some(net) = read_limited(&cfg.managed_path(ferrite_proto::ManagedFile::WanNetwork).0).await {
        out.extend(net.lines().filter_map(|l| l.trim().strip_prefix("Name=")).flat_map(str::split_whitespace).map(str::to_string));
    }
    let peer = read_limited(&cfg.managed_path(ferrite_proto::ManagedFile::WanPppPeer).0).await;
    let pppoe = peer.is_some() && cfg.unit_path().exists();
    if let Some(peer) = peer.filter(|_| pppoe) {
        out.extend(peer.lines().filter_map(|l| l.trim().strip_prefix("nic-")).map(str::to_string));
        out.push(PPPOE_IFNAME.to_string());
    }
    out.sort();
    out.dedup();
    (out, pppoe)
}

/// 磁盘上当前生效的秘密（PPPoE 密码），读系统日志时据此精确打码。
pub(crate) async fn current_secrets(cfg: &AgentConfig) -> Vec<String> {
    let (peer, _) = cfg.managed_path(ferrite_proto::ManagedFile::WanPppPeer);
    read_limited(&peer).await.as_deref().and_then(disk_password).into_iter().collect()
}

/// 把 `password ...` 整行换成掩码；其它地方若出现密码原文（比如手工写的注释）也一并打码。
fn mask_peer(peer: &str, secrets: &[String]) -> String {
    let masked: Vec<String> = peer
        .lines()
        .map(|l| {
            if l.split_whitespace().next() == Some("password") {
                "password \"******\"".to_string()
            } else {
                l.to_string()
            }
        })
        .collect();
    let mut out = masked.join("\n");
    if peer.ends_with('\n') {
        out.push('\n');
    }
    redact(&out, secrets)
}

/// 读取受控文件的现状。磁盘上的密码绝不原样交出去，只回答它和候选密码是否相同。
pub async fn read_current(cfg: &AgentConfig, candidate: Option<&str>) -> (Option<String>, Option<String>, Option<bool>) {
    let (net_path, _) = cfg.managed_path(ferrite_proto::ManagedFile::WanNetwork);
    let (peer_path, _) = cfg.managed_path(ferrite_proto::ManagedFile::WanPppPeer);
    let network = read_limited(&net_path).await;
    let Some(peer) = read_limited(&peer_path).await else { return (network, None, None) };
    let disk_pw = disk_password(&peer);
    let matches = match (&disk_pw, candidate) {
        (Some(d), Some(c)) => Some(d == c),
        _ => None,
    };
    let secrets: Vec<String> = disk_pw.into_iter().chain(candidate.map(str::to_string)).collect();
    (network, Some(mask_peer(&peer, &secrets)), matches)
}

// ───────────── 预检 ─────────────

pub(crate) const NETWORKD_SYNTAX: &str = ".network 语法校验";
pub(crate) const NETWORKD_SYNTAX_NOTE: &str = "systemd 257（Debian 13）没有官方的 .network 离线校验命令（networkctl verify 仍是未合并的上游 PR），\
     应用前只能做语义校验；应用后会检查 networkd 日志里的解析警告和接口状态，不对就立即回滚";

pub async fn preflight(cfg: &AgentConfig, plan: &WanPlan) -> Vec<Check> {
    if cfg.fake.is_some() {
        return fake_preflight(cfg, plan).await;
    }
    let mut checks = env_checks().await;
    let iface = plan.iface.as_str();
    checks.push(ifupdown_check(iface).await);
    checks.push(iface_exists_check(iface).await);
    checks.push(not_lan_member_check(cfg, iface).await);
    checks.push(skipped(NETWORKD_SYNTAX, NETWORKD_SYNTAX_NOTE));

    if plan.pppoe {
        checks.extend(pppoe_preflight(cfg, plan).await);
    }
    checks
}

/// 运行环境：networkd 在跑、NetworkManager 没跑（WAN、LAN 共用）。
pub(crate) async fn env_checks() -> Vec<Check> {
    let mut checks = Vec::new();
    let r = run("systemctl", &["is-active", "--quiet", "systemd-networkd"], CMD_TIMEOUT).await;
    checks.push(if r.ok {
        pass("systemd-networkd 正在运行", "")
    } else {
        fail(
            "systemd-networkd 正在运行",
            "systemd-networkd 没有运行。Ferrite 只用 networkd 管理网络，请先执行 systemctl enable --now systemd-networkd",
        )
    });

    let r = run("systemctl", &["is-active", "--quiet", "NetworkManager"], CMD_TIMEOUT).await;
    checks.push(if r.ok {
        fail("NetworkManager 未运行", "NetworkManager 正在运行，会和 networkd 抢网卡；请先停用它")
    } else {
        pass("NetworkManager 未运行", "")
    });
    checks
}

/// ifupdown：ifquery 对 /etc/network/interfaces 里定义过的网卡返回 0
pub(crate) async fn ifupdown_check(iface: &str) -> Check {
    if !Path::new("/usr/sbin/ifquery").exists() && !Path::new("/sbin/ifquery").exists() {
        pass("ifupdown 未接管该网卡", "未安装 ifupdown")
    } else if run("ifquery", &[iface], CMD_TIMEOUT).await.ok {
        fail(
            "ifupdown 未接管该网卡",
            format!("{iface} 在 /etc/network/interfaces 里有配置，会和 networkd 冲突；请先从该文件里删掉 {iface} 的配置"),
        )
    } else {
        pass("ifupdown 未接管该网卡", format!("/etc/network/interfaces 里没有 {iface}"))
    }
}

pub(crate) async fn iface_exists_check(iface: &str) -> Check {
    let r = run("ip", &["link", "show", "dev", iface], CMD_TIMEOUT).await;
    if r.ok { pass("网卡存在", iface) } else { fail("网卡存在", format!("找不到网卡 {iface}，应用后必然失败")) }
}

/// WAN 网卡不能是 LAN 网桥的成员（读磁盘上 Ferrite 的 LAN 配置判断）。
async fn not_lan_member_check(cfg: &AgentConfig, iface: &str) -> Check {
    let name = "没有被 LAN 网桥占用";
    if crate::lan_ops::members_on_disk(cfg).await.iter().any(|m| m == iface) {
        fail(name, format!("{iface} 已经是 LAN 网桥 {} 的成员，请先在 LAN 页面里把它移出网桥", ferrite_proto::LAN_BRIDGE))
    } else {
        pass(name, "")
    }
}

async fn pppoe_preflight(cfg: &AgentConfig, plan: &WanPlan) -> Vec<Check> {
    let mut checks = Vec::new();
    if !Path::new("/usr/sbin/pppd").exists() {
        checks.push(fail("pppd 已安装", "没有找到 /usr/sbin/pppd，请先安装：apt install ppp"));
        return checks;
    }
    checks.push(pass("pppd 已安装", ""));

    // 每次预检用自己独立的临时目录：预览和应用可能同时在跑，共用文件名会互相覆盖——
    // 那样应用前的预检可能校验的是另一份配置。
    let work = match PreflightDir::create(&cfg.run_dir).await {
        Ok(w) => w,
        Err(e) => {
            checks.push(fail("pppd dryrun 校验", format!("无法创建临时目录: {e}")));
            return checks;
        }
    };

    // pppd dryrun：真实 pppd 解析全部选项、加载 pppoe.so 插件、检查取值，然后退出，不会拨号
    let peer_tmp = work.path.join("peer");
    let peer = plan.peer.as_deref().unwrap_or_default();
    match executor::write_or_remove(&peer_tmp, Some(peer), 0o600).await {
        Err(e) => checks.push(fail("pppd dryrun 校验", format!("写临时文件失败: {e}"))),
        Ok(()) => {
            let path = peer_tmp.to_string_lossy().into_owned();
            let r = run("/usr/sbin/pppd", &["file", &path, "dryrun"], CMD_TIMEOUT).await;
            let out = redact(&r.tail(15), &plan.secrets);
            checks.push(if r.ok {
                pass("pppd dryrun 校验", "pppd 成功解析了全部选项")
            } else {
                fail("pppd dryrun 校验", format!("pppd 退出码 {:?}：\n{out}", r.code))
            });
        }
    }

    // 拨号服务的 unit：systemd 官方校验工具（也会检查 ExecStart 指向的程序是否存在）
    let unit_tmp = work.path.join(UNIT_NAME);
    match executor::write_or_remove(&unit_tmp, Some(PPPOE_UNIT), 0o644).await {
        Err(e) => checks.push(fail("systemd-analyze verify", format!("写临时文件失败: {e}"))),
        Ok(()) => {
            let path = unit_tmp.to_string_lossy().into_owned();
            let r = run("systemd-analyze", &["verify", &path], CMD_TIMEOUT).await;
            checks.push(if r.ok {
                pass("systemd-analyze verify", UNIT_NAME)
            } else {
                fail("systemd-analyze verify", r.tail(15))
            });
        }
    }
    work.remove().await;
    checks
}

/// 一次预检专用的临时目录（0700），用完即删。
pub struct PreflightDir {
    pub path: PathBuf,
}

impl PreflightDir {
    pub async fn create(run_dir: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        tokio::fs::create_dir_all(run_dir).await?;
        tokio::fs::set_permissions(run_dir, std::fs::Permissions::from_mode(0o700)).await?;
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = run_dir.join(format!("pf-{}-{n}", std::process::id()));
        // create_dir（不是 create_dir_all）：目录已存在就报错，保证独占
        tokio::fs::create_dir(&path).await?;
        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).await?;
        Ok(Self { path })
    }

    pub async fn remove(self) {
        let _ = tokio::fs::remove_dir_all(&self.path).await;
    }
}

async fn fake_preflight(cfg: &AgentConfig, plan: &WanPlan) -> Vec<Check> {
    fake_log(&cfg.root, &format!("preflight iface={} pppoe={}", plan.iface, plan.pppoe)).await;
    let note = "开发模式：未执行真实工具";
    let mut checks = vec![
        skipped("systemd-networkd 正在运行", note),
        skipped("NetworkManager 未运行", note),
        skipped("ifupdown 未接管该网卡", note),
        skipped("网卡存在", note),
        skipped(NETWORKD_SYNTAX, NETWORKD_SYNTAX_NOTE),
    ];
    if plan.pppoe {
        checks.push(skipped("pppd dryrun 校验", note));
        checks.push(skipped("systemd-analyze verify", note));
    }
    // 只读磁盘的检查在开发模式下也能真做；为了不改变开发模式下“全部跳过”的输出，只在冲突时报告
    let conflict = not_lan_member_check(cfg, &plan.iface).await;
    if conflict.is_fail() {
        checks.push(conflict);
    }
    if cfg.fake_flag("fake-preflight-fail") {
        checks.push(fail("（开发模式模拟）预检失败", "存在哨兵文件 fake-preflight-fail"));
    }
    checks
}

// ───────────── 生效 ─────────────

/// 写文件之前要做的事：切离 PPPoE 时，必须在删掉 unit 文件之前先停用服务，
/// 否则 systemctl disable 找不到 unit 文件，会留下失效的开机自启链接。
pub async fn before_write(cfg: &AgentConfig, plan: &WanPlan, snap: &Snapshot) {
    let unit_exists = snap.files.iter().any(|f| f.path == cfg.unit_path() && f.previous.is_some());
    if !plan.pppoe && unit_exists {
        if cfg.fake.is_some() {
            fake_log(&cfg.root, &format!("systemctl disable --now {UNIT_NAME}")).await;
        } else {
            let _ = run("systemctl", &["disable", "--now", UNIT_NAME], CMD_TIMEOUT).await;
        }
    }
}

/// 写完文件后让配置生效。返回 Err 时调用方会立即回滚。
pub async fn activate(cfg: &AgentConfig, plan: &WanPlan) -> Result<(), String> {
    let iface = plan.iface.as_str();
    let mut steps: Vec<Vec<&str>> = vec![
        vec!["systemctl", "daemon-reload"],
        vec!["networkctl", "reload"],
        vec!["networkctl", "reconfigure", iface],
    ];
    if plan.pppoe {
        steps.push(vec!["systemctl", "enable", UNIT_NAME]);
        steps.push(vec!["systemctl", "restart", UNIT_NAME]);
    }
    for step in steps {
        if cfg.fake.is_some() {
            fake_log(&cfg.root, &step.join(" ")).await;
            continue;
        }
        let r = run(step[0], &step[1..], CMD_TIMEOUT).await;
        if !r.ok {
            return Err(format!("`{}` 执行失败：{}", step.join(" "), redact(&r.tail(10), &plan.secrets)));
        }
    }
    Ok(())
}

// ───────────── 健康检查 ─────────────

/// 解析 `networkctl list --no-legend` 的输出，取指定网卡的 (OPERATIONAL, SETUP) 两列。
/// 列格式：IDX LINK TYPE OPERATIONAL SETUP
pub fn parse_link_state(list_output: &str, iface: &str) -> Option<(String, String)> {
    list_output.lines().find_map(|l| {
        let cols: Vec<&str> = l.split_whitespace().collect();
        (cols.len() >= 5 && cols[1] == iface).then(|| (cols[3].to_string(), cols[4].to_string()))
    })
}

/// 从 networkd 日志里挑出针对 Ferrite 配置文件的解析警告（形如 `xxx.network:7: Unknown key ..., ignoring`）。
pub fn parse_journal_warnings(journal: &str) -> Vec<String> {
    journal_warnings_for(journal, &[NETWORK_FILE_NAME])
}

/// 同上，可指定多个文件名。
pub fn journal_warnings_for(journal: &str, files: &[&str]) -> Vec<String> {
    journal
        .lines()
        .filter(|l| files.iter().any(|f| l.contains(&format!("{f}:"))))
        .map(str::to_string)
        .collect()
}

/// 等网卡进入 networkd 的 configured 状态；failed 立即判定失败。
pub(crate) async fn wait_link_configured(iface: &str, timeout: Duration) -> Check {
    let name = "网卡进入 configured 状态";
    let start = Instant::now();
    let mut last = String::from("（没有读到状态）");
    loop {
        let r = run("networkctl", &["list", "--no-legend", "--no-pager"], CMD_TIMEOUT).await;
        if let Some((oper, setup)) = parse_link_state(&r.stdout, iface) {
            last = format!("operational={oper} setup={setup}");
            match setup.as_str() {
                "configured" => return pass(name, last),
                "failed" => return fail(name, format!("networkd 报告配置失败：{last}")),
                _ => {}
            }
        }
        if start.elapsed() >= timeout {
            return fail(name, format!("{} 秒内没有完成配置，最后状态：{last}", timeout.as_secs()));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

pub async fn health(cfg: &AgentConfig, plan: &WanPlan, since_unix_secs: i64) -> Vec<Check> {
    if cfg.fake.is_some() {
        fake_log(&cfg.root, "health-check").await;
        // 模拟“拨号很慢”：文件内容是毫秒数（空文件按 1000ms），用来测试应用进行到一半时的断电、断线
        if let Ok(s) = std::fs::read_to_string(cfg.root.join("fake-health-slow")) {
            let ms = s.trim().parse().unwrap_or(1000);
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
        if cfg.fake_flag("fake-health-fail") {
            return vec![fail("（开发模式模拟）网卡进入 configured 状态", "存在哨兵文件 fake-health-fail")];
        }
        return vec![pass("健康检查", "开发模式：未检查真实接口")];
    }

    let mut checks = Vec::new();
    let since = format!("@{since_unix_secs}");

    // 1. networkd 有没有对我们的文件报解析警告（未知键、非法取值都会被 networkd 忽略并记一行日志）
    let j = run("journalctl", &["-u", "systemd-networkd", "--since", &since, "--no-pager", "-o", "cat"], CMD_TIMEOUT).await;
    if !j.ok {
        checks.push(skipped("networkd 解析警告", format!("无法读取日志：{}", j.tail(3))));
    } else {
        let warnings = parse_journal_warnings(&j.stdout);
        checks.push(if warnings.is_empty() {
            pass("networkd 解析警告", "没有针对该配置文件的警告")
        } else {
            fail("networkd 解析警告", warnings.join("\n"))
        });
        if checks.last().is_some_and(Check::is_fail) {
            return checks;
        }
    }

    // 2. 物理网卡（PPPoE 下只是把链路拉起来）
    let link = wait_link_configured(&plan.iface, cfg.link_timeout).await;
    let link_failed = link.is_fail();
    checks.push(link);
    if link_failed || !plan.pppoe {
        return checks;
    }

    // 3. PPPoE：等 ppp 接口拿到 IPv4 地址才算拨号成功
    let name = "PPPoE 拨号成功并获得 IPv4 地址";
    let start = Instant::now();
    loop {
        let r = run("ip", &["-4", "-o", "addr", "show", "dev", PPPOE_IFNAME], CMD_TIMEOUT).await;
        if let Some(addr) = r.stdout.split_whitespace().skip_while(|w| *w != "inet").nth(1) {
            checks.push(pass(name, format!("{PPPOE_IFNAME} 获得地址 {addr}")));
            return checks;
        }
        if start.elapsed() >= cfg.pppoe_timeout {
            let log = run(
                "journalctl",
                &["-u", UNIT_NAME, "--since", &since, "--no-pager", "-o", "cat", "-n", "30"],
                CMD_TIMEOUT,
            )
            .await;
            checks.push(fail(
                name,
                format!(
                    "{} 秒内没有拨通（账号密码错误、网线没接、运营商无响应都会这样）。拨号日志：\n{}",
                    cfg.pppoe_timeout.as_secs(),
                    redact(&log.tail(30), &plan.secrets)
                ),
            ));
            return checks;
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

// ───────────── 回滚 ─────────────

/// 把文件和服务恢复到变更前。返回 (文件是否全部恢复, 过程中遇到的问题)。
pub async fn rollback(cfg: &AgentConfig, snap: &Snapshot) -> (bool, Vec<String>) {
    let mut problems = Vec::new();
    let fake = cfg.fake.is_some();
    let unit_exists_now = cfg.unit_path().exists();

    // 1. 先停掉（可能正在运行的）新拨号服务；unit 文件可能马上要被删，所以要趁现在
    if unit_exists_now {
        if fake {
            fake_log(&cfg.root, &format!("rollback: systemctl disable --now {UNIT_NAME}")).await;
        } else {
            let _ = run("systemctl", &["disable", "--now", UNIT_NAME], CMD_TIMEOUT).await;
        }
    }

    // 2. 恢复文件（这一步失败才算“没回滚成功”）
    let mut files_ok = true;
    for f in &snap.files {
        if let Err(e) = executor::write_or_remove(&f.path, f.previous.as_deref(), f.mode).await {
            files_ok = false;
            problems.push(format!("恢复 {} 失败: {e}", f.path.display()));
        }
    }

    // 3. 让恢复后的配置生效
    let mut steps: Vec<Vec<String>> =
        vec![vec!["systemctl".into(), "daemon-reload".into()], vec!["networkctl".into(), "reload".into()]];
    for iface in &snap.ifaces {
        steps.push(vec!["networkctl".into(), "reconfigure".into(), iface.clone()]);
    }
    if snap.unit_was_enabled {
        steps.push(vec!["systemctl".into(), "enable".into(), UNIT_NAME.into()]);
    }
    if snap.unit_was_active {
        steps.push(vec!["systemctl".into(), "restart".into(), UNIT_NAME.into()]);
    }
    for step in steps {
        if fake {
            fake_log(&cfg.root, &format!("rollback: {}", step.join(" "))).await;
            continue;
        }
        let args: Vec<&str> = step[1..].iter().map(String::as_str).collect();
        let r = run(&step[0], &args, CMD_TIMEOUT).await;
        if !r.ok {
            problems.push(format!("`{}` 失败：{}", step.join(" "), redact(&r.tail(5), &snap.secrets)));
        }
    }
    (files_ok, problems)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_password_and_masking_handle_messy_manual_edits() {
        let peer = "user \"u\"\npassword   \"a\\\"b\"\n# 旧密码是 a\"b\n";
        assert_eq!(disk_password(peer).as_deref(), Some("a\"b"));
        assert_eq!(disk_password("password plainpw\n").as_deref(), Some("plainpw"));
        assert_eq!(disk_password("passwordx \"no\"\n"), None, "前缀相同的别的选项不算");
        let masked = mask_peer(peer, &["a\"b".to_string()]);
        assert!(!masked.contains("a\"b") && !masked.contains("a\\\"b"), "{masked}");
        assert!(masked.contains("password \"******\"") && masked.ends_with('\n'));
    }

    #[tokio::test]
    async fn concurrent_preflights_get_separate_private_dirs() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::TempDir::new().unwrap();
        let run_dir = root.path().join("run");
        let (a, b) = tokio::join!(PreflightDir::create(&run_dir), PreflightDir::create(&run_dir));
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_ne!(a.path, b.path, "两次预检不能共用临时目录");
        assert_eq!(std::fs::metadata(&a.path).unwrap().permissions().mode() & 0o777, 0o700);
        let p = a.path.clone();
        a.remove().await;
        assert!(!p.exists() && b.path.exists(), "删自己的目录不能影响别人");
    }

    #[test]
    fn parses_networkctl_list_rows() {
        let out = "  1 lo     loopback carrier     unmanaged\n  2 eth0   ether    routable    configured\n  3 wan0   ether    no-carrier  configuring\n";
        assert_eq!(parse_link_state(out, "eth0"), Some(("routable".into(), "configured".into())));
        assert_eq!(parse_link_state(out, "wan0"), Some(("no-carrier".into(), "configuring".into())));
        assert_eq!(parse_link_state(out, "eth9"), None);
    }

    #[test]
    fn journal_warnings_only_match_our_file_diagnostics() {
        let j = "wan0: Configuring with /etc/systemd/network/10-ferrite-wan.network.\n\
                 /etc/systemd/network/10-ferrite-wan.network:7: Unknown key name 'Foo' in section 'Network', ignoring.\n\
                 /etc/systemd/network/50-other.network:3: Unknown key, ignoring.\n";
        let w = parse_journal_warnings(j);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains(":7:"));
    }

    #[test]
    fn extracts_password_for_redaction() {
        assert_eq!(password_in("user \"u\"\npassword \"a\\\"b\"\n").as_deref(), Some("a\"b"));
        assert_eq!(password_in("noauth\n"), None);
    }
}

#[cfg(test)]
mod service_state_tests {
    use super::should_be_running;

    /// systemctl show -p ActiveState 的各种取值
    #[test]
    fn retrying_or_reloading_service_counts_as_should_run() {
        for s in ["active", "activating", "reloading", "refreshing"] {
            assert!(should_be_running(s), "{s}");
        }
        for s in ["inactive", "failed", "deactivating", "maintenance", ""] {
            assert!(!should_be_running(s), "{s}");
        }
    }
}
