//! WAN 配置接口，走完整条核心流水线：
//! 渲染原生配置 → 预检（语义 + agent 真实工具）→ 预览 diff → 用户点应用 →
//! agent 原子写入 + 生效 + 健康检查（失败立即回滚）→ 30 秒未确认自动回滚。
//!
//! 保存和应用是两个独立动作：
//! - 保存：只把表单写进 panel 自己的 wan.toml（0600），不碰系统；每次保存生成新的版本号；
//! - 应用：把“已保存”的配置交给 agent 真正生效，必须显式带上风险确认，
//!   并带上用户预览时看到的版本号——期间被别处改过就拒绝，不会应用一份没预览过的配置。
//!
//! 和 agent 对账：应用前先把“请求号 + 渲染结果”记进数据库，再发请求；agent 把请求号带进
//! 待确认状态和结局里。所以就算应用途中浏览器断开、请求超时、panel 重启，
//! 之后查状态时也能对上账，“已生效 / 已保存尚未应用”的提示不会错。

use std::{net::SocketAddr, path::PathBuf};

use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    routing::{get, post},
};
use ferrite_core::wan::{self, Issue, Rendered, WanConfig};
use ferrite_proto::{
    AgentRequest, AgentResponse, ApplyStage, ChangeModule, Check, FileWrite, LastOutcome, ManagedFile, PendingInfo,
    ReloadAction,
};
use serde::{Deserialize, Serialize};

use crate::{
    agent_client,
    auth::{AuthedUser, audit, new_token},
    changes::{self, AgentStatus, PendingRecord, WAN, agent_status, load_json, new_request_id, store_json},
    config::Config,
    db::{self, Db},
    error::ApiError,
    state::AppState,
};

const MODULE_APPLIED: &str = WAN.applied_key;
const MODULE_PENDING: &str = WAN.pending_key;
const MODULE_SAVED_REV: &str = "wan_saved_rev";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/config", get(get_config))
        .route("/interfaces", get(interfaces))
        .route("/preview", post(preview))
        .route("/save", post(save))
        .route("/apply", post(apply))
        .route("/confirm", post(confirm))
        .route("/rollback-now", post(rollback_now))
        .route("/status", get(status))
}

// ───────────── 意图配置文件（wan.toml） ─────────────

fn wan_toml_path(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("config/wan.toml")
}

/// 解析 wan.toml。报错信息里只留行号，不带原文：
/// toml 的报错默认会引用出错的那一行，而那一行可能就是 PPPoE 密码。
pub(crate) fn parse_saved(text: &str) -> Result<WanConfig, ApiError> {
    WanConfig::from_toml(text).map_err(|e| {
        let line = e.span().map(|s| text[..s.start.min(text.len())].lines().count().max(1));
        ApiError::Internal(format!("wan.toml 格式损坏（第 {} 行附近），请重新保存 WAN 配置", line.unwrap_or(0)))
    })
}

pub(crate) async fn load_saved(cfg: &Config) -> Result<Option<WanConfig>, ApiError> {
    match tokio::fs::read_to_string(wan_toml_path(cfg)).await {
        Ok(s) => parse_saved(&s).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ApiError::Internal(format!("读取 wan.toml 失败: {e}"))),
    }
}

/// 原子写入 wan.toml：独占创建的临时文件（0600，里面可能有 PPPoE 密码）+ fsync + rename。
/// 调用方必须持有 wan_save_lock。
async fn store_saved(cfg: &Config, wan: &WanConfig) -> Result<(), ApiError> {
    let text = wan.to_toml().map_err(|e| ApiError::Internal(format!("序列化 wan.toml 失败: {e}")))?;
    write_private_atomic(&wan_toml_path(cfg), &text).await.map_err(|e| ApiError::Internal(format!("写入 wan.toml 失败: {e}")))
}

/// 原子写入面板自己的配置文件：独占创建的临时文件（0600）+ fsync + rename + 目录 fsync。
pub(crate) async fn write_private_atomic(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let dir = path.parent().expect("配置文件一定有上级目录").to_path_buf();
    tokio::fs::create_dir_all(&dir).await?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp = dir.join(format!(".{name}.{}.tmp", new_token()));
    let result = async {
        let mut f = tokio::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).await?;
        f.write_all(text.as_bytes()).await?;
        f.sync_all().await?;
        drop(f);
        tokio::fs::rename(&tmp, &path).await?;
        let d = dir.clone();
        tokio::task::spawn_blocking(move || std::fs::File::open(&d)?.sync_all()).await.map_err(std::io::Error::other)?
    }
    .await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&tmp).await;
    }
    result
}

/// WAN 的语义校验，外加跨模块检查：WAN 不能用已经挂在 LAN 网桥上的网口。
async fn validate_with_lan(st: &AppState, cfg: &WanConfig, known: &[String]) -> Result<Vec<Issue>, ApiError> {
    let mut issues = wan::validate(cfg, known);
    if crate::api_lan::saved_members(&st.cfg).await?.iter().any(|m| m == cfg.iface()) {
        issues.push(Issue {
            level: wan::IssueLevel::Error,
            message: format!("{} 已经挂在 LAN 网桥上，LAN 和 WAN 不能用同一块网卡", cfg.iface()),
        });
    }
    if crate::api_firewall::saved_trusted(&st.cfg).await?.iter().any(|t| t == cfg.iface()) {
        issues.push(Issue {
            level: wan::IssueLevel::Error,
            message: format!("{} 在防火墙的信任网口里，做 WAN 会对外网敞开路由器，请先到防火墙页移除", cfg.iface()),
        });
    }
    Ok(issues)
}

/// 前端提交的 PPPoE 密码留空 = “不修改”，沿用已保存的密码。
fn merge_password(mut input: WanConfig, saved: Option<&WanConfig>) -> WanConfig {
    if let (WanConfig::Pppoe { password, .. }, Some(WanConfig::Pppoe { password: old, .. })) = (&mut input, saved)
        && password.is_empty() {
            password.clone_from(old);
        }
    input
}

// ───────────── 生效快照（module_state 表，记账逻辑见 changes.rs） ─────────────

async fn saved_revision(db: &Db) -> Result<Option<String>, ApiError> {
    db::get_module_state(db, MODULE_SAVED_REV).await
}

/// 把 WanConfig 渲染结果映射成 agent 协议里的受控文件 + 动作。
fn to_agent_parts(cfg: &WanConfig) -> (Rendered, Vec<FileWrite>, ReloadAction) {
    let rendered = wan::render(cfg);
    let mut writes = vec![FileWrite { file: ManagedFile::WanNetwork, content: rendered.network.clone() }];
    if let Some(peer) = &rendered.ppp_peer {
        writes.push(FileWrite { file: ManagedFile::WanPppPeer, content: peer.clone() });
    }
    let reload = ReloadAction::Wan { iface: cfg.iface().to_string(), pppoe: cfg.is_pppoe() };
    (rendered, writes, reload)
}

/// 磁盘上受控文件的现状（agent 读取，密码已打码）。
struct DiskState {
    rendered: Rendered,
    /// 磁盘上的密码和候选密码是否相同（agent 比较，panel 拿不到磁盘上的密码）
    password_matches: Option<bool>,
}

async fn read_disk(st: &AppState, candidate_password: Option<&str>) -> Result<DiskState, ApiError> {
    let req = AgentRequest::ReadCurrent { candidate_password: candidate_password.map(str::to_string) };
    match agent_client::send(&st.cfg.agent_socket, &req).await? {
        AgentResponse::Current { network, ppp_peer, password_matches } => {
            Ok(DiskState { rendered: Rendered { network: network.unwrap_or_default(), ppp_peer }, password_matches })
        }
        other => Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    }
}

fn pppoe_password(cfg: &WanConfig) -> Option<&str> {
    match cfg {
        WanConfig::Pppoe { password, .. } => Some(password),
        _ => None,
    }
}

/// 渲染结果是否就是磁盘上的现状。
fn matches_disk(new: &Rendered, disk: &DiskState) -> bool {
    if new.network != disk.rendered.network {
        return false;
    }
    match (&new.ppp_peer, &disk.rendered.ppp_peer) {
        (None, None) => true,
        (Some(n), Some(d)) => wan::same_ignoring_password(n, d) && disk.password_matches == Some(true),
        _ => false,
    }
}

/// diff / “尚未应用”判断的对比基准
#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Baseline {
    /// agent 读取的磁盘真实文件
    Disk,
    /// agent 不在线时退而求其次：面板记录的“上次确认生效的配置”
    PanelRecord,
}

/// 检测本机现有网卡（只用于下拉框和“网卡不存在”的提醒）。
pub(crate) async fn detect_interfaces() -> Vec<String> {
    tokio::task::spawn_blocking(|| {
        sysinfo::Networks::new_with_refreshed_list()
            .map(|n| {
                let mut v: Vec<String> = n
                    .keys()
                    .map(|k| k.to_string_lossy().into_owned())
                    .filter(|name| name != "lo" && !name.starts_with("lo0") && name != ferrite_proto::PPPOE_IFNAME)
                    .collect();
                v.sort();
                v
            })
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default()
}

// ───────────── GET /config ─────────────

#[derive(Serialize)]
struct ConfigResp {
    /// 已保存的配置；PPPoE 密码永远以空字符串返回，绝不回传给浏览器
    config: Option<WanConfig>,
    password_set: bool,
    /// 已保存配置的版本号，应用时原样带回
    revision: Option<String>,
}

async fn get_config(State(st): State<AppState>, _user: AuthedUser) -> Result<Json<ConfigResp>, ApiError> {
    let (mut config, revision) = {
        let _g = st.wan_save_lock.lock().await; // 配置和版本号要成对读
        (load_saved(&st.cfg).await?, saved_revision(&st.db).await?)
    };
    let mut password_set = false;
    if let Some(WanConfig::Pppoe { password, .. }) = &mut config {
        password_set = !password.is_empty();
        password.clear();
    }
    Ok(Json(ConfigResp { config, password_set, revision }))
}

async fn interfaces(_user: AuthedUser) -> Json<Vec<String>> {
    Json(detect_interfaces().await)
}

// ───────────── POST /preview ─────────────

#[derive(Serialize)]
struct FileDiff {
    file: &'static str,
    diff: String,
}

#[derive(Serialize)]
struct PreviewResp {
    /// 语义校验结果
    issues: Vec<Issue>,
    /// 与磁盘上现有文件的差异（密码已打码）；agent 不在线时与面板记录比
    diff: Vec<FileDiff>,
    diff_base: Baseline,
    /// agent 用真实工具做的预检；agent 不可用或语义校验有错误时为空
    checks: Vec<Check>,
    agent_available: bool,
    /// agent 拒绝这份配置的原因（白名单校验没过）
    agent_error: Option<String>,
}

async fn preview(
    State(st): State<AppState>,
    _user: AuthedUser,
    Json(input): Json<WanConfig>,
) -> Result<Json<PreviewResp>, ApiError> {
    let cfg = merge_password(input, load_saved(&st.cfg).await?.as_ref());
    let issues = validate_with_lan(&st, &cfg, &detect_interfaces().await).await?;
    let (rendered, writes, reload) = to_agent_parts(&cfg);
    let (raw_diff, diff_base) = match read_disk(&st, pppoe_password(&cfg)).await {
        Ok(d) => (wan::diff_against_disk(&d.rendered, &rendered, d.password_matches == Some(false)), Baseline::Disk),
        Err(ApiError::AgentUnavailable(_) | ApiError::AgentTimeout(_)) => {
            // 面板记录不含密码，离线时无法判断密码是否修改，两边都按打码后的文本比较
            let applied: Rendered = load_json(&st.db, MODULE_APPLIED).await?.unwrap_or_default();
            (wan::diff(&applied.without_password(), &rendered.without_password()), Baseline::PanelRecord)
        }
        Err(e) => return Err(e),
    };
    let diff = raw_diff.into_iter().map(|(file, diff)| FileDiff { file, diff }).collect();

    let (mut checks, mut agent_available, mut agent_error) = (Vec::new(), true, None);
    if !wan::has_errors(&issues) {
        match agent_client::send(&st.cfg.agent_socket, &AgentRequest::Preflight { writes, reload }).await {
            Ok(AgentResponse::Preflight { checks: c }) => checks = c,
            Ok(AgentResponse::Error { message }) => agent_error = Some(message),
            Ok(other) => return Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
            Err(ApiError::AgentUnavailable(_)) => agent_available = false,
            Err(e) => return Err(e),
        }
    }
    Ok(Json(PreviewResp { issues, diff, diff_base, checks, agent_available, agent_error }))
}

// ───────────── POST /save ─────────────

#[derive(Serialize)]
pub(crate) struct SaveResp {
    /// 保存成功时只剩警告（有错误会直接返回 400）
    issues: Vec<Issue>,
    revision: String,
}

pub(crate) async fn save(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(input): Json<WanConfig>,
) -> Result<Json<SaveResp>, ApiError> {
    let _g = st.wan_save_lock.lock().await;
    let old = load_saved(&st.cfg).await?;
    let cfg = merge_password(input, old.as_ref());
    let issues = validate_with_lan(&st, &cfg, &detect_interfaces().await).await?;
    if let Some(msg) = wan::first_error(&issues) {
        return Err(ApiError::BadRequest(msg.to_string()));
    }
    store_saved(&st.cfg, &cfg).await?;
    let revision = new_token();
    db::set_module_state(&st.db, MODULE_SAVED_REV, revision.clone()).await?;
    let detail = crate::audit_log::save_summary(old.as_ref(), &cfg);
    audit(&st.db, Some(&user.username), "wan_saved", &addr.ip().to_string(), Some(detail)).await;
    Ok(Json(SaveResp { issues, revision }))
}

// ───────────── POST /apply ─────────────

#[derive(Deserialize)]
struct ApplyReq {
    /// 前端弹窗里用户明确勾选“我知道应用会改动网络”后才为 true
    acknowledge_risk: bool,
    /// 用户预览、确认时看到的已保存配置版本号（GET /config 或保存时返回的）
    revision: Option<String>,
    /// 当前管理员密码（应用前复核）
    #[serde(default)]
    password: String,
    /// Ferrite 防火墙尚未生效时，用户明确确认由其他工具负责入站过滤。只在当次请求有效，并写入审计。
    #[serde(default)]
    without_firewall: bool,
}

#[derive(Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
enum ApplyResp {
    /// 已生效、健康检查通过，等待确认
    Applied { change_id: i64, deadline_ms: i64, checks: Vec<Check> },
    /// 失败；rolled_back 为 true 表示系统已恢复原样
    Failed { stage: ApplyStage, message: String, checks: Vec<Check>, rolled_back: bool },
}

async fn apply(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    axum::Extension(scheme): axum::Extension<crate::routes::Scheme>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<ApplyReq>,
) -> Result<Json<ApplyResp>, ApiError> {
    if !req.acknowledge_risk {
        return Err(ApiError::BadRequest("应用会改动网络，必须先确认风险".into()));
    }
    crate::api_network_change::guard_apply(&st, &user, addr, scheme, &req.password).await?;
    // 同一时刻只允许一个应用在跟 agent 打交道（两个标签页同时点应用）
    // （WAN、LAN 共用一把锁：agent 同一时间只允许一个待确认变更，不分模块）
    let _apply = st.apply_lock.try_lock().map_err(|_| ApiError::Conflict("另一个应用操作正在进行，请稍候".into()))?;

    let cfg = {
        let _g = st.wan_save_lock.lock().await;
        if saved_revision(&st.db).await? != req.revision {
            return Err(ApiError::Conflict("已保存的配置在你预览之后被修改过，请刷新页面、重新预览后再应用".into()));
        }
        load_saved(&st.cfg).await?.ok_or_else(|| ApiError::BadRequest("请先保存配置，再应用".into()))?
    };
    if let Some(msg) = wan::first_error(&validate_with_lan(&st, &cfg, &[]).await?) {
        return Err(ApiError::BadRequest(msg.to_string()));
    }
    changes::ensure_can_apply(&agent_status(&st).await?)?;

    let ip = addr.ip().to_string();
    // 默认安装的系统没有入站过滤：防火墙未生效就拨号，本机 SSH、面板等通配监听会直接暴露在公网。
    if !firewall_active(&st).await {
        if !req.without_firewall {
            return Err(ApiError::Conflict(
                "Ferrite 防火墙还没有生效。请先在「防火墙」应用规则，再接管 WAN；如果入站过滤由其他工具负责，需要在应用时单独确认".into(),
            ));
        }
        audit(&st.db, Some(&user.username), "wan_apply_without_firewall", &ip, None).await;
    }
    let (rendered, writes, reload) = to_agent_parts(&cfg);
    // 先记账，再发请求：之后不管这个请求是被取消、超时还是 panel 重启，都能靠 request_id 对上
    let request_id = new_request_id();
    let rendered = rendered.without_password();
    store_json(&st.db, MODULE_PENDING, &PendingRecord { request_id, change_id: None, rendered: rendered.clone() }).await?;
    audit(&st.db, Some(&user.username), "wan_apply_requested", &ip, Some(format!("request_id={request_id}"))).await;

    let resp = agent_client::send(&st.cfg.agent_socket, &AgentRequest::Apply { writes, reload, request_id }).await;
    let resp = match resp {
        Ok(r) => r,
        // 连接失败：请求根本没送达，作废刚才的记账
        Err(e @ ApiError::AgentUnavailable(_)) => {
            db::clear_module_state(&st.db, MODULE_PENDING).await?;
            return Err(e);
        }
        // 已送达但没等到答复：保留记账，交给之后的对账
        Err(e) => return Err(e),
    };
    match resp {
        AgentResponse::Applied { change_id, deadline_ms, checks } => {
            store_json(&st.db, MODULE_PENDING, &PendingRecord { request_id, change_id: Some(change_id), rendered }).await?;
            audit(&st.db, Some(&user.username), "wan_applied_pending", &ip, Some(format!("change_id={change_id}"))).await;
            Ok(Json(ApplyResp::Applied { change_id, deadline_ms, checks }))
        }
        AgentResponse::ApplyFailed { stage, message, checks, rolled_back } => {
            if rolled_back {
                crate::bark_events::rollback(&st, crate::changes::WAN.label, "应用失败", true).await;
            }
            db::clear_module_state(&st.db, MODULE_PENDING).await?;
            let detail = crate::audit_log::fail_detail(stage, rolled_back, &checks);
            audit(&st.db, Some(&user.username), "wan_apply_failed", &ip, Some(detail)).await;
            Ok(Json(ApplyResp::Failed { stage, message, checks, rolled_back }))
        }
        AgentResponse::Error { message } => {
            db::clear_module_state(&st.db, MODULE_PENDING).await?;
            Err(ApiError::Conflict(message))
        }
        other => Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    }
}

// ───────────── POST /confirm、/rollback-now ─────────────

#[derive(Deserialize)]
struct ChangeReq {
    /// 要确认/回滚的是哪一次变更（状态接口里 pending.change_id）
    change_id: i64,
}

async fn confirm(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<ChangeReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    changes::decide(&st, &WAN, &user.username, &addr, req.change_id, true).await
}

async fn rollback_now(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<ChangeReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    changes::decide(&st, &WAN, &user.username, &addr, req.change_id, false).await
}

// ───────────── GET /status ─────────────

#[derive(Serialize)]
struct StatusResp {
    /// agent 连不上时为 false：此时只能保存和预览，不能应用
    agent_available: bool,
    /// agent 正在执行应用/确认/回滚（比如另一个标签页刚点了应用）
    agent_busy: bool,
    /// 本模块（WAN）的待确认变更
    pending: Option<PendingInfo>,
    /// 别的模块（比如 LAN）正在等确认：此时 WAN 不能应用
    other_pending: Option<ChangeModule>,
    /// WAN 最近一次变更的结局
    last: Option<LastOutcome>,
    has_saved: bool,
    /// 是否曾经通过 Ferrite 成功应用（并确认）过 WAN 配置
    has_applied: bool,
    /// 已保存的配置和磁盘现状不一致（即“已保存，尚未应用”）
    unapplied_changes: bool,
    /// unapplied_changes 是和什么比出来的
    compared_with: Baseline,
    /// 服务器当前时间（毫秒），前端用它校正倒计时，避免浏览器时钟不准
    server_now_ms: i64,
    /// 内核里有 Ferrite 防火墙表（默认拒绝入站）。agent 不在线或读取失败时为 false。
    firewall_active: bool,
}

/// 内核里是否已有 Ferrite 防火墙表。读取失败按未生效处理。
async fn firewall_active(st: &AppState) -> bool {
    matches!(crate::api_firewall::read_disk(st).await, Ok((_, true)))
}

async fn status(State(st): State<AppState>, _user: AuthedUser) -> Result<Json<StatusResp>, ApiError> {
    let (agent_available, s) = match agent_status(&st).await {
        Ok(s) => (true, s),
        Err(ApiError::AgentUnavailable(_) | ApiError::AgentTimeout(_)) => (false, AgentStatus::OFFLINE),
        Err(e) => return Err(e),
    };
    let last = changes::last_for(&st, &WAN, &s).await?;
    let saved = load_saved(&st.cfg).await?;
    let applied: Option<Rendered> = load_json(&st.db, MODULE_APPLIED).await?;
    // 优先和磁盘真实文件比（有人手工改过也能看出来）；agent 不在线才退回面板记录
    let disk = match (&saved, agent_available) {
        (Some(s), true) => match read_disk(&st, pppoe_password(s)).await {
            Ok(d) => Some(d),
            Err(ApiError::AgentUnavailable(_) | ApiError::AgentTimeout(_)) => None,
            Err(e) => return Err(e),
        },
        _ => None,
    };
    let compared_with = if disk.is_some() { Baseline::Disk } else { Baseline::PanelRecord };
    let unapplied_changes = match (&saved, &disk, &applied) {
        (None, _, _) => false,
        (Some(s), Some(d), _) => !matches_disk(&wan::render(s), d),
        (Some(s), None, Some(a)) => wan::render(s).without_password() != a.without_password(),
        (Some(_), None, None) => true,
    };
    Ok(Json(StatusResp {
        agent_available,
        agent_busy: s.busy,
        pending: s.pending_for(&WAN),
        other_pending: s.other_pending(&WAN),
        last,
        has_saved: saved.is_some(),
        has_applied: applied.is_some(),
        unapplied_changes,
        compared_with,
        server_now_ms: changes::now_ms(),
        firewall_active: agent_available && firewall_active(&st).await,
    }))
}

/// 旧版本把含 PPPoE 密码的渲染结果写进了 `module_state`。启动时改写为打码形式，
/// 并整理数据库，避免旧明文残留在 WAL 或空闲页里。
pub async fn scrub_stored_passwords(st: &AppState) -> Result<(), ApiError> {
    let mut changed = false;
    if let Some(a) = load_json::<Rendered>(&st.db, MODULE_APPLIED).await?
        && a.has_plain_password()
    {
        store_json(&st.db, MODULE_APPLIED, &a.without_password()).await?;
        changed = true;
    }
    if let Some(mut p) = load_json::<PendingRecord<Rendered>>(&st.db, MODULE_PENDING).await?
        && p.rendered.has_plain_password()
    {
        p.rendered = p.rendered.without_password();
        store_json(&st.db, MODULE_PENDING, &p).await?;
        changed = true;
    }
    if changed {
        st.db.call(|c| c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")).await?;
        tracing::info!("已清除面板数据库中残留的 PPPoE 密码副本");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// wan.toml 损坏时，报错（会进日志）里不能带出原文——出错的那一行可能就是密码。
    #[test]
    fn corrupted_wan_toml_error_does_not_echo_the_password() {
        let text = "mode = \"pppoe\"\niface = \"eth0\"\nusername = \"u\"\npassword = \"Hunter2-Secret\nmtu = 1492\n";
        // 前提：toml 原始报错确实会引用原文
        let raw = WanConfig::from_toml(text).unwrap_err().to_string();
        assert!(raw.contains("Hunter2-Secret"), "前提不成立，toml 报错不含原文：{raw}");

        let Err(ApiError::Internal(msg)) = parse_saved(text) else { panic!("应解析失败") };
        assert!(!msg.contains("Hunter2-Secret"), "报错里出现了密码：{msg}");
        assert!(msg.contains("第 4 行"), "{msg}");
    }
}
