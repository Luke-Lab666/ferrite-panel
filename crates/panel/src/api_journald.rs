//! 系统日志（journald）占用上限接口，和其他模块走同一条流水线：
//! 校验 → 预检 → 预览 diff → 用户点应用 → agent 写附加配置 + 重启 journald + 写读一条测试日志
//! （失败整体回滚）→ 30 秒未确认自动回滚。
//!
//! 发给 agent 的只有一个数字，配置文本由 agent 自己渲染。
//! 上限调低到比当前占用还小时，journald 会删掉最旧的日志：校验给出警告，应用时必须勾选确认；
//! 回滚只能恢复设置，删掉的日志恢复不了。

use std::{net::SocketAddr, path::PathBuf};

use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    routing::{get, post},
};
use ferrite_core::{
    journald::{self as jc, JournaldConfig},
    wan::{self, Issue},
};
use ferrite_proto::{AgentRequest, AgentResponse, ApplyStage, ChangeModule, Check, LastOutcome, PendingInfo, ReloadAction};
use serde::{Deserialize, Serialize};

use crate::{
    agent_client,
    api_wan::write_private_atomic,
    audit_log::{fail_detail, save_summary},
    auth::{AuthedUser, audit, new_token},
    changes::{self, AgentStatus, JOURNALD, PendingRecord, agent_status, load_json, store_json},
    config::Config,
    db::{self, Db},
    error::ApiError,
    state::AppState,
};

const SAVED_REV: &str = "journald_saved_rev";

/// 渲染结果：附加配置的内容（None = 删掉，用系统默认）
type Rendered = Option<String>;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/config", get(get_config))
        .route("/preview", post(preview))
        .route("/save", post(save))
        .route("/apply", post(apply))
        .route("/confirm", post(confirm))
        .route("/rollback-now", post(rollback_now))
        .route("/status", get(status))
}

fn toml_path(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("config/journald.toml")
}

async fn load_saved(cfg: &Config) -> Result<Option<JournaldConfig>, ApiError> {
    match tokio::fs::read_to_string(toml_path(cfg)).await {
        Ok(s) => JournaldConfig::from_toml(&s)
            .map(Some)
            .map_err(|_| ApiError::Internal("journald.toml 格式损坏，请重新保存日志上限".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ApiError::Internal(format!("读取 journald.toml 失败: {e}"))),
    }
}

async fn saved_revision(db: &Db) -> Result<Option<String>, ApiError> {
    db::get_module_state(db, SAVED_REV).await
}

fn agent_offline(e: &ApiError) -> bool {
    matches!(e, ApiError::AgentUnavailable(_) | ApiError::AgentTimeout(_))
}

struct Disk {
    conf: Option<String>,
    usage_bytes: Option<u64>,
    persistent: bool,
}

async fn read_disk(st: &AppState) -> Result<Disk, ApiError> {
    match agent_client::send(&st.cfg.agent_socket, &AgentRequest::ReadCurrentJournald).await? {
        AgentResponse::CurrentJournald { conf, usage_bytes, persistent } => Ok(Disk { conf, usage_bytes, persistent }),
        other => Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    }
}

/// 读不到（agent 不在线）就当没有，校验时也就不提醒“会删日志”
async fn usage(st: &AppState) -> Result<Option<u64>, ApiError> {
    match read_disk(st).await {
        Ok(d) => Ok(d.usage_bytes),
        Err(e) if agent_offline(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

fn reload_of(cfg: &JournaldConfig) -> ReloadAction {
    ReloadAction::Journald { spec: jc::to_spec(cfg) }
}

/// 附加配置里写的上限（MB）
fn mb_in(conf: Option<&str>) -> Option<u32> {
    conf?.lines().find_map(|l| l.trim().strip_prefix("SystemMaxUse=")?.strip_suffix('M')?.parse().ok())
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Baseline {
    Disk,
    PanelRecord,
}

// ───────────── GET /config ─────────────

#[derive(Serialize)]
struct ConfigResp {
    config: Option<JournaldConfig>,
    suggested: JournaldConfig,
    revision: Option<String>,
}

async fn get_config(State(st): State<AppState>, _user: AuthedUser) -> Result<Json<ConfigResp>, ApiError> {
    let _g = st.journald_save_lock.lock().await;
    let config = load_saved(&st.cfg).await?;
    let revision = saved_revision(&st.db).await?;
    Ok(Json(ConfigResp { config, suggested: JournaldConfig::default(), revision }))
}

// ───────────── POST /preview ─────────────

#[derive(Serialize)]
struct FileDiff {
    file: &'static str,
    diff: String,
}

#[derive(Serialize)]
struct PreviewResp {
    issues: Vec<Issue>,
    diff: Vec<FileDiff>,
    diff_base: Baseline,
    checks: Vec<Check>,
    agent_available: bool,
    agent_error: Option<String>,
}

async fn preview(
    State(st): State<AppState>,
    _user: AuthedUser,
    Json(cfg): Json<JournaldConfig>,
) -> Result<Json<PreviewResp>, ApiError> {
    let (old, usage, diff_base): (Rendered, _, _) = match read_disk(&st).await {
        Ok(d) => (d.conf, d.usage_bytes, Baseline::Disk),
        Err(e) if agent_offline(&e) => {
            (load_json::<Rendered>(&st.db, JOURNALD.applied_key).await?.flatten(), None, Baseline::PanelRecord)
        }
        Err(e) => return Err(e),
    };
    let issues = jc::validate(&cfg, usage);
    let new = jc::render(&cfg);
    let diff = jc::diff(old.as_deref(), new.as_deref()).into_iter().map(|(file, diff)| FileDiff { file, diff }).collect();
    let (mut checks, mut agent_available, mut agent_error) = (Vec::new(), true, None);
    if !wan::has_errors(&issues) {
        let req = AgentRequest::Preflight { writes: vec![], reload: reload_of(&cfg) };
        match agent_client::send(&st.cfg.agent_socket, &req).await {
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
    issues: Vec<Issue>,
    revision: String,
}

pub(crate) async fn save(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(cfg): Json<JournaldConfig>,
) -> Result<Json<SaveResp>, ApiError> {
    let usage = usage(&st).await?;
    let _g = st.journald_save_lock.lock().await;
    let issues = jc::validate(&cfg, usage);
    if let Some(msg) = wan::first_error(&issues) {
        return Err(ApiError::BadRequest(msg.to_string()));
    }
    let old = load_saved(&st.cfg).await?;
    let text = cfg.to_toml().map_err(|e| ApiError::Internal(format!("序列化 journald.toml 失败: {e}")))?;
    write_private_atomic(&toml_path(&st.cfg), &text)
        .await
        .map_err(|e| ApiError::Internal(format!("写入 journald.toml 失败: {e}")))?;
    let revision = new_token();
    db::set_module_state(&st.db, SAVED_REV, revision.clone()).await?;
    let detail = save_summary(old.as_ref(), &cfg);
    audit(&st.db, Some(&user.username), "journald_saved", &addr.ip().to_string(), Some(detail)).await;
    Ok(Json(SaveResp { issues, revision }))
}

// ───────────── POST /apply ─────────────

#[derive(Deserialize)]
struct ApplyReq {
    acknowledge_risk: bool,
    revision: Option<String>,
    /// 当前管理员密码（应用前复核）
    #[serde(default)]
    password: String,
}

#[derive(Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
enum ApplyResp {
    Applied { change_id: i64, deadline_ms: i64, checks: Vec<Check> },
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
        return Err(ApiError::BadRequest("应用会重启系统日志服务，必须先确认风险".into()));
    }
    crate::api_network_change::guard_apply(&st, &user, addr, scheme, &req.password).await?;
    let _apply = st.apply_lock.try_lock().map_err(|_| ApiError::Conflict("另一个应用操作正在进行，请稍候".into()))?;
    let cfg = {
        let _g = st.journald_save_lock.lock().await;
        if saved_revision(&st.db).await? != req.revision {
            return Err(ApiError::Conflict("已保存的配置在你预览之后被修改过，请刷新页面、重新预览后再应用".into()));
        }
        load_saved(&st.cfg).await?.ok_or_else(|| ApiError::BadRequest("请先保存配置，再应用".into()))?
    };
    changes::ensure_can_apply(&agent_status(&st).await?)?;

    let rendered: Rendered = jc::render(&cfg);
    let ip = addr.ip().to_string();
    let request_id = changes::new_request_id();
    store_json(&st.db, JOURNALD.pending_key, &PendingRecord { request_id, change_id: None, rendered: rendered.clone() })
        .await?;
    audit(&st.db, Some(&user.username), "journald_apply_requested", &ip, Some(format!("request_id={request_id}"))).await;

    let req = AgentRequest::Apply { writes: vec![], reload: reload_of(&cfg), request_id };
    let resp = match agent_client::send(&st.cfg.agent_socket, &req).await {
        Ok(r) => r,
        Err(e @ ApiError::AgentUnavailable(_)) => {
            db::clear_module_state(&st.db, JOURNALD.pending_key).await?;
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    match resp {
        AgentResponse::Applied { change_id, deadline_ms, checks } => {
            store_json(&st.db, JOURNALD.pending_key, &PendingRecord { request_id, change_id: Some(change_id), rendered })
                .await?;
            audit(&st.db, Some(&user.username), "journald_applied_pending", &ip, Some(format!("change_id={change_id}")))
                .await;
            Ok(Json(ApplyResp::Applied { change_id, deadline_ms, checks }))
        }
        AgentResponse::ApplyFailed { stage, message, checks, rolled_back } => {
            if rolled_back {
                crate::bark_events::rollback(&st, crate::changes::JOURNALD.label, "应用失败", true).await;
            }
            db::clear_module_state(&st.db, JOURNALD.pending_key).await?;
            let detail = fail_detail(stage, rolled_back, &checks);
            audit(&st.db, Some(&user.username), "journald_apply_failed", &ip, Some(detail)).await;
            Ok(Json(ApplyResp::Failed { stage, message, checks, rolled_back }))
        }
        AgentResponse::Error { message } => {
            db::clear_module_state(&st.db, JOURNALD.pending_key).await?;
            Err(ApiError::Conflict(message))
        }
        other => Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    }
}

// ───────────── POST /confirm、/rollback-now ─────────────

#[derive(Deserialize)]
struct ChangeReq {
    change_id: i64,
}

async fn confirm(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<ChangeReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    changes::decide(&st, &JOURNALD, &user.username, &addr, req.change_id, true).await
}

async fn rollback_now(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<ChangeReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    changes::decide(&st, &JOURNALD, &user.username, &addr, req.change_id, false).await
}

// ───────────── GET /status ─────────────

#[derive(Serialize)]
struct StatusResp {
    agent_available: bool,
    agent_busy: bool,
    pending: Option<PendingInfo>,
    other_pending: Option<ChangeModule>,
    last: Option<LastOutcome>,
    has_saved: bool,
    has_applied: bool,
    /// 当前生效的上限（MB）；None = 没有 Ferrite 的附加配置（系统默认）或读不到
    current_mb: Option<u32>,
    /// 日志当前占用（字节）
    usage_bytes: Option<u64>,
    /// 日志是否持久保存在磁盘上（否则只在内存里，重启就没了）
    persistent: Option<bool>,
    unapplied_changes: bool,
    compared_with: Baseline,
    server_now_ms: i64,
}

async fn status(State(st): State<AppState>, _user: AuthedUser) -> Result<Json<StatusResp>, ApiError> {
    let (agent_available, s) = match agent_status(&st).await {
        Ok(s) => (true, s),
        Err(e) if agent_offline(&e) => (false, AgentStatus::OFFLINE),
        Err(e) => return Err(e),
    };
    let last = changes::last_for(&st, &JOURNALD, &s).await?;
    let saved = load_saved(&st.cfg).await?;
    let applied: Option<Rendered> = load_json(&st.db, JOURNALD.applied_key).await?;
    let disk = if agent_available {
        match read_disk(&st).await {
            Ok(d) => Some(d),
            Err(e) if agent_offline(&e) => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    let compared_with = if disk.is_some() { Baseline::Disk } else { Baseline::PanelRecord };
    let unapplied_changes = match (&saved, &disk, &applied) {
        (None, _, _) => false,
        (Some(c), Some(d), _) => jc::render(c) != d.conf,
        (Some(c), None, Some(a)) => jc::render(c) != *a,
        (Some(_), None, None) => true,
    };
    Ok(Json(StatusResp {
        agent_available,
        agent_busy: s.busy,
        pending: s.pending_for(&JOURNALD),
        other_pending: s.other_pending(&JOURNALD),
        last,
        has_saved: saved.is_some(),
        has_applied: applied.is_some(),
        current_mb: disk.as_ref().and_then(|d| mb_in(d.conf.as_deref())),
        usage_bytes: disk.as_ref().and_then(|d| d.usage_bytes),
        persistent: disk.as_ref().map(|d| d.persistent),
        unapplied_changes,
        compared_with,
        server_now_ms: changes::now_ms(),
    }))
}
