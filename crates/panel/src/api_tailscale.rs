//! 首次打开只查询。偏好保存为草稿，服务动作只在预览后按次执行。
//! 变更前后用同一份结构化计划，避免预览后外部修改被悄悄覆盖。
use crate::{
    agent_client,
    api_wan::write_private_atomic,
    auth::{AuthedUser, audit, new_token},
    changes::{self, PendingRecord, TAILSCALE, agent_status, store_json},
    db,
    error::ApiError,
    state::AppState,
};
use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    routing::{get, post},
};
use ferrite_core::tailscale::{Draft, lan_network};
use ferrite_proto::{
    AgentRequest, AgentResponse, Check, ReloadAction,
    tailscale::{Account, Plan, Prefs, ServiceAction, Status, is_tail_ip},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/status", get(status))
        .route("/summary", get(summary))
        .route("/config", get(config))
        .route("/save", post(save))
        .route("/preview", post(preview))
        .route("/apply", post(apply))
        .route("/confirm", post(confirm))
        .route("/rollback-now", post(rollback_now))
        .route("/account", post(account))
}

type Reply = Result<Json<Value>, ApiError>;
pub struct Preview {
    id: String,
    session: String,
    created: Instant,
    revision: Option<String>,
    plan: Plan,
}

pub async fn read(st: &AppState, detail: bool) -> Result<Status, ApiError> {
    match agent_client::send(&st.cfg.agent_socket, &AgentRequest::ReadTailscale { detail }).await? {
        AgentResponse::TailscaleStatus { state } => Ok(*state),
        _ => Err(ApiError::AgentUnavailable("请检查 agent 版本是否支持 Tailscale".into())),
    }
}

/// 总览与菜单只需要本机连接状态，不读取节点列表、路由偏好和配置草稿。
async fn summary(State(st): State<AppState>, _: AuthedUser) -> Reply {
    let live = read(&st, false).await?;
    Ok(Json(json!({
        "installed": live.installed,
        "running": live.service.map(|s| s.running),
        "backend": live.backend,
        "online": live.local.and_then(|p| p.online),
    })))
}

async fn status(State(st): State<AppState>, ConnectInfo(addr): ConnectInfo<SocketAddr>, _: AuthedUser) -> Reply {
    let live = read(&st, true).await?;
    let s = agent_status(&st).await?;
    let last = changes::last_for(&st, &TAILSCALE, &s).await?;
    let lan = match agent_client::send(&st.cfg.agent_socket, &AgentRequest::ReadCurrentLan).await {
        Ok(AgentResponse::CurrentLan { bridge_network: Some(b), .. }) => {
            ferrite_core::lan::addresses_in_bridge(&b).first().and_then(|a| lan_network(a))
        }
        _ => None,
    };
    Ok(Json(json!({"live":live,"remote":is_tail_ip(addr.ip()),"lan":lan,
        "pending":s.pending_for(&TAILSCALE),"other_pending":s.other_pending(&TAILSCALE),
        "busy":s.busy,"last":last,"server_now_ms":changes::now_ms()})))
}

pub(crate) async fn saved(st: &AppState) -> Result<Option<Draft>, ApiError> {
    match tokio::fs::read_to_string(st.cfg.data_dir.join("config/tailscale.toml")).await {
        Ok(data) => Draft::decode(&data).map(Some).map_err(|_| ApiError::Internal("Tailscale 草稿格式损坏".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(ApiError::Internal("无法读取 Tailscale 草稿".into())),
    }
}

async fn config(State(st): State<AppState>, _: AuthedUser) -> Result<Json<Option<Draft>>, ApiError> {
    Ok(Json(saved(&st).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Save {
    pub revision: Option<String>,
    pub prefs: Prefs,
}

pub(crate) async fn save(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(mut req): Json<Save>,
) -> Reply {
    let mut preview = st.tailscale.lock().await;
    if saved(&st).await?.map(|d| d.revision) != req.revision {
        return Err(stale());
    }
    req.prefs.routes.sort();
    req.prefs.validate().map_err(|s| ApiError::BadRequest(s.into()))?;
    let d = Draft { revision: new_token(), prefs: req.prefs };
    let data = d.encode().map_err(|_| ApiError::Internal("无法生成 Tailscale 配置".into()))?;
    write_private_atomic(&st.cfg.data_dir.join("config/tailscale.toml"), &data)
        .await
        .map_err(|_| ApiError::Internal("无法保存 Tailscale 配置".into()))?;
    *preview = None;
    drop(preview);
    audit(&st.db, Some(&user.username), "tailscale_saved", &addr.ip().to_string(), None).await;
    Ok(Json(json!(d)))
}

fn stale() -> ApiError {
    ApiError::Conflict("设置或预览已变化，请刷新并重新预览".into())
}
fn local(addr: SocketAddr) -> Result<(), ApiError> {
    if is_tail_ip(addr.ip()) {
        return Err(ApiError::Forbidden("当前通过 Tailscale 访问，请改用局域网连接后操作，避免失联"));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    revision: Option<String>,
    action: Option<ServiceAction>,
}

async fn preview(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<Request>,
) -> Reply {
    local(addr)?;
    let mut slot = st.tailscale.lock().await;
    *slot = None;
    let live = read(&st, true).await?;
    let plan = if let Some(action) = req.action {
        if req.revision.is_some() {
            return Err(stale());
        }
        Plan::Service { before: live.service.ok_or_else(|| ApiError::Conflict("服务状态未知".into()))?, action }
    } else {
        let d = saved(&st).await?.ok_or_else(|| ApiError::BadRequest("请先保存偏好".into()))?;
        if Some(&d.revision) != req.revision.as_ref() {
            return Err(stale());
        }
        Plan::Settings {
            before: live.prefs.ok_or_else(|| ApiError::Conflict("读不到完整偏好，请先检查服务和登录状态".into()))?,
            after: d.prefs,
        }
    };
    let diff = ferrite_core::tailscale::preview(&plan).map_err(|e| ApiError::BadRequest(e.into()))?;
    let pre = AgentRequest::Preflight { writes: vec![], reload: ReloadAction::Tailscale { plan: plan.clone() } };
    let checks = match agent_client::send(&st.cfg.agent_socket, &pre).await? {
        AgentResponse::Preflight { checks } => checks,
        AgentResponse::Error { message } => return Err(ApiError::BadRequest(message)),
        _ => return Err(ApiError::Internal("预检响应异常".into())),
    };
    if !checks.iter().any(Check::is_fail) {
        *slot = Some(Preview {
            id: new_token(),
            session: user.token_hash,
            created: Instant::now(),
            revision: req.revision,
            plan,
        });
    }
    Ok(Json(json!({"preview_id":slot.as_ref().map(|p|&p.id),"diff":diff,"checks":checks})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Apply {
    preview_id: String,
    acknowledge_risk: bool,
}

async fn apply(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<Apply>,
) -> Reply {
    local(addr)?;
    if !req.acknowledge_risk {
        return Err(ApiError::BadRequest("请先确认连接中断风险".into()));
    }
    let _guard = st.apply_lock.try_lock().map_err(|_| ApiError::Conflict("另一项操作正在进行".into()))?;
    changes::ensure_can_apply(&agent_status(&st).await?)?;
    let mut slot = st.tailscale.lock().await;
    let p = slot
        .as_ref()
        .filter(|p| {
            p.id == req.preview_id && p.session == user.token_hash && p.created.elapsed() < Duration::from_secs(300)
        })
        .ok_or_else(stale)?;
    if p.revision.is_some() && saved(&st).await?.map(|d| d.revision) != p.revision {
        return Err(stale());
    }
    let plan = slot.take().ok_or_else(stale)?.plan;
    let what = match &plan {
        Plan::Settings { .. } => "偏好设置",
        Plan::Service { action, .. } => action.verb(),
    };
    let ip = addr.ip().to_string();
    let request_id = changes::new_request_id();
    let record = PendingRecord { request_id, change_id: None, rendered: plan.clone() };
    store_json(&st.db, TAILSCALE.pending_key, &record).await?;
    audit(
        &st.db,
        Some(&user.username),
        "tailscale_apply_requested",
        &ip,
        Some(format!("{what} request_id={request_id}")),
    )
    .await;
    let request = AgentRequest::Apply { writes: vec![], reload: ReloadAction::Tailscale { plan }, request_id };
    let result = agent_client::send(&st.cfg.agent_socket, &request).await;
    match result {
        Ok(r @ AgentResponse::Applied { change_id, .. }) => {
            store_json(&st.db, TAILSCALE.pending_key, &PendingRecord { change_id: Some(change_id), ..record }).await?;
            audit(
                &st.db,
                Some(&user.username),
                "tailscale_applied_pending",
                &ip,
                Some(format!("change_id={change_id}")),
            )
            .await;
            Ok(Json(json!(r)))
        }
        Ok(AgentResponse::ApplyFailed { stage, message, checks, rolled_back }) => {
            db::clear_module_state(&st.db, TAILSCALE.pending_key).await?;
            let detail = crate::audit_log::fail_detail(stage, rolled_back, &checks);
            audit(&st.db, Some(&user.username), "tailscale_apply_failed", &ip, Some(detail)).await;
            if matches!(stage, ferrite_proto::ApplyStage::Activate | ferrite_proto::ApplyStage::Health) {
                crate::bark_events::rollback(&st, TAILSCALE.label, "应用失败", rolled_back).await;
            }
            Ok(Json(json!({"status":"failed","message":message,"checks":checks,"rolled_back":rolled_back})))
        }
        Ok(AgentResponse::Error { message }) => {
            db::clear_module_state(&st.db, TAILSCALE.pending_key).await?;
            Err(ApiError::Conflict(message))
        }
        Err(e @ ApiError::AgentUnavailable(_)) => {
            db::clear_module_state(&st.db, TAILSCALE.pending_key).await?;
            Err(e)
        }
        Err(e) => Err(e),
        _ => Err(ApiError::Internal("应用响应异常".into())),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountReq {
    action: Account,
    acknowledge_risk: bool,
}

async fn account(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<AccountReq>,
) -> Reply {
    local(addr)?;
    if !req.acknowledge_risk {
        return Err(ApiError::BadRequest("登录或注销无法自动回滚，请先确认".into()));
    }
    let _guard = st.apply_lock.try_lock().map_err(|_| ApiError::Conflict("另一项操作正在进行".into()))?;
    changes::ensure_can_apply(&agent_status(&st).await?)?;
    let mut slot = st.tailscale.lock().await;
    *slot = None;
    let result = agent_client::send(&st.cfg.agent_socket, &AgentRequest::TailscaleAccount { action: req.action }).await;
    let action = match (&result, req.action) {
        (Ok(AgentResponse::TailscaleAccountResult { .. }), Account::Login) => "tailscale_login_requested",
        (Ok(AgentResponse::TailscaleAccountResult { .. }), Account::Logout) => "tailscale_logout",
        _ => "tailscale_account_failed",
    };
    audit(&st.db, Some(&user.username), action, &addr.ip().to_string(), None).await;
    match result? {
        AgentResponse::TailscaleAccountResult { login_url } => Ok(Json(json!({"login_url":login_url}))),
        AgentResponse::Error { message } => Err(ApiError::Conflict(message)),
        _ => Err(ApiError::Internal("账号操作响应异常".into())),
    }
}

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
    changes::decide(&st, &TAILSCALE, &user.username, &addr, req.change_id, true).await
}

async fn rollback_now(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<ChangeReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    changes::decide(&st, &TAILSCALE, &user.username, &addr, req.change_id, false).await
}
