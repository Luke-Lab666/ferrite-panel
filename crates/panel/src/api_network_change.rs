//! 访客网络和静态与策略路由共用的变更流程。模块只提供有类型的配置与执行计划。
use crate::{
    agent_client,
    api_auth::verify_current_password,
    auth::{self, AuthedUser, audit, new_token},
    changes::{self, ModuleDef, PendingRecord, agent_status, load_json, store_json},
    db,
    error::ApiError,
    routes::Scheme,
    state::AppState,
};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, State, rejection::JsonRejection},
    routing::{get, post},
};

use ferrite_proto::{AgentRequest, AgentResponse, ReloadAction, tailscale::is_tail_ip};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{net::SocketAddr, time::Instant};
use tokio::sync::Mutex;

pub(crate) trait Module: Send + Sync + 'static {
    type Config: Clone + Default + Eq + DeserializeOwned + Serialize + Send + Sync;
    type Status: Serialize + Send + Sync;
    const DRAFT: &'static str;
    const DEF: &'static ModuleDef;
    const READ: AgentRequest;
    const SAVED: &'static str;
    const APPLY_REQUESTED: &'static str;
    const APPLIED_PENDING: &'static str;
    const APPLY_FAILED: &'static str;
    fn runtime(st: &AppState) -> &Runtime;
    fn decode(response: AgentResponse) -> Option<Self::Status>;
    fn validate(c: &Self::Config) -> Result<(), &'static str>;
    fn current(live: &Self::Status) -> &Self::Config;
    fn plan(live: &Self::Status, after: &Self::Config) -> Result<ReloadAction, &'static str>;
    fn summary(c: &Self::Config) -> String;
}

type Reply = Result<Json<Value>, ApiError>;
#[derive(Default)]
pub struct Runtime {
    preview: Mutex<Option<Ticket>>,
}
#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Draft<C> {
    revision: Option<String>,
    config: C,
}
struct Ticket {
    reload: ReloadAction,
    revision: String,
    session: String,
    id: String,
    created: Instant,
}
pub fn router<M: Module>() -> Router<AppState> {
    Router::new()
        .route("/status", get(status::<M>))
        .route("/save", post(save::<M>))
        .route("/preview", post(preview::<M>))
        .route("/apply", post(apply::<M>))
        .route("/confirm", post(confirm::<M>))
        .route("/rollback-now", post(undo::<M>))
}
fn stale() -> ApiError {
    ApiError::Conflict("配置或预览已变化，请刷新后重新预览".into())
}
fn bad() -> ApiError {
    ApiError::BadRequest("请核对网络配置和确认信息".into())
}
fn protected(addr: SocketAddr, scheme: Scheme) -> bool {
    (scheme == Scheme::Https || addr.ip().to_canonical().is_loopback()) && !is_tail_ip(addr.ip())
}
/// WAN、LAN、DNS、防火墙、IPv6 和日志上限应用前的统一保护，与访客网络等新模块一致：
/// 只接受局域网 HTTPS 或本机来源（排除 Tailnet），复核当前密码并计入限速，会话仍须有效，
/// 并与 HTTPS 待确认变更互斥。会话被盗也不能经明文 HTTP 或 Tailnet 改动网络。
pub(crate) async fn guard_apply(
    st: &AppState,
    user: &auth::SessionUser,
    addr: SocketAddr,
    scheme: Scheme,
    password: &str,
) -> Result<(), ApiError> {
    if !protected(addr, scheme) {
        return Err(ApiError::Forbidden("请从局域网 HTTPS 管理入口或本机应用网络变更"));
    }
    if password.is_empty() || password.len() > 512 {
        return Err(ApiError::BadRequest("请输入当前管理员密码".into()));
    }
    verify_current_password(st, user, &addr.ip().to_string(), password.to_string()).await?;
    if !auth::session_exists(&st.db, &user.token_hash).await? {
        return Err(ApiError::Unauthorized);
    }
    if st.tls.status(st).await.pending.is_some() {
        return Err(ApiError::Conflict("请先处理 HTTPS 待确认变更".into()));
    }
    Ok(())
}
pub(crate) async fn read<M: Module>(st: &AppState) -> Result<M::Status, ApiError> {
    let reply = agent_client::send(&st.cfg.agent_socket, &M::READ).await?;
    if let AgentResponse::Error { message } = reply {
        return Err(ApiError::Conflict(message));
    }
    M::decode(reply).ok_or_else(|| ApiError::AgentUnavailable("请检查网络模块协议版本".into()))
}
async fn draft<M: Module>(st: &AppState) -> Result<Draft<M::Config>, ApiError> {
    Ok(load_json(&st.db, M::DRAFT).await?.unwrap_or_default())
}
async fn status<M: Module>(
    State(st): State<AppState>,
    _: AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
) -> Reply {
    let agent = agent_status(&st).await?;
    let live = read::<M>(&st).await?;
    let draft = draft::<M>(&st).await?;
    Ok(Json(json!({"draft":draft,"live":live,"protected":protected(addr,scheme),
        "pending":agent.pending_for(M::DEF),"other_pending":agent.other_pending(M::DEF),"server_now_ms":changes::now_ms(),
        "last":changes::last_for(&st,M::DEF,&agent).await?})))
}
async fn save<M: Module>(
    State(st): State<AppState>,
    AuthedUser(user): AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    input: Result<Json<Draft<M::Config>>, JsonRejection>,
) -> Reply {
    let Json(mut d) = input.map_err(|_| bad())?;
    M::validate(&d.config).map_err(|v| ApiError::BadRequest(v.into()))?;
    let mut slot = M::runtime(&st).preview.lock().await;
    if d.revision != draft::<M>(&st).await?.revision {
        return Err(stale());
    }
    d.revision = Some(new_token());
    store_json(&st.db, M::DRAFT, &d).await?;
    *slot = None;
    drop(slot);
    audit(&st.db, Some(&user.username), M::SAVED, &addr.ip().to_string(), Some(M::summary(&d.config))).await;
    Ok(Json(json!(d)))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preview {
    revision: String,
}
async fn preview<M: Module>(State(st): State<AppState>, AuthedUser(user): AuthedUser, Json(q): Json<Preview>) -> Reply {
    let mut slot = M::runtime(&st).preview.lock().await;
    *slot = None;
    let d = draft::<M>(&st).await?;
    if d.revision.as_ref() != Some(&q.revision) {
        return Err(stale());
    }
    let live = read::<M>(&st).await?;
    let reload = M::plan(&live, &d.config).map_err(|v| ApiError::BadRequest(v.into()))?;
    let req = AgentRequest::Preflight { writes: vec![], reload: reload.clone() };
    let checks = match agent_client::send(&st.cfg.agent_socket, &req).await? {
        AgentResponse::Preflight { checks } => checks,
        AgentResponse::Error { message } => return Err(ApiError::Conflict(message)),
        _ => return Err(stale()),
    };
    let id = (!checks.is_empty() && checks.iter().all(|c| !c.is_fail())).then(new_token);
    let value = json!({"id":id,"before":M::current(&live),"after":d.config,
        "checks":checks});
    if let Some(id) = id {
        *slot = Some(Ticket { reload, session: user.token_hash, revision: q.revision, id, created: Instant::now() });
    }
    Ok(Json(value))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Apply {
    preview_id: String,
    password: String,
    acknowledge: bool,
}
async fn apply<M: Module>(
    State(st): State<AppState>,
    AuthedUser(user): AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
    body: Result<Json<Apply>, JsonRejection>,
) -> Reply {
    if !protected(addr, scheme) {
        return Err(ApiError::Forbidden("请从局域网 HTTPS 管理入口应用网络变更"));
    }
    let Json(q) = body.map_err(|_| bad())?;
    if !q.acknowledge || q.password.is_empty() || q.password.len() > 512 {
        return Err(bad());
    }
    let ip = addr.ip().to_string();
    verify_current_password(&st, &user, &ip, q.password).await?;
    if !auth::session_exists(&st.db, &user.token_hash).await? {
        return Err(ApiError::Unauthorized);
    }
    let _lock = st.apply_lock.try_lock().map_err(|_| ApiError::Conflict("另有操作正在进行".into()))?;
    changes::ensure_can_apply(&agent_status(&st).await?)?;
    if st.tls.status(&st).await.pending.is_some() {
        return Err(ApiError::Conflict("请先处理 HTTPS 待确认变更".into()));
    }
    let mut slot = M::runtime(&st).preview.lock().await;
    let t = slot
        .as_ref()
        .filter(|t| t.session == user.token_hash && t.id == q.preview_id && t.created.elapsed().as_secs() < 300)
        .ok_or_else(stale)?;
    let d = draft::<M>(&st).await?;
    if d.revision.as_ref() != Some(&t.revision) {
        return Err(stale());
    }
    let live = read::<M>(&st).await?;
    if M::plan(&live, &d.config).map_err(|_| stale())? != t.reload {
        return Err(stale());
    }
    let reload = slot.take().ok_or_else(stale)?.reload;
    let request_id = changes::new_request_id();
    let record = PendingRecord { request_id, change_id: None, rendered: d.config };
    store_json(&st.db, M::DEF.pending_key, &record).await?;
    audit(&st.db, Some(&user.username), M::APPLY_REQUESTED, &ip, None).await;
    let req = AgentRequest::Apply { writes: vec![], reload, request_id };
    match agent_client::send(&st.cfg.agent_socket, &req).await {
        Ok(r @ AgentResponse::Applied { change_id, .. }) => {
            store_json(&st.db, M::DEF.pending_key, &PendingRecord { change_id: Some(change_id), ..record }).await?;
            audit(&st.db, Some(&user.username), M::APPLIED_PENDING, &ip, None).await;
            Ok(Json(json!(r)))
        }
        Ok(AgentResponse::ApplyFailed { message, rolled_back, checks, .. }) => {
            db::clear_module_state(&st.db, M::DEF.pending_key).await?;
            audit(&st.db, Some(&user.username), M::APPLY_FAILED, &ip, None).await;
            Ok(Json(json!({"status":"failed","message":message,"rolled_back":rolled_back,"checks":checks})))
        }
        Ok(AgentResponse::Error { message }) => {
            db::clear_module_state(&st.db, M::DEF.pending_key).await?;
            Err(ApiError::Conflict(message))
        }
        Err(e) => Err(e),
        _ => Err(stale()),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Choice {
    change_id: i64,
}
async fn confirm<M: Module>(
    State(st): State<AppState>,
    AuthedUser(u): AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
    Json(q): Json<Choice>,
) -> Reply {
    if !protected(addr, scheme) {
        return Err(ApiError::Forbidden("请从局域网 HTTPS 确认"));
    }
    changes::decide(&st, M::DEF, &u.username, &addr, q.change_id, true).await
}
async fn undo<M: Module>(
    State(st): State<AppState>,
    AuthedUser(u): AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(q): Json<Choice>,
) -> Reply {
    changes::decide(&st, M::DEF, &u.username, &addr, q.change_id, false).await
}
