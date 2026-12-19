//! 已保存的草稿、已确认的策略和实时配额分别处理。预览只对当前会话有效，应用前复查。
use crate::{
    agent_client,
    api_auth::verify_current_password,
    auth::{self, AuthedUser, audit, new_token},
    bark_events::publish,
    bark_run::Notice,
    changes::{self, POLICY, PendingRecord, agent_status, load_json, store_json},
    db::{self, now_secs},
    error::ApiError,
    routes::Scheme,
    state::AppState,
};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, State, rejection::JsonRejection},
    routing::{get, post},
};
use ferrite_core::bark::Event;
use ferrite_proto::{
    AgentRequest, AgentResponse, ReloadAction,
    policy::{Config, Plan, Status},
    tailscale::is_tail_ip,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, net::SocketAddr, time::Instant};
use tokio::sync::Mutex;

const DRAFT: &str = "policy_draft";
const NOTICES: &str = "quota_notices";
type Reply = Result<Json<Value>, ApiError>;
#[derive(Default)]
pub struct Runtime {
    preview: Mutex<Option<Ticket>>,
    warning: Mutex<bool>,
}
#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Draft {
    revision: Option<String>,
    config: Config,
}
struct Ticket {
    plan: Plan,
    revision: String,
    session: String,
    id: String,
    created: Instant,
}
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/status", get(status))
        .route("/save", post(save))
        .route("/preview", post(preview))
        .route("/apply", post(apply))
        .route("/confirm", post(confirm))
        .route("/rollback-now", post(undo))
}
fn stale() -> ApiError {
    ApiError::Conflict("配置、配额或预览已变化，请刷新后重新预览".into())
}
fn bad() -> ApiError {
    ApiError::BadRequest("请核对设备策略和确认信息".into())
}
fn protected(addr: SocketAddr, scheme: Scheme) -> bool {
    (scheme == Scheme::Https || addr.ip().to_canonical().is_loopback()) && !is_tail_ip(addr.ip())
}
async fn send(st: &AppState, req: AgentRequest) -> Result<Status, ApiError> {
    match agent_client::send(&st.cfg.agent_socket, &req).await? {
        AgentResponse::Policy { state } => Ok(*state),
        AgentResponse::Error { message } => Err(ApiError::Conflict(message)),
        _ => Err(ApiError::AgentUnavailable("请检查设备策略协议版本".into())),
    }
}
pub async fn read(st: &AppState) -> Result<Status, ApiError> {
    send(st, AgentRequest::ReadPolicy).await
}
async fn draft(st: &AppState) -> Result<Draft, ApiError> {
    Ok(load_json(&st.db, DRAFT).await?.unwrap_or_default())
}
async fn usage(st: &AppState, c: &Config, require_known: bool) -> Result<Vec<String>, ApiError> {
    st.traffic.book.lock().await.policy_usage(c, now_secs(), require_known)
}
async fn status(
    State(st): State<AppState>,
    _: AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
) -> Reply {
    let agent = agent_status(&st).await?;
    let live = read(&st).await?;
    let draft = draft(&st).await?;
    let exceeded = usage(&st, &live.config, false).await.ok();
    let now = now_secs();
    let effects: Vec<_> = live
        .config
        .rules
        .iter()
        .map(|r| r.effective(now, exceeded.as_ref().is_some_and(|set| set.contains(&r.mac))))
        .collect();
    Ok(Json(json!({"draft":draft,"live":live,"protected":protected(addr,scheme),"exceeded":exceeded,"effects":effects,
        "pending":agent.pending_for(&POLICY),"other_pending":agent.other_pending(&POLICY),"server_now_ms":changes::now_ms(),
        "warning":*st.policy.warning.lock().await,"last":changes::last_for(&st,&POLICY,&agent).await?})))
}
async fn save(
    State(st): State<AppState>,
    AuthedUser(user): AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    input: Result<Json<Draft>, JsonRejection>,
) -> Reply {
    let Json(mut d) = input.map_err(|_| bad())?;
    d.config.validate().map_err(|v| ApiError::BadRequest(v.into()))?;
    let mut slot = st.policy.preview.lock().await;
    if d.revision != draft(&st).await?.revision {
        return Err(stale());
    }
    d.revision = Some(new_token());
    store_json(&st.db, DRAFT, &d).await?;
    *slot = None;
    drop(slot);
    audit(
        &st.db,
        Some(&user.username),
        "policy_saved",
        &addr.ip().to_string(),
        Some(format!("设备规则 {} 条", d.config.rules.len())),
    )
    .await;
    Ok(Json(json!(d)))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preview {
    revision: String,
}
fn summary(c: &Config) -> Value {
    let rules:Vec<_>=c.rules.iter().map(|r|json!({
        "device":format!("**:**:**:**:{}",&r.mac[12..]),"up":r.up,"down":r.down,"quota":r.quota,"window":r.window
    })).collect();
    json!({"wan":c.wan,"cake_mbps":c.cake_mbps,"rules":rules})
}
async fn preview(State(st): State<AppState>, AuthedUser(user): AuthedUser, Json(q): Json<Preview>) -> Reply {
    let mut slot = st.policy.preview.lock().await;
    *slot = None;
    let d = draft(&st).await?;
    if d.revision.as_ref() != Some(&q.revision) {
        return Err(stale());
    }
    let live = read(&st).await?;
    let over = usage(&st, &d.config, true).await?;
    let plan = Plan { before: live.config, after: d.config, exceeded: over };
    plan.validate().map_err(|v| ApiError::BadRequest(v.into()))?;
    let req = AgentRequest::Preflight { writes: vec![], reload: ReloadAction::Policy { plan: plan.clone() } };
    let checks = match agent_client::send(&st.cfg.agent_socket, &req).await? {
        AgentResponse::Preflight { checks } => checks,
        AgentResponse::Error { message } => return Err(ApiError::Conflict(message)),
        _ => return Err(stale()),
    };
    let id = (!checks.is_empty() && checks.iter().all(|c| !c.is_fail())).then(new_token);
    let value = json!({"id":id,"before":summary(&plan.before),"after":summary(&plan.after),
        "checks":checks,"exceeded":plan.exceeded.len()});
    if let Some(id) = id {
        *slot = Some(Ticket { plan, session: user.token_hash, revision: q.revision, id, created: Instant::now() });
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
async fn apply(
    State(st): State<AppState>,
    AuthedUser(user): AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
    body: Result<Json<Apply>, JsonRejection>,
) -> Reply {
    if !protected(addr, scheme) {
        return Err(ApiError::Forbidden("请从局域网 HTTPS 管理入口应用设备策略"));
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
    let mut slot = st.policy.preview.lock().await;
    let t = slot
        .as_ref()
        .filter(|t| t.session == user.token_hash && t.id == q.preview_id && t.created.elapsed().as_secs() < 300)
        .ok_or_else(stale)?;
    let d = draft(&st).await?;
    if d.revision.as_ref() != Some(&t.revision)
        || d.config != t.plan.after
        || usage(&st, &d.config, true).await? != t.plan.exceeded
    {
        return Err(stale());
    }
    let plan = slot.take().ok_or_else(stale)?.plan;
    let request_id = changes::new_request_id();
    let record = PendingRecord { request_id, change_id: None, rendered: plan.after.clone() };
    store_json(&st.db, POLICY.pending_key, &record).await?;
    audit(&st.db, Some(&user.username), "policy_apply_requested", &ip, None).await;
    let req = AgentRequest::Apply { writes: vec![], reload: ReloadAction::Policy { plan }, request_id };
    match agent_client::send(&st.cfg.agent_socket, &req).await {
        Ok(r @ AgentResponse::Applied { change_id, .. }) => {
            store_json(&st.db, POLICY.pending_key, &PendingRecord { change_id: Some(change_id), ..record }).await?;
            audit(&st.db, Some(&user.username), "policy_applied_pending", &ip, None).await;
            Ok(Json(json!(r)))
        }
        Ok(AgentResponse::ApplyFailed { message, rolled_back, checks, .. }) => {
            db::clear_module_state(&st.db, POLICY.pending_key).await?;
            audit(&st.db, Some(&user.username), "policy_apply_failed", &ip, None).await;
            Ok(Json(json!({"status":"failed","message":message,"rolled_back":rolled_back,"checks":checks})))
        }
        Ok(AgentResponse::Error { message }) => {
            db::clear_module_state(&st.db, POLICY.pending_key).await?;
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
async fn confirm(
    State(st): State<AppState>,
    AuthedUser(u): AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
    Json(q): Json<Choice>,
) -> Reply {
    if !protected(addr, scheme) {
        return Err(ApiError::Forbidden("请从局域网 HTTPS 确认"));
    }
    changes::decide(&st, &POLICY, &u.username, &addr, q.change_id, true).await
}
async fn undo(
    State(st): State<AppState>,
    AuthedUser(u): AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(q): Json<Choice>,
) -> Reply {
    changes::decide(&st, &POLICY, &u.username, &addr, q.change_id, false).await
}
async fn alerts(st: &AppState, c: &Config, over: &[String]) -> Result<(), ApiError> {
    let date = time::OffsetDateTime::from_unix_timestamp(now_secs() + 28800).unwrap().date().to_string();
    let mut keys = BTreeSet::new();
    let prev = load_json::<BTreeSet<String>>(&st.db, NOTICES).await?.unwrap_or_default();
    for r in &c.rules {
        let Some(q) = &r.quota else { continue };
        let period = if q.monthly { &date[..7] } else { &date };
        let key = auth::sha256_hex(&format!("{}-{period}-{}", r.mac, q.mib));
        if over.contains(&r.mac) || prev.contains(&key) {
            keys.insert(key);
        }
    }
    if keys == prev {
        return Ok(());
    }
    let count = keys.difference(&prev).count();
    store_json(&st.db, NOTICES, &keys).await?;
    if count > 0 {
        let text = format!("{count} 台设备达到用量配额，请在流量页核对。");
        audit(&st.db, Some("system"), "quota_reached", "-", Some(text.clone())).await;
        publish(st, Event::Quota, Notice::new("quota", "设备配额提醒", text)).await;
    }
    Ok(())
}
async fn update(st: &AppState) -> Result<(), ApiError> {
    let Some(c) = load_json::<Config>(&st.db, POLICY.applied_key).await? else { return Ok(()) };
    if !c.enabled() {
        return Ok(());
    }
    let over = usage(st, &c, false).await?;
    let result = send(st, AgentRequest::SyncPolicy { config: c.clone(), exceeded: over.clone() }).await?;
    if !result.active {
        return Err(stale());
    }
    alerts(st, &c, &over).await
}
pub async fn tick(st: &AppState) {
    if let Ok(_guard) = st.apply_lock.try_lock() {
        let failed = update(st).await.is_err();
        let mut warning = st.policy.warning.lock().await;
        if failed && !*warning {
            tracing::warn!("设备策略刷新暂停，请核对出口、用量与队列归属");
        }
        *warning = failed;
    }
}
