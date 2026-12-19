//! 应用配置复用系统预览和变更事务。即时操作也必须验证来源、会话、密码和全局锁。
use crate::{
    agent_client,
    api_auth::verify_current_password,
    api_network_change::{self as change, Module},
    auth::{self, AuthedUser, audit},
    changes::{self, DOCKER, ModuleDef, agent_status},
    error::ApiError,
    routes::Scheme,
    state::AppState,
};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, State, rejection::JsonRejection},
    routing::post,
};
use ferrite_proto::{
    AgentRequest, AgentResponse, ReloadAction,
    docker::{Action, Config, Plan, Status},
    tailscale::is_tail_ip,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::SocketAddr;

struct Docker;
impl Module for Docker {
    type Config = Config;
    type Status = Status;
    const DRAFT: &'static str = "docker_draft";
    const DEF: &'static ModuleDef = &DOCKER;
    const READ: AgentRequest = AgentRequest::ReadDocker;
    const SAVED: &'static str = "docker_saved";
    const APPLY_REQUESTED: &'static str = "docker_apply_requested";
    const APPLIED_PENDING: &'static str = "docker_applied_pending";
    const APPLY_FAILED: &'static str = "docker_apply_failed";
    fn runtime(st: &AppState) -> &change::Runtime {
        &st.docker
    }
    fn decode(response: AgentResponse) -> Option<Status> {
        if let AgentResponse::Docker { state } = response { Some(*state) } else { None }
    }
    fn current(live: &Status) -> &Config {
        &live.config
    }
    fn validate(c: &Config) -> Result<(), &'static str> {
        c.validate()
    }
    fn plan(live: &Status, after: &Config) -> Result<ReloadAction, &'static str> {
        let plan = Plan { before: live.config.clone(), after: after.clone(), lan: live.lan, epoch: live.epoch };
        plan.validate()?;
        Ok(ReloadAction::Docker { plan: Box::new(plan) })
    }
    fn summary(c: &Config) -> String {
        format!("服务 {} 个，计划运行 {} 个", c.services.len(), c.services.values().filter(|a| a.running).count())
    }
}
pub fn router() -> Router<AppState> {
    change::router::<Docker>()
        .route("/sample", post(sample))
        .route("/action", post(action))
        .layer(DefaultBodyLimit::max(32 * 1024))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    container: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    task: Action,
    password: String,
    acknowledge: bool,
}
type Reply = Result<Json<Value>, ApiError>;
fn bad() -> ApiError {
    ApiError::BadRequest("请核对应用操作和参数".into())
}
async fn sample(State(st): State<AppState>, _: AuthedUser, input: Result<Json<Target>, JsonRejection>) -> Reply {
    let Json(Target { container }) = input.map_err(|_| bad())?;
    if !ferrite_proto::docker::id(&container) {
        return Err(bad());
    }
    match agent_client::send(&st.cfg.agent_socket, &AgentRequest::DockerSample { container }).await? {
        AgentResponse::DockerSample { sample } => Ok(Json(json!(sample))),
        AgentResponse::Error { message } => Err(ApiError::Conflict(message)),
        _ => Err(bad()),
    }
}
async fn action(
    State(st): State<AppState>,
    AuthedUser(user): AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
    input: Result<Json<Request>, JsonRejection>,
) -> Reply {
    if is_tail_ip(addr.ip()) || (scheme != Scheme::Https && !addr.ip().to_canonical().is_loopback()) {
        return Err(ApiError::Forbidden("请使用本地 HTTPS 管理入口"));
    }
    let Json(q) = input.map_err(|_| bad())?;
    if !q.acknowledge || q.password.is_empty() || q.password.len() > 512 || !q.task.valid() {
        return Err(bad());
    }
    let ip = addr.ip().to_string();
    verify_current_password(&st, &user, &ip, q.password).await?;
    if !auth::session_exists(&st.db, &user.token_hash).await? {
        return Err(ApiError::Unauthorized);
    }
    let _lock = st.apply_lock.try_lock().map_err(|_| ApiError::Conflict("其他变更正在进行".into()))?;
    changes::ensure_can_apply(&agent_status(&st).await?)?;
    if st.tls.status(&st).await.pending.is_some() {
        return Err(ApiError::Conflict("请先确认 HTTPS 变更".into()));
    }
    let label = match &q.task {
        Action::Pull { .. } => "拉取镜像",
        Action::RemoveImage { .. } => "清理镜像",
        Action::Restart { .. } => "原地重启容器",
        Action::Terminal { .. } => "容器诊断",
        Action::CopyVolume { .. } => "离线复制卷",
        Action::RemoveNetwork { .. } => "删除空闲网络",
    };
    let reply = agent_client::send(&st.cfg.agent_socket, &AgentRequest::DockerAction { task: q.task }).await;
    let event = if matches!(reply, Ok(AgentResponse::DockerResult { .. })) {
        "docker_operation"
    } else {
        "docker_operation_failed"
    };
    audit(&st.db, Some(&user.username), event, &ip, Some(label.into())).await;
    match reply? {
        AgentResponse::DockerResult { summary } => Ok(Json(json!({"summary":summary}))),
        AgentResponse::Error { message } => Err(ApiError::Conflict(message)),
        _ => Err(bad()),
    }
}
fn unhealthy(s: &Status) -> bool {
    s.version.is_none()
        || s.config.services.iter().any(|(key, a)| {
            a.running
                && !s
                    .containers
                    .iter()
                    .any(|c| c.managed && c.name == format!("ferrite-{key}") && c.state == "running" && !c.unhealthy)
        })
}
/// 仅单独订阅后执行。两次连续异常才发送，不包含镜像、容器或日志信息。
pub async fn watch(st: &AppState) -> Result<(), ApiError> {
    use crate::{bark_events::publish, bark_run::Notice};
    const KEY: &str = "docker_watch";
    let before = changes::load_json::<u8>(&st.db, KEY).await?.unwrap_or_default();
    let Ok(Ok(s)) = tokio::time::timeout(std::time::Duration::from_secs(4), change::read::<Docker>(st)).await else {
        return Ok(());
    };
    let next = if unhealthy(&s) { (before.saturating_add(1)).min(2) } else { 0 };
    if before != next {
        changes::store_json(&st.db, KEY, &next).await?;
        if before == 2 || next == 2 {
            let title =
                if next == 2 { "Docker 服务或受管应用异常" } else { "Docker 服务与受管应用已恢复" };
            publish(
                st,
                ferrite_core::bark::Event::Docker,
                Notice::new(if next == 2 { "docker_down" } else { "docker_up" }, title, "请在应用页核对运行状态。"),
            )
            .await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        tests::{req, req_from, send},
        tests_lan::{Env, env},
    };
    use std::time::Duration;
    const PASS: &str = "a-brand-new-password";
    async fn post(e: &Env, path: &str, q: Value) -> (u16, Value) {
        let (s, _, v) =
            send(&e.app, req_from("POST", &format!("/api/docker/{path}"), Some(&e.ck), Some(q), "127.0.0.1")).await;
        (s.as_u16(), v)
    }
    async fn state(e: &Env) -> Value {
        let (s, v) = e.get("/api/docker/status").await;
        assert_eq!(s, 200, "{v}");
        v
    }
    fn task(t: Value) -> Value {
        json!({"acknowledge":true,"password":PASS,"task":t})
    }
    async fn setup() -> (Env, Value) {
        let e = env(Duration::from_secs(10)).await;
        assert!(state(&e).await["live"]["version"].is_null());
        e.flag("fake-docker");
        let pull = task(json!({"action":"pull","tag":"test:1"}));
        assert_eq!(e.post("/api/docker/action", pull.clone()).await.0, 403);
        assert_eq!(post(&e, "action", pull).await.0, 200);
        let digest = state(&e).await["live"]["images"][0]["digest"].clone();
        (
            e,
            json!({"image":"test:1","digest":digest,"running":true,"network":"test","volume":"data","mount":"/data","memory":128,"cpu":50,"port":10080,"target":80,"environment":{},"restart":true,"revision":0}),
        )
    }
    async fn preview(e: &Env, services: Value) -> Value {
        let rev = state(e).await["draft"]["revision"].clone();
        let (code, d) = post(e, "save", json!({"revision":rev,"config":{"services":services}})).await;
        assert_eq!(code, 200, "{d}");
        let (code, p) = post(e, "preview", json!({"revision":d["revision"]})).await;
        assert_eq!(code, 200, "{p}");
        assert!(p["id"].is_string(), "{p}");
        json!({"acknowledge":true,"preview_id":p["id"],"password":PASS})
    }
    #[tokio::test]
    async fn bark_failure_and_quick_recovery_are_both_queued() {
        let e = env(Duration::from_secs(10)).await;
        let st = &e.state;
        *st.bark.config.write().await = serde_json::from_value(json!({"enabled":true,"devices":[
            {"name":"测试","server":"https://example.test","device_key":"fixture","events":["docker"]}
        ]}))
        .unwrap();
        watch(st).await.unwrap();
        assert!(crate::bark_run::history(st).await.unwrap().is_empty());
        watch(st).await.unwrap();
        watch(st).await.unwrap();
        e.flag("fake-docker");
        watch(st).await.unwrap();
        let history = json!(crate::bark_run::history(st).await.unwrap());
        assert_eq!(history.as_array().unwrap().len(), 2);
        assert!(history[0]["title"].as_str().unwrap().contains("恢复"));
        assert!(!history.to_string().contains("fixture"));
        crate::bark_run::cancel_obsolete(st, &Default::default()).await.unwrap();
        assert!(changes::load_json::<u8>(&st.db, "docker_watch").await.unwrap().is_none());
    }
    #[tokio::test]
    async fn permissions_whitelist_and_stale_preview() {
        let (e, a) = setup().await;
        for path in ["status", "sample", "action", "save", "preview", "apply", "rollback-now", "confirm"] {
            let verb = if path == "status" { "GET" } else { "POST" };
            assert_eq!(send(&e.app, req(verb, &format!("/api/docker/{path}"), None, None)).await.0, 401);
        }
        for (key, v) in [
            ("privileged", json!(true)),
            ("memory", json!(4096)),
            ("network", json!("host")),
            ("port", json!(22)),
            ("mount", json!("/etc")),
            ("environment", json!({"PASSWORD":"private"})),
        ] {
            let mut bad = a.clone();
            bad[key] = v;
            assert_eq!(post(&e, "save", json!({"config":{"services":{"demo":bad}}})).await.0, 400);
        }
        assert_eq!(post(&e, "action", task(json!({"action":"pull","tag":"bad"}))).await.0, 400);
        let ticket = preview(&e, json!({"demo":a})).await;
        let mut bad = ticket.clone();
        bad["password"] = json!("wrong");
        assert_eq!(post(&e, "apply", bad).await.0, 403);
        assert_eq!(post(&e, "action", task(json!({"action":"pull","tag":"test:2"}))).await.0, 200);
        assert_eq!(post(&e, "apply", ticket).await.0, 409);
    }
    #[tokio::test]
    async fn lifecycle_rollback_and_volume_retention() {
        let (e, a) = setup().await;
        let install = preview(&e, json!({"demo":a})).await;
        let (s, r) = post(&e, "apply", install.clone()).await;
        assert_eq!(s, 200, "{r}");
        assert_eq!(r["status"], "applied", "{r}");
        assert_eq!(post(&e, "action", task(json!({"action":"pull","tag":"test:2"}))).await.0, 409);
        assert_eq!(post(&e, "confirm", json!({"change_id":r["change_id"]})).await.0, 200);
        assert_eq!(post(&e, "apply", install).await.0, 409);
        let live = state(&e).await["live"].clone();
        let mut current: Status = serde_json::from_value(live.clone()).unwrap();
        assert!(!unhealthy(&current));
        current.containers.clear();
        assert!(unhealthy(&current));
        assert_eq!(post(&e, "sample", json!({"container":live["containers"][0]["id"]})).await.0, 200);
        assert_eq!(
            post(&e, "action", task(json!({"action":"copy_volume","source":"data","destination":"backup"}))).await.0,
            409
        );
        let uninstall = preview(&e, json!({})).await;
        e.flag("fake-docker-health-fail");
        let (_, r) = post(&e, "apply", uninstall).await;
        assert_eq!(r["rolled_back"], true, "{r}");
        assert_eq!(state(&e).await["live"]["config"], live["config"]);
        std::fs::remove_file(e.agent_file("fake-docker-health-fail")).unwrap();
        let ticket = preview(&e, json!({})).await;
        let (_, r) = post(&e, "apply", ticket).await;
        assert_eq!(post(&e, "confirm", json!({"change_id":r["change_id"]})).await.0, 200);
        let live = state(&e).await["live"].clone();
        assert_eq!(live["volumes"][0]["name"], "ferrite-data");
        assert_eq!(live["previous"]["services"]["demo"], a);
        assert_eq!(
            post(&e, "action", task(json!({"action":"copy_volume","source":"data","destination":"backup"}))).await.0,
            200
        );
        assert_eq!(
            post(&e, "action", task(json!({"action":"copy_volume","source":"data","destination":"backup"}))).await.0,
            409
        );
    }
}
