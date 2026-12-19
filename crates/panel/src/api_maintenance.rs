//! 运维只读摘要、诊断导出和两个封闭动作。只允许管理员通过受保护入口提交动作。
use crate::{
    agent_client,
    api_auth::verify_current_password,
    auth::{self, AuthedUser, SessionUser},
    changes,
    db::now_secs,
    error::ApiError,
    health,
    routes::Scheme,
    state::AppState,
};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, State, rejection::JsonRejection},
    routing::{get, post},
};
use ferrite_proto::{AgentRequest, AgentResponse, maintenance::Schedule, tailscale::is_tail_ip};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{net::SocketAddr, path::Path};

type Reply = Result<Json<Value>, ApiError>;
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/status", get(status))
        .route("/router", get(crate::router_status::read))
        .route("/diagnostics", get(diagnostics))
        .route("/wake", post(wake))
        .route("/reboot", post(reboot))
}

fn secure(addr: SocketAddr, scheme: Scheme) -> bool {
    scheme == Scheme::Https || addr.ip().to_canonical().is_loopback()
}
fn bad() -> ApiError {
    ApiError::BadRequest("参数不完整或未确认操作".into())
}
async fn authorize(
    st: &AppState,
    user: &SessionUser,
    addr: SocketAddr,
    scheme: Scheme,
    pw: String,
) -> Result<(), ApiError> {
    if !secure(addr, scheme) {
        return Err(ApiError::Forbidden("请使用可信 HTTPS 管理地址"));
    }
    if pw.is_empty() || pw.len() > 512 {
        return Err(bad());
    }
    verify_current_password(st, user, &addr.ip().to_string(), pw).await?;
    if !auth::session_exists(&st.db, &user.token_hash).await? {
        return Err(ApiError::Unauthorized);
    }
    Ok(())
}

fn reboot_info(res: AgentResponse) -> Reply {
    match res {
        AgentResponse::RebootState { state, simulated } => Ok(Json(json!({"state":state,"simulated":simulated}))),
        AgentResponse::Error { message } => Err(ApiError::Conflict(message)),
        _ => Err(ApiError::AgentUnavailable("请检查 agent 运维协议版本".into())),
    }
}

async fn read_hardware(st: &AppState, diagnostic: bool) -> Result<Value, ApiError> {
    let (readings, clock, storage) = tokio::join!(
        tokio::task::spawn_blocking(|| (
            health::ports(Path::new("/sys/class/net")),
            health::frequency(Path::new("/sys/devices/system/cpu")),
        )),
        health::clock(),
        health::storage()
    );
    let (mut ports, frequency_mhz) = readings?;
    if diagnostic {
        for (i, p) in ports.iter_mut().enumerate() {
            p.name = format!("port-{}", i + 1)
        }
    }
    let sample = st.metrics.latest().filter(|s| changes::now_ms().abs_diff(s.ts) < 30_000);
    let host = st.metrics.info();
    let load = sample.as_ref().map(|s| {
        json!({
            "cpu":s.cpu,"memory":health::usage(s),"temperature":s.temp_c,"uptime":s.uptime,
            "load":s.load,"sample_ms":s.ts,
        })
    });
    let mut out = json!({
        "version":host.version,"arch":host.arch,"cores":host.cpu_cores,"memory_bytes":host.mem_total,"frequency_mhz":frequency_mhz,
        "sample":load,"ports":ports,"storage":storage,"synchronized":clock.synchronized,
        "ntp":clock.ntp,"server_now":now_secs(),"proxy":st.cfg.proxy.is_some(),
    });
    if !diagnostic {
        out["host"] = json!(host);
        out["timezone"] = json!(clock.timezone);
    }
    Ok(out)
}

async fn status(
    State(st): State<AppState>,
    _: AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
) -> Reply {
    let (hardware, agent) =
        tokio::join!(read_hardware(&st, false), agent_client::send(&st.cfg.agent_socket, &AgentRequest::ReadReboot));
    let plan = agent.and_then(reboot_info).ok().map(|r| r.0);
    Ok(Json(json!({"hardware":hardware?,"reboot":plan,"secure":secure(addr,scheme),"remote":is_tail_ip(addr.ip())})))
}

/// 白名单导出，不采集配置文件、原始日志、域名、地址、网卡名、任务详情或设备标识。
async fn diagnostics(
    State(st): State<AppState>,
    AuthedUser(user): AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Reply {
    let hardware = read_hardware(&st, true).await?;
    let agent = match agent_client::send(&st.cfg.agent_socket, &AgentRequest::Status).await {
        Ok(AgentResponse::Status { pending, busy, .. }) => {
            json!({"available":true,"pending":pending.is_some(),"busy":busy})
        }
        _ => json!({"available":false}),
    };
    auth::audit(&st.db, Some(&user.username), "maintenance_diagnostics", &addr.ip().to_string(), None).await;
    Ok(Json(json!({"format":1,"hardware":hardware,"agent":agent})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wake {
    mac: String,
    password: String,
    acknowledge: bool,
}
async fn wake(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
    AuthedUser(user): AuthedUser,
    body: Result<Json<Wake>, JsonRejection>,
) -> Reply {
    let Json(req) = body.map_err(|_| bad())?;
    if !req.acknowledge || req.mac.len() != 17 {
        return Err(bad());
    }
    authorize(&st, &user, addr, scheme, req.password).await?;
    let result = match agent_client::send(&st.cfg.agent_socket, &AgentRequest::WakeLan { mac: req.mac }).await {
        Ok(AgentResponse::WakeSent { simulated }) => Ok(Json(json!({"simulated":simulated}))),
        Ok(AgentResponse::Error { message }) => Err(ApiError::Conflict(message)),
        Ok(_) => Err(ApiError::AgentUnavailable("未知的唤醒响应".into())),
        Err(e) => Err(e),
    };
    let action = if result.is_ok() { "maintenance_wake" } else { "maintenance_wake_failed" };
    auth::audit(&st.db, Some(&user.username), action, &addr.ip().to_string(), None).await;
    result
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reboot {
    revision: u64,
    action: Action,
    next: Option<Schedule>,
    password: String,
    acknowledge: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Schedule,
    Cancel,
}

async fn reboot(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
    AuthedUser(user): AuthedUser,
    body: Result<Json<Reboot>, JsonRejection>,
) -> Reply {
    let Json(req) = body.map_err(|_| bad())?;
    if !req.acknowledge || !matches!((&req.action, req.next), (Action::Schedule, Some(_)) | (Action::Cancel, None)) {
        return Err(bad());
    }
    if let Some(task) = req.next {
        if is_tail_ip(addr.ip()) {
            return Err(ApiError::Forbidden("通过 Tailscale 仅允许查看和取消重启任务"));
        }
        task.validate(now_secs()).map_err(|msg| ApiError::BadRequest(msg.into()))?;
    }
    authorize(&st, &user, addr, scheme, req.password).await?;
    let _gate = if req.next.is_some() {
        let gate = st.backups.gate.try_write().map_err(|_| ApiError::Conflict("已有配置操作，请稍后再试".into()))?;
        if st.tls.status(&st).await.pending.is_some()
            || tokio::fs::try_exists(st.cfg.data_dir.join("config/tls.pending.json")).await.unwrap_or(true)
        {
            return Err(ApiError::Conflict("请先完成 HTTPS 确认".into()));
        }
        changes::ensure_can_apply(&changes::agent_status(&st).await?)?;
        Some(gate)
    } else {
        None
    };
    let result =
        agent_client::send(&st.cfg.agent_socket, &AgentRequest::SetReboot { revision: req.revision, next: req.next })
            .await
            .and_then(reboot_info);
    let action = if result.is_err() {
        "maintenance_schedule_failed"
    } else if req.next.is_some() {
        "maintenance_scheduled"
    } else {
        "maintenance_cancelled"
    };
    let detail = req.next.map(|s| format!("首次 UTC 秒 {}，周期 {:?}", s.at, s.repeat));
    auth::audit(&st.db, Some(&user.username), action, &addr.ip().to_string(), detail).await;
    result
}
