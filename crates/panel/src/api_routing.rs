use crate::{
    api_network_change::{self as change, Module},
    changes::{ModuleDef, ROUTING},
    state::AppState,
};
use axum::Router;
pub use change::Runtime;
use ferrite_proto::{
    AgentRequest, AgentResponse, ReloadAction,
    routing::{Config, Plan, Status},
};

pub(crate) struct Routing;
impl Module for Routing {
    type Config = Config;
    type Status = Status;
    const DRAFT: &'static str = "routing_draft";
    const DEF: &'static ModuleDef = &ROUTING;
    const READ: AgentRequest = AgentRequest::ReadRouting;
    const SAVED: &'static str = "routing_saved";
    const APPLY_REQUESTED: &'static str = "routing_apply_requested";
    const APPLIED_PENDING: &'static str = "routing_applied_pending";
    const APPLY_FAILED: &'static str = "routing_apply_failed";
    fn runtime(st: &AppState) -> &Runtime {
        &st.routing
    }
    fn decode(response: AgentResponse) -> Option<Status> {
        match response {
            AgentResponse::Routing { state } => Some(*state),
            _ => None,
        }
    }
    fn current(live: &Status) -> &Self::Config {
        &live.config
    }

    fn validate(c: &Config) -> Result<(), &'static str> {
        c.validate()
    }
    fn plan(live: &Status, after: &Config) -> Result<ReloadAction, &'static str> {
        let lan = live.lan.clone().ok_or("请先核对主网配置")?;
        let plan = Plan { lan, before: live.config.clone(), after: after.clone() };
        plan.validate()?;
        Ok(ReloadAction::Routing { plan })
    }
    fn summary(c: &Config) -> String {
        let n = c.routes.iter().filter(|r| r.source.is_some()).count();
        format!("静态路由 {} 条，策略路由 {} 条", c.routes.len() - n, n)
    }
}
use crate::{auth::AuthedUser, error::ApiError};
use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    routing::post,
};
use ferrite_proto::routing::lan_address;
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::Ipv4Addr;
pub fn router() -> Router<AppState> {
    change::router::<Routing>().route("/lookup", post(lookup))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    config: Config,
    source: Ipv4Addr,
    destination: Ipv4Addr,
}

/// 只计算当前草稿的匹配结果，不发包、不查询外部服务。
async fn lookup(
    State(st): State<AppState>,
    _: AuthedUser,
    input: Result<Json<Query>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let Json(q) = input.map_err(|_| ApiError::BadRequest("请输入主网来源和目标 IPv4 地址".into()))?;
    let invalid = |msg: &str| ApiError::BadRequest(msg.to_owned());
    let live = change::read::<Routing>(&st).await?;
    let lan = lan_address(live.lan.as_deref().ok_or_else(|| invalid("未检测到有效主网"))?).map_err(invalid)?;
    if !lan.contains(&q.source) || [lan.addr(), lan.broadcast(), lan.network()].contains(&q.source) {
        return Err(invalid("请填写主网内的终端地址"));
    }
    let gateway = q.config.lookup(lan, q.source, q.destination).map_err(invalid)?;
    Ok(Json(json!({"gateway":gateway})))
}
