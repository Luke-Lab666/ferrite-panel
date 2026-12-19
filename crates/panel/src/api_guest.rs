use crate::{
    api_network_change::{self as change, Module},
    changes::{GUEST, ModuleDef},
    state::AppState,
};
use axum::Router;
pub use change::Runtime;
use ferrite_proto::{
    AgentRequest, AgentResponse, ReloadAction,
    guest::{Config, Plan, Status},
};

pub(crate) struct Guest;
impl Module for Guest {
    type Config = Option<Config>;
    type Status = Status;
    const DRAFT: &'static str = "guest_draft";
    const DEF: &'static ModuleDef = &GUEST;
    const READ: AgentRequest = AgentRequest::ReadGuest;
    const SAVED: &'static str = "guest_saved";
    const APPLY_REQUESTED: &'static str = "guest_apply_requested";
    const APPLIED_PENDING: &'static str = "guest_applied_pending";
    const APPLY_FAILED: &'static str = "guest_apply_failed";
    fn runtime(st: &AppState) -> &Runtime {
        &st.guest
    }
    fn decode(response: AgentResponse) -> Option<Status> {
        match response {
            AgentResponse::Guest { state } => Some(*state),
            _ => None,
        }
    }
    fn current(live: &Status) -> &Self::Config {
        &live.config
    }

    fn validate(c: &Self::Config) -> Result<(), &'static str> {
        c.as_ref().map_or(Ok(()), Config::validate)
    }
    fn plan(live: &Status, after: &Self::Config) -> Result<ReloadAction, &'static str> {
        let plan = Plan { before: live.config.clone(), after: after.clone() };
        plan.validate()?;
        Ok(ReloadAction::Guest { plan })
    }
    fn summary(c: &Self::Config) -> String {
        if c.is_some() { "启用" } else { "停用" }.into()
    }
}
pub fn router() -> Router<AppState> {
    change::router::<Guest>()
}
