//! 存储页仅允许管理员按需读取。SMART 不接收命令参数、设备路径或挂载路径。
use crate::{agent_client, auth::AuthedUser, error::ApiError, state::AppState};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State, rejection::JsonRejection},
    routing::{get, post},
};
use ferrite_proto::{
    AgentRequest, AgentResponse,
    storage::{Inventory, Smart, Target},
};
use std::time::Duration;

pub fn router() -> Router<AppState> {
    Router::new().route("/disks", get(disks)).route("/smart", post(smart)).layer(DefaultBodyLimit::max(512))
}

async fn request(st: &AppState, q: AgentRequest) -> Result<AgentResponse, ApiError> {
    match tokio::time::timeout(Duration::from_secs(14), agent_client::send(&st.cfg.agent_socket, &q)).await {
        Ok(Ok(AgentResponse::Error { message })) => Err(ApiError::Conflict(message)),
        Ok(Ok(resp)) => Ok(resp),
        _ => Err(ApiError::Conflict("磁盘信息暂时不可用，请核对 agent 状态后重试".into())),
    }
}

async fn disks(State(st): State<AppState>, _: AuthedUser) -> Result<Json<Inventory>, ApiError> {
    match request(&st, AgentRequest::ReadDisks).await? {
        AgentResponse::Disks { inventory } => Ok(Json(inventory)),
        _ => Err(ApiError::Conflict("请核对存储服务版本".into())),
    }
}

async fn smart(
    State(st): State<AppState>,
    _: AuthedUser,
    input: Result<Json<Target>, JsonRejection>,
) -> Result<Json<Smart>, ApiError> {
    let bad = || ApiError::BadRequest("请选择清单中的整盘设备".into());
    let Json(target) = input.map_err(|_| bad())?;
    if !target.valid() {
        return Err(bad());
    }
    match request(&st, AgentRequest::ReadSmart { target }).await? {
        AgentResponse::Smart { report } => Ok(Json(*report)),
        _ => Err(ApiError::Conflict("请核对存储服务版本".into())),
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        tests::{req, send},
        tests_lan::env,
    };
    use serde_json::json;
    use std::time::Duration;
    const LIST: &str = "/api/storage/disks";
    const SMART: &str = "/api/storage/smart";
    #[tokio::test]
    async fn protected_read_only_api_rechecks_hotplug_before_cache() {
        let e = env(Duration::from_secs(15)).await;
        let target = json!({"name":"sda","sequence":11});
        assert_eq!(send(&e.app, req("GET", LIST, None, None)).await.0, 401);
        assert_eq!(send(&e.app, req("POST", SMART, None, Some(target.clone()))).await.0, 401);
        assert_eq!(e.get(LIST).await.1["disks"], json!([]));
        let set_disk = |seq, kind| {
            let d = json!({"kname":"sda","type":"disk","size":8192,"mountpoints":["/private/name"],"ro":false,"rm":false,"tran":kind,"disk-seq":seq});
            std::fs::write(e.agent_file("fake-disks.json"), json!({"blockdevices":[d]}).to_string()).unwrap();
        };
        set_disk(11, "sata");
        let (code, info) = e.get(LIST).await;
        assert_eq!(code, 200);
        assert_eq!(info["simulated"], true);
        assert_eq!(info["disks"][0]["target"], target);
        assert!(!info.to_string().contains("private"));
        assert_eq!(e.post(SMART, json!({"name":"/dev/sda","sequence":11})).await.0, 400);
        assert_eq!(e.post(SMART, json!({"name":"sda","sequence":11,"arguments":["--all"]})).await.0, 400);
        assert_eq!(e.post(SMART, json!({"name":"sda","sequence":12})).await.0, 409);
        let health = e.agent_file("fake-smart-sda.json");
        std::fs::write(&health, r#"{"smartctl":{"exit_status":3},"serial_number":"private-id"}"#).unwrap();
        let (code, r) = e.post(SMART, target.clone()).await;
        assert_eq!(code, 200);
        assert_eq!(r["health"], "standby");
        assert!(!r.to_string().contains("private-id"));
        std::fs::remove_file(&health).unwrap();
        assert_eq!(e.post(SMART, target.clone()).await.1, r);
        set_disk(20, "sata");
        assert_eq!(e.post(SMART, target.clone()).await.0, 409);
        set_disk(11, "usb");
        assert_eq!(e.post(SMART, target.clone()).await.0, 409);
        set_disk(11, "sata");
        e.flag("fake-no-smartctl");
        assert_eq!(e.get(LIST).await.1["smartctl"], false);
        assert_eq!(e.post(SMART, target).await.0, 409);
        assert!(!e.agent_file("fake-actions.log").exists());
    }
}
