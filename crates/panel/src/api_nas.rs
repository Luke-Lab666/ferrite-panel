//! 复用一次性预览、管理员密码复核、全局变更锁及确认倒计时。
use crate::{
    api_network_change::{self as change, Module},
    changes::{ModuleDef, NAS},
    state::AppState,
};
use axum::Router;
use ferrite_proto::{
    AgentRequest, AgentResponse, ReloadAction,
    nas::{Config, Status},
};

struct Nas;
impl Module for Nas {
    type Config = Config;
    type Status = Status;
    const DRAFT: &'static str = "nas_draft";
    const DEF: &'static ModuleDef = &NAS;
    const READ: AgentRequest = AgentRequest::ReadNas;
    const SAVED: &'static str = "nas_saved";
    const APPLY_REQUESTED: &'static str = "nas_apply_requested";
    const APPLIED_PENDING: &'static str = "nas_applied_pending";
    const APPLY_FAILED: &'static str = "nas_apply_failed";
    fn runtime(st: &AppState) -> &change::Runtime {
        &st.nas
    }
    fn decode(response: AgentResponse) -> Option<Status> {
        if let AgentResponse::Nas { state } = response { Some(*state) } else { None }
    }
    fn current(live: &Status) -> &Config {
        &live.config
    }
    fn validate(c: &Config) -> Result<(), &'static str> {
        c.validate()
    }
    fn plan(live: &Status, after: &Config) -> Result<ReloadAction, &'static str> {
        Ok(ReloadAction::Nas { plan: Box::new(live.plan(after.clone())?) })
    }
    fn summary(c: &Config) -> String {
        format!(
            "挂载={}，可写={}，休眠={}，文件共享={:?}，时间机器={}",
            c.volume.is_some(),
            c.writable,
            c.idle_minutes,
            c.files,
            c.time_machine_gib > 0
        )
    }
}
pub fn router() -> Router<AppState> {
    change::router::<Nas>()
}

#[cfg(test)]
mod tests {
    use crate::tests::{req, req_from, send};
    use crate::tests_lan::{Env, env};
    use serde_json::{Value, json};
    use std::time::Duration;
    const PW: &str = "a-brand-new-password";
    async fn post(e: &Env, action: &str, body: Value) -> (u16, Value) {
        let request = req_from("POST", &format!("/api/nas/{action}"), Some(&e.ck), Some(body), "127.0.0.1");
        let (s, _, v) = send(&e.app, request).await;
        (s.as_u16(), v)
    }
    async fn state(e: &Env) -> Value {
        let (s, v) = e.get("/api/nas/status").await;
        assert_eq!(s, 200);
        v
    }
    fn attach(e: &Env, seq: u64) {
        let lan = e.agent_file("etc/systemd/network/21-ferrite-lan-bridge.network");
        std::fs::create_dir_all(lan.parent().unwrap()).unwrap();
        std::fs::write(lan, "[Network]\nAddress=192.168.50.1/24\n").unwrap();
        let raw = json!({"blockdevices":[
            {"kname":"sda","type":"disk","ro":false,"size":512,"mountpoints":["/"]},
            {"kname":"sdb","type":"disk","ro":false,"size":100000000000u64,"mountpoints":[null],"tran":"sata",
            "disk-seq":seq,"rota":true,"uuid":"deadbeef-1234-4567-8910-012345678901","serial":"hardware-private","fstype":"ext4"}]});
        std::fs::write(e.agent_file("fake-nas.json"), raw.to_string()).unwrap();
    }
    async fn prepare(e: &Env, config: Value) -> Value {
        let state = state(e).await;
        let (s, d) = post(e, "save", json!({"revision":state["draft"]["revision"],"config":config})).await;
        assert_eq!(s, 200);
        let (s, p) = post(e, "preview", json!({"revision":d["revision"]})).await;
        assert_eq!(s, 200, "{p}");
        assert!(p["id"].is_string());
        json!({"preview_id":p["id"],"password":PW,"acknowledge":true})
    }
    async fn change(e: &Env, config: Value) -> Value {
        let ticket = prepare(e, config).await;
        let (code, applied) = post(e, "apply", ticket.clone()).await;
        assert_eq!(code, 200);
        assert_eq!(applied["status"], "applied");
        assert_eq!(post(e, "confirm", json!({"change_id":applied["change_id"]})).await.0, 200);
        assert_eq!(post(e, "apply", ticket).await.0, 409);
        state(e).await
    }
    #[tokio::test]
    async fn rejects_stale_disk_remote_access_and_bad_password() {
        let e = env(Duration::from_secs(10)).await;
        attach(&e, 7);
        for (method, path) in [
            ("GET", "status"),
            ("POST", "save"),
            ("POST", "apply"),
            ("POST", "preview"),
            ("POST", "confirm"),
            ("POST", "rollback-now"),
        ] {
            assert_eq!(send(&e.app, req(method, &format!("/api/nas/{path}"), None, None)).await.0, 401)
        }
        let s = state(&e).await;
        assert!(!s.to_string().contains("hardware-private") && !s.to_string().contains("deadbeef-"));
        let mut c = s["live"]["config"].clone();
        c["volume"] = s["live"]["volumes"][0]["id"].clone();
        c["idle_minutes"] = json!(10);
        let ticket = prepare(&e, c).await;
        assert!(!e.agent_file("fake-nas-mounted").exists());
        assert_eq!(e.post("/api/nas/apply", ticket.clone()).await.0, 403);
        let mut wrong = ticket.clone();
        wrong["password"] = json!("wrong");
        assert_eq!(post(&e, "apply", wrong).await.0, 403);
        attach(&e, 8);
        assert_eq!(post(&e, "apply", ticket).await.0, 409);
        assert!(!e.agent_file("fake-nas-mounted").exists());
    }
    #[tokio::test]
    async fn managed_share_rollback_and_normal_unmount() {
        let e = env(Duration::from_secs(10)).await;
        attach(&e, 11);
        let s = state(&e).await;
        let off = s["live"]["config"].clone();
        let mut c = off.clone();
        c["volume"] = s["live"]["volumes"][0]["id"].clone();
        c["writable"] = json!(true);
        c["auto_mount"] = json!(true);
        let mounted = change(&e, c.clone()).await;
        assert_eq!(mounted["live"]["mounted"], true);
        c["files"] = json!("write");
        c["user"] = json!("testuser");
        c["time_machine_gib"] = json!(32);
        let mut injected = c.clone();
        injected["path"] = json!("/etc");
        assert_eq!(post(&e, "save", json!({"config":injected})).await.0, 400);
        let ticket = prepare(&e, c.clone()).await;
        e.flag("fake-nas-health-fail");
        let (_, result) = post(&e, "apply", ticket).await;
        assert_eq!(result["rolled_back"], true);
        assert_eq!(state(&e).await["live"], mounted["live"]);
        std::fs::remove_file(e.agent_file("fake-nas-health-fail")).unwrap();
        let shared = change(&e, c).await;
        assert_eq!(shared["live"]["sharing"], true);
        assert!(crate::changes::label_of(ferrite_proto::ChangeModule::Nas).contains("共享"));
        let end = change(&e, off).await;
        assert_eq!(end["live"]["mounted"], false);
        let audit = e.get("/api/logs/audit?module=nas").await.1.to_string();
        assert!(audit.contains("nas_saved") && !audit.contains("testuser") && !audit.contains("hardware-private"));
    }
}
