//! 临时目录和假执行 agent 内的接口回归；无真实 tailscaled 或系统网络操作。
use crate::tests::{req, req_from, send};
use crate::tests_lan::{Env, env};
use ferrite_proto::tailscale::{Prefs, Service, Status};
use serde_json::{Value, json};
use std::{os::unix::fs::PermissionsExt, time::Duration};

async fn setup() -> Env {
    let e = env(Duration::from_millis(300)).await;
    let state = Status {
        installed: true,
        service: Some(Service { running: true, enabled: true }),
        backend: "Running".into(),
        prefs: Some(Prefs { accept_dns: true, ..Default::default() }),
        ..Default::default()
    };
    std::fs::write(e.agent_file("fake-tailscale.json"), serde_json::to_vec(&state).unwrap()).unwrap();
    e
}
async fn run(e: &Env, id: &Value) -> (axum::http::StatusCode, Value) {
    e.post("/api/tailscale/apply", json!({"preview_id":id,"acknowledge_risk":true})).await
}

#[tokio::test]
async fn summary_is_authenticated_and_omits_devices_and_preferences() {
    let e = setup().await;
    let uri = "/api/tailscale/summary";
    assert_eq!(send(&e.app, req("GET", uri, None, None)).await.0, 401);
    let (s, value) = e.get(uri).await;
    assert_eq!(s, 200);
    assert_eq!(value, json!({"installed":true, "running":true, "backend":"Running", "online":null}));
    assert!(e.get("/api/tailscale/status").await.1["live"]["prefs"].is_object());
}

#[tokio::test]
async fn tailscale_draft_is_private_and_preview_is_single_use() {
    let e = setup().await;
    let path = e.data_dir.path().join("config/tailscale.toml");
    for route in ["config", "status", "save", "preview", "apply", "account", "confirm", "rollback-now"] {
        let method = if matches!(route, "config" | "status") { "GET" } else { "POST" };
        let r = req(method, &format!("/api/tailscale/{route}"), None, Some(json!({})));
        assert_eq!(send(&e.app, r).await.0, 401);
    }
    let live = e.get("/api/tailscale/status").await.1["live"].clone();
    assert!(!path.exists());
    let mut prefs = live["prefs"].clone();
    prefs["accept_dns"] = json!(false);
    prefs["routes"] = json!(["192.168.50.0/24"]);
    let save = json!({"prefs":prefs});
    let (s, d) = e.post("/api/tailscale/save", save.clone()).await;
    assert_eq!(s, 200, "{d}");
    assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(e.post("/api/tailscale/save", save).await.0, 409);
    assert_eq!(e.get("/api/tailscale/status").await.1["live"], live);
    let (_, preview) = e.post("/api/tailscale/preview", json!({"revision":d["revision"]})).await;
    assert!(preview["diff"].as_str().unwrap().contains("192.168.50.0/24"));
    let id = &preview["preview_id"];
    let (s, res) = run(&e, id).await;
    assert_eq!(s, 200, "{res}");
    assert_eq!(res["status"], "applied");
    assert_eq!(e.get("/api/tailscale/status").await.1["live"]["prefs"], prefs);
    assert_eq!(e.decide("tailscale", "confirm", &res["change_id"]).await.0, 200);
    assert_eq!(run(&e, id).await.0, 409);
    assert!(e.get("/api/tailscale/status").await.1["pending"].is_null());
}

#[tokio::test]
async fn tailscale_remote_guard_service_timeout_and_account() {
    let e = setup().await;
    for (name, body) in
        [("preview", json!({"action":"stop"})), ("account", json!({"action":"logout","acknowledge_risk":true}))]
    {
        let r = req_from("POST", &format!("/api/tailscale/{name}"), Some(&e.ck), Some(body), "100.70.1.2");
        assert_eq!(send(&e.app, r).await.0, 403);
    }
    let (_, p) = e.post("/api/tailscale/preview", json!({"action":"stop"})).await;
    let (_, res) = run(&e, &p["preview_id"]).await;
    assert_eq!(res["status"], "applied");
    assert_eq!(e.get("/api/wan/status").await.1["other_pending"], "tailscale");
    let logout = json!({"action":"logout","acknowledge_risk":true});
    assert_eq!(e.post("/api/tailscale/account", logout.clone()).await.0, 409);
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let s = e.get("/api/tailscale/status").await.1;
            if s["last"]["kind"] == "rolled_back_timeout" && s["busy"] == false {
                assert_eq!(s["live"]["service"]["running"], true);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    let (s, result) = e.post("/api/tailscale/account", logout).await;
    assert_eq!(s, 200, "{result}");
    let (_, v) = e.post("/api/tailscale/account", json!({"action":"login","acknowledge_risk":true})).await;
    assert!(v["login_url"].as_str().unwrap().starts_with("https://login.tailscale.com/"));
    assert!(!e.get("/api/tailscale/status").await.1.to_string().contains("login.tailscale.com"));
    let leaks: i64 = e
        .state
        .db
        .call(|c| {
            c.query_row("SELECT COUNT(*) FROM audit_log WHERE detail LIKE '%login.tailscale.com%'", [], |r| r.get(0))
        })
        .await
        .unwrap();
    assert_eq!(leaks, 0);
}

#[tokio::test]
async fn tailscale_external_changes_invalidate_preview_and_do_not_write() {
    let e = setup().await;
    let (_, p) = e.post("/api/tailscale/preview", json!({"action":"disable"})).await;
    let path = e.agent_file("fake-tailscale.json");
    let mut actual: Status = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    actual.service.as_mut().unwrap().running = false;
    let bytes = serde_json::to_vec(&actual).unwrap();
    std::fs::write(&path, &bytes).unwrap();
    let (_, res) = run(&e, &p["preview_id"]).await;
    assert_eq!(res["status"], "failed");
    assert_eq!(res["rolled_back"], false);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert!(e.get("/api/tailscale/status").await.1["pending"].is_null());
}
