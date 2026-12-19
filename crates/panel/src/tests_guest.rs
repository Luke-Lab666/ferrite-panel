//! 仅操作回环面板、独立数据库和临时假执行 agent。不会向外部发送通知。
use crate::{
    tests::{req, req_from, send},
    tests_lan::{Env, env},
};
use serde_json::{Value, json};
use std::time::Duration;
const PW: &str = "a-brand-new-password";
fn config() -> Value {
    json!({"revision":null,"config":{"port":"lan1","wan":"wan0","vlan":33,"gateway":"192.168.77.1","prefix":24,
            "start":"192.168.77.20","end":"192.168.77.50","dns":"1.1.1.1"}})
}
async fn submit(e: &Env, path: &str, b: Value) -> (u16, Value) {
    let r = req_from("POST", &format!("/api/guest/{path}"), Some(&e.ck), Some(b), "127.0.0.1");
    let (code, _, b) = send(&e.app, r).await;
    (code.as_u16(), b)
}
async fn prepared() -> (Env, Value) {
    let e = env(Duration::from_secs(20)).await;
    let (code, d) = submit(&e, "save", config()).await;
    assert_eq!(code, 200);
    let (code, p) = submit(&e, "preview", json!({"revision":d["revision"]})).await;
    assert_eq!(code, 200);
    assert_eq!(p["before"], Value::Null);
    assert_eq!(p["after"], config()["config"]);
    assert!(p["id"].is_string());
    assert!(!e.agent_file("fake-guest.nft").exists());
    (e, json!({"preview_id":p["id"],"acknowledge":true,"password":PW}))
}
#[tokio::test]
async fn unauthenticated_and_remote_or_unconfirmed_apply_are_denied() {
    let (e, q) = prepared().await;
    for (verb, path) in [
        ("GET", "status"),
        ("POST", "save"),
        ("POST", "preview"),
        ("POST", "apply"),
        ("POST", "confirm"),
        ("POST", "rollback-now"),
    ] {
        assert_eq!(send(&e.app, req(verb, &format!("/api/guest/{path}"), None, None)).await.0, 401);
    }
    assert_eq!(e.post("/api/guest/apply", q.clone()).await.0, 403);
    let app = crate::routes::router(e.state.clone(), crate::routes::Scheme::Https);
    let r = req_from("POST", "/api/guest/apply", Some(&e.ck), Some(q.clone()), "100.64.0.2");
    assert_eq!(send(&app, r).await.0, 403);
    let mut no = q.clone();
    no["acknowledge"] = json!(false);
    assert_eq!(submit(&e, "apply", no).await.0, 400);
    let mut wrong = q;
    wrong["password"] = json!("wrong");
    assert_eq!(submit(&e, "apply", wrong).await.0, 403);
    assert!(!e.agent_file("fake-guest.nft").exists());
}
#[tokio::test]
async fn stale_revision_and_session_tokens_cannot_replay() {
    let (e, q) = prepared().await;
    assert_eq!(submit(&e, "save", config()).await.0, 409);
    let second = crate::tests::login(&e.app, PW).await.1.unwrap();
    let r =
        req_from("POST", "/api/guest/apply", Some(&crate::tests::cookie_pair(&second)), Some(q.clone()), "127.0.0.1");
    assert_eq!(send(&e.app, r).await.0, 409);
    let (_, s) = e.get("/api/guest/status").await;
    let mut update = s["draft"].clone();
    update["config"]["vlan"] = json!(40);
    assert_eq!(submit(&e, "save", update).await.0, 200);
    assert_eq!(submit(&e, "apply", q).await.0, 409);
    assert!(!e.agent_file("fake-guest.nft").exists());
}
#[tokio::test]
async fn apply_then_manual_rollback_leaves_saved_draft() {
    let (e, q) = prepared().await;
    let (code, r) = submit(&e, "apply", q.clone()).await;
    assert_eq!(code, 200);
    assert_eq!(r["status"], "applied");
    assert!(e.read("fake-guest.nft").contains("chain transit"));
    assert_eq!(submit(&e, "rollback-now", json!({"change_id":r["change_id"]})).await.0, 200);
    let (_, s) = e.get("/api/guest/status").await;
    assert_eq!(s["live"]["active"], false);
    assert_eq!(s["draft"]["config"]["vlan"], 33);
    assert_eq!(s["last"]["kind"], "rolled_back_manual");
    assert_eq!(submit(&e, "apply", q).await.0, 409);
}
#[tokio::test]

async fn confirmed_enable_then_disable_with_revision_and_audit() {
    let (e, q) = prepared().await;
    let (code, r) = submit(&e, "apply", q).await;
    assert_eq!(code, 200);
    assert_eq!(submit(&e, "confirm", json!({"change_id":r["change_id"]})).await.0, 200);
    let (_, s) = e.get("/api/guest/status").await;
    assert_eq!(s["live"]["active"], true);
    assert_eq!(submit(&e, "preview", json!({"revision":s["draft"]["revision"]})).await.0, 400);
    let (_, d) = submit(&e, "save", json!({"revision":s["draft"]["revision"],"config":null})).await;
    let (_, p) = submit(&e, "preview", json!({"revision":d["revision"]})).await;
    assert_eq!(p["after"], Value::Null);
    assert_eq!(p["before"], config()["config"]);
    let (_, r) = submit(&e, "apply", json!({"acknowledge":true,"preview_id":p["id"],"password":PW})).await;
    assert_eq!(submit(&e, "confirm", json!({"change_id":r["change_id"]})).await.0, 200);
    let (_, s) = e.get("/api/guest/status").await;
    assert_eq!(s["live"]["active"], false);
    assert!(!e.agent_file("fake-guest.nft").exists());
    let log = e.get("/api/logs/audit").await.1.to_string();
    assert!(log.contains("guest_apply_confirmed") && !log.contains(PW) && !log.contains("192.168.77."));
}
#[tokio::test]
async fn preflight_repeats_and_stale_baseline_is_rejected() {
    let (e, q) = prepared().await;
    e.flag("fake-preflight-fail");
    let (_, r) = submit(&e, "apply", q.clone()).await;
    assert_eq!(r["status"], "failed");
    assert!(!e.agent_file("fake-guest.nft").exists());
    assert_eq!(submit(&e, "apply", q).await.0, 409);
    let (_, s) = e.get("/api/guest/status").await;
    let (_, p) = submit(&e, "preview", json!({"revision":s["draft"]["revision"]})).await;
    assert_eq!(p["id"], Value::Null);
    assert_eq!(p["checks"][0]["outcome"], "fail");
}
