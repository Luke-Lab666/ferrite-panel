//! 仅操作回环面板、独立数据库和临时假执行 agent。不会向外部发送通知。
use crate::{
    api_policy,
    db::now_secs,
    tests::{req, req_from, send},
    tests_lan::{Env, env},
    traffic,
};
use serde_json::{Value, json};
use std::time::Duration;
const MAC: &str = "02:00:00:00:00:33";
const PW: &str = "a-brand-new-password";
fn sample(n: u64) -> Value {
    json!({"wan":"wan0","generation":1,"neighbors":[{"mac":MAC,"ip":"192.0.2.5","port":"lan1","reachable":true}],"counters":[{"ip":"192.0.2.5","up":n,"down":n}],"truncated":false})
}
fn config() -> Value {
    json!({"revision":null,"config":{"wan":"wan0","cake_mbps":10,"rules":[{"mac":MAC,"up":2,"down":10,"window":null,
        "quota":{"monthly":false,"mib":1,"action":"block"}}]}})
}
async fn submit(e: &Env, path: &str, b: Value) -> (u16, Value) {
    let r = req_from("POST", &format!("/api/policy/{path}"), Some(&e.ck), Some(b), "127.0.0.1");
    let (code, _, b) = send(&e.app, r).await;
    (code.as_u16(), b)
}
async fn prepared() -> (Env, Value) {
    let e = env(Duration::from_secs(20)).await;
    std::fs::write(e.agent_file("fake-traffic.json"), sample(0).to_string()).unwrap();
    traffic::refresh(&e.state).await;
    let (code, d) = submit(&e, "save", config()).await;
    assert_eq!(code, 200);
    let (code, p) = submit(&e, "preview", json!({"revision":d["revision"]})).await;
    assert_eq!(code, 200);
    assert!(!p.to_string().contains(MAC));
    assert!(p["id"].is_string());
    assert!(!e.agent_file("fake-policy.nft").exists());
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
        assert_eq!(send(&e.app, req(verb, &format!("/api/policy/{path}"), None, None)).await.0, 401);
    }
    assert_eq!(e.post("/api/policy/apply", q.clone()).await.0, 403);
    let app = crate::routes::router(e.state.clone(), crate::routes::Scheme::Https);
    let r = req_from("POST", "/api/policy/apply", Some(&e.ck), Some(q.clone()), "100.64.0.2");
    assert_eq!(send(&app, r).await.0, 403);
    let mut no = q.clone();
    no["acknowledge"] = json!(false);
    assert_eq!(submit(&e, "apply", no).await.0, 400);
    let mut wrong = q;
    wrong["password"] = json!("wrong");
    assert_eq!(submit(&e, "apply", wrong).await.0, 403);
    assert!(!e.agent_file("fake-policy.nft").exists());
}
#[tokio::test]
async fn stale_revision_and_session_tokens_cannot_replay() {
    let (e, q) = prepared().await;
    assert_eq!(submit(&e, "save", config()).await.0, 409);
    let second = crate::tests::login(&e.app, PW).await.1.unwrap();
    let r =
        req_from("POST", "/api/policy/apply", Some(&crate::tests::cookie_pair(&second)), Some(q.clone()), "127.0.0.1");
    assert_eq!(send(&e.app, r).await.0, 409);
    let (_, s) = e.get("/api/policy/status").await;
    let mut update = s["draft"].clone();
    update["config"]["cake_mbps"] = json!(20);
    assert_eq!(submit(&e, "save", update).await.0, 200);
    assert_eq!(submit(&e, "apply", q).await.0, 409);
    assert!(!e.agent_file("fake-policy.nft").exists());
}
#[tokio::test]
async fn apply_then_manual_rollback_leaves_saved_draft() {
    let (e, q) = prepared().await;
    let (code, r) = submit(&e, "apply", q.clone()).await;
    assert_eq!(code, 200);
    assert_eq!(r["status"], "applied");
    assert!(e.read("fake-policy.nft").contains("limit rate over"));
    assert_eq!(submit(&e, "rollback-now", json!({"change_id":r["change_id"]})).await.0, 200);
    let (_, s) = e.get("/api/policy/status").await;
    assert_eq!(s["live"]["active"], false);
    assert_eq!(s["draft"]["config"]["cake_mbps"], 10);
    assert_eq!(s["last"]["kind"], "rolled_back_manual");
    assert_eq!(submit(&e, "apply", q).await.0, 409);
}
#[tokio::test]
async fn quota_blocks_and_notifies_once_and_cannot_be_cleared() {
    let (e, q) = prepared().await;
    let (_, r) = submit(&e, "apply", q).await;
    assert_eq!(submit(&e, "confirm", json!({"change_id":r["change_id"]})).await.0, 200);
    let cfg = json!({"enabled":true,"devices":[{"name":"测试","server":"https://example.invalid","device_key":"fake-test-abc","events":["quota"]}]});
    assert_eq!(e.post("/api/bark/save", cfg).await.0, 200);
    let t = now_secs();
    {
        let mut book = e.state.traffic.book.lock().await;
        book.ingest(serde_json::from_value(sample(0)).unwrap(), vec![], t - 15);
        book.ingest(serde_json::from_value(sample(524288)).unwrap(), vec![], t);
    }
    api_policy::tick(&e.state).await;
    api_policy::tick(&e.state).await;
    let (_, s) = e.get("/api/policy/status").await;
    assert_eq!(s["effects"][0]["blocked"], true);
    assert!(!e.read("fake-policy.nft").contains("limit rate"));
    let (_, history) = e.get("/api/bark/history").await;
    assert_eq!(history.as_array().unwrap().len(), 1);
    assert_eq!(history[0]["attempts"], 0);
    assert!(!history.to_string().contains(MAC));
    let audit = e.get("/api/logs/audit").await.1.to_string();
    assert!(!audit.contains(MAC) && audit.contains("quota_reached") && !audit.contains(PW));
    let r = req_from(
        "POST",
        "/api/traffic/clear",
        Some(&e.ck),
        Some(json!({"password":PW,"acknowledge":true})),
        "127.0.0.1",
    );
    assert_eq!(send(&e.app, r).await.0, 409);
}

#[test]
fn quota_rolls_at_beijing_midnight_and_month_boundary() {
    let mut c: ferrite_proto::policy::Config = serde_json::from_value(config()["config"].clone()).unwrap();
    let mut b = traffic::Book::default();
    let feb = time::Date::from_calendar_date(2026, time::Month::February, 1)
        .unwrap()
        .midnight()
        .assume_utc()
        .unix_timestamp()
        - 28800;
    let jan31 = feb - 86400;
    let ingest = |book: &mut traffic::Book, n, at| book.ingest(serde_json::from_value(sample(n)).unwrap(), vec![], at);
    ingest(&mut b, 0, jan31 - 20);
    ingest(&mut b, 524288, jan31 - 5);
    assert_eq!(b.policy_usage(&c, jan31 - 5, true).unwrap(), vec![MAC]);
    ingest(&mut b, 524288, jan31);
    assert!(b.policy_usage(&c, jan31, true).unwrap().is_empty());
    c.rules[0].quota.as_mut().unwrap().monthly = true;
    assert_eq!(b.policy_usage(&c, jan31, true).unwrap(), vec![MAC]);
    assert!(b.policy_usage(&c, jan31 + 120, true).is_err());
    ingest(&mut b, 524288, feb);
    assert!(b.policy_usage(&c, feb, true).unwrap().is_empty());
}
#[tokio::test]
async fn crossing_threshold_invalidates_preview() {
    let (e, request) = prepared().await;
    let t = now_secs();
    {
        let mut b = e.state.traffic.book.lock().await;
        b.ingest(serde_json::from_value(sample(0)).unwrap(), vec![], t - 15);
        b.ingest(serde_json::from_value(sample(524288)).unwrap(), vec![], t);
    }
    assert_eq!(submit(&e, "apply", request).await.0, 409);
    assert!(!e.agent_file("fake-policy.nft").exists());
}
