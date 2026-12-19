//! 仅连接进程内的临时假 agent。测试不发送 UDP，也不发起系统重启。
use crate::{
    db::now_secs,
    tests::{req, req_from, send},
    tests_lan::{Env, env, lan50},
};
use serde_json::{Value, json};
use std::{fs, time::Duration};

const PW: &str = "a-brand-new-password";
const MAC: &str = "02:00:00:00:11:22";
async fn post(e: &Env, path: &str, body: Value) -> (u16, Value) {
    let r = req_from("POST", &format!("/api/maintenance/{path}"), Some(&e.ck), Some(body), "127.0.0.1");
    let (s, _, b) = send(&e.app, r).await;
    (s.as_u16(), b)
}
fn plan() -> Value {
    json!({"revision":0,"action":"schedule","next":{"at":now_secs()+900,"repeat":"once"},"password":PW,"acknowledge":true})
}

#[tokio::test]
async fn endpoints_require_login_and_confirmation() {
    let e = env(Duration::from_secs(15)).await;
    for (m, p) in [("GET", "status"), ("GET", "router"), ("GET", "diagnostics"), ("POST", "wake"), ("POST", "reboot")] {
        assert_eq!(send(&e.app, req(m, &format!("/api/maintenance/{p}"), None, None)).await.0, 401);
    }
    assert_eq!(e.post("/api/maintenance/reboot", plan()).await.0, 403);
    let mut body = plan();
    body["acknowledge"] = json!(false);
    assert_eq!(post(&e, "reboot", body).await.0, 400);
    let mut body = plan();
    body["password"] = json!("wrong");
    assert_eq!(post(&e, "reboot", body).await.0, 403);
    let mut body = plan();
    body["next"]["at"] = json!(now_secs() + 120);
    assert_eq!(post(&e, "reboot", body).await.0, 400);
    assert!(!e.agent_file("var/lib/ferrite/reboot-plan.json").exists());
}

#[tokio::test]
async fn schedule_requires_idle_agent_and_can_cancel_when_pending() {
    let e = env(Duration::from_secs(30)).await;
    let body = plan();
    let (s, r) = post(&e, "reboot", body.clone()).await;
    assert_eq!(s, 200);
    assert_eq!(r["simulated"], true);
    assert_eq!(r["state"]["next"], body["next"]);
    assert_eq!(post(&e, "reboot", body.clone()).await.0, 409);
    e.save_ok("lan", lan50()).await;
    let (_, p) = e.apply("lan").await;
    assert_eq!(p["result"], "applied");
    let cancel = json!({"revision":1,"action":"cancel","next":null,"password":PW,"acknowledge":true});
    assert_eq!(post(&e, "reboot", cancel).await.0, 200);
    let mut retry = body;
    retry["revision"] = json!(2);
    assert_eq!(post(&e, "reboot", retry).await.0, 409);
    assert_eq!(e.decide("lan", "rollback-now", &p["change_id"]).await.0, 200);
    let (_, status) = e.get("/api/maintenance/status").await;
    assert!(status["reboot"]["state"]["next"].is_null());
    assert_eq!(status["reboot"]["state"]["last"]["outcome"], "cancelled");
    assert!(!e.read("fake-actions.log").contains("scheduled reboot"));
}

#[tokio::test]
async fn wake_is_restricted_and_audited_without_mac() {
    let e = env(Duration::from_secs(15)).await;
    let body = json!({"mac":MAC,"password":PW,"acknowledge":true});
    assert_eq!(post(&e, "wake", body.clone()).await.0, 409);
    let file = e.agent_file("var/lib/misc/ferrite-dnsmasq.leases");
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, format!("0 {MAC} 192.0.2.5 pc *\n")).unwrap();
    let (s, r) = post(&e, "wake", body.clone()).await;
    assert_eq!(s, 200);
    assert_eq!(r["simulated"], true);
    assert_eq!(post(&e, "wake", body).await.0, 409);
    let audit = e.get("/api/logs/audit").await.1.to_string();
    assert!(audit.contains("maintenance_wake") && !audit.contains(PW) && !audit.contains(MAC));
    assert_eq!(e.read("fake-actions.log").lines().count(), 1);
}
#[tokio::test]
async fn exported_diagnostics_use_only_allowlisted_fields() {
    let e = env(Duration::from_secs(15)).await;
    let (s, result) = e.get("/api/maintenance/diagnostics").await;
    assert_eq!(s, 200);
    let h = &result["hardware"];
    assert!(h.get("host").is_none() && h.get("timezone").is_none());
    for port in h["ports"].as_array().unwrap() {
        assert!(port["name"].as_str().unwrap().starts_with("port-"))
    }
    for token in ["hostname", "secret", "device_key", "password", "token_hash", "192.0.2.", "/etc/", "/Users/"] {
        assert!(!result.to_string().contains(token));
    }
    assert_eq!(result["agent"]["available"], true);
}

#[tokio::test]
async fn remote_https_allows_cancellation_but_not_scheduling() {
    let e = env(Duration::from_secs(15)).await;
    let https = crate::routes::router(e.state.clone(), crate::routes::Scheme::Https);
    let remote = |address, body| req_from("POST", "/api/maintenance/reboot", Some(&e.ck), Some(body), address);
    for ip in ["100.65.0.1", "::ffff:100.65.0.1", "fd7a:115c:a1e0::1"] {
        let r = req_from("GET", "/api/maintenance/status", Some(&e.ck), None, ip);
        let (status, _, result) = send(&https, r).await;
        assert_eq!(status, 200);
        assert_eq!(result["remote"], true);
        assert_eq!(result["secure"], true);
        assert_eq!(send(&https, remote(ip, plan())).await.0, 403);
    }
    assert_eq!(post(&e, "reboot", plan()).await.0, 200);
    let cancel = json!({"revision":1,"action":"cancel","password":PW,"acknowledge":true});
    assert_eq!(send(&https, remote("100.65.0.1", cancel)).await.0, 200);
}
