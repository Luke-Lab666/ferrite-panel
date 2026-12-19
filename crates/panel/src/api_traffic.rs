//! 设备统计只保存在面板。别名和清空统计均不改内核、DHCP 或防火墙。
use crate::{
    api_auth::verify_current_password,
    auth::{self, AuthedUser},
    db::now_secs,
    error::ApiError,
    routes::Scheme,
    state::AppState,
};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, State, rejection::JsonRejection},
    routing::{get, post},
};
use ferrite_proto::traffic::valid_mac;
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::SocketAddr;
type Reply = Result<Json<Value>, ApiError>;
pub fn router() -> Router<AppState> {
    crate::quality::router()
        .route("/status", get(status))
        .route("/history", post(history))
        .route("/alias", post(rename))
        .route("/clear", post(clear))
}
async fn status(State(st): State<AppState>, _: AuthedUser) -> Reply {
    let mut report = st.traffic.book.lock().await.report(now_secs());
    crate::device_names::enrich(&st.db, &mut report).await;
    Ok(Json(report))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    mac: Option<String>,
}
async fn history(State(st): State<AppState>, _: AuthedUser, Json(q): Json<History>) -> Reply {
    st.traffic
        .book
        .lock()
        .await
        .history(q.mac.as_deref(), now_secs())
        .map(Json)
        .ok_or_else(|| ApiError::BadRequest("未找到设备记录".into()))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rename {
    mac: String,
    alias: String,
    previous: String,
}
fn writable(st: &AppState) -> Result<(), ApiError> {
    if st.traffic.disabled { Err(ApiError::Conflict("统计记录加载失败，暂停写入".into())) } else { Ok(()) }
}
async fn rename(
    State(st): State<AppState>,
    AuthedUser(user): AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(q): Json<Rename>,
) -> Reply {
    writable(&st)?;
    let alias = q.alias.trim();
    let mac = q.mac.to_ascii_lowercase();
    if !valid_mac(&mac)
        || alias.chars().count() > 32
        || q.alias.chars().any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
    {
        return Err(ApiError::BadRequest("请检查 MAC 地址，别名限 32 字且不能含控制字符".into()));
    }
    let mut book = st.traffic.book.lock().await;
    if book.alias(&mac) != Some(&q.previous) {
        return Err(ApiError::Conflict("设备或别名已变化，请刷新后再试".into()));
    }
    book.rename(&mac, alias.into());
    if let Err(e) = book.flush(&st.db, now_secs()).await {
        book.rename(&mac, q.previous);
        return Err(e);
    }
    drop(book);
    auth::audit(&st.db, Some(&user.username), "device_alias", &addr.ip().to_string(), None).await;
    Ok(Json(json!({"alias":alias})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Clear {
    acknowledge: bool,
    password: String,
}
async fn clear(
    State(st): State<AppState>,
    AuthedUser(user): AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
    input: Result<Json<Clear>, JsonRejection>,
) -> Reply {
    writable(&st)?;
    if scheme != Scheme::Https && !addr.ip().to_canonical().is_loopback() {
        return Err(ApiError::Forbidden("请使用 HTTPS 管理入口"));
    }
    let bad = || ApiError::BadRequest("请确认清空统计并填写管理员密码".into());
    let Json(q) = input.map_err(|_| bad())?;
    if !q.acknowledge || q.password.is_empty() || q.password.len() > 512 {
        return Err(bad());
    }
    verify_current_password(&st, &user, &addr.ip().to_string(), q.password).await?;
    if !auth::session_exists(&st.db, &user.token_hash).await? {
        return Err(ApiError::Unauthorized);
    }
    let _lock = st.apply_lock.try_lock().map_err(|_| ApiError::Conflict("已有变更操作".into()))?;
    crate::changes::ensure_can_apply(&crate::changes::agent_status(&st).await?)?;
    if crate::api_policy::read(&st).await?.config.rules.iter().any(|r|r.quota.is_some()) {
        return Err(ApiError::Conflict("请先停用配额策略再清空用量".into()));
    }
    st.traffic.book.lock().await.clear(&st.db, now_secs()).await?;
    auth::audit(&st.db, Some(&user.username), "traffic_cleared", &addr.ip().to_string(), None).await;
    Ok(Json(json!({"ok":true})))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        tests::{req, req_from, send},
        tests_lan::env,
        traffic::refresh,
    };
    use std::time::Duration;
    const MAC: &str = "02:aa:00:00:00:01";
    #[tokio::test]
    async fn login_and_clear_requirements() {
        let e = env(Duration::from_secs(15)).await;
        for (method, path) in [("GET", "status"), ("POST", "history"), ("POST", "alias"), ("POST", "clear")] {
            assert_eq!(send(&e.app, req(method, &format!("/api/traffic/{path}"), None, None)).await.0, 401);
        }
        let path = "/api/traffic/clear";
        let clear = json!({"password":"a-brand-new-password","acknowledge":true});
        assert_eq!(e.post(path, clear.clone()).await.0, 403);
        for (input, status) in [
            (json!({"password":"abc","acknowledge":false}), 400),
            (json!({"password":"wrong","acknowledge":true}), 403),
            (clear, 200),
        ] {
            assert_eq!(send(&e.app, req_from("POST", path, Some(&e.ck), Some(input), "127.0.0.1")).await.0, status);
        }
    }
    #[tokio::test]
    async fn fake_socket_reports_devices_and_rename_conflicts_without_audit_identifiers() {
        let e = env(Duration::from_secs(15)).await;
        let demo = json!({"generation":2,"wan":"wan0","truncated":false,"neighbors":[
            {"mac":MAC,"ip":"192.0.2.4","port":"lan1","reachable":true}
        ],"counters":[{"ip":"192.0.2.4","up":5,"down":10}]});
        std::fs::write(e.agent_file("fake-traffic.json"), demo.to_string()).unwrap();
        refresh(&e.state).await;
        let (_, report) = e.get("/api/traffic/status").await;
        assert_eq!(report["rows"][0]["mac"], MAC);
        assert_eq!(report["rows"][0]["online"], true);
        let rename = json!({"mac":MAC,"alias":"书房设备","previous":""});
        let path = "/api/traffic/alias";
        assert_eq!(e.post(path, rename.clone()).await.0, 200);
        assert_eq!(e.post(path, rename).await.0, 409);
        assert_eq!(e.post(path, json!({"mac":MAC,"alias":"x\ny","previous":"书房设备"})).await.0, 400);
        let (_, report) = e.get("/api/traffic/status").await;
        assert_eq!(report["rows"][0]["alias"], "书房设备");
        let (_, history) = e.post("/api/traffic/history", json!({"mac":MAC})).await;
        assert_eq!(history["events"][0]["online"], true);
        let audit = e.get("/api/logs/audit").await.1.to_string();
        assert!(audit.contains("device_alias") && !audit.contains(MAC) && !audit.contains("书房设备"));
    }
}
