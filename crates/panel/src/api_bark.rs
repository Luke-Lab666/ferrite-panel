//! Bark 仅由已登录的管理员管理。测试只对已保存的设备发送固定内容。
use crate::{
    api_wan::write_private_atomic,
    auth::{AuthedUser, audit},
    bark_run::{self, Notice},
    error::ApiError,
    routes::Scheme,
    state::AppState,
};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, State},
    routing::{get, post},
};
use ferrite_core::bark::{Config, Device};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/config", get(config))
        .route("/save", post(save))
        .route("/test", post(test))
        .route("/history", get(history))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    enabled: bool,
    devices: Vec<Device>,
    #[serde(default)]
    revision: Option<String>,
}

fn public(st: &AppState, cfg: &Config) -> Settings {
    let config = cfg.public();
    Settings { enabled: config.enabled, devices: config.devices, revision: Some(st.bark.revision()) }
}

async fn config(State(st): State<AppState>, _: AuthedUser) -> Json<Settings> {
    let cfg = st.bark.config.read().await;
    Json(public(&st, &cfg))
}

fn stale() -> ApiError {
    ApiError::Conflict("通知设置已更改，请刷新后重新核对".into())
}

async fn save(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
    AuthedUser(user): AuthedUser,
    input: Result<Json<Settings>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<Settings>, ApiError> {
    let Json(q) = input.map_err(|_| ApiError::BadRequest("通知配置格式错误".into()))?;
    let mut old = st.bark.config.write().await;
    let encrypted = old.devices.iter().any(|d| d.encryption.is_some());
    // 老版浏览器没有加密字段，不允许其整表提交时无意中清除已有加密。
    if q.revision.as_ref().map_or(encrypted, |rev| *rev != st.bark.revision()) {
        return Err(stale());
    }
    if (encrypted || q.devices.iter().any(|d| d.encryption.is_some()))
        && scheme != Scheme::Https
        && !addr.ip().to_canonical().is_loopback()
    {
        return Err(ApiError::Forbidden("请通过 HTTPS 或本机安全隧道管理推送加密"));
    }
    let cfg = Config { enabled: q.enabled, devices: q.devices };
    persist(&st, &user.username, addr, &mut old, cfg).await?;
    Ok(Json(public(&st, &old)))
}

// 备份恢复已经验证口令、预览及原设置。不得从现有设备补全备份中缺失的密钥。
pub(crate) async fn restore(st: &AppState, username: &str, addr: SocketAddr, mut cfg: Config) -> Result<(), ApiError> {
    cfg.enabled = false;
    cfg.validate(&Config::default()).map_err(|_| ApiError::BadRequest("备份中的通知设置无效".into()))?;
    let mut old = st.bark.config.write().await;
    persist(st, username, addr, &mut old, cfg).await
}

async fn persist(
    st: &AppState,
    username: &str,
    addr: SocketAddr,
    old: &mut Config,
    mut cfg: Config,
) -> Result<(), ApiError> {
    cfg.validate(old).map_err(|s| ApiError::BadRequest(s.into()))?;
    let data = zeroize::Zeroizing::new(cfg.to_toml().map_err(|_| ApiError::Internal("无法生成通知配置".into()))?);
    write_private_atomic(&st.cfg.data_dir.join("config/bark.toml"), &data)
        .await
        .map_err(|_| ApiError::Internal("无法写入通知配置".into()))?;
    *old = cfg;
    st.bark.changed();
    bark_run::cancel_obsolete(st, old).await?;
    st.bark.wake.notify_one();
    st.sites.wake.notify_one();
    audit(
        &st.db,
        Some(username),
        "bark_saved",
        &addr.ip().to_string(),
        Some(format!(
            "启用={}，设备数={}，加密设备数={}",
            old.enabled,
            old.devices.len(),
            old.devices.iter().filter(|d| d.encryption.is_some()).count()
        )),
    )
    .await;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Test {
    name: String,
    revision: Option<String>,
}

async fn test(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    input: Result<Json<Test>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<i64>, ApiError> {
    let Json(t) = input.map_err(|_| ApiError::BadRequest("测试通知参数错误".into()))?;
    let cfg = st.bark.config.read().await;
    if t.revision.is_some_and(|rev| rev != st.bark.revision()) {
        return Err(stale());
    }
    let d =
        cfg.devices.iter().find(|d| d.name == t.name).ok_or_else(|| ApiError::BadRequest("请先保存该设备".into()))?;
    let n =
        Notice {
            topic: "test".into(), title: "测试通知".into(), summary: "Bark 通知已连接".into(), addresses: None
        };
    let id = bark_run::enqueue(&st, d, n).await?.ok_or(ApiError::TooManyRequests { retry_after: 10 })?;
    drop(cfg);
    audit(&st.db, Some(&user.username), "bark_test", &addr.ip().to_string(), None).await;
    Ok(Json(id))
}

async fn history(State(st): State<AppState>, _: AuthedUser) -> Result<Json<Vec<bark_run::History>>, ApiError> {
    Ok(Json(bark_run::history(&st).await?))
}
