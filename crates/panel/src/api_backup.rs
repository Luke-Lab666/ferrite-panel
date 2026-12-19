//! 面板配置备份。备份只含已保存设置，恢复流程不调用 agent 应用操作。
use crate::{
    api_auth::verify_current_password,
    auth::{self, AuthedUser, SessionUser},
    backup::{self, Module},
    backup_restore::{self, Ticket},
    db,
    error::ApiError,
    routes::Scheme,
    state::AppState,
};
use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Request, State, rejection::JsonRejection},
    http::Method,
    middleware::Next,
    response::Response,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::{Mutex, Notify, RwLock};
use zeroize::Zeroizing;

const POLICY: &str = "backup_daily";
type Reply = Result<Json<Value>, ApiError>;
type Input<T> = Result<Json<T>, JsonRejection>;

#[derive(Default)]
pub struct Runtime {
    pub tickets: Mutex<Vec<Ticket>>,
    pub(crate) gate: RwLock<()>,
    job: Arc<Mutex<()>>,
    wake: Notify,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/list", get(list))
        .route("/create", post(create))
        .route("/policy", post(policy))
        .route("/preview", post(preview))
        .route("/restore", post(restore))
        .route("/export", post(export))
        .route("/import", post(import))
        .route("/delete", post(delete))
        .layer(DefaultBodyLimit::max(1_500_000))
}

fn bad() -> ApiError {
    ApiError::BadRequest("备份参数或文件格式不正确".into())
}
fn busy() -> ApiError {
    ApiError::Conflict("配置正在保存或备份，请稍后重试".into())
}
fn parse<T>(v: Input<T>) -> Result<T, ApiError> {
    v.map(|Json(body)| body).map_err(|_| bad())
}

// 保存仍由各模块的原有锁并发处理。取快照或恢复时短暂独占，避免混入并发写入。
pub async fn serialize_saves(State(st): State<AppState>, req: Request, next: Next) -> Result<Response, ApiError> {
    let op = req.uri().path().rsplit('/').next().unwrap_or_default();
    let _guard =
        if req.method() == Method::POST && matches!(op, "save" | "apply" | "rollback-now" | "confirm" | "account") {
            Some(st.backups.gate.try_read().map_err(|_| busy())?)
        } else {
            None
        };
    Ok(next.run(req).await)
}

async fn allowed(
    st: &AppState,
    user: &SessionUser,
    addr: SocketAddr,
    password: String,
    scheme: Scheme,
) -> Result<(), ApiError> {
    if scheme != Scheme::Https && !addr.ip().to_canonical().is_loopback() {
        return Err(ApiError::Forbidden("请使用受信任的 HTTPS 管理域名操作备份"));
    }
    if password.len() > 512 || password.is_empty() {
        return Err(bad());
    }
    verify_current_password(st, user, &addr.ip().to_string(), password).await?;
    if !auth::session_exists(&st.db, &user.token_hash).await? {
        return Err(ApiError::Unauthorized);
    }
    Ok(())
}

async fn enabled(st: &AppState) -> Result<bool, ApiError> {
    Ok(db::get_module_state(&st.db, POLICY).await?.as_deref() == Some("1"))
}

async fn list(
    State(st): State<AppState>,
    _: AuthedUser,
    axum::Extension(scheme): axum::Extension<Scheme>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
) -> Reply {
    let secure = scheme == Scheme::Https || addr.ip().to_canonical().is_loopback();
    let items = backup::list(&st).await?;
    Ok(Json(json!({"items":items,"automatic":enabled(&st).await?,"secure":secure,"version":ferrite_core::VERSION})))
}

async fn create(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
) -> Reply {
    let _job = st.backups.job.try_lock().map_err(|_| busy())?;
    let _guard = st.backups.gate.try_write().map_err(|_| busy())?;
    let snapshot = backup::capture(&st).await?;
    let id = backup::store(&st, &snapshot, "manual").await?;
    auth::audit(&st.db, Some(&user.username), "backup_created", &addr.ip().to_string(), Some(format!("#{id}"))).await;
    Ok(Json(json!({"id":id})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    enabled: bool,
}
async fn policy(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    input: Input<Policy>,
) -> Reply {
    let req = parse(input)?;
    let _job = st.backups.job.try_lock().map_err(|_| busy())?;
    db::set_module_state(&st.db, POLICY, if req.enabled { "1" } else { "0" }.into()).await?;
    auth::audit(
        &st.db,
        Some(&user.username),
        "backup_policy",
        &addr.ip().to_string(),
        Some(format!("每日检查={}", req.enabled)),
    )
    .await;
    drop(_job);
    if req.enabled {
        st.backups.wake.notify_one();
    }
    Ok(Json(json!({"automatic":req.enabled})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Select {
    id: i64,
    module: Module,
}
async fn preview(
    State(st): State<AppState>,
    AuthedUser(user): AuthedUser,
    input: Input<Select>,
) -> Result<Json<backup_restore::Preview>, ApiError> {
    let req = parse(input)?;
    let _job = st.backups.job.try_lock().map_err(|_| busy())?;
    let _guard = st.backups.gate.try_write().map_err(|_| busy())?;
    Ok(Json(backup_restore::preview(&st, &user, req.id, req.module).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
    token: String,
    password: String,
    acknowledge: bool,
}
async fn restore(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    axum::Extension(scheme): axum::Extension<Scheme>,
    AuthedUser(user): AuthedUser,
    input: Input<Confirm>,
) -> Reply {
    let req = parse(input)?;
    if !req.acknowledge || req.token.len() != 43 {
        return Err(bad());
    }
    let job = st.backups.job.clone().try_lock_owned().map_err(|_| busy())?;
    allowed(&st, &user, addr, req.password, scheme).await?;
    // 客户端中途关闭也要走完原子写入、回退与审计。
    tokio::spawn(async move {
        let _job = job;
        let _guard = st.backups.gate.try_write().map_err(|_| busy())?;
        match backup_restore::restore(&st, &user, addr, &req.token).await {
            Ok(id) => Ok(Json(json!({"previous":id}))),
            Err(e) => {
                auth::audit(&st.db, Some(&user.username), "backup_restore_failed", &addr.ip().to_string(), None).await;
                Err(e)
            }
        }
    })
    .await?
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    id: i64,
    password: String,
    passphrase: String,
}
async fn export(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    axum::Extension(scheme): axum::Extension<Scheme>,
    AuthedUser(user): AuthedUser,
    input: Input<Export>,
) -> Reply {
    let req = parse(input)?;
    if req.passphrase == req.password || req.passphrase.len() > 512 {
        return Err(ApiError::BadRequest("请使用独立的备份口令".into()));
    }
    let guard = st.backups.job.clone().try_lock_owned().map_err(|_| busy())?;
    allowed(&st, &user, addr, req.password, scheme).await?;
    let snapshot = backup::get(&st, req.id).await?;
    let file = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        backup::export(&snapshot, &Zeroizing::new(req.passphrase))
    })
    .await??;
    auth::audit(&st.db, Some(&user.username), "backup_exported", &addr.ip().to_string(), Some(format!("#{}", req.id)))
        .await;
    Ok(Json(json!({"file":file})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Import {
    file: String,
    password: String,
    passphrase: String,
}
async fn import(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    axum::Extension(scheme): axum::Extension<Scheme>,
    AuthedUser(user): AuthedUser,
    input: Input<Import>,
) -> Reply {
    let req = parse(input)?;
    if req.passphrase.len() > 512 {
        return Err(bad());
    }
    let guard = st.backups.job.clone().try_lock_owned().map_err(|_| busy())?;
    allowed(&st, &user, addr, req.password, scheme).await?;
    let (snapshot, _guard) = tokio::task::spawn_blocking(move || {
        backup::import(&req.file, &Zeroizing::new(req.passphrase)).map(|s| (s, guard))
    })
    .await??;
    let id = backup::store(&st, &snapshot, "imported").await?;
    auth::audit(&st.db, Some(&user.username), "backup_imported", &addr.ip().to_string(), Some(format!("#{id}"))).await;
    Ok(Json(json!({"id":id})))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delete {
    id: i64,
    password: String,
}
async fn delete(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    axum::Extension(scheme): axum::Extension<Scheme>,
    AuthedUser(user): AuthedUser,
    input: Input<Delete>,
) -> Reply {
    let req = parse(input)?;
    let _job = st.backups.job.try_lock().map_err(|_| busy())?;
    allowed(&st, &user, addr, req.password, scheme).await?;
    backup::remove(&st, req.id).await?;
    auth::audit(&st.db, Some(&user.username), "backup_deleted", &addr.ip().to_string(), Some(format!("#{}", req.id)))
        .await;
    Ok(Json(json!({"ok":true})))
}

pub(crate) async fn automatic(st: &AppState) -> Result<bool, ApiError> {
    let Ok(_job) = st.backups.job.try_lock() else { return Ok(false) };
    if !enabled(st).await? {
        return Ok(false);
    }
    let last = backup::list(st).await?.into_iter().find(|v| v.kind == backup::AUTO);
    if last.as_ref().is_some_and(|item| db::now_secs() - item.created_at < 86400) {
        return Ok(false);
    }
    let Ok(_guard) = st.backups.gate.try_write() else { return Ok(false) };
    let current = backup::capture(st).await?;
    if current.entries.is_empty() {
        return Ok(false);
    }
    if let Some(item) = last {
        let previous = backup::get(st, item.id).await?;
        let compare = |entries: &[backup::Entry]| serde_json::to_vec(entries).map(Zeroizing::new).map_err(|_| bad());
        if compare(&previous.entries)? == compare(&current.entries)? {
            return Ok(false);
        }
    }
    let id = backup::store(st, &current, backup::AUTO).await?;
    auth::audit(&st.db, Some("system"), "backup_auto", "-", Some(format!("#{id}"))).await;
    Ok(true)
}

pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut end = st.shutdown.subscribe();
        let mut delay = Duration::from_secs(45);
        let mut failed = false;
        loop {
            tokio::select! {
                _=end.changed()=>break,
                _=st.backups.wake.notified()=>{},
                _=tokio::time::sleep(delay)=>{}
            }
            delay = Duration::from_secs(3600);
            let error = automatic(&st).await.is_err();
            if error && !failed {
                auth::audit(&st.db, Some("system"), "backup_auto_failed", "-", None).await;
            }
            failed = error;
        }
    });
}
