//! DDNS 接口。DDNS 改的是服务商那边的记录，不动本机系统，所以不走 agent 和 30 秒回滚，流程是：
//! 保存 → 预览（检测到的地址、服务商现在的值、将要做的改动；只读）→「立即更新一次」→ 启用后由后台任务定时更新。
//!
//! 密钥：存在 `config/ddns.toml`（0600）；任何接口都不返回原文；保存时留空 = 不改。

use std::{net::SocketAddr, path::PathBuf};

use axum::{
    Json, Router,
    extract::{ConnectInfo, Query, State},
    routing::{get, post},
};
use ferrite_core::{
    ddns::{self as dd, DdnsConfig, Entry, Family},
    wan::{self, Issue},
};
use serde::{Deserialize, Serialize};

use crate::{
    api_wan::write_private_atomic,
    auth::{AuthedUser, audit},
    changes::now_ms,
    config::Config,
    ddns_run::{self, Attempt, ExtCache, FamState, HistoryItem, PreviewItem},
    error::ApiError,
    state::AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/config", get(get_config))
        .route("/preview", post(preview))
        .route("/save", post(save))
        .route("/update-now", post(update_now))
        .route("/status", get(status))
        .route("/history", get(history))
}

fn toml_path(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("config/ddns.toml")
}

pub(crate) async fn load_saved(cfg: &Config) -> Result<Option<DdnsConfig>, ApiError> {
    match tokio::fs::read_to_string(toml_path(cfg)).await {
        Ok(s) => DdnsConfig::from_toml(&s)
            .map(Some)
            .map_err(|_| ApiError::Internal("ddns.toml 格式损坏，请重新保存 DDNS 配置".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ApiError::Internal(format!("读取 ddns.toml 失败: {e}"))),
    }
}

/// 已保存配置里的所有密钥（日志脱敏用）
pub(crate) async fn saved_secrets(cfg: &Config) -> Vec<String> {
    load_saved(cfg).await.ok().flatten().map(|c| c.secrets()).unwrap_or_default()
}

/// 去掉密钥，返回给前端
fn public(cfg: &DdnsConfig) -> (DdnsConfig, Vec<bool>) {
    let mut c = cfg.clone();
    let set = c.entries.iter().map(|e| e.provider.secrets().iter().any(|s| !s.is_empty())).collect();
    for e in &mut c.entries {
        e.provider = e.provider.without_secrets();
        // 旧版本允许地址里直接写密钥：回传时打码，再保存会被要求改用 {secret}
        if let dd::Provider::Custom(cp) = &mut e.provider {
            cp.mask_embedded();
        }
    }
    (c, set)
}

/// 留空的密钥用已保存的补上（按名称找同一条、同一服务商）
fn merge_secrets(mut cfg: DdnsConfig, old: Option<&DdnsConfig>) -> DdnsConfig {
    if let Some(old) = old {
        for e in &mut cfg.entries {
            if let Some(o) = old.entries.iter().find(|o| o.name == e.name) {
                e.provider.keep_secrets_from(&o.provider);
            }
        }
    }
    cfg
}

/// 统一成小写、去掉首尾空白
fn normalized(mut cfg: DdnsConfig) -> DdnsConfig {
    for e in &mut cfg.entries {
        e.name = e.name.trim().to_string();
        e.zone = e.zone.trim().trim_end_matches('.').to_ascii_lowercase();
        e.host = e.host.trim().to_ascii_lowercase();
    }
    cfg.v4_query.retain(|u| !u.trim().is_empty());
    cfg.v6_query.retain(|u| !u.trim().is_empty());
    cfg
}

// ───────────── GET /config ─────────────

#[derive(Serialize)]
struct ConfigResp {
    config: Option<DdnsConfig>,
    /// 每条是否已经设置了密钥
    secret_set: Vec<bool>,
    suggested: DdnsConfig,
    default_v4_query: Vec<&'static str>,
    default_v6_query: Vec<&'static str>,
}

async fn get_config(State(st): State<AppState>, _user: AuthedUser) -> Result<Json<ConfigResp>, ApiError> {
    let (config, secret_set) = match load_saved(&st.cfg).await? {
        Some(c) => {
            let (c, s) = public(&c);
            (Some(c), s)
        }
        None => (None, Vec::new()),
    };
    Ok(Json(ConfigResp {
        config,
        secret_set,
        suggested: DdnsConfig::default(),
        default_v4_query: dd::DEFAULT_V4_QUERY.to_vec(),
        default_v6_query: dd::DEFAULT_V6_QUERY.to_vec(),
    }))
}

// ───────────── POST /preview（只读：检测地址、查服务商现在的值） ─────────────

#[derive(Serialize)]
struct PreviewEntry {
    name: String,
    fqdn: String,
    enabled: bool,
    items: Vec<PreviewItem>,
}

#[derive(Serialize)]
struct PreviewResp {
    issues: Vec<Issue>,
    entries: Vec<PreviewEntry>,
}

async fn preview(State(st): State<AppState>, _user: AuthedUser, Json(input): Json<DdnsConfig>) -> Result<Json<PreviewResp>, ApiError> {
    let old = load_saved(&st.cfg).await?;
    let cfg = merge_secrets(normalized(input), old.as_ref());
    let issues = dd::validate(&cfg);
    let mut entries = Vec::new();
    if wan::first_error(&issues).is_none() {
        for e in &cfg.entries {
            entries.push(PreviewEntry { name: e.name.clone(), fqdn: e.fqdn(), enabled: e.enabled, items: ddns_run::preview_entry(&st, &cfg, e).await });
        }
    }
    Ok(Json(PreviewResp { issues, entries }))
}

// ───────────── POST /save ─────────────

#[derive(Serialize)]
struct SaveResp {
    issues: Vec<Issue>,
}

async fn save(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(input): Json<DdnsConfig>,
) -> Result<Json<SaveResp>, ApiError> {
    let issues = save_config(&st, &user.username, &addr.ip().to_string(), input, true).await?;
    Ok(Json(SaveResp { issues }))
}

/// 只有面板编辑时才用当前密钥补空值。导入备份必须保留包内的原值。
pub(crate) async fn save_config(
    st: &AppState, actor: &str, ip: &str, input: DdnsConfig, inherit_secrets: bool,
) -> Result<Vec<Issue>, ApiError> {
    let _g = st.ddns_save_lock.lock().await;
    let old = load_saved(&st.cfg).await?;
    let cfg = normalized(input);
    let cfg = if inherit_secrets { merge_secrets(cfg, old.as_ref()) } else { cfg };
    let issues = dd::validate(&cfg);
    if let Some(msg) = wan::first_error(&issues) {
        return Err(ApiError::BadRequest(msg.to_string()));
    }
    let text = cfg.to_toml().map_err(|e| ApiError::Internal(format!("序列化 ddns.toml 失败: {e}")))?;
    write_private_atomic(&toml_path(&st.cfg), &text)
        .await
        .map_err(|e| ApiError::Internal(format!("写入 ddns.toml 失败: {e}")))?;
    let detail = crate::audit_log::save_summary(old.as_ref(), &cfg);
    audit(&st.db, Some(actor), "ddns_saved", ip, Some(detail)).await;
    ddns_run::on_saved(st, &cfg).await;
    Ok(issues)
}

// ───────────── POST /update-now ─────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateNowReq {
    name: String,
}

#[derive(Serialize)]
struct UpdateNowItem {
    family: Family,
    #[serde(flatten)]
    attempt: Attempt,
}

async fn update_now(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<UpdateNowReq>,
) -> Result<Json<Vec<UpdateNowItem>>, ApiError> {
    let cfg = load_saved(&st.cfg).await?.ok_or_else(|| ApiError::BadRequest("请先保存配置".into()))?;
    if !cfg.entries.iter().any(|e| e.name == req.name) {
        return Err(ApiError::BadRequest("没有这一条（请先保存）".into()));
    }
    let results = ddns_run::update_now(&st, &req.name)
        .await
        .ok_or_else(|| ApiError::Conflict("后台正在检查（可能在等服务商响应），请稍后再点".into()))?;
    let failed = results.iter().any(|(_, _, a)| a.result == "failed");
    let summary = results.iter().map(|(_, f, a)| format!("{}：{}", f.record_type(), a.message)).collect::<Vec<_>>().join("；");
    let action = if failed { "ddns_update_failed" } else { "ddns_update_now" };
    audit(&st.db, Some(&user.username), action, &addr.ip().to_string(), Some(format!("「{}」{summary}", req.name))).await;
    Ok(Json(results.into_iter().map(|(_, family, attempt)| UpdateNowItem { family, attempt }).collect()))
}

// ───────────── GET /status ─────────────

#[derive(Serialize)]
struct FamStatus {
    family: Family,
    source: dd::AddrSource,
    #[serde(flatten)]
    state: FamState,
}

#[derive(Serialize)]
struct EntryStatus {
    name: String,
    enabled: bool,
    provider: &'static str,
    fqdn: String,
    families: Vec<FamStatus>,
}

#[derive(Serialize)]
struct StatusResp {
    wan_iface: Option<String>,
    interval_min: u32,
    external_v4: Option<ExtCache>,
    external_v6: Option<ExtCache>,
    entries: Vec<EntryStatus>,
    /// 后台任务的节拍（毫秒），用来估计下次检查的时间
    tick_ms: u64,
    server_now_ms: i64,
}

fn entry_status(st: &AppState, e: &Entry) -> EntryStatus {
    let target = e.target_key();
    EntryStatus {
        name: e.name.clone(),
        enabled: e.enabled,
        provider: e.provider.label(),
        fqdn: e.fqdn(),
        families: e.families().into_iter().map(|f| FamStatus { family: f, source: e.source(f), state: st.ddns.fam(&target, f) }).collect(),
    }
}

async fn status(State(st): State<AppState>, _user: AuthedUser) -> Result<Json<StatusResp>, ApiError> {
    let cfg = load_saved(&st.cfg).await?.unwrap_or_default();
    let mut ext = st.ddns.ext();
    Ok(Json(StatusResp {
        wan_iface: ddns_run::wan_iface(&st).await,
        interval_min: cfg.interval_min,
        external_v4: ext.remove(&Family::V4),
        external_v6: ext.remove(&Family::V6),
        entries: cfg.entries.iter().map(|e| entry_status(&st, e)).collect(),
        tick_ms: st.cfg.ddns.tick.as_millis() as u64,
        server_now_ms: now_ms(),
    }))
}

// ───────────── GET /history ─────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryParams {
    name: Option<String>,
    limit: Option<i64>,
}

async fn history(State(st): State<AppState>, _user: AuthedUser, Query(p): Query<HistoryParams>) -> Result<Json<Vec<HistoryItem>>, ApiError> {
    let name = p.name.filter(|n| !n.is_empty());
    if name.as_ref().is_some_and(|n| n.chars().count() > 32) {
        return Err(ApiError::BadRequest("名称太长".into()));
    }
    Ok(Json(ddns_run::history(&st, name, p.limit.unwrap_or(100).clamp(1, 100)).await?))
}
