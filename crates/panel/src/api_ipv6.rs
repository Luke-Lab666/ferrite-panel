//! IPv6 接口（WAN 前缀委派 + LAN 的 SLAAC/RA + 防火墙的 IPv6 部分），走同一条核心流水线：
//! 校验 → 预检（agent 用真实的 `radvd --configtest`、nft -c）→ 预览 diff → 用户点应用 →
//! agent 写文件 + 重启服务（失败整体回滚）→ 30 秒未确认自动回滚。
//!
//! 防注入：发给 agent 的只有结构化的 [`Ipv6Spec`] 和 [`FirewallSpec`]，配置文本由 agent 自己渲染。
//!
//! 和防火墙页面的关系：IPv6 开关和“按设备放行”属于 IPv6 页面，但最终写进同一份 nft 规则。
//! 所以两边发给 agent 的防火墙规格必须一致：
//! - 防火墙页面应用时，IPv6 部分取自这里**已应用**的记录（[`firewall_extra`]）；
//! - 这里应用时，防火墙部分取自防火墙页面**已保存**的配置，并要求它没有未应用的修改。
//!
//! [`Ipv6Spec`]: ferrite_proto::ipv6::Ipv6Spec
//! [`FirewallSpec`]: ferrite_proto::firewall::FirewallSpec

use std::{net::SocketAddr, path::PathBuf};

use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    routing::{get, post},
};
use ferrite_core::{
    firewall::{self as fwc, FirewallConfig},
    ipv6::{self as v6c, Ipv6Config, Ipv6Context, Ipv6Rendered},
    wan::{self, Issue, IssueLevel, WanConfig},
};
use ferrite_proto::{
    AgentRequest, AgentResponse, ApplyStage, ChangeModule, Check, LastOutcome, PendingInfo, ReloadAction,
    ipv6::{Ipv6Status, ula_router},
};
use serde::{Deserialize, Serialize};

use crate::{
    agent_client,
    api_wan::write_private_atomic,
    auth::{AuthedUser, audit, new_token, random_bytes},
    changes::{self, AgentStatus, IPV6, PendingRecord, agent_status, load_json, store_json},
    config::Config,
    db::{self, Db},
    error::ApiError,
    state::AppState,
};

const SAVED_REV: &str = "ipv6_saved_rev";

/// 防火墙里属于 IPv6 的部分：(是否启用 IPv6, 按设备放行的规则)
pub type V6Part = ferrite_core::firewall::V6Part;

/// 面板记下的“已应用 / 待确认”：意图配置 + 渲染出的三份文本（关闭时为 None）
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Record {
    pub config: Ipv6Config,
    pub files: Option<[String; 3]>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/config", get(get_config))
        .route("/preview", post(preview))
        .route("/save", post(save))
        .route("/apply", post(apply))
        .route("/confirm", post(confirm))
        .route("/rollback-now", post(rollback_now))
        .route("/status", get(status))
}

// ───────────── 意图配置文件（ipv6.toml） ─────────────

fn toml_path(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("config/ipv6.toml")
}

pub(crate) async fn load_saved(cfg: &Config) -> Result<Option<Ipv6Config>, ApiError> {
    match tokio::fs::read_to_string(toml_path(cfg)).await {
        Ok(s) => Ipv6Config::from_toml(&s)
            .map(Some)
            .map_err(|_| ApiError::Internal("ipv6.toml 格式损坏，请重新保存 IPv6 配置".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ApiError::Internal(format!("读取 ipv6.toml 失败: {e}"))),
    }
}

async fn saved_revision(db: &Db) -> Result<Option<String>, ApiError> {
    db::get_module_state(db, SAVED_REV).await
}

fn err(message: impl Into<String>) -> Issue {
    Issue { level: IssueLevel::Error, message: message.into() }
}

fn agent_offline(e: &ApiError) -> bool {
    matches!(e, ApiError::AgentUnavailable(_) | ApiError::AgentTimeout(_))
}

/// 随机生成一个 ULA 网段（fd + 40 位随机 + 子网 0001）
fn new_ula() -> String {
    v6c::ula_from_random(random_bytes::<5>()).to_string()
}

/// 已应用的 IPv6 记录
pub(crate) async fn applied_record(st: &AppState) -> Result<Option<Record>, ApiError> {
    load_json(&st.db, IPV6.applied_key).await
}

/// 防火墙页面要带上的 IPv6 部分：取自已应用的记录（还没应用过就是“没启用”）。
pub(crate) async fn firewall_extra(st: &AppState) -> Result<V6Part, ApiError> {
    Ok(applied_record(st).await?.map_or_else(V6Part::default, |r| v6c::firewall_part(&r.config)))
}

/// DNS 页面要带上的路由器 ULA 地址（`ferrite.lan` 的 AAAA）：取自已应用的记录，没启用就是 None。
pub(crate) async fn router_v6(st: &AppState) -> Result<Option<std::net::Ipv6Addr>, ApiError> {
    Ok(applied_record(st)
        .await?
        .filter(|r| r.config.enabled)
        .and_then(|r| r.config.ula_prefix.parse().ok())
        .map(|a| ula_router(&a)))
}

// ───────────── 和 agent、防火墙、WAN 打交道 ─────────────

struct Disk {
    files: [Option<String>; 3],
    state: Ipv6Status,
}

async fn read_disk(st: &AppState) -> Result<Disk, ApiError> {
    match agent_client::send(&st.cfg.agent_socket, &AgentRequest::ReadCurrentIpv6).await? {
        AgentResponse::CurrentIpv6 { files, state } => Ok(Disk { files, state }),
        other => Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    }
}

fn build_record(cfg: &Ipv6Config, wan: Option<&WanConfig>) -> Record {
    let files = wan.and_then(|w| v6c::to_spec(cfg, w)).map(|s| {
        let r = v6c::render(&s);
        [r.wan_network, r.lan_dropin, r.radvd]
    });
    Record { config: cfg.clone(), files }
}

fn reload_of(cfg: &Ipv6Config, wan: Option<&WanConfig>, fw: &FirewallConfig) -> ReloadAction {
    ReloadAction::Ipv6 {
        spec: wan.and_then(|w| v6c::to_spec(cfg, w)),
        firewall: fwc::to_spec_with(fw, v6c::firewall_part(cfg)),
    }
}

/// 校验：只看 WAN 的现状（已保存的）
fn validate_all(cfg: &Ipv6Config, wan: Option<&WanConfig>) -> Vec<Issue> {
    v6c::validate(cfg, &Ipv6Context { wan })
}

/// LAN 的 dnsmasq 如果还是旧的 `bind-interfaces`：它只在启动时绑定当时存在的地址，
/// IPv6 前缀拿到或更换后 DNS / DHCP 不会跟上，要先到 LAN 页面重新应用一次（内容不用改）。
async fn lan_binding_issue(st: &AppState) -> Result<Option<Issue>, ApiError> {
    match agent_client::send(&st.cfg.agent_socket, &AgentRequest::ReadCurrentLan).await {
        Ok(AgentResponse::CurrentLan { dnsmasq: Some(d), .. }) if d.lines().any(|l| l.trim() == "bind-interfaces") => {
            Ok(Some(err("LAN 的 DHCP 配置是旧版本格式（bind-interfaces），不能跟上 IPv6 地址的变化。请先到 LAN 页面重新应用一次（内容不用改），再启用 IPv6")))
        }
        Ok(_) => Ok(None),
        Err(e) if agent_offline(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// 防火墙页面已保存的配置，而且磁盘上生效的规则和它一致（没有未应用的修改）。
/// 这里应用时防火墙规则会一起重写，不能把防火墙页面“保存了但没应用”的东西顺带带上线。
async fn firewall_in_sync(st: &AppState) -> Result<FirewallConfig, ApiError> {
    let fw = crate::api_firewall::load_saved(&st.cfg)
        .await?
        .ok_or_else(|| ApiError::BadRequest("请先到防火墙页面保存并应用防火墙配置，IPv6 的入站规则要写进同一份防火墙".into()))?;
    let extra = firewall_extra(st).await?;
    let want = fwc::render_with(&fw, extra);
    let (rules, _) = crate::api_firewall::read_disk(st).await?;
    if rules.as_deref() != Some(want.as_str()) {
        return Err(ApiError::BadRequest(
            "防火墙页面有已保存但没有应用的修改（或防火墙还没有应用过）。请先到防火墙页面应用，再回来设置 IPv6".into(),
        ));
    }
    Ok(fw)
}

// ───────────── GET /config ─────────────

#[derive(Serialize)]
struct ConfigResp {
    config: Option<Ipv6Config>,
    /// 第一次配置时的建议值（带一个随机生成的 ULA；保存后固定不变）
    suggested: Ipv6Config,
    revision: Option<String>,
    /// 路由器在 ULA 里的地址（RDNSS 和 ferrite.lan 的 AAAA 用它）
    router_ula: Option<String>,
    /// IPv6 应用过一次后 ULA 就不能再改
    ula_locked: bool,
}

/// 已应用过的 ULA（应用过之后就固定）
pub(crate) async fn applied_ula(st: &AppState) -> Result<Option<String>, ApiError> {
    Ok(applied_record(st).await?.map(|r| r.config.ula_prefix).filter(|u| !u.is_empty()))
}

async fn get_config(State(st): State<AppState>, _user: AuthedUser) -> Result<Json<ConfigResp>, ApiError> {
    let _g = st.ipv6_save_lock.lock().await;
    let config = load_saved(&st.cfg).await?;
    let revision = saved_revision(&st.db).await?;
    let ula = config.as_ref().map(|c| c.ula_prefix.clone()).filter(|u| !u.is_empty());
    let router_ula = ula.and_then(|u| u.parse().ok()).map(|a| ula_router(&a).to_string());
    let suggested = Ipv6Config { enabled: true, ula_prefix: ula_or_new(config.as_ref()), ..Ipv6Config::default() };
    let ula_locked = applied_ula(&st).await?.is_some();
    Ok(Json(ConfigResp { config, suggested, revision, router_ula, ula_locked }))
}

/// 已保存的配置里有 ULA 就沿用，否则新生成一个
fn ula_or_new(saved: Option<&Ipv6Config>) -> String {
    saved.map(|c| c.ula_prefix.clone()).filter(|u| !u.is_empty()).unwrap_or_else(new_ula)
}

// ───────────── POST /preview ─────────────

#[derive(Serialize)]
struct FileDiff {
    file: &'static str,
    diff: String,
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Baseline {
    Disk,
    PanelRecord,
}

#[derive(Serialize)]
struct PreviewResp {
    issues: Vec<Issue>,
    diff: Vec<FileDiff>,
    diff_base: Baseline,
    /// 拿到前缀之后 radvd 配置的样子（用文档前缀，仅供参考）
    radvd_sample: Option<String>,
    checks: Vec<Check>,
    agent_available: bool,
    agent_error: Option<String>,
}

async fn preview(
    State(st): State<AppState>,
    _user: AuthedUser,
    Json(input): Json<Ipv6Config>,
) -> Result<Json<PreviewResp>, ApiError> {
    let mut cfg = input.normalized();
    let saved = load_saved(&st.cfg).await?;
    if cfg.ula_prefix.is_empty() {
        cfg.ula_prefix = ula_or_new(saved.as_ref());
    }
    let wan = crate::api_wan::load_saved(&st.cfg).await?;
    let mut issues = validate_all(&cfg, wan.as_ref());
    if cfg.enabled {
        issues.extend(lan_binding_issue(&st).await?);
    }

    // 防火墙那一半：已保存且已应用的才能一起写
    let fw = match firewall_in_sync(&st).await {
        Ok(fw) => Some(fw),
        Err(ApiError::BadRequest(m)) => {
            issues.push(err(m));
            None
        }
        Err(e) if agent_offline(&e) => crate::api_firewall::load_saved(&st.cfg).await?,
        Err(e) => return Err(e),
    };

    let disk = match read_disk(&st).await {
        Ok(d) => Some(d),
        Err(e) if agent_offline(&e) => None,
        Err(e) => return Err(e),
    };
    let (old, diff_base) = match &disk {
        Some(d) => ([d.files[0].clone(), d.files[1].clone(), d.files[2].clone()], Baseline::Disk),
        None => (applied_record(&st).await?.and_then(|r| r.files).map_or([None, None, None], |f| f.map(Some)), Baseline::PanelRecord),
    };
    // radvd 里随运营商前缀变的部分不算改动（由 agent 跟着前缀自动维护）
    let rendered = |f: &[Option<String>; 3]| Ipv6Rendered {
        wan_network: f[0].clone().unwrap_or_default(),
        lan_dropin: f[1].clone().unwrap_or_default(),
        radvd: v6c::radvd_static_part(f[2].as_deref().unwrap_or_default()),
    };
    let new_rec = build_record(&cfg, wan.as_ref());
    let new_files = new_rec.files.clone().map_or([None, None, None], |f| f.map(Some));
    let mut diff: Vec<FileDiff> =
        v6c::diff(&rendered(&old), &rendered(&new_files)).into_iter().map(|(file, diff)| FileDiff { file, diff }).collect();
    if let Some(fw) = &fw {
        let old_rules = crate::api_firewall::read_disk(&st).await.ok().and_then(|(r, _)| r);
        let new_rules = fwc::render_with(fw, v6c::firewall_part(&cfg));
        diff.extend(fwc::diff(old_rules.as_deref(), &new_rules).into_iter().map(|(file, diff)| FileDiff { file, diff }));
    }
    let radvd_sample = wan.as_ref().and_then(|w| v6c::to_spec(&cfg, w)).map(|s| v6c::radvd_sample(&s));

    let (mut checks, mut agent_available, mut agent_error) = (Vec::new(), true, None);
    if !wan::has_errors(&issues)
        && let Some(fw) = &fw
    {
        let req = AgentRequest::Preflight { writes: vec![], reload: reload_of(&cfg, wan.as_ref(), fw) };
        match agent_client::send(&st.cfg.agent_socket, &req).await {
            Ok(AgentResponse::Preflight { checks: c }) => checks = c,
            Ok(AgentResponse::Error { message }) => agent_error = Some(message),
            Ok(other) => return Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
            Err(ApiError::AgentUnavailable(_)) => agent_available = false,
            Err(e) => return Err(e),
        }
    }
    Ok(Json(PreviewResp { issues, diff, diff_base, radvd_sample, checks, agent_available, agent_error }))
}

// ───────────── POST /save ─────────────

#[derive(Serialize)]
pub(crate) struct SaveResp {
    issues: Vec<Issue>,
    revision: String,
    /// 实际保存下来的配置（ULA 以第一次保存的为准，之后不再变）
    config: Ipv6Config,
}

pub(crate) async fn save(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(input): Json<Ipv6Config>,
) -> Result<Json<SaveResp>, ApiError> {
    let mut cfg = input.normalized();
    let wan = crate::api_wan::load_saved(&st.cfg).await?;
    let _g = st.ipv6_save_lock.lock().await;
    let old = load_saved(&st.cfg).await?;
    // ULA 应用过一次就固定：它是 RDNSS 和 ferrite.lan 的 AAAA，改了设备上的 DNS 就失效。
    // 应用之前可以改（从别的路由器迁过来时沿用原来的网段）；留空就沿用已保存的，再没有就随机生成
    cfg.ula_prefix = match applied_ula(&st).await? {
        Some(u) => u,
        None if !cfg.ula_prefix.is_empty() => {
            if !cfg.ula_prefix.parse::<std::net::Ipv6Addr>().is_ok_and(|a| ferrite_proto::ipv6::valid_ula_prefix(&a)) {
                return Err(ApiError::BadRequest("本地 ULA 网段不合法（应是 fd 开头、后 64 位为 0 的 /64，比如 fd12:3456:789a:1::）".into()));
            }
            cfg.ula_prefix.clone()
        }
        None => match old.as_ref().map(|o| o.ula_prefix.clone()).filter(|u| !u.is_empty()) {
            Some(u) => u,
            None if cfg.enabled => new_ula(),
            None => String::new(),
        },
    };
    let issues = validate_all(&cfg, wan.as_ref());
    if let Some(msg) = wan::first_error(&issues) {
        return Err(ApiError::BadRequest(msg.to_string()));
    }
    let text = cfg.to_toml().map_err(|e| ApiError::Internal(format!("序列化 ipv6.toml 失败: {e}")))?;
    write_private_atomic(&toml_path(&st.cfg), &text)
        .await
        .map_err(|e| ApiError::Internal(format!("写入 ipv6.toml 失败: {e}")))?;
    let revision = new_token();
    db::set_module_state(&st.db, SAVED_REV, revision.clone()).await?;
    let detail = crate::audit_log::save_summary(old.as_ref(), &cfg);
    audit(&st.db, Some(&user.username), "ipv6_saved", &addr.ip().to_string(), Some(detail)).await;
    Ok(Json(SaveResp { issues, revision, config: cfg }))
}

// ───────────── POST /apply ─────────────

#[derive(Deserialize)]
struct ApplyReq {
    acknowledge_risk: bool,
    revision: Option<String>,
    /// 当前管理员密码（应用前复核）
    #[serde(default)]
    password: String,
}

#[derive(Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
enum ApplyResp {
    Applied { change_id: i64, deadline_ms: i64, checks: Vec<Check> },
    Failed { stage: ApplyStage, message: String, checks: Vec<Check>, rolled_back: bool },
}

async fn apply(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    axum::Extension(scheme): axum::Extension<crate::routes::Scheme>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<ApplyReq>,
) -> Result<Json<ApplyResp>, ApiError> {
    if !req.acknowledge_risk {
        return Err(ApiError::BadRequest("应用会改动 WAN、LAN 的 IPv6 设置和防火墙规则，必须先确认风险".into()));
    }
    crate::api_network_change::guard_apply(&st, &user, addr, scheme, &req.password).await?;
    let _apply = st.apply_lock.try_lock().map_err(|_| ApiError::Conflict("另一个应用操作正在进行，请稍候".into()))?;
    let cfg = {
        let _g = st.ipv6_save_lock.lock().await;
        if saved_revision(&st.db).await? != req.revision {
            return Err(ApiError::Conflict("已保存的配置在你预览之后被修改过，请刷新页面、重新预览后再应用".into()));
        }
        load_saved(&st.cfg).await?.ok_or_else(|| ApiError::BadRequest("请先保存配置，再应用".into()))?
    };
    let wan = crate::api_wan::load_saved(&st.cfg).await?;
    if let Some(msg) = wan::first_error(&validate_all(&cfg, wan.as_ref())) {
        return Err(ApiError::BadRequest(msg.to_string()));
    }
    if cfg.enabled
        && let Some(i) = lan_binding_issue(&st).await?
    {
        return Err(ApiError::BadRequest(i.message));
    }
    let fw = firewall_in_sync(&st).await?;
    changes::ensure_can_apply(&agent_status(&st).await?)?;

    let rendered = build_record(&cfg, wan.as_ref());
    let ip = addr.ip().to_string();
    let request_id = changes::new_request_id();
    store_json(&st.db, IPV6.pending_key, &PendingRecord { request_id, change_id: None, rendered: rendered.clone() }).await?;
    audit(&st.db, Some(&user.username), "ipv6_apply_requested", &ip, Some(format!("request_id={request_id}"))).await;

    let req = AgentRequest::Apply { writes: vec![], reload: reload_of(&cfg, wan.as_ref(), &fw), request_id };
    let resp = match agent_client::send(&st.cfg.agent_socket, &req).await {
        Ok(r) => r,
        Err(e @ ApiError::AgentUnavailable(_)) => {
            db::clear_module_state(&st.db, IPV6.pending_key).await?;
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    match resp {
        AgentResponse::Applied { change_id, deadline_ms, checks } => {
            crate::rule_stats::changed(&st);
            store_json(&st.db, IPV6.pending_key, &PendingRecord { request_id, change_id: Some(change_id), rendered }).await?;
            audit(&st.db, Some(&user.username), "ipv6_applied_pending", &ip, Some(format!("change_id={change_id}"))).await;
            Ok(Json(ApplyResp::Applied { change_id, deadline_ms, checks }))
        }
        AgentResponse::ApplyFailed { stage, message, checks, rolled_back } => {
            if rolled_back {
                crate::bark_events::rollback(&st, crate::changes::IPV6.label, "应用失败", true).await;
            }
            db::clear_module_state(&st.db, IPV6.pending_key).await?;
            let detail = crate::audit_log::fail_detail(stage, rolled_back, &checks);
            audit(&st.db, Some(&user.username), "ipv6_apply_failed", &ip, Some(detail)).await;
            Ok(Json(ApplyResp::Failed { stage, message, checks, rolled_back }))
        }
        AgentResponse::Error { message } => {
            db::clear_module_state(&st.db, IPV6.pending_key).await?;
            Err(ApiError::Conflict(message))
        }
        other => Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    }
}

// ───────────── POST /confirm、/rollback-now ─────────────

#[derive(Deserialize)]
struct ChangeReq {
    change_id: i64,
}

async fn confirm(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<ChangeReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    changes::decide(&st, &IPV6, &user.username, &addr, req.change_id, true).await
}

async fn rollback_now(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<ChangeReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    changes::decide(&st, &IPV6, &user.username, &addr, req.change_id, false).await
}

// ───────────── GET /status ─────────────

#[derive(Serialize)]
struct StatusResp {
    agent_available: bool,
    agent_busy: bool,
    pending: Option<PendingInfo>,
    other_pending: Option<ChangeModule>,
    last: Option<LastOutcome>,
    has_saved: bool,
    has_applied: bool,
    /// 路由器上的实际情况（前缀、radvd、默认路由）；agent 不在线时为 null
    ipv6: Option<Ipv6Status>,
    /// 路由器在 ULA 里的地址
    router_ula: Option<String>,
    unapplied_changes: bool,
    compared_with: Baseline,
    server_now_ms: i64,
}

async fn status(State(st): State<AppState>, _user: AuthedUser) -> Result<Json<StatusResp>, ApiError> {
    let (agent_available, s) = match agent_status(&st).await {
        Ok(s) => (true, s),
        Err(e) if agent_offline(&e) => (false, AgentStatus::OFFLINE),
        Err(e) => return Err(e),
    };
    let last = changes::last_for(&st, &IPV6, &s).await?;
    let saved = load_saved(&st.cfg).await?;
    let applied = applied_record(&st).await?;
    let disk = if agent_available {
        match read_disk(&st).await {
            Ok(d) => Some(d),
            Err(e) if agent_offline(&e) => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    let wan = crate::api_wan::load_saved(&st.cfg).await?;
    let compared_with = if disk.is_some() { Baseline::Disk } else { Baseline::PanelRecord };
    let unapplied_changes = match &saved {
        None => false,
        Some(c) => {
            let want = build_record(c, wan.as_ref());
            let by_record = match &applied {
                Some(a) => a.config != *c,
                None => c.enabled || !c.devices.is_empty(),
            };
            let by_disk = disk.as_ref().is_some_and(|d| match &want.files {
                Some(f) => !(d.files[0].as_deref() == Some(&f[0])
                    && d.files[1].as_deref() == Some(&f[1])
                    && d.files[2].as_deref().map(v6c::radvd_static_part) == Some(v6c::radvd_static_part(&f[2]))),
                None => d.state.configured,
            });
            by_record || by_disk
        }
    };
    let router_ula = saved
        .as_ref()
        .and_then(|c| c.ula_prefix.parse().ok())
        .map(|a| ula_router(&a).to_string());
    Ok(Json(StatusResp {
        agent_available,
        agent_busy: s.busy,
        pending: s.pending_for(&IPV6),
        other_pending: s.other_pending(&IPV6),
        last,
        has_saved: saved.is_some(),
        has_applied: applied.is_some(),
        ipv6: disk.map(|d| d.state),
        router_ula,
        unapplied_changes,
        compared_with,
        server_now_ms: changes::now_ms(),
    }))
}
