//! LAN / DHCP 配置接口，和 WAN 走同一条核心流水线：
//! 渲染原生配置 → 预检（语义 + agent 真实工具）→ 预览 diff → 用户点应用 →
//! agent 原子写入多个文件 + 生效 + 健康检查（失败整组回滚）→ 30 秒未确认自动回滚。
//!
//! 形态：LAN 始终是网桥 br-lan；dnsmasq 只做 DHCP；本期不做 NAT。
//!
//! 改 LAN 地址的特殊处理：应用时 br-lan 同时带着“新地址 + 旧地址”，
//! 这样用旧地址打开面板的浏览器在待确认期间不会断；确认后 agent 再换成只有新地址的版本。
//!
//! 跨模块互斥：agent 同一时间只允许一个待确认变更（不分 WAN、LAN），
//! panel 这边也用同一把 apply_lock，并在应用前检查别的模块有没有待确认变更（见 changes.rs）。

use std::{net::SocketAddr, path::PathBuf};

use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    routing::{get, post},
};
use ferrite_core::{
    lan::{self, Ipv4Net, LanConfig, LanContext, LanRendered},
    wan::{self, Issue, WanConfig},
};
use ferrite_proto::{
    AgentRequest, AgentResponse, ApplyStage, ChangeModule, Check, DhcpLease, FileWrite, LastOutcome, ManagedFile,
    PendingInfo, ReloadAction,
};
use serde::{Deserialize, Serialize};

use crate::{
    agent_client,
    api_wan::{detect_interfaces, write_private_atomic},
    auth::{AuthedUser, audit, new_token},
    changes::{self, AgentStatus, LAN, PendingRecord, agent_status, load_json, new_request_id, store_json},
    config::Config,
    db::{self, Db},
    error::ApiError,
    state::AppState,
};

const SAVED_REV: &str = "lan_saved_rev";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/config", get(get_config))
        .route("/interfaces", get(interfaces))
        .route("/preview", post(preview))
        .route("/save", post(save))
        .route("/apply", post(apply))
        .route("/confirm", post(confirm))
        .route("/rollback-now", post(rollback_now))
        .route("/status", get(status))
        .route("/leases", get(leases))
        .route("/lease-count", get(lease_count))
}

// ───────────── 意图配置文件（lan.toml） ─────────────

fn lan_toml_path(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("config/lan.toml")
}

pub(crate) async fn load_saved(cfg: &Config) -> Result<Option<LanConfig>, ApiError> {
    match tokio::fs::read_to_string(lan_toml_path(cfg)).await {
        Ok(s) => LanConfig::from_toml(&s)
            .map(Some)
            .map_err(|_| ApiError::Internal("lan.toml 格式损坏，请重新保存 LAN 配置".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ApiError::Internal(format!("读取 lan.toml 失败: {e}"))),
    }
}

/// 已保存的 LAN 配置里挂到网桥上的网口（WAN 校验用：WAN 不能用 LAN 的网口）。
pub(crate) async fn saved_members(cfg: &Config) -> Result<Vec<String>, ApiError> {
    Ok(load_saved(cfg).await?.map(|c| c.members).unwrap_or_default())
}

async fn saved_revision(db: &Db) -> Result<Option<String>, ApiError> {
    db::get_module_state(db, SAVED_REV).await
}

// ───────────── 校验用的上下文：WAN 用哪块网卡、什么网段 ─────────────

struct WanFacts {
    known_ifaces: Vec<String>,
    wan_iface: Option<String>,
    wan_nets: Vec<Ipv4Net>,
}

impl WanFacts {
    fn ctx(&self) -> LanContext<'_> {
        LanContext { known_ifaces: &self.known_ifaces, wan_iface: self.wan_iface.as_deref(), wan_nets: &self.wan_nets }
    }
}

/// 网卡当前实际拥有的 IPv4 网段（sysinfo 读取，不需要 root）。
async fn live_ipv4_nets(ifaces: Vec<String>) -> Vec<Ipv4Net> {
    tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        let Ok(networks) = sysinfo::Networks::new_with_refreshed_list() else { return out };
        for (name, data) in networks.iter() {
            let name = name.to_string_lossy();
            if !ifaces.iter().any(|i| *i == name) {
                continue;
            }
            for n in data.ip_networks() {
                if let std::net::IpAddr::V4(a) = n.addr
                    && let Ok(net) = Ipv4Net::new(a, n.prefix)
                {
                    out.push(net);
                }
            }
        }
        out
    })
    .await
    .unwrap_or_default()
}

/// WAN 的网卡和网段：已保存的 WAN 配置（静态地址的网段）+ WAN 网卡和 pppoe-wan 当前实际拿到的地址。
async fn wan_facts(st: &AppState) -> Result<WanFacts, ApiError> {
    let wan_cfg = crate::api_wan::load_saved(&st.cfg).await?;
    let wan_iface = wan_cfg.as_ref().map(|w| w.iface().to_string());
    let mut wan_nets = Vec::new();
    if let Some(WanConfig::Static { address, .. }) = &wan_cfg
        && let Ok(n) = address.parse::<Ipv4Net>()
    {
        wan_nets.push(n);
    }
    let mut live = vec![ferrite_proto::PPPOE_IFNAME.to_string()];
    live.extend(wan_iface.clone());
    wan_nets.extend(live_ipv4_nets(live).await);
    Ok(WanFacts { known_ifaces: detect_interfaces().await, wan_iface, wan_nets })
}

/// LAN 自身的校验 + 和防火墙的交叉检查（改网段不能让端口转发的目标落到网段外）。
async fn validate_all(st: &AppState, cfg: &LanConfig, facts: &WanFacts) -> Result<Vec<Issue>, ApiError> {
    let mut issues = lan::validate(cfg, &facts.ctx());
    issues.extend(crate::api_firewall::lan_conflicts(&st.cfg, cfg).await?);
    issues.extend(crate::api_dns::lan_conflicts(st, cfg).await?);
    Ok(issues)
}

// ───────────── 渲染 → agent 请求 ─────────────

/// 发给 agent 的写入列表和动作。`disk_bridge` 是磁盘上现有的 br-lan 配置：
/// 改了地址就让应用时的 br-lan 带新旧两个地址，确认后再换成 `rendered.bridge_network`。
fn to_agent_parts(cfg: &LanConfig, disk_bridge: Option<&str>) -> (LanRendered, Vec<FileWrite>, ReloadAction, bool) {
    let rendered = lan::render(cfg);
    let transitional = lan::transitional_bridge(cfg, disk_bridge);
    let mut writes = vec![
        FileWrite { file: ManagedFile::LanNetdev, content: rendered.netdev.clone() },
        FileWrite {
            file: ManagedFile::LanBridgeNetwork,
            content: transitional.clone().unwrap_or_else(|| rendered.bridge_network.clone()),
        },
        FileWrite { file: ManagedFile::LanPortsNetwork, content: rendered.ports_network.clone() },
    ];
    if let Some(d) = &rendered.dnsmasq {
        writes.push(FileWrite { file: ManagedFile::LanDnsmasq, content: d.clone() });
    }
    let reload = ReloadAction::Lan {
        members: cfg.members.clone(),
        dhcp: cfg.dhcp.enabled,
        final_bridge: transitional.is_some().then(|| rendered.bridge_network.clone()),
    };
    (rendered, writes, reload, transitional.is_some())
}

/// agent 读取的磁盘现状（不存在的文件为空字符串 / None）。
async fn read_disk(st: &AppState) -> Result<LanRendered, ApiError> {
    match agent_client::send(&st.cfg.agent_socket, &AgentRequest::ReadCurrentLan).await? {
        AgentResponse::CurrentLan { netdev, bridge_network, ports_network, dnsmasq } => Ok(LanRendered {
            netdev: netdev.unwrap_or_default(),
            bridge_network: bridge_network.unwrap_or_default(),
            ports_network: ports_network.unwrap_or_default(),
            dnsmasq,
        }),
        other => Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    }
}

fn some_if_nonempty(s: &str) -> Option<&str> {
    (!s.is_empty()).then_some(s)
}

/// diff / “尚未应用”判断的对比基准
#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Baseline {
    Disk,
    PanelRecord,
}

// ───────────── GET /config、/interfaces ─────────────

#[derive(Serialize)]
struct ConfigResp {
    /// 已保存的配置；从没保存过为 null
    config: Option<LanConfig>,
    /// 第一次配置时表单的建议初始值
    suggested: LanConfig,
    revision: Option<String>,
}

async fn get_config(State(st): State<AppState>, _user: AuthedUser) -> Result<Json<ConfigResp>, ApiError> {
    let _g = st.lan_save_lock.lock().await; // 配置和版本号要成对读
    let config = load_saved(&st.cfg).await?;
    let revision = saved_revision(&st.db).await?;
    Ok(Json(ConfigResp { config, suggested: LanConfig::default(), revision }))
}

#[derive(Serialize)]
struct InterfacesResp {
    interfaces: Vec<String>,
    /// 已保存的 WAN 配置用的网卡（界面上标出来，不让选）
    wan_iface: Option<String>,
}

async fn interfaces(State(st): State<AppState>, _user: AuthedUser) -> Result<Json<InterfacesResp>, ApiError> {
    let wan_iface = crate::api_wan::load_saved(&st.cfg).await?.map(|w| w.iface().to_string());
    let interfaces = detect_interfaces().await.into_iter().filter(|i| i != ferrite_proto::LAN_BRIDGE).collect();
    Ok(Json(InterfacesResp { interfaces, wan_iface }))
}

// ───────────── POST /preview ─────────────

#[derive(Serialize)]
struct FileDiff {
    file: &'static str,
    diff: String,
}

#[derive(Serialize)]
struct PreviewResp {
    issues: Vec<Issue>,
    diff: Vec<FileDiff>,
    diff_base: Baseline,
    /// 改了 LAN 地址：待确认期间新旧地址同时可用，确认后旧地址才去掉
    transitional: bool,
    checks: Vec<Check>,
    agent_available: bool,
    agent_error: Option<String>,
}

async fn preview(
    State(st): State<AppState>,
    _user: AuthedUser,
    Json(input): Json<LanConfig>,
) -> Result<Json<PreviewResp>, ApiError> {
    let cfg = input.normalized();
    let facts = wan_facts(&st).await?;
    let issues = validate_all(&st, &cfg, &facts).await?;
    let (disk, diff_base) = match read_disk(&st).await {
        Ok(d) => (Some(d), Baseline::Disk),
        Err(ApiError::AgentUnavailable(_) | ApiError::AgentTimeout(_)) => (None, Baseline::PanelRecord),
        Err(e) => return Err(e),
    };
    let (rendered, writes, reload, transitional) =
        to_agent_parts(&cfg, disk.as_ref().and_then(|d| some_if_nonempty(&d.bridge_network)));
    let old = match disk {
        Some(d) => d,
        None => load_json(&st.db, LAN.applied_key).await?.unwrap_or_default(),
    };
    let diff = lan::diff(&old, &rendered).into_iter().map(|(file, diff)| FileDiff { file, diff }).collect();

    let (mut checks, mut agent_available, mut agent_error) = (Vec::new(), true, None);
    if !wan::has_errors(&issues) {
        match agent_client::send(&st.cfg.agent_socket, &AgentRequest::Preflight { writes, reload }).await {
            Ok(AgentResponse::Preflight { checks: c }) => checks = c,
            Ok(AgentResponse::Error { message }) => agent_error = Some(message),
            Ok(other) => return Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
            Err(ApiError::AgentUnavailable(_)) => agent_available = false,
            Err(e) => return Err(e),
        }
    }
    Ok(Json(PreviewResp { issues, diff, diff_base, transitional, checks, agent_available, agent_error }))
}

// ───────────── POST /save ─────────────

#[derive(Serialize)]
pub(crate) struct SaveResp {
    issues: Vec<Issue>,
    revision: String,
}

pub(crate) async fn save(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(input): Json<LanConfig>,
) -> Result<Json<SaveResp>, ApiError> {
    let _g = st.lan_save_lock.lock().await;
    let cfg = input.normalized();
    let facts = wan_facts(&st).await?;
    let issues = validate_all(&st, &cfg, &facts).await?;
    if let Some(msg) = wan::first_error(&issues) {
        return Err(ApiError::BadRequest(msg.to_string()));
    }
    let old = load_saved(&st.cfg).await?;
    let text = cfg.to_toml().map_err(|e| ApiError::Internal(format!("序列化 lan.toml 失败: {e}")))?;
    write_private_atomic(&lan_toml_path(&st.cfg), &text)
        .await
        .map_err(|e| ApiError::Internal(format!("写入 lan.toml 失败: {e}")))?;
    let revision = new_token();
    db::set_module_state(&st.db, SAVED_REV, revision.clone()).await?;
    let detail = crate::audit_log::save_summary(old.as_ref(), &cfg);
    audit(&st.db, Some(&user.username), "lan_saved", &addr.ip().to_string(), Some(detail)).await;
    Ok(Json(SaveResp { issues, revision }))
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
    Applied { change_id: i64, deadline_ms: i64, checks: Vec<Check>, transitional: bool },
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
        return Err(ApiError::BadRequest("应用会改动网络，必须先确认风险".into()));
    }
    crate::api_network_change::guard_apply(&st, &user, addr, scheme, &req.password).await?;
    // WAN、LAN 共用一把锁
    let _apply = st.apply_lock.try_lock().map_err(|_| ApiError::Conflict("另一个应用操作正在进行，请稍候".into()))?;

    let cfg = {
        let _g = st.lan_save_lock.lock().await;
        if saved_revision(&st.db).await? != req.revision {
            return Err(ApiError::Conflict("已保存的配置在你预览之后被修改过，请刷新页面、重新预览后再应用".into()));
        }
        load_saved(&st.cfg).await?.ok_or_else(|| ApiError::BadRequest("请先保存配置，再应用".into()))?
    };
    // 保存之后 WAN 可能变了（比如 WAN 改用了同一块网卡），应用前按最新情况再校验一遍
    let facts = wan_facts(&st).await?;
    if let Some(msg) = wan::first_error(&validate_all(&st, &cfg, &facts).await?) {
        return Err(ApiError::BadRequest(msg.to_string()));
    }
    changes::ensure_can_apply(&agent_status(&st).await?)?;

    let disk = read_disk(&st).await?;
    let (rendered, writes, reload, transitional) = to_agent_parts(&cfg, some_if_nonempty(&disk.bridge_network));
    let ip = addr.ip().to_string();
    // 先记账再发请求；记的是“确认后”的最终渲染结果（过渡用的双地址配置不算数）
    let request_id = new_request_id();
    store_json(&st.db, LAN.pending_key, &PendingRecord { request_id, change_id: None, rendered: rendered.clone() }).await?;
    let detail = format!("request_id={request_id} transitional={transitional}");
    audit(&st.db, Some(&user.username), "lan_apply_requested", &ip, Some(detail)).await;

    let resp = match agent_client::send(&st.cfg.agent_socket, &AgentRequest::Apply { writes, reload, request_id }).await {
        Ok(r) => r,
        Err(e @ ApiError::AgentUnavailable(_)) => {
            db::clear_module_state(&st.db, LAN.pending_key).await?;
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    match resp {
        AgentResponse::Applied { change_id, deadline_ms, checks } => {
            store_json(&st.db, LAN.pending_key, &PendingRecord { request_id, change_id: Some(change_id), rendered }).await?;
            audit(&st.db, Some(&user.username), "lan_applied_pending", &ip, Some(format!("change_id={change_id}"))).await;
            Ok(Json(ApplyResp::Applied { change_id, deadline_ms, checks, transitional }))
        }
        AgentResponse::ApplyFailed { stage, message, checks, rolled_back } => {
            if rolled_back {
                crate::bark_events::rollback(&st, crate::changes::LAN.label, "应用失败", true).await;
            }
            db::clear_module_state(&st.db, LAN.pending_key).await?;
            let detail = crate::audit_log::fail_detail(stage, rolled_back, &checks);
            audit(&st.db, Some(&user.username), "lan_apply_failed", &ip, Some(detail)).await;
            Ok(Json(ApplyResp::Failed { stage, message, checks, rolled_back }))
        }
        AgentResponse::Error { message } => {
            db::clear_module_state(&st.db, LAN.pending_key).await?;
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
    changes::decide(&st, &LAN, &user.username, &addr, req.change_id, true).await
}

async fn rollback_now(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<ChangeReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    changes::decide(&st, &LAN, &user.username, &addr, req.change_id, false).await
}

// ───────────── GET /status ─────────────

#[derive(Serialize)]
struct StatusResp {
    agent_available: bool,
    agent_busy: bool,
    /// 本模块（LAN）的待确认变更
    pending: Option<PendingInfo>,
    /// 别的模块（比如 WAN）正在等确认：此时 LAN 不能应用
    other_pending: Option<ChangeModule>,
    last: Option<LastOutcome>,
    has_saved: bool,
    has_applied: bool,
    unapplied_changes: bool,
    compared_with: Baseline,
    server_now_ms: i64,
}

async fn status(State(st): State<AppState>, _user: AuthedUser) -> Result<Json<StatusResp>, ApiError> {
    let (agent_available, s) = match agent_status(&st).await {
        Ok(s) => (true, s),
        Err(ApiError::AgentUnavailable(_) | ApiError::AgentTimeout(_)) => (false, AgentStatus::OFFLINE),
        Err(e) => return Err(e),
    };
    let last = changes::last_for(&st, &LAN, &s).await?;
    let saved = load_saved(&st.cfg).await?;
    let applied: Option<LanRendered> = load_json(&st.db, LAN.applied_key).await?;
    let disk = match (&saved, agent_available) {
        (Some(_), true) => match read_disk(&st).await {
            Ok(d) => Some(d),
            Err(ApiError::AgentUnavailable(_) | ApiError::AgentTimeout(_)) => None,
            Err(e) => return Err(e),
        },
        _ => None,
    };
    let compared_with = if disk.is_some() { Baseline::Disk } else { Baseline::PanelRecord };
    let unapplied_changes = match (&saved, &disk, &applied) {
        (None, _, _) => false,
        (Some(s), Some(d), _) => lan::render(s) != *d,
        (Some(s), None, Some(a)) => lan::render(s) != *a,
        (Some(_), None, None) => true,
    };
    Ok(Json(StatusResp {
        agent_available,
        agent_busy: s.busy,
        pending: s.pending_for(&LAN),
        other_pending: s.other_pending(&LAN),
        last,
        has_saved: saved.is_some(),
        has_applied: applied.is_some(),
        unapplied_changes,
        compared_with,
        server_now_ms: changes::now_ms(),
    }))
}

// ───────────── GET /leases ─────────────

#[derive(Serialize)]
struct LeasesResp {
    leases: Vec<DhcpLease>,
    server_now_unix: i64,
}

/// 当前 DHCP 租约（只读，agent 读 dnsmasq 的租约文件）。
async fn read_leases(st: &AppState) -> Result<Vec<DhcpLease>, ApiError> {
    match agent_client::send(&st.cfg.agent_socket, &AgentRequest::ReadLeases).await? {
        AgentResponse::Leases { leases } => Ok(leases),
        AgentResponse::Error { message } => Err(ApiError::Internal(message)),
        other => Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    }
}

async fn leases(State(st): State<AppState>, _: AuthedUser) -> Result<Json<LeasesResp>, ApiError> {
    Ok(Json(LeasesResp { leases: read_leases(&st).await?, server_now_unix: changes::now_ms() / 1000 }))
}

/// 只返回租约条目数。该值不代表实时在线数。
async fn lease_count(State(st): State<AppState>, _: AuthedUser) -> Result<Json<usize>, ApiError> {
    Ok(Json(read_leases(&st).await?.len()))
}
