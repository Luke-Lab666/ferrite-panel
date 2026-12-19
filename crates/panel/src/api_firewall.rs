//! 防火墙接口（NAT 伪装、端口转发、入站防护），和 WAN / LAN 走同一条核心流水线：
//! 校验 → 预检（agent 用真实的 `nft -c`）→ 预览 diff → 用户点应用 →
//! agent 写文件 + 原子替换 inet ferrite 表 + 健康检查（失败整体回滚）→ 30 秒未确认自动回滚。
//!
//! 防注入：发给 agent 的只有结构化的 [`FirewallSpec`]（网卡名、端口、IP），规则文本由 agent 自己渲染；
//! 规则名称只存在本地的 firewall.toml 里，不进 nft。
//!
//! 跨模块：
//! - 和 WAN / LAN 共用 apply_lock 与 agent 的“同一时间只有一个待确认变更”；
//! - WAN 网卡不能设为信任；LAN 网桥成员不需要单独信任；
//! - 转发目标必须在磁盘上已生效的 LAN 网段内——反过来 LAN 改网段时，也会检查已有转发会不会落到网段外。

use std::{net::SocketAddr, path::PathBuf};

use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    routing::{get, post},
};
use ferrite_core::{
    firewall::{self as fwc, FirewallConfig, FwContext, Ipv4Net},
    lan::LanConfig,
    wan::{self, Issue, IssueLevel, WanConfig},
};
use ferrite_proto::{
    AgentRequest, AgentResponse, ApplyStage, ChangeModule, Check, LAN_BRIDGE, LastOutcome, PPPOE_IFNAME, PendingInfo,
    ReloadAction,
};
use serde::{Deserialize, Serialize};

use crate::{
    agent_client,
    api_ipv6::V6Part,
    api_wan::{detect_interfaces, write_private_atomic},
    auth::{AuthedUser, audit, new_token},
    changes::{self, AgentStatus, FIREWALL, PendingRecord, agent_status, load_json, store_json},
    config::Config,
    db::{self, Db},
    error::ApiError,
    state::AppState,
};

const SAVED_REV: &str = "fw_saved_rev";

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
        .route("/rule-stats", get(crate::rule_stats::get))
}

// ───────────── 意图配置文件（firewall.toml） ─────────────

fn toml_path(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("config/firewall.toml")
}

pub(crate) async fn load_saved(cfg: &Config) -> Result<Option<FirewallConfig>, ApiError> {
    match tokio::fs::read_to_string(toml_path(cfg)).await {
        Ok(s) => FirewallConfig::from_toml(&s)
            .map(Some)
            .map_err(|_| ApiError::Internal("firewall.toml 格式损坏，请重新保存防火墙配置".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ApiError::Internal(format!("读取 firewall.toml 失败: {e}"))),
    }
}

async fn saved_revision(db: &Db) -> Result<Option<String>, ApiError> {
    db::get_module_state(db, SAVED_REV).await
}

/// 已保存的信任网口（WAN 校验用：WAN 不能用信任网口）。
pub(crate) async fn saved_trusted(cfg: &Config) -> Result<Vec<String>, ApiError> {
    Ok(load_saved(cfg).await?.map(|c| c.trusted_ifaces).unwrap_or_default())
}

/// LAN 保存 / 应用前的交叉检查：
/// - 改网段后，已保存的端口转发目标不能落到新网段外（或正好变成路由器自己的地址）；
/// - LAN 成员不能同时是防火墙的信任网口（否则防火墙那边下次应用会被拒）。
pub(crate) async fn lan_conflicts(cfg: &Config, lan: &LanConfig) -> Result<Vec<Issue>, ApiError> {
    let Some(fw) = load_saved(cfg).await? else { return Ok(Vec::new()) };
    let err = |message: String| Issue { level: IssueLevel::Error, message };
    let mut out = Vec::new();
    if let Ok(net) = lan.address.parse::<Ipv4Net>() {
        let fw_active = FirewallConfig { forwards: fw.forwards.iter().filter(|f| f.enabled).cloned().collect(), ..fw.clone() };
        for why in fwc::targets_outside(&fw_active, &net) {
            out.push(err(format!("{why}。请先到防火墙页修改或停用这条转发，再改 LAN 网段")));
        }
    }
    for m in &lan.members {
        if fw.trusted_ifaces.contains(m) {
            out.push(err(format!("{m} 在防火墙的信任网口里，请先到防火墙页移除，再把它加入 LAN")));
        }
        if fw.forward_ifaces.contains(m) {
            out.push(err(format!("{m} 在防火墙的允许转发网口里，请先到防火墙页移除，再把它加入 LAN")));
        }
    }
    Ok(out)
}

// ───────────── 校验用的上下文：WAN 网卡、LAN 成员和网段 ─────────────

struct Facts {
    known_ifaces: Vec<String>,
    wan_ifaces: Vec<String>,
    lan_members: Vec<String>,
    lan_net: Option<Ipv4Net>,
    panel_ports: Vec<u16>,
    dns_module_on: bool,
}

impl Facts {
    fn ctx(&self) -> FwContext<'_> {
        FwContext {
            known_ifaces: &self.known_ifaces,
            wan_ifaces: &self.wan_ifaces,
            lan_members: &self.lan_members,
            lan_net: self.lan_net,
            panel_ports: &self.panel_ports,
            dns_module_on: self.dns_module_on,
        }
    }
}

/// 校验上下文。以磁盘上**已生效**的 WAN / LAN 为准（转发目标必须在实际生效的 LAN 网段内）；
/// 网卡排除项再并上“已保存未应用”的配置，从严。agent 不在线时只能退回已保存的配置（此时也无法应用）。
async fn facts(st: &AppState) -> Result<Facts, ApiError> {
    let mut wan_ifaces = vec![PPPOE_IFNAME.to_string()];
    let wan_saved: Option<WanConfig> = crate::api_wan::load_saved(&st.cfg).await?;
    wan_ifaces.extend(wan_saved.map(|w| w.iface().to_string()));
    let lan_saved = crate::api_lan::load_saved(&st.cfg).await?;
    let mut lan_members = lan_saved.as_ref().map(|l| l.members.clone()).unwrap_or_default();

    let lan_net = match disk_facts(st).await {
        Ok(d) => {
            wan_ifaces.extend(d.wan_ifaces);
            lan_members.extend(d.lan_members);
            d.lan_net
        }
        Err(ApiError::AgentUnavailable(_) | ApiError::AgentTimeout(_)) => {
            lan_saved.as_ref().and_then(|l| l.address.parse().ok())
        }
        Err(e) => return Err(e),
    };
    for v in [&mut wan_ifaces, &mut lan_members] {
        v.sort();
        v.dedup();
    }
    Ok(Facts { known_ifaces: detect_interfaces().await, wan_ifaces, lan_members, lan_net,
        panel_ports: panel_ports(st).await,
        // 以已保存的 DNS 配置为准（只用来决定要不要提醒）
        dns_module_on: crate::api_dns::load_saved(&st.cfg).await?.is_some_and(|d| d.enabled),
    })
}

/// 面板自己在用的端口：HTTP 监听端口，加上已保存的 HTTPS 端口（开着 HTTPS 时）
async fn panel_ports(st: &AppState) -> Vec<u16> {
    let mut ports = vec![st.cfg.listen.port()];
    if let Ok(Some(t)) = crate::tls_run::load_saved(&st.cfg).await
        && t.mode != ferrite_core::tls::TlsMode::Off
    {
        ports.push(t.port);
    }
    ports
}

struct DiskFacts {
    wan_ifaces: Vec<String>,
    lan_members: Vec<String>,
    lan_net: Option<Ipv4Net>,
}

/// systemd-networkd 文件里 `Name=` 列出的网卡（可能一行多个，空格分隔）
fn match_names(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("Name="))
        .flat_map(str::split_whitespace)
        .map(str::to_string)
        .collect()
}

async fn disk_facts(st: &AppState) -> Result<DiskFacts, ApiError> {
    let sock = &st.cfg.agent_socket;
    let wan_ifaces = match agent_client::send(sock, &AgentRequest::ReadCurrent { candidate_password: None }).await? {
        AgentResponse::Current { network, .. } => network.as_deref().map(match_names).unwrap_or_default(),
        other => return Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    };
    match agent_client::send(sock, &AgentRequest::ReadCurrentLan).await? {
        AgentResponse::CurrentLan { bridge_network, ports_network, .. } => Ok(DiskFacts {
            wan_ifaces,
            lan_members: ports_network.as_deref().map(match_names).unwrap_or_default(),
            lan_net: bridge_network
                .as_deref()
                .and_then(|b| ferrite_core::lan::addresses_in_bridge(b).first().and_then(|a| a.parse().ok())),
        }),
        other => Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    }
}

// ───────────── 和 agent 打交道 ─────────────

fn reload_of(cfg: &FirewallConfig, v6: &V6Part) -> ReloadAction {
    ReloadAction::Firewall { spec: fwc::to_spec_with(cfg, v6.clone()) }
}

/// (磁盘上的规则文件, 内核里有没有 inet ferrite 表)
pub(crate) async fn read_disk(st: &AppState) -> Result<(Option<String>, bool), ApiError> {
    match agent_client::send(&st.cfg.agent_socket, &AgentRequest::ReadCurrentFirewall).await? {
        AgentResponse::CurrentFirewall { rules, live } => Ok((rules, live.is_some())),
        other => Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    }
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Baseline {
    Disk,
    PanelRecord,
}

// ───────────── GET /config、/interfaces ─────────────

#[derive(Serialize)]
struct ConfigResp {
    config: Option<FirewallConfig>,
    /// 第一次配置时的建议值：本机除 WAN、LAN 之外的网卡都先列为信任（通常就是管理口），避免把自己锁在外面
    suggested: FirewallConfig,
    revision: Option<String>,
}

fn suggested(f: &Facts) -> FirewallConfig {
    let trusted = f
        .known_ifaces
        .iter()
        .filter(|i| {
            !["lo", LAN_BRIDGE].contains(&i.as_str())
                && !f.wan_ifaces.contains(i)
                && !f.lan_members.contains(i)
                && wan::valid_iface_name(i)
        })
        .take(ferrite_proto::firewall::MAX_TRUSTED)
        .cloned()
        .collect();
    FirewallConfig { trusted_ifaces: trusted, ..FirewallConfig::default() }
}

async fn get_config(State(st): State<AppState>, _user: AuthedUser) -> Result<Json<ConfigResp>, ApiError> {
    let f = facts(&st).await?;
    let _g = st.fw_save_lock.lock().await;
    let config = load_saved(&st.cfg).await?;
    let revision = saved_revision(&st.db).await?;
    Ok(Json(ConfigResp { config, suggested: suggested(&f), revision }))
}

#[derive(Serialize)]
struct InterfacesResp {
    interfaces: Vec<String>,
    wan_ifaces: Vec<String>,
    lan_members: Vec<String>,
    /// 已生效的 LAN 网段（转发目标要在这里面）；LAN 还没生效为 null
    lan_net: Option<String>,
}

async fn interfaces(State(st): State<AppState>, _user: AuthedUser) -> Result<Json<InterfacesResp>, ApiError> {
    let f = facts(&st).await?;
    let interfaces = f.known_ifaces.iter().filter(|i| !["lo", LAN_BRIDGE].contains(&i.as_str())).cloned().collect();
    Ok(Json(InterfacesResp {
        interfaces,
        wan_ifaces: f.wan_ifaces,
        lan_members: f.lan_members,
        lan_net: f.lan_net.map(|n| n.to_string()),
    }))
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
    checks: Vec<Check>,
    agent_available: bool,
    agent_error: Option<String>,
}

async fn preview(
    State(st): State<AppState>,
    _user: AuthedUser,
    Json(input): Json<FirewallConfig>,
) -> Result<Json<PreviewResp>, ApiError> {
    let cfg = input.normalized();
    let issues = fwc::validate(&cfg, &facts(&st).await?.ctx());
    let (old, diff_base) = match read_disk(&st).await {
        Ok((rules, _)) => (rules, Baseline::Disk),
        Err(ApiError::AgentUnavailable(_) | ApiError::AgentTimeout(_)) => {
            (load_json::<String>(&st.db, FIREWALL.applied_key).await?, Baseline::PanelRecord)
        }
        Err(e) => return Err(e),
    };
    let v6 = crate::api_ipv6::firewall_extra(&st).await?;
    let diff = fwc::diff(old.as_deref(), &fwc::render_with(&cfg, v6.clone())).into_iter().map(|(file, diff)| FileDiff { file, diff }).collect();

    let (mut checks, mut agent_available, mut agent_error) = (Vec::new(), true, None);
    if !wan::has_errors(&issues) {
        let req = AgentRequest::Preflight { writes: vec![], reload: reload_of(&cfg, &v6) };
        match agent_client::send(&st.cfg.agent_socket, &req).await {
            Ok(AgentResponse::Preflight { checks: c }) => checks = c,
            Ok(AgentResponse::Error { message }) => agent_error = Some(message),
            Ok(other) => return Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
            Err(ApiError::AgentUnavailable(_)) => agent_available = false,
            Err(e) => return Err(e),
        }
    }
    Ok(Json(PreviewResp { issues, diff, diff_base, checks, agent_available, agent_error }))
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
    Json(input): Json<FirewallConfig>,
) -> Result<Json<SaveResp>, ApiError> {
    let cfg = input.normalized();
    let f = facts(&st).await?;
    let _g = st.fw_save_lock.lock().await;
    let issues = fwc::validate(&cfg, &f.ctx());
    if let Some(msg) = wan::first_error(&issues) {
        return Err(ApiError::BadRequest(msg.to_string()));
    }
    let old = load_saved(&st.cfg).await?;
    let text = cfg.to_toml().map_err(|e| ApiError::Internal(format!("序列化 firewall.toml 失败: {e}")))?;
    write_private_atomic(&toml_path(&st.cfg), &text)
        .await
        .map_err(|e| ApiError::Internal(format!("写入 firewall.toml 失败: {e}")))?;
    let revision = new_token();
    db::set_module_state(&st.db, SAVED_REV, revision.clone()).await?;
    let detail = crate::audit_log::save_summary(old.as_ref(), &cfg);
    audit(&st.db, Some(&user.username), "fw_saved", &addr.ip().to_string(), Some(detail)).await;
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
        return Err(ApiError::BadRequest("应用会改动防火墙规则，必须先确认风险".into()));
    }
    crate::api_network_change::guard_apply(&st, &user, addr, scheme, &req.password).await?;
    let _apply = st.apply_lock.try_lock().map_err(|_| ApiError::Conflict("另一个应用操作正在进行，请稍候".into()))?;
    let cfg = {
        let _g = st.fw_save_lock.lock().await;
        if saved_revision(&st.db).await? != req.revision {
            return Err(ApiError::Conflict("已保存的配置在你预览之后被修改过，请刷新页面、重新预览后再应用".into()));
        }
        load_saved(&st.cfg).await?.ok_or_else(|| ApiError::BadRequest("请先保存配置，再应用".into()))?
    };
    // 保存之后 WAN / LAN 可能变了：按最新情况再校验一遍
    if let Some(msg) = wan::first_error(&fwc::validate(&cfg, &facts(&st).await?.ctx())) {
        return Err(ApiError::BadRequest(msg.to_string()));
    }
    changes::ensure_can_apply(&agent_status(&st).await?)?;

    let v6 = crate::api_ipv6::firewall_extra(&st).await?;
    let rendered = fwc::render_with(&cfg, v6.clone());
    let ip = addr.ip().to_string();
    let request_id = changes::new_request_id();
    store_json(&st.db, FIREWALL.pending_key, &PendingRecord { request_id, change_id: None, rendered: rendered.clone() })
        .await?;
    audit(&st.db, Some(&user.username), "fw_apply_requested", &ip, Some(format!("request_id={request_id}"))).await;

    let req = AgentRequest::Apply { writes: vec![], reload: reload_of(&cfg, &v6), request_id };
    let resp = match agent_client::send(&st.cfg.agent_socket, &req).await {
        Ok(r) => r,
        Err(e @ ApiError::AgentUnavailable(_)) => {
            db::clear_module_state(&st.db, FIREWALL.pending_key).await?;
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    match resp {
        AgentResponse::Applied { change_id, deadline_ms, checks } => {
            crate::rule_stats::changed(&st);
            store_json(&st.db, FIREWALL.pending_key, &PendingRecord { request_id, change_id: Some(change_id), rendered })
                .await?;
            audit(&st.db, Some(&user.username), "fw_applied_pending", &ip, Some(format!("change_id={change_id}"))).await;
            Ok(Json(ApplyResp::Applied { change_id, deadline_ms, checks }))
        }
        AgentResponse::ApplyFailed { stage, message, checks, rolled_back } => {
            if rolled_back {
                crate::bark_events::rollback(&st, crate::changes::FIREWALL.label, "应用失败", true).await;
            }
            db::clear_module_state(&st.db, FIREWALL.pending_key).await?;
            let detail = crate::audit_log::fail_detail(stage, rolled_back, &checks);
            audit(&st.db, Some(&user.username), "fw_apply_failed", &ip, Some(detail)).await;
            Ok(Json(ApplyResp::Failed { stage, message, checks, rolled_back }))
        }
        AgentResponse::Error { message } => {
            db::clear_module_state(&st.db, FIREWALL.pending_key).await?;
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
    changes::decide(&st, &FIREWALL, &user.username, &addr, req.change_id, true).await
}

async fn rollback_now(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<ChangeReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    changes::decide(&st, &FIREWALL, &user.username, &addr, req.change_id, false).await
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
    /// 内核里现在有没有 Ferrite 的防火墙表（agent 不在线时为 null）
    active: Option<bool>,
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
    let last = changes::last_for(&st, &FIREWALL, &s).await?;
    let saved = load_saved(&st.cfg).await?;
    let applied: Option<String> = load_json(&st.db, FIREWALL.applied_key).await?;
    let disk = if agent_available {
        match read_disk(&st).await {
            Ok(d) => Some(d),
            Err(ApiError::AgentUnavailable(_) | ApiError::AgentTimeout(_)) => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    let compared_with = if disk.is_some() { Baseline::Disk } else { Baseline::PanelRecord };
    let v6 = crate::api_ipv6::firewall_extra(&st).await?;
    let unapplied_changes = match (&saved, &disk, &applied) {
        (None, _, _) => false,
        (Some(c), Some((rules, _)), _) => rules.as_deref() != Some(fwc::render_with(c, v6.clone()).as_str()),
        (Some(c), None, Some(a)) => fwc::render_with(c, v6.clone()) != *a,
        (Some(_), None, None) => true,
    };
    Ok(Json(StatusResp {
        agent_available,
        agent_busy: s.busy,
        pending: s.pending_for(&FIREWALL),
        other_pending: s.other_pending(&FIREWALL),
        last,
        has_saved: saved.is_some(),
        has_applied: applied.is_some(),
        active: disk.map(|(_, live)| live),
        unapplied_changes,
        compared_with,
        server_now_ms: changes::now_ms(),
    }))
}
