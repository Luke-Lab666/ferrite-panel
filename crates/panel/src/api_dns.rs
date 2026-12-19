//! DNS 接口（dnsmasq 的 DNS 转发 + 本地域名），和其他模块走同一条核心流水线：
//! 校验 → 预检（agent 用真实的 `dnsmasq --test`）→ 预览 diff → 用户点应用 →
//! agent 写文件 + 重启 dnsmasq + 真实查询一次（失败整体回滚）→ 30 秒未确认自动回滚。
//!
//! 防注入：发给 agent 的只有结构化的 [`DnsSpec`]（域名、IP），配置文本由 agent 自己渲染。
//!
//! 跨模块（都以磁盘上已生效的配置为准，再并上已保存未应用的，从严）：
//! - DNS 和 LAN 的 DHCP 是同一个 dnsmasq 进程：启用 DNS 要求 DHCP 已启用；DNS 在用时 LAN 不能关 DHCP；
//! - LAN 发给设备的 DNS 选“路由器自己”时，DNS 必须已生效，且不能被关掉；
//! - WAN 是 PPPoE 且没打开“使用运营商 DNS”时，跟随 WAN 只会用备用 DNS（提醒）。
//!
//! [`DnsSpec`]: ferrite_proto::dns::DnsSpec

use std::{
    net::SocketAddr,
    path::PathBuf,
};

use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    routing::{get, post},
};
use ferrite_core::{
    dns::{self as dc, DnsConfig, DnsContext, ROUTER_DNS_LINE},
    firewall::Ipv4Net,
    lan::LanConfig,
    wan::{self, Issue, IssueLevel, WanConfig},
};
use ferrite_proto::{
    AgentRequest, AgentResponse, ApplyStage, ChangeModule, Check, DnsUpstreamStatus, LastOutcome, PendingInfo,
    ReloadAction, dns::conf_enabled,
};
use serde::{Deserialize, Serialize};

use crate::{
    agent_client,
    api_wan::write_private_atomic,
    auth::{AuthedUser, audit, new_token},
    changes::{self, AgentStatus, DNS, PendingRecord, agent_status, load_json, store_json},
    config::Config,
    db::{self, Db},
    error::ApiError,
    state::AppState,
};

const SAVED_REV: &str = "dns_saved_rev";

/// 渲染结果：(dnsmasq-dns.conf, 备用上游文件)
type Rendered = (String, Option<String>);

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/listeners", get(listeners))
        .route("/config", get(get_config))
        .route("/preview", post(preview))
        .route("/save", post(save))
        .route("/apply", post(apply))
        .route("/confirm", post(confirm))
        .route("/rollback-now", post(rollback_now))
        .route("/status", get(status))
}

/// 仅接受管理员在主机配置的 HTTPS 源。此入口不触发服务器端访问。
fn adguard_origin(value: &str) -> Option<&str> {
    let url = webauthn_rs::prelude::Url::parse(value).ok()?;
    (url.scheme() == "https" && url.port() != Some(0) && url.origin().ascii_serialization() == value
        && ferrite_core::tls::valid_domain(url.domain()?)).then_some(value)
}

async fn listeners(
    State(st): State<AppState>,
    axum::Extension(scheme): axum::Extension<crate::routes::Scheme>,
    _: AuthedUser,
) -> Result<Json<serde_json::Value>, ApiError> {
    match agent_client::send(&st.cfg.agent_socket, &AgentRequest::ReadDnsListeners).await? {
        AgentResponse::DnsListeners { udp, tcp, simulated } => {
            let mut result = serde_json::json!({ "udp":udp, "tcp":tcp, "simulated":simulated });
            if scheme == crate::routes::Scheme::Https
                && udp.iter().chain(&tcp).any(|v| matches!(v, ferrite_proto::dns::Listener::AdguardHome))
                && let Ok(value) = std::env::var("FERRITE_ADGUARD_ORIGIN")
                && let Some(origin) = adguard_origin(&value)
                && st.cfg.proxy.as_ref().is_none_or(|p| p.origin != origin)
            {
                result["adguard_origin"] = serde_json::json!(origin);
            }
            Ok(Json(result))
        }
        _ => Err(ApiError::AgentUnavailable("无法核实本机 53 端口监听".into())),
    }
}

#[test]
fn adguard_link_only_accepts_plain_https_origins() {
    assert_eq!(adguard_origin("https://dns.example.test:444"), Some("https://dns.example.test:444"));
    for invalid in ["http://dns.example.test", "https://user@dns.example.test", "https://dns.example.test/",
        "https://dns.example.test?key=x", "https://dns.example.test#x", "https://dns.example.test:0",
        "https://dns.example.test/control", "javascript:alert(1)", "https://127.0.0.1"] {
        assert_eq!(adguard_origin(invalid), None);
    }
}

// ───────────── 意图配置文件（dns.toml） ─────────────

fn toml_path(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("config/dns.toml")
}

pub(crate) async fn load_saved(cfg: &Config) -> Result<Option<DnsConfig>, ApiError> {
    match tokio::fs::read_to_string(toml_path(cfg)).await {
        Ok(s) => DnsConfig::from_toml(&s)
            .map(Some)
            .map_err(|_| ApiError::Internal("dns.toml 格式损坏，请重新保存 DNS 配置".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ApiError::Internal(format!("读取 dns.toml 失败: {e}"))),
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

// ───────────── 和 agent 打交道 ─────────────

struct DiskDns {
    conf: Option<String>,
    fallback: Option<String>,
    upstream: DnsUpstreamStatus,
}

impl DiskDns {
    fn enabled(&self) -> bool {
        self.conf.as_deref().is_some_and(conf_enabled)
    }
}

async fn read_disk(st: &AppState) -> Result<DiskDns, ApiError> {
    match agent_client::send(&st.cfg.agent_socket, &AgentRequest::ReadCurrentDns).await? {
        AgentResponse::CurrentDns { conf, fallback, upstream } => Ok(DiskDns { conf, fallback, upstream }),
        other => Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    }
}

fn reload_of(cfg: &DnsConfig, v6: &dc::Extra) -> ReloadAction {
    ReloadAction::Dns { spec: dc::to_spec_with(cfg, v6) }
}

/// 别的模块带给 DNS 的内容：路由器 ULA（IPv6 已应用时）、面板 HTTPS 域名（HTTPS 设置里开了时）
pub(crate) async fn dns_extra(st: &AppState) -> Result<dc::Extra, ApiError> {
    Ok(dc::Extra { router_v6: crate::api_ipv6::router_v6(st).await?, panel_host: crate::tls_run::lan_host(&st.cfg).await })
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Baseline {
    Disk,
    PanelRecord,
}

// ───────────── 校验用的上下文：LAN、WAN 的现状 ─────────────

struct Facts {
    ctx: DnsContext,
    /// 磁盘上的 LAN dnsmasq 配置还是旧格式（带 port 行），要先重新应用一次 LAN
    lan_old_format: bool,
}

/// 校验上下文。以磁盘上**已生效**的 LAN / WAN 为准，再并上已保存未应用的（从严）。
/// agent 不在线时只能退回已保存的配置（此时也无法应用）。
async fn facts(st: &AppState) -> Result<Facts, ApiError> {
    let lan_saved = crate::api_lan::load_saved(&st.cfg).await?;
    let wan_saved = crate::api_wan::load_saved(&st.cfg).await?;
    let saved_dhcp = lan_saved.as_ref().map(|l| l.dhcp.enabled);
    let saved_router = lan_saved.as_ref().is_some_and(|l| l.dhcp.enabled && l.dhcp.dns_router);
    let saved_net: Option<Ipv4Net> = lan_saved.as_ref().and_then(|l| l.address.parse().ok());
    let saved_no_peer_dns = matches!(wan_saved, Some(WanConfig::Pppoe { use_peer_dns: false, .. }));

    let sock = &st.cfg.agent_socket;
    let disk_lan = match agent_client::send(sock, &AgentRequest::ReadCurrentLan).await {
        Ok(AgentResponse::CurrentLan { bridge_network, dnsmasq, .. }) => Some((bridge_network, dnsmasq)),
        Ok(other) => return Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
        Err(e) if agent_offline(&e) => None,
        Err(e) => return Err(e),
    };
    let Some((bridge, dnsmasq)) = disk_lan else {
        let ctx = DnsContext {
            lan_net: saved_net,
            lan_dhcp: saved_dhcp == Some(true),
            lan_uses_router_dns: saved_router,
            pppoe_without_peer_dns: saved_no_peer_dns,
        };
        return Ok(Facts { ctx, lan_old_format: false });
    };
    let disk_peer = match agent_client::send(sock, &AgentRequest::ReadCurrent { candidate_password: None }).await? {
        AgentResponse::Current { ppp_peer, .. } => ppp_peer,
        other => return Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    };
    let disk_no_peer_dns = disk_peer.is_some_and(|p| !p.lines().any(|l| l.trim() == "usepeerdns"));
    let lan_net = bridge.as_deref().and_then(|b| ferrite_core::lan::addresses_in_bridge(b).first()?.parse().ok());
    let ctx = DnsContext {
        lan_net,
        // 已保存的 LAN 准备关掉 DHCP：现在启用 DNS，之后 LAN 那边就应用不了，从严拦下
        lan_dhcp: dnsmasq.is_some() && saved_dhcp != Some(false),
        lan_uses_router_dns: saved_router
            || dnsmasq.as_deref().is_some_and(|d| d.lines().any(|l| l.trim() == ROUTER_DNS_LINE)),
        pppoe_without_peer_dns: saved_no_peer_dns || disk_no_peer_dns,
    };
    let lan_old_format = dnsmasq.as_deref().is_some_and(|d| d.lines().any(|l| l.trim_start().starts_with("port=")));
    Ok(Facts { ctx, lan_old_format })
}

fn validate_all(cfg: &DnsConfig, f: &Facts) -> Vec<Issue> {
    let mut issues = dc::validate(cfg, &f.ctx);
    if f.lan_old_format {
        issues.push(err("LAN 的 dnsmasq 配置是旧版本格式，请先到 LAN 页面重新应用一次（内容不用改），再来设置 DNS"));
    }
    issues
}

/// LAN 保存 / 应用前的交叉检查（读磁盘上已生效的 DNS，并上已保存的）：
/// - DNS 在用时不能关 DHCP（同一个 dnsmasq 进程）；
/// - 发给设备的 DNS 选“路由器自己”时，DNS 必须已经生效。
pub(crate) async fn lan_conflicts(st: &AppState, lan: &LanConfig) -> Result<Vec<Issue>, ApiError> {
    let saved_on = load_saved(&st.cfg).await?.is_some_and(|c| c.enabled);
    let disk_on = match read_disk(st).await {
        Ok(d) => Some(d.enabled()),
        Err(e) if agent_offline(&e) => None,
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    if !lan.dhcp.enabled && (saved_on || disk_on == Some(true)) {
        out.push(err("DNS 和 DHCP 是同一个服务，DNS 正在使用（或已保存为启用）。请先到 DNS 页面关闭 DNS 并应用，再关闭 DHCP"));
    }
    if lan.dhcp.enabled && lan.dhcp.dns_router && !disk_on.unwrap_or(saved_on) {
        out.push(err("发给设备的 DNS 选了“路由器自己”，但路由器的 DNS 还没有生效。请先到 DNS 页面启用并应用"));
    }
    Ok(out)
}

// ───────────── GET /config ─────────────

#[derive(Serialize)]
struct ConfigResp {
    config: Option<DnsConfig>,
    /// 第一次配置时的建议值
    suggested: DnsConfig,
    revision: Option<String>,
}

async fn get_config(State(st): State<AppState>, _user: AuthedUser) -> Result<Json<ConfigResp>, ApiError> {
    let _g = st.dns_save_lock.lock().await;
    let config = load_saved(&st.cfg).await?;
    let revision = saved_revision(&st.db).await?;
    Ok(Json(ConfigResp { config, suggested: DnsConfig { enabled: true, ..DnsConfig::default() }, revision }))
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
    Json(input): Json<DnsConfig>,
) -> Result<Json<PreviewResp>, ApiError> {
    let cfg = input.normalized();
    let issues = validate_all(&cfg, &facts(&st).await?);
    let (old, diff_base): (Option<Rendered>, _) = match read_disk(&st).await {
        Ok(d) => (Some((d.conf.unwrap_or_default(), d.fallback)), Baseline::Disk),
        Err(e) if agent_offline(&e) => (load_json(&st.db, DNS.applied_key).await?, Baseline::PanelRecord),
        Err(e) => return Err(e),
    };
    let v6 = dns_extra(&st).await?;
    let new = dc::render_with(&cfg, &v6);
    let old_ref = old.as_ref().map_or((None, None), |(c, f)| (Some(c.as_str()), f.as_deref()));
    let diff = dc::diff(old_ref, (&new.0, new.1.as_deref())).into_iter().map(|(file, diff)| FileDiff { file, diff }).collect();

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
    Json(input): Json<DnsConfig>,
) -> Result<Json<SaveResp>, ApiError> {
    let cfg = input.normalized();
    let f = facts(&st).await?;
    let _g = st.dns_save_lock.lock().await;
    let issues = validate_all(&cfg, &f);
    if let Some(msg) = wan::first_error(&issues) {
        return Err(ApiError::BadRequest(msg.to_string()));
    }
    let old = load_saved(&st.cfg).await?;
    let text = cfg.to_toml().map_err(|e| ApiError::Internal(format!("序列化 dns.toml 失败: {e}")))?;
    write_private_atomic(&toml_path(&st.cfg), &text)
        .await
        .map_err(|e| ApiError::Internal(format!("写入 dns.toml 失败: {e}")))?;
    let revision = new_token();
    db::set_module_state(&st.db, SAVED_REV, revision.clone()).await?;
    let detail = crate::audit_log::save_summary(old.as_ref(), &cfg);
    audit(&st.db, Some(&user.username), "dns_saved", &addr.ip().to_string(), Some(detail)).await;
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
        return Err(ApiError::BadRequest("应用会改动 DNS 服务，必须先确认风险".into()));
    }
    crate::api_network_change::guard_apply(&st, &user, addr, scheme, &req.password).await?;
    let _apply = st.apply_lock.try_lock().map_err(|_| ApiError::Conflict("另一个应用操作正在进行，请稍候".into()))?;
    let cfg = {
        let _g = st.dns_save_lock.lock().await;
        if saved_revision(&st.db).await? != req.revision {
            return Err(ApiError::Conflict("已保存的配置在你预览之后被修改过，请刷新页面、重新预览后再应用".into()));
        }
        load_saved(&st.cfg).await?.ok_or_else(|| ApiError::BadRequest("请先保存配置，再应用".into()))?
    };
    // 保存之后 LAN / WAN 可能变了：按最新情况再校验一遍
    if let Some(msg) = wan::first_error(&validate_all(&cfg, &facts(&st).await?)) {
        return Err(ApiError::BadRequest(msg.to_string()));
    }
    changes::ensure_can_apply(&agent_status(&st).await?)?;

    let v6 = dns_extra(&st).await?;
    let rendered: Rendered = dc::render_with(&cfg, &v6);
    let ip = addr.ip().to_string();
    let request_id = changes::new_request_id();
    store_json(&st.db, DNS.pending_key, &PendingRecord { request_id, change_id: None, rendered: rendered.clone() }).await?;
    audit(&st.db, Some(&user.username), "dns_apply_requested", &ip, Some(format!("request_id={request_id}"))).await;

    let req = AgentRequest::Apply { writes: vec![], reload: reload_of(&cfg, &v6), request_id };
    let resp = match agent_client::send(&st.cfg.agent_socket, &req).await {
        Ok(r) => r,
        Err(e @ ApiError::AgentUnavailable(_)) => {
            db::clear_module_state(&st.db, DNS.pending_key).await?;
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    match resp {
        AgentResponse::Applied { change_id, deadline_ms, checks } => {
            store_json(&st.db, DNS.pending_key, &PendingRecord { request_id, change_id: Some(change_id), rendered }).await?;
            audit(&st.db, Some(&user.username), "dns_applied_pending", &ip, Some(format!("change_id={change_id}"))).await;
            Ok(Json(ApplyResp::Applied { change_id, deadline_ms, checks }))
        }
        AgentResponse::ApplyFailed { stage, message, checks, rolled_back } => {
            if rolled_back {
                crate::bark_events::rollback(&st, crate::changes::DNS.label, "应用失败", true).await;
            }
            db::clear_module_state(&st.db, DNS.pending_key).await?;
            let detail = crate::audit_log::fail_detail(stage, rolled_back, &checks);
            audit(&st.db, Some(&user.username), "dns_apply_failed", &ip, Some(detail)).await;
            Ok(Json(ApplyResp::Failed { stage, message, checks, rolled_back }))
        }
        AgentResponse::Error { message } => {
            db::clear_module_state(&st.db, DNS.pending_key).await?;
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
    changes::decide(&st, &DNS, &user.username, &addr, req.change_id, true).await
}

async fn rollback_now(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<ChangeReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    changes::decide(&st, &DNS, &user.username, &addr, req.change_id, false).await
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
    /// 路由器现在是否在提供 DNS（agent 不在线时为 null）
    active: Option<bool>,
    /// 上游的实际情况（来源、列表、变化时间）；agent 不在线时为 null
    upstream: Option<DnsUpstreamStatus>,
    /// 路由器的 LAN 地址（设备该用的 DNS）
    router_ip: Option<String>,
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
    let last = changes::last_for(&st, &DNS, &s).await?;
    let saved = load_saved(&st.cfg).await?;
    let applied: Option<Rendered> = load_json(&st.db, DNS.applied_key).await?;
    let disk = if agent_available {
        match read_disk(&st).await {
            Ok(d) => Some(d),
            Err(e) if agent_offline(&e) => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    let router_ip = facts(&st).await?.ctx.lan_net.map(|n| n.addr().to_string());
    let compared_with = if disk.is_some() { Baseline::Disk } else { Baseline::PanelRecord };
    let v6 = dns_extra(&st).await?;
    let unapplied_changes = match (&saved, &disk, &applied) {
        (None, _, _) => false,
        (Some(c), Some(d), _) => {
            let (conf, fallback) = dc::render_with(c, &v6);
            d.conf.as_deref() != Some(conf.as_str()) || d.fallback != fallback
        }
        (Some(c), None, Some(a)) => dc::render_with(c, &v6) != *a,
        (Some(_), None, None) => true,
    };
    Ok(Json(StatusResp {
        agent_available,
        agent_busy: s.busy,
        pending: s.pending_for(&DNS),
        other_pending: s.other_pending(&DNS),
        last,
        has_saved: saved.is_some(),
        has_applied: applied.is_some(),
        active: disk.as_ref().map(DiskDns::enabled),
        upstream: disk.map(|d| d.upstream),
        router_ip,
        unapplied_changes,
        compared_with,
        server_now_ms: changes::now_ms(),
    }))
}
