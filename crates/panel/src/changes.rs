//! 各模块（WAN、LAN、防火墙、DNS、日志上限）共用的“应用 / 确认 / 回滚 / 对账”记账逻辑。
//!
//! agent 同一时间只允许一个待确认变更，不分模块；它是“有没有待确认变更、最后结局是什么”的权威。
//! panel 这边每个模块各记一份账（module_state 表）：
//! - `<模块>_pending`：已发给（或正要发给）agent 的应用，靠 request_id 和 agent 对账；
//! - `<模块>_applied`：最近一次确认生效的渲染结果（agent 不在线时做 diff 的退路）；
//! - `<模块>_last`：本模块最近一次变更的结局。agent 只记最后一次（可能是别的模块的），
//!   各模块页面要显示“自己的”上次变更，所以对账时各自存一份。
//!
//! 每次查询 agent 状态都会把所有模块的账一起对一遍，所以任何一个模块在发起应用之前，
//! 别的模块遗留的结局都已经记好，不会因为 agent 的“最后结局”被覆盖而丢账。

use std::net::SocketAddr;

use axum::Json;
use ferrite_proto::{AgentRequest, AgentResponse, ChangeModule, LastOutcome, OutcomeKind, PendingInfo};
use serde::{Deserialize, Serialize};

use crate::{
    agent_client,
    auth::audit,
    db::{self, Db},
    error::ApiError,
    state::AppState,
};

/// 一个模块的账本键名和审计动作名。
pub struct ModuleDef {
    pub module: ChangeModule,
    pub label: &'static str,
    pub applied_key: &'static str,
    pub pending_key: &'static str,
    pub last_key: &'static str,
    audit_confirmed: &'static str,
    audit_rb_manual: &'static str,
    audit_rb_timeout: &'static str,
    audit_rb_interrupted: &'static str,
    audit_not_completed: &'static str,
    pub audit_confirm_clicked: &'static str,
    pub audit_rollback_clicked: &'static str,
}

pub const WAN: ModuleDef = ModuleDef {
    module: ChangeModule::Wan,
    label: "WAN",
    applied_key: "wan_applied",
    pending_key: "wan_pending",
    last_key: "wan_last",
    audit_confirmed: "wan_apply_confirmed",
    audit_rb_manual: "wan_rollback_manual",
    audit_rb_timeout: "wan_rollback_timeout",
    audit_rb_interrupted: "wan_rollback_interrupted",
    audit_not_completed: "wan_apply_not_completed",
    audit_confirm_clicked: "wan_confirm_clicked",
    audit_rollback_clicked: "wan_rollback_clicked",
};

pub const LAN: ModuleDef = ModuleDef {
    module: ChangeModule::Lan,
    label: "LAN",
    applied_key: "lan_applied",
    pending_key: "lan_pending",
    last_key: "lan_last",
    audit_confirmed: "lan_apply_confirmed",
    audit_rb_manual: "lan_rollback_manual",
    audit_rb_timeout: "lan_rollback_timeout",
    audit_rb_interrupted: "lan_rollback_interrupted",
    audit_not_completed: "lan_apply_not_completed",
    audit_confirm_clicked: "lan_confirm_clicked",
    audit_rollback_clicked: "lan_rollback_clicked",
};

pub const FIREWALL: ModuleDef = ModuleDef {
    module: ChangeModule::Firewall,
    label: "防火墙",
    applied_key: "fw_applied",
    pending_key: "fw_pending",
    last_key: "fw_last",
    audit_confirmed: "fw_apply_confirmed",
    audit_rb_manual: "fw_rollback_manual",
    audit_rb_timeout: "fw_rollback_timeout",
    audit_rb_interrupted: "fw_rollback_interrupted",
    audit_not_completed: "fw_apply_not_completed",
    audit_confirm_clicked: "fw_confirm_clicked",
    audit_rollback_clicked: "fw_rollback_clicked",
};

pub const DNS: ModuleDef = ModuleDef {
    module: ChangeModule::Dns,
    label: "DNS",
    applied_key: "dns_applied",
    pending_key: "dns_pending",
    last_key: "dns_last",
    audit_confirmed: "dns_apply_confirmed",
    audit_rb_manual: "dns_rollback_manual",
    audit_rb_timeout: "dns_rollback_timeout",
    audit_rb_interrupted: "dns_rollback_interrupted",
    audit_not_completed: "dns_apply_not_completed",
    audit_confirm_clicked: "dns_confirm_clicked",
    audit_rollback_clicked: "dns_rollback_clicked",
};

pub const JOURNALD: ModuleDef = ModuleDef {
    module: ChangeModule::Journald,
    label: "日志上限",
    applied_key: "journald_applied",
    pending_key: "journald_pending",
    last_key: "journald_last",
    audit_confirmed: "journald_apply_confirmed",
    audit_rb_manual: "journald_rollback_manual",
    audit_rb_timeout: "journald_rollback_timeout",
    audit_rb_interrupted: "journald_rollback_interrupted",
    audit_not_completed: "journald_apply_not_completed",
    audit_confirm_clicked: "journald_confirm_clicked",
    audit_rollback_clicked: "journald_rollback_clicked",
};

pub const IPV6: ModuleDef = ModuleDef {
    module: ChangeModule::Ipv6,
    label: "IPv6",
    applied_key: "ipv6_applied",
    pending_key: "ipv6_pending",
    last_key: "ipv6_last",
    audit_confirmed: "ipv6_apply_confirmed",
    audit_rb_manual: "ipv6_rollback_manual",
    audit_rb_timeout: "ipv6_rollback_timeout",
    audit_rb_interrupted: "ipv6_rollback_interrupted",
    audit_not_completed: "ipv6_apply_not_completed",
    audit_confirm_clicked: "ipv6_confirm_clicked",
    audit_rollback_clicked: "ipv6_rollback_clicked",
};

pub const TAILSCALE: ModuleDef = ModuleDef {
    module: ChangeModule::Tailscale,
    label: "Tailscale",
    applied_key: "tailscale_applied",
    pending_key: "tailscale_pending",
    last_key: "tailscale_last",
    audit_confirmed: "tailscale_apply_confirmed",
    audit_rb_manual: "tailscale_rollback_manual",
    audit_rb_timeout: "tailscale_rollback_timeout",
    audit_rb_interrupted: "tailscale_rollback_interrupted",
    audit_not_completed: "tailscale_apply_not_completed",
    audit_confirm_clicked: "tailscale_confirm_clicked",
    audit_rollback_clicked: "tailscale_rollback_clicked",
};

pub const POLICY: ModuleDef = ModuleDef {
    module: ChangeModule::Policy,
    label: "设备策略",
    applied_key: "policy_applied",
    pending_key: "policy_pending",
    last_key: "policy_last",
    audit_confirmed: "policy_apply_confirmed",
    audit_rb_manual: "policy_rollback_manual",
    audit_rb_timeout: "policy_rollback_timeout",
    audit_rb_interrupted: "policy_rollback_interrupted",
    audit_not_completed: "policy_apply_not_completed",
    audit_confirm_clicked: "policy_confirm_clicked",
    audit_rollback_clicked: "policy_rollback_clicked",
};

pub const GUEST: ModuleDef = ModuleDef {
    module: ChangeModule::Guest,
    label: "访客网络",
    applied_key: "guest_applied",
    pending_key: "guest_pending",
    last_key: "guest_last",
    audit_confirmed: "guest_apply_confirmed",
    audit_rb_manual: "guest_rollback_manual",
    audit_rb_timeout: "guest_rollback_timeout",
    audit_rb_interrupted: "guest_rollback_interrupted",
    audit_not_completed: "guest_apply_not_completed",
    audit_confirm_clicked: "guest_confirm_clicked",
    audit_rollback_clicked: "guest_rollback_clicked",
};

pub const ROUTING: ModuleDef = ModuleDef {
    module: ChangeModule::Routing,
    label: "静态与策略路由",
    applied_key: "routing_applied",
    pending_key: "routing_pending",
    last_key: "routing_last",
    audit_confirmed: "routing_apply_confirmed",
    audit_rb_manual: "routing_rollback_manual",
    audit_rb_timeout: "routing_rollback_timeout",
    audit_rb_interrupted: "routing_rollback_interrupted",
    audit_not_completed: "routing_apply_not_completed",
    audit_confirm_clicked: "routing_confirm_clicked",
    audit_rollback_clicked: "routing_rollback_clicked",
};

pub const DOCKER: ModuleDef = ModuleDef {
    module: ChangeModule::Docker,
    label: "应用与容器",
    applied_key: "docker_applied",
    pending_key: "docker_pending",
    last_key: "docker_last",
    audit_confirmed: "docker_apply_confirmed",
    audit_rb_manual: "docker_rollback_manual",
    audit_rb_timeout: "docker_rollback_timeout",
    audit_rb_interrupted: "docker_rollback_interrupted",
    audit_not_completed: "docker_apply_not_completed",
    audit_confirm_clicked: "docker_confirm_clicked",
    audit_rollback_clicked: "docker_rollback_clicked",
};

pub const NAS: ModuleDef = ModuleDef {
    module: ChangeModule::Nas,
    label: "数据卷与共享",
    applied_key: "nas_applied",
    pending_key: "nas_pending",
    last_key: "nas_last",
    audit_confirmed: "nas_apply_confirmed",
    audit_rb_manual: "nas_rollback_manual",
    audit_rb_timeout: "nas_rollback_timeout",
    audit_rb_interrupted: "nas_rollback_interrupted",
    audit_not_completed: "nas_apply_not_completed",
    audit_confirm_clicked: "nas_confirm_clicked",
    audit_rollback_clicked: "nas_rollback_clicked",
};

pub(crate) const ALL: [&ModuleDef; 12] = [&DOCKER, &WAN, &LAN, &FIREWALL, &DNS, &JOURNALD, &IPV6, &TAILSCALE, &POLICY, &GUEST, &ROUTING, &NAS];

pub fn label_of(m: ChangeModule) -> &'static str {
    match m {
        ChangeModule::Wan => WAN.label,
        ChangeModule::Lan => LAN.label,
        ChangeModule::Firewall => FIREWALL.label,
        ChangeModule::Dns => DNS.label,
        ChangeModule::Journald => JOURNALD.label,
        ChangeModule::Ipv6 => IPV6.label,
        ChangeModule::Tailscale => TAILSCALE.label,
        ChangeModule::Docker => DOCKER.label,
        ChangeModule::Nas => NAS.label,
        ChangeModule::Routing => ROUTING.label,
        ChangeModule::Guest => GUEST.label,
        ChangeModule::Policy => POLICY.label,
    }
}

/// 一次已发给（或正要发给）agent 的应用。先记下来再发请求，靠 request_id 和 agent 对账。
#[derive(Serialize, Deserialize)]
pub struct PendingRecord<T> {
    pub request_id: u64,
    /// agent 答复 Applied 之后才知道；没等到答复时为 None
    pub change_id: Option<i64>,
    pub rendered: T,
}

pub async fn load_json<T: for<'de> Deserialize<'de>>(db: &Db, key: &'static str) -> Result<Option<T>, ApiError> {
    match db::get_module_state(db, key).await? {
        Some(s) => serde_json::from_str(&s).map(Some).map_err(|e| ApiError::Internal(format!("{key} 解析失败: {e}"))),
        None => Ok(None),
    }
}

pub async fn store_json<T: Serialize>(db: &Db, key: &'static str, value: &T) -> Result<(), ApiError> {
    let s = serde_json::to_string(value).map_err(|e| ApiError::Internal(e.to_string()))?;
    db::set_module_state(db, key, s).await
}

/// 0 ~ 2^53-1 的随机请求号（落在 JavaScript 能精确表示的整数范围内）。
pub fn new_request_id() -> u64 {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("系统随机数不可用");
    u64::from_le_bytes(b) & ((1 << 53) - 1)
}

#[derive(Clone, Copy)]
pub struct AgentStatus {
    pub pending: Option<PendingInfo>,
    pub last: Option<LastOutcome>,
    pub busy: bool,
}

impl AgentStatus {
    pub const OFFLINE: AgentStatus = AgentStatus { pending: None, last: None, busy: false };

    /// 本模块的待确认变更（别的模块的不算）
    pub fn pending_for(&self, def: &ModuleDef) -> Option<PendingInfo> {
        self.pending.filter(|p| p.module == def.module)
    }

    /// 别的模块正在等确认时，返回那个模块
    pub fn other_pending(&self, def: &ModuleDef) -> Option<ChangeModule> {
        self.pending.map(|p| p.module).filter(|m| *m != def.module)
    }
}

/// 和 agent 对一个模块的账。超时回滚发生在 agent 后台，panel 每次查询状态时据此更新快照、补记审计。
async fn reconcile(st: &AppState, def: &ModuleDef, s: AgentStatus) -> Result<(), ApiError> {
    let Some(record) = load_json::<PendingRecord<serde_json::Value>>(&st.db, def.pending_key).await? else {
        return Ok(());
    };
    if s.pending.is_some_and(|p| p.request_id == record.request_id) {
        return Ok(()); // 仍在等待确认
    }
    let action = match s.last.filter(|l| l.request_id == record.request_id) {
        Some(l) => {
            store_json(&st.db, def.last_key, &l).await?;
            crate::bark_events::auto_rollback(st, l).await;
            match l.kind {
                OutcomeKind::Confirmed => {
                    store_json(&st.db, def.applied_key, &record.rendered).await?;
                    def.audit_confirmed
                }
                OutcomeKind::RolledBackManual => def.audit_rb_manual,
                OutcomeKind::RolledBackTimeout => def.audit_rb_timeout,
                OutcomeKind::RolledBackInterrupted => def.audit_rb_interrupted,
            }
        }
        // agent 还在执行，结果没出来：先别动
        None if s.busy => return Ok(()),
        // agent 空闲、也没有这个请求的记录：应用失败了（已回滚）或根本没执行到
        None => def.audit_not_completed,
    };
    db::clear_module_state(&st.db, def.pending_key).await?;
    let detail = match record.change_id {
        Some(id) => format!("request_id={} change_id={id}", record.request_id),
        None => format!("request_id={}", record.request_id),
    };
    audit(&st.db, None, action, "agent", Some(detail)).await;
    Ok(())
}

/// 查 agent 状态，并把所有模块的账都对一遍。
pub async fn agent_status(st: &AppState) -> Result<AgentStatus, ApiError> {
    match agent_client::send(&st.cfg.agent_socket, &AgentRequest::Status).await? {
        AgentResponse::Status { pending, last, busy } => {
            let s = AgentStatus { pending, last, busy };
            for def in ALL {
                reconcile(st, def, s).await?;
            }
            Ok(s)
        }
        other => Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    }
}

/// 本模块最近一次变更的结局：agent 记的最后结局如果正好是本模块的就用它，否则用对账时存下的。
pub async fn last_for(st: &AppState, def: &ModuleDef, s: &AgentStatus) -> Result<Option<LastOutcome>, ApiError> {
    if let Some(l) = s.last.filter(|l| l.module == def.module) {
        return Ok(Some(l));
    }
    load_json(&st.db, def.last_key).await
}

/// 发起应用前的检查：任何模块有待确认变更、或 agent 正忙，都不能再应用。
pub fn ensure_can_apply(s: &AgentStatus) -> Result<(), ApiError> {
    if let Some(p) = s.pending {
        return Err(ApiError::Conflict(format!("{} 已有一个待确认的变更，请先确认或回滚", label_of(p.module))));
    }
    if s.busy {
        return Err(ApiError::Conflict("agent 正在执行另一个操作，请稍候".into()));
    }
    Ok(())
}

/// 确认 / 立即回滚。只能处理本模块的待确认变更：在 WAN 页面点确认，不能把 LAN 的变更确认掉。
pub async fn decide(
    st: &AppState,
    def: &ModuleDef,
    username: &str,
    addr: &SocketAddr,
    change_id: i64,
    confirm: bool,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(p) = agent_status(st).await?.pending.filter(|p| p.module != def.module) {
        return Err(ApiError::Conflict(format!(
            "待确认的是 {} 的变更，请到 {} 页面操作",
            label_of(p.module),
            label_of(p.module)
        )));
    }
    let (req, expected, action) = if confirm {
        (AgentRequest::Confirm { change_id, module: Some(def.module) }, AgentResponse::Confirmed, def.audit_confirm_clicked)
    } else {
        (AgentRequest::RollbackNow { change_id, module: Some(def.module) }, AgentResponse::RolledBack, def.audit_rollback_clicked)
    };
    match agent_client::send(&st.cfg.agent_socket, &req).await? {
        r if r == expected => {
            if matches!(def.module, ChangeModule::Firewall | ChangeModule::Ipv6) {
                crate::rule_stats::changed(st);
            }
            agent_status(st).await?;
            audit(&st.db, Some(username), action, &addr.ip().to_string(), None).await;
            Ok(Json(serde_json::json!({ "ok": true })))
        }
        AgentResponse::Error { message } => {
            agent_status(st).await?;
            Err(ApiError::Conflict(message))
        }
        other => Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    }
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}
