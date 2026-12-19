//! “待确认变更”状态机。
//!
//! Apply：预检 → 备份 → **先把回滚日志落盘** → 写文件 → 生效 → 健康检查，
//! 任何一步失败都立即回滚并报告；全部通过才进入“待确认”，
//! 30 秒内没有 Confirm 就由 agent 自己回滚——不依赖 panel 还活着。
//!
//! 断电 / 进程被杀时的保证（都有测试覆盖）：
//! - 应用进行到一半（文件已写、还在等健康检查）：回滚日志已在写文件之前落盘，
//!   重启后看到“应用中”的日志，立即回滚。
//! - 待确认期间：重启后继续计时；已到期的立即回滚；
//!   截止时间看起来很远（时钟不准）也最多再等一个完整窗口。
//! - 确认 / 回滚时先写“结局”，再删待确认文件；两者之间断电，重启后以结局为准，
//!   不会把已经确认的配置回滚掉。
//!
//! 所有状态文件 0600（里面有回滚要用的旧配置，可能含 PPPoE 密码），
//! 写入方式是临时文件 + fsync + rename + 目录 fsync。

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ferrite_proto::{
    AgentResponse, ApplyStage, ChangeModule, Check, DhcpLease, DnsUpstreamStatus, LastOutcome, OutcomeKind, PendingInfo,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::{
    config::AgentConfig,
    dns_ops::{self, DnsSnapshot},
    dns_upstream, executor,
    journal_ops::{self, JournaldSnapshot},
    fw_ops::{self, FwSnapshot},
    ipv6_ops::{self, Ipv6Snapshot},
    ipv6_watch, tailscale_ops, policy_ops, guest_ops, routing_ops,
    nas_ops, docker_ops,
    lan_ops::{self, LanSnapshot},
    validate::{Plan, redact},
    wan_ops::{self, FileBackup, Snapshot},
};

pub(crate) fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    /// 已开始改系统，还没通过健康检查。重启后看到这个状态 = 中途断电/被杀，必须回滚。
    Applying,
    /// 已生效、健康检查通过，等待用户确认
    #[default]
    AwaitingConfirm,
}

/// 各模块回滚所需的备份。按字段区分（untagged）：旧版本落盘的 WAN 备份照样能读回来。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum ModuleSnapshot {
    // 顺序有讲究：字段最“独特”的放前面（IPv6 备份必有 radvd_was_running 和 fw，日志上限备份必有 journald_files，
    // DNS 备份必有 dnsmasq_was_running，防火墙备份必有 ip_forward_was）
    Docker(Box<docker_ops::Snapshot>),
    Nas(Box<nas_ops::Snapshot>),
    Routing(routing_ops::Snapshot),
    Guest(guest_ops::Snapshot),
    Policy(policy_ops::Snapshot),
    Tailscale(tailscale_ops::Snapshot),
    Ipv6(Ipv6Snapshot),
    Journald(JournaldSnapshot),
    Dns(DnsSnapshot),
    Firewall(FwSnapshot),
    Lan(LanSnapshot),
    Wan(Snapshot),
}

impl ModuleSnapshot {
    fn secrets(&self) -> &[String] {
        match self {
            ModuleSnapshot::Wan(s) => &s.secrets,
            ModuleSnapshot::Lan(_)
            | ModuleSnapshot::Firewall(_)
            | ModuleSnapshot::Dns(_)
            | ModuleSnapshot::Docker(_)
            | ModuleSnapshot::Nas(_)
            | ModuleSnapshot::Routing(_)
            | ModuleSnapshot::Guest(_)
            | ModuleSnapshot::Policy(_)
            | ModuleSnapshot::Tailscale(_)
            | ModuleSnapshot::Ipv6(_)
            | ModuleSnapshot::Journald(_) => &[],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pending {
    change_id: i64,
    #[serde(default)]
    request_id: u64,
    #[serde(default)]
    phase: Phase,
    #[serde(default)]
    module: ChangeModule,
    applied_at_ms: i64,
    deadline_ms: i64,
    snapshot: ModuleSnapshot,
    /// 用户确认后要换上的文件（目前只有 LAN 改地址时的 br-lan 配置），`previous` 字段放的是新内容
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    on_confirm: Vec<FileBackup>,
}

impl Pending {
    fn info(&self) -> PendingInfo {
        PendingInfo {
            change_id: self.change_id,
            request_id: self.request_id,
            applied_at_ms: self.applied_at_ms,
            deadline_ms: self.deadline_ms,
            module: self.module,
        }
    }
}

#[derive(Default)]
struct Inner {
    pending: Option<Pending>,
    last: Option<LastOutcome>,
}

pub struct SharedState {
    cfg: AgentConfig,
    pub(crate) maintenance: crate::maintenance::Maintenance,
    storage: crate::storage::Runtime,
    docker_read: Mutex<()>,
    inner: Mutex<Inner>,
    /// 所有会改动系统的操作（apply / confirm / rollback / 计时器回滚）串行执行
    op_lock: Mutex<()>,
    /// 计时器代数：确认或回滚时递增，让还在睡的旧计时器醒来后什么都不做
    generation: AtomicU64,
    /// 上游 DNS 同步的最新结果（运行时状态，见 [`dns_upstream`]）
    dns_status: std::sync::Mutex<DnsUpstreamStatus>,
}

impl SharedState {
    pub async fn load(cfg: AgentConfig) -> Arc<Self> {
        let pending: Option<Pending> = read_json(&cfg.pending_file()).await;
        let last: Option<LastOutcome> = read_json(&cfg.outcome_file()).await;
        let state = Arc::new(Self {
            maintenance: crate::maintenance::Maintenance::load(&cfg).await,
            storage: Default::default(),
            docker_read: Mutex::new(()),
            cfg,
            inner: Mutex::new(Inner { pending: None, last }),
            op_lock: Mutex::new(()),
            generation: AtomicU64::new(0),
            dns_status: std::sync::Mutex::new(DnsUpstreamStatus::default()),
        });
        let Some(mut p) = pending else { return state };
        let _guard = state.op_lock.lock().await;

        if last.is_some_and(|l| l.change_id == p.change_id) {
            // 结局已经落盘，只是删待确认文件之前断电了：以结局为准
            tracing::warn!("启动时发现已有结局的残留待确认文件，清理掉");
            remove_state_file(&state.cfg.pending_file()).await;
            return state.clone();
        }
        if p.phase == Phase::Applying {
            tracing::warn!("启动时发现一个应用到一半的变更（断电或进程被杀），立即回滚");
            state.finish_with_rollback(p, OutcomeKind::RolledBackInterrupted).await;
            return state.clone();
        }

        let now = now_ms();
        let remaining = p.deadline_ms - now;
        if remaining <= 0 {
            tracing::warn!("启动时发现一个已超时未确认的变更，立即回滚");
            state.finish_with_rollback(p, OutcomeKind::RolledBackTimeout).await;
            return state.clone();
        }
        // 时钟可能不准（断电后没有 RTC、NTP 未同步）：重启后最多再等一个完整窗口
        let window = state.cfg.rollback_after.as_millis() as i64;
        let wait = remaining.min(window);
        if wait < remaining {
            tracing::warn!("待确认变更的截止时间远超回滚窗口（系统时钟可能不准），按 {window} ms 重新计时");
            p.deadline_ms = now + wait;
            if let Err(e) = write_json(&state.cfg.pending_file(), Some(&p)).await {
                tracing::warn!("更新待确认状态失败: {e}");
            }
        }
        tracing::info!("启动时发现一个待确认的变更，继续计时 {wait} ms");
        state.inner.lock().await.pending = Some(p);
        let generation = state.generation.load(Ordering::SeqCst);
        spawn_timer(state.clone(), generation, Duration::from_millis(wait as u64));
        state.clone()
    }

    /// 只读：受控文件的现状（密码已打码）。
    pub async fn read_current(&self, candidate: Option<&str>) -> (Option<String>, Option<String>, Option<bool>) {
        wan_ops::read_current(&self.cfg, candidate).await
    }

    /// 只读：LAN 受控文件的现状。
    pub async fn read_current_lan(&self) -> [Option<String>; 4] {
        lan_ops::read_current(&self.cfg).await
    }

    /// 只读：防火墙规则文件 + 内核里实际生效的表。
    pub async fn read_current_firewall(&self) -> (Option<String>, Option<String>) {
        fw_ops::read_current(&self.cfg).await
    }

    pub(crate) async fn read_dns_listeners(&self) -> AgentResponse {
        dns_ops::listeners(&self.cfg).await
    }

    /// 只读：DNS 配置文件、备用上游文件 + 上游同步状态（先同步一次，保证是最新的）。
    pub async fn read_current_dns(&self) -> (Option<String>, Option<String>, DnsUpstreamStatus) {
        let status = self.dns_sync_tick().await;
        let (conf, fallback) = dns_ops::read_current(&self.cfg).await;
        (conf, fallback, status)
    }

    /// 同步一次上游 DNS，更新状态（来源或列表变了才更新时间）。
    pub async fn dns_sync_tick(&self) -> DnsUpstreamStatus {
        let (source, servers) = dns_upstream::sync_once(&self.cfg).await;
        let servers: Vec<String> = servers.iter().map(ToString::to_string).collect();
        let mut st = self.dns_status.lock().unwrap_or_else(|e| e.into_inner());
        if st.source != source || st.servers != servers || st.changed_at_ms == 0 {
            *st = DnsUpstreamStatus { source, servers, changed_at_ms: now_ms() };
        }
        st.clone()
    }

    /// 只读：IPv6 的各受控文件和当前实际状态。
    pub async fn read_current_ipv6(&self) -> ([Option<String>; 3], ferrite_proto::ipv6::Ipv6Status) {
        ipv6_ops::read_current(&self.cfg).await
    }

    /// 后台跟随 IPv6 前缀（运营商换前缀时更新 radvd，旧前缀立刻弃用）。间隔同上游 DNS 同步，没启用 IPv6 时什么也不做。
    pub fn spawn_ipv6_watch(self: &Arc<Self>) {
        let state = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(state.cfg.dns_sync_interval.max(Duration::from_secs(1)) + Duration::from_secs(2)).await;
                // 有待确认变更时不动：回滚随时可能把文件换回去
                if state.inner.lock().await.pending.is_none() {
                    ipv6_watch::sync_once(&state.cfg).await;
                }
            }
        });
    }

    /// 后台定时同步上游 DNS（间隔见 `dns_sync_interval`）。
    pub fn spawn_dns_sync(self: &Arc<Self>) {
        let state = self.clone();
        tokio::spawn(async move {
            loop {
                state.dns_sync_tick().await;
                tokio::time::sleep(state.cfg.dns_sync_interval).await;
            }
        });
    }

    /// 只读：查系统日志（已脱敏）。
    pub async fn read_journal(
        &self,
        q: &ferrite_proto::logs::JournalQuery,
    ) -> Result<journal_ops::JournalPage, String> {
        journal_ops::read_journal(&self.cfg, q).await
    }

    /// 只读：journald 附加配置、日志占用、是否持久保存。
    pub async fn read_current_journald(&self) -> (Option<String>, Option<u64>, bool) {
        journal_ops::read_current(&self.cfg).await
    }

    /// 只读：LAN DHCP 租约。
    pub async fn read_leases(&self) -> Vec<DhcpLease> {
        lan_ops::read_leases(&self.cfg).await
    }

    pub(crate) async fn policy_request(&self, sync: Option<(ferrite_proto::policy::Config, Vec<String>)>) -> AgentResponse {
        let result = if let Some((config, exceeded)) = sync {
            let Ok(_guard) = self.op_lock.try_lock() else {
                return AgentResponse::Error { message: "执行服务忙".into() };
            };
            if self.inner.lock().await.pending.is_some() {
                return AgentResponse::Error { message: "等待变更确认".into() };
            }
            policy_ops::sync(&self.cfg, config, exceeded).await
        } else {
            policy_ops::status(&self.cfg).await
        };
        match result {
            Ok(state) => AgentResponse::Policy { state: Box::new(state) },
            Err(message) => AgentResponse::Error { message },
        }
    }

    pub(crate) async fn docker_request(&self, q: ferrite_proto::AgentRequest) -> AgentResponse {
        let busy = || AgentResponse::Error { message: "正在处理应用或系统变更，请稍后重试".into() };
        let Ok(_read) = self.docker_read.try_lock() else { return busy() };
        let _guard = if matches!(q, ferrite_proto::AgentRequest::DockerAction { .. }) {
            let Ok(lock) = self.op_lock.try_lock() else { return busy() };
            if self.inner.lock().await.pending.is_some() { return busy() }
            Some(lock)
        } else { None };
        docker_ops::request(&self.cfg, q).await.unwrap_or_else(|message| AgentResponse::Error { message })
    }

    pub(crate) async fn nas_status(&self) -> AgentResponse {
        if self.op_lock.try_lock().is_err() {
            return AgentResponse::Error { message: "正在处理系统变更，请稍后刷新".into() };
        }
        match nas_ops::status(&self.cfg).await {
            Ok(state) => AgentResponse::Nas { state: Box::new(state) },
            Err(message) => AgentResponse::Error { message },
        }
    }

    pub(crate) fn start_storage(self: &Arc<Self>) {
        let st = self.clone();
        tokio::spawn(async move {
            let mut restore = nas_ops::present(&st.cfg);
            let mut retries = 0;
            let mut idle = nas_ops::Idle::default();
            let mut epoch = st.generation.load(Ordering::SeqCst);
            loop {
                let wait = if restore { 3 } else { 30 };
                tokio::time::sleep(Duration::from_secs(wait)).await;
                if !nas_ops::present(&st.cfg) {
                    idle = nas_ops::Idle::default();
                    restore = false;
                    continue;
                }
                let Ok(_guard) = st.op_lock.try_lock() else {
                    idle = nas_ops::Idle::default();
                    continue;
                };
                let current = st.generation.load(Ordering::SeqCst);
                if current != epoch {
                    idle = nas_ops::Idle::default();
                    epoch = current;
                    restore = false;
                }
                if st.inner.lock().await.pending.is_some() {
                    idle = nas_ops::Idle::default();
                    continue;
                }
                if restore {
                    retries += 1;
                    match nas_ops::resume(&st.cfg).await {
                        Ok(true) => restore = false,
                        Ok(false) if retries < 20 => continue,
                        _ => {
                            tracing::warn!("未能恢复受管数据卷，请核对设备、主网与共享状态");
                            restore = false;
                        }
                    }
                }
                if idle.tick(&st.cfg).await.is_err() {
                    idle = nas_ops::Idle::default();
                }
            }
        });
    }

    pub(crate) async fn storage_request(&self, target: Option<ferrite_proto::storage::Target>) -> AgentResponse {
        self.storage.request(&self.cfg, target).await
    }

    pub(crate) async fn read_traffic(&self) -> AgentResponse {
        self.sample(async {
            crate::traffic::read(&self.cfg).await.map(|snapshot| AgentResponse::Traffic { snapshot: Box::new(snapshot) })
        }).await
    }

    pub(crate) async fn read_rule_stats(&self) -> AgentResponse {
        self.sample(async {
            crate::rule_stats::read(&self.cfg).await.map(|snapshot| AgentResponse::RuleStats { snapshot })
        }).await
    }

    async fn sample(&self, read: impl Future<Output = Result<AgentResponse, &'static str>>) -> AgentResponse {
        // 采样期间不占用变更锁，避免后台只读操作导致用户应用失败或跳过定时任务。
        let generation = self.generation.load(Ordering::SeqCst);
        let idle = || self.op_lock.try_lock().is_ok() && self.generation.load(Ordering::SeqCst) == generation;
        if !idle() || self.inner.lock().await.pending.is_some() {
            return AgentResponse::Error { message: "等待变更结束".into() };
        }
        let result = read.await;
        if !idle() || self.inner.lock().await.pending.is_some() {
            return AgentResponse::Error { message: "采样期间配置发生变化".into() };
        }
        result.unwrap_or_else(|message| AgentResponse::Error { message: message.into() })
    }

    pub(crate) fn start_maintenance(self: &Arc<Self>) {
        let state = self.clone();
        tokio::spawn(async move {
            loop {
                let delay = state.maintenance.delay().await;
                tokio::select! {
                    _ = state.maintenance.wake.notified() => continue,
                    _ = tokio::time::sleep(delay) => {}
                }
                let guard = state.op_lock.try_lock();
                let blocked = guard.is_err() || state.inner.lock().await.pending.is_some();
                state.maintenance.tick(&state.cfg, now_ms() / 1000, blocked).await;
                drop(guard);
            }
        });
    }

    pub(crate) async fn maintenance_request(&self, req: ferrite_proto::AgentRequest) -> AgentResponse {
        use ferrite_proto::AgentRequest;
        let result = match req {
            AgentRequest::ReadReboot => self.maintenance.status(&self.cfg).await,
            AgentRequest::SetReboot { revision, next: None } =>
                self.maintenance.set(&self.cfg, revision, None, now_ms() / 1000).await,
            _ => {
                let Ok(_guard) = self.op_lock.try_lock() else {
                    return AgentResponse::Error { message: "系统正在执行其他操作".into() };
                };
                if self.inner.lock().await.pending.is_some() {
                    return AgentResponse::Error { message: "请先处理待确认的网络变更".into() };
                }
                match req {
                    AgentRequest::WakeLan { mac } => self.maintenance.send_wake(&self.cfg, &mac).await,
                    AgentRequest::SetReboot { revision, next } =>
                        self.maintenance.set(&self.cfg, revision, next, now_ms() / 1000).await,
                    _ => Err("未知运维操作"),
                }
            }
        };
        result.unwrap_or_else(|message| AgentResponse::Error { message: message.into() })
    }

    pub async fn tailscale_account(&self, action: ferrite_proto::tailscale::Account) -> AgentResponse {
        let _guard = self.op_lock.lock().await;
        if self.inner.lock().await.pending.is_some() {
            return AgentResponse::Error { message: "有变更等待确认，不能切换登录状态".into() };
        }
        match tailscale_ops::account(&self.cfg, action).await {
            Ok(login_url) => AgentResponse::TailscaleAccountResult { login_url },
            Err(message) => AgentResponse::Error { message },
        }
    }

    pub async fn tailscale_status(&self, detail: bool) -> ferrite_proto::tailscale::Status {
        crate::tailscale_ops::read(&self.cfg, detail).await
    }

    pub(crate) async fn read_guest(&self) -> AgentResponse {
        // 状态查询会读取多个服务，不能占用回滚和定时任务需要的锁。
        let generation = self.generation.load(Ordering::SeqCst);
        let pending = self.inner.lock().await.pending.as_ref().map(|p| p.change_id);
        let busy = || AgentResponse::Error { message: "访客网络正在变更，请刷新".into() };
        if self.op_lock.try_lock().is_err() {
            return busy();
        }
        let result = guest_ops::status(&self.cfg).await;
        if self.inner.lock().await.pending.as_ref().map(|p| p.change_id) != pending
            || self.generation.load(Ordering::SeqCst) != generation
            || self.op_lock.try_lock().is_err()
        {
            return busy();
        }
        match result {
            Ok(state) => AgentResponse::Guest { state: Box::new(state) },
            Err(message) => AgentResponse::Error { message },
        }
    }

    pub(crate) async fn read_routing(&self) -> AgentResponse {
        let generation = self.generation.load(Ordering::SeqCst);
        let pending = self.inner.lock().await.pending.as_ref().map(|p| p.change_id);
        let busy = || AgentResponse::Error { message: "路由正在变更，请刷新".into() };
        if self.op_lock.try_lock().is_err() {
            return busy();
        }
        let result = routing_ops::status(&self.cfg).await;
        if self.inner.lock().await.pending.as_ref().map(|p| p.change_id) != pending
            || self.generation.load(Ordering::SeqCst) != generation
            || self.op_lock.try_lock().is_err()
        {
            return busy();
        }
        match result {
            Ok(state) => AgentResponse::Routing { state: Box::new(state) },
            Err(message) => AgentResponse::Error { message },
        }
    }

    pub async fn preflight(&self, plan: &Plan) -> Vec<Check> {
        if matches!(plan, Plan::Wan(_) | Plan::Lan(_) | Plan::Firewall(_) | Plan::Ipv6(_))
            && let Some(check) = routing_ops::dependency(&self.cfg).await
        {
            return vec![check];
        }
        if matches!(plan, Plan::Wan(_) | Plan::Lan(_) | Plan::Firewall(_) | Plan::Ipv6(_))
            && let Some(check) = guest_ops::dependency(&self.cfg).await
        {
            return vec![check];
        }
        if matches!(plan, Plan::Lan(_)) && docker_ops::protects_lan(&self.cfg).await {
            return vec![crate::wan_ops::fail("应用端口", "主网变更前请先解除受管应用端口绑定")];
        }
        if matches!(plan, Plan::Lan(_)) && nas_ops::protects_lan(&self.cfg).await {
            return vec![crate::wan_ops::fail("共享依赖", "主网变更前请先停用受管 SMB 和 Time Machine 共享")];
        }
        match plan {
            Plan::Docker(p) => docker_ops::preflight(&self.cfg, p).await,
            Plan::Nas(p) => nas_ops::preflight(&self.cfg, p).await,
            Plan::Wan(p) => wan_ops::preflight(&self.cfg, p).await,
            Plan::Lan(p) => lan_ops::preflight(&self.cfg, p).await,
            Plan::Firewall(p) => fw_ops::preflight(&self.cfg, p).await,
            Plan::Dns(p) => dns_ops::preflight(&self.cfg, p).await,
            Plan::Journald(p) => journal_ops::preflight(&self.cfg, p).await,
            Plan::Routing(p) => routing_ops::preflight(&self.cfg, p).await,
            Plan::Guest(p) => guest_ops::preflight(&self.cfg, p).await,
            Plan::Policy(p) => policy_ops::preflight(&self.cfg, p).await,
            Plan::Tailscale(p) => tailscale_ops::preflight(&self.cfg, p).await,
            Plan::Ipv6(p) => ipv6_ops::preflight(&self.cfg, p).await,
        }
    }

    async fn capture(&self, plan: &Plan) -> std::io::Result<ModuleSnapshot> {
        Ok(match plan {
            Plan::Wan(p) => ModuleSnapshot::Wan(wan_ops::capture(&self.cfg, p).await?),
            Plan::Lan(p) => ModuleSnapshot::Lan(lan_ops::capture(&self.cfg, p).await?),
            Plan::Firewall(p) => ModuleSnapshot::Firewall(fw_ops::capture(&self.cfg, p).await?),
            Plan::Dns(p) => ModuleSnapshot::Dns(dns_ops::capture(&self.cfg, p).await?),
            Plan::Journald(p) => ModuleSnapshot::Journald(journal_ops::capture(&self.cfg, p).await?),
            Plan::Docker(p) => ModuleSnapshot::Docker(Box::new(docker_ops::capture(&self.cfg, p).await?)),
            Plan::Nas(p) => ModuleSnapshot::Nas(Box::new(nas_ops::capture(&self.cfg, p).await?)),
            Plan::Routing(p) => ModuleSnapshot::Routing(routing_ops::capture(&self.cfg, p).await?),
            Plan::Guest(p) => ModuleSnapshot::Guest(guest_ops::capture(p)),
            Plan::Policy(p) => ModuleSnapshot::Policy(policy_ops::capture(&self.cfg, p).await?),
            Plan::Tailscale(p) => ModuleSnapshot::Tailscale(tailscale_ops::capture(&self.cfg, p).await?),
            Plan::Ipv6(p) => ModuleSnapshot::Ipv6(ipv6_ops::capture(&self.cfg, p).await?),
        })
    }

    fn targets(&self, plan: &Plan) -> Vec<(std::path::PathBuf, u32, Option<String>)> {
        match plan {
            Plan::Wan(p) => wan_ops::targets(&self.cfg, p),
            Plan::Lan(p) => lan_ops::targets(&self.cfg, p),
            Plan::Firewall(p) => fw_ops::targets(&self.cfg, p),
            Plan::Dns(p) => dns_ops::targets(&self.cfg, p),
            Plan::Journald(p) => journal_ops::targets(&self.cfg, p),
            Plan::Docker(_) | Plan::Nas(_) | Plan::Routing(_) | Plan::Guest(_) | Plan::Policy(_) | Plan::Tailscale(_) => Vec::new(),
            Plan::Ipv6(p) => ipv6_ops::targets(&self.cfg, p),
        }
    }

    pub async fn apply(self: &Arc<Self>, plan: Plan, request_id: u64) -> AgentResponse {
        let _guard = self.op_lock.lock().await;
        if let Some(p) = &self.inner.lock().await.pending {
            let which = match p.module {
                ChangeModule::Wan => "WAN",
                ChangeModule::Lan => "LAN",
                ChangeModule::Firewall => "防火墙",
                ChangeModule::Dns => "DNS",
                ChangeModule::Journald => "日志上限",
                ChangeModule::Ipv6 => "IPv6",
                ChangeModule::Docker => "应用与容器",
                ChangeModule::Nas => "数据卷与共享",
                ChangeModule::Routing => "静态与策略路由",
                ChangeModule::Guest => "访客网络",
                ChangeModule::Policy => "设备策略",
                ChangeModule::Tailscale => "Tailscale",
            };
            return AgentResponse::Error {
                message: format!("{which} 已有一个待确认的变更，请先确认或回滚")
            };
        }

        // 1. 预检：不管 panel 做没做过，agent 自己再做一次
        let mut checks = self.preflight(&plan).await;
        if checks.iter().any(Check::is_fail) {
            return failed(ApplyStage::Preflight, "预检未通过，没有做任何修改", checks, false);
        }

        // 2. 备份（文件内容 + 相关服务原来的启停状态）
        let snapshot = match self.capture(&plan).await {
            Ok(s) => s,
            Err(e) => {
                return failed(ApplyStage::Write, &format!("读取现有配置失败，没有做任何修改：{e}"), checks, false);
            }
        };
        // 确认后才换上的文件（LAN 改地址）：路径固定是 br-lan 的配置文件
        let on_confirm = match &plan {
            Plan::Lan(p) => p
                .final_bridge
                .iter()
                .map(|content| {
                    let (path, mode) = self.cfg.managed_path(ferrite_proto::ManagedFile::LanBridgeNetwork);
                    FileBackup { path, mode, previous: Some(content.clone()) }
                })
                .collect(),
            Plan::Wan(_) | Plan::Firewall(_) | Plan::Dns(_) | Plan::Journald(_) | Plan::Ipv6(_) | Plan::Tailscale(_) | Plan::Policy(_) | Plan::Guest(_) | Plan::Routing(_) | Plan::Docker(_) | Plan::Nas(_) => Vec::new(),
        };

        // 3. 先把回滚日志落盘，再动系统：中途断电，重启后能据此恢复
        let started = now_ms();
        let last_id = self.inner.lock().await.last.map_or(0, |l| l.change_id + 1);
        let mut pending = Pending {
            change_id: started.max(last_id),
            request_id,
            phase: Phase::Applying,
            module: plan.module(),
            applied_at_ms: started,
            deadline_ms: started,
            snapshot,
            on_confirm,
        };
        if let Err(e) = write_json(&self.cfg.pending_file(), Some(&pending)).await {
            let msg = format!("无法写入回滚日志（{e}），为安全起见没有做任何修改");
            return failed(ApplyStage::Write, &msg, checks, false);
        }

        // 4. 写文件
        match (&plan, &pending.snapshot) {
            (Plan::Wan(p), ModuleSnapshot::Wan(s)) => wan_ops::before_write(&self.cfg, p, s).await,
            (Plan::Lan(p), ModuleSnapshot::Lan(s)) => lan_ops::before_write(&self.cfg, p, s).await,
            (Plan::Firewall(_), ModuleSnapshot::Firewall(_))
            | (Plan::Dns(_), ModuleSnapshot::Dns(_))
            | (Plan::Docker(_), ModuleSnapshot::Docker(_))
            | (Plan::Nas(_), ModuleSnapshot::Nas(_))
            | (Plan::Routing(_), ModuleSnapshot::Routing(_))
            | (Plan::Guest(_), ModuleSnapshot::Guest(_))
            | (Plan::Policy(_), ModuleSnapshot::Policy(_))
            | (Plan::Tailscale(_), ModuleSnapshot::Tailscale(_))
            | (Plan::Ipv6(_), ModuleSnapshot::Ipv6(_))
            | (Plan::Journald(_), ModuleSnapshot::Journald(_)) => {}
            _ => unreachable!("备份和计划来自同一个模块"),
        }
        for (path, mode, content) in self.targets(&plan) {
            if let Err(e) = executor::write_or_remove(&path, content.as_deref(), mode).await {
                let msg = format!("写入 {} 失败：{e}", path.display());
                return self.fail_and_rollback(ApplyStage::Write, msg, checks, &pending.snapshot).await;
            }
        }

        // 5. 生效
        let activated = match (&plan, &pending.snapshot) {
            (Plan::Wan(p), _) => wan_ops::activate(&self.cfg, p).await,
            (Plan::Lan(p), ModuleSnapshot::Lan(s)) => lan_ops::activate(&self.cfg, p, s).await,
            (Plan::Firewall(p), _) => fw_ops::activate(&self.cfg, p).await,
            (Plan::Dns(p), _) => dns_ops::activate(&self.cfg, p).await,
            (Plan::Journald(_), _) => journal_ops::activate(&self.cfg).await,
            (Plan::Docker(p), _) => docker_ops::activate(&self.cfg, p).await,
            (Plan::Nas(p), _) => nas_ops::activate(&self.cfg, p).await,
            (Plan::Routing(_), ModuleSnapshot::Routing(s)) => routing_ops::activate(&self.cfg, s).await,
            (Plan::Guest(p), _) => guest_ops::activate(&self.cfg, p).await,
            (Plan::Policy(p), _) => policy_ops::activate(&self.cfg, p).await,
            (Plan::Tailscale(p), _) => tailscale_ops::activate(&self.cfg, p).await,
            (Plan::Ipv6(p), ModuleSnapshot::Ipv6(s)) => ipv6_ops::activate(&self.cfg, p, s).await,
            _ => unreachable!("备份和计划来自同一个模块"),
        };
        if let Err(e) = activated {
            return self.fail_and_rollback(ApplyStage::Activate, e, checks, &pending.snapshot).await;
        }

        // 6. 检查服务实际状态
        let health = match &plan {
            Plan::Wan(p) => wan_ops::health(&self.cfg, p, started / 1000).await,
            Plan::Lan(p) => lan_ops::health(&self.cfg, p, started / 1000).await,
            Plan::Firewall(p) => fw_ops::health(&self.cfg, p).await,
            Plan::Dns(p) => dns_ops::health(&self.cfg, p, started / 1000).await,
            Plan::Journald(_) => journal_ops::health(&self.cfg, started).await,
            Plan::Docker(p) => docker_ops::health(&self.cfg, p).await,
            Plan::Nas(p) => nas_ops::health(&self.cfg, p).await,
            Plan::Routing(p) => routing_ops::health(&self.cfg, p).await,
            Plan::Guest(p) => guest_ops::health(&self.cfg, p).await,
            Plan::Policy(p) => policy_ops::health(&self.cfg, p).await,
            Plan::Tailscale(p) => {
                let ModuleSnapshot::Tailscale(s) = &pending.snapshot else { unreachable!("备份和计划来自同一个模块") };
                tailscale_ops::health(&self.cfg, p, s).await
            }
            Plan::Ipv6(p) => ipv6_ops::health(&self.cfg, p).await,
        };
        let healthy = !health.iter().any(Check::is_fail);
        checks.extend(health);
        if !healthy {
            let msg = "应用后服务状态未通过健康检查".to_string();
            return self.fail_and_rollback(ApplyStage::Health, msg, checks, &pending.snapshot).await;
        }

        // 7. 进入待确认
        let applied_at_ms = now_ms();
        pending.phase = Phase::AwaitingConfirm;
        pending.applied_at_ms = applied_at_ms;
        pending.deadline_ms = applied_at_ms + self.cfg.rollback_after.as_millis() as i64;
        if let Err(e) = write_json(&self.cfg.pending_file(), Some(&pending)).await {
            // 磁盘上仍是“应用中”：万一此时重启会立即回滚，偏保守，是安全的方向
            tracing::warn!("更新待确认状态失败（重启后会直接回滚）: {e}");
        }
        let (change_id, deadline_ms) = (pending.change_id, pending.deadline_ms);
        self.inner.lock().await.pending = Some(pending);

        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        spawn_timer(self.clone(), generation, self.cfg.rollback_after);
        AgentResponse::Applied { change_id, deadline_ms, checks }
    }

    async fn fail_and_rollback(
        &self,
        stage: ApplyStage,
        message: String,
        checks: Vec<Check>,
        snapshot: &ModuleSnapshot,
    ) -> AgentResponse {
        tracing::warn!("应用失败（{stage:?}），开始回滚: {}", redact(&message, snapshot.secrets()));
        let (files_ok, problems) = self.rollback_files(snapshot).await;
        remove_state_file(&self.cfg.pending_file()).await;
        let mut message = redact(&message, snapshot.secrets());
        if !problems.is_empty() {
            message.push_str("\n回滚过程中的问题：\n");
            message.push_str(&problems.join("\n"));
        }
        failed(stage, &message, checks, files_ok)
    }

    /// 取出 change_id 匹配的待确认变更；不匹配时原样保留并返回错误说明。
    async fn take_pending(&self, change_id: i64, module: Option<ChangeModule>) -> Result<Pending, String> {
        let mut inner = self.inner.lock().await;
        match &inner.pending {
            None => Err("没有待确认的变更（可能已经超时回滚）".into()),
            Some(p) if p.change_id != change_id => {
                Err(format!("待确认的是另一次变更（{}），不是 {change_id}，请刷新页面", p.change_id))
            }
            Some(p) if module.is_some_and(|m| m != p.module) => {
                Err("待确认的变更属于其他模块，请到对应页面操作".into())
            }
            Some(_) => {
                self.generation.fetch_add(1, Ordering::SeqCst);
                Ok(inner.pending.take().expect("刚检查过"))
            }
        }
    }

    pub async fn confirm(&self, change_id: i64, module: Option<ChangeModule>) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        let p = self.take_pending(change_id, module).await?;
        // 先收尾、再记结局：两者之间断电，重启后看到的仍是“待确认”，会整体回滚——偏保守，是安全的方向
        if !p.on_confirm.is_empty() {
            let problems = lan_ops::finalize(&self.cfg, &p.on_confirm).await;
            if !problems.is_empty() {
                tracing::error!("确认后的收尾没有完全成功（旧地址可能还在）: {problems:?}");
            }
        }
        self.record_outcome(&p, OutcomeKind::Confirmed, true).await;
        Ok(())
    }

    pub async fn rollback_now(&self, change_id: i64, module: Option<ChangeModule>) -> Result<(), String> {
        let _guard = self.op_lock.lock().await;
        let p = self.take_pending(change_id, module).await?;
        self.finish_with_rollback(p, OutcomeKind::RolledBackManual).await;
        Ok(())
    }

    /// 回滚一个待确认变更并记录结局。调用方必须持有 op_lock。
    async fn rollback_files(&self, snapshot: &ModuleSnapshot) -> (bool, Vec<String>) {
        match snapshot {
            ModuleSnapshot::Wan(s) => wan_ops::rollback(&self.cfg, s).await,
            ModuleSnapshot::Lan(s) => lan_ops::rollback(&self.cfg, s).await,
            ModuleSnapshot::Firewall(s) => fw_ops::rollback(&self.cfg, s).await,
            ModuleSnapshot::Dns(s) => dns_ops::rollback(&self.cfg, s).await,
            ModuleSnapshot::Journald(s) => journal_ops::rollback(&self.cfg, s).await,
            ModuleSnapshot::Docker(s) => docker_ops::rollback(&self.cfg, s).await,
            ModuleSnapshot::Nas(s) => nas_ops::rollback(&self.cfg, s).await,
            ModuleSnapshot::Routing(s) => routing_ops::rollback(&self.cfg, s).await,
            ModuleSnapshot::Guest(s) => guest_ops::rollback(&self.cfg, s).await,
            ModuleSnapshot::Policy(s) => policy_ops::rollback(&self.cfg, s).await,
            ModuleSnapshot::Tailscale(s) => tailscale_ops::rollback(&self.cfg, s).await,
            ModuleSnapshot::Ipv6(s) => ipv6_ops::rollback(&self.cfg, s).await,
        }
    }

    async fn finish_with_rollback(&self, p: Pending, kind: OutcomeKind) {
        let (files_ok, problems) = self.rollback_files(&p.snapshot).await;
        let clean = files_ok && problems.is_empty();
        if !clean {
            tracing::error!("回滚没有完全成功（文件恢复={files_ok}）: {problems:?}");
        }
        self.record_outcome(&p, kind, clean).await;
    }

    /// 先写结局、再删待确认文件（顺序不能反，见模块说明）。
    async fn record_outcome(&self, p: &Pending, kind: OutcomeKind, clean: bool) {
        let last = LastOutcome {
            change_id: p.change_id,
            request_id: p.request_id,
            at_ms: now_ms(),
            kind,
            clean,
            module: p.module,
        };
        self.inner.lock().await.last = Some(last);
        if let Err(e) = write_json(&self.cfg.outcome_file(), Some(&last)).await {
            tracing::error!("写入变更结局失败: {e}");
        }
        remove_state_file(&self.cfg.pending_file()).await;
    }

    /// (待确认, 最近结局, 是否正在执行会改动系统的操作)
    pub async fn status(&self) -> (Option<PendingInfo>, Option<LastOutcome>, bool) {
        let busy = self.op_lock.try_lock().is_err();
        let inner = self.inner.lock().await;
        (inner.pending.as_ref().map(Pending::info), inner.last, busy)
    }
}

fn failed(stage: ApplyStage, message: &str, checks: Vec<Check>, rolled_back: bool) -> AgentResponse {
    AgentResponse::ApplyFailed { stage, message: message.to_string(), checks, rolled_back }
}

fn spawn_timer(state: Arc<SharedState>, generation: u64, after: Duration) {
    tokio::spawn(async move {
        tokio::time::sleep(after).await;
        let _guard = state.op_lock.lock().await;
        if state.generation.load(Ordering::SeqCst) != generation {
            return; // 期间已被确认或手动回滚
        }
        let Some(p) = state.inner.lock().await.pending.take() else {
            return;
        };
        tracing::warn!("变更在 {} 秒内未被确认，自动回滚", state.cfg.rollback_after.as_secs());
        state.finish_with_rollback(p, OutcomeKind::RolledBackTimeout).await;
    });
}

async fn read_json<T: for<'de> Deserialize<'de>>(path: &std::path::Path) -> Option<T> {
    let s = tokio::fs::read_to_string(path).await.ok()?;
    match serde_json::from_str(&s) {
        Ok(v) => Some(v),
        Err(e) => {
            // 注意：serde 的报错只含位置和类型，不含文件内容，不会把里面的旧密码打进日志
            tracing::error!("{} 解析失败，忽略: {e}", path.display());
            None
        }
    }
}

/// 状态文件里有旧配置（回滚要用，可能含密码），所以只允许 root 读写。
async fn write_json<T: Serialize>(path: &std::path::Path, value: Option<&T>) -> std::io::Result<()> {
    match value {
        None => executor::write_or_remove(path, None, 0o600).await,
        Some(v) => {
            let json = serde_json::to_string(v).map_err(std::io::Error::other)?;
            executor::write_or_remove(path, Some(&json), 0o600).await
        }
    }
}

async fn remove_state_file(path: &std::path::Path) {
    if let Err(e) = write_json::<()>(path, None).await {
        tracing::error!("删除 {} 失败: {e}", path.display());
    }
}
