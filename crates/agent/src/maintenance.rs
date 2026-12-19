//! 本地运维。重启时间表独立于面板数据，恢复配置不会重建或改变定时任务。
//! 唤醒只发往固定 LAN 网桥。临时根目录绝不执行主机操作。
use crate::{AgentConfig, config::DNSMASQ_CONF, executor, lan_ops, state::now_ms, validate};
use ferrite_proto::{
    AgentResponse,
    maintenance::{LastRun, Outcome, RebootState, Schedule},
};
use std::{
    path::Path,
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, Notify};

type Result<T> = std::result::Result<T, &'static str>;

pub(crate) struct Maintenance {
    state: Mutex<Result<RebootState>>,
    last_wake: Mutex<Option<Instant>>,
    pub wake: Notify,
    started: Instant,
}

fn packet(mac: &str) -> Result<[u8; 102]> {
    if mac.len() != 17 || !validate::valid_mac(mac) {
        return Err("MAC 地址格式不正确");
    }
    let mut bytes = [0u8; 6];
    for (slot, part) in bytes.iter_mut().zip(mac.split(':')) {
        *slot = u8::from_str_radix(part, 16).map_err(|_| "MAC 地址格式不正确")?;
    }
    if bytes == [0; 6] || bytes[0] & 1 != 0 {
        return Err("只能唤醒单播设备");
    }
    let mut payload = [255; 102];
    for part in payload[6..].as_chunks_mut::<6>().0 {
        part.copy_from_slice(&bytes)
    }
    Ok(payload)
}

#[cfg(target_os = "linux")]
fn broadcast(payload: &[u8; 102]) -> std::io::Result<()> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::{Ipv4Addr, SocketAddrV4};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.bind_device(Some(ferrite_proto::LAN_BRIDGE.as_bytes()))?;
    socket.set_broadcast(true)?;
    socket.set_nonblocking(true)?;
    let dest = SocketAddrV4::new(Ipv4Addr::BROADCAST, 9);
    let n = socket.send_to(payload, &dest.into())?;
    if n != payload.len() {
        return Err(std::io::Error::other("唤醒包长度异常"));
    }
    Ok(())
}

async fn known(cfg: &AgentConfig, mac: &str) -> bool {
    let now = now_ms() / 1000;
    if lan_ops::read_leases(cfg).await.iter().any(|l| l.mac == mac && (l.expires_unix == 0 || l.expires_unix > now)) {
        return true;
    }
    let Ok(Some(text)) = executor::read_if_exists(&cfg.join(DNSMASQ_CONF)).await else { return false };
    text.lines().filter_map(|line| line.strip_prefix("dhcp-host=")).any(|line| {
        line.split_once(',').is_some_and(|(address, extra)| {
            address.eq_ignore_ascii_case(mac)
                && extra.split(',').next().is_some_and(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
        })
    })
}

async fn pending(cfg: &AgentConfig) -> bool {
    for file in [cfg.pending_file(), cfg.state_dir.join("panel/config/tls.pending.json")] {
        if tokio::fs::try_exists(file).await.unwrap_or(true) {
            return true;
        }
    }
    false
}

async fn synchronized(cfg: &AgentConfig) -> bool {
    if cfg.fake.is_some() {
        return !cfg.fake_flag("fake-time-unsynced");
    }
    if !cfg!(target_os = "linux") || cfg.root != Path::new("/") {
        return false;
    }
    let r =
        executor::run("/usr/bin/timedatectl", &["show", "-p", "NTPSynchronized", "--value"], Duration::from_secs(3))
            .await;
    r.ok && r.stdout.trim() == "yes"
}

async fn request_reboot(cfg: &AgentConfig) -> Outcome {
    if cfg.fake.is_some() {
        executor::fake_log(&cfg.root, "maintenance: simulated scheduled reboot").await;
        return Outcome::Simulated;
    }
    if !cfg!(target_os = "linux") || cfg.root != Path::new("/") {
        return Outcome::Blocked;
    }
    // 升级、安装、回滚和卸载都占用同一把系统锁。禁止强制重启及任意命令参数。
    let r = executor::run(
        "/usr/bin/flock",
        &["-n", "/run/ferrite-ctl.lock", "/usr/bin/systemctl", "--no-block", "reboot"],
        Duration::from_secs(8),
    )
    .await;
    if r.ok { Outcome::Requested } else { Outcome::Failed }
}

async fn persist(cfg: &AgentConfig, state: &RebootState) -> Result<()> {
    let text = serde_json::to_string(state).map_err(|_| "无法生成任务")?;
    executor::write_or_remove(&cfg.state_dir.join("reboot-plan.json"), Some(&text), 0o600)
        .await
        .map_err(|_| "无法写入重启任务")
}

fn advance(state: &mut RebootState, task: Schedule, now: i64, outcome: Outcome) {
    state.next = task.advance(now);
    state.last = Some(LastRun { at: now, outcome });
    state.revision = state.revision.saturating_add(1);
}

impl Maintenance {
    pub async fn load(cfg: &AgentConfig) -> Self {
        let state = Self::read_plan(cfg).await;
        if state.is_err() {
            tracing::error!("定时重启记录异常，已停止调度")
        }
        Self { state: Mutex::new(state), last_wake: Mutex::default(), wake: Notify::new(), started: Instant::now() }
    }

    async fn read_plan(cfg: &AgentConfig) -> Result<RebootState> {
        let path = cfg.state_dir.join("reboot-plan.json");
        let Some(text) = executor::read_if_exists(&path).await.map_err(|_| "无法读取重启任务")? else {
            return Ok(RebootState::default());
        };
        let mut state: RebootState = serde_json::from_str(&text).map_err(|_| "任务状态损坏，已停止调度")?;
        if let Some(task) = state.next {
            let now = now_ms() / 1000;
            // 启动时硬件时钟可能还没有校准。30 天上限仅在设置时校验，已有任务始终可取消。
            if !(1..=253_402_300_799).contains(&task.at) {
                return Err("任务时间异常，已停止调度");
            }
            if task.at <= now {
                advance(&mut state, task, now, Outcome::Skipped);
                persist(cfg, &state).await?;
            }
        }
        Ok(state)
    }

    pub async fn status(&self, cfg: &AgentConfig) -> Result<AgentResponse> {
        let state = (*self.state.lock().await)?;
        Ok(AgentResponse::RebootState { state, simulated: cfg.fake.is_some() })
    }

    pub async fn set(
        &self,
        cfg: &AgentConfig,
        revision: u64,
        next: Option<Schedule>,
        now: i64,
    ) -> Result<AgentResponse> {
        let mut inner = self.state.lock().await;
        let mut state = (*inner)?;
        if state.revision != revision {
            return Err("任务已变化，请刷新后再试");
        }
        if let Some(task) = next {
            task.validate(now)?;
            if pending(cfg).await {
                return Err("存在待确认变更，无法设置重启");
            }
            if !synchronized(cfg).await {
                return Err("时间未同步，无法设置重启");
            }
        } else {
            if state.next.is_none() {
                return Err("当前没有待执行的重启任务");
            }
            state.last = Some(LastRun { at: now, outcome: Outcome::Cancelled });
        }
        state.next = next;
        state.revision = state.revision.checked_add(1).ok_or("任务版本号无效")?;
        persist(cfg, &state).await?;
        *inner = Ok(state);
        self.wake.notify_one();
        Ok(AgentResponse::RebootState { state, simulated: cfg.fake.is_some() })
    }

    pub async fn delay(&self) -> Duration {
        let task = self.state.lock().await.as_ref().ok().and_then(|s| s.next);
        Duration::from_secs(task.map_or(3600, |v| v.at.saturating_sub(now_ms() / 1000).clamp(1, 30) as u64))
    }

    pub async fn tick(&self, cfg: &AgentConfig, now: i64, blocked: bool) {
        let mut inner = self.state.lock().await;
        let Ok(mut state) = *inner else { return };
        let Some(task) = state.next else { return };
        if now < task.at {
            return;
        }
        let late = now - task.at > 30;
        let unsafe_now = late
            || blocked
            || self.started.elapsed() < Duration::from_secs(300)
            || pending(cfg).await
            || !synchronized(cfg).await;
        // 管理员离线移除了任务或磁盘状态异常时，不可用内存中的旧任务覆盖磁盘并执行。
        let saved = executor::read_if_exists(&cfg.state_dir.join("reboot-plan.json"))
            .await
            .ok()
            .flatten()
            .and_then(|v| serde_json::from_str::<RebootState>(&v).ok());
        if saved != Some(state) {
            *inner = Err("磁盘任务已变化，已停止调度");
            tracing::error!("定时重启已阻止，磁盘任务与内存记录不一致");
            return;
        }
        let outcome = if late { Outcome::Skipped } else { Outcome::Blocked };
        // 先持久化消费当前时段，即使在发出请求时断电也不能再次执行。
        advance(&mut state, task, now, outcome);
        if persist(cfg, &state).await.is_err() {
            *inner = Err("无法持久化任务，本次未重启");
            tracing::error!("定时重启已阻止，无法保存任务状态");
            return;
        }
        *inner = Ok(state);
        if unsafe_now || pending(cfg).await {
            return;
        }
        let outcome = request_reboot(cfg).await;
        state.last = Some(LastRun { at: now, outcome });
        if persist(cfg, &state).await.is_err() {
            tracing::warn!("未能写入定时重启结果，当前时段已消费");
            return;
        }
        *inner = Ok(state);
    }

    pub async fn send_wake(&self, cfg: &AgentConfig, mac: &str) -> Result<AgentResponse> {
        let mac = mac.to_ascii_lowercase();
        let payload = packet(&mac)?;
        if pending(cfg).await {
            return Err("有待确认的变更，暂不能唤醒设备");
        }
        if !known(cfg, &mac).await {
            return Err("目标不在当前租约或已生效的静态分配中");
        }
        let mut last = self.last_wake.lock().await;
        if last.is_some_and(|t| t.elapsed() < Duration::from_secs(5)) {
            return Err("唤醒操作过于频繁，请稍后再试");
        }
        if cfg.fake.is_some() {
            executor::fake_log(&cfg.root, "maintenance: simulated br-lan wake").await;
        } else {
            if cfg.root != Path::new("/") {
                return Err("隔离目录不允许发送真实唤醒包");
            }
            #[cfg(target_os = "linux")]
            broadcast(&payload).map_err(|_| "发送失败，请检查 br-lan 状态")?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = payload;
                return Err("真实唤醒仅支持 Linux");
            }
        }
        *last = Some(Instant::now());
        Ok(AgentResponse::WakeSent { simulated: cfg.fake.is_some() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::test_config;
    use ferrite_proto::maintenance::Repeat;

    #[test]
    fn packet_is_standard_and_unicast_only() {
        let p = packet("02:00:00:01:02:ff").unwrap();
        assert_eq!(p[..6], [255; 6]);
        assert!(p[6..].as_chunks::<6>().0.iter().all(|part| *part == [2, 0, 0, 1, 2, 255]));
        for bad in ["ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "01:00:00:00:00:01", "bad", "02:00:00:00:00:zz"] {
            assert!(packet(bad).is_err());
        }
    }
    #[tokio::test]
    async fn only_known_targets_and_fake_root_are_used() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        let rt = Maintenance::load(&cfg).await;
        let mac = "02:00:00:00:00:01";
        assert!(rt.send_wake(&cfg, mac).await.is_err());
        executor::write_or_remove(&cfg.join(DNSMASQ_CONF), Some("dhcp-host=02:00:00:00:00:01,192.0.2.8\n"), 0o600)
            .await
            .unwrap();
        assert!(matches!(rt.send_wake(&cfg, mac).await, Ok(AgentResponse::WakeSent { simulated: true })));
        assert!(rt.send_wake(&cfg, mac).await.is_err());
        assert_eq!(std::fs::read_to_string(dir.path().join("fake-actions.log")).unwrap().lines().count(), 1);
    }
    #[tokio::test]
    async fn expired_leases_cannot_authorize_wake() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        let mac = "02:00:00:00:00:02";
        let write_lease = |expiry| format!("{expiry} {mac} 192.0.2.1 test *\n");
        let now = now_ms() / 1000;
        for (expiry, valid) in [(-1, false), (now - 1, false), (now, false), (now + 90, true), (0, true)] {
            executor::write_or_remove(&cfg.leases_path(), Some(&write_lease(expiry)), 0o600).await.unwrap();
            assert_eq!(known(&cfg, mac).await, valid);
        }
    }
    #[tokio::test]
    async fn plan_remains_cancellable_after_clock_moves_back() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        let now = now_ms() / 1000;
        let task = Schedule { at: now + 33 * 86400, repeat: Repeat::Daily };
        assert!(task.validate(now).is_err());
        persist(&cfg, &RebootState { next: Some(task), ..Default::default() }).await.unwrap();
        let rt = Maintenance::load(&cfg).await;
        rt.set(&cfg, 0, None, now).await.unwrap();
        assert!(Maintenance::load(&cfg).await.state.lock().await.unwrap().next.is_none());
    }
    #[tokio::test]
    async fn tls_pending_or_removed_plan_never_runs() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        let mut rt = Maintenance::load(&cfg).await;
        rt.started = Instant::now() - Duration::from_secs(301);
        let now = now_ms() / 1000;
        let task = Schedule { at: now + 600, repeat: Repeat::Daily };
        rt.set(&cfg, 0, Some(task), now).await.unwrap();
        let pending = cfg.state_dir.join("panel/config/tls.pending.json");
        executor::write_or_remove(&pending, Some("{}"), 0o600).await.unwrap();
        rt.tick(&cfg, task.at, false).await;
        assert_eq!(rt.state.lock().await.unwrap().last.unwrap().outcome, Outcome::Blocked);
        std::fs::remove_file(pending).unwrap();
        let path = cfg.state_dir.join("reboot-plan.json");
        std::fs::remove_file(&path).unwrap();
        rt.tick(&cfg, task.at + 86400, false).await;
        assert!(rt.status(&cfg).await.is_err());
        assert!(!path.exists() && !dir.path().join("fake-actions.log").exists());
    }
    #[tokio::test]
    async fn due_runs_once_missed_and_blocked_never_run() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        let mut rt = Maintenance::load(&cfg).await;
        rt.started = Instant::now() - Duration::from_secs(301);
        let now = now_ms() / 1000;
        let task = Schedule { at: now + 600, repeat: Repeat::Once };
        assert!(rt.set(&cfg, 0, Some(task), now).await.is_ok());
        assert!(rt.set(&cfg, 0, None, now).await.is_err());
        rt.tick(&cfg, task.at - 1, false).await;
        rt.tick(&cfg, task.at, true).await;
        assert_eq!(rt.state.lock().await.unwrap().last.unwrap().outcome, Outcome::Blocked);
        rt.set(&cfg, 2, Some(task), now).await.unwrap();
        rt.tick(&cfg, task.at + 31, false).await;
        assert_eq!(rt.state.lock().await.unwrap().last.unwrap().outcome, Outcome::Skipped);
        rt.set(&cfg, 4, Some(task), now).await.unwrap();
        rt.tick(&cfg, task.at, false).await;
        rt.tick(&cfg, task.at, false).await;
        let again = Maintenance::load(&cfg).await;
        assert!(again.state.lock().await.unwrap().next.is_none());
        assert_eq!(std::fs::read_to_string(dir.path().join("fake-actions.log")).unwrap().lines().count(), 1);
    }
    #[tokio::test]
    async fn restart_skips_expired_plan_and_cancel_is_persistent() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        let now = now_ms() / 1000;
        let mut st = RebootState { next: Some(Schedule { at: now - 1, repeat: Repeat::Weekly }), ..Default::default() };
        persist(&cfg, &st).await.unwrap();
        let rt = Maintenance::load(&cfg).await;
        st = rt.state.lock().await.unwrap();
        assert!(st.next.unwrap().at > now);
        assert_eq!(st.last.unwrap().outcome, Outcome::Skipped);
        rt.set(&cfg, st.revision, None, now).await.unwrap();
        assert!(Maintenance::load(&cfg).await.state.lock().await.unwrap().next.is_none());
        assert!(!dir.path().join("fake-actions.log").exists());
    }
    #[tokio::test]
    async fn clock_pending_and_storage_failure_block_reboot() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = test_config(dir.path());
        let mut rt = Maintenance::load(&cfg).await;
        rt.started = Instant::now() - Duration::from_secs(301);
        let now = now_ms() / 1000;
        let task = Schedule { at: now + 700, repeat: Repeat::Once };
        std::fs::write(dir.path().join("fake-time-unsynced"), "").unwrap();
        assert!(rt.set(&cfg, 0, Some(task), now).await.is_err());
        std::fs::remove_file(dir.path().join("fake-time-unsynced")).unwrap();
        rt.set(&cfg, 0, Some(task), now).await.unwrap();
        executor::write_or_remove(&cfg.pending_file(), Some("{}"), 0o600).await.unwrap();
        rt.tick(&cfg, task.at, false).await;
        assert_eq!(rt.state.lock().await.unwrap().last.unwrap().outcome, Outcome::Blocked);
        std::fs::remove_file(cfg.pending_file()).unwrap();
        rt.set(&cfg, 2, Some(task), now).await.unwrap();
        let f = cfg.state_dir.join("reboot-plan.json");
        std::fs::remove_file(&f).unwrap();
        std::fs::create_dir(f).unwrap();
        rt.tick(&cfg, task.at, false).await;
        assert!(!dir.path().join("fake-actions.log").exists());
    }
}
