//! 事件只生成固定摘要，不转发日志、账号、服务商响应或配置原文。
use crate::{
    agent_client,
    bark_run::{Notice, enqueue},
    changes::{self, now_ms},
    ddns_run,
    error::ApiError,
    state::AppState,
};
use ferrite_core::{
    bark::Event,
    ddns::{
        Family,
        addr::{pick_from_ip_json, v4_is_private},
    },
    wan::Rendered,
};
use ferrite_proto::{AgentRequest, AgentResponse, OutcomeKind};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

pub(crate) async fn publish(st: &AppState, event: Event, n: Notice) {
    let cfg = st.bark.config.read().await;
    if !cfg.enabled {
        return;
    }
    for d in &cfg.devices {
        if d.events.contains(&event) && enqueue(st, d, n.clone()).await.is_err() {
            tracing::warn!("Bark 通知入队失败");
        }
    }
}

pub async fn login_limited(st: &AppState) {
    publish(st, Event::Login, Notice::new("login", "登录异常", "连续登录失败，面板已限制登录。请确认是否为本人操作。"))
        .await;
}

pub async fn passkey(st: &AppState) {
    publish(st, Event::Passkey, Notice::new("passkey", "已绑定新 Passkey", "请在账号安全页面核对已绑定的设备。")).await;
}

pub async fn prefix(st: &AppState, old: &[String], new: &[String]) {
    let mut n = Notice::new("ipv6", "IPv6 前缀变化", "局域网的 IPv6 前缀已更新。");
    n.addresses = Some(format!("原前缀 {}\n现前缀 {}", old.join("、"), new.join("、")));
    publish(st, Event::Ipv6, n).await;
}

pub async fn rollback(st: &AppState, label: &str, reason: &str, clean: bool) {
    let msg = if clean { "配置已自动回滚。" } else { "回滚不完整，请立即检查。" };
    publish(
        st,
        Event::Rollback,
        Notice::new(&format!("rollback:{label}:{clean}"), "配置自动回滚", format!("{label} {reason}，{msg}")),
    )
    .await;
}

// 持久化已告警的条目，重启或更换密钥后仍可识别恢复。
pub async fn ddns(st: &AppState, name: &str, family: Family, failures: u32, stopped: bool) {
    if !stopped && failures == 1 {
        return;
    }
    let enabled = {
        let c = st.bark.config.read().await;
        c.enabled && c.devices.iter().any(|d| d.events.contains(&Event::Ddns))
    };
    if !enabled {
        return;
    }
    let key = crate::auth::sha256_hex(&format!("{name}/{}", family.as_str()));
    let flag = format!("bark_ddns_{key}");
    let failed = failures > 0;
    let changed = st
        .db
        .call(move |c| {
            if failed {
                c.execute(
                    "INSERT OR IGNORE INTO module_state(module,data,updated_at) VALUES(?1,'1',?2)",
                    rusqlite::params![flag, crate::db::now_secs()],
                )
            } else {
                c.execute("DELETE FROM module_state WHERE module=?1", [flag])
            }
        })
        .await;
    if !matches!(changed, Ok(1)) {
        return;
    }
    let title = if failed { "DDNS 更新失败" } else { "DDNS 已恢复" };
    let msg = if stopped {
        "自动重试已停止，请检查凭据和权限。"
    } else if failed {
        "连续更新失败，请查看面板。"
    } else {
        "记录已核对。"
    };
    publish(
        st,
        Event::Ddns,
        Notice::new(&format!("ddns:{key}:{failed}"), title, format!("{} 记录{msg}", family.record_type())),
    )
    .await;
}

#[derive(Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Watch {
    last_ip: Option<Ipv4Addr>,
    wan_since: Option<i64>,
    agent_since: Option<i64>,
    agent_warned: bool,
}

impl Watch {
    fn agent(&mut self, online: bool, now: i64) -> Option<Notice> {
        if online {
            self.agent_since = None;
            if std::mem::take(&mut self.agent_warned) {
                return Some(Notice::new("agent_up", "Agent 已恢复", "面板与 Agent 的连接已恢复。"));
            }
        } else if now - *self.agent_since.get_or_insert(now) >= 30_000 && !self.agent_warned {
            self.agent_warned = true;
            return Some(Notice::new("agent_down", "Agent 离线", "面板已连续 30 秒无法联系 Agent，请检查服务。"));
        }
        None
    }

    // 断线时间落盘，等线路恢复再发，避免长时间离线时耗尽重试次数。
    fn wan(&mut self, ip: Option<Ipv4Addr>, now: i64) -> (Option<Notice>, Option<Notice>) {
        let Some(ip) = ip else {
            self.wan_since.get_or_insert(now);
            return (None, None);
        };
        let recovered = self.wan_since.take().map(|start| now - start).filter(|ms| *ms >= 30_000).map(|ms| {
            Notice::new(
                "wan",
                "WAN 已恢复",
                format!("线路中断约 {} 分 {} 秒，现已重新连接。", ms / 60000, ms / 1000 % 60),
            )
        });
        let mut changed = None;
        if !v4_is_private(ip)
            && let Some(old) = self.last_ip.replace(ip)
            && old != ip
        {
            let mut n = Notice::new("ipv4", "公网 IPv4 变化", "WAN 的公网 IPv4 地址已更新。");
            n.addresses = Some(format!("{old} → {ip}"));
            changed = Some(n);
        }
        (recovered, changed)
    }
}

async fn wan_events(st: &AppState, recovered: Option<Notice>, changed: Option<Notice>) {
    if recovered.is_none() && changed.is_none() {
        return;
    }
    let cfg = st.bark.config.read().await;
    if !cfg.enabled {
        return;
    }
    for d in &cfg.devices {
        let wan = recovered.clone().filter(|_| d.events.contains(&Event::Wan));
        let ip = changed.clone().filter(|_| d.events.contains(&Event::Ipv4));
        let n = match (wan, ip) {
            (Some(mut n), Some(ip)) => {
                n.summary.push_str(&ip.summary);
                n.addresses = ip.addresses;
                n
            }
            (Some(n), None) | (None, Some(n)) => n,
            _ => continue,
        };
        if enqueue(st, d, n).await.is_err() {
            tracing::warn!("Bark 线路通知入队失败");
        }
    }
}

/// 只读已经确认的 WAN，保存草稿不会让监视器切到另一张网卡。
fn iface(r: &Rendered) -> Option<&str> {
    if r.ppp_peer.is_some() {
        return Some(ferrite_proto::PPPOE_IFNAME);
    }
    r.network.lines().find_map(|l| l.strip_prefix("Name=")).filter(|s| ferrite_core::wan::valid_iface_name(s))
}

fn address(json: &str) -> Option<Ipv4Addr> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    if v[0]["operstate"] == "DOWN" || v[0]["operstate"] == "LOWERLAYERDOWN" {
        return None;
    }
    match pick_from_ip_json(json, Family::V4)? {
        IpAddr::V4(ip) => Some(ip),
        _ => None,
    }
}

const WATCH: &str = "bark_watch";
pub(crate) async fn check(st: &AppState) -> Result<(), ApiError> {
    let (wan, agent, rb, docker) = {
        let cfg = st.bark.config.read().await;
        if !cfg.enabled {
            return Ok(());
        }
        let any = |e| cfg.devices.iter().any(|d| d.events.contains(&e));
        (any(Event::Wan) || any(Event::Ipv4), any(Event::Agent), any(Event::Rollback), any(Event::Docker))
    };
    if docker {
        // 应用清单最多每分钟采集一次，避免占用路由器和影响其他通知。
        let mut last = st.docker_watch.lock().await;
        if last.is_none_or(|t| t.elapsed().as_secs() >= 60) {
            *last = Some(std::time::Instant::now());
            crate::api_docker::watch(st).await?;
        }
    }
    if !wan && !agent && !rb {
        return Ok(());
    }
    let before = changes::load_json::<Watch>(&st.db, WATCH).await?.unwrap_or_default();
    let mut watch = before.clone();
    if wan
        && let Some(r) = changes::load_json::<Rendered>(&st.db, changes::WAN.applied_key).await?
        && let Some(name) = iface(&r)
    {
        let data = ddns_run::iface_json(st, name).await;
        let (recovered, changed) = watch.wan(data.as_deref().and_then(address), now_ms());
        wan_events(st, recovered, changed).await;
    }
    if agent || rb {
        // 即使没有打开网页也能发现回滚；只查询状态，不参与变更对账。
        let reply = tokio::time::timeout(
            Duration::from_secs(3),
            agent_client::send(&st.cfg.agent_socket, &AgentRequest::Status),
        )
        .await;
        let online = matches!(reply, Ok(Ok(AgentResponse::Status { .. })));
        if agent && let Some(n) = watch.agent(online, now_ms()) {
            publish(st, Event::Agent, n).await;
        }
        if rb
            && let Ok(Ok(AgentResponse::Status { last: Some(last), .. })) = reply
            && matches!(last.kind, OutcomeKind::RolledBackInterrupted | OutcomeKind::RolledBackTimeout)
            && let Some(def) = changes::ALL.iter().find(|def| def.module == last.module)
            && changes::load_json::<changes::PendingRecord<serde_json::Value>>(&st.db, def.pending_key)
                .await?
                .is_some_and(|r| r.request_id == last.request_id)
        {
            auto_rollback(st, last).await;
        }
    }
    if before != watch {
        changes::store_json(&st.db, WATCH, &watch).await?;
    }
    Ok(())
}

pub async fn auto_rollback(st: &AppState, last: ferrite_proto::LastOutcome) {
    let reason = match last.kind {
        OutcomeKind::RolledBackTimeout => "超过确认时限",
        OutcomeKind::RolledBackInterrupted => "应用中断",
        _ => return,
    };
    if !st.bark.config.read().await.enabled {
        return;
    }
    let changed = st
        .db
        .call(move |c| {
            c.execute(
                "INSERT INTO module_state(module,data,updated_at) VALUES('bark_rollback',?1,?2)
        ON CONFLICT(module) DO UPDATE SET data=excluded.data,updated_at=excluded.updated_at WHERE data<>excluded.data",
                rusqlite::params![last.request_id.to_string(), crate::db::now_secs()],
            )
        })
        .await;
    if matches!(changed, Ok(1)) {
        rollback(st, changes::label_of(last.module), reason, last.clean).await;
    }
}

pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut shutdown = st.shutdown.subscribe();
        let mut ticks = tokio::time::interval(Duration::from_secs(5));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _=shutdown.changed()=>return,
                _=ticks.tick()=>if check(&st).await.is_err(){tracing::warn!("Bark 状态读取失败");},
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrite_core::bark::Config;
    use serde_json::json;

    #[test]
    fn bark_monitor_thresholds() {
        let mut state = Watch::default();
        let ip = Some(Ipv4Addr::new(1, 2, 3, 4));
        assert!(state.wan(ip, 0).1.is_none());
        state.wan(None, 1000);
        assert!(state.wan(ip, 30999).0.is_none());
        state.wan(None, 40000);
        let saved = serde_json::to_string(&state).unwrap();
        let mut state: Watch = serde_json::from_str(&saved).unwrap();
        let (up, ip) = state.wan(Some(Ipv4Addr::new(1, 2, 3, 5)), 70000);
        assert!(up.unwrap().summary.contains("30 秒"));
        assert!(ip.unwrap().addresses.unwrap().contains("1.2.3.5"));
        assert!(state.wan(Some(Ipv4Addr::new(10, 0, 0, 1)), 80000).1.is_none());
        assert!(state.agent(false, 0).is_none());
        assert!(state.agent(false, 29999).is_none());
        assert!(state.agent(false, 30000).is_some());
        assert!(state.agent(false, 90000).is_none());
        assert!(state.agent(true, 91000).is_some());
        assert!(state.agent(true, 92000).is_none());
        let data = r#"[{"operstate":"DOWN","addr_info":[{"family":"inet","scope":"global","local":"1.2.3.4"}]}]"#;
        assert_eq!(address(data), None);
        assert_eq!(address(&data.replace("DOWN", "UP")), Some(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(iface(&Rendered { network: "[Match]\nName=wan0".into(), ppp_peer: None }), Some("wan0"));
    }

    #[tokio::test]
    async fn bark_subscriptions_merging_and_recovery() {
        let t = crate::tests_tls::setup().await;
        let st = &t.state;
        let cfg:Config=serde_json::from_value(json!({"enabled":true,"devices":[
            {"name":"甲","server":"https://example.test","device_key":"test1","events":["wan","ipv4","ipv6","ddns","passkey","login","rollback"]},
            {"name":"乙","server":"https://example.test","device_key":"test2","events":["ipv4"],"show_addresses":true}
        ]})).unwrap();
        *st.bark.config.write().await = cfg;
        let mut watch = Watch { wan_since: Some(0), last_ip: Some(Ipv4Addr::new(1, 2, 3, 4)), ..Default::default() };
        let (up, ip) = watch.wan(Some(Ipv4Addr::new(1, 2, 3, 6)), 40000);
        wan_events(st, up, ip).await;
        prefix(st, &[], &["240e::/64".into()]).await;
        prefix(st, &[], &["240e::/64".into()]).await;
        for i in [1, 2, 3, 0, 0] {
            ddns(st, "模拟", Family::V4, i, false).await;
        }
        passkey(st).await;
        for _ in 0..5 {
            assert_eq!(crate::tests::login(&t.app, "invalid").await.0, 401);
        }
        let mut last = ferrite_proto::LastOutcome {
            change_id: 1,
            request_id: 1,
            at_ms: 0,
            kind: OutcomeKind::RolledBackManual,
            clean: true,
            module: ferrite_proto::ChangeModule::Wan,
        };
        auto_rollback(st, last).await;
        last.kind = OutcomeKind::RolledBackTimeout;
        auto_rollback(st, last).await;
        auto_rollback(st, last).await;
        let rows = st
            .db
            .call(|c| {
                c.prepare("SELECT device,topic,addresses FROM bark_history ORDER BY id")?
                    .query_map([], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .await
            .unwrap();
        assert_eq!(rows.len(), 8, "{rows:?}");
        assert_eq!(rows[0].1, "wan");
        assert_eq!(rows[1].1, "ipv4");
        assert!(rows[1].2.as_ref().unwrap().contains("1.2.3.6"));
        assert!(rows.iter().filter(|r| r.0 == "甲").all(|r| r.2.is_none()));
        assert_eq!(rows[6].1, "login");
        assert!(rows[7].1.starts_with("rollback"));
    }
}
