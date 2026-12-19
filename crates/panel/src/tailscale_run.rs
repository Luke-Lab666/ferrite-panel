//! 仅有设备订阅 Tailscale 时才读摘要。无法联系 agent 单独处理，不推断 tailscaled 已停止。
use crate::{
    api_tailscale,
    bark_events::publish,
    bark_run::Notice,
    changes::{load_json, now_ms, store_json},
    error::ApiError,
    state::AppState,
};
use ferrite_core::bark::Event;
use ferrite_proto::tailscale::Status;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
enum Condition {
    #[default]
    Healthy,
    Unavailable,
    Login,
}

fn condition(st: &Status) -> Option<Condition> {
    if !st.installed {
        return None;
    }
    if !st.service.is_some_and(|s| s.running) {
        return Some(Condition::Unavailable);
    }
    Some(match st.backend.as_str() {
        "Running" if !st.local.as_ref().is_some_and(|me| me.online == Some(false)) => Condition::Healthy,
        "NeedsLogin" | "NeedsMachineAuth" => Condition::Login,
        _ => Condition::Unavailable,
    })
}

#[derive(Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Watch {
    reported: Condition,
    candidate: Condition,
    since: i64,
}

impl Watch {
    fn update(&mut self, observed: Condition, now: i64) -> Option<Notice> {
        if self.candidate != observed || now < self.since {
            self.candidate = observed;
            self.since = now;
        }
        if observed == self.reported || (observed != Condition::Healthy && now - self.since < 30_000) {
            return None;
        }
        self.reported = observed;
        let (topic, title, summary) = match observed {
            Condition::Healthy => ("tailscale_up", "Tailscale 已恢复", "服务已运行，客户端已登录。"),
            Condition::Login => ("tailscale_login", "Tailscale 需要授权", "登录已失效或设备正等待管理员批准。"),
            Condition::Unavailable => {
                ("tailscale_down", "Tailscale 服务异常", "请检查 tailscaled 服务和客户端连接状态。")
            }
        };
        Some(Notice::new(topic, title, summary))
    }
}

async fn check(st: &AppState) -> Result<(), ApiError> {
    const KEY: &str = "bark_tailscale_watch";
    {
        let cfg = st.bark.config.read().await;
        if !cfg.enabled || !cfg.devices.iter().any(|d| d.events.contains(&Event::Tailscale)) {
            return Ok(());
        }
    }
    let Ok(live) = api_tailscale::read(st, false).await else { return Ok(()) };
    let Some(event) = condition(&live) else { return Ok(()) };
    let old = load_json::<Watch>(&st.db, KEY).await?.unwrap_or_default();
    let mut watch = old.clone();
    if let Some(n) = watch.update(event, now_ms()) {
        publish(st, Event::Tailscale, n).await;
    }
    if watch != old {
        store_json(&st.db, KEY, &watch).await?;
    }
    Ok(())
}

pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut shutdown = st.shutdown.subscribe();
        loop {
            tokio::select! {
                _=shutdown.changed()=>return,
                _=tokio::time::sleep(Duration::from_secs(15))=>if check(&st).await.is_err(){
                    tracing::warn!("Tailscale 通知状态暂不可用");
                },
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tailscale_bark_recovery_only_after_incident() {
        let mut w = Watch::default();
        assert_eq!(condition(&Status::default()), None);
        assert!(w.update(Condition::Unavailable, 0).is_none());
        assert!(w.update(Condition::Healthy, 10_000).is_none());
        assert!(w.update(Condition::Login, 20_000).is_none());
        assert_eq!(w.update(Condition::Login, 50_000).unwrap().topic, "tailscale_login");
        assert!(w.update(Condition::Login, 60_000).is_none());
        assert_eq!(w.update(Condition::Healthy, 61_000).unwrap().topic, "tailscale_up");
        assert!(w.update(Condition::Healthy, 62_000).is_none());
    }
}
