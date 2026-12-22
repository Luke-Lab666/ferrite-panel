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
    #[serde(alias = "Unavailable")]
    ReadFailed,
    ServiceDown,
    Stopped,
    Login,
    Approval,
    OtherUser,
    Connecting,
    Offline,
}

impl Condition {
    fn delay_ms(self) -> i64 {
        match self {
            Self::Healthy => 0,
            Self::ReadFailed => 180_000,
            Self::Connecting | Self::Offline => 300_000,
            Self::ServiceDown | Self::Stopped | Self::Login | Self::Approval | Self::OtherUser => 30_000,
        }
    }

    fn notice(self) -> Notice {
        let (topic, title, summary) = match self {
            Self::Healthy => ("tailscale_up", "Tailscale 已恢复", "客户端正在运行，本机已重新在线。"),
            Self::ServiceDown => {
                ("tailscale_down", "Tailscale 服务未运行", "系统报告 tailscaled 已停止或运行失败，已持续 30 秒。")
            }
            Self::Stopped => {
                ("tailscale_stopped", "Tailscale 客户端已停止", "tailscaled 仍在运行，但客户端已停止连接 30 秒。")
            }
            Self::Login => ("tailscale_login", "Tailscale 需要授权", "客户端已持续 30 秒提示需要登录，请重新登录。"),
            Self::Approval => {
                ("tailscale_approval", "Tailscale 等待设备批准", "设备已等待授权 30 秒，请联系管理员批准。")
            }
            Self::OtherUser => (
                "tailscale_user",
                "Tailscale 正由其他用户使用",
                "客户端已持续 30 秒报告其他用户正在使用，请检查当前登录用户。",
            ),
            Self::ReadFailed => (
                "tailscale_read",
                "Tailscale 状态读取失败",
                "已连续 3 分钟无法确认状态，请检查 Ferrite agent 和 Tailscale 客户端。",
            ),
            Self::Connecting => (
                "tailscale_connecting",
                "Tailscale 连接尚未建立",
                "客户端已持续 5 分钟未进入运行状态，请检查网络和控制服务器连接。",
            ),
            Self::Offline => (
                "tailscale_offline",
                "Tailscale 本机显示离线",
                "客户端仍在运行，本机已显示离线 5 分钟。请检查控制服务器连接，已有直连可能仍可用。",
            ),
        };
        Notice::new(topic, title, summary)
    }
}

fn condition(st: &Status) -> Option<Condition> {
    if !st.installed {
        return None;
    }
    let Some(service) = st.service else { return Some(Condition::ReadFailed) };
    if !service.running {
        return Some(Condition::ServiceDown);
    }
    Some(match st.backend.as_str() {
        "Running" => match st.local.as_ref().and_then(|me| me.online) {
            Some(true) => Condition::Healthy,
            Some(false) => Condition::Offline,
            None => Condition::ReadFailed,
        },
        "NeedsLogin" => Condition::Login,
        "NeedsMachineAuth" => Condition::Approval,
        "Stopped" => Condition::Stopped,
        "InUseOtherUser" => Condition::OtherUser,
        "Starting" | "NoState" => Condition::Connecting,
        _ => Condition::ReadFailed,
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
        if observed == self.reported || now.saturating_sub(self.since) < observed.delay_ms() {
            return None;
        }
        self.reported = observed;
        Some(observed.notice())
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
    let event = match api_tailscale::read(st, false).await {
        Ok(live) => condition(&live),
        Err(_) => Some(Condition::ReadFailed),
    };
    let old = load_json::<Watch>(&st.db, KEY).await?.unwrap_or_default();
    let mut watch = old.clone();
    if let Some(event) = event {
        if let Some(n) = watch.update(event, now_ms()) {
            publish(st, Event::Tailscale, n).await;
        }
    } else {
        watch = Watch::default();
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
        assert!(w.update(Condition::ServiceDown, 0).is_none());
        assert!(w.update(Condition::Healthy, 10_000).is_none());
        assert!(w.update(Condition::Login, 20_000).is_none());
        assert_eq!(w.update(Condition::Login, 50_000).unwrap().topic, "tailscale_login");
        assert!(w.update(Condition::Login, 60_000).is_none());
        assert_eq!(w.update(Condition::Healthy, 61_000).unwrap().topic, "tailscale_up");
        assert!(w.update(Condition::Healthy, 62_000).is_none());
    }

    #[test]
    fn distinguish_service_client_and_online_state() {
        use Condition::*;
        use ferrite_proto::tailscale::{Link, Peer, Service};
        let mut st = Status { installed: true, ..Default::default() };
        assert_eq!(condition(&st), Some(ReadFailed));
        st.service = Some(Service { running: false, enabled: true });
        assert_eq!(condition(&st), Some(ServiceDown));
        st.service.as_mut().unwrap().running = true;
        for (backend, expected) in [
            ("NeedsLogin", Login),
            ("NeedsMachineAuth", Approval),
            ("Stopped", Stopped),
            ("InUseOtherUser", OtherUser),
            ("Starting", Connecting),
            ("NoState", Connecting),
            ("Unavailable", ReadFailed),
            ("Unknown", ReadFailed),
            ("Running", ReadFailed),
        ] {
            st.backend = backend.into();
            assert_eq!(condition(&st), Some(expected));
        }
        st.local = Some(Peer {
            name: String::new(),
            os: String::new(),
            ips: vec![],
            online: None,
            last_seen: None,
            link: Link::Unknown,
            exit_option: false,
            selected: false,
        });
        for (online, expected) in [(None, ReadFailed), (Some(false), Offline), (Some(true), Healthy)] {
            st.local.as_mut().unwrap().online = online;
            assert_eq!(condition(&st), Some(expected));
        }
    }

    #[test]
    fn notify_once_at_each_threshold() {
        use Condition::*;
        for (state, ms, reason) in [
            (ServiceDown, 30_000, "tailscaled"),
            (Stopped, 30_000, "停止连接"),
            (Login, 30_000, "登录"),
            (Approval, 30_000, "批准"),
            (OtherUser, 30_000, "其他用户"),
            (ReadFailed, 180_000, "无法确认"),
            (Offline, 300_000, "离线"),
            (Connecting, 300_000, "未进入运行状态"),
        ] {
            let mut w = Watch::default();
            assert!(w.update(state, 0).is_none());
            assert!(w.update(state, ms - 1).is_none());
            let n = w.update(state, ms).unwrap();
            assert!(n.summary.contains(reason));
            let mut restored: Watch = serde_json::from_str(&serde_json::to_string(&w).unwrap()).unwrap();
            assert!(restored.update(state, ms + 1).is_none());
            assert_eq!(restored.update(Healthy, ms + 2).unwrap().topic, "tailscale_up");
        }
    }

    #[test]
    fn brief_offline_or_changed_reason_does_not_trigger() {
        use Condition::*;
        let mut w = Watch::default();
        for t in (0..=135_000).step_by(15_000) {
            assert!(w.update(Offline, t).is_none());
        }
        assert!(w.update(Healthy, 150_000).is_none());
        assert!(w.update(Offline, 165_000).is_none());
        assert!(w.update(ReadFailed, 400_000).is_none());
        assert!(w.update(ServiceDown, 420_000).is_none());
        assert!(w.update(ServiceDown, 449_999).is_none());
        assert_eq!(w.update(ServiceDown, 450_000).unwrap().topic, "tailscale_down");
        let mut old: Watch =
            serde_json::from_str(r#"{"reported":"Unavailable","candidate":"Unavailable","since":5}"#).unwrap();
        assert_eq!(old.update(Healthy, 10).unwrap().topic, "tailscale_up");
    }
}
