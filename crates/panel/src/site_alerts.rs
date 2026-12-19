//! 证书提醒仅在同机代理且用户主动订阅时检查。只将数量与状态写入通知，去重记录不含域名。
use crate::{
    auth::sha256_hex,
    bark_run::{Notice, enqueue, target},
    changes,
    error::ApiError,
    sites::{self, Report, StateCode},
    state::AppState,
};
use ferrite_core::bark::Event;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, time::Duration};

const KEY: &str = "bark_cert_watch";

pub(crate) async fn enabled(st: &AppState) -> bool {
    let cfg = st.bark.config.read().await;
    st.cfg.proxy.is_some() && cfg.enabled && cfg.devices.iter().any(|d| d.events.contains(&Event::Certificate))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Level {
    Month,
    Week,
    Day,
    Expired,
    Failed,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Observation {
    sent: Option<Level>,
    first_failure: Option<i64>,
}

impl Observation {
    fn update(&mut self, state: StateCode, at: i64) -> bool {
        let previous = self.sent;
        let level = match state {
            StateCode::Valid => None,
            StateCode::Expiring => Some(Level::Month),
            StateCode::Urgent => Some(Level::Week),
            StateCode::Tomorrow => Some(Level::Day),
            StateCode::Expired => Some(Level::Expired),
            _ if self.sent == Some(Level::Failed) => Some(Level::Failed),
            _ if self.first_failure.is_some_and(|first| at.saturating_sub(first) >= 300) => Some(Level::Failed),
            _ => {
                // 同一缓存结果、短时间内重复保存设置不算两次失败。
                if self.first_failure.is_none_or(|first| first > at) {
                    self.first_failure = Some(at);
                }
                return false;
            }
        };
        self.first_failure = None;
        self.sent = level;
        previous != level
    }
}

type Watches = BTreeMap<String, BTreeMap<String, Observation>>;

async fn observe(st: &AppState, report: &Report) -> Result<(), ApiError> {
    let cfg = st.bark.config.read().await;
    if !cfg.enabled {
        return Ok(());
    }
    let old = changes::load_json::<Watches>(&st.db, KEY).await?.unwrap_or_default();
    let mut next = Watches::new();
    for device in cfg.devices.iter().filter(|d| d.events.contains(&Event::Certificate)) {
        let dest = target(device);
        let mut seen = BTreeMap::new();
        let mut notes = BTreeMap::new();
        for site in &report.sites {
            let id = sha256_hex(&site.domain);
            let mut entry = old.get(&dest).and_then(|m| m.get(&id)).cloned().unwrap_or_default();
            if entry.update(site.state, report.checked_at) {
                notes.insert(id.clone(), entry.sent);
            }
            if entry != Observation::default() {
                seen.insert(id, entry);
            }
        }
        if !notes.is_empty() {
            let mut details = Vec::new();
            for (level, text) in [
                (Some(Level::Expired), "已过期"),
                (Some(Level::Failed), "连续检查异常"),
                (Some(Level::Day), "1 天内到期"),
                (Some(Level::Week), "7 天内到期"),
                (Some(Level::Month), "30 天内到期"),
                (None, "恢复正常"),
            ] {
                let n = notes.values().filter(|v| **v == level).count();
                if n > 0 {
                    details.push(format!("{n} 个站点{text}"))
                }
            }
            // 同一设备在五分钟内新增第二个同级预警时，不应被首个站点的去重窗口吞掉。
            let key = sha256_hex(&format!("{notes:?}"));
            let body = format!("{}。请在「安全 → HTTPS」核对。", details.join("，"));
            enqueue(st, device, Notice::new(&format!("cert:{key}"), "本机站点证书", body)).await?;
        }
        if !seen.is_empty() {
            next.insert(dest, seen);
        }
    }
    if next != old {
        changes::store_json(&st.db, KEY, &next).await?;
    }
    Ok(())
}

pub fn spawn(st: AppState) {
    if st.cfg.proxy.is_none() {
        return;
    }
    tokio::spawn(async move {
        let mut shutdown = st.shutdown.subscribe();
        let mut delay = Duration::from_secs(60);
        loop {
            tokio::select! {
                _=shutdown.changed()=>return,
                _=tokio::time::sleep(delay)=>{},
                _=st.sites.wake.notified()=>{},
            }
            delay = Duration::from_secs(3600);
            if !enabled(&st).await {
                continue;
            }
            let result = async {
                let report = sites::report(&st).await?;
                let Some(_guard) = sites::lock_current(&st, &report).await? else {
                    return Ok(());
                };
                observe(&st, &report).await
            }
            .await;
            if result.is_err() {
                tracing::warn!("本机站点证书检查暂时不可用");
                delay = Duration::from_secs(300);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{bark_run, sites::Site};
    use serde_json::json;
    #[test]
    fn errors_must_persist_and_recovery_is_sent_once() {
        let mut v = Observation::default();
        assert!(!v.update(StateCode::Valid, 0));
        assert!(!v.update(StateCode::Unavailable, 10));
        assert!(!v.update(StateCode::Valid, 20));
        assert!(!v.update(StateCode::NameMismatch, 30));
        assert!(!v.update(StateCode::NameMismatch, 30));
        assert!(!v.update(StateCode::NameMismatch, 329));
        assert!(v.update(StateCode::NameMismatch, 330));
        assert!(!v.update(StateCode::Invalid, 400));
        assert!(v.update(StateCode::Valid, 420));
        assert!(!v.update(StateCode::Valid, 430));
        for code in [StateCode::Expiring, StateCode::Urgent, StateCode::Tomorrow, StateCode::Expired, StateCode::Valid]
        {
            assert!(v.update(code, 500));
            assert!(!v.update(code, 500));
        }
    }

    #[tokio::test]
    async fn explicit_subscription_private_batch_and_persistent_dedup() {
        let e = crate::tests_proxy::setup().await;
        let st = &e.state;
        let cfg = serde_json::from_value::<ferrite_core::bark::Config>(json!({
            "enabled":true,"devices":[{"name":"test","server":"https://example.invalid","device_key":"dummy-key",
            "events":["certificate"],"show_addresses":true},{"name":"other","server":"https://example.invalid",
            "device_key":"dummy-other","events":["wan"]}]
        }))
        .unwrap();
        let mut report = Report { nginx: None, checked_at: 0, sites: vec![] };
        for domain in ["admin.site.test", "secret.site.test"] {
            report.sites.push(Site {
                state: StateCode::Expiring,
                domain: domain.into(),
                issuer: None,
                expires_at: None,
                fingerprint: None,
            })
        }
        assert!(!enabled(st).await);
        observe(st, &report).await.unwrap();
        assert!(bark_run::history(st).await.unwrap().is_empty());
        *st.bark.config.write().await = cfg.clone();
        assert!(enabled(st).await);
        observe(st, &report).await.unwrap();
        observe(st, &report).await.unwrap();
        let rows = bark_run::history(st).await.unwrap();
        assert_eq!(rows.len(), 1);
        let log = serde_json::to_string(&rows).unwrap();
        assert!(log.contains("2 个站点") && !log.contains("site.test") && !log.contains("dummy-key"));
        assert!(!crate::db::get_module_state(&st.db, KEY).await.unwrap().unwrap().contains("site.test"));
        report.sites[0].state = StateCode::Valid;
        observe(st, &report).await.unwrap();
        assert_eq!(bark_run::history(st).await.unwrap().len(), 2);
        report.sites[1].state = StateCode::Valid;
        observe(st, &report).await.unwrap();
        assert_eq!(bark_run::history(st).await.unwrap().len(), 3);
        bark_run::cancel_obsolete(st, &Default::default()).await.unwrap();
        assert!(crate::db::get_module_state(&st.db, KEY).await.unwrap().is_none());
    }
}
