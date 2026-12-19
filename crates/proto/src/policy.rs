//! 面板与 agent 共用的设备策略模型。只允许固定字段，禁止传入规则文本、系统命令和目标 IP。
use crate::{LAN_BRIDGE, firewall::valid_iface_name, traffic::valid_mac};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub wan: String,
    pub cake_mbps: u32,
    pub rules: Vec<Rule>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub mac: String,
    pub up: u32,
    pub down: u32,
    pub quota: Option<Quota>,
    pub window: Option<Window>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Quota {
    pub monthly: bool,
    pub mib: u32,
    pub action: Action,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Notify,
    Limit { mbps: u32 },
    Block,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    /// 周一对应最低位，按开始时间所在日归属。时间为零点起的分钟数。
    pub days: u8,
    pub start: u16,
    pub end: u16,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub before: Config,
    pub after: Config,
    pub exceeded: Vec<String>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub config: Config,
    pub queue: String,
    pub active: bool,
    pub simulated: bool,
}
impl Config {
    pub fn enabled(&self) -> bool {
        self.cake_mbps != 0 || !self.rules.is_empty()
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.enabled()
            && (!valid_iface_name(&self.wan) || matches!(self.wan.as_str(), "lo" | LAN_BRIDGE | "tailscale0"))
        {
            return Err("请选择已计数的 WAN 接口");
        }
        if !self.enabled() && !self.wan.is_empty() {
            return Err("关闭时应清除出口");
        }
        if self.cake_mbps > 10000 || self.rules.len() > 64 {
            return Err("最多 64 台设备，出口带宽上限为 10000 Mbps");
        }
        let mut used = BTreeSet::new();
        for r in &self.rules {
            if !valid_mac(&r.mac) || r.mac != r.mac.to_ascii_lowercase() || !used.insert(&r.mac) {
                return Err("设备地址无效或重复");
            }
            if r.up > 10000 || r.down > 10000 {
                return Err("设备带宽上限为 10000 Mbps");
            }
            if r.up == 0 && r.down == 0 && r.quota.is_none() && r.window.is_none() {
                return Err("设备未设置任何策略");
            }
            if let Some(q) = &r.quota {
                if !(1..=100_000_000).contains(&q.mib) {
                    return Err("配额应为 1 至 100000000 MiB");
                }
                if let Action::Limit { mbps } = q.action
                    && !(1..=10000).contains(&mbps)
                {
                    return Err("超额带宽应为 1 至 10000 Mbps");
                }
            }
            if let Some(w) = &r.window
                && (!(1..=127).contains(&w.days) || w.start >= 1440 || w.end >= 1440 || w.start == w.end)
            {
                return Err("请选择星期和不相同的起止时间");
            }
        }
        Ok(())
    }
    pub fn check_usage(&self, exceeded: &[String]) -> Result<(), &'static str> {
        if exceeded.len() > self.rules.len()
            || !exceeded.iter().all(|mac| self.rules.iter().any(|r| &r.mac == mac && r.quota.is_some()))
            || exceeded.iter().collect::<BTreeSet<_>>().len() != exceeded.len()
        {
            return Err("配额状态与策略不匹配");
        }
        Ok(())
    }
}
impl Plan {
    pub fn validate(&self) -> Result<(), &'static str> {
        self.before.validate()?;
        self.after.validate()?;
        if self.before.enabled() && self.after.enabled() && self.before.wan != self.after.wan {
            return Err("更换出口前请先关闭原策略");
        }
        self.after.check_usage(&self.exceeded)
    }
}
impl Window {
    pub fn contains(&self, unix: i64) -> bool {
        let local = unix.saturating_add(28800);
        let minute = (local.rem_euclid(86400) / 60) as u16;
        let weekday = (local.div_euclid(86400) + 3).rem_euclid(7);
        let selected = |d: i64| self.days & (1 << d.rem_euclid(7)) != 0;
        if self.start < self.end {
            selected(weekday) && (self.start..self.end).contains(&minute)
        } else {
            (selected(weekday) && minute >= self.start) || (selected(weekday - 1) && minute < self.end)
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Effective {
    pub blocked: bool,
    pub up: u32,
    pub down: u32,
}
impl Rule {
    pub fn effective(&self, unix: i64, over: bool) -> Effective {
        let action = self.quota.as_ref().filter(|_| over).map(|q| q.action);
        let cap = |rate: u32| match action {
            Some(Action::Limit { mbps }) if rate == 0 || rate > mbps => mbps,
            _ => rate,
        };
        Effective {
            blocked: self.window.as_ref().is_some_and(|w| w.contains(unix)) || action == Some(Action::Block),
            up: cap(self.up),
            down: cap(self.down),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn rule() -> Rule {
        Rule {
            mac: "02:00:00:00:00:01".into(),
            up: 1,
            down: 0,
            window: None,
            quota: Some(Quota { monthly: false, mib: 1024, action: Action::Limit { mbps: 2 } }),
        }
    }
    #[test]
    fn friday_and_sunday_overnight_are_assigned_to_start_day() {
        let w = Window { days: 16 | 64, start: 1380, end: 360 };
        let friday = 86400 - 28800;
        assert!(!w.contains(friday + 1379 * 60));
        assert!(w.contains(friday + 1380 * 60));
        assert!(w.contains(friday + 29 * 3600));
        assert!(!w.contains(friday + 30 * 3600));
        assert!(!w.contains(friday + 86400 + 23 * 3600));
        assert!(w.contains(friday + 3 * 86400));
    }
    #[test]
    fn quota_never_increases_an_existing_limit_and_block_wins() {
        let mut r = rule();
        assert_eq!(r.effective(0, true), Effective { blocked: false, up: 1, down: 2 });
        assert_eq!(r.effective(0, false).down, 0);
        r.window = Some(Window { days: 127, start: 480, end: 500 });
        assert!(r.effective(0, true).blocked);
        assert!(!r.effective(1200, true).blocked);
        r.quota.as_mut().unwrap().action = Action::Block;
        assert!(r.effective(1200, true).blocked);
    }
    #[test]
    fn reject_bad_addresses_rates_windows_and_arbitrary_arguments() {
        let mut cfg = Config { wan: "pppoe-wan".into(), rules: vec![rule()], cake_mbps: 100 };
        cfg.validate().unwrap();
        assert!(cfg.check_usage(&["bad".into()]).is_err());
        cfg.rules.push(rule());
        assert!(cfg.validate().is_err());
        cfg.rules.pop();
        cfg.rules[0].down = 10001;
        assert!(cfg.validate().is_err());
        cfg.rules[0].down = 0;
        for wan in ["wan *", "br-lan", "lo", "wan;true", "tailscale0"] {
            cfg.wan = wan.into();
            assert!(cfg.validate().is_err());
        }
        cfg.wan = "wan0".into();
        cfg.rules[0].window = Some(Window { days: 128, start: 0, end: 1440 });
        assert!(cfg.validate().is_err());
        assert!(serde_json::from_str::<Config>(r#"{"wan":"","cake_mbps":0,"rules":[],"shell":"bad"}"#).is_err());
    }
}
