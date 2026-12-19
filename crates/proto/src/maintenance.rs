//! 运维协议只接受目标 MAC 和有明确时限的任务，不允许指定命令、文件路径、网口或广播地址。
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Repeat {
    Once,
    Daily,
    Weekly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    pub at: i64,
    pub repeat: Repeat,
}

impl Schedule {
    pub fn validate(self, now: i64) -> Result<(), &'static str> {
        if !(300..=30 * 86400).contains(&self.at.saturating_sub(now)) {
            return Err("首次重启需安排在 5 分钟至 30 天后");
        }
        Ok(())
    }
    /// 单次任务执行后清空。周期任务直接移到未来，绝不补跑已错过的次数。
    pub fn advance(self, now: i64) -> Option<Self> {
        let period = match self.repeat {
            Repeat::Once => return None,
            Repeat::Daily => 86400,
            Repeat::Weekly => 604800,
        };
        if self.at > now {
            return Some(self);
        }
        let steps = now.checked_sub(self.at)? / period + 1;
        Some(Self { at: self.at.checked_add(steps.checked_mul(period)?)?, ..self })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Skipped,
    Blocked,
    Failed,
    Requested,
    Simulated,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LastRun {
    pub at: i64,
    pub outcome: Outcome,
}

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RebootState {
    pub revision: u64,
    pub next: Option<Schedule>,
    pub last: Option<LastRun>,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn schedule_rejects_invalid_times_and_skips_backlog() {
        let once = Schedule { at: 1200, repeat: Repeat::Once };
        assert!(once.validate(901).is_err());
        assert!(once.validate(900).is_ok());
        assert!(Schedule { at: i64::MAX, ..once }.validate(0).is_err());
        assert!(once.advance(1200).is_none());
        for (repeat, period) in [(Repeat::Daily, 86400), (Repeat::Weekly, 604800)] {
            let s = Schedule { repeat, ..once };
            assert_eq!(s.advance(1200).unwrap().at, 1200 + period);
            assert_eq!(s.advance(1200 + period * 45 + 30).unwrap().at, 1200 + period * 46);
            assert_eq!(s.advance(500).unwrap(), s);
        }
        assert!(serde_json::from_str::<Schedule>(r#"{"at":3000,"repeat":"once","command":"extra"}"#).is_err());
    }
}
