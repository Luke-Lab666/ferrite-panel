//! 登录失败限速（内存实现）。
//! 同一个来源连续失败 5 次后锁定，之后每多失败一次锁定时间翻倍，最长 15 分钟。
//! 重启面板会清空计数，这是有意取舍：避免管理员被永久锁死。
//!
//! 每次校验前先用 [`RateLimiter::begin`] 预占一个失败名额，检查和预占在同一把锁里完成，
//! 并发请求无法在耗时的密码校验期间越过锁定。校验通过只退回本次名额；
//! 只有管理员本人通过时才清零该来源的全部记录，其他账号成功不能替别人的失败“洗白”。

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const FREE_ATTEMPTS: u32 = 5;
const BASE_LOCK_SECS: u64 = 30;
const MAX_LOCK_SECS: u64 = 15 * 60;
/// 记录表上限，防止被海量来源地址撑爆内存
const MAX_ENTRIES: usize = 10_000;

struct Entry {
    fails: u32,
    locked_until: Option<Instant>,
    last_fail: Instant,
}

#[derive(Default)]
pub struct RateLimiter {
    map: Mutex<HashMap<String, Entry>>,
}

/// 限速计数用的来源键。IPv6 按 /64 归并（同一网段的终端可以随意更换后缀），
/// IPv4 映射地址按 IPv4 处理。无法解析的字符串原样使用。
pub fn source_key(ip: &str) -> String {
    match ip.parse::<IpAddr>().map(|a| a.to_canonical()) {
        Ok(IpAddr::V4(v4)) => format!("ip:{v4}"),
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("ip6:{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        Err(_) => format!("ip:{ip}"),
    }
}

/// 一次已预占名额的校验。未明确结束（出错返回、请求被取消）时自动退回名额。
#[must_use]
pub struct Attempt {
    limiter: Arc<RateLimiter>,
    key: String,
    prev_lock: Option<Instant>,
    settled: bool,
}

impl Attempt {
    /// 校验没有通过：保留已预占的失败名额。
    pub fn failed(mut self) {
        self.settled = true;
    }

    /// 校验通过。`clear` 为 true 时清零该来源的全部失败记录，只用于管理员本人。
    pub fn passed(mut self, clear: bool) {
        self.settled = true;
        if clear {
            self.limiter.lock().remove(&self.key);
        } else {
            self.limiter.refund(&self.key, self.prev_lock);
        }
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.settled {
            self.limiter.refund(&self.key, self.prev_lock);
        }
    }
}

impl RateLimiter {
    /// 检查这些 key 是否被锁定；被锁定返回需要等待的最大剩余秒数。
    pub fn check(&self, keys: &[&str]) -> Result<(), u64> {
        self.check_at(keys, Instant::now())
    }

    /// 检查并预占一次失败名额。已锁定时返回剩余秒数。
    pub fn begin(self: &Arc<Self>, key: &str) -> Result<Attempt, u64> {
        let prev_lock = self.reserve_at(key, Instant::now())?;
        Ok(Attempt { limiter: Arc::clone(self), key: key.to_string(), prev_lock, settled: false })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.map.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn check_at(&self, keys: &[&str], now: Instant) -> Result<(), u64> {
        let map = self.lock();
        let wait = keys
            .iter()
            .filter_map(|k| map.get(*k)?.locked_until)
            .filter(|until| *until > now)
            .map(|until| (until - now).as_secs() + 1)
            .max();
        wait.map_or(Ok(()), Err)
    }

    /// 返回预占前的锁定状态，供退回时恢复。
    fn reserve_at(&self, key: &str, now: Instant) -> Result<Option<Instant>, u64> {
        let mut map = self.lock();
        if let Some(until) = map.get(key).and_then(|e| e.locked_until).filter(|u| *u > now) {
            return Err((until - now).as_secs() + 1);
        }
        if !map.contains_key(key) && map.len() >= MAX_ENTRIES {
            // 先清掉已解锁且很久没失败的记录；仍然满时淘汰最久未失败的一条，保证表不会无限增长
            map.retain(|_, e| e.locked_until.is_some_and(|u| u > now) || now - e.last_fail < Duration::from_secs(3600));
            if map.len() >= MAX_ENTRIES
                && let Some(oldest) = map.iter().min_by_key(|(_, e)| e.last_fail).map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        let e = map.entry(key.to_string()).or_insert(Entry { fails: 0, locked_until: None, last_fail: now });
        let prev = e.locked_until;
        e.fails += 1;
        e.last_fail = now;
        if e.fails >= FREE_ATTEMPTS {
            let shift = (e.fails - FREE_ATTEMPTS).min(10);
            let secs = (BASE_LOCK_SECS << shift).min(MAX_LOCK_SECS);
            e.locked_until = Some(now + Duration::from_secs(secs));
        }
        Ok(prev)
    }

    /// 退回一次预占：失败次数减一，锁定状态恢复为预占前。
    fn refund(&self, key: &str, prev_lock: Option<Instant>) {
        let mut map = self.lock();
        let Some(e) = map.get_mut(key) else { return };
        e.fails = e.fails.saturating_sub(1);
        if e.fails == 0 {
            map.remove(key);
        } else {
            e.locked_until = if e.fails < FREE_ATTEMPTS { None } else { prev_lock };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fail_at(rl: &Arc<RateLimiter>, key: &str, now: Instant) {
        rl.reserve_at(key, now).unwrap();
    }

    #[test]
    fn locks_after_five_failures_and_doubles() {
        let rl = Arc::new(RateLimiter::default());
        let t0 = Instant::now();
        for _ in 0..4 {
            fail_at(&rl, "ip:1", t0);
        }
        assert!(rl.check_at(&["ip:1"], t0).is_ok());
        fail_at(&rl, "ip:1", t0); // 第 5 次：锁 30 秒
        assert!(rl.check_at(&["ip:1"], t0).is_err());
        assert!(rl.reserve_at("ip:1", t0).is_err());
        assert!(rl.check_at(&["ip:1"], t0 + Duration::from_secs(31)).is_ok());
        fail_at(&rl, "ip:1", t0 + Duration::from_secs(31)); // 第 6 次：锁 60 秒
        assert!(rl.check_at(&["ip:1"], t0 + Duration::from_secs(31 + 59)).is_err());
        assert!(rl.check_at(&["ip:1"], t0 + Duration::from_secs(31 + 61)).is_ok());
    }

    #[test]
    fn concurrent_attempts_cannot_exceed_the_free_budget() {
        let rl = Arc::new(RateLimiter::default());
        // 同时发起的校验在结果出来之前就占满名额，第 6 个立即被拒
        let held: Vec<_> = (0..5).map(|_| rl.begin("ip:9").unwrap()).collect();
        assert!(rl.begin("ip:9").is_err());
        held.into_iter().for_each(Attempt::failed);
        assert!(rl.check(&["ip:9"]).is_err());
    }

    #[test]
    fn only_clearing_success_resets_other_failures() {
        let rl = Arc::new(RateLimiter::default());
        for _ in 0..4 {
            rl.begin("ip:a").unwrap().failed();
        }
        // 其他账号成功：只退回自己的名额，之前 4 次失败仍在
        rl.begin("ip:a").unwrap().passed(false);
        rl.begin("ip:a").unwrap().failed();
        assert!(rl.check(&["ip:a"]).is_err());
        assert!(rl.check(&["ip:b"]).is_ok());

        let rl = Arc::new(RateLimiter::default());
        for _ in 0..4 {
            rl.begin("ip:a").unwrap().failed();
        }
        rl.begin("ip:a").unwrap().passed(true);
        for _ in 0..4 {
            rl.begin("ip:a").unwrap().failed();
        }
        assert!(rl.check(&["ip:a"]).is_ok());
    }

    #[test]
    fn dropped_attempt_is_refunded_and_success_after_lock_does_not_relock() {
        let rl = Arc::new(RateLimiter::default());
        drop(rl.begin("ip:c").unwrap());
        assert!(rl.lock().is_empty());

        let t0 = Instant::now();
        for _ in 0..5 {
            fail_at(&rl, "ip:c", t0);
        }
        // 锁定过期后一次成功校验，不应因为预占而重新上锁
        let later = t0 + Duration::from_secs(31);
        let prev = rl.reserve_at("ip:c", later).unwrap();
        rl.refund("ip:c", prev);
        assert!(rl.check_at(&["ip:c"], later).is_ok());
    }

    #[test]
    fn ipv6_sources_are_grouped_by_prefix() {
        assert_eq!(source_key("2001:db8:1:2::a"), source_key("2001:db8:1:2:ffff::1"));
        assert_ne!(source_key("2001:db8:1:2::a"), source_key("2001:db8:1:3::a"));
        assert_eq!(source_key("::ffff:192.0.2.42"), "ip:192.0.2.42");
        assert_eq!(source_key("192.0.2.42"), "ip:192.0.2.42");
    }

    #[test]
    fn table_stays_bounded() {
        let rl = Arc::new(RateLimiter::default());
        let now = Instant::now();
        for i in 0..MAX_ENTRIES + 50 {
            fail_at(&rl, &format!("ip:{i}"), now);
        }
        assert!(rl.lock().len() <= MAX_ENTRIES);
    }
}
