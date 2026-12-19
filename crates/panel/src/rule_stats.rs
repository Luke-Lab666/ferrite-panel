//! 防火墙逐条命中。仅累计连续样本的差值，按北京时间保留今日分时和近七日汇总。
use crate::{
    agent_client,
    auth::{AuthedUser, sha256_hex},
    changes,
    db::{Db, now_secs},
    error::ApiError,
    state::AppState,
};
use axum::{Json, extract::State};
use ferrite_proto::{
    AgentRequest, AgentResponse,
    firewall::{RuleCounter, RuleSnapshot},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use tokio::sync::{Mutex, Notify};

const KEY: &str = "firewall_rule_stats_v1";
const DAY: i64 = 86400;
fn hour(at: i64) -> i64 {
    (at + 28800).div_euclid(3600)
}

#[derive(Default, Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Count {
    packets: u64,
    bytes: u64,
}
impl Count {
    fn add(&mut self, d: Self) {
        self.packets = self.packets.saturating_add(d.packets);
        self.bytes = self.bytes.saturating_add(d.bytes);
    }
}

#[derive(Default, Clone, Copy, Serialize, Deserialize)]
struct Totals {
    input: Count,
    forward: Count,
    dnat: Count,
    seconds: u64,
}
impl Totals {
    fn add(&mut self, v: Self) {
        self.input.add(v.input);
        self.forward.add(v.forward);
        self.dnat.add(v.dnat);
        self.seconds = self.seconds.saturating_add(v.seconds);
    }
}

#[derive(Default, Serialize, Deserialize)]
struct History {
    // 只写入规则标识的摘要及计数，不保存原始规则、通信对端、端口和地址。
    rules: BTreeMap<String, BTreeMap<i64, Count>>,
    days: BTreeMap<i64, Totals>,
    hours: BTreeMap<i64, Totals>,
}

struct Live {
    counter: RuleCounter,
    quiet_since: i64,
}

#[derive(Default)]
struct Book {
    history: History,
    loaded: bool,
    dirty: bool,
    write_error: bool,
    persisted: Option<Instant>,
    checked: Option<Instant>,
    at: i64,
    generation: u64,
    simulated: bool,
    live: BTreeMap<String, Live>,
}

#[derive(Default)]
pub struct Runtime {
    book: Mutex<Book>,
    changed: AtomicBool,
    wake: Notify,
}

#[derive(Serialize)]
struct Row {
    #[serde(flatten)]
    counter: RuleCounter,
    today: Count,
    week: Count,
    idle: bool,
}

#[derive(Serialize)]
pub(crate) struct Report {
    at: i64,
    enabled: bool,
    simulated: bool,
    write_error: bool,
    hours: Vec<Totals>,
    days: Vec<Totals>,
    rows: Vec<Row>,
}

fn id(rule: &RuleCounter) -> String {
    sha256_hex(&format!("{}:{}", rule.chain, rule.tag))
}

impl Book {
    fn gap(&mut self) {
        self.checked = None;
        self.live.clear();
        self.generation = 0;
    }

    fn ingest(&mut self, s: RuleSnapshot, now: i64) {
        let h = hour(now);
        let day = h.div_euclid(24);
        let span = now - self.at;
        let previous = std::mem::take(&mut self.live);
        let rules: Vec<_> = s.rules.into_iter().map(|r| (id(&r), r)).collect();
        // 同一张表内有任一计数器倒退时，放弃整个区间，避免把不完整数据算作完整覆盖。
        let continuous = s.generation != 0
            && self.generation == s.generation
            && self.simulated == s.simulated
            && (1..=150).contains(&span)
            && previous.len() == rules.len()
            && rules.iter().all(|(key, rule)| {
                previous.get(key).is_some_and(|p| rule.packets >= p.counter.packets && rule.bytes >= p.counter.bytes)
            });
        let mut totals = Totals::default();
        self.at = now;
        self.generation = s.generation;
        self.simulated = s.simulated;
        self.checked = Some(Instant::now());
        for (key, rule) in rules {
            let mut quiet_since = now;
            if continuous {
                let old = &previous[&key];
                let packets = rule.packets - old.counter.packets;
                let bytes = rule.bytes - old.counter.bytes;
                if packets == 0 && bytes == 0 {
                    quiet_since = old.quiet_since;
                }
                let delta = Count { packets, bytes };
                if packets != 0 || bytes != 0 {
                    self.history.rules.entry(key.clone()).or_default().entry(day).or_default().add(delta);
                }
                // 仅汇总互斥的丢弃和 DNAT 首包，不叠加 MSS、放行、伪装等多次匹配。
                match (rule.chain.as_str(), rule.tag.split(' ').next().unwrap_or_default()) {
                    ("input", "default" | "invalid") => totals.input.add(delta),
                    ("forward", "default" | "invalid") => totals.forward.add(delta),
                    ("prerouting", "dnat") => totals.dnat.add(delta),
                    _ => {}
                }
            }
            self.live.insert(key, Live { counter: rule, quiet_since });
        }
        if continuous {
            totals.seconds = span as u64;
            self.history.days.entry(day).or_default().add(totals);
            self.history.hours.entry(h).or_default().add(totals);
            self.dirty = true;
        }
        let hist = &mut self.history;
        let before = (hist.days.len(), hist.hours.len(), hist.rules.len());
        hist.days.retain(|k, _| (day - 6..=day).contains(k));
        hist.hours.retain(|k, _| (day * 24..=h).contains(k));
        hist.rules.retain(|key, series| {
            series.retain(|k, _| (day - 6..=day).contains(k));
            !series.is_empty() && (self.live.is_empty() || self.live.contains_key(key))
        });
        self.dirty |= before != (hist.days.len(), hist.hours.len(), hist.rules.len());
    }

    fn report(&self) -> Report {
        let h = hour(self.at);
        let day = h.div_euclid(24);
        let mut rows = Vec::new();
        for (key, item) in &self.live {
            let mut week = Count::default();
            let mut today = Count::default();
            if let Some(series) = self.history.rules.get(key) {
                for v in series.values() {
                    week.add(*v)
                }
                today = series.get(&day).copied().unwrap_or_default();
            }
            let idle = (item.counter.tag.starts_with("open ")
                || item.counter.tag.starts_with("dnat ")
                || item.counter.tag.starts_with("v6 "))
                && self.at - item.quiet_since >= 7 * DAY;
            rows.push(Row { counter: item.counter.clone(), today, week, idle });
        }
        rows.sort_by(|a, b| a.counter.chain.cmp(&b.counter.chain).then(a.counter.tag.cmp(&b.counter.tag)));
        Report {
            at: self.at,
            enabled: !self.live.is_empty(),
            simulated: self.simulated,
            write_error: self.write_error,
            rows,
            days: (day - 6..=day).map(|k| self.history.days.get(&k).copied().unwrap_or_default()).collect(),
            hours: (day * 24..=h).map(|k| self.history.hours.get(&k).copied().unwrap_or_default()).collect(),
        }
    }

    async fn flush(&mut self, db: &Db) {
        if !self.dirty || !self.loaded {
            return;
        }
        self.persisted = Some(Instant::now());
        self.write_error = changes::store_json(db, KEY, &self.history).await.is_err();
        if self.write_error {
            tracing::warn!("规则命中历史写入失败，将在下次保存时重试")
        }
        self.dirty = self.write_error;
    }

    async fn sample(&mut self, st: &AppState) -> Result<(), ApiError> {
        if st.rule_stats.changed.swap(false, Ordering::AcqRel) {
            self.gap();
        }
        if self.checked.is_some_and(|t| t.elapsed() < Duration::from_secs(5)) {
            return Ok(());
        }
        if !self.loaded {
            self.history = changes::load_json(&st.db, KEY).await?.unwrap_or_default();
            self.loaded = true;
        }
        let request = agent_client::send(&st.cfg.agent_socket, &AgentRequest::ReadRuleStats);
        let sample = tokio::time::timeout(Duration::from_secs(5), request).await;
        match sample {
            Ok(Ok(AgentResponse::RuleStats { snapshot })) => self.ingest(snapshot, now_secs()),
            _ => {
                self.gap();
                return Err(ApiError::Conflict(
                    "暂时无法核实生效规则的计数。请检查 agent、待确认变更和内核规则。".into(),
                ));
            }
        }
        if self.persisted.is_none_or(|t| t.elapsed() >= Duration::from_secs(300)) {
            self.flush(&st.db).await
        }
        Ok(())
    }
}

pub(crate) async fn get(State(st): State<AppState>, _: AuthedUser) -> Result<Json<Report>, ApiError> {
    let mut book = st.rule_stats.book.lock().await;
    book.sample(&st).await?;
    Ok(Json(book.report()))
}

pub fn changed(st: &AppState) {
    st.rule_stats.changed.store(true, Ordering::Release);
    st.rule_stats.wake.notify_one();
}

pub fn spawn(st: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut shutdown = st.shutdown.subscribe();
        while !*shutdown.borrow() {
            let mut book = st.rule_stats.book.lock().await;
            let disabled = book.sample(&st).await.is_ok() && book.live.is_empty();
            drop(book);
            tokio::select! {
                _=shutdown.changed()=>break,
                _=st.rule_stats.wake.notified()=>{},
                _=tokio::time::sleep(Duration::from_secs(if disabled {300}else{60}))=>{},
            }
        }
        st.rule_stats.book.lock().await.flush(&st.db).await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn snapshot(generation: u64, n: u64) -> RuleSnapshot {
        let rows = [
            ("input", "default"),
            ("input", "invalid"),
            ("forward", "default"),
            ("forward", "invalid"),
            ("forward", "mss"),
            ("prerouting", "dnat tcp 8080 192.0.2.2:80"),
            ("forward", "target tcp 192.0.2.2:80"),
            ("prerouting", "dns4 udp"),
            ("input", "open udp 53"),
        ];
        RuleSnapshot {
            generation,
            simulated: false,
            rules: rows
                .into_iter()
                .map(|(chain, tag)| RuleCounter { chain: chain.into(), tag: tag.into(), packets: n, bytes: 64 * n })
                .collect(),
        }
    }
    #[test]
    fn only_contiguous_deltas_and_no_double_count() {
        let mut b = Book::default();
        b.ingest(snapshot(3, 100), 100);
        assert_eq!(b.report().days[6].input.packets, 0);
        let mut second = snapshot(3, 105);
        second.rules.reverse();
        b.ingest(second, 160);
        let r = b.report();
        assert_eq!(r.days[6].input, Count { packets: 10, bytes: 640 });
        assert_eq!(r.days[6].forward.packets, 10);
        assert_eq!(r.days[6].dnat.packets, 5);
        assert_eq!(r.hours.last().unwrap().dnat.bytes, 320);
        assert!(r.rows.iter().all(|row| row.today.packets == 5));
        b.ingest(snapshot(4, 900), 200);
        b.ingest(snapshot(4, 50), 250);
        b.ingest(snapshot(4, 150), 500);
        b.gap();
        b.ingest(snapshot(4, 300), 540);
        b.ingest(snapshot(4, 302), 600);
        let r = b.report();
        assert_eq!(r.days[6].dnat.packets, 7);
        assert_eq!(r.days[6].seconds, 120);
        assert_eq!(r.rows[0].counter.packets, 302);
    }
    #[test]
    fn local_midnight_retention_and_no_idle_false_positive() {
        let mut b = Book::default();
        let midnight = DAY * 10 - 28800;
        b.ingest(snapshot(1, 1), midnight - 100);
        b.ingest(snapshot(1, 3), midnight - 40);
        b.ingest(snapshot(1, 4), midnight + 20);
        let r = b.report();
        assert_eq!(r.hours.len(), 1);
        assert!(r.rows.iter().all(|row| row.today.packets == 1 && row.week.packets == 3 && !row.idle));
        assert_eq!(r.days[5].dnat.packets, 2);
        assert_eq!(r.days[6].dnat.packets, 1);
        let t = midnight + 20 + 7 * DAY;
        b.ingest(snapshot(1, 4), t - 60);
        // 第七天末尾仍应保留第一天的记录，跨过下一个零点才移除。
        assert!(b.report().rows.iter().all(|r| r.week.packets == 1 && !r.idle));
        for v in b.live.values_mut() {
            v.quiet_since = t - 7 * DAY;
        }
        b.ingest(snapshot(1, 4), t);
        assert!(b.report().rows.iter().all(|r| r.week.packets == 0));
        assert_eq!(b.report().rows.iter().filter(|v| v.idle).count(), 2);
        b.ingest(snapshot(1, 5), t + 60);
        assert!(b.report().rows.iter().all(|v| !v.idle));
        b.ingest(RuleSnapshot::default(), t + 120);
        assert!(!b.report().enabled);
        assert_eq!(b.report().days[6].dnat.packets, 1);
    }
    #[tokio::test]
    async fn sqlite_restart_preserves_history_without_replaying_counters() {
        let db = Db::open_memory().unwrap();
        let mut b = Book { loaded: true, ..Default::default() };
        b.ingest(snapshot(1, 10), 100);
        b.ingest(snapshot(1, 20), 160);
        b.flush(&db).await;
        let data = crate::db::get_module_state(&db, KEY).await.unwrap().unwrap();
        assert!(!data.contains("192.0.2.2") && !data.contains("8080 192"));
        let mut restart = Book { history: changes::load_json(&db, KEY).await.unwrap().unwrap(), ..Default::default() };
        restart.ingest(snapshot(1, 60), 180);
        restart.ingest(snapshot(1, 61), 240);
        assert_eq!(restart.report().days[6].dnat.packets, 11);
        assert!(restart.report().rows.iter().all(|row| row.today.packets == 11));
    }
}
