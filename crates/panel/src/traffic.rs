//! 局域网设备身份与历史。只使用内核邻居、网桥端口和有效租约，不探测终端。
//! 每次比较相邻样本，重载、换主或中断后重建基线，避免历史流量转记新设备。
use crate::{
    agent_client,
    db::{Db, now_secs},
    error::ApiError,
    state::AppState,
};
use ferrite_proto::{
    AgentRequest, AgentResponse, DhcpLease,
    traffic::{Bytes, Snapshot, valid_mac},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::IpAddr,
    time::Duration,
};
use time::OffsetDateTime;
use tokio::sync::Mutex;

const LIMIT: usize = 512;
const DAYS: i64 = 400;
const UNKNOWN: &str = "unassigned";
const INTERVAL: u64 = 15;
const OFFLINE: i64 = 180;

// 报表按自然日归档，使用固定的北京时间，浏览器时区变化不移动历史用量。
fn day(t: i64) -> i64 {
    (t + 28800).div_euclid(86400)
}
fn label(day: i64) -> String {
    OffsetDateTime::from_unix_timestamp(day * 86400).expect("系统日期").date().to_string()
}
fn add(sum: &mut Bytes, b: &Bytes) {
    sum.up = sum.up.saturating_add(b.up);
    sum.down = sum.down.saturating_add(b.down);
}
fn active(b: &Bytes) -> bool {
    b.up != 0 || b.down != 0
}

#[derive(Default, Serialize, Deserialize, Clone)]
struct Identity {
    pub alias: String,
    pub hostname: Option<String>,
    pub last_seen: Option<i64>,
    pub events: VecDeque<Event>,
    observed: i64,
    online: Option<bool>,
}
#[derive(Serialize, Deserialize, Clone)]
struct Event {
    at: i64,
    online: bool,
}

#[derive(Default)]
struct Station {
    identity: Identity,
    // 当前租约缺少名称时仍保留同一 MAC 上次上报的名称。来源标记不落盘。
    named_lease: bool,
    // 未授权统计时，冻结可持久化的身份。实时租约和活动只影响当前内存视图。
    frozen: Option<Identity>,
    addresses: BTreeSet<IpAddr>,
    port: Option<String>,
    rates: Bytes,
    days: BTreeMap<i64, Bytes>,
    dirty: BTreeSet<i64>,
    changed: bool,
    silent_since: Option<i64>,
    observed_live: bool,
}
impl Station {
    fn recording(&mut self, enabled: bool) {
        if !enabled {
            self.frozen.get_or_insert_with(|| self.identity.clone());
        } else if let Some(original) = self.frozen.take() {
            // 开启时重建实时状态，不把此前关闭期间的上下线、主机名补写入库。
            self.identity = original;
            self.silent_since = None;
            self.observed_live = false;
        }
    }

    fn observe(&mut self, now: i64, seen: bool) {
        let current = if seen {
            self.silent_since = None;
            self.observed_live = true;
            self.identity.last_seen = Some(now);
            self.identity.observed = now;
            Some(true)
        } else if self.identity.last_seen.is_some() && now - *self.silent_since.get_or_insert(now) >= OFFLINE {
            Some(false)
        } else {
            None
        };
        if let Some(up) = current {
            if self.identity.online != Some(up) {
                self.identity.events.push_front(Event { at: now, online: up });
                self.identity.events.truncate(32);
                self.identity.online = current;
                self.changed |= self.frozen.is_none();
            }
            self.changed |= up && self.frozen.is_none();
        }
    }
    fn accumulate(&mut self, now: i64, b: &Bytes, secs: u64) {
        if !active(b) {
            return;
        }
        let d = day(now);
        self.dirty.insert(d);
        add(self.days.entry(d).or_default(), b);
        self.rates = Bytes { up: b.up / secs, down: b.down / secs };
    }
}

#[derive(Default)]
pub struct Book {
    stations: BTreeMap<String, Station>,
    last: Option<i64>,
    wan: Option<String>,
    generation: u64,
    previous: BTreeMap<IpAddr, Bytes>,
    owners: BTreeMap<IpAddr, String>,
    unavailable: bool,
    truncated: bool,
    persisted: Option<i64>,
    pub storage_error: bool,
}
#[derive(Default)]
pub struct Runtime {
    pub book: Mutex<Book>,
    pub disabled: bool,
}

impl Book {
    fn station(&mut self, mac: &str) -> Option<&mut Station> {
        if !self.stations.contains_key(mac) && self.stations.len() >= LIMIT && mac != UNKNOWN {
            self.truncated = true;
            return None;
        }
        let station = self.stations.entry(mac.into()).or_default();
        station.recording(self.wan.is_some());
        Some(station)
    }

    fn gap(&mut self) {
        self.unavailable = true;
        self.previous.clear();
        self.owners.clear();
        for row in self.stations.values_mut() {
            row.silent_since = None;
            row.observed_live = false;
            row.rates = Bytes::default();
        }
    }

    pub fn ingest(&mut self, s: Snapshot, leases: Vec<DhcpLease>, now: i64) {
        let span = now - self.last.unwrap_or(now);
        let continuous = !self.unavailable && (1..=60).contains(&span);
        let compare =
            continuous && s.generation > 0 && self.generation == s.generation && self.wan == s.wan && s.wan.is_some();
        let cutoff = day(now) - DAYS + 1;
        self.wan = s.wan;
        self.stations.retain(|key, v| {
            v.recording(self.wan.is_some());
            key == UNKNOWN
                || !v.identity.alias.is_empty()
                || day(v.identity.observed) >= cutoff
                || v.days.last_key_value().is_some_and(|(d, _)| *d >= cutoff)
        });
        for row in self.stations.values_mut() {
            row.rates = Bytes::default();
            row.named_lease = false;
            row.port = None;
            row.addresses.clear();
            if !continuous {
                row.silent_since = None;
                row.observed_live = false;
            }
            while row.days.first_key_value().is_some_and(|(d, _)| *d < cutoff) {
                row.days.pop_first();
            }
        }
        self.truncated = s.truncated;
        let mut map = BTreeMap::new();
        let mut conflicting = BTreeSet::new();
        let mut seen = BTreeSet::new();
        // 已过期租约不参与归属。租约与邻居不一致时宁可计入未归属。
        for l in leases.into_iter().take(1024) {
            let mac = l.mac.to_ascii_lowercase();
            let Ok(ip) = l.ip.parse::<IpAddr>() else { continue };
            if !valid_mac(&mac) || (l.expires_unix != 0 && l.expires_unix <= now) {
                continue;
            }
            if let Some(row) = self.station(&mac) {
                if row.identity.observed == 0 || now - row.identity.observed > 86400 {
                    row.identity.observed = now;
                    row.changed |= row.frozen.is_none();
                }
                if let Some(name) = l.hostname.filter(|s| !s.is_empty()) {
                    row.named_lease = true;
                    if row.identity.hostname.as_ref() != Some(&name) {
                        row.identity.hostname = Some(name);
                        row.changed |= row.frozen.is_none();
                    }
                }
                row.addresses.insert(ip);
                if map.insert(ip, mac.clone()).is_some_and(|old| old != mac) {
                    conflicting.insert(ip);
                }
            }
        }
        for n in s.neighbors.into_iter().take(2048) {
            let mac = n.mac.to_ascii_lowercase();
            if !valid_mac(&mac) {
                continue;
            }
            if let Some(row) = self.station(&mac) {
                if row.identity.observed == 0 {
                    row.identity.observed = now;
                    row.changed |= row.frozen.is_none();
                }
                row.addresses.insert(n.ip);
                if n.port.is_some() {
                    row.port = n.port;
                }
                if n.reachable {
                    seen.insert(mac.clone());
                }
                if map.insert(n.ip, mac.clone()).is_some_and(|old| old != mac) {
                    conflicting.insert(n.ip);
                }
            }
        }
        for ip in conflicting {
            map.remove(&ip);
        }
        let mut current = BTreeMap::new();
        let mut totals = BTreeMap::<String, Bytes>::new();
        if self.wan.is_some() {
            for c in s.counters.into_iter().take(4096) {
                if compare {
                    let old = self.previous.get(&c.ip).cloned().unwrap_or_default();
                    let delta =
                        Bytes { up: c.bytes.up.saturating_sub(old.up), down: c.bytes.down.saturating_sub(old.down) };
                    let owner = map.get(&c.ip).filter(|m| {
                        self.owners.get(&c.ip) == Some(m)
                            || !self.previous.contains_key(&c.ip) && !self.owners.contains_key(&c.ip)
                    });
                    let key = owner.map(String::as_str).unwrap_or(UNKNOWN);
                    if active(&delta) {
                        add(totals.entry(key.to_owned()).or_default(), &delta);
                    }
                }
                current.insert(c.ip, c.bytes);
            }
        }
        for (mac, b) in totals {
            if let Some(row) = self.station(&mac) {
                row.accumulate(now, &b, span as u64);
                seen.insert(mac);
            }
        }
        for (mac, row) in &mut self.stations {
            if mac != UNKNOWN {
                if !self.truncated || seen.contains(mac) {
                    row.observe(now, seen.contains(mac));
                } else {
                    row.silent_since = None;
                }
            }
        }
        self.owners = map;
        self.previous = current;
        self.last = Some(now);
        self.generation = s.generation;
        self.unavailable = false;
    }

    pub fn alias(&self, mac: &str) -> Option<&str> {
        self.stations.get(mac).map(|s| s.identity.alias.as_str())
    }
    pub fn rename(&mut self, mac: &str, value: String) -> bool {
        let Some(r) = self.stations.get_mut(mac) else { return false };
        if let Some(original) = &mut r.frozen {
            original.alias.clone_from(&value);
        }
        r.identity.alias = value;
        r.changed = true;
        true
    }
    pub fn policy_usage(
        &self,
        config: &ferrite_proto::policy::Config,
        now: i64,
        require_known: bool,
    ) -> Result<Vec<String>, ApiError> {
        if !config.enabled() {
            return Ok(Vec::new());
        }
        if self.unavailable
            || self.truncated
            || self.storage_error
            || self.wan.as_ref() != Some(&config.wan)
            || self.last.is_none_or(|t| now.abs_diff(t) > 60)
        {
            return Err(ApiError::Conflict("出口统计未就绪、记录不完整或采样过期".into()));
        }
        let today = day(now);
        let first = today - i64::from(OffsetDateTime::from_unix_timestamp(today * 86400).unwrap().day()) + 1;
        let mut exceeded = Vec::new();
        for rule in &config.rules {
            let Some(row) = self.stations.get(&rule.mac) else {
                if require_known {
                    return Err(ApiError::Conflict("设备不在局域网记录中".into()));
                }
                continue;
            };
            if let Some(q) = &rule.quota {
                let start = if q.monthly { first } else { today };
                let used =
                    row.days.range(start..=today).fold(0u64, |n, (_, b)| n.saturating_add(b.down).saturating_add(b.up));
                if used >= u64::from(q.mib) * 1024 * 1024 {
                    exceeded.push(rule.mac.clone());
                }
            }
        }
        Ok(exceeded)
    }
    fn fresh(&self, now: i64) -> bool {
        !self.unavailable && self.last.is_some_and(|last| (0..=60).contains(&(now - last)))
    }
    /// 路由状态只需要采样质量和出口，不复制设备身份或逐日用量。
    pub fn summary(&self, now: i64) -> serde_json::Value {
        serde_json::json!({"wan":self.wan,"fresh":self.fresh(now),"truncated":self.truncated,"storage_error":self.storage_error})
    }
    pub fn report(&self, now: i64) -> serde_json::Value {
        let d = day(now);
        let date = label(d);
        let start = d - i64::from(OffsetDateTime::from_unix_timestamp(d * 86400).unwrap().day()) + 1;
        let fresh = self.fresh(now);
        let mut rows = Vec::new();
        for (mac, row) in &self.stations {
            let mut month = Bytes::default();
            for (_, b) in row.days.range(start..=d) {
                add(&mut month, b);
            }
            let online = if !fresh
                || !row.observed_live && row.identity.online == Some(true)
                || self.truncated && row.silent_since.is_none() && row.identity.last_seen != self.last
            {
                None
            } else {
                row.identity.online
            };
            rows.push(serde_json::json!({
                "mac":mac,"alias":row.identity.alias,"hostname":row.identity.hostname,"online":online,
                "named_lease":fresh && row.named_lease,
                "last_seen":row.identity.last_seen,"port":row.port,"addresses":row.addresses,
                "rate":if fresh && self.wan.is_some(){Some(&row.rates)}else{None},
                "today":row.days.get(&d).cloned().unwrap_or_default(),"month":month,
            }));
        }
        serde_json::json!({"date":date,"wan":self.wan,"last":self.last,"fresh":fresh,"truncated":self.truncated,
            "storage_error":self.storage_error,"rows":rows})
    }
    pub fn history(&self, mac: Option<&str>, now: i64) -> Option<serde_json::Value> {
        let mut days = BTreeMap::<String, Bytes>::new();
        let mut months = BTreeMap::<String, Bytes>::new();
        let today = day(now);
        let mut events = None;
        if let Some(key) = mac {
            events = Some(&self.stations.get(key)?.identity.events);
        }
        let mut sums = BTreeMap::<i64, Bytes>::new();
        for (k, row) in &self.stations {
            if mac.is_some_and(|m| m != k) {
                continue;
            }
            for (d, b) in row.days.range((today - DAYS + 1)..=today) {
                add(sums.entry(*d).or_default(), b);
            }
        }
        for (d, b) in sums {
            let date = label(d);
            add(months.entry(date[..7].to_string()).or_default(), &b);
            if d > today - 31 {
                days.insert(date, b);
            }
        }
        let date = OffsetDateTime::from_unix_timestamp(today * 86400).unwrap();
        let floor = match date.month() as u8 {
            12 => format!("{}-01", date.year()),
            m => format!("{}-{:02}", date.year() - 1, m + 1),
        };
        months.retain(|m, _| *m >= floor);
        Some(serde_json::json!({"days":days,"months":months,"events":events}))
    }

    pub async fn restore(db: &Db) -> Result<Self, ApiError> {
        db.call(|c| {
            let mut book = Book::default();
            let mut q = c.prepare("SELECT mac,info FROM device_info ORDER BY mac LIMIT 513")?;
            for row in q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
                let (mac, raw) = row?;
                let identity: Identity = serde_json::from_str(&raw).map_err(|_| rusqlite::Error::InvalidQuery)?;
                book.stations.insert(mac, Station { identity, ..Default::default() });
            }
            let mut q = c.prepare("SELECT mac,day,up,down FROM device_daily WHERE day>=?1")?;
            let mut rs = q.query([day(now_secs()) - DAYS + 1])?;
            while let Some(r) = rs.next()? {
                if let Some(st) = book.stations.get_mut(&r.get::<_, String>(0)?) {
                    st.days.insert(
                        r.get(1)?,
                        Bytes { up: r.get::<_, i64>(2)?.max(0) as u64, down: r.get::<_, i64>(3)?.max(0) as u64 },
                    );
                }
            }
            Ok(book)
        })
        .await
    }

    pub async fn flush(&mut self, db: &Db, now: i64) -> Result<(), ApiError> {
        let prune = self.persisted.is_none_or(|t| day(t) != day(now));
        let mut updates = Vec::new();
        let mut days = Vec::new();
        for (mac, r) in &self.stations {
            if r.changed || !r.dirty.is_empty() {
                let stored = r.frozen.as_ref().unwrap_or(&r.identity);
                updates.push((mac.clone(), serde_json::to_string(stored).unwrap()));
            }
            for d in &r.dirty {
                if let Some(b) = r.days.get(d) {
                    days.push((mac.clone(), *d, b.clone()));
                }
            }
        }
        if !prune && updates.is_empty() && days.is_empty() {
            self.persisted = Some(now);
            return Ok(());
        }
        let keys = self.stations.keys().cloned().collect::<Vec<_>>();
        const SAVE_INFO: &str = "INSERT INTO device_info(mac,info) VALUES(?1,?2)
               ON CONFLICT(mac) DO UPDATE SET info=excluded.info";
        const SAVE_DAY: &str = "INSERT INTO device_daily(mac,day,up,down) VALUES(?1,?2,?3,?4)
               ON CONFLICT(mac,day) DO UPDATE SET up=excluded.up,down=excluded.down";
        let result = db
            .call(move |c| {
                let tx = c.transaction()?;
                if prune {
                    tx.execute("DELETE FROM device_daily WHERE day<?1", [day(now) - DAYS + 1])?;
                    let keep = serde_json::to_string(&keys).unwrap();
                    tx.execute("DELETE FROM device_info WHERE mac NOT IN (SELECT value FROM json_each(?1))", [keep])?;
                }
                for (mac, info) in updates {
                    tx.prepare_cached(SAVE_INFO)?.execute((mac, info))?;
                }
                for (mac, d, b) in days {
                    let bytes = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
                    tx.prepare_cached(SAVE_DAY)?.execute((mac, d, bytes(b.up), bytes(b.down)))?;
                }
                tx.commit()
            })
            .await;
        self.storage_error = result.is_err();
        result?;
        for r in self.stations.values_mut() {
            r.changed = false;
            r.dirty.clear();
        }
        self.persisted = Some(now);
        Ok(())
    }
    pub async fn clear(&mut self, db: &Db, now: i64) -> Result<(), ApiError> {
        db.call(|c| c.execute("DELETE FROM device_daily", [])).await?;
        for r in self.stations.values_mut() {
            r.days.clear();
            r.dirty.clear();
            r.rates = Bytes::default();
        }
        self.previous.clear();
        self.generation = 0;
        self.persisted = Some(now);
        Ok(())
    }
}

pub async fn refresh(st: &AppState) {
    let req = |q| async move { agent_client::send(&st.cfg.agent_socket, &q).await };
    let result = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(req(AgentRequest::ReadTraffic), req(AgentRequest::ReadLeases))
    })
    .await;
    let now = now_secs();
    let mut book = st.traffic.book.lock().await;
    match result {
        Ok((Ok(AgentResponse::Traffic { snapshot }), Ok(AgentResponse::Leases { leases }))) => {
            book.ingest(*snapshot, leases, now)
        }
        _ => book.gap(),
    }
    if book.persisted.is_none_or(|t| now.abs_diff(t) >= 300) && book.flush(&st.db, now).await.is_err() {
        tracing::warn!("设备统计写入失败");
    }
}

pub fn spawn(st: AppState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if st.traffic.disabled {
            return;
        }
        let mut end = st.shutdown.subscribe();
        loop {
            if *end.borrow() {
                break;
            }
            refresh(&st).await;
            crate::api_policy::tick(&st).await;
            tokio::select! {
                _=end.changed()=>break,
                _=tokio::time::sleep(Duration::from_secs(INTERVAL))=>{}
            }
        }
        if st.traffic.book.lock().await.flush(&st.db, now_secs()).await.is_err() {
            tracing::warn!("退出时未能完成设备统计写入");
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrite_proto::traffic::{Counter, Neighbor};
    const A: &str = "02:00:00:00:00:01";
    const B: &str = "02:00:00:00:00:02";
    fn sample(mac: &str, n: u64) -> Snapshot {
        let mut s = Snapshot { wan: Some("wan0".into()), generation: 1, ..Default::default() };
        for ip in ["192.0.2.5", "2001:db8::5"] {
            let ip = ip.parse().unwrap();
            s.neighbors.push(Neighbor { mac: mac.into(), ip, port: Some("lan0".into()), reachable: true });
            s.counters.push(Counter { ip, bytes: Bytes { up: n, down: n * 2 } });
        }
        s
    }
    #[test]
    fn missing_or_expired_names_do_not_erase_or_transfer_identity() {
        let mut b = Book::default();
        let mut lease = DhcpLease { mac: A.into(), ip: "192.0.2.5".into(), hostname: Some("TV_1".into()), expires_unix: 0 };
        b.ingest(sample(A, 1), vec![lease.clone()], 100);
        assert_eq!(b.report(100)["rows"][0]["named_lease"], true);
        assert_eq!(b.report(161)["rows"][0]["named_lease"], false);
        lease.hostname = None;
        b.ingest(sample(A, 2), vec![lease.clone()], 115);
        assert_eq!(b.report(115)["rows"][0]["named_lease"], false);
        assert_eq!(b.stations[A].identity.hostname.as_deref(), Some("TV_1"));
        lease.hostname = Some("expired".into());
        lease.expires_unix = 129;
        b.ingest(sample(B, 3), vec![lease.clone()], 130);
        assert!(b.stations[B].identity.hostname.is_none());
        assert_eq!(b.stations[A].identity.hostname.as_deref(), Some("TV_1"));
        lease.hostname = Some("new-name".into());
        lease.expires_unix = 0;
        b.ingest(sample(A, 4), vec![lease], 145);
        assert_eq!(b.stations[A].identity.hostname.as_deref(), Some("new-name"));
    }

    #[test]
    fn dual_stack_counts_only_deltas_and_detaches_reassigned_addresses() {
        let mut b = Book::default();
        b.ingest(sample(A, 1000), vec![], 1000);
        b.ingest(sample(A, 1030), vec![], 1015);
        assert_eq!(b.stations.len(), 1);
        assert_eq!(b.stations[A].rates, Bytes { up: 4, down: 8 });
        assert_eq!(b.stations[A].addresses.len(), 2);
        b.ingest(sample(B, 1100), vec![], 1030);
        assert_eq!(b.stations[UNKNOWN].days[&0].up, 140);
        assert!(b.stations[B].days.is_empty());
        b.ingest(sample(B, 1200), vec![], 1045);
        assert_eq!(b.stations[B].days[&0].down, 400);
        assert_eq!(b.stations[A].days[&0].up, 60);
    }
    #[test]
    fn gaps_resets_and_reloads_never_count_prior_usage() {
        let mut b = Book::default();
        b.ingest(sample(A, 800), vec![], 100);
        b.ingest(sample(A, 2), vec![], 115);
        let mut s = sample(A, 1000);
        s.generation = 2;
        b.ingest(s, vec![], 130);
        b.gap();
        assert_eq!(b.report(131)["fresh"], false);
        b.ingest(sample(A, 1500), vec![], 145);
        b.ingest(sample(A, 1600), vec![], 270);
        assert!(b.stations[A].days.is_empty());
        b.ingest(sample(A, 1620), vec![], 285);
        assert_eq!(b.stations[A].days[&0].up, 40);
    }
    #[test]
    fn lease_is_not_presence_and_conflict_is_unassigned() {
        let mut b = Book::default();
        let l = DhcpLease { mac: B.into(), ip: "192.0.2.5".into(), hostname: None, expires_unix: 0 };
        for t in [100, 115] {
            b.ingest(sample(A, t as u64), vec![l.clone()], t);
        }
        assert_eq!(b.stations[B].identity.online, None);
        assert_eq!(b.stations[A].days[&0].up, 15);
        assert_eq!(b.stations[UNKNOWN].days[&0].up, 15);
        for t in (130..=310).step_by(15) {
            // 仅设备暂时没有活动，统计出口依然生效。
            let idle = Snapshot { wan: Some("wan0".into()), generation: 1, ..Default::default() };
            b.ingest(idle, vec![l.clone()], t);
        }
        assert_eq!(b.stations[A].identity.online, Some(false));
        b.ingest(sample(A, 1000), vec![], 325);
        assert_eq!(b.stations[A].identity.events.iter().map(|e| e.online).collect::<Vec<_>>(), vec![true, false, true]);
        assert!(b.stations[B].identity.events.is_empty());
    }
    #[tokio::test]
    async fn persisted_alias_history_and_clear_do_not_replay_counters() {
        let db = Db::open_memory().unwrap();
        let mut b = Book::default();
        let now = now_secs();
        b.ingest(sample(A, 10), vec![], now - 15);
        b.ingest(sample(A, 40), vec![], now);
        b.rename(A, "手机".into());
        b.flush(&db, now).await.unwrap();
        let mut b = Book::restore(&db).await.unwrap();
        assert_eq!(b.alias(A), Some("手机"));
        b.ingest(sample(A, 500), vec![], now + 15);
        assert_eq!(b.stations[A].days[&day(now)].up, 60);
        assert_eq!(b.stations[A].identity.events.len(), 1);
        b.clear(&db, now + 15).await.unwrap();
        b.ingest(sample(A, 550), vec![], now + 30);
        assert!(b.stations[A].days.is_empty());
        let c = Book::restore(&db).await.unwrap();
        assert_eq!(c.alias(A), Some("手机"));
        assert!(c.stations[A].days.is_empty());
    }
    #[tokio::test]
    async fn disabled_accounting_keeps_only_explicit_aliases_and_existing_history() {
        let db = Db::open_memory().unwrap();
        let mut book = Book::default();
        let now = now_secs();
        let lease = DhcpLease {
            mac: A.into(), ip: "192.0.2.5".into(), hostname: Some("private-device".into()), expires_unix: 0,
        };
        let mut off = sample(A, 0);
        off.wan = None;
        off.generation = 0;
        book.ingest(off.clone(), vec![lease.clone()], now);
        assert!(book.stations[A].identity.last_seen.is_some());
        book.flush(&db, now).await.unwrap();
        assert!(Book::restore(&db).await.unwrap().stations.is_empty());
        assert!(book.rename(A, "保留的别名".into()));
        book.flush(&db, now).await.unwrap();
        let restored = Book::restore(&db).await.unwrap();
        assert_eq!(restored.alias(A), Some("保留的别名"));
        let info = &restored.stations[A].identity;
        assert!(info.events.is_empty() && info.hostname.is_none() && info.last_seen.is_none());

        book.ingest(sample(A, 0), vec![], now + 15);
        book.ingest(sample(A, 100), vec![], now + 30);
        // 计数关闭之前的尚未写入用量必须保留，关闭期间的后续活动不落盘。
        book.ingest(off, vec![lease], now + 45);
        book.rename(A, "新别名".into());
        book.flush(&db, now + 45).await.unwrap();
        let restored = Book::restore(&db).await.unwrap();
        let record = &restored.stations[A];
        assert_eq!(record.identity.alias, "新别名");
        assert_eq!(record.identity.last_seen, Some(now + 30));
        assert_eq!(record.identity.events.front().unwrap().at, now + 15);
        assert_eq!(record.days[&day(now + 30)].up, 200);
        assert!(record.identity.hostname.is_none());
    }

    #[test]
    fn time_buckets_rotation_and_bounds() {
        let mut b = Book::default();
        let midnight = OffsetDateTime::from_unix_timestamp(0).unwrap().unix_timestamp() + 86400 * 21000 - 28800;
        for n in 0..=420 {
            let t = midnight + n * 86400;
            b.ingest(sample(A, 100), vec![], t - 15);
            b.ingest(sample(A, 120), vec![], t);
        }
        let t = midnight + 420 * 86400;
        let report = b.history(None, t).unwrap();
        assert_eq!(report["days"].as_object().unwrap().len(), 31);
        assert_eq!(report["months"].as_object().unwrap().len(), 12);
        assert_eq!(b.stations[A].days.len(), 400);
        assert_eq!(b.report(t)["rows"][0]["today"]["up"], 40);
        assert_eq!(day(midnight - 1) + 1, day(midnight));
        assert!(b.history(Some(B), t).is_none());
    }
}
