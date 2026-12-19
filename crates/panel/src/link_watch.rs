//! 被动观察主路由表的 IPv4 默认出口。仅保留一小时内的本地接口计数增量。
use crate::{auth::AuthedUser, db::now_secs, state::AppState};
use axum::{Json, extract::State};
use ferrite_proto::firewall::valid_iface_name;
use serde::Serialize;
use std::{collections::VecDeque, path::Path, time::Duration};

#[derive(Clone, Default)]
struct Reading {
    name: String,
    index: u64,
    drops: Option<u64>,
    errors: Option<u64>,
    carrier: Option<bool>,
}
#[derive(Clone, Serialize)]
pub struct Point {
    at: i64,
    interface: Option<String>,
    carrier: Option<bool>,
    errors: Option<u64>,
    drops: Option<u64>,
}
#[derive(Default)]
pub struct Watch {
    last: Option<Reading>,
    points: VecDeque<Point>,
}
fn default_interface(s: &str) -> Option<&str> {
    s.lines()
        .skip(1)
        .filter_map(|line| {
            let c: Vec<_> = line.split_whitespace().collect();
            if c.len() < 8
                || c[1] != "00000000"
                || c[7] != "00000000"
                || !valid_iface_name(c[0])
                || u32::from_str_radix(c[3], 16).ok()? & 1 == 0
            {
                return None;
            }
            Some((c[6].parse::<u32>().ok()?, c[0]))
        })
        .min()
        .map(|(_, name)| name)
}
fn read() -> Option<Reading> {
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    let name = default_interface(&table)?;
    let root = Path::new("/sys/class/net").join(name);
    let count = |file: &str| std::fs::read_to_string(root.join(file)).ok()?.trim().parse::<u64>().ok();
    Some(Reading {
        name: name.to_string(),
        index: count("ifindex")?,
        carrier: count("carrier").map(|v| v == 1),
        errors: count("statistics/rx_errors")?.checked_add(count("statistics/tx_errors")?),
        drops: count("statistics/rx_dropped")?.checked_add(count("statistics/tx_dropped")?),
    })
}
impl Watch {
    fn push(&mut self, at: i64, reading: Option<Reading>) {
        let mut point = Point { at, interface: None, carrier: None, errors: None, drops: None };
        if let Some(r) = &reading {
            point.interface = Some(r.name.clone());
            point.carrier = r.carrier;
            if let Some(prev) = &self.last
                && r.name == prev.name
                && r.index == prev.index
                && self.points.back().is_some_and(|p| (1..=60).contains(&(at - p.at)))
            {
                let delta = |prev: Option<u64>, v: Option<u64>| v?.checked_sub(prev?);
                point.errors = delta(prev.errors, r.errors);
                point.drops = delta(prev.drops, r.drops);
            }
        }
        self.last = reading;
        self.points.push_back(point);
        while self.points.len() > 120 || self.points.front().is_some_and(|p| p.at.abs_diff(at) >= 3600) {
            self.points.pop_front();
        }
    }
}
pub fn spawn(st: AppState) {
    if !cfg!(target_os = "linux") {
        return;
    }
    tokio::spawn(async move {
        let mut stop = st.shutdown.subscribe();
        loop {
            let r = tokio::task::spawn_blocking(read).await.unwrap_or_default();
            st.quality.links.lock().await.push(now_secs(), r);
            tokio::select! {
                _=stop.changed()=>break,
                _=tokio::time::sleep(Duration::from_secs(30))=>{}
            }
        }
    });
}
pub async fn history(State(st): State<AppState>, _: AuthedUser) -> Json<VecDeque<Point>> {
    Json(st.quality.links.lock().await.points.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn main_route_prefers_lowest_metric_and_rejects_nondefault() {
        let table = "header\nbr-lan 00000000 0 0001 0 0 1 00FFFFFF\nwan0 00000000 0 0003 0 0 30 00000000\npppoe-wan 00000000 0 0001 0 0 4 00000000";
        assert_eq!(default_interface(table), Some("pppoe-wan"));
        assert!(default_interface("header\n../a 00000000 0 0003 0 0 1 00000000").is_none());
    }
    #[test]
    fn no_synthetic_deltas_on_reset_outage_or_interface_change() {
        let mut w = Watch::default();
        let r = |index, drops| Some(Reading { name: "wan0".into(), index, drops: Some(drops), ..Default::default() });
        for (t, reading, expected) in [
            (0, r(1, 10), None),
            (30, r(1, 15), Some(5)),
            (60, r(1, 2), None),
            (90, r(2, 51), None),
            (120, None, None),
            (150, r(2, 98), None),
        ] {
            w.push(t, reading);
            assert_eq!(w.points.back().unwrap().drops, expected);
        }
        for i in 6..200 {
            w.push(i * 30, r(2, 98));
        }
        assert_eq!(w.points.len(), 120);
        assert_eq!(w.points.back().unwrap().drops, Some(0));
    }
}
