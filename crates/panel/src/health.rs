//! 资源监控复用系统采样。持续超限和恢复各通知一次，不包含设备地址、主机名和配置。
use crate::{auth::audit, bark_events::publish, bark_run::Notice, changes, metrics::Sample, state::AppState};
use ferrite_core::bark::Event;
use serde::Serialize;
use std::{
    path::Path,
    time::{Duration, Instant},
};
use tokio::process::Command;

#[derive(Serialize, Default)]
pub struct Clock {
    pub timezone: Option<String>,
    pub synchronized: Option<bool>,
    pub ntp: Option<bool>,
}

#[derive(Serialize)]
pub struct Port {
    pub name: String,
    pub state: String,
    pub speed_mbps: Option<u64>,
    pub duplex: Option<String>,
    pub mtu: Option<u64>,
    pub rx_errors: Option<u64>,
    pub tx_errors: Option<u64>,
    pub rx_dropped: Option<u64>,
    pub tx_dropped: Option<u64>,
}

#[derive(Serialize, Default, Clone, Copy)]
pub struct Storage {
    pub capacity: u64,
    pub available: u64,
}

pub(crate) async fn output(program: &str, args: &[&str]) -> Option<String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C")
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let r = tokio::time::timeout(Duration::from_secs(3), command.output()).await.ok()?.ok()?;
    if !r.status.success() || r.stdout.len() > 16384 {
        return None;
    }
    String::from_utf8(r.stdout).ok()
}

/// 仅查看系统服务状态，不调用 nginx 或读取站点文件。
pub(crate) async fn nginx_state() -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let state = output("/usr/bin/systemctl", &["show", "-p", "LoadState", "-p", "ActiveState", "nginx.service"]).await?;
    if !state.lines().any(|l| l == "LoadState=loaded") {
        return None;
    }
    match state.lines().find_map(|l| l.strip_prefix("ActiveState="))? {
        s @ ("active" | "inactive" | "failed" | "reloading" | "activating" | "deactivating") => Some(s.to_owned()),
        _ => None,
    }
}

pub async fn clock() -> Clock {
    if !cfg!(target_os = "linux") {
        return Clock::default();
    }
    let Some(s) =
        output("/usr/bin/timedatectl", &["show", "-p", "Timezone", "-p", "NTPSynchronized", "-p", "NTP"]).await
    else {
        return Clock::default();
    };
    parse_clock(&s)
}

fn parse_clock(s: &str) -> Clock {
    let get = |key: &str| s.lines().find_map(|line| line.strip_prefix(key));
    let flag = |key| match get(key) {
        Some("yes") => Some(true),
        Some("no") => Some(false),
        _ => None,
    };
    Clock {
        timezone: get("Timezone=")
            .filter(|v| v.len() <= 96 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_+/".contains(&b)))
            .map(str::to_string),
        synchronized: flag("NTPSynchronized="),
        ntp: flag("NTP="),
    }
}

fn parse_df(text: &str) -> Option<Storage> {
    let fields: Vec<_> = text.lines().nth(1)?.split_whitespace().collect();
    let capacity = fields.get(1)?.parse::<u64>().ok()?.checked_mul(1024)?;
    let available = fields.get(3)?.parse::<u64>().ok()?.checked_mul(1024)?;
    (capacity != 0 && available <= capacity).then_some(Storage { capacity, available })
}

pub async fn storage() -> Option<Storage> {
    parse_df(&output("/bin/df", &["-Pk", "/"]).await?)
}

/// 只读取内核提供的当前频率；部分硬件不公开此项。
pub fn frequency(root: &Path) -> Option<u64> {
    let mut sum = 0;
    let mut count = 0;
    for dir in std::fs::read_dir(root).ok()?.flatten().take(256) {
        let name = dir.file_name();
        if name.to_str()?.strip_prefix("cpu").and_then(|n| n.parse::<u16>().ok()).is_none() {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(dir.path().join("cpufreq/scaling_cur_freq"))
            && let Ok(khz) = text.trim().parse::<u64>()
            && (1000..=20_000_000).contains(&khz)
        {
            sum += khz;
            count += 1;
        }
    }
    (count != 0).then(|| sum / count / 1000)
}

pub fn ports(root: &Path) -> Vec<Port> {
    let mut out = Vec::new();
    let Ok(items) = std::fs::read_dir(root) else { return out };
    for entry in items.flatten().take(256) {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_string) else { continue };
        if name == "lo" || name.len() > 15 || name.chars().any(char::is_control) {
            continue;
        }
        let field = |suffix: &str| std::fs::read_to_string(path.join(suffix)).ok().map(|v| v.trim().to_string());
        let count = |suffix: &str| field(suffix)?.parse::<u64>().ok();
        let state = field("operstate")
            .filter(|v| matches!(v.as_str(), "up" | "down" | "dormant" | "lowerlayerdown" | "notpresent" | "testing"))
            .unwrap_or_else(|| "unknown".into());
        out.push(Port {
            name,
            state,
            speed_mbps: count("speed").filter(|v| *v > 0 && *v <= 10_000_000),
            duplex: field("duplex").filter(|v| matches!(v.as_str(), "full" | "half")),
            mtu: count("mtu"),
            rx_errors: count("statistics/rx_errors"),
            tx_errors: count("statistics/tx_errors"),
            rx_dropped: count("statistics/rx_dropped"),
            tx_dropped: count("statistics/tx_dropped"),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn usage(s: &Sample) -> Option<f32> {
    (s.mem_total > 0).then(|| 100.0 * s.mem_used as f32 / s.mem_total as f32)
}
pub fn disk_usage(s: Storage) -> f32 {
    100.0 * (s.capacity - s.available) as f32 / s.capacity as f32
}

#[derive(Default)]
struct Watch {
    high: bool,
    since: Option<Instant>,
}
impl Watch {
    fn change(&mut self, reading: Option<f32>, limit: f32, now: Instant) -> Option<bool> {
        let Some(value) = reading.filter(|v| v.is_finite()) else {
            self.since = None;
            return None;
        };
        let crosses = if self.high { value <= limit - 5.0 } else { value >= limit };
        if !crosses {
            self.since = None;
            return None;
        }
        let start = *self.since.get_or_insert(now);
        if now.duration_since(start) < Duration::from_secs(60) {
            return None;
        }
        self.since = None;
        self.high = !self.high;
        Some(self.high)
    }
}

const ALERT_KEY: &str = "resource_alerts";
const LIMITS: [(&str, f32); 4] = [("CPU", 90.), ("内存", 90.), ("CPU 温度", 80.), ("系统盘占用", 90.)];

async fn restore_watches(st: &AppState) -> [Watch; 4] {
    // 只保留已确认的告警，重启后重新计算连续采样时间。
    let active = changes::load_json::<[bool; 4]>(&st.db, ALERT_KEY).await.unwrap_or_default().unwrap_or_default();
    active.map(|high| Watch { high, since: None })
}

async fn observe(st: &AppState, watches: &mut [Watch; 4], readings: [Option<f32>; 4], now: Instant) {
    let mut changed = false;
    for (i, (name, limit)) in LIMITS.into_iter().enumerate() {
        if let Some(high) = watches[i].change(readings[i], limit, now) {
            changed = true;
            let (action, title) = if high {
                ("resource_failed", "资源持续超限")
            } else {
                ("resource_recovered", "资源已恢复")
            };
            let text = format!("{name} {title}，请在系统运维页查看。");
            audit(&st.db, Some("system"), action, "-", Some(text.clone())).await;
            publish(st, Event::Resources, Notice::new(&format!("resources:{i}:{high}"), title, text)).await;
        }
    }
    if changed && changes::store_json(&st.db, ALERT_KEY, &watches.each_ref().map(|w| w.high)).await.is_err() {
        tracing::warn!("无法保存资源告警状态");
    }
}

pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut end = st.shutdown.subscribe();
        let mut watches = restore_watches(&st).await;
        let mut disk = None;
        let mut number = 0;
        loop {
            tokio::select! {
                _=end.changed()=>break,
                _=tokio::time::sleep(Duration::from_secs(15))=>{}
            }
            let sample = st.metrics.latest().filter(|v| crate::changes::now_ms().abs_diff(v.ts) < 30_000);
            if number == 0 {
                disk = storage().await
            }
            number = (number + 1) % 4;
            let readings = [
                sample.as_ref().map(|s| s.cpu),
                sample.as_ref().and_then(|s| usage(s)),
                sample.as_ref().and_then(|s| s.temp_c),
                disk.map(disk_usage),
            ];
            observe(&st, &mut watches, readings, Instant::now()).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clock_accepts_systemd_flags_and_leaves_missing_values_unknown() {
        let c = parse_clock("NTP=yes\nTimezone=Asia/Shanghai\nNTPSynchronized=no\n");
        assert_eq!(c.timezone.as_deref(), Some("Asia/Shanghai"));
        assert_eq!(c.synchronized, Some(false));
        assert_eq!(c.ntp, Some(true));
        let c = parse_clock("NTP=invalid\nTimezone=unknown zone\n");
        assert!(c.timezone.is_none() && c.synchronized.is_none() && c.ntp.is_none());
    }

    #[tokio::test]
    async fn resource_transitions_survive_reload_and_only_queue_for_subscribers() {
        use serde_json::json;
        let e = crate::tests_lan::env(Duration::from_secs(10)).await;
        let cfg = json!({"enabled":true,"devices":[
            {"name":"测试一","server":"https://example.invalid","device_key":"fake-test-one","events":["resources"]},
            {"name":"测试二","server":"https://example.invalid","device_key":"fake-test-two","events":["agent"]}
        ]});
        assert_eq!(e.post("/api/bark/save", cfg).await.0, 200);
        let mut watches = restore_watches(&e.state).await;
        let start = Instant::now();
        for (seconds, value) in [(0, 90.), (60, 97.), (120, 99.), (180, 85.), (240, 82.), (300, 70.)] {
            observe(&e.state, &mut watches, [Some(value), None, None, None], start + Duration::from_secs(seconds))
                .await;
            if seconds == 60 {
                watches = restore_watches(&e.state).await;
                assert!(watches[0].high);
            }
        }
        assert!(!restore_watches(&e.state).await[0].high);
        let (_, rows) = e.get("/api/bark/history").await;
        assert_eq!(rows.as_array().unwrap().len(), 2);
        assert_eq!(rows[0]["title"], "资源已恢复");
        assert_eq!(rows[1]["title"], "资源持续超限");
        assert!(rows.as_array().unwrap().iter().all(|r| r["device"] == "测试一" && r["attempts"] == 0));
        let (_, log) = e.get("/api/logs/audit").await;
        for action in ["resource_failed", "resource_recovered"] {
            assert_eq!(log.to_string().matches(action).count(), 1);
        }
        assert!(!log.to_string().contains("fake-test"));
    }

    #[test]
    fn thresholds_need_sustained_readings_and_hysteresis() {
        let start = Instant::now();
        let at = |t| start + Duration::from_secs(t);
        let mut w = Watch::default();
        assert_eq!(w.change(Some(97.), 90., at(0)), None);
        assert_eq!(w.change(None, 90., at(55)), None);
        assert_eq!(w.change(Some(93.), 90., at(60)), None);
        assert_eq!(w.change(Some(93.), 90., at(120)), Some(true));
        assert_eq!(w.change(Some(99.), 90., at(180)), None);
        assert_eq!(w.change(Some(88.), 90., at(240)), None);
        assert_eq!(w.change(Some(81.), 90., at(280)), None);
        assert_eq!(w.change(Some(80.), 90., at(340)), Some(false));
        assert_eq!(w.change(Some(80.), 90., at(400)), None);
    }
    #[test]
    fn ports_ignore_unsupported_values_and_report_counters() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let p = root.join("lan0");
        std::fs::create_dir_all(p.join("statistics")).unwrap();
        std::fs::create_dir(root.join("lo")).unwrap();
        for (name, value) in [("speed", "-1"), ("duplex", "full"), ("operstate", "up"), ("statistics/rx_errors", "13")]
        {
            std::fs::write(p.join(name), value).unwrap();
        }
        let list = ports(root);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].speed_mbps, None);
        assert_eq!(list[0].duplex.as_deref(), Some("full"));
        assert_eq!(list[0].rx_errors, Some(13));
        assert_eq!(list[0].tx_errors, None);
    }
    #[test]
    fn clock_frequency_averages_only_valid_cores() {
        let d = tempfile::tempdir().unwrap();
        assert!(frequency(d.path()).is_none());
        for (cpu, value) in [("cpu0", "1400000"), ("cpu1", "1800000"), ("cpu2", "unknown"), ("other", "1500000")] {
            let p = d.path().join(cpu).join("cpufreq");
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("scaling_cur_freq"), value).unwrap();
        }
        assert_eq!(frequency(d.path()), Some(1600));
    }

    #[test]
    fn storage_rejects_bad_values() {
        let sample =
            parse_df("Filesystem 1024-blocks Used Available Capacity Mounted\n/dev/demo 1000 20 980 2% /").unwrap();
        assert_eq!(sample.available, 980 * 1024);
        assert!(parse_df("Header\nfs 0 0 0").is_none());
        assert!(parse_df("Header\nfs 25 1 30").is_none());
    }
}
