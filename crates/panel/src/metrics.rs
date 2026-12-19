//! 系统指标采样：CPU、内存、负载、网卡流量，每秒一次。
//!
//! 采样线程把结果放进“最近 120 秒”的环形历史，并广播给所有 SSE 订阅者。
//! 新打开页面的人先拿到历史，曲线不会从空白开始。
//! 只读系统信息，不改动任何系统配置。

use std::{
    collections::{HashMap, VecDeque},
    ffi::OsString,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use sysinfo::{Components, Networks, System};
use tokio::sync::broadcast;

/// 历史窗口：保留最近 120 个点（每秒 1 个）
pub const HISTORY_LEN: usize = 120;
const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
/// 温度读取相对较慢，每 5 秒读一次
const TEMP_EVERY_N_TICKS: u64 = 5;

/// 单个网卡在某一秒的流量。
#[derive(Debug, Clone, Serialize)]
pub struct IfaceSample {
    pub name: String,
    /// 接收速率，字节/秒
    pub rx_bytes_per_sec: u64,
    /// 发送速率，字节/秒
    pub tx_bytes_per_sec: u64,
    /// 开机以来累计接收字节数
    pub rx_total: u64,
    /// 开机以来累计发送字节数
    pub tx_total: u64,
}

/// 某一秒的整机快照。
#[derive(Debug, Clone, Serialize)]
pub struct Sample {
    /// 毫秒时间戳
    pub ts: i64,
    /// 总 CPU 使用率，0~100
    pub cpu: f32,
    /// 每个核心的使用率，0~100
    pub cpu_cores: Vec<f32>,
    pub mem_used: u64,
    pub mem_total: u64,
    pub swap_used: u64,
    pub swap_total: u64,
    /// 1 / 5 / 15 分钟平均负载
    pub load: [f64; 3],
    /// 开机时长，秒
    pub uptime: u64,
    /// CPU 温度（摄氏度），读不到时为 null
    pub temp_c: Option<f32>,
    /// 非回环网卡，按名字排序
    pub ifaces: Vec<IfaceSample>,
}

/// 不会变化（或极少变化）的机器信息。
#[derive(Debug, Clone, Serialize)]
pub struct HostInfo {
    pub hostname: Option<String>,
    pub os: Option<String>,
    pub kernel: Option<String>,
    pub arch: String,
    pub cpu_brand: String,
    pub cpu_cores: usize,
    pub mem_total: u64,
    pub version: &'static str,
}

pub struct Metrics {
    tx: broadcast::Sender<Arc<Sample>>,
    history: Mutex<VecDeque<Arc<Sample>>>,
    info: HostInfo,
}

impl Metrics {
    pub fn new() -> Arc<Self> {
        let (tx, _) = broadcast::channel(16);
        Arc::new(Self { tx, history: Mutex::new(VecDeque::with_capacity(HISTORY_LEN)), info: collect_host_info() })
    }

    pub fn info(&self) -> &HostInfo {
        &self.info
    }

    /// 记录一个新样本并广播。历史与广播在同一把锁内完成，订阅者不会漏点或重复。
    pub fn publish(&self, sample: Sample) {
        let sample = Arc::new(sample);
        let mut history = self.history.lock().unwrap_or_else(|p| p.into_inner());
        if history.len() == HISTORY_LEN {
            history.pop_front();
        }
        history.push_back(sample.clone());
        let _ = self.tx.send(sample); // 没有订阅者时 send 会返回 Err，这是正常的
    }

    /// 运维状态和告警复用最近样本，避免再启动一套采样器。
    pub fn latest(&self) -> Option<Arc<Sample>> {
        self.history.lock().unwrap_or_else(|p| p.into_inner()).back().cloned()
    }

    /// 订阅：返回当前历史 + 之后的实时样本。
    pub fn subscribe(&self) -> (Vec<Arc<Sample>>, broadcast::Receiver<Arc<Sample>>) {
        let history = self.history.lock().unwrap_or_else(|p| p.into_inner());
        (history.iter().cloned().collect(), self.tx.subscribe())
    }
}

/// 由累计计数器算速率（字节/秒）。计数器回绕或被重置时返回 0，而不是巨大的假数值。
pub fn rate_per_sec(prev: u64, cur: u64, secs: f64) -> u64 {
    if cur < prev || secs <= 0.0 {
        return 0;
    }
    ((cur - prev) as f64 / secs).round() as u64
}

fn now_millis() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn collect_host_info() -> HostInfo {
    let mut sys = System::new().ok();
    if let Some(s) = sys.as_mut() {
        s.refresh_cpu_usage();
        s.refresh_memory();
    }
    let (cpu_brand, cpu_cores, mem_total) = sys
        .as_ref()
        .map(|s| (s.cpus().first().map(|c| c.brand().to_string()).unwrap_or_default(), s.cpus().len(), s.total_memory()))
        .unwrap_or_default();
    HostInfo {
        hostname: System::host_name().ok(),
        os: System::long_os_version().ok(),
        kernel: System::kernel_version().ok(),
        arch: System::cpu_arch(),
        cpu_brand,
        cpu_cores,
        mem_total,
        version: ferrite_core::VERSION,
    }
}

/// 回环网卡不展示
fn is_loopback(name: &str) -> bool {
    name == "lo" || name.starts_with("lo0")
}

/// CPU 温度：取名字里带 core / cpu / package / soc 的传感器中最高的一个。
fn read_cpu_temp(components: &mut Components) -> Option<f32> {
    components.refresh(false);
    components
        .iter()
        .filter(|c| {
            let l = c.label().to_lowercase();
            ["core", "cpu", "package", "soc"].iter().any(|k| l.contains(k))
        })
        .filter_map(|c| c.temperature())
        .filter(|t| t.is_finite() && *t > 0.0)
        .reduce(f32::max)
}

/// 启动采样线程（独立线程，避免阻塞 Tokio）。
pub fn spawn_sampler(metrics: Arc<Metrics>) {
    let spawned = std::thread::Builder::new().name("ferrite-sampler".into()).spawn(move || run_sampler(&metrics));
    if let Err(e) = spawned {
        tracing::error!("无法启动采样线程: {e}");
    }
}

// 网桥与容器接口会反复创建和删除。只保留本轮仍存在的接口，避免同名重建时沿用旧计数。
fn retain_interfaces<T>(previous: &mut HashMap<OsString, (u64, u64)>, current: &HashMap<OsString, T>) {
    previous.retain(|name, _| current.contains_key(name));
}

fn run_sampler(metrics: &Metrics) {
    let (Ok(mut sys), Ok(mut networks)) = (System::new(), Networks::new_with_refreshed_list()) else {
        tracing::error!("系统信息不可用，概览页将没有数据");
        return;
    };
    let mut components = Components::new().ok();

    // 上一次的累计计数，用来算速率
    let mut prev: HashMap<OsString, (u64, u64)> =
        networks.iter().map(|(n, d)| (n.clone(), (d.total_received(), d.total_transmitted()))).collect();
    let mut prev_at = Instant::now();
    sys.refresh_cpu_usage(); // CPU 使用率需要先刷新一次作为基线
    let mut temp_c: Option<f32> = None;
    let mut tick: u64 = 0;
    let start = Instant::now();

    loop {
        // 按固定节拍睡眠，避免采样耗时累积造成漂移
        tick += 1;
        let next = start + SAMPLE_INTERVAL * tick as u32;
        std::thread::sleep(next.saturating_duration_since(Instant::now()));

        sys.refresh_cpu_usage();
        sys.refresh_memory();
        networks.refresh(true);
        retain_interfaces(&mut prev, &networks);
        let now = Instant::now();
        let secs = (now - prev_at).as_secs_f64();
        prev_at = now;

        if tick % TEMP_EVERY_N_TICKS == 1 {
            temp_c = components.as_mut().and_then(read_cpu_temp);
        }

        let mut ifaces: Vec<IfaceSample> = networks
            .iter()
            .filter(|(name, _)| !is_loopback(&name.to_string_lossy()))
            .map(|(name, d)| {
                let (rx, tx) = (d.total_received(), d.total_transmitted());
                let (prx, ptx) = match prev.get_mut(name) {
                    Some(value) => std::mem::replace(value, (rx, tx)),
                    None => {
                        prev.insert(name.clone(), (rx, tx));
                        (rx, tx)
                    }
                };
                IfaceSample {
                    name: name.to_string_lossy().into_owned(),
                    rx_bytes_per_sec: rate_per_sec(prx, rx, secs),
                    tx_bytes_per_sec: rate_per_sec(ptx, tx, secs),
                    rx_total: rx,
                    tx_total: tx,
                }
            })
            .collect();
        ifaces.sort_by(|a, b| a.name.cmp(&b.name));

        let load = System::load_average().map(|l| [l.one, l.five, l.fifteen]).unwrap_or_default();
        metrics.publish(Sample {
            ts: now_millis(),
            cpu: sys.global_cpu_usage(),
            cpu_cores: sys.cpus().iter().map(|c| c.usage()).collect(),
            mem_used: sys.used_memory(),
            mem_total: sys.total_memory(),
            swap_used: sys.used_swap(),
            swap_total: sys.total_swap(),
            load,
            uptime: System::uptime().unwrap_or(0),
            temp_c,
            ifaces,
        });
    }
}

/// 测试用：造一个只有时间戳有意义的样本。
#[cfg(test)]
pub fn test_sample(ts: i64) -> Sample {
    Sample {
        ts,
        cpu: 1.0,
        cpu_cores: vec![],
        mem_used: 0,
        mem_total: 0,
        swap_used: 0,
        swap_total: 0,
        load: [0.0; 3],
        uptime: 0,
        temp_c: None,
        ifaces: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::test_sample as sample;

    #[test]
    fn rate_is_bytes_over_seconds() {
        assert_eq!(rate_per_sec(1_000, 3_000, 2.0), 1_000);
        assert_eq!(rate_per_sec(0, 1_250, 1.0), 1_250);
    }

    #[test]
    fn rate_handles_counter_reset_and_zero_interval() {
        assert_eq!(rate_per_sec(5_000, 100, 1.0), 0, "计数器被重置时不能算出巨大速率");
        assert_eq!(rate_per_sec(0, 100, 0.0), 0);
    }

    #[test]
    fn history_keeps_only_latest_120_points() {
        let m = Metrics::new();
        for i in 0..(HISTORY_LEN as i64 + 30) {
            m.publish(sample(i));
        }
        let (history, _rx) = m.subscribe();
        assert_eq!(history.len(), HISTORY_LEN);
        assert_eq!(history.first().unwrap().ts, 30, "最旧的点应被丢弃");
        assert_eq!(history.last().unwrap().ts, HISTORY_LEN as i64 + 29);
    }

    #[tokio::test]
    async fn subscriber_gets_history_then_live_samples() {
        let m = Metrics::new();
        m.publish(sample(1));
        let (history, mut rx) = m.subscribe();
        assert_eq!(history.len(), 1);
        m.publish(sample(2));
        assert_eq!(rx.recv().await.unwrap().ts, 2);
    }

    #[test]
    fn temporary_interfaces_do_not_accumulate_or_inherit_old_rates() {
        let mut prev = HashMap::from([(OsString::from("eth0"), (10, 20))]);
        for i in 0..10_000 {
            let name = OsString::from(format!("veth{i}"));
            let current = HashMap::from([(OsString::from("eth0"), ()), (name.clone(), ())]);
            retain_interfaces(&mut prev, &current);
            assert!(prev.insert(name, (i, i)).is_none());
            assert_eq!(prev.len(), 2);
        }
        assert!(!prev.contains_key(&OsString::from("veth0")));
        assert_eq!(prev[&OsString::from("eth0")], (10, 20));
    }

    #[test]
    fn loopback_is_filtered() {
        assert!(is_loopback("lo") && is_loopback("lo0"));
        assert!(!is_loopback("eth0") && !is_loopback("br-lan"));
    }
}
