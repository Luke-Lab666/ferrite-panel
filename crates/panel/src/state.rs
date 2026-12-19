//! 全局共享状态。

use std::sync::Arc;

use tokio::sync::watch;

use crate::{config::Config, db::Db, metrics::Metrics, ratelimit::RateLimiter};

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub cfg: Arc<Config>,
    pub sessions_changed: watch::Sender<()>,
    pub limiter: Arc<RateLimiter>,
    pub sites: Arc<crate::sites::Runtime>,
    pub policy: Arc<crate::api_policy::Runtime>,
    pub guest: Arc<crate::api_guest::Runtime>,
    pub docker_watch: Arc<tokio::sync::Mutex<Option<std::time::Instant>>>,
    pub docker: Arc<crate::api_network_change::Runtime>,
    pub nas: Arc<crate::api_network_change::Runtime>,
    pub routing: Arc<crate::api_routing::Runtime>,
    pub quality: Arc<crate::quality::Runtime>,
    pub traffic: Arc<crate::traffic::Runtime>,
    pub rule_stats: Arc<crate::rule_stats::Runtime>,
    pub backups: Arc<crate::api_backup::Runtime>,
    /// 用户名不存在时拿它做一次假校验，避免通过响应耗时判断用户名是否存在
    pub dummy_hash: Arc<String>,
    /// 系统指标（采样线程写入，SSE 读取）
    pub metrics: Arc<Metrics>,
    /// 关闭信号：置为 true 后所有长连接主动断开
    pub shutdown: Arc<watch::Sender<bool>>,
    /// WAN 保存串行化：并发保存不能把 wan.toml 写坏
    pub wan_save_lock: Arc<tokio::sync::Mutex<()>>,
    /// LAN 保存串行化
    pub lan_save_lock: Arc<tokio::sync::Mutex<()>>,
    /// 防火墙保存串行化
    pub fw_save_lock: Arc<tokio::sync::Mutex<()>>,
    /// DNS 保存串行化
    pub dns_save_lock: Arc<tokio::sync::Mutex<()>>,
    /// IPv6 保存串行化
    pub ipv6_save_lock: Arc<tokio::sync::Mutex<()>>,
    /// 日志上限保存串行化
    pub journald_save_lock: Arc<tokio::sync::Mutex<()>>,
    /// DDNS 保存串行化
    pub ddns_save_lock: Arc<tokio::sync::Mutex<()>>,
    pub tailscale: Arc<tokio::sync::Mutex<Option<crate::api_tailscale::Preview>>>,
    pub bark: Arc<crate::bark_run::Runtime>,
    /// DDNS 后台运行状态
    pub ddns: Arc<crate::ddns_run::Runtime>,
    /// Passkey 仪式（内存，一次性）
    pub passkeys: Arc<crate::api_passkey::Ceremonies>,
    /// HTTPS 运行时
    pub tls: Arc<crate::tls_run::TlsRuntime>,
    /// 应用串行化（所有模块共用）：同一时刻只允许一个“应用”在跟 agent 打交道
    pub apply_lock: Arc<tokio::sync::Mutex<()>>,
}

impl AppState {
    pub async fn new(db: Db, cfg: Config) -> Result<Self, crate::error::ApiError> {
        let dummy_hash = crate::password::hash("ferrite-dummy-password".to_string()).await?;
        let ddns = Arc::new(crate::ddns_run::Runtime::new(&cfg.ddns));
        let mut traffic = crate::traffic::Runtime::default();
        match crate::traffic::Book::restore(&db).await {
            Ok(book) => *traffic.book.get_mut() = book,
            Err(_) => {
                tracing::warn!("设备统计读取失败，暂停采集以保护原记录");
                traffic.book.get_mut().storage_error = true;
                traffic.disabled = true;
            }
        }
        Ok(Self {
            sites: Arc::default(),
            policy: Arc::default(),
            guest: Arc::default(),
            docker_watch: Arc::default(),
            docker: Arc::default(),
            nas: Arc::default(),
            routing: Arc::default(),
            quality: Arc::default(),
            traffic: Arc::new(traffic),
            rule_stats: Arc::default(),
            db,
            tailscale: Arc::default(),
            bark: Arc::new(crate::bark_run::Runtime::new(&cfg).await),
            cfg: Arc::new(cfg),
            sessions_changed: watch::channel(()).0,
            limiter: Arc::new(RateLimiter::default()),
            backups: Arc::default(),
            dummy_hash: Arc::new(dummy_hash),
            metrics: Metrics::new(),
            shutdown: Arc::new(watch::channel(false).0),
            wan_save_lock: Arc::default(),
            lan_save_lock: Arc::default(),
            fw_save_lock: Arc::default(),
            dns_save_lock: Arc::default(),
            ipv6_save_lock: Arc::default(),
            journald_save_lock: Arc::default(),
            ddns_save_lock: Arc::default(),
            ddns,
            passkeys: Arc::default(),
            tls: Arc::new(crate::tls_run::TlsRuntime::from_env()),
            apply_lock: Arc::default(),
        })
    }
}
