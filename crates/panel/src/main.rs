//! Ferrite panel：普通用户运行的 Web 面板（界面、认证、API、SSE）。
//!
//! 用法：
//!   ferrite-panel                      启动面板
//!   ferrite-panel reset-admin-password 重置管理员密码（忘记密码的兜底，需能访问数据目录）
//!   ferrite-panel reset-tls            关闭 HTTPS（证书或域名出问题打不开面板时的兜底），之后重启面板

mod agent_client;
mod audit_log;
mod api_access;
mod api_auth;
mod api_sessions;
mod api_backup;
mod backup;
mod backup_restore;
mod api_journald;
mod api_logs;
mod api_overview;
mod api_maintenance;
mod router_status;
mod api_storage;
mod api_nas;
mod api_docker;
mod health;
mod traffic;
mod device_names;
mod rule_stats;
mod api_traffic;
mod quality;
mod api_policy;
mod api_network_change;
mod api_guest;
mod api_routing;
mod link_watch;
mod api_passkey;
mod api_bark;
mod bark_run;
mod bark_events;
mod api_ddns;
mod api_dns;
mod api_firewall;
mod api_ipv6;
mod api_lan;
mod api_tailscale;
mod api_tls;
mod api_wan;
mod auth;
mod changes;
mod config;
mod credential_file;
mod db;
mod ddns_run;
mod ipv6_run;
mod error;
mod metrics;
mod password;
mod proxy;
mod ratelimit;
mod routes;
mod state;
mod static_files;
mod tls_acme;
mod sites;
mod site_alerts;
mod tls_certs;
mod tls_run;
mod tailscale_run;

use std::{io::IsTerminal, net::SocketAddr};

use config::Config;
use db::Db;
use state::AppState;

/// 只供实验环境使用的环境变量（改写外联地址、额外信任根证书或缩短确认时限）
const TEST_OVERRIDES: &[&str] = &[
    "FERRITE_DDNS_ENDPOINTS",
    "FERRITE_DDNS_CA_FILE",
    "FERRITE_ACME_DIRECTORY",
    "FERRITE_ACME_CA_FILE",
    "FERRITE_ACME_DNS_WAIT_SECS",
    "FERRITE_BARK_CA_FILE",
    "FERRITE_TLS_CONFIRM_SECS",
    "FERRITE_TLS_RENEW_TICK_SECS",
];

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "ferrite_panel=info".into()),
        )
        .init();

    // HTTPS 用 aws-lc-rs 做加密；同一进程只装一次
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let cfg = Config::from_env();
    let db_path = cfg.data_dir.join("ferrite.db");
    let db = Db::open(&db_path).unwrap_or_else(|e| panic!("无法打开数据库 {}：{e}", db_path.display()));

    // 子命令：重置管理员密码
    if std::env::args().nth(1).as_deref() == Some("reset-admin-password") {
        let destination = std::env::var_os("FERRITE_RESET_PASSWORD_FILE").map(std::path::PathBuf::from);
        if destination.is_none() && !std::io::stdout().is_terminal() {
            eprintln!("请在本机交互终端执行，或指定 FERRITE_RESET_PASSWORD_FILE 创建私有文件。未重置密码。");
            std::process::exit(1);
        }
        match auth::reset_admin_password(&db, destination.as_deref()).await {
            Ok(Some((name, pw))) => print_password_banner(&name, &pw),
            Ok(None) => println!("管理员密码已重置，用户名不变，所有会话已退出。请读取并删除指定的私有口令文件。"),
            Err(_) => {
                eprintln!("重置失败，请检查管理员账号、数据库和口令文件路径。");
                std::process::exit(1);
            }
        }
        return;
    }

    // 子命令：关闭 HTTPS
    if matches!(std::env::args().nth(1).as_deref(), Some("reset-tls" | "--reset-tls")) {
        match tls_run::reset(&cfg, &db).await {
            Ok(()) => println!("已关闭 HTTPS。请重启面板（systemctl restart ferrite-panel），然后用 http://路由器IP:端口 访问。"),
            Err(e) => {
                eprintln!("关闭 HTTPS 失败：{e}");
                std::process::exit(1);
            }
        }
        return;
    }

    // 首次启动只写 0600 新文件，失败时不创建无法交付的管理员账号。
    match auth::ensure_admin(&db, &credential_file::initial_path(&cfg)).await {
        Ok(true) => tracing::info!("已创建 admin。请在本机读取初始口令文件，登录后立即修改密码。"),
        Ok(false) => {}
        Err(_) => {
            eprintln!("管理员初始化失败，请检查数据库和初始口令文件路径，程序不会覆盖已有文件。");
            std::process::exit(1);
        }
    }

    let addr: SocketAddr = cfg.listen;
    let cookie_secure = cfg.cookie_secure;
    let proxied = cfg.proxy.is_some();
    let state = AppState::new(db, cfg).await.expect("初始化状态失败");
    if let Err(e) = api_wan::scrub_stored_passwords(&state).await {
        tracing::warn!("清理数据库中的旧密码副本失败：{e:?}");
    }
    metrics::spawn_sampler(state.metrics.clone());
    audit_log::spawn_retention(state.db.clone(), state.shutdown.subscribe());
    // 实验用变量会改外联目标或信任的根证书，正式环境不应出现：日志告警并留审计
    let overrides: Vec<&str> = TEST_OVERRIDES.iter().copied().filter(|k| std::env::var_os(k).is_some()).collect();
    if !overrides.is_empty() {
        let list = overrides.join(", ");
        tracing::warn!("启用了实验用环境变量（{list}），外联目标或信任的根证书已被改写，只应在实验环境出现");
        audit_log::record(&state.db, None, "test_overrides_active", "", Some(list)).await;
    }
    api_backup::spawn(state.clone());
    bark_events::spawn(state.clone());
    site_alerts::spawn(state.clone());
    health::spawn(state.clone());
    link_watch::spawn(state.clone());
    let traffic_task = traffic::spawn(state.clone());
    let rule_stats_task = rule_stats::spawn(state.clone());
    tailscale_run::spawn(state.clone());
    bark_run::spawn(state.clone());
    ddns_run::spawn(state.clone());
    ipv6_run::spawn(state.clone());
    let shutdown = state.shutdown.clone();
    let app = routes::build(state.clone());
    if !proxied {
        tls_run::spawn(state.clone());
    }

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .unwrap_or_else(|e| panic!("无法监听 {addr}：{e}"));
    tracing::info!("Ferrite panel v{} 已启动: http://{addr}", ferrite_core::VERSION);
    if proxied {
        tracing::info!("已启用可信反向代理，HTTPS 由外部代理提供");
    } else if !cookie_secure {
        tracing::info!("HTTP 上的会话 cookie 不带 Secure；开启 HTTPS 并确认后，HTTP 只做跳转");
    }

    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            // 先通知所有 SSE 长连接断开，优雅退出才不会被它们卡住
            shutdown.send_replace(true);
        })
        .await
        .expect("服务运行出错");
    state.tls.stop().await;
    let _ = traffic_task.await;
    let _ = rule_stats_task.await;
}

/// 只在显式重置时向交互终端显示一次性密码。
fn print_password_banner(name: &str, password: &str) {
    println!();
    println!("============================================================");
    println!("  管理员密码已重置，所有会话已退出");
    println!("  用户名: {name}");
    println!("  密码: {password}");
    println!("  这个密码只显示这一次，首次登录后必须立即修改。");
    println!("============================================================");
    println!();
}

/// 等待 Ctrl-C 或 systemd 发来的 SIGTERM，以便优雅退出。
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    tracing::info!("收到退出信号，正在关闭");
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_sessions;
#[cfg(test)]
mod tests_access;
#[cfg(test)]
mod tests_username;
#[cfg(test)]
mod tests_wan;
#[cfg(test)]
mod tests_lan;
#[cfg(test)]
mod tests_dns;
#[cfg(test)]
mod tests_firewall;
#[cfg(test)]
mod tests_logs;
#[cfg(test)]
mod tests_ddns;
#[cfg(test)]
mod tests_ipv6;
#[cfg(test)]
mod tests_tls;
#[cfg(test)]
mod tests_passkey;
#[cfg(test)]
mod tests_proxy;

#[cfg(test)]
mod tests_tailscale;
#[cfg(test)]
mod tests_backup;
#[cfg(test)]
mod tests_maintenance;
#[cfg(test)]
mod tests_policy;
#[cfg(test)]
mod tests_guest;
#[cfg(test)]
mod tests_routing;
