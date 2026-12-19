//! Ferrite agent 可执行文件入口。
//!
//! 环境变量：
//! - FERRITE_AGENT_SOCKET       监听路径，默认 /run/ferrite/agent.sock
//! - FERRITE_AGENT_ALLOWED_UID  允许连接的 uid（逗号分隔），生产环境设为 panel 用户
//! - FERRITE_AGENT_ROOT         受控路径前缀，仅开发测试用（指向临时目录）
//! - FERRITE_AGENT_FAKE=1       假执行模式，仅开发测试用，必须配合 FERRITE_AGENT_ROOT
//! - FERRITE_AGENT_ROLLBACK_SECS 未确认回滚时限，默认 30
//! - FERRITE_AGENT_SOCKET_GID   socket 属组（设了就是 0660，正式部署设为 ferrite 组）
//!
//! 子命令：
//!   ferrite-agent ping   检查正在运行的 agent 是否正常响应（成功退出码 0）

use ferrite_agent::{AgentConfig, server};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "ferrite_agent=info".into()),
        )
        .init();

    let cfg = AgentConfig::from_env();
    if std::env::args().nth(1).as_deref() == Some("ping") {
        match server::ping(&cfg.socket_path).await {
            Ok(()) => println!("agent 正常"),
            Err(e) => {
                eprintln!("agent 不正常：{e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Err(e) = cfg.sanity_check() {
        eprintln!("agent 拒绝启动：{e}");
        std::process::exit(1);
    }
    if cfg.fake.is_some() {
        tracing::warn!("假执行模式：不会执行任何真实命令，仅供开发测试");
    }
    if cfg.root.to_str() != Some("/") {
        tracing::warn!("受控文件都落在 {} 下，不是真实系统路径", cfg.root.display());
    }
    if cfg.allowed_uids.is_empty() {
        tracing::warn!("没有设置 FERRITE_AGENT_ALLOWED_UID，只有 root 能连接 agent");
    }

    let listener = server::listen(&cfg).await.unwrap_or_else(|e| panic!("无法监听 {}: {e}", cfg.socket_path.display()));
    tracing::info!("Ferrite agent 已启动，监听 {}", cfg.socket_path.display());
    server::run(listener, cfg).await;
}
