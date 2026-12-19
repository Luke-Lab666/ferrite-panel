//! Unix socket 服务端：一条连接处理一个请求，协议是“一行一个 JSON”。
//!
//! 每条连接先检查对端进程的 uid（内核提供，伪造不了）：只有 root 和配置里允许的
//! panel 用户能下指令，本机其他普通用户连上来也会被拒绝。

use std::sync::Arc;

use ferrite_proto::{AgentRequest, AgentResponse};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};

use crate::{config::AgentConfig, state::SharedState, validate::build_request_plan};

/// 单个请求的大小上限（配置文件本身限 64KB，留余量）
const MAX_REQUEST: u64 = 512 * 1024;
/// 同时处理的连接上限。panel 的请求都是短连接，超出时直接关闭新连接，避免挂起的连接耗尽文件描述符。
const MAX_CONNECTIONS: usize = 32;
/// 读请求行、写响应各自的时限。处理请求本身（应用、健康检查）不受此限制。
const IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub async fn listen(cfg: &AgentConfig) -> std::io::Result<UnixListener> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(dir) = cfg.socket_path.parent() {
        tokio::fs::create_dir_all(dir).await?;
    }
    let _ = tokio::fs::remove_file(&cfg.socket_path).await;
    let listener = UnixListener::bind(&cfg.socket_path)?;
    // 文件权限只是第一道门，真正的身份校验在每条连接的 peer_cred 上
    let mode = match cfg.socket_gid {
        Some(gid) => {
            std::os::unix::fs::chown(&cfg.socket_path, None, Some(gid))?;
            0o660
        }
        None => 0o666,
    };
    tokio::fs::set_permissions(&cfg.socket_path, std::fs::Permissions::from_mode(mode)).await?;
    Ok(listener)
}

/// `ferrite-agent ping`：连上 socket 发一个 Ping，收到 Pong 才算 agent 正常（安装、升级时的健康检查用）
pub async fn ping(socket: &std::path::Path) -> Result<(), String> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let fut = async {
        let stream = tokio::net::UnixStream::connect(socket).await.map_err(|e| format!("连接 {} 失败：{e}", socket.display()))?;
        let (r, mut w) = stream.into_split();
        let mut line = serde_json::to_string(&AgentRequest::Ping).map_err(|e| e.to_string())?;
        line.push('\n');
        w.write_all(line.as_bytes()).await.map_err(|e| format!("发送失败：{e}"))?;
        w.shutdown().await.ok();
        let mut resp = String::new();
        BufReader::new(r).read_line(&mut resp).await.map_err(|e| format!("读取失败：{e}"))?;
        match serde_json::from_str::<AgentResponse>(resp.trim_end()) {
            Ok(AgentResponse::Pong) => Ok(()),
            _ => Err(format!("agent 回应不对：{}", resp.trim_end())),
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), fut).await.map_err(|_| "等待 agent 回应超时".to_string())?
}

pub async fn run(listener: UnixListener, cfg: AgentConfig) {
    let allowed = cfg.allowed_uids.clone();
    let state = SharedState::load(cfg).await;
    state.start_maintenance();
    state.start_storage();
    state.spawn_dns_sync();
    state.spawn_ipv6_watch();
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    tracing::warn!("同时连接超过 {MAX_CONNECTIONS} 条，关闭新连接");
                    continue;
                };
                let (state, allowed) = (state.clone(), allowed.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(e) = handle_connection(stream, &state, &allowed).await {
                        tracing::debug!("连接处理结束: {e}");
                    }
                });
            }
            Err(e) => {
                // 文件描述符耗尽等错误会立即重复出现，稍等再试，避免空转刷日志
                tracing::error!("accept 失败: {e}");
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
}

async fn handle_connection(stream: UnixStream, state: &Arc<SharedState>, allowed: &[u32]) -> std::io::Result<()> {
    let uid = stream.peer_cred()?.uid();
    let (reader, mut writer) = stream.into_split();

    let response = if uid != 0 && !allowed.contains(&uid) {
        tracing::warn!("拒绝来自 uid={uid} 的连接");
        AgentResponse::Error { message: format!("uid {uid} 无权使用 agent") }
    } else {
        let mut reader = BufReader::new(reader.take(MAX_REQUEST));
        let mut line = String::new();
        let read = tokio::time::timeout(IO_TIMEOUT, reader.read_line(&mut line))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "等待请求超时"))??;
        if read == 0 {
            return Ok(());
        }
        match serde_json::from_str::<AgentRequest>(line.trim_end()) {
            Ok(req) => handle_request(state, req).await,
            Err(e) => AgentResponse::Error { message: format!("无法解析请求: {e}") },
        }
    };

    let mut out =
        serde_json::to_string(&response).unwrap_or_else(|_| r#"{"status":"error","message":"内部序列化错误"}"#.into());
    out.push('\n');
    tokio::time::timeout(IO_TIMEOUT, async {
        writer.write_all(out.as_bytes()).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "发送响应超时"))?
}

async fn handle_request(state: &Arc<SharedState>, req: AgentRequest) -> AgentResponse {
    match req {
        AgentRequest::Ping => AgentResponse::Pong,
        AgentRequest::ReadGuest => state.read_guest().await,
        AgentRequest::ReadRouting => state.read_routing().await,
        AgentRequest::ReadPolicy => state.policy_request(None).await,
        AgentRequest::SyncPolicy { config, exceeded } => state.policy_request(Some((config, exceeded))).await,
        AgentRequest::ReadTraffic => state.read_traffic().await,
        AgentRequest::ReadRuleStats => state.read_rule_stats().await,
        AgentRequest::ReadDocker | AgentRequest::DockerAction { .. } | AgentRequest::DockerSample { .. } => state.docker_request(req).await,
        AgentRequest::ReadNas => state.nas_status().await,
        AgentRequest::ReadDisks => state.storage_request(None).await,
        AgentRequest::ReadSmart { target } => state.storage_request(Some(target)).await,
        AgentRequest::WakeLan { .. } | AgentRequest::ReadReboot | AgentRequest::SetReboot { .. } => {
            state.maintenance_request(req).await
        }
        AgentRequest::Preflight { writes, reload } => match build_request_plan(&writes, &reload) {
            Ok(plan) => AgentResponse::Preflight { checks: state.preflight(&plan).await },
            Err(message) => AgentResponse::Error { message: format!("agent 拒绝了这份配置：{message}") },
        },
        AgentRequest::Apply { writes, reload, request_id } => match build_request_plan(&writes, &reload) {
            Ok(plan) => state.apply(plan, request_id).await,
            Err(message) => AgentResponse::Error { message: format!("agent 拒绝了这份配置：{message}") },
        },
        AgentRequest::Confirm { change_id, module } => match state.confirm(change_id, module).await {
            Ok(()) => AgentResponse::Confirmed,
            Err(message) => AgentResponse::Error { message },
        },
        AgentRequest::RollbackNow { change_id, module } => match state.rollback_now(change_id, module).await {
            Ok(()) => AgentResponse::RolledBack,
            Err(message) => AgentResponse::Error { message },
        },
        AgentRequest::ReadCurrent { candidate_password } => {
            let (network, ppp_peer, password_matches) = state.read_current(candidate_password.as_deref()).await;
            AgentResponse::Current { network, ppp_peer, password_matches }
        }
        AgentRequest::ReadCurrentLan => {
            let [netdev, bridge_network, ports_network, dnsmasq] = state.read_current_lan().await;
            AgentResponse::CurrentLan { netdev, bridge_network, ports_network, dnsmasq }
        }
        AgentRequest::ReadCurrentFirewall => {
            let (rules, live) = state.read_current_firewall().await;
            AgentResponse::CurrentFirewall { rules, live }
        }
        AgentRequest::ReadDnsListeners => state.read_dns_listeners().await,
        AgentRequest::ReadCurrentDns => {
            let (conf, fallback, upstream) = state.read_current_dns().await;
            AgentResponse::CurrentDns { conf, fallback, upstream }
        }
        AgentRequest::ReadJournal { query } => match state.read_journal(&query).await {
            Ok(p) => AgentResponse::Journal { entries: p.entries, truncated: p.truncated, last_cursor: p.last_cursor },
            Err(message) => AgentResponse::Error { message: format!("agent 拒绝了这次查询：{message}") },
        },
        AgentRequest::ReadCurrentJournald => {
            let (conf, usage_bytes, persistent) = state.read_current_journald().await;
            AgentResponse::CurrentJournald { conf, usage_bytes, persistent }
        }
        AgentRequest::TailscaleAccount { action } => state.tailscale_account(action).await,
        AgentRequest::ReadTailscale { detail } => AgentResponse::TailscaleStatus {
            state: Box::new(state.tailscale_status(detail).await),
        },
        AgentRequest::ReadCurrentIpv6 => {
            let (files, state) = state.read_current_ipv6().await;
            AgentResponse::CurrentIpv6 { files, state }
        }
        AgentRequest::ReadLeases => AgentResponse::Leases { leases: state.read_leases().await },
        AgentRequest::Status => {
            let (pending, last, busy) = state.status().await;
            AgentResponse::Status { pending, last, busy }
        }
    }
}
