//! IPv6 后台任务：盯着局域网前缀有没有变化（运营商重新委派、重拨换前缀）。
//! 变了就记一条审计、唤醒 DDNS（让绑定了“局域网设备”或路由器自己 AAAA 的记录马上更新）。
//! 前缀本身由 agent 的监视任务跟踪并重写 radvd 配置，这里只负责“发现并通知”。

use ferrite_proto::{AgentRequest, AgentResponse};

use crate::{agent_client, api_ipv6, auth::audit, db, state::AppState};

/// 上次已经记过审计的“前缀变化时间”（Unix 毫秒），存在数据库里，面板重启后不会重复记
const SEEN_KEY: &str = "ipv6_prefix_change_seen";

pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut shutdown = st.shutdown.subscribe();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(st.cfg.ddns.tick) => {}
                _ = shutdown.changed() => return,
            }
            let _ = check(&st).await;
        }
    });
}

/// 检查一次；有新的前缀变化返回 true
pub async fn check(st: &AppState) -> Result<bool, crate::error::ApiError> {
    // 只在 IPv6 已应用并启用时才有意义
    if !api_ipv6::applied_record(st).await?.is_some_and(|r| r.config.enabled) {
        return Ok(false);
    }
    let Ok(AgentResponse::CurrentIpv6 { state, .. }) =
        agent_client::send(&st.cfg.agent_socket, &AgentRequest::ReadCurrentIpv6).await
    else {
        return Ok(false);
    };
    let Some(changed_at) = state.last_change_ms else { return Ok(false) };
    let seen = db::get_module_state(&st.db, SEEN_KEY).await?;
    if seen.as_deref() == Some(changed_at.to_string().as_str()) {
        return Ok(false);
    }
    db::set_module_state(&st.db, SEEN_KEY, changed_at.to_string()).await?;
    let detail = format!("当前前缀 {:?}，旧前缀（仍在通告、已失效）{:?}", state.lan_prefixes, state.old_prefixes);
    audit(&st.db, None, "ipv6_prefix_changed", "-", Some(detail)).await;
    st.ddns.wake.notify_one();
    crate::bark_events::prefix(st, &state.old_prefixes, &state.lan_prefixes).await;
    Ok(true)
}
