//! panel 连接 agent 的 Unix socket 客户端：一条连接发一个请求、收一个响应、关闭。
//! agent 可能没启动（还没部署 / 开发环境里本来就没有），这里把“连不上”和
//! “连上了但出错”区分清楚，前者返回 [`ApiError::AgentUnavailable`]，
//! 调用方（api_wan.rs）据此决定是报错还是“只是暂时不能应用”。

use std::{path::Path, time::Duration};

use ferrite_proto::{AgentRequest, AgentResponse};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

use crate::error::ApiError;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// agent 处理 Apply 时要预检、写文件、生效，再等健康检查（PPPoE 拨号最多等 30 秒，
/// 网卡进入 configured 最多等 20 秒），给足余量。
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(90);

pub async fn send(socket: &Path, req: &AgentRequest) -> Result<AgentResponse, ApiError> {
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(socket))
        .await
        .map_err(|_| ApiError::AgentUnavailable(format!("连接 {} 超时", socket.display())))?
        .map_err(|e| ApiError::AgentUnavailable(format!("连接 {} 失败: {e}", socket.display())))?;

    let (reader, mut writer) = stream.into_split();
    let mut line = serde_json::to_string(req).map_err(|e| ApiError::Internal(format!("序列化请求失败: {e}")))?;
    line.push('\n');
    writer.write_all(line.as_bytes()).await.map_err(|e| ApiError::AgentUnavailable(format!("发送请求失败: {e}")))?;
    writer.shutdown().await.ok();

    let mut reader = BufReader::new(reader);
    let mut resp_line = String::new();
    let n = tokio::time::timeout(RESPONSE_TIMEOUT, reader.read_line(&mut resp_line))
        .await
        // 请求已经发出去了：agent 可能正在执行，不能说成“连不上 agent”
        .map_err(|_| ApiError::AgentTimeout("等待 agent 响应超时".into()))?
        .map_err(|e| ApiError::AgentTimeout(format!("读取响应失败: {e}")))?;
    if n == 0 {
        return Err(ApiError::AgentTimeout("agent 没有响应就关闭了连接".into()));
    }

    serde_json::from_str(resp_line.trim_end()).map_err(|e| ApiError::Internal(format!("agent 响应解析失败: {e}")))
}
