//! 统一的 API 错误类型：所有错误都以 JSON {error, message} 返回。

use axum::{
    Json,
    http::{HeaderValue, StatusCode, header::RETRY_AFTER},
    response::{IntoResponse, Response},
};
use serde_json::json;

#[derive(Debug)]
pub enum ApiError {
    /// 未登录或会话过期
    Unauthorized,
    /// 登录凭据错误（故意不区分是用户名还是密码错）
    InvalidCredentials(&'static str),
    /// 已登录，但当前密码校验失败（比如改密码时填错了旧密码）
    WrongPassword,
    /// 必须先修改初始/重置后的密码
    PasswordChangeRequired,
    Forbidden(&'static str),
    BadRequest(String),
    /// 状态冲突（比如已有一个待确认的变更）
    Conflict(String),
    /// 登录失败过多被限速，retry_after 为剩余秒数
    TooManyRequests { retry_after: u64 },
    /// agent 连不上/没响应——没启动、没部署、或者不在这台机器上
    AgentUnavailable(String),
    /// 请求已发给 agent，但没等到答复：变更可能仍在进行，不能当成“没发生”
    AgentTimeout(String),
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut retry = None;
        let (status, code, message) = match self {
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized", "未登录或登录已过期".to_string()),
            ApiError::InvalidCredentials(m) => (StatusCode::UNAUTHORIZED, "invalid_credentials", m.to_string()),
            ApiError::WrongPassword => (StatusCode::FORBIDDEN, "wrong_password", "当前密码不正确".to_string()),
            ApiError::PasswordChangeRequired => (
                StatusCode::FORBIDDEN,
                "password_change_required",
                "请先修改初始密码".to_string(),
            ),
            ApiError::Forbidden(m) => (StatusCode::FORBIDDEN, "forbidden", m.to_string()),
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, "bad_request", m),
            ApiError::Conflict(m) => (StatusCode::CONFLICT, "conflict", m),
            ApiError::TooManyRequests { retry_after } => {
                retry = Some(retry_after);
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    "too_many_requests",
                    format!("尝试次数过多，请 {retry_after} 秒后再试"),
                )
            }
            ApiError::AgentUnavailable(detail) => {
                tracing::warn!("agent 不可用: {detail}");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "agent_unavailable",
                    "无法连接到 agent（未启动，或不在这台机器上），只能预览，无法应用".to_string(),
                )
            }
            ApiError::AgentTimeout(detail) => {
                tracing::warn!("agent 响应超时: {detail}");
                (
                    StatusCode::GATEWAY_TIMEOUT,
                    "agent_timeout",
                    "agent 没有在规定时间内答复。变更可能仍在进行或已经生效，请看页面上的状态，不要重复应用".to_string(),
                )
            }
            ApiError::Internal(detail) => {
                // 内部细节只写日志，不返回给客户端
                tracing::error!("内部错误: {detail}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal", "服务内部错误".to_string())
            }
        };
        let mut resp = (status, Json(json!({ "error": code, "message": message }))).into_response();
        if let Some(secs) = retry {
            resp.headers_mut().insert(RETRY_AFTER, HeaderValue::from(secs));
        }
        resp
    }
}

impl From<rusqlite::Error> for ApiError {
    fn from(e: rusqlite::Error) -> Self {
        ApiError::Internal(format!("数据库: {e}"))
    }
}

impl From<tokio::task::JoinError> for ApiError {
    fn from(e: tokio::task::JoinError) -> Self {
        ApiError::Internal(format!("任务: {e}"))
    }
}
