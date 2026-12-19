//! 密码哈希（Argon2id，默认参数）。
//! Argon2 故意很耗 CPU 和内存（每次约 19 MiB），所以放进 spawn_blocking，不堵住异步线程，
//! 并用全局闸门限制同时运行的个数：突发请求只能排队，不会把内存推到 GB 级。

use std::{
    sync::{Arc, LazyLock},
    time::Duration,
};

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};

use crate::error::ApiError;

pub const MIN_LEN: usize = 10;
pub const MAX_LEN: usize = 128;

/// 校验新密码是否合格。
pub fn validate_new_password(pw: &str) -> Result<(), ApiError> {
    let n = pw.chars().count();
    if n < MIN_LEN {
        return Err(ApiError::BadRequest(format!("新密码至少 {MIN_LEN} 位")));
    }
    if n > MAX_LEN {
        return Err(ApiError::BadRequest(format!("新密码最多 {MAX_LEN} 位")));
    }
    Ok(())
}

/// 同时运行的 Argon2 计算上限。为路由转发和面板其他任务保留计算资源。
const SLOTS: usize = 2;
/// 排队超过这个时间就放弃，返回 429，让客户端稍后再试。
const MAX_WAIT: Duration = Duration::from_secs(10);
const BUSY_RETRY_SECS: u64 = 5;

static GATE: LazyLock<Arc<tokio::sync::Semaphore>> = LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(SLOTS)));

/// 取得闸门后在阻塞线程里执行。许可随闭包一起移交，请求被取消时计算结束才释放。
async fn gated<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, ApiError> {
    let permit = tokio::time::timeout(MAX_WAIT, Arc::clone(&GATE).acquire_owned())
        .await
        .map_err(|_| ApiError::TooManyRequests { retry_after: BUSY_RETRY_SECS })?
        .map_err(|_| ApiError::Internal("密码校验闸门已关闭".into()))?;
    Ok(tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await?)
}

pub async fn hash(password: String) -> Result<String, ApiError> {
    gated(move || {
        Argon2::default()
            .hash_password(password.as_bytes())
            .map(|h| h.to_string())
            .map_err(|e| ApiError::Internal(format!("密码哈希失败: {e}")))
    })
    .await?
}

/// 校验密码；哈希串损坏时按校验失败处理。排队超时返回 429，不算作校验失败。
pub async fn verify(password: String, hash: String) -> Result<bool, ApiError> {
    gated(move || {
        PasswordHash::new(&hash)
            .map(|parsed| Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
            .unwrap_or(false)
    })
    .await
}
