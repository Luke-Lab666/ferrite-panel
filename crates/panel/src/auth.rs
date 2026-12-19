//! 认证基础设施：随机令牌、会话、恢复码、cookie、登录态提取器、管理员初始化。

use axum::{
    extract::FromRequestParts,
    http::{HeaderMap, HeaderValue, header::COOKIE, request::Parts},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::{
    config::Config,
    credential_file::PendingFile,
    db::{Db, now_secs},
    error::ApiError,
    password,
    state::AppState,
};

pub const COOKIE_NAME: &str = "ferrite_session";
/// 会话有效期：12 小时（绝对过期）
pub const SESSION_TTL_SECS: i64 = 12 * 3600;
/// 空闲 2 小时没有任何请求也过期（关掉页面忘了退出的情况）
pub const SESSION_IDLE_SECS: i64 = 2 * 3600;
/// 最近活动时间最多每分钟写一次库
const TOUCH_EVERY_SECS: i64 = 60;
/// 恢复码数量
pub const RECOVERY_CODE_COUNT: usize = 8;
/// 去掉了容易看错的 0/O/1/I，共 32 个字符，刚好 5 bit，取随机字节低 5 位没有偏差
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

// ───────────── 随机与哈希 ─────────────

pub(crate) fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("系统随机数不可用");
    buf
}

/// 从字母表里随机取 n 个字符。
fn random_chars(n: usize) -> String {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).expect("系统随机数不可用");
    buf.iter().map(|b| ALPHABET[(b & 31) as usize] as char).collect()
}

pub fn new_token() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

pub fn sha256_hex(s: &str) -> String {
    use std::fmt::Write;
    Sha256::digest(s.as_bytes()).iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// 生成一个恢复码，形如 ABCD-EFGH-JKLM（60 bit 随机）。
pub fn new_recovery_code() -> String {
    let raw = random_chars(12);
    format!("{}-{}-{}", &raw[0..4], &raw[4..8], &raw[8..12])
}

/// 规范化用户输入的恢复码：去掉横线和空白，转大写。
pub fn normalize_recovery_code(input: &str) -> String {
    input.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>().to_uppercase()
}

pub fn recovery_code_hash(code: &str) -> String {
    sha256_hex(&normalize_recovery_code(code))
}

// ───────────── cookie ─────────────

/// 从请求头里取出会话令牌。
pub fn session_token(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(COOKIE) {
        let Ok(text) = value.to_str() else { continue };
        for part in text.split(';') {
            if let Some((k, v)) = part.trim().split_once('=')
                && k == COOKIE_NAME && !v.is_empty() {
                    return Some(v.to_string());
                }
        }
    }
    None
}

/// 登录成功时下发的 Set-Cookie：HttpOnly + SameSite=Strict，生产构建带 Secure。
pub fn set_cookie_value(cfg: &Config, token: &str) -> HeaderValue {
    let secure = if cfg.cookie_secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL_SECS}{secure}"
    ))
    .expect("cookie 值只含 ASCII")
}

pub fn clear_cookie_value(cfg: &Config) -> HeaderValue {
    let secure = if cfg.cookie_secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!("{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0{secure}"))
        .expect("cookie 值只含 ASCII")
}

// ───────────── 会话 ─────────────

#[derive(Debug, Clone)]
pub struct SessionUser {
    pub id: i64,
    pub username: String,
    pub must_change_password: bool,
    pub token_hash: String,
    is_admin: bool,
    sources: Option<String>,
}

impl SessionUser {
    pub fn admin(&self) -> bool {
        self.is_admin
    }
}

/// 创建会话，返回明文令牌（数据库里只存哈希）。
#[cfg(test)]
pub async fn create_session(
    db: &Db, user_id: i64, ip: String, method: crate::api_sessions::Method, headers: &HeaderMap,
) -> Result<String, ApiError> {
    issue_session(db, user_id, ip, method, headers, None).await
}

/// 密码校验期间可能发生停用、改密或重建。签发时再次检查账号及来源。
pub async fn issue_session(
    db: &Db, user_id: i64, ip: String, method: crate::api_sessions::Method, headers: &HeaderMap,
    checked_login: Option<(String, String)>,
) -> Result<String, ApiError> {
    issue(db, user_id, ip, method, headers, checked_login, None).await
}

/// Passkey 登录的会话记下所用 Passkey，吊销它时一并退出
pub async fn create_passkey_session(
    db: &Db, user_id: i64, ip: String, headers: &HeaderMap, passkey_id: i64,
) -> Result<String, ApiError> {
    issue(db, user_id, ip, crate::api_sessions::Method::Passkey, headers, None, Some(passkey_id)).await
}

async fn issue(
    db: &Db, user_id: i64, ip: String, method: crate::api_sessions::Method, headers: &HeaderMap,
    checked_login: Option<(String, String)>, passkey_id: Option<i64>,
) -> Result<String, ApiError> {
    let (browser, system) = crate::api_sessions::client(headers);
    let token = new_token();
    let hash = sha256_hex(&token);
    let now = now_secs();
    let created = db.call(move |c| {
        let tx = c.transaction()?;
        let (checked_name, checked_hash) = checked_login.unzip();
        let account: Option<(bool, Option<String>)> = tx.query_row(
            "SELECT u.is_admin, v.sources FROM users u LEFT JOIN viewer_access v ON v.user_id=u.id AND v.enabled=1
             WHERE u.id=?1 AND (?2 IS NULL OR (u.username=?2 AND u.password_hash=?3))
             AND (?4 IS NULL OR EXISTS(SELECT 1 FROM passkeys WHERE id=?4 AND user_id=u.id))",
            params![user_id, checked_name, checked_hash, passkey_id], |r| Ok((r.get(0)?, r.get(1)?)),
        ).optional()?;
        let Some((admin, sources)) = account else { return Ok(false) };
        if !admin && (!matches!(method, crate::api_sessions::Method::Password) ||
            !ip.parse().is_ok_and(|addr| crate::api_access::allowed(sources.as_deref(), addr))) {
            return Ok(false);
        }
        insert_session(&tx, user_id, &hash, &ip, method, (browser, system), now)?;
        if let Some(pk) = passkey_id {
            tx.execute("UPDATE session_details SET passkey_id=?1 WHERE token_hash=?2", params![pk, hash])?;
        }
        tx.commit()?;
        Ok(true)
    })
    .await?;
    if !created {
        return Err(ApiError::InvalidCredentials("用户名或密码错误"));
    }
    Ok(token)
}

/// 会话和展示信息同进退。恢复码消费也复用此事务内写入，避免半完成的恢复。
pub(crate) fn insert_session(
    tx: &rusqlite::Transaction<'_>,
    user_id: i64,
    hash: &str,
    ip: &str,
    method: crate::api_sessions::Method,
    client: (&str, &str),
    now: i64,
) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM sessions WHERE expires_at <= ?1", [now])?;
    tx.execute(
        "INSERT INTO sessions (token_hash, user_id, created_at, expires_at, ip, last_seen) VALUES (?1, ?2, ?3, ?4, ?5, ?3)",
        params![hash, user_id, now, now + SESSION_TTL_SECS, ip],
    )?;
    tx.execute(
        "INSERT INTO session_details (token_hash, method, browser, system) VALUES (?1, ?2, ?3, ?4)",
        params![hash, method.name(), client.0, client.1],
    )?;
    Ok(())
}

pub async fn load_session(db: &Db, token: &str) -> Result<Option<SessionUser>, ApiError> {
    let hash = sha256_hex(token);
    let now = now_secs();
    db.call(move |c| {
        // 记录活动时间（节流），空闲超时的会话视为已过期
        c.execute(
            "UPDATE sessions SET last_seen = ?2 WHERE token_hash = ?1 AND expires_at > ?2
             AND COALESCE(last_seen, created_at) > ?2 - ?3 AND COALESCE(last_seen, created_at) <= ?2 - ?4",
            params![hash, now, SESSION_IDLE_SECS, TOUCH_EVERY_SECS],
        )?;
        c.query_row(
            "SELECT u.id, u.username, u.must_change_password, s.token_hash, v.sources, u.is_admin
             FROM sessions s JOIN users u ON u.id = s.user_id
             LEFT JOIN viewer_access v ON v.user_id=u.id AND v.enabled=1
             WHERE s.token_hash = ?1 AND s.expires_at > ?2 AND COALESCE(s.last_seen, s.created_at) > ?2 - ?3",
            params![hash, now, SESSION_IDLE_SECS],
            |r| {
                Ok(SessionUser {
                    id: r.get(0)?,
                    username: r.get(1)?,
                    must_change_password: r.get::<_, i64>(2)? != 0,
                    token_hash: r.get(3)?,
                    sources: r.get(4)?,
                    is_admin: r.get(5)?,
                })
            },
        )
        .optional()
    })
    .await
}

/// 会话是否仍然有效（长连接定期复查用）。
pub async fn session_exists(db: &Db, token_hash: &str) -> Result<bool, ApiError> {
    let (hash, now) = (token_hash.to_owned(), now_secs());
    db.call(move |c| {
        c.query_row("SELECT 1 FROM sessions WHERE token_hash = ?1 AND expires_at > ?2", params![hash, now], |_| Ok(()))
            .optional()
            .map(|r| r.is_some())
    })
    .await
}

/// 已登录用户（允许处于“必须改密码”状态，仅用于 /me、改密码、退出）。
impl FromRequestParts<AppState> for SessionUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = session_token(&parts.headers).ok_or(ApiError::Unauthorized)?;
        let user = load_session(&state.db, &token).await?.ok_or(ApiError::Unauthorized)?;
        if !user.admin() {
            let peer = parts.extensions.get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                .ok_or(ApiError::Unauthorized)?.0;
            let scheme = *parts.extensions.get::<crate::routes::Scheme>().ok_or(ApiError::Unauthorized)?;
            if !crate::api_access::secure(peer, scheme) || !crate::api_access::allowed(user.sources.as_deref(), peer.ip()) {
                return Err(ApiError::Unauthorized);
            }
        }
        Ok(user)
    }
}

/// 显式允许只读用户的总览及个人会话。
pub struct SignedIn(pub SessionUser);

impl FromRequestParts<AppState> for SignedIn {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let user = SessionUser::from_request_parts(parts, state).await?;
        if user.must_change_password {
            return Err(ApiError::PasswordChangeRequired);
        }
        Ok(SignedIn(user))
    }
}

/// 现有业务接口默认仅允许内置管理员，避免新接口无意中放行只读账号。
pub struct AuthedUser(pub SessionUser);

impl FromRequestParts<AppState> for AuthedUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let SignedIn(user) = SignedIn::from_request_parts(parts, state).await?;
        if !user.admin() {
            return Err(ApiError::Forbidden("此操作需要管理员权限"));
        }
        Ok(AuthedUser(user))
    }
}

// ───────────── 恢复码存取 ─────────────

/// 首次改密和主动轮换共用一套写入逻辑，恢复码随事务一起提交。
pub(crate) fn issue_codes(tx: &rusqlite::Transaction<'_>, uid: i64) -> rusqlite::Result<Vec<String>> {
    let codes: Vec<String> = (0..RECOVERY_CODE_COUNT).map(|_| new_recovery_code()).collect();
    tx.execute("DELETE FROM recovery_codes WHERE user_id = ?1", [uid])?;
    for code in &codes {
        tx.execute(
            "INSERT INTO recovery_codes (user_id, code_hash) VALUES (?1, ?2)",
            params![uid, recovery_code_hash(code)],
        )?;
    }
    Ok(codes)
}

pub async fn replace_recovery_codes(db: &Db, user_id: i64) -> Result<Vec<String>, ApiError> {
    db.call(move |c| {
        let tx = c.transaction()?;
        let codes = issue_codes(&tx, user_id)?;
        tx.commit()?;
        Ok(codes)
    })
    .await
}

// ───────────── 审计日志 ─────────────

/// 失败登录时输入的用户名脱敏：只留开头最多 2 个字符和总长度。
/// 用户经常把密码误填进用户名框，原文绝不能进日志。
/// 输入很短时少留几位（4 个字符以下留 1 位，1 个字符一位都不留），避免“前 2 位”就是全部。
pub fn mask_username(input: &str) -> String {
    let chars: Vec<char> = input.trim().chars().collect();
    let keep = match chars.len() {
        0 | 1 => 0,
        2..=3 => 1,
        _ => 2,
    };
    let head: String = chars[..keep].iter().collect();
    format!("{head}***(共{}字符)", chars.len())
}

/// 写审计日志（统一入口见 [`crate::audit_log::record`]：自动分类、脱敏、截断）。写失败只记警告，不影响正常请求。
pub async fn audit(db: &Db, actor: Option<&str>, action: &'static str, ip: &str, detail: Option<String>) {
    crate::audit_log::record(db, actor, action, ip, detail).await;
}

// ───────────── 管理员初始化 ─────────────

pub const DEFAULT_ADMIN_USERNAME: &str = "admin";

/// 启动时只创建一次管理员。已有账号的升级不触碰口令文件。
pub async fn ensure_admin(db: &Db, path: &std::path::Path) -> Result<bool, ApiError> {
    let (users, admins): (i64, i64) = db.call(|c| c.query_row(
        "SELECT count(*),count(*) FILTER (WHERE is_admin=1) FROM users", [], |r| Ok((r.get(0)?, r.get(1)?))
    )).await?;
    if admins == 1 {
        return Ok(false);
    }
    if users != 0 {
        return Err(ApiError::Internal("已有账号但管理员身份异常，未创建新账号".into()));
    }
    let initial = zeroize::Zeroizing::new(random_chars(16));
    let hash = password::hash(initial.to_string()).await?;
    let output = PendingFile::create(path, &initial)?;
    db.call(move |c| {
        c.execute(
            "INSERT INTO users (username, password_hash, must_change_password, created_at, is_admin) VALUES (?1, ?2, 1, ?3, 1)",
            params![DEFAULT_ADMIN_USERNAME, hash, now_secs()],
        )?;
        output.commit();
        Ok(true)
    })
    .await
}

/// 重置管理员密码并在同一事务中撤销会话。指定了私有文件时不再返回明文。
pub async fn reset_admin_password(
    db: &Db, path: Option<&std::path::Path>,
) -> Result<Option<(String, zeroize::Zeroizing<String>)>, ApiError> {
    let new_pw = zeroize::Zeroizing::new(random_chars(16));
    let hash = password::hash(new_pw.to_string()).await?;
    let output = path.map(|p| PendingFile::create(p, &new_pw)).transpose()?;
    let name = db
        .call(move |c| {
            let tx = c.transaction()?;
            let name: String = tx.query_row(
                "UPDATE users SET password_hash=?1, must_change_password=1 WHERE is_admin=1 RETURNING username",
                [hash], |r| r.get(0),
            )?;
            tx.execute("DELETE FROM sessions", [])?;
            tx.commit()?;
            if let Some(file) = output {
                file.commit();
            }
            Ok(name)
        })
        .await?;
    Ok(path.is_none().then_some((name, new_pw)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_code_format_and_normalize() {
        let code = new_recovery_code();
        assert_eq!(code.len(), 14);
        assert_eq!(code.matches('-').count(), 2);
        // 大小写、横线、空格不影响校验
        let sloppy = format!(" {} ", code.to_lowercase().replace('-', " "));
        assert_eq!(recovery_code_hash(&code), recovery_code_hash(&sloppy));
    }

    #[test]
    fn mask_username_keeps_only_a_prefix_and_length() {
        assert_eq!(mask_username("admin"), "ad***(共5字符)");
        assert_eq!(mask_username("  管理员账号  "), "管理***(共5字符)");
        assert_eq!(mask_username("ab"), "a***(共2字符)");
        assert_eq!(mask_username("x"), "***(共1字符)");
        assert_eq!(mask_username(""), "***(共0字符)");
        let long = mask_username("Hunter2-MySecretPassw0rd");
        assert!(!long.contains("nter") && long.starts_with("Hu"), "{long}");
    }

    #[test]
    fn parse_session_cookie() {
        let mut h = HeaderMap::new();
        h.insert(COOKIE, HeaderValue::from_static("a=1; ferrite_session=tok123; b=2"));
        assert_eq!(session_token(&h).as_deref(), Some("tok123"));
        assert_eq!(session_token(&HeaderMap::new()), None);
    }
}
