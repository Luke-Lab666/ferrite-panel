//! 登录相关接口：登录、退出、当前用户、改密码、恢复码登录、重新生成恢复码。

use std::net::SocketAddr;

use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    http::{StatusCode, header::SET_COOKIE},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::{
    auth::{
        self, AuthedUser, SessionUser, audit, clear_cookie_value, mask_username, recovery_code_hash,
        replace_recovery_codes, set_cookie_value,
    },
    db::now_secs,
    error::ApiError,
    password,
    state::AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .merge(crate::api_sessions::router())
        .merge(crate::api_access::router())
        .route("/login", post(login))
        .route("/logout", post(logout))
        .route("/me", get(me))
        .route("/change-username", post(change_username))
        .route("/change-password", post(change_password))
        .route("/recovery/login", post(recovery_login))
        .route("/recovery/regenerate", post(regenerate_recovery))
}

/// 限速只按来源 IP 计数。
///
/// 以前还按用户名计数，结果局域网里任何人连输 5 次 admin 的错误密码，
/// 就能把真正的管理员（不管从哪个 IP）锁在外面最长 15 分钟。
/// 按 IP 计数后，乱试的人只锁住他自己。
/// IPv6 按 /64 归并，见 [`crate::ratelimit::source_key`]。
pub(crate) fn limiter_key(ip: &str) -> String {
    crate::ratelimit::source_key(ip)
}

/// 检查并预占一次失败名额（见 [`crate::ratelimit`]）。
pub(crate) fn begin_attempt(st: &AppState, key: &str) -> Result<crate::ratelimit::Attempt, ApiError> {
    st.limiter.begin(key).map_err(|retry_after| ApiError::TooManyRequests { retry_after })
}


/// 带上会话 cookie 的成功响应。
fn with_session<T: Serialize>(st: &AppState, token: &str, body: T) -> Response {
    (StatusCode::OK, [(SET_COOKIE, set_cookie_value(&st.cfg, token))], Json(body)).into_response()
}

#[derive(Serialize)]
struct LoginResp {
    username: String,
    must_change_password: bool,
}

// ───────────── 登录 ─────────────

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

struct UserRow {
    id: i64,
    password_hash: String,
    must_change_password: bool,
    is_admin: bool,
}

async fn find_user(st: &AppState, username: &str) -> Result<Option<UserRow>, ApiError> {
    let name = username.trim().to_owned();
    st.db
        .call(move |c| {
            c.query_row(
                "SELECT id, password_hash, must_change_password, is_admin FROM users WHERE username = ?1",
                [name],
                |r| {
                    Ok(UserRow {
                        id: r.get(0)?,
                        password_hash: r.get(1)?,
                        must_change_password: r.get::<_, i64>(2)? != 0,
                        is_admin: r.get(3)?,
                    })
                },
            )
            .optional()
        })
        .await
}

async fn login(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    axum::Extension(scheme): axum::Extension<crate::routes::Scheme>,
    Json(req): Json<LoginReq>,
) -> Result<Response, ApiError> {
    let ip = addr.ip().to_string();
    let key = limiter_key(&ip);
    let attempt = begin_attempt(&st, &key)?;

    let user = find_user(&st, &req.username).await?;
    let ok = match &user {
        Some(u) => password::verify(req.password, u.password_hash.clone()).await?,
        None => {
            // 用户名不存在也做一次同样耗时的校验，防止靠响应速度探测用户名
            password::verify(req.password, st.dummy_hash.to_string()).await?;
            false
        }
    };
    let admin = user.as_ref().is_some_and(|u| u.is_admin);
    let secure = crate::api_access::secure(addr, scheme);
    let authenticated = match user {
        Some(u) if ok && (admin || secure) => {
            match auth::issue_session(&st.db, u.id, ip.clone(), crate::api_sessions::Method::Password,
                &headers, Some((req.username.trim().to_owned(), u.password_hash))).await {
                Ok(token) => Some((token, u.must_change_password)),
                Err(ApiError::InvalidCredentials(_)) => None,
                Err(e) => return Err(e),
            }
        }
        _ => None,
    };
    let (token, must_change_password) = match authenticated {
        Some(value) => value,
        _ => {
            attempt.failed();
            if st.limiter.check(&[&key]).is_err() {
                crate::bark_events::login_limited(&st).await;
            }
            // 用户名可能是误填进来的密码，只记脱敏后的形式
            audit(&st.db, Some(&mask_username(&req.username)), "login_failed", &ip, None).await;
            return Err(ApiError::InvalidCredentials("用户名或密码错误"));
        }
    };

    // 只有管理员本人登录成功才清零该来源的失败记录；只读账号成功只退回自己的名额，
    // 否则持有只读账号的人可以穿插登录，无限次猜管理员密码。
    attempt.passed(admin);
    audit(&st.db, Some(req.username.trim()), "login_ok", &ip, None).await;
    Ok(with_session(
        &st,
        &token,
        LoginResp { username: req.username.trim().to_owned(), must_change_password },
    ))
}

// ───────────── 退出 ─────────────

async fn logout(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    if let Some(token) = auth::session_token(&headers) {
        let who = auth::load_session(&st.db, &token).await?.map(|u| u.username);
        let hash = auth::sha256_hex(&token);
        st.db.call(move |c| c.execute("DELETE FROM sessions WHERE token_hash = ?1", [hash])).await?;
        if who.is_some() {
            st.sessions_changed.send_replace(());
        }
        audit(&st.db, who.as_deref(), "logout", &addr.ip().to_string(), None).await;
    }
    Ok((StatusCode::OK, [(SET_COOKIE, clear_cookie_value(&st.cfg))], Json(serde_json::json!({ "ok": true })))
        .into_response())
}

// ───────────── 当前用户 ─────────────

#[derive(Serialize)]
struct MeResp {
    role: &'static str,
    username: String,
    must_change_password: bool,
    recovery_codes_remaining: i64,
}

async fn me(State(st): State<AppState>, user: SessionUser) -> Result<Json<MeResp>, ApiError> {
    let uid = user.id;
    let remaining: i64 = st
        .db
        .call(move |c| {
            c.query_row(
                "SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?1 AND used_at IS NULL",
                [uid],
                |r| r.get(0),
            )
        })
        .await?;
    Ok(Json(MeResp {
        role: if user.admin() { "admin" } else { "viewer" },
        username: user.username,
        must_change_password: user.must_change_password,
        recovery_codes_remaining: remaining,
    }))
}

// ───────────── 改密码 ─────────────

#[derive(Deserialize)]
struct ChangePasswordReq {
    /// 常规改密码必填；处于“必须改密码”状态（初始密码/恢复码登录后）时可省略
    current_password: Option<String>,
    new_password: String,
}

#[derive(Serialize)]
struct ChangePasswordResp {
    /// 仅在该账号还没有恢复码时（首次改密码）返回，只显示这一次
    recovery_codes: Option<Vec<String>>,
}

/// 用当前会话用户的密码做校验，失败计入限速。
pub(crate) async fn verify_current_password(
    st: &AppState,
    user: &SessionUser,
    ip: &str,
    candidate: String,
) -> Result<(), ApiError> {
    verified_hash(st, user, ip, candidate).await.map(|_| ())
}

async fn verified_hash(
    st: &AppState,
    user: &SessionUser,
    ip: &str,
    candidate: String,
) -> Result<String, ApiError> {
    let key = limiter_key(ip);
    let attempt = begin_attempt(st, &key)?;
    let uid = user.id;
    let hash: String =
        st.db.call(move |c| c.query_row("SELECT password_hash FROM users WHERE id = ?1", [uid], |r| r.get(0))).await?;
    if password::verify(candidate, hash.clone()).await? {
        attempt.passed(user.admin());
        Ok(hash)
    } else {
        attempt.failed();
        let source = crate::api_sessions::masked(Some(ip));
        audit(&st.db, Some(&user.username), "password_verify_failed", &source, None).await;
        Err(ApiError::WrongPassword)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenameAdmin {
    new_username: String,
    current_password: String,
}

async fn change_username(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    axum::Extension(scheme): axum::Extension<crate::routes::Scheme>,
    AuthedUser(user): AuthedUser,
    input: Result<Json<RenameAdmin>, axum::extract::rejection::JsonRejection>,
) -> Result<Response, ApiError> {
    if !crate::api_access::secure(addr, scheme) {
        return Err(ApiError::Forbidden("请使用 HTTPS 管理入口修改用户名"));
    }
    let Json(q) = input.map_err(|_| ApiError::BadRequest("请核对用户名和当前密码".into()))?;
    let name = q.new_username;
    if !crate::api_access::valid_name(&name) {
        return Err(ApiError::BadRequest("用户名须以小写字母开头，限 3～32 位小写字母、数字、下划线或短横线".into()));
    }
    if name == user.username {
        return Err(ApiError::BadRequest("新用户名与当前用户名相同".into()));
    }
    if q.current_password.is_empty() || q.current_password.len() > 512 || name == q.current_password {
        return Err(ApiError::BadRequest("请输入当前密码，用户名不能与密码相同".into()));
    }
    let ip = addr.ip().to_string();
    let hash = verified_hash(&st, &user, &ip, q.current_password).await?;
    let uid = user.id;
    let token = user.token_hash;
    let original = user.username;
    // 与并发登录、改密、账号创建串行化。冲突时不改名，也不撤销任何会话。
    let changed = st.db.call(move |c| {
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = now_secs();
        let valid: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM users u JOIN sessions s ON s.user_id=u.id
             WHERE u.id=?1 AND u.is_admin=1 AND u.username=?2 AND u.password_hash=?3 AND u.must_change_password=0
             AND s.token_hash=?4 AND s.expires_at>?5 AND COALESCE(s.last_seen,s.created_at)>?6)",
            params![uid, original, hash, token, now, now - auth::SESSION_IDLE_SECS], |r| r.get(0),
        )?;
        if !valid {
            return Ok(None);
        }
        if tx.execute("UPDATE OR IGNORE users SET username=?1 WHERE id=?2 AND is_admin=1", params![name, uid])? != 1 {
            return Ok(Some(false));
        }
        tx.execute("DELETE FROM sessions WHERE user_id=?1", [uid])?;
        tx.commit()?;
        Ok(Some(true))
    }).await?;
    match changed {
        None => return Err(ApiError::Unauthorized),
        Some(false) => return Err(ApiError::Conflict("该用户名已被占用，请换一个".into())),
        Some(true) => {}
    }
    st.sessions_changed.send_replace(());
    audit(&st.db, None, "username_changed", &crate::api_sessions::masked(Some(&ip)), None).await;
    Ok((StatusCode::OK, [(SET_COOKIE, clear_cookie_value(&st.cfg))], Json(serde_json::json!({"ok":true}))).into_response())
}

async fn change_password(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    user: SessionUser,
    Json(req): Json<ChangePasswordReq>,
) -> Result<Json<ChangePasswordResp>, ApiError> {
    let ip = addr.ip().to_string();
    password::validate_new_password(&req.new_password)?;

    let mut initial_hash = None;
    if user.must_change_password {
        // 强制改密码流程：会话刚用初始密码或恢复码通过验证，用户可能根本不记得旧密码，
        // 所以不要求旧密码；但新密码不能和现有密码相同。
        let uid = user.id;
        let old_hash: String = st
            .db
            .call(move |c| c.query_row("SELECT password_hash FROM users WHERE id = ?1", [uid], |r| r.get(0)))
            .await?;
        if password::verify(req.new_password.clone(), old_hash.clone()).await? {
            return Err(ApiError::BadRequest("新密码不能和当前密码相同".into()));
        }
        if user.admin() {
            initial_hash = Some(old_hash);
        }
    } else {
        let current = req.current_password.ok_or_else(|| ApiError::BadRequest("请输入当前密码".into()))?;
        if req.new_password == current {
            return Err(ApiError::BadRequest("新密码不能和当前密码相同".into()));
        }
        verify_current_password(&st, &user, &ip, current).await?;
    }

    let new_hash = password::hash(req.new_password).await?;
    let (uid, keep) = (user.id, user.token_hash.clone());
    let (admin, forced) = (user.admin(), user.must_change_password);
    let recovery_codes = st
        .db
        .call(move |c| {
            let tx = c.transaction()?;
            let changed = tx.execute(
                "UPDATE users SET password_hash = ?1, must_change_password = 0 WHERE id = ?2 AND EXISTS
                 (SELECT 1 FROM sessions WHERE token_hash=?3 AND user_id=?2 AND expires_at>?4)
                 AND must_change_password=?5",
                params![new_hash, uid, keep, now_secs(), forced],
            )?;
            if changed == 0 { return Ok(None); }
            // 改密码后，其它设备上的会话全部作废，只保留当前这个
            tx.execute("DELETE FROM sessions WHERE user_id = ?1 AND token_hash <> ?2", params![uid, keep])?;
            let n: i64 = tx.query_row("SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?1", [uid], |r| r.get(0))?;
            let codes = if admin && n == 0 { Some(auth::issue_codes(&tx, uid)?) } else { None };
            tx.commit()?;
            Ok(Some(codes))
        })
        .await?.ok_or(ApiError::Unauthorized)?;
    st.sessions_changed.send_replace(());
    if let Some(hash) = initial_hash {
        crate::credential_file::PendingFile::clear_initial(&crate::credential_file::initial_path(&st.cfg), hash).await;
    }
    audit(&st.db, Some(&user.username), "password_changed", &ip, None).await;

    if recovery_codes.is_some() {
        audit(&st.db, Some(&user.username), "recovery_codes_generated", &ip, None).await;
    }
    Ok(Json(ChangePasswordResp { recovery_codes }))
}

// ───────────── 恢复码 ─────────────

#[derive(Deserialize)]
struct RecoveryLoginReq {
    username: String,
    recovery_code: String,
}

/// 用一次性恢复码登录。恢复码用掉即作废，并且强制马上改密码。
///
/// 不受登录锁定限制：恢复码就是“被锁在外面时的兜底”，锁定期内也必须能用。
/// 这样做不会让暴力猜测变得可行：每个恢复码 60 bit 随机（32 选 1 × 12 位），
/// 8 个有效码平均要猜约 7×10^16 次才能撞中一个；失败照样写审计日志。
async fn recovery_login(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<RecoveryLoginReq>,
) -> Result<Response, ApiError> {
    let ip = addr.ip().to_string();
    // 恢复码有独立计数：被密码锁定的来源仍可用恢复码登录，但恢复码本身不能无限尝试、刷满审计
    let attempt = begin_attempt(&st, &format!("recovery:{}", limiter_key(&ip)))?;

    let (name, code_hash, now) = (req.username.trim().to_owned(), recovery_code_hash(&req.recovery_code), now_secs());
    let token = auth::new_token();
    let hash = auth::sha256_hex(&token);
    let client = crate::api_sessions::client(&headers);
    let source = ip.clone();
    // 消费恢复码、撤销原管理员会话、签发新会话必须在同一事务中完成。
    let uid: Option<i64> = st
        .db
        .call(move |c| {
            let tx = c.transaction()?;
            let uid: Option<i64> =
                tx.query_row("SELECT id FROM users WHERE username = ?1 AND is_admin=1", [&name], |r| r.get(0)).optional()?;
            let Some(uid) = uid else { return Ok(None) };
            let used = tx.execute(
                "UPDATE recovery_codes SET used_at = ?1
                 WHERE id = (SELECT id FROM recovery_codes WHERE user_id = ?2 AND code_hash = ?3 AND used_at IS NULL LIMIT 1)",
                params![now, uid, code_hash],
            )?;
            if used == 1 {
                tx.execute("UPDATE users SET must_change_password = 1 WHERE id = ?1", [uid])?;
                tx.execute("DELETE FROM sessions WHERE user_id=?1", [uid])?;
                auth::insert_session(&tx, uid, &hash, &source, crate::api_sessions::Method::Recovery, client, now)?;
                tx.commit()?;
                Ok(Some(uid))
            } else {
                Ok(None)
            }
        })
        .await?;

    let Some(_) = uid else {
        attempt.failed();
        audit(&st.db, Some(&mask_username(&req.username)), "recovery_login_failed", &ip, None).await;
        return Err(ApiError::InvalidCredentials("用户名或恢复码错误"));
    };

    attempt.passed(true);
    st.sessions_changed.send_replace(());
    audit(&st.db, Some(req.username.trim()), "recovery_login_ok", &ip, None).await;
    Ok(with_session(
        &st,
        &token,
        LoginResp { username: req.username.trim().to_owned(), must_change_password: true },
    ))
}

#[derive(Deserialize)]
struct RegenerateReq {
    password: String,
}

#[derive(Serialize)]
struct RegenerateResp {
    recovery_codes: Vec<String>,
}

/// 重新生成一套恢复码（旧的全部作废），需要再输一次密码确认。
async fn regenerate_recovery(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<RegenerateReq>,
) -> Result<Json<RegenerateResp>, ApiError> {
    let ip = addr.ip().to_string();
    verify_current_password(&st, &user, &ip, req.password).await?;
    let recovery_codes = replace_recovery_codes(&st.db, user.id).await?;
    audit(&st.db, Some(&user.username), "recovery_codes_regenerated", &ip, None).await;
    Ok(Json(RegenerateResp { recovery_codes }))
}
