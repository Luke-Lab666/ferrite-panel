//! Passkey（WebAuthn）：绑定、列表、改名、吊销、免用户名登录。
//!
//! - 只能在 HTTPS + 域名下用（RP ID = 正在提供 HTTPS 的域名）；用 IP 或 http 访问时接口明确报错。
//! - 数据库只存公钥、credential ID、签名计数器（webauthn-rs 的 `Passkey`），私钥永远在用户设备里。
//! - 绑定前必须再输一次密码；每次仪式（注册/登录）的挑战只能用一次，5 分钟内有效。
//! - 计数器倒退（可能是克隆的凭据）直接拒绝；同步型 Passkey 计数器一直是 0，允许。
//! - 登录失败和密码登录共用按 IP 的限速。密码登录和恢复码始终保留，吊销最后一个 Passkey 也可以。

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, Path, State},
    http::{HeaderMap, StatusCode, Uri, header::SET_COOKIE},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::Engine;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{
    DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, RequestChallengeResponse, Url, Uuid, Webauthn, WebauthnBuilder,
};

use crate::{
    auth::{AuthedUser, SessionUser, audit, set_cookie_value},
    db::now_secs,
    error::ApiError,
    password,
    routes::{Scheme, request_host},
    state::AppState,
};

/// 仪式有效期
const CEREMONY_TTL: Duration = Duration::from_secs(300);
/// 同时进行中的仪式上限（登录开始不需要登录，防止被刷爆内存）
const MAX_CEREMONIES: usize = 1024;
/// 每个来源同时保留的仪式数。超出时只淘汰该来源自己最旧的仪式，刷挑战挤不掉别人的。
const PER_SOURCE: usize = 8;
const MAX_NAME: usize = 40;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/passkeys", get(list))
        .route("/passkeys/register/start", post(register_start))
        .route("/passkeys/register/finish", post(register_finish))
        .route("/passkeys/{id}/rename", post(rename))
        .route("/passkeys/{id}", axum::routing::delete(revoke))
        .route("/passkey/login/start", post(login_start))
        .route("/passkey/login/finish", post(login_finish))
}

// ───────────── 仪式状态（内存里，一次性） ─────────────

pub enum Ceremony {
    Register { user_id: i64, name: String, rp_id: String, state: PasskeyRegistration },
    Login { rp_id: String, state: DiscoverableAuthentication },
}

struct Entry<C> {
    at: Instant,
    /// 发起仪式的来源（与登录限速同一口径）
    source: String,
    ceremony: C,
}

pub struct Ceremonies<C = Ceremony> {
    map: Mutex<HashMap<String, Entry<C>>>,
}

impl<C> Default for Ceremonies<C> {
    fn default() -> Self {
        Self { map: Mutex::new(HashMap::new()) }
    }
}

impl<C> Ceremonies<C> {
    fn put(&self, source: &str, c: C) -> String {
        let id = crate::auth::new_token();
        let mut m = self.map.lock().unwrap_or_else(|p| p.into_inner());
        m.retain(|_, e| e.at.elapsed() < CEREMONY_TTL);
        let oldest = |m: &HashMap<String, Entry<C>>, same: bool| {
            m.iter().filter(|(_, e)| !same || e.source == source).min_by_key(|(_, e)| e.at).map(|(k, _)| k.clone())
        };
        if m.values().filter(|e| e.source == source).count() >= PER_SOURCE
            && let Some(k) = oldest(&m, true)
        {
            m.remove(&k);
        }
        if m.len() >= MAX_CEREMONIES
            && let Some(k) = oldest(&m, false)
        {
            m.remove(&k);
        }
        m.insert(id.clone(), Entry { at: Instant::now(), source: source.to_string(), ceremony: c });
        id
    }

    /// 取出并作废（只能用一次）
    fn take(&self, id: &str) -> Option<C> {
        let mut m = self.map.lock().unwrap_or_else(|p| p.into_inner());
        m.remove(id).filter(|e| e.at.elapsed() < CEREMONY_TTL).map(|e| e.ceremony)
    }
}

// ───────────── RP ─────────────

struct Rp {
    id: String,
    webauthn: Webauthn,
    confirmed: bool,
}

/// 代理只采用配置时校验过的固定外部地址，不从转发头构造 RP。
async fn rp_settings(st: &AppState) -> Option<(String, String, String, bool)> {
    if let Some(p) = &st.cfg.proxy {
        return Some((p.domain.clone(), p.origin.clone(), p.host.clone(), true));
    }
    st.tls.passkey_rp().await
}

/// 当前请求能不能用 Passkey：必须是从 HTTPS 域名进来的
async fn rp_for(st: &AppState, scheme: Scheme, headers: &HeaderMap, uri: &Uri) -> Result<Rp, ApiError> {
    let need = || ApiError::BadRequest("Passkey 需要先在“安全 → HTTPS”里开启 HTTPS，并用 https://域名 打开面板".into());
    let (domain, origin, host, confirmed) = rp_settings(st).await.ok_or_else(need)?;
    if !matches_origin(scheme, headers, uri, &host) {
        return Err(ApiError::BadRequest(format!("Passkey 只能在 {origin} 使用，请用这个地址打开面板")));
    }
    let url = Url::parse(&origin).map_err(|e| ApiError::Internal(format!("HTTPS 地址不合法：{e}")))?;
    let webauthn = WebauthnBuilder::new(&domain, &url)
        .and_then(|b| b.rp_name("Ferrite").build())
        .map_err(|e| ApiError::Internal(format!("Passkey 初始化失败：{e}")))?;
    Ok(Rp { id: domain, webauthn, confirmed })
}

fn matches_origin(scheme: Scheme, headers: &HeaderMap, uri: &Uri, host: &str) -> bool {
    scheme == Scheme::Https && request_host(headers, uri).is_some_and(|h| h.eq_ignore_ascii_case(host))
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

async fn user_uuid(st: &AppState, user_id: i64) -> Result<Uuid, ApiError> {
    let fresh = Uuid::from_bytes(crate::auth::random_bytes::<16>()).to_string();
    let s: String = st
        .db
        .call(move |c| {
            c.execute("INSERT OR IGNORE INTO webauthn_users (user_id, uuid) VALUES (?1, ?2)", params![user_id, fresh])?;
            c.query_row("SELECT uuid FROM webauthn_users WHERE user_id = ?1", [user_id], |r| r.get(0))
        })
        .await?;
    Uuid::parse_str(&s).map_err(|e| ApiError::Internal(e.to_string()))
}

fn clean_name(n: &str) -> Result<String, ApiError> {
    let n: String = n.trim().chars().filter(|c| !c.is_control()).collect();
    if n.is_empty() {
        return Err(ApiError::BadRequest("请给这个 Passkey 起个名字（例如“我的 iPhone”）".into()));
    }
    if n.chars().count() > MAX_NAME {
        return Err(ApiError::BadRequest(format!("名字最多 {MAX_NAME} 个字")));
    }
    Ok(n)
}

fn limiter_key(ip: &str) -> String {
    crate::api_auth::limiter_key(ip)
}

// ───────────── 列表 ─────────────

#[derive(Serialize)]
struct Item {
    id: i64,
    name: String,
    rp_id: String,
    created_at: i64,
    last_used_at: Option<i64>,
}

#[derive(Serialize)]
struct ListResp {
    passkeys: Vec<Item>,
    /// 当前能用 Passkey 的域名（没开 HTTPS 时为空）
    rp_id: Option<String>,
    /// 面板地址保留非标准端口，RP ID 本身不含端口。
    origin: Option<String>,
    /// 这次请求能不能直接绑定/登录（HTTPS + 域名访问 + 已确认）
    usable_here: bool,
}

async fn list(
    State(st): State<AppState>,
    Extension(scheme): Extension<Scheme>,
    headers: HeaderMap,
    uri: Uri,
    AuthedUser(user): AuthedUser,
) -> Result<Json<ListResp>, ApiError> {
    let uid = user.id;
    let passkeys = st
        .db
        .call(move |c| {
            let mut s = c.prepare("SELECT id, name, rp_id, created_at, last_used_at FROM passkeys WHERE user_id = ?1 ORDER BY id")?;
            s.query_map([uid], |r| Ok(Item { id: r.get(0)?, name: r.get(1)?, rp_id: r.get(2)?, created_at: r.get(3)?, last_used_at: r.get(4)? }))?
                .collect::<rusqlite::Result<Vec<_>>>()
        })
        .await?;
    let (rp_id, origin, usable_here) = match rp_settings(&st).await {
        Some((domain, origin, host, confirmed)) => (Some(domain), Some(origin), confirmed && matches_origin(scheme, &headers, &uri, &host)),
        None => (None, None, false),
    };
    Ok(Json(ListResp { passkeys, rp_id, origin, usable_here }))
}

// ───────────── 绑定 ─────────────

#[derive(Deserialize)]
struct RegStartReq {
    password: String,
    name: String,
}

#[derive(Serialize)]
struct RegStartResp {
    ceremony: String,
    options: serde_json::Value,
}

async fn register_start(
    State(st): State<AppState>,
    Extension(scheme): Extension<Scheme>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: Uri,
    AuthedUser(user): AuthedUser,
    Json(req): Json<RegStartReq>,
) -> Result<Json<RegStartResp>, ApiError> {
    let ip = addr.ip().to_string();
    let rp = rp_for(&st, scheme, &headers, &uri).await?;
    if !rp.confirmed {
        return Err(ApiError::Conflict("HTTPS 改动还没确认，确认后再绑定 Passkey".into()));
    }
    let name = clean_name(&req.name)?;
    verify_password(&st, &user, &ip, req.password).await?;

    let uuid = user_uuid(&st, user.id).await?;
    let (uid, rp_id) = (user.id, rp.id.clone());
    let existing: Vec<Passkey> = st
        .db
        .call(move |c| {
            let mut s = c.prepare("SELECT data FROM passkeys WHERE user_id = ?1 AND rp_id = ?2")?;
            s.query_map(params![uid, rp_id], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()
        })
        .await?
        .iter()
        .filter_map(|d| serde_json::from_str(d).ok())
        .collect();
    let exclude = existing.iter().map(|p| p.cred_id().clone()).collect::<Vec<_>>();
    let display = format!("{}@{}", user.username, rp.id);
    let (options, state) = rp
        .webauthn
        .start_passkey_registration(uuid, &user.username, &display, Some(exclude))
        .map_err(|e| ApiError::Internal(format!("Passkey 初始化失败：{e}")))?;
    // 免用户名登录要求凭据存在设备里（可发现凭据）
    let mut options = serde_json::to_value(options).map_err(|e| ApiError::Internal(e.to_string()))?;
    if let Some(sel) = options.pointer_mut("/publicKey/authenticatorSelection").and_then(|v| v.as_object_mut()) {
        sel.insert("residentKey".into(), "required".into());
        sel.insert("requireResidentKey".into(), true.into());
    }
    let ceremony = st.passkeys.put(&format!("user:{}", user.id), Ceremony::Register { user_id: user.id, name, rp_id: rp.id, state });
    Ok(Json(RegStartResp { ceremony, options }))
}

#[derive(Deserialize)]
struct RegFinishReq {
    ceremony: String,
    credential: RegisterPublicKeyCredential,
}

async fn register_finish(
    State(st): State<AppState>,
    Extension(scheme): Extension<Scheme>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: Uri,
    AuthedUser(user): AuthedUser,
    Json(req): Json<RegFinishReq>,
) -> Result<Json<Item>, ApiError> {
    let ip = addr.ip().to_string();
    let rp = rp_for(&st, scheme, &headers, &uri).await?;
    let Some(Ceremony::Register { user_id, name, rp_id, state }) = st.passkeys.take(&req.ceremony) else {
        return Err(ApiError::BadRequest("绑定已过期或已使用，请重新开始".into()));
    };
    if user_id != user.id || rp_id != rp.id {
        return Err(ApiError::BadRequest("绑定已过期或已使用，请重新开始".into()));
    }
    let pk = match rp.webauthn.finish_passkey_registration(&req.credential, &state) {
        Ok(p) => p,
        Err(e) => {
            audit(&st.db, Some(&user.username), "passkey_register_failed", &ip, Some(format!("{e}"))).await;
            return Err(ApiError::BadRequest(format!("Passkey 验证没通过：{e}")));
        }
    };
    let data = serde_json::to_string(&pk).map_err(|e| ApiError::Internal(e.to_string()))?;
    let (cred, now, n2, r2) = (b64(pk.cred_id()), now_secs(), name.clone(), rp_id.clone());
    let id = st
        .db
        .call(move |c| {
            c.execute(
                "INSERT INTO passkeys (user_id, name, cred_id, rp_id, data, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![user_id, n2, cred, r2, data, now],
            )?;
            Ok(c.last_insert_rowid())
        })
        .await
        .map_err(|_| ApiError::Conflict("这个 Passkey 已经绑定过了".into()))?;
    crate::bark_events::passkey(&st).await;
    audit(&st.db, Some(&user.username), "passkey_registered", &ip, Some(format!("{name}（{rp_id}）"))).await;
    Ok(Json(Item { id, name, rp_id, created_at: now, last_used_at: None }))
}

/// 绑定前复核密码（失败计入登录限速）
async fn verify_password(st: &AppState, user: &SessionUser, ip: &str, pw: String) -> Result<(), ApiError> {
    let key = limiter_key(ip);
    let attempt = crate::api_auth::begin_attempt(st, &key)?;
    let uid = user.id;
    let hash: String = st.db.call(move |c| c.query_row("SELECT password_hash FROM users WHERE id = ?1", [uid], |r| r.get(0))).await?;
    if password::verify(pw, hash).await? {
        attempt.passed(user.admin());
        Ok(())
    } else {
        attempt.failed();
        audit(&st.db, Some(&user.username), "password_verify_failed", ip, Some("绑定 Passkey 前复核密码".into())).await;
        Err(ApiError::WrongPassword)
    }
}

// ───────────── 改名 / 吊销 ─────────────

#[derive(Deserialize)]
struct RenameReq {
    name: String,
}

async fn rename(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(id): Path<i64>,
    AuthedUser(user): AuthedUser,
    Json(req): Json<RenameReq>,
) -> Result<StatusCode, ApiError> {
    let name = clean_name(&req.name)?;
    let (uid, n2) = (user.id, name.clone());
    let old: Option<String> = st
        .db
        .call(move |c| {
            let old = c.query_row("SELECT name FROM passkeys WHERE id = ?1 AND user_id = ?2", params![id, uid], |r| r.get(0)).optional()?;
            c.execute("UPDATE passkeys SET name = ?1 WHERE id = ?2 AND user_id = ?3", params![n2, id, uid])?;
            Ok(old)
        })
        .await?;
    let old = old.ok_or_else(|| ApiError::BadRequest("没有这个 Passkey".into()))?;
    audit(&st.db, Some(&user.username), "passkey_renamed", &addr.ip().to_string(), Some(format!("{old} → {name}"))).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(id): Path<i64>,
    AuthedUser(user): AuthedUser,
) -> Result<StatusCode, ApiError> {
    let (uid, current) = (user.id, user.token_hash.clone());
    let found: Option<(String, usize)> = st
        .db
        .call(move |c| {
            let tx = c.transaction()?;
            let name: Option<String> =
                tx.query_row("SELECT name FROM passkeys WHERE id = ?1 AND user_id = ?2", params![id, uid], |r| r.get(0)).optional()?;
            if name.is_none() {
                return Ok(None);
            }
            tx.execute("DELETE FROM passkeys WHERE id = ?1 AND user_id = ?2", params![id, uid])?;
            // 用这个 Passkey 登录的其他会话一并退出（当前操作所在的会话保留）
            let n = tx.execute(
                "DELETE FROM sessions WHERE token_hash != ?2 AND token_hash IN
                 (SELECT token_hash FROM session_details WHERE passkey_id = ?1)",
                params![id, current],
            )?;
            tx.commit()?;
            Ok(name.map(|v| (v, n)))
        })
        .await?;
    let (name, ended) = found.ok_or_else(|| ApiError::BadRequest("没有这个 Passkey".into()))?;
    let detail = if ended > 0 { format!("{name}，退出 {ended} 个会话") } else { name };
    audit(&st.db, Some(&user.username), "passkey_revoked", &addr.ip().to_string(), Some(detail)).await;
    if ended > 0 {
        st.sessions_changed.send_replace(());
    }
    Ok(StatusCode::NO_CONTENT)
}

// ───────────── 登录 ─────────────

#[derive(Serialize)]
struct LoginStartResp {
    ceremony: String,
    options: RequestChallengeResponse,
}

async fn login_start(
    State(st): State<AppState>,
    Extension(scheme): Extension<Scheme>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: Uri,
) -> Result<Json<LoginStartResp>, ApiError> {
    let key = limiter_key(&addr.ip().to_string());
    st.limiter.check(&[&key]).map_err(|retry_after| ApiError::TooManyRequests { retry_after })?;
    let rp = rp_for(&st, scheme, &headers, &uri).await?;
    let (options, state) = rp.webauthn.start_discoverable_authentication().map_err(|e| ApiError::Internal(format!("Passkey 初始化失败：{e}")))?;
    let ceremony = st.passkeys.put(&key, Ceremony::Login { rp_id: rp.id, state });
    Ok(Json(LoginStartResp { ceremony, options }))
}

#[derive(Deserialize)]
struct LoginFinishReq {
    ceremony: String,
    credential: PublicKeyCredential,
}

#[derive(Serialize)]
struct LoginResp {
    username: String,
    must_change_password: bool,
}

async fn login_finish(
    State(st): State<AppState>,
    Extension(scheme): Extension<Scheme>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: Uri,
    Json(req): Json<LoginFinishReq>,
) -> Result<Response, ApiError> {
    let ip = addr.ip().to_string();
    let key = limiter_key(&ip);
    let attempt = crate::api_auth::begin_attempt(&st, &key)?;
    let rp = rp_for(&st, scheme, &headers, &uri).await?;
    let fail = |attempt: crate::ratelimit::Attempt, why: String| {
        let st = st.clone();
        let ip = ip.clone();
        let key = key.clone();
        async move {
            attempt.failed();
            if st.limiter.check(&[&key]).is_err() {
                crate::bark_events::login_limited(&st).await;
            }
            audit(&st.db, None, "passkey_login_failed", &ip, Some(why)).await;
            ApiError::InvalidCredentials("Passkey 登录没有通过")
        }
    };
    let state = match st.passkeys.take(&req.ceremony) {
        Some(Ceremony::Login { rp_id, state }) if rp_id == rp.id => state,
        // 挑战过期或被淘汰不是凭据错误：不计入来源失败次数、不写审计，避免他人刷挑战连带锁定受害者
        _ => {
            drop(attempt);
            return Err(ApiError::InvalidCredentials("Passkey 登录已过期，请重试"));
        }
    };
    let (uuid, cred_id) = match rp.webauthn.identify_discoverable_authentication(&req.credential) {
        Ok((u, c)) => (u.to_string(), b64(c)),
        Err(e) => return Err(fail(attempt, format!("{e}")).await),
    };
    let rp_id = rp.id.clone();
    let row: Option<(i64, i64, String, String, String, bool)> = st
        .db
        .call(move |c| {
            c.query_row(
                "SELECT p.id, u.id, u.username, p.name, p.data, u.must_change_password FROM passkeys p
                 JOIN users u ON u.id = p.user_id JOIN webauthn_users w ON w.user_id = u.id
                 WHERE p.cred_id = ?1 AND p.rp_id = ?2 AND w.uuid = ?3 AND u.is_admin=1",
                params![cred_id, rp_id, uuid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get::<_, i64>(5)? != 0)),
            )
            .optional()
        })
        .await?;
    let Some((pk_id, user_id, username, pk_name, data, must_change)) = row else {
        return Err(fail(attempt, "没有这个 Passkey（可能已被吊销）".into()).await);
    };
    let mut pk: Passkey = serde_json::from_str(&data).map_err(|e| ApiError::Internal(format!("Passkey 记录损坏：{e}")))?;
    let res = match rp.webauthn.finish_discoverable_authentication_v2(&req.credential, state, &pk) {
        Ok(r) => r,
        Err(e) => return Err(fail(attempt, format!("{username} 的“{pk_name}”：{e}")).await),
    };
    pk.update_credential(&res);
    let data = serde_json::to_string(&pk).map_err(|e| ApiError::Internal(e.to_string()))?;
    let now = now_secs();
    st.db.call(move |c| c.execute("UPDATE passkeys SET data = ?1, last_used_at = ?2 WHERE id = ?3", params![data, now, pk_id])).await?;

    // Passkey 只允许管理员绑定，通过即可清零该来源的失败记录
    attempt.passed(true);
    let token = crate::auth::create_passkey_session(&st.db, user_id, ip.clone(), &headers, pk_id).await?;
    audit(&st.db, Some(&username), "passkey_login_ok", &ip, Some(pk_name)).await;
    Ok((
        StatusCode::OK,
        [(SET_COOKIE, set_cookie_value(&st.cfg, &token))],
        Json(LoginResp { username, must_change_password: must_change }),
    )
        .into_response())
}

#[cfg(test)]
mod ceremony_tests {
    use super::Ceremonies;

    #[test]
    fn flooding_one_source_cannot_evict_another_sources_challenge() {
        let c: Ceremonies<u32> = Ceremonies::default();
        let victim = c.put("ip:10.0.0.2", 7);
        let mut mine = Vec::new();
        for i in 0..300 {
            mine.push(c.put("ip:10.0.0.66", i));
        }
        assert_eq!(c.take(&victim), Some(7), "别的来源刷挑战不能挤掉受害者的");
        // 同一来源只保留最近的 8 个
        assert!(mine[..292].iter().all(|id| c.take(id).is_none()));
        assert!(mine[292..].iter().all(|id| c.take(id).is_some()));
        assert!(c.take(&victim).is_none(), "只能用一次");
    }
}
