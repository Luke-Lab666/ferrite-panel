//! 管理编号与登录凭证独立。仅返回当前账号有效的会话，不向页面发送令牌、哈希或原始请求头。
use crate::{
    api_auth::verify_current_password,
    auth::{SignedIn, SessionUser, audit},
    db::now_secs,
    error::ApiError,
    routes::Scheme,
    state::AppState,
};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, Query, State, rejection::JsonRejection},
    http::{HeaderMap, header::USER_AGENT},
    routing::{get, post},
};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

pub fn router() -> Router<AppState> {
    Router::new().route("/sessions", get(list)).route("/sessions/revoke", post(revoke))
}

pub enum Method {
    Password,
    Passkey,
    Recovery,
}

impl Method {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Passkey => "passkey",
            Self::Recovery => "recovery",
        }
    }
}

/// 浏览器标识仅作显示提示，不用于认证，也不保留原始字符串。
pub fn client(headers: &HeaderMap) -> (&'static str, &'static str) {
    let ua = headers.get(USER_AGENT).filter(|v| v.len() <= 1024).and_then(|v| v.to_str().ok()).unwrap_or("");
    let browser = [
        ("EdgiOS/", "Edge"),
        ("EdgA/", "Edge"),
        ("Edg/", "Edge"),
        ("OPR/", "Opera"),
        ("SamsungBrowser/", "Samsung Internet"),
        ("FxiOS/", "Firefox"),
        ("Firefox/", "Firefox"),
        ("CriOS/", "Chrome"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ]
    .into_iter()
    .find(|(s, _)| ua.contains(s))
    .map_or("未知", |(_, name)| name);
    let system = [
        ("iPad", "iPadOS"),
        ("iPhone", "iOS"),
        ("iPod", "iOS"),
        ("Android", "Android"),
        ("Windows", "Windows"),
        ("CrOS", "ChromeOS"),
        ("Macintosh", "macOS"),
        ("Linux", "Linux"),
    ]
    .into_iter()
    .find(|(s, _)| ua.contains(s))
    .map_or("未知", |(_, name)| name);
    (browser, system)
}

pub(crate) fn masked(ip: Option<&str>) -> String {
    match ip.and_then(|s| s.parse::<IpAddr>().ok()).map(|a| a.to_canonical()) {
        Some(a) if a.is_loopback() => "本机".into(),
        Some(IpAddr::V4(a)) => {
            let [x, y, z, _] = a.octets();
            format!("{x}.{y}.{z}.*")
        }
        Some(IpAddr::V6(a)) => {
            let [x, y, z, ..] = a.segments();
            format!("{x:x}:{y:x}:{z:x}:…")
        }
        None => "未知".into(),
    }
}

#[derive(Serialize)]
struct Entry {
    id: String,
    current: bool,
    browser: String,
    system: String,
    method: String,
    source: String,
    created_at: i64,
    expires_at: i64,
}

#[derive(Serialize)]
struct List {
    sessions: Vec<Entry>,
    can_revoke: bool,
    others: u32,
    page: u32,
    pages: u32,
}

const PAGE_SIZE: u32 = 10;

#[derive(Deserialize)]
struct Page {
    page: Option<u32>,
}

fn protected(addr: SocketAddr, scheme: Scheme) -> bool {
    scheme == Scheme::Https || addr.ip().to_canonical().is_loopback()
}

async fn list(
    State(st): State<AppState>,
    SignedIn(user): SignedIn,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
    Query(options): Query<Page>,
) -> Result<Json<List>, ApiError> {
    let can_revoke = protected(addr, scheme);
    let list = st
        .db
        .call(move |c| {
            let now = now_secs();
            let others: u32 = c.query_row(
                "SELECT count(*) FROM sessions WHERE user_id=?1 AND expires_at>?2 AND token_hash<>?3",
                params![user.id, now, user.token_hash],
                |row| row.get(0),
            )?;
            let pages = others.div_ceil(PAGE_SIZE).max(1);
            let page = options.page.unwrap_or(1).clamp(1, pages);
            // 当前会话固定置顶，翻页只影响其他会话。
            let mut q = c.prepare(
                "WITH visible AS (
                 SELECT token_hash FROM sessions
                 WHERE user_id=?2 AND expires_at>?3 AND token_hash<>?1
                 ORDER BY created_at DESC, rowid DESC LIMIT ?4 OFFSET ?5
             )
             SELECT d.public_id, s.token_hash=?1 AS current, d.browser, d.system, d.method, s.ip,
                    s.created_at, s.expires_at
             FROM sessions s JOIN session_details d ON s.token_hash=d.token_hash
             WHERE s.user_id=?2 AND s.expires_at>?3 AND (s.token_hash=?1 OR s.token_hash IN visible)
             ORDER BY current DESC, s.created_at DESC, s.rowid DESC",
            )?;
            let sessions = q
                .query_map(params![user.token_hash, user.id, now, PAGE_SIZE, (page - 1) * PAGE_SIZE], |row| {
                    Ok(Entry {
                        id: row.get(0)?,
                        current: row.get(1)?,
                        browser: row.get(2)?,
                        system: row.get(3)?,
                        method: row.get(4)?,
                        source: masked(row.get::<_, Option<String>>(5)?.as_deref()),
                        created_at: row.get(6)?,
                        expires_at: row.get(7)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(List { sessions, can_revoke, others, page, pages })
        })
        .await?;
    if !list.sessions.first().is_some_and(|s| s.current) {
        return Err(ApiError::Unauthorized);
    }
    Ok(Json(list))
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Target {
    One(String),
    Others,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    target: Target,
    password: String,
}

#[derive(Serialize)]
struct Revoked {
    revoked: usize,
}

/// 在同一事务内复查操作者资格并限制目标归属，避免复核密码期间登录已失效。
async fn remove(st: &AppState, user: &SessionUser, target: Target) -> Result<usize, ApiError> {
    let uid = user.id;
    let keep = user.token_hash.clone();
    let result = st
        .db
        .call(move |c| {
            let tx = c.transaction()?;
            let now = now_secs();
            let valid: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id
                 WHERE s.token_hash=?1 AND s.user_id=?2 AND s.expires_at>?3 AND u.must_change_password=0)",
                params![keep, uid, now],
                |r| r.get(0),
            )?;
            if !valid {
                return Ok(None);
            }
            let n = match target {
                Target::One(id) => tx.execute(
                    "DELETE FROM sessions WHERE user_id=?1 AND token_hash<>?2 AND expires_at>?3
                     AND token_hash=(SELECT token_hash FROM session_details WHERE public_id=?4)",
                    params![uid, keep, now, id],
                )?,
                Target::Others => tx.execute(
                    "DELETE FROM sessions WHERE user_id=?1 AND token_hash<>?2 AND expires_at>?3",
                    params![uid, keep, now],
                )?,
            };
            tx.commit()?;
            Ok(Some(n))
        })
        .await?
        .ok_or(ApiError::Unauthorized)?;
    if result == 0 {
        return Err(ApiError::Conflict("没有可退出的其他会话，请刷新列表".into()));
    }
    st.sessions_changed.send_replace(());
    Ok(result)
}

async fn revoke(
    State(st): State<AppState>,
    SignedIn(user): SignedIn,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
    input: Result<Json<Request>, JsonRejection>,
) -> Result<Json<Revoked>, ApiError> {
    if !protected(addr, scheme) {
        return Err(ApiError::Forbidden("请使用 HTTPS 管理入口退出其他会话"));
    }
    let bad = || ApiError::BadRequest("请核对目标会话和当前密码".into());
    let Json(q) = input.map_err(|_| bad())?;
    if q.password.is_empty()
        || q.password.len() > 512
        || matches!(&q.target, Target::One(id) if id.len()!=32 || !id.bytes().all(|v|v.is_ascii_hexdigit()))
    {
        return Err(bad());
    }
    let ip = addr.ip().to_string();
    verify_current_password(&st, &user, &ip, q.password).await?;
    let action = match q.target {
        Target::One(_) => "session_revoked",
        Target::Others => "sessions_revoked",
    };
    let revoked = remove(&st, &user, q.target).await?;
    audit(&st.db, Some(&user.username), action, &masked(Some(&ip)), Some(format!("退出 {revoked} 个其他会话"))).await;
    Ok(Json(Revoked { revoked }))
}

/// 撤销、退出和改密后立刻复核；定时检查覆盖自然过期和其他进程执行的账号重置。
pub fn guarded_stream<S: futures_util::Stream>(
    db: crate::db::Db,
    hash: String,
    mut changed: tokio::sync::watch::Receiver<()>,
    events: S,
) -> impl futures_util::Stream<Item = S::Item> {
    use futures_util::StreamExt;
    async_stream::stream! {
        futures_util::pin_mut!(events);
        let mut timer = tokio::time::interval(std::time::Duration::from_secs(30));
        timer.tick().await;
        // 首帧前复查，覆盖登录态提取与订阅之间的撤销。
        if !crate::auth::session_exists(&db, &hash).await.unwrap_or(false) {
            return;
        }
        loop {
            tokio::select! {
                biased;
                result = changed.changed() => {
                    if result.is_err() { break; }
                }
                _ = timer.tick() => {}
                event = events.next() => {
                    let Some(event) = event else { break };
                    if changed.has_changed().unwrap_or(true)
                        && !crate::auth::session_exists(&db, &hash).await.unwrap_or(false) {
                        break;
                    }
                    yield event;
                    continue;
                }
            }
            if !crate::auth::session_exists(&db, &hash).await.unwrap_or(false) {
                break;
            }
        }
    }
}
