//! 唯一内置管理员。其余账号需要明确的只读授权，缺失、损坏或停用时拒绝访问。
use crate::{
    api_auth::verify_current_password,
    api_sessions::masked,
    auth::{DEFAULT_ADMIN_USERNAME, AuthedUser, audit, new_token},
    db::now_secs,
    error::ApiError,
    password,
    routes::Scheme,
    state::AppState,
};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, State, rejection::JsonRejection},
    routing::get,
};
use ipnet::IpNet;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

const LIMIT: usize = 16;
const SOURCES: usize = 8;
pub fn router() -> Router<AppState> {
    Router::new().route("/accounts", get(list).post(change)).layer(DefaultBodyLimit::max(8192))
}

pub fn secure(addr: SocketAddr, scheme: Scheme) -> bool {
    scheme == Scheme::Https || addr.ip().to_canonical().is_loopback()
}

fn source(value: &str) -> Option<IpNet> {
    let net = value.parse::<IpNet>().or_else(|_| value.parse::<IpAddr>().map(IpNet::from)).ok()?;
    if net.prefix_len() == 0
        || net.addr() != net.network()
        || net.addr().is_multicast()
        || net.addr().is_unspecified()
        || net.addr() != net.addr().to_canonical()
        || net.addr() == std::net::Ipv4Addr::BROADCAST
    {
        return None;
    }
    Some(net)
}

fn parse_sources(values: &[String]) -> Result<Vec<IpNet>, ApiError> {
    if values.len() > SOURCES {
        return Err(ApiError::BadRequest("每个账号最多允许 8 个来源".into()));
    }
    let mut nets: Vec<IpNet> = Vec::new();
    for value in values {
        let net = source(value)
            .ok_or_else(|| ApiError::BadRequest("请填写有效的 IP 地址或规范 CIDR 网段，不能使用 /0".into()))?;
        if nets.iter().any(|n| n.contains(&net) || net.contains(n)) {
            return Err(ApiError::BadRequest("来源地址或网段存在重复或重叠".into()));
        }
        nets.push(net)
    }
    Ok(nets)
}

fn validate_sources(values: &[String]) -> Result<String, ApiError> {
    parse_sources(values)?;
    Ok(serde_json::to_string(values).expect("字符串列表可以序列化"))
}

pub fn allowed(raw: Option<&str>, ip: IpAddr) -> bool {
    let Some(values) = raw.and_then(|v| serde_json::from_str::<Vec<String>>(v).ok()) else { return false };
    if values.is_empty() {
        return true;
    }
    parse_sources(&values).is_ok_and(|nets| nets.iter().any(|n| n.contains(&ip.to_canonical())))
}

pub(crate) fn valid_name(s: &str) -> bool {
    (3..=32).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

#[derive(Serialize)]
struct Account {
    username: String,
    enabled: bool,
    sources: Vec<String>,
    revision: String,
    must_change_password: bool,
    sessions: i64,
    created_at: i64,
}
#[derive(Serialize)]
struct Accounts {
    accounts: Vec<Account>,
    limit: usize,
    can_edit: bool,
}
async fn list(
    State(st): State<AppState>,
    _: AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
) -> Result<Json<Accounts>, ApiError> {
    let accounts = st
        .db
        .call(|c| {
            let mut stmt = c.prepare(
                "SELECT u.username,v.enabled,v.sources,v.revision,u.must_change_password,u.created_at,
            (SELECT COUNT(*) FROM sessions WHERE user_id=u.id AND expires_at>?1)
            FROM viewer_access v JOIN users u ON u.id=v.user_id WHERE u.is_admin=0 ORDER BY u.username",
            )?;
            stmt.query_map([now_secs()], |row| {
                let raw: String = row.get(2)?;
                let sources = serde_json::from_str(&raw).map_err(|_| rusqlite::Error::InvalidQuery)?;
                Ok(Account {
                    username: row.get(0)?,
                    enabled: row.get(1)?,
                    sources,
                    revision: row.get(3)?,
                    must_change_password: row.get(4)?,
                    created_at: row.get(5)?,
                    sessions: row.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
        })
        .await?;
    Ok(Json(Accounts { accounts, limit: LIMIT, can_edit: secure(addr, scheme) }))
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Create { initial_password: String, sources: Vec<String> },
    Sources { revision: String, sources: Vec<String> },
    SetEnabled { revision: String, enabled: bool },
    Reset { revision: String, initial_password: String },
    Delete { revision: String, confirm_name: String },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    username: String,
    password: String,
    action: Action,
}
enum Op {
    Create(String, String),
    Sources(String),
    Enabled(bool),
    Reset(String),
    Delete,
}
enum Outcome {
    Ok,
    Denied,
    Conflict,
    Limit,
}
#[derive(Serialize)]
struct Changed {
    ok: bool,
}

async fn change(
    State(st): State<AppState>,
    AuthedUser(user): AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
    input: Result<Json<Request>, JsonRejection>,
) -> Result<Json<Changed>, ApiError> {
    if !secure(addr, scheme) {
        return Err(ApiError::Forbidden("请使用 HTTPS 管理入口操作账号"));
    }
    let Json(q) = input.map_err(|_| ApiError::BadRequest("请核对账号及操作参数".into()))?;
    if !valid_name(&q.username) || q.username == DEFAULT_ADMIN_USERNAME || q.username == user.username {
        return Err(ApiError::BadRequest(
            "账号须以小写字母开头，限 3～32 位小写字母、数字、下划线或短横线，不能使用 admin 或当前管理员用户名".into(),
        ));
    }
    if q.password.is_empty() || q.password.len() > 512 {
        return Err(ApiError::BadRequest("请输入当前管理员密码".into()));
    }
    if let Action::Create { initial_password, .. } | Action::Reset { initial_password, .. } = &q.action {
        password::validate_new_password(initial_password)?;
        if initial_password == &q.password {
            return Err(ApiError::BadRequest("临时密码不能与管理员密码相同".into()));
        }
    }
    let ip = addr.ip().to_string();
    verify_current_password(&st, &user, &ip, q.password).await?;
    let (revision, action, op) = match q.action {
        Action::Create { initial_password, sources } => {
            let nets = validate_sources(&sources)?;
            (None, "viewer_created", Op::Create(password::hash(initial_password).await?, nets))
        }
        Action::SetEnabled { revision, enabled } => {
            (Some(revision), if enabled { "viewer_enabled" } else { "viewer_disabled" }, Op::Enabled(enabled))
        }
        Action::Reset { revision, initial_password } => {
            (Some(revision), "viewer_reset", Op::Reset(password::hash(initial_password).await?))
        }
        Action::Sources { revision, sources } => {
            (Some(revision), "viewer_sources", Op::Sources(validate_sources(&sources)?))
        }
        Action::Delete { revision, confirm_name } => {
            if confirm_name != q.username {
                return Err(ApiError::BadRequest("请输入完整的待删除账号".into()));
            }
            (Some(revision), "viewer_deleted", Op::Delete)
        }
    };
    let name = q.username;
    let detail = format!("只读账号 {name}");
    let keep = user.token_hash;
    let outcome = st
        .db
        .call(move |c| {
            let tx = c.transaction()?;
            let now = now_secs();
            let valid: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id
            WHERE u.is_admin=1 AND s.token_hash=?1 AND s.expires_at>?2 AND u.must_change_password=0)",
                params![keep, now],
                |r| r.get(0),
            )?;
            if !valid {
                return Ok(Outcome::Denied);
            }
            let new_rev = new_token();
            if let Op::Create(hash, nets) = op {
                let count: i64 = tx.query_row("SELECT count(*) FROM viewer_access", [], |r| r.get(0))?;
                if count >= LIMIT as i64 {
                    return Ok(Outcome::Limit);
                }
                if tx.execute(
                    "INSERT INTO users(username,password_hash,must_change_password,created_at)
                VALUES(?1,?2,1,?3) ON CONFLICT(username) DO NOTHING",
                    params![name, hash, now],
                )? != 1
                {
                    return Ok(Outcome::Conflict);
                }
                tx.execute(
                    "INSERT INTO viewer_access(user_id,enabled,sources,revision) VALUES(?1,1,?2,?3)",
                    params![tx.last_insert_rowid(), nets, new_rev],
                )?;
            } else {
                // 仅可操作独立授权表中的账号。版本号防止旧页面误改同名重建的账号。
                let target: Option<i64> = tx
                    .query_row(
                        "SELECT u.id FROM users u JOIN viewer_access v ON v.user_id=u.id
                WHERE u.username=?1 AND v.revision=?2 AND u.is_admin=0",
                        params![name, revision],
                        |r| r.get(0),
                    )
                    .optional()?;
                let Some(id) = target else { return Ok(Outcome::Conflict) };
                match op {
                    Op::Sources(nets) => {
                        if tx.execute(
                            "UPDATE viewer_access SET sources=?1, revision=?2 WHERE user_id=?3 AND sources<>?1",
                            params![nets, new_rev, id],
                        )? == 0
                        {
                            return Ok(Outcome::Conflict);
                        }
                    }
                    Op::Enabled(enabled) => {
                        if tx.execute(
                            "UPDATE viewer_access SET enabled=?1, revision=?2 WHERE user_id=?3 AND enabled<>?1",
                            params![enabled, new_rev, id],
                        )? == 0
                        {
                            return Ok(Outcome::Conflict);
                        }
                    }
                    Op::Reset(hash) => {
                        tx.execute(
                            "UPDATE users SET password_hash=?1,must_change_password=1 WHERE id=?2",
                            params![hash, id],
                        )?;
                        tx.execute("UPDATE viewer_access SET revision=?1 WHERE user_id=?2", params![new_rev, id])?;
                    }
                    Op::Delete => {
                        tx.execute("DELETE FROM users WHERE id=?1", [id])?;
                    }
                    Op::Create(..) => unreachable!(),
                }
                tx.execute("DELETE FROM sessions WHERE user_id=?1", [id])?;
            }
            tx.commit()?;
            Ok(Outcome::Ok)
        })
        .await?;
    match outcome {
        Outcome::Ok => {
            st.sessions_changed.send_replace(());
            audit(&st.db, Some(&user.username), action, &masked(Some(&ip)), Some(detail)).await;
            Ok(Json(Changed { ok: true }))
        }
        Outcome::Denied => Err(ApiError::Unauthorized),
        Outcome::Conflict => Err(ApiError::Conflict("账号已存在、状态未变化或已被修改，请刷新核对".into())),
        Outcome::Limit => Err(ApiError::Conflict("最多创建 16 个只读账号".into())),
    }
}
