//! 日志接口：审计日志（SQLite）和系统日志（journald，经 agent 白名单操作读取）的查询、导出、实时跟随。
//!
//! - 全部要求登录（且已改过初始密码）；没有任何删除 / 修改接口。
//! - 脱敏两道：agent 读系统日志时一道（用磁盘上的 PPPoE 密码 + 通用规则），这里显示和导出前再来一道
//!   （用面板保存的 PPPoE 密码）；审计详情写入时已脱敏，读出时同样再过一遍。
//! - 导出：单次最多 [`EXPORT_MAX_ROWS`] 条 / [`EXPORT_MAX_BYTES`] 字节，超了让用户缩小范围；导出本身记一条审计。
//! - CSV 加 BOM（Excel 正确识别中文），每个单元格防公式注入。

use std::{convert::Infallible, net::SocketAddr, time::Duration};

use axum::{
    Json, Router,
    extract::{ConnectInfo, Query, State},
    http::{HeaderValue, header},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::get,
};
use ferrite_core::wan::WanConfig;
use ferrite_proto::{
    AgentRequest, AgentResponse,
    logs::{JournalEntry, JournalQuery, LogSource, MAX_JOURNAL_LIMIT, MAX_KEYWORD, redact},
};
use futures_util::Stream;
use serde::{Deserialize, Serialize};

use crate::{
    agent_client,
    audit_log::{self, EXPORT_MAX_BYTES, EXPORT_MAX_ROWS, Filter, Item, category_text, csv_cell, fmt_time, result_text},
    auth::{AuthedUser, audit},
    error::ApiError,
    state::AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/audit", get(audit_list))
        .route("/audit/export", get(audit_export))
        .route("/system", get(system_list))
        .route("/system/stream", get(system_stream))
        .route("/system/export", get(system_export))
        .nest("/journald", crate::api_journald::router())
}

/// 面板知道的秘密（PPPoE 密码、Bark、DDNS 和 Cloudflare 证书令牌），显示和导出前再精确打码一遍。
pub(crate) async fn known_secrets(st: &AppState) -> Vec<String> {
    let mut out = match crate::api_wan::load_saved(&st.cfg).await {
        Ok(Some(WanConfig::Pppoe { password, .. })) if !password.is_empty() => vec![password],
        _ => Vec::new(),
    };
    for d in &st.bark.config.read().await.devices {
        out.push(d.device_key.clone());
        if let Some(e) = &d.encryption {
            out.push(e.encryption_key.clone());
        }
    }
    out.extend(crate::api_ddns::saved_secrets(&st.cfg).await);
    // 已保存和已应用的 Cloudflare 证书令牌（两者可能不同）
    if let Ok(Some(c)) = crate::tls_run::load_saved(&st.cfg).await {
        out.extend(c.secrets());
    }
    out.extend(crate::tls_run::load_applied(&st.cfg).await.secrets());
    out.retain(|s| !s.is_empty());
    // 长的先替换，免得短秘密是长秘密的一部分时只打掉一半
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out.dedup();
    out
}

fn none_if_empty(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn check_keyword(q: &Option<String>) -> Result<(), ApiError> {
    match q {
        Some(k) if k.chars().count() > MAX_KEYWORD => Err(ApiError::BadRequest(format!("关键字最长 {MAX_KEYWORD} 个字符"))),
        Some(k) if k.chars().any(char::is_control) => Err(ApiError::BadRequest("关键字不能包含换行等控制字符".into())),
        _ => Ok(()),
    }
}

fn check_tz(tz: Option<i32>) -> Result<i32, ApiError> {
    match tz.unwrap_or(0) {
        t @ -840..=840 => Ok(t),
        _ => Err(ApiError::BadRequest("时区偏移不对".into())),
    }
}

fn attachment(body: String, content_type: &'static str, name: &str) -> Response {
    let mut resp = body.into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    resp
}

fn stamp(tz: i32) -> String {
    fmt_time(crate::db::now_secs(), tz).replace(['-', ':'], "").replace(' ', "-")
}

// ───────────── 审计日志 ─────────────

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AuditParams {
    from_ms: Option<i64>,
    to_ms: Option<i64>,
    category: Option<String>,
    result: Option<String>,
    module: Option<String>,
    actor: Option<String>,
    q: Option<String>,
    before_id: Option<i64>,
    limit: Option<usize>,
    /// 导出：csv / json
    format: Option<String>,
    /// 导出：浏览器的时区偏移（分钟，东八区 = 480）
    tz: Option<i32>,
}

impl AuditParams {
    fn filter(self) -> Result<Filter, ApiError> {
        let pick = |v: Option<String>, allowed: &[&str], what: &str| -> Result<Option<String>, ApiError> {
            match none_if_empty(v) {
                Some(x) if !allowed.contains(&x.as_str()) => Err(ApiError::BadRequest(format!("{what}不对：{x}"))),
                other => Ok(other),
            }
        };
        let q = none_if_empty(self.q);
        check_keyword(&q)?;
        let actor = none_if_empty(self.actor);
        if actor.as_ref().is_some_and(|a| a.chars().count() > MAX_KEYWORD) {
            return Err(ApiError::BadRequest("用户名太长".into()));
        }
        Ok(Filter {
            from: self.from_ms.map(|m| m.div_euclid(1000)),
            to: self.to_ms.map(|m| m.div_euclid(1000)),
            category: pick(self.category, &["auth", "config", "apply", "system"], "分类")?,
            result: pick(self.result, &["ok", "fail", "rollback"], "结果")?,
            module: pick(self.module, &["wan", "lan", "firewall", "dns", "journald", "ddns", "bark", "tailscale", "nas", "docker"], "模块")?,
            actor,
            q,
            before_id: self.before_id,
        })
    }
}

/// 再用已保存的密码打一次码；有关键字时按打码后的内容复筛（SQL 是在打码前的原文里匹配的，
/// 不复筛就可能用关键字试出只有 panel 知道的密码）。
fn redact_items(items: &mut Vec<Item>, secrets: &[String], q: Option<&str>) {
    for it in items.iter_mut() {
        it.detail = it.detail.take().map(|d| redact(&d, secrets));
    }
    if let Some(k) = q.map(str::to_lowercase) {
        items.retain(|it| {
            let hay = format!(
                "{} {} {} {}",
                it.actor.as_deref().unwrap_or(""),
                it.action,
                it.ip.as_deref().unwrap_or(""),
                it.detail.as_deref().unwrap_or("")
            );
            hay.to_lowercase().contains(&k)
        });
    }
}

#[derive(Serialize)]
struct AuditPage {
    items: Vec<Item>,
    /// 还有更早的记录时，下一页用它做 before_id
    next_before_id: Option<i64>,
}

async fn audit_list(
    State(st): State<AppState>,
    _user: AuthedUser,
    Query(p): Query<AuditParams>,
) -> Result<Json<AuditPage>, ApiError> {
    let limit = p.limit.unwrap_or(50).clamp(1, 200);
    let filter = p.filter()?;
    let q = filter.q.clone();
    let mut items = audit_log::query(&st.db, filter, limit + 1).await?;
    let more = items.len() > limit;
    items.truncate(limit);
    // 翻页位置按复筛之前的最后一条算，复筛掉的记录不会让翻页跳过别的记录
    let next_before_id = if more { items.last().map(|i| i.id) } else { None };
    redact_items(&mut items, &known_secrets(&st).await, q.as_deref());
    Ok(Json(AuditPage { items, next_before_id }))
}

async fn audit_export(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Query(mut p): Query<AuditParams>,
) -> Result<Response, ApiError> {
    let tz = check_tz(p.tz)?;
    let format = none_if_empty(p.format.take()).unwrap_or_else(|| "csv".into());
    if format != "csv" && format != "json" {
        return Err(ApiError::BadRequest("导出格式只能是 csv 或 json".into()));
    }
    let filter = p.filter()?;
    let summary = filter_summary(&filter);
    let q = filter.q.clone();
    let mut items = audit_log::query(&st.db, filter, EXPORT_MAX_ROWS + 1).await?;
    if items.len() > EXPORT_MAX_ROWS {
        return Err(ApiError::BadRequest(format!("符合条件的记录超过 {EXPORT_MAX_ROWS} 条，请缩小时间范围或加筛选条件后再导出")));
    }
    redact_items(&mut items, &known_secrets(&st).await, q.as_deref());
    for it in &mut items {
        it.detail = it.detail.take().map(|d| ferrite_proto::logs::redact_export(&d));
    }
    let body = if format == "json" {
        serde_json::to_string_pretty(&items).map_err(|e| ApiError::Internal(e.to_string()))?
    } else {
        let mut s = String::from("\u{FEFF}时间,用户,分类,动作,说明,结果,模块,IP,详情\r\n");
        for it in &items {
            let row = [
                fmt_time(it.ts, tz),
                it.actor.clone().unwrap_or_default(),
                category_text(&it.category).into(),
                it.action.clone(),
                it.text.clone(),
                result_text(&it.result).into(),
                it.module.clone().unwrap_or_default(),
                it.ip.clone().unwrap_or_default(),
                it.detail.clone().unwrap_or_default(),
            ];
            s.push_str(&row.iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(","));
            s.push_str("\r\n");
        }
        s
    };
    if body.len() > EXPORT_MAX_BYTES {
        return Err(ApiError::BadRequest("导出内容超过 5 MB，请缩小时间范围或加筛选条件后再导出".into()));
    }
    let detail = format!("格式={format} 条数={} {summary}", items.len());
    audit(&st.db, Some(&user.username), "audit_exported", &addr.ip().to_string(), Some(detail)).await;
    let ct = if format == "json" { "application/json; charset=utf-8" } else { "text/csv; charset=utf-8" };
    Ok(attachment(body, ct, &format!("ferrite-audit-{}.{format}", stamp(tz))))
}

fn filter_summary(f: &Filter) -> String {
    let mut parts = Vec::new();
    for (k, v) in [("分类", &f.category), ("结果", &f.result), ("模块", &f.module), ("用户", &f.actor)] {
        if let Some(v) = v {
            parts.push(format!("{k}={v}"));
        }
    }
    if f.from.is_some() || f.to.is_some() {
        parts.push("限定了时间范围".into());
    }
    if f.q.is_some() {
        parts.push("有关键字".into());
    }
    if parts.is_empty() { "全部".into() } else { parts.join(" ") }
}

// ───────────── 系统日志 ─────────────

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SystemParams {
    source: String,
    /// 级别上限 0～7，默认 7（全部）
    priority: Option<u8>,
    q: Option<String>,
    since_ms: Option<u64>,
    until_ms: Option<u64>,
    /// 往前翻页：只要比它早的（微秒，上一页最旧那条的时间）
    before_us: Option<u64>,
    limit: Option<u32>,
    /// 实时跟随：从这个游标之后开始（不填就从现在开始）
    cursor: Option<String>,
    format: Option<String>,
    tz: Option<i32>,
}

impl SystemParams {
    fn query(&self, limit: u32) -> Result<JournalQuery, ApiError> {
        let source: LogSource = serde_json::from_value(serde_json::Value::String(self.source.clone()))
            .map_err(|_| ApiError::BadRequest(format!("没有这个日志来源：{}", self.source)))?;
        let keyword = none_if_empty(self.q.clone());
        check_keyword(&keyword)?;
        let mut until_us = self.until_ms.map(|m| m * 1000 + 999);
        if let Some(b) = self.before_us {
            until_us = Some(until_us.map_or(b.saturating_sub(1), |u| u.min(b.saturating_sub(1))));
        }
        let q = JournalQuery {
            source,
            since_us: self.since_ms.map(|m| m * 1000),
            until_us,
            max_priority: self.priority.unwrap_or(7),
            keyword,
            limit,
            after_cursor: None,
        };
        ferrite_proto::logs::check_query(&q).map_err(ApiError::BadRequest)?;
        Ok(q)
    }
}

struct Page {
    entries: Vec<JournalEntry>,
    truncated: bool,
    last_cursor: Option<String>,
}

/// 向 agent 查，再用面板知道的秘密打一遍码。agent 不一定知道这些秘密（比如 PPPoE 密码只保存、还没应用），
/// 它是按原文比对关键字的；所以打码之后要按关键字**再筛一遍**，否则仍能用关键字试出密码。
async fn read_journal(st: &AppState, query: JournalQuery, secrets: &[String]) -> Result<Page, ApiError> {
    let keyword = query.keyword.as_ref().map(|k| k.to_lowercase()).filter(|k| !k.is_empty());
    match agent_client::send(&st.cfg.agent_socket, &AgentRequest::ReadJournal { query }).await? {
        AgentResponse::Journal { mut entries, truncated, last_cursor } => {
            for e in &mut entries {
                e.message = redact(&e.message, secrets);
                e.ident = redact(&e.ident, secrets);
            }
            if let Some(k) = keyword {
                entries.retain(|e| e.message.to_lowercase().contains(&k) || e.ident.to_lowercase().contains(&k));
            }
            Ok(Page { entries, truncated, last_cursor })
        }
        AgentResponse::Error { message } => Err(ApiError::BadRequest(message)),
        other => Err(ApiError::Internal(format!("agent 返回了意料之外的响应: {other:?}"))),
    }
}

#[derive(Serialize)]
struct SystemPage {
    entries: Vec<JournalEntry>,
    truncated: bool,
    /// 还可能有更早的日志时，下一页用它做 before_us
    next_before_us: Option<u64>,
}

async fn system_list(
    State(st): State<AppState>,
    _user: AuthedUser,
    Query(p): Query<SystemParams>,
) -> Result<Json<SystemPage>, ApiError> {
    if p.cursor.is_some() || p.format.is_some() {
        return Err(ApiError::BadRequest("这个接口不接受 cursor / format 参数".into()));
    }
    let limit = p.limit.unwrap_or(200).clamp(1, MAX_JOURNAL_LIMIT);
    let page = read_journal(&st, p.query(limit)?, &known_secrets(&st).await).await?;
    let full = page.entries.len() as u32 >= limit;
    let next_before_us = if full || page.truncated { page.entries.last().map(|e| e.ts_us) } else { None };
    Ok(Json(SystemPage { entries: page.entries, truncated: page.truncated, next_before_us }))
}

/// 实时跟随的轮询间隔
const FOLLOW_INTERVAL: Duration = Duration::from_secs(2);

/// SSE：每 2 秒向 agent 要一次游标之后的新日志，有就推一个 `entries` 事件；agent 出错推 `error` 事件（不断开）。
async fn system_stream(
    State(st): State<AppState>,
    AuthedUser(user): AuthedUser,
    Query(p): Query<SystemParams>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    let base = p.query(200)?;
    let mut cursor = none_if_empty(p.cursor.clone());
    if let Some(c) = &cursor
        && !ferrite_proto::logs::valid_cursor(c)
    {
        return Err(ApiError::BadRequest("游标格式不对".into()));
    }
    let mut shutdown = st.shutdown.subscribe();
    let db = st.db.clone();
    let changed = st.sessions_changed.subscribe();
    let events = async_stream::stream! {
        let mut poll = tokio::time::interval(FOLLOW_INTERVAL);
        loop {
            tokio::select! {
                _ = poll.tick() => {
                    let secrets = known_secrets(&st).await;
                    if cursor.is_none() {
                        // 从“现在”开始：取最新的一条只为拿到游标
                        let q = JournalQuery { keyword: None, max_priority: 7, limit: 1, since_us: None, until_us: None, ..base.clone() };
                        match read_journal(&st, q, &secrets).await {
                            Ok(p) => cursor = p.entries.first().map(|e| e.cursor.clone()).or(p.last_cursor),
                            Err(e) => {
                                if let Ok(ev) = Event::default().event("error").json_data(err_text(&e)) { yield Ok(ev); }
                            }
                        }
                        continue;
                    }
                    let q = JournalQuery { after_cursor: cursor.clone(), since_us: None, until_us: None, ..base.clone() };
                    match read_journal(&st, q, &secrets).await {
                        Ok(p) => {
                            if let Some(c) = p.last_cursor { cursor = Some(c); }
                            if !p.entries.is_empty()
                                && let Ok(ev) = Event::default().event("entries").json_data(&p.entries) {
                                    yield Ok(ev);
                                }
                        }
                        Err(e) => {
                            if let Ok(ev) = Event::default().event("error").json_data(err_text(&e)) { yield Ok(ev); }
                        }
                    }
                }
                _ = shutdown.changed() => break,
            }
        }
    };
    let events = crate::api_sessions::guarded_stream(db, user.token_hash, changed, events);
    Ok(Sse::new(events).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
}

/// TXT 导出一条一行：消息里的换行写成 `\n`，其他控制字符（比如终端转义 ESC）写成 `\u{..}`，
/// 防止伪造出看起来像别的日志的行，或者用 cat 查看导出文件时被终端执行转义序列。
fn plain_line(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\t' => out.push('\t'),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn err_text(e: &ApiError) -> String {
    match e {
        ApiError::AgentUnavailable(_) => "agent 不可用，暂时读不到系统日志".into(),
        ApiError::AgentTimeout(_) => "agent 响应超时".into(),
        ApiError::BadRequest(m) | ApiError::Conflict(m) | ApiError::Internal(m) => m.clone(),
        _ => "读取系统日志失败".into(),
    }
}

const PRIORITY_TEXT: [&str; 8] = ["紧急", "警报", "严重", "错误", "警告", "注意", "信息", "调试"];

async fn system_export(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Query(p): Query<SystemParams>,
) -> Result<Response, ApiError> {
    let tz = check_tz(p.tz)?;
    let format = none_if_empty(p.format.clone()).unwrap_or_else(|| "txt".into());
    if format != "txt" && format != "json" {
        return Err(ApiError::BadRequest("导出格式只能是 txt 或 json".into()));
    }
    if p.cursor.is_some() {
        return Err(ApiError::BadRequest("导出不接受 cursor 参数".into()));
    }
    let secrets = known_secrets(&st).await;
    let mut query = p.query(MAX_JOURNAL_LIMIT)?;
    let mut all: Vec<JournalEntry> = Vec::new();
    let mut incomplete = false;
    // 每页 1000 条，往前翻，最多 11 页（多出来就说明超过上限）
    for _ in 0..=(EXPORT_MAX_ROWS / MAX_JOURNAL_LIMIT as usize) {
        let page = read_journal(&st, query.clone(), &secrets).await?;
        let full = page.entries.len() as u32 >= MAX_JOURNAL_LIMIT;
        let oldest = page.entries.last().map(|e| e.ts_us);
        all.extend(page.entries);
        if all.len() > EXPORT_MAX_ROWS {
            return Err(ApiError::BadRequest(format!("符合条件的日志超过 {EXPORT_MAX_ROWS} 条，请缩小时间范围或加筛选条件后再导出")));
        }
        match (full || page.truncated, oldest) {
            (true, Some(ts)) => query.until_us = Some(ts.saturating_sub(1)),
            (true, None) => {
                incomplete = true;
                break;
            }
            (false, _) => break,
        }
    }
    // 导出会发给别人：额外隐藏公网 IPv6 前缀、公网 IPv4 和 DHCPv6 的 DUID（页面上看到的不隐藏）
    for e in &mut all {
        e.message = ferrite_proto::logs::redact_export(&e.message);
        e.ident = ferrite_proto::logs::redact_export(&e.ident);
    }
    all.reverse(); // 导出按时间正序
    let body = if format == "json" {
        serde_json::to_string_pretty(&all).map_err(|e| ApiError::Internal(e.to_string()))?
    } else {
        let mut s = String::new();
        if incomplete {
            s.push_str("# 注意：扫描到上限，更早的日志没有包含在内，请缩小时间范围\n");
        }
        for e in &all {
            let pid = e.pid.map(|p| format!("[{p}]")).unwrap_or_default();
            let prio = PRIORITY_TEXT.get(e.priority as usize).copied().unwrap_or("信息");
            let (ident, msg) = (plain_line(&e.ident), plain_line(&e.message));
            s.push_str(&format!("{} {ident}{pid} <{prio}> {msg}\n", fmt_time((e.ts_us / 1_000_000) as i64, tz)));
        }
        s
    };
    if body.len() > EXPORT_MAX_BYTES {
        return Err(ApiError::BadRequest("导出内容超过 5 MB，请缩小时间范围或加筛选条件后再导出".into()));
    }
    let detail = format!("来源={} 格式={format} 条数={}", p.source, all.len());
    audit(&st.db, Some(&user.username), "syslog_exported", &addr.ip().to_string(), Some(detail)).await;
    let ct = if format == "json" { "application/json; charset=utf-8" } else { "text/plain; charset=utf-8" };
    Ok(attachment(body, ct, &format!("ferrite-{}-{}.{format}", p.source, stamp(tz))))
}
