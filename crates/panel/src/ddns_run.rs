//! DDNS 后台运行：地址检测、调用服务商、定时检查、失败退避、状态与历史。
//!
//! - 每个节拍（默认 30 秒）读一次 WAN 网卡地址；外部查询按配置的间隔问；
//! - 地址和上次成功写入的不一样才调用服务商；另外每 24 小时向服务商核对一次；
//! - 失败按 1、2、5、10、30 分钟退避，之后每 30 分钟；密钥无效 / 没权限时停下，等用户改配置；
//! - 所有写进历史、日志的文字都先脱敏；请求失败时不使用 reqwest 的错误原文（里面带完整网址，可能有密钥）。

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Mutex,
    time::Duration,
};

use ferrite_core::{
    ddns::{
        AddrSource, DdnsConfig, Entry, Family, Provider,
        addr::{parse_query_body, pick_from_ip_json, v4_is_private, v6_is_global},
        provider::{self as pv, ErrKind, Endpoints, HttpReq, ProviderError, TemplateVars},
    },
    ipv6::parse_iid,
    wan::WanConfig,
};
use ferrite_proto::{AgentRequest, AgentResponse, logs::redact};
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;

use crate::{agent_client, auth::new_token, changes::now_ms, config::DdnsEnv, error::ApiError, state::AppState};

/// 多久向服务商核对一次记录（即使地址没变）
pub const VERIFY_EVERY_MS: i64 = 24 * 3600 * 1000;
/// 每条最多保留多少条历史
pub const HISTORY_KEEP: i64 = 100;
/// 失败后的等待（分钟）
const BACKOFF_MIN: [i64; 5] = [1, 2, 5, 10, 30];
/// 响应正文最多读多少字节
const MAX_BODY: usize = 64 * 1024;

// ───────────── HTTP ─────────────

pub struct Http {
    /// 调服务商接口（不限地址类型）
    pub(crate) api: reqwest::Client,
    /// 外部查询：分别只走 IPv4 / IPv6
    v4: reqwest::Client,
    v6: reqwest::Client,
    /// 只允许访问公网地址（防自定义地址被用来探测或读取局域网、本机服务）。
    /// 仅在设置了测试用服务商地址时关闭，启动日志会提醒。
    pub(crate) restrict: bool,
}

/// 只把域名解析到公网地址；解析结果里的内网、回环等地址一律丢弃。
struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| ferrite_core::ddns::addr::is_public_destination(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(format!("{host} 没有公网地址").into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// 网址里直接写 IP 时不经过解析器，单独核对。
fn target_allowed(url: &str) -> bool {
    let Some(host) = reqwest::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_ascii_lowercase)) else {
        return false;
    };
    match host.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
        Ok(ip) => ferrite_core::ddns::addr::is_public_destination(ip),
        Err(_) => host != "localhost" && !host.ends_with(".localhost"),
    }
}

#[cfg(test)]
mod target_tests {
    use super::target_allowed;

    #[test]
    fn only_public_targets_are_allowed() {
        for bad in [
            "http://127.0.0.1:8080/x",
            "https://10.1.2.3/",
            "https://192.168.50.1/",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/",
            "https://[::1]/",
            "https://[fd00::1]/",
            "https://[fe80::1]/",
            "https://[::ffff:192.168.1.1]/",
            "https://localhost/",
            "https://a.localhost/",
            "not a url",
        ] {
            assert!(!target_allowed(bad), "{bad}");
        }
        for good in ["https://api.cloudflare.com/client/v4", "https://1.1.1.1/", "https://[2606:4700::1111]/"] {
            assert!(target_allowed(good), "{good}");
        }
    }
}

fn build_client(certs: &[reqwest::Certificate], local: Option<IpAddr>, restrict: bool) -> reqwest::Client {
    let mut b = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .connect_timeout(Duration::from_secs(8))
        // 不跟随跳转：避免把带密钥的请求转给别的地方
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent(concat!("Ferrite-DDNS/", env!("CARGO_PKG_VERSION")));
    if let Some(a) = local {
        b = b.local_address(a);
    }
    if restrict {
        b = b.dns_resolver(std::sync::Arc::new(PublicOnly));
    }
    if !certs.is_empty() {
        b = b.tls_certs_merge(certs.iter().cloned());
    }
    b.build().expect("HTTP 客户端参数固定，不会失败")
}

impl Http {
    pub fn new(env: &DdnsEnv) -> Self {
        let certs = match &env.extra_ca {
            Some(p) => match std::fs::read(p).map_err(|e| e.to_string()).and_then(|b| {
                reqwest::Certificate::from_pem_bundle(&b).map_err(|_| "不是有效的 PEM 证书".to_string())
            }) {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!("DDNS：读取额外根证书 {} 失败：{e}", p.display());
                    Vec::new()
                }
            },
            None => Vec::new(),
        };
        let restrict = !env.is_overridden();
        Self {
            api: build_client(&certs, None, restrict),
            v4: build_client(&certs, Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), restrict),
            v6: build_client(&certs, Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)), restrict),
            restrict,
        }
    }
}

pub struct Resp {
    pub status: u16,
    pub body: String,
    pub retry_after: Option<u64>,
}

/// 发请求。出错时只说“连不上哪台主机 / 超时”，不带网址（网址里可能有密钥）。
pub async fn send(client: &reqwest::Client, restrict: bool, req: &HttpReq) -> Result<Resp, ProviderError> {
    let host = pv::url_host_only(&req.url);
    if restrict && !target_allowed(&req.url) {
        return Err(ProviderError::new(ErrKind::Other, format!("{host} 不是公网地址，不会访问")));
    }
    let method = reqwest::Method::from_bytes(req.method.as_bytes()).unwrap_or(reqwest::Method::GET);
    let mut rb = client.request(method, &req.url);
    for (k, v) in &req.headers {
        // Host 由网址决定（签名用的也是网址里的主机名）
        if !k.eq_ignore_ascii_case("host") {
            rb = rb.header(k.as_str(), v.as_str());
        }
    }
    if let Some(b) = &req.body {
        rb = rb.body(b.clone());
    }
    let net_err = |e: reqwest::Error| {
        let what = if e.is_timeout() {
            "超时"
        } else if e.is_connect() {
            "连不上"
        } else {
            "通信失败"
        };
        ProviderError::new(ErrKind::Other, format!("访问 {host} {what}"))
    };
    let mut resp = rb.send().await.map_err(net_err)?;
    let status = resp.status().as_u16();
    let retry_after = resp.headers().get(reqwest::header::RETRY_AFTER).and_then(|v| v.to_str().ok()?.trim().parse().ok());
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(net_err)? {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_BODY {
            body.truncate(MAX_BODY);
            break;
        }
    }
    Ok(Resp { status, body: String::from_utf8_lossy(&body).into_owned(), retry_after })
}

// ───────────── 运行状态 ─────────────

/// 一次尝试的结果
#[derive(Debug, Clone, Serialize)]
pub struct Attempt {
    pub at_ms: i64,
    /// updated（改了）/ unchanged（本来就对）/ failed
    pub result: &'static str,
    pub message: String,
}

/// 某条、某个地址类型的运行状态
#[derive(Debug, Clone, Default, Serialize)]
pub struct FamState {
    /// 当前检测到的地址
    pub addr: Option<String>,
    /// 地址的说明（没读到、是内网地址等）
    pub addr_note: Option<String>,
    /// 服务商那边记录的值（最后一次查到或写入的）
    pub record: Option<String>,
    pub last: Option<Attempt>,
    /// 下次允许尝试的时间（退避）
    pub next_ms: i64,
    pub failures: u32,
    /// 密钥无效 / 没权限：停下，等用户改配置
    pub stopped: bool,
    #[serde(skip)]
    pub last_ok: Option<String>,
    #[serde(skip)]
    pub verified_ms: i64,
    #[serde(skip)]
    cfg_fp: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ExtCache {
    pub addr: Option<String>,
    pub at_ms: i64,
    pub error: Option<String>,
    /// 这次结果来自哪组查询地址。预览可以用未保存的地址，结果只能给同一组地址复用，
    /// 否则后台会按别人预览时填的地址去更新真实记录。
    #[serde(skip)]
    pub urls: Vec<String>,
}

#[derive(Default)]
struct Inner {
    loaded: bool,
    fams: HashMap<(String, Family), FamState>,
    ext: HashMap<Family, ExtCache>,
}

pub struct Runtime {
    pub http: Http,
    inner: Mutex<Inner>,
    /// 保存配置后叫醒后台任务
    pub wake: Notify,
    /// 后台检查和“立即更新”不同时跑
    busy: tokio::sync::Mutex<()>,
}

impl Runtime {
    pub fn new(env: &DdnsEnv) -> Self {
        Self { http: Http::new(env), inner: Mutex::default(), wake: Notify::new(), busy: tokio::sync::Mutex::new(()) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// 测试用：当作退避时间已经过去
    #[cfg(test)]
    pub fn expire_backoff(&self) {
        for fs in self.lock().fams.values_mut() {
            fs.next_ms = 0;
        }
    }

    /// 测试用：外部查询结果当作已经过去了 `ms` 毫秒
    #[cfg(test)]
    pub fn age_ext_cache(&self, ms: i64) {
        for c in self.lock().ext.values_mut() {
            c.at_ms -= ms;
        }
    }

    /// 测试用：占住“正在检查”的锁（模拟后台一轮检查卡在服务商超时上）
    #[cfg(test)]
    pub async fn hold_busy(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.busy.lock().await
    }

    pub fn fam(&self, target: &str, f: Family) -> FamState {
        self.lock().fams.get(&(target.to_string(), f)).cloned().unwrap_or_default()
    }

    pub fn ext(&self) -> HashMap<Family, ExtCache> {
        self.lock().ext.clone()
    }
}

fn state_key(target: &str, f: Family) -> String {
    format!("{target}|{}", f.as_str())
}

/// 配置指纹（含密钥）：改了配置，退避和“停下”都重新开始
fn entry_fp(e: &Entry) -> String {
    let s = serde_json::to_string(e).unwrap_or_default();
    Sha256::digest(s.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// 外部查询失败后多久再查
const EXT_FAIL_CACHE_MS: i64 = 60_000;

/// 「立即更新」最多等后台那一轮检查多久（后台遇到服务商超时可能要几分钟）
const UPDATE_NOW_WAIT: std::time::Duration = std::time::Duration::from_secs(if cfg!(test) { 1 } else { 20 });

fn backoff_ms(failures: u32) -> i64 {
    let i = (failures.max(1) as usize - 1).min(BACKOFF_MIN.len() - 1);
    BACKOFF_MIN[i] * 60_000
}

// ───────────── 持久化（重启后不重复更新） ─────────────

#[allow(clippy::let_and_return)]
async fn load_states(st: &AppState) -> Result<Vec<(String, Option<String>, i64, Option<String>)>, ApiError> {
    st.db
        .call(|c| {
            let mut s = c.prepare("SELECT key, last_ok, verified_ms, record FROM ddns_state")?;
            let rows = s.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect();
            rows
        })
        .await
}

async fn save_state(st: &AppState, key: String, fs: &FamState) {
    let (ok, ver, rec) = (fs.last_ok.clone(), fs.verified_ms, fs.record.clone());
    let r = st
        .db
        .call(move |c| {
            c.execute(
                "INSERT INTO ddns_state (key, last_ok, verified_ms, record) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(key) DO UPDATE SET last_ok = ?2, verified_ms = ?3, record = ?4",
                rusqlite::params![key, ok, ver, rec],
            )
        })
        .await;
    if let Err(e) = r {
        tracing::warn!("DDNS：保存状态失败：{e:?}");
    }
}

/// 一条历史
#[derive(Debug, Clone, Serialize)]
pub struct HistoryItem {
    pub at_ms: i64,
    pub entry: String,
    pub family: String,
    pub result: String,
    pub address: Option<String>,
    pub message: String,
}

async fn add_history(st: &AppState, entry: &str, f: Family, a: &Attempt, addr: Option<&str>) {
    let (e, fam, res, ad, msg, at) = (entry.to_string(), f.as_str(), a.result, addr.map(str::to_string), a.message.clone(), a.at_ms);
    let r = st
        .db
        .call(move |c| {
            c.execute(
                "INSERT INTO ddns_history (at_ms, entry, family, result, address, message) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![at, e, fam, res, ad, msg],
            )?;
            c.execute(
                "DELETE FROM ddns_history WHERE entry = ?1 AND id NOT IN
                   (SELECT id FROM ddns_history WHERE entry = ?1 ORDER BY id DESC LIMIT ?2)",
                rusqlite::params![e, HISTORY_KEEP],
            )
        })
        .await;
    if let Err(e) = r {
        tracing::warn!("DDNS：写历史失败：{e:?}");
    }
}

#[allow(clippy::let_and_return)]
pub async fn history(st: &AppState, entry: Option<String>, limit: i64) -> Result<Vec<HistoryItem>, ApiError> {
    st.db
        .call(move |c| {
            let mut s = c.prepare(
                "SELECT at_ms, entry, family, result, address, message FROM ddns_history
                 WHERE (?1 IS NULL OR entry = ?1) ORDER BY id DESC LIMIT ?2",
            )?;
            let rows = s
                .query_map(rusqlite::params![entry, limit], |r| {
                    Ok(HistoryItem {
                        at_ms: r.get(0)?,
                        entry: r.get(1)?,
                        family: r.get(2)?,
                        result: r.get(3)?,
                        address: r.get(4)?,
                        message: r.get(5)?,
                    })
                })?
                .collect();
            rows
        })
        .await
}

/// 条目被删掉或改名后，清掉它的历史（避免越积越多）
async fn prune_history(st: &AppState, names: Vec<String>) {
    let _ = st
        .db
        .call(move |c| {
            let keep = serde_json::to_string(&names).unwrap_or_else(|_| "[]".into());
            c.execute("DELETE FROM ddns_history WHERE entry NOT IN (SELECT value FROM json_each(?1))", [keep])
        })
        .await;
}

// ───────────── 地址检测 ─────────────

/// WAN 网卡名（PPPoE 时是拨号接口）
pub async fn wan_iface(st: &AppState) -> Option<String> {
    match crate::api_wan::load_saved(&st.cfg).await.ok()?? {
        WanConfig::Pppoe { .. } => Some(ferrite_proto::PPPOE_IFNAME.to_string()),
        w => Some(w.iface().to_string()),
    }
}

pub(crate) async fn iface_json(st: &AppState, iface: &str) -> Option<String> {
    if let Some(dir) = &st.cfg.ddns.fake_ip_dir {
        return tokio::fs::read_to_string(dir.join(format!("{iface}.json"))).await.ok();
    }
    let out = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::process::Command::new("ip").args(["-j", "addr", "show", "dev", iface]).kill_on_drop(true).output(),
    )
    .await
    .ok()?
    .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// 外部查询：按顺序问，第一个返回合法外网地址的为准
async fn query_external(rt: &Runtime, urls: &[String], f: Family) -> Result<IpAddr, String> {
    let client = if f == Family::V4 { &rt.http.v4 } else { &rt.http.v6 };
    let mut errs = Vec::new();
    for u in urls {
        let req = HttpReq { method: "GET", url: u.clone(), headers: Vec::new(), body: None };
        match send(client, rt.http.restrict, &req).await {
            Ok(r) if (200..300).contains(&r.status) => match parse_query_body(&r.body, f) {
                Some(a) => return Ok(a),
                None => errs.push(format!("{} 返回的不是外网地址", pv::url_host_only(u))),
            },
            Ok(r) => errs.push(format!("{} 返回 HTTP {}", pv::url_host_only(u), r.status)),
            Err(e) => errs.push(e.message),
        }
    }
    Err(if errs.is_empty() { "没有可用的查询地址".into() } else { errs.join("；") })
}

/// br-lan 上现在的公网 /64 前缀（取第一个，低 64 位为 0）。读不到时返回给人看的原因。
async fn lan_prefix(st: &AppState) -> Result<Ipv6Addr, String> {
    match agent_client::send(&st.cfg.agent_socket, &AgentRequest::ReadCurrentIpv6).await {
        Ok(AgentResponse::CurrentIpv6 { state, .. }) => {
            if !state.configured {
                return Err("IPv6 还没有启用（到 IPv6 页面启用并应用）".into());
            }
            state
                .lan_prefixes
                .iter()
                .find_map(|p| p.parse::<Ipv6Addr>().ok())
                .ok_or_else(|| "局域网还没有拿到公网前缀（运营商没有委派前缀，或 WAN 还在拨号）".to_string())
        }
        _ => Err("读不到路由器的 IPv6 状态（agent 没有响应）".into()),
    }
}

/// 前缀 + 后 64 位 → 完整地址
fn join_prefix(prefix: Ipv6Addr, iid: Ipv6Addr) -> Ipv6Addr {
    Ipv6Addr::from((u128::from(prefix) & !(u64::MAX as u128)) | (u128::from(iid) & u128::from(u64::MAX)))
}

/// 检测一个地址：(地址, 说明)
async fn detect(st: &AppState, cfg: &DdnsConfig, e: &Entry, f: Family, wan: &Option<String>, now: i64, fresh: bool) -> (Option<String>, Option<String>) {
    let rt = &st.ddns;
    match e.source(f) {
        AddrSource::Wan => {
            let Some(iface) = wan else { return (None, Some("还没有配置 WAN".into())) };
            let Some(json) = iface_json(st, iface).await else { return (None, Some(format!("读不到网卡 {iface}（WAN 没连上？）"))) };
            match pick_from_ip_json(&json, f) {
                Some(IpAddr::V4(a)) if v4_is_private(a) => {
                    (Some(a.to_string()), Some("这是内网地址（运营商没给公网 IP），外网访问不到，建议改用外部查询".into()))
                }
                Some(a) => (Some(a.to_string()), None),
                // 前缀委派：WAN 上没有公网 IPv6，路由器自己的公网地址在 br-lan 上（委派前缀里的 ::1）
                None if f == Family::V6 => match lan_prefix(st).await {
                    Ok(p) if v6_is_global(join_prefix(p, Ipv6Addr::from(1u128))) => (
                        Some(join_prefix(p, Ipv6Addr::from(1u128)).to_string()),
                        Some("WAN 上没有公网 IPv6，使用局域网前缀里路由器自己的地址（运营商委派的前缀）".into()),
                    ),
                    _ => (None, Some(format!("网卡 {iface} 上没有全局 IPv6 地址，局域网也没有公网前缀"))),
                },
                None => (None, Some(format!("网卡 {iface} 上没有 IPv4 地址"))),
            }
        }
        AddrSource::LanDevice => {
            let Some(iid) = parse_iid(&e.device).filter(|_| f == Family::V6) else {
                return (None, Some("“局域网设备”只用于 IPv6，并且要填设备地址的后 64 位".into()));
            };
            match lan_prefix(st).await {
                Ok(p) => {
                    let a = join_prefix(p, iid);
                    if v6_is_global(a) { (Some(a.to_string()), None) } else { (None, Some("局域网前缀不是公网地址".into())) }
                }
                Err(m) => (None, Some(m)),
            }
        }
        AddrSource::External => {
            let urls = if f == Family::V4 { cfg.v4_query_urls() } else { cfg.v6_query_urls() };
            let cached = rt.lock().ext.get(&f).cloned().filter(|c| c.urls == urls);
            // 查到了：按间隔缓存；没查到：只缓存 1 分钟，不然偶尔一次网络失败要等一整个间隔才再查
            let max_age = |c: &ExtCache| if c.addr.is_some() { i64::from(cfg.interval_min) * 60_000 } else { EXT_FAIL_CACHE_MS };
            let c = match cached {
                Some(c) if !fresh && now - c.at_ms < max_age(&c) => c,
                _ => {
                    let c = match query_external(rt, &urls, f).await {
                        Ok(a) => ExtCache { addr: Some(a.to_string()), at_ms: now, error: None, urls },
                        Err(m) => ExtCache { addr: None, at_ms: now, error: Some(m), urls },
                    };
                    rt.lock().ext.insert(f, c.clone());
                    c
                }
            };
            (c.addr.clone(), c.error.map(|m| format!("外部查询失败：{m}")))
        }
    }
}

// ───────────── 调用服务商 ─────────────

struct Fail {
    err: ProviderError,
    retry_after: Option<u64>,
}

impl From<ProviderError> for Fail {
    fn from(err: ProviderError) -> Self {
        Self { err, retry_after: None }
    }
}

type Flow<T> = Result<T, Fail>;

async fn call(rt: &Runtime, req: HttpReq) -> Flow<Resp> {
    Ok(send(&rt.http.api, rt.http.restrict, &req).await?)
}

fn with(r: &Resp) -> impl Fn(ProviderError) -> Fail + '_ {
    move |err| Fail { err, retry_after: r.retry_after }
}

fn not_found(e: &Entry, f: Family) -> ProviderError {
    ProviderError::new(
        ErrKind::NotFound,
        format!("服务商那边还没有 {} 的 {} 记录，请先到服务商后台建好（Ferrite 不会自动创建）", e.fqdn(), f.record_type()),
    )
}

/// 记录在哪（Cloudflare 还要区域 ID）
struct Found {
    rec: pv::Record,
    zone_id: String,
}

async fn find_record(rt: &Runtime, ep: &Endpoints, e: &Entry, f: Family) -> Flow<Option<Found>> {
    let fqdn = e.fqdn();
    let ts = crate::db::now_secs();
    match &e.provider {
        Provider::Cloudflare { token } => {
            let r = call(rt, pv::cf_zone_req(ep, token, &e.zone)).await?;
            let zone_id = pv::cf_parse_zone(r.status, &r.body, &e.zone).map_err(with(&r))?;
            let r = call(rt, pv::cf_record_req(ep, token, &zone_id, f, &fqdn)).await?;
            Ok(pv::cf_parse_record(r.status, &r.body, &fqdn).map_err(with(&r))?.map(|rec| Found { rec, zone_id }))
        }
        Provider::Aliyun { key_id, secret } => {
            let r = call(rt, pv::ali_query_req(ep, key_id, secret, &e.zone, &e.host, f, ts, &new_token())).await?;
            Ok(pv::ali_parse_records(r.status, &r.body, &fqdn).map_err(with(&r))?.map(|rec| Found { rec, zone_id: String::new() }))
        }
        Provider::Dnspod { key_id, secret } => {
            let r = call(rt, pv::tc_query_req(ep, key_id, secret, &e.zone, &e.host, f, ts)).await?;
            Ok(pv::tc_parse_records(r.status, &r.body, &fqdn).map_err(with(&r))?.map(|rec| Found { rec, zone_id: String::new() }))
        }
        _ => Ok(None),
    }
}

/// 可查询的服务商：查 → 不存在报错 → 一样就不动 → 不一样才改。返回 (是否改了, 原来的值)
async fn update_queryable(rt: &Runtime, ep: &Endpoints, e: &Entry, f: Family, ip: &str) -> Flow<(bool, Option<String>)> {
    let Some(found) = find_record(rt, ep, e, f).await? else { return Err(not_found(e, f).into()) };
    let old = found.rec.value.clone();
    if old == ip {
        return Ok((false, Some(old)));
    }
    let ts = crate::db::now_secs();
    match &e.provider {
        Provider::Cloudflare { token } => {
            let r = call(rt, pv::cf_update_req(ep, token, &found.zone_id, &found.rec.id, ip)).await?;
            pv::cf_parse_update(r.status, &r.body).map_err(with(&r))?;
        }
        Provider::Aliyun { key_id, secret } => {
            let r = call(rt, pv::ali_update_req(ep, key_id, secret, &e.host, f, &found.rec, ip, ts, &new_token())).await?;
            pv::ali_parse_update(r.status, &r.body).map_err(with(&r))?;
        }
        Provider::Dnspod { key_id, secret } => {
            let r = call(rt, pv::tc_update_req(ep, key_id, secret, &e.zone, &e.host, f, &found.rec, ip, ts)).await?;
            pv::tc_parse_update(r.status, &r.body).map_err(with(&r))?;
        }
        _ => {}
    }
    Ok((true, Some(old)))
}

// ───────────── 预览（只读） ─────────────

#[derive(Debug, Clone, Serialize)]
pub struct PreviewItem {
    pub family: Family,
    pub addr: Option<String>,
    pub addr_note: Option<String>,
    /// 服务商那边现在的值
    pub record: Option<String>,
    /// update / unchanged / no_addr / cannot_query / not_found / error
    pub action: &'static str,
    pub message: String,
}

pub async fn preview_entry(st: &AppState, cfg: &DdnsConfig, e: &Entry) -> Vec<PreviewItem> {
    let wan = wan_iface(st).await;
    let secrets = cfg.secrets();
    let ep = &st.cfg.ddns.endpoints;
    let mut out = Vec::new();
    for f in e.families() {
        let (addr, addr_note) = detect(st, cfg, e, f, &wan, now_ms(), true).await;
        let item = |record: Option<String>, action, message: String| PreviewItem {
            family: f,
            addr: addr.clone(),
            addr_note: addr_note.clone(),
            record,
            action,
            message: redact(&message, &secrets),
        };
        let Some(a) = addr.clone() else {
            out.push(item(None, "no_addr", "没检测到地址，不会更新".into()));
            continue;
        };
        if !e.provider.can_query() {
            out.push(item(None, "cannot_query", format!("{} 不提供查询，启用后会直接把记录设为 {a}", e.provider.label())));
            continue;
        }
        out.push(match find_record(&st.ddns, ep, e, f).await {
            Ok(Some(found)) if found.rec.value == a => item(Some(found.rec.value), "unchanged", format!("记录已经是 {a}，不用改")),
            Ok(Some(found)) => {
                let old = found.rec.value.clone();
                item(Some(old.clone()), "update", format!("会把 {} 记录从 {old} 改为 {a}", f.record_type()))
            }
            Ok(None) => item(None, "not_found", not_found(e, f).message),
            Err(x) => item(None, if x.err.kind == ErrKind::NotFound { "not_found" } else { "error" }, x.err.message),
        });
    }
    out
}

// ───────────── 一次检查 ─────────────

async fn ensure_loaded(st: &AppState) {
    if st.ddns.lock().loaded {
        return;
    }
    let rows = load_states(st).await.unwrap_or_default();
    let mut g = st.ddns.lock();
    for (key, last_ok, verified_ms, record) in rows {
        let Some((target, fam)) = key.rsplit_once('|') else { continue };
        let f = if fam == "v6" { Family::V6 } else { Family::V4 };
        let fs = g.fams.entry((target.to_string(), f)).or_default();
        fs.last_ok = last_ok;
        fs.verified_ms = verified_ms;
        fs.record = record;
    }
    g.loaded = true;
}

/// 记下一次尝试的结局：更新状态、写历史、写日志
async fn finish(st: &AppState, e: &Entry, f: Family, addr: &str, r: Flow<(bool, Option<String>)>, secrets: &[String]) -> Attempt {
    let now = now_ms();
    let key = (e.target_key(), f);
    let (attempt, persist) = {
        let mut g = st.ddns.lock();
        let fs = g.fams.entry(key.clone()).or_default();
        let attempt = match r {
            Ok((changed, old)) => {
                fs.last_ok = Some(addr.to_string());
                fs.verified_ms = now;
                fs.record = Some(addr.to_string());
                fs.failures = 0;
                fs.next_ms = 0;
                fs.stopped = false;
                let message = match (changed, old) {
                    (false, _) => format!("记录已经是 {addr}，不用改"),
                    (true, Some(o)) => format!("{} 记录已从 {o} 改为 {addr}", f.record_type()),
                    (true, None) => format!("已提交 {addr}"),
                };
                Attempt { at_ms: now, result: if changed { "updated" } else { "unchanged" }, message }
            }
            Err(x) => {
                fs.failures += 1;
                let wait = match x.err.kind {
                    ErrKind::Auth => {
                        fs.stopped = true;
                        0
                    }
                    // 服务商给的等待时间（最多 1 小时），但不短于正常退避：Retry-After: 0 也不会每个节拍都重试
                    ErrKind::RateLimited => x.retry_after.map(|s| (s.min(3600) as i64) * 1000).unwrap_or(0).max(backoff_ms(fs.failures)),
                    _ => backoff_ms(fs.failures),
                };
                fs.next_ms = now + wait;
                let tail = if fs.stopped {
                    "（已停止自动重试：请检查密钥和权限；改了密钥后保存，或在服务商后台补好权限后点「立即更新」即可恢复）".to_string()
                } else {
                    format!("（第 {} 次失败，{} 分钟后重试）", fs.failures, (wait + 59_999) / 60_000)
                };
                Attempt { at_ms: now, result: "failed", message: format!("{}{tail}", redact(&x.err.message, secrets)) }
            }
        };
        fs.last = Some(attempt.clone());
        (attempt, fs.clone())
    };
    if attempt.result != "failed" {
        save_state(st, state_key(&key.0, f), &persist).await;
    }
    add_history(st, &e.name, f, &attempt, Some(addr)).await;
    crate::bark_events::ddns(st, &e.name, f, persist.failures, persist.stopped).await;
    match attempt.result {
        // 系统日志可能会被转发，记录名称、完整地址及服务商响应仅留在管理员可见的本机历史中。
        "updated" => tracing::info!("DDNS {} 记录已更新", f.record_type()),
        "failed" => tracing::warn!("DDNS {} 更新失败，请在面板查看更新历史", f.record_type()),
        _ => {}
    }
    attempt
}

/// 检查一遍。`force` = 只处理这一条，并且不管退避、“停下”、地址是否变化（“立即更新”用）。
/// 返回本次实际尝试的结果。
pub async fn tick(st: &AppState, force: Option<&str>) -> Vec<(String, Family, Attempt)> {
    let _busy = st.ddns.busy.lock().await;
    run_once(st, force).await
}

/// 「立即更新」：后台正在检查时最多等 [`UPDATE_NOW_WAIT`]，等不到返回 None（不让网页一直转圈）
pub async fn update_now(st: &AppState, name: &str) -> Option<Vec<(String, Family, Attempt)>> {
    let _busy = tokio::time::timeout(UPDATE_NOW_WAIT, st.ddns.busy.lock()).await.ok()?;
    Some(run_once(st, Some(name)).await)
}

async fn run_once(st: &AppState, force: Option<&str>) -> Vec<(String, Family, Attempt)> {
    let rt = &st.ddns;
    let Ok(Some(cfg)) = crate::api_ddns::load_saved(&st.cfg).await else { return Vec::new() };
    ensure_loaded(st).await;
    let wan = wan_iface(st).await;
    let secrets = cfg.secrets();
    let ep = st.cfg.ddns.endpoints.clone();
    let mut results = Vec::new();
    for e in &cfg.entries {
        let forced = force == Some(e.name.as_str());
        if force.is_some() && !forced || !forced && !e.enabled {
            continue;
        }
        let target = e.target_key();
        let fp = entry_fp(e);
        let now = now_ms();
        let mut addrs: HashMap<Family, String> = HashMap::new();
        let mut due = Vec::new();
        for f in e.families() {
            let (addr, note) = detect(st, &cfg, e, f, &wan, now, forced).await;
            let mut g = rt.lock();
            let fs = g.fams.entry((target.clone(), f)).or_default();
            if fs.cfg_fp != fp {
                // 配置改过：退避和“停下”都重新开始
                fs.failures = 0;
                fs.stopped = false;
                fs.next_ms = 0;
                fs.cfg_fp = fp.clone();
            }
            fs.addr = addr.clone();
            fs.addr_note = note.clone();
            let Some(a) = addr else {
                if forced {
                    let at = Attempt { at_ms: now, result: "failed", message: format!("没检测到地址：{}", note.unwrap_or_default()) };
                    fs.last = Some(at.clone());
                    results.push((e.name.clone(), f, at));
                }
                continue;
            };
            addrs.insert(f, a.clone());
            if !forced && (fs.stopped || now < fs.next_ms) {
                continue;
            }
            // 上次失败了（包括「立即更新」失败）也要按退避时间重试，不然地址没变时会一直停在失败
            if forced || fs.failures > 0 || fs.last_ok.as_deref() != Some(a.as_str()) || now - fs.verified_ms >= VERIFY_EVERY_MS {
                due.push(f);
            }
        }
        if due.is_empty() {
            continue;
        }
        match &e.provider {
            Provider::Duckdns { token } => {
                // 一次请求带上所有已知地址（不带的话 DuckDNS 会改成请求来源地址）。
                // 所以勾选的地址类型有一个没检测到，这一轮就不发，免得把那条记录改成请求来源地址
                if addrs.len() < e.families().len() {
                    continue;
                }
                let req = pv::duck_req(&ep, &e.host, token, addrs.get(&Family::V4).map(String::as_str), addrs.get(&Family::V6).map(String::as_str));
                let r: Flow<()> = match call(rt, req).await {
                    Ok(resp) => pv::duck_parse(resp.status, &resp.body).map_err(with(&resp)),
                    Err(x) => Err(x),
                };
                for (f, a) in addrs.iter().collect::<std::collections::BTreeMap<_, _>>() {
                    let rr = match &r {
                        Ok(()) => Ok((true, None)),
                        Err(x) => Err(Fail { err: x.err.clone(), retry_after: x.retry_after }),
                    };
                    results.push((e.name.clone(), *f, finish(st, e, *f, a, rr, &secrets).await));
                }
            }
            Provider::Custom(c) => {
                for f in due {
                    let a = addrs[&f].clone();
                    let vars = TemplateVars {
                        ip: a.clone(),
                        ipv4: addrs.get(&Family::V4).cloned().unwrap_or_default(),
                        ipv6: addrs.get(&Family::V6).cloned().unwrap_or_default(),
                        domain: e.fqdn(),
                        secret: c.secret.clone(),
                    };
                    let r = match call(rt, pv::custom_req(c, &vars)).await {
                        Ok(resp) => pv::custom_parse(resp.status, &resp.body, &c.success_keyword).map(|_| (true, None)).map_err(with(&resp)),
                        Err(x) => Err(x),
                    };
                    results.push((e.name.clone(), f, finish(st, e, f, &a, r, &secrets).await));
                }
            }
            _ => {
                for f in due {
                    let a = addrs[&f].clone();
                    let r = update_queryable(rt, &ep, e, f, &a).await;
                    results.push((e.name.clone(), f, finish(st, e, f, &a, r, &secrets).await));
                }
            }
        }
    }
    results
}

/// 后台任务：启动后立即检查一次，之后每个节拍一次；保存配置后立刻再查一次。
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut shutdown = st.shutdown.subscribe();
        loop {
            tick(&st, None).await;
            tokio::select! {
                _ = tokio::time::sleep(st.cfg.ddns.tick) => {}
                _ = st.ddns.wake.notified() => {}
                _ = shutdown.changed() => break,
            }
        }
    });
}

/// 保存配置后：清掉已删除条目的历史，叫醒后台任务
pub async fn on_saved(st: &AppState, cfg: &DdnsConfig) {
    prune_history(st, cfg.entries.iter().map(|e| e.name.clone()).collect()).await;
    st.ddns.wake.notify_one();
}
