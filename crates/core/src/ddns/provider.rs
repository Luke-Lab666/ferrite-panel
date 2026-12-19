//! 各服务商的请求构造与响应解析（纯函数，不发请求；panel 负责真正发出去）。
//!
//! 流程（Cloudflare / 阿里云 / DNSPod）：查记录 → 不存在就报错（不自动创建）→ 值一样就不动 → 不一样才改。
//! DuckDNS 和自定义 URL 不能查询，直接写。

use serde_json::{Value, json};

use super::sign::{aliyun_signature, percent_encode, tc3_authorization, utc_iso8601};
use super::{CustomProvider, Family, HttpMethod};

/// 一个要发出的 HTTP 请求
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpReq {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

/// 服务商那边的一条记录
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub id: String,
    pub value: String,
    /// 原来的线路（DNSPod：名称 + 线路 ID；阿里云：线路代码，ID 留空）。改记录时原样带回，不然会被改成默认线路
    pub line: Option<(String, String)>,
    /// 原来的 TTL：改记录时原样带回（阿里云 / DNSPod 不传就重置成 600）
    pub ttl: Option<u64>,
    /// DNSPod 记录原来的状态（ENABLE / DISABLE）：不传会被重新启用
    pub status: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrKind {
    /// 密钥无效或没权限：不再自动重试，等用户改配置
    Auth,
    /// 服务商那边没有这条记录
    NotFound,
    /// 被限流
    RateLimited,
    /// 其他（网络、服务商故障等）：按退避重试
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderError {
    pub kind: ErrKind,
    pub message: String,
}

impl ProviderError {
    pub fn new(kind: ErrKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into() }
    }
}

pub type PResult<T> = Result<T, ProviderError>;

/// 各服务商的接口地址（测试时可以指向假服务商）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoints {
    pub cloudflare: String,
    pub aliyun: String,
    pub dnspod: String,
    pub duckdns: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            cloudflare: "https://api.cloudflare.com/client/v4".into(),
            aliyun: "https://alidns.aliyuncs.com".into(),
            dnspod: "https://dnspod.tencentcloudapi.com".into(),
            duckdns: "https://www.duckdns.org".into(),
        }
    }
}

/// 服务商返回的说明文字最多留多少字符（之后还会脱敏）
const MAX_MSG: usize = 200;

/// 截断用统一的截断标记：脱敏时据此把截在末尾的半截密钥也打码
/// 截取服务商响应用于提示。控制字符（换行、终端转义等）换成空格，避免伪造日志行或污染审计导出。
fn short(s: &str) -> String {
    let t: String = s.trim().chars().take(MAX_MSG).map(|c| if c.is_control() { ' ' } else { c }).collect();
    if s.trim().chars().count() > MAX_MSG { format!("{t}{}", ferrite_proto::logs::TRUNCATED_MARK) } else { t }
}

fn json_body(body: &str) -> PResult<Value> {
    serde_json::from_str(body).map_err(|_| ProviderError::new(ErrKind::Other, format!("服务商返回的不是 JSON：{}", short(body))))
}

/// 按 HTTP 状态码先粗分一下
fn status_kind(status: u16) -> Option<ErrKind> {
    match status {
        401 | 403 => Some(ErrKind::Auth),
        429 => Some(ErrKind::RateLimited),
        200..=299 => None,
        _ => Some(ErrKind::Other),
    }
}

/// 和 HTTP 请求里的 Host 头一致：非默认端口要带上（TC3 签名对 Host 头签名）
fn host_of(base: &str) -> String {
    url::Url::parse(base)
        .ok()
        .and_then(|u| u.host_str().map(|h| match u.port() {
            Some(p) => format!("{h}:{p}"),
            None => h.to_string(),
        }))
        .unwrap_or_default()
}

/// 同名记录不止一条时挑哪条：只有一条就是它；多条时挑默认线路的；还分不出来就报错
fn pick_one(mut recs: Vec<(Record, bool)>, fqdn: &str) -> PResult<Option<Record>> {
    match recs.len() {
        0 => Ok(None),
        1 => Ok(recs.pop().map(|r| r.0)),
        n => {
            let defaults: Vec<Record> = recs.into_iter().filter(|r| r.1).map(|r| r.0).collect();
            if defaults.len() == 1 {
                Ok(defaults.into_iter().next())
            } else {
                Err(ProviderError::new(ErrKind::Other, format!("{fqdn} 有 {n} 条同类型记录，不知道该改哪一条，请在服务商后台只留一条")))
            }
        }
    }
}

// ───────────── Cloudflare ─────────────

fn cf_headers(token: &str) -> Vec<(String, String)> {
    vec![("Authorization".into(), format!("Bearer {token}")), ("Content-Type".into(), "application/json".into())]
}

pub fn cf_zone_req(ep: &Endpoints, token: &str, zone: &str) -> HttpReq {
    HttpReq { method: "GET", url: format!("{}/zones?name={}", ep.cloudflare, percent_encode(zone)), headers: cf_headers(token), body: None }
}

pub fn cf_record_req(ep: &Endpoints, token: &str, zone_id: &str, f: Family, fqdn: &str) -> HttpReq {
    HttpReq {
        method: "GET",
        url: format!("{}/zones/{}/dns_records?type={}&name={}", ep.cloudflare, percent_encode(zone_id), f.record_type(), percent_encode(fqdn)),
        headers: cf_headers(token),
        body: None,
    }
}

pub fn cf_update_req(ep: &Endpoints, token: &str, zone_id: &str, record_id: &str, ip: &str) -> HttpReq {
    HttpReq {
        method: "PATCH",
        url: format!("{}/zones/{}/dns_records/{}", ep.cloudflare, percent_encode(zone_id), percent_encode(record_id)),
        headers: cf_headers(token),
        body: Some(json!({ "content": ip }).to_string()),
    }
}

fn cf_check(status: u16, body: &str) -> PResult<Value> {
    let v = json_body(body);
    let ok = v.as_ref().ok().and_then(|v| v["success"].as_bool()).unwrap_or(false);
    if let (Ok(v), true, None) = (&v, ok, status_kind(status)) {
        return Ok(v.clone());
    }
    let msg = v
        .as_ref()
        .ok()
        .and_then(|v| v["errors"].as_array().cloned())
        .map(|es| es.iter().map(|e| format!("{} {}", e["code"], e["message"].as_str().unwrap_or(""))).collect::<Vec<_>>().join("；"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("HTTP {status}"));
    // 9109 / 10000 / 9103：令牌无效或没权限
    let auth = msg.contains("10000") || msg.contains("9109") || msg.contains("9103") || msg.contains("Authentication");
    let kind = if auth { ErrKind::Auth } else { status_kind(status).unwrap_or(ErrKind::Other) };
    Err(ProviderError::new(kind, format!("Cloudflare：{}", short(&msg))))
}

pub fn cf_parse_zone(status: u16, body: &str, zone: &str) -> PResult<String> {
    let v = cf_check(status, body)?;
    v["result"]
        .as_array()
        .and_then(|a| a.first())
        .and_then(|z| z["id"].as_str())
        .map(str::to_string)
        .ok_or_else(|| ProviderError::new(ErrKind::NotFound, format!("Cloudflare 账号里没有 {zone} 这个域名，或令牌没有它的权限")))
}

/// 新建 TXT 记录（申请证书时的 `_acme-challenge`，用完就删）
pub fn cf_txt_create_req(ep: &Endpoints, token: &str, zone_id: &str, name: &str, content: &str) -> HttpReq {
    HttpReq {
        method: "POST",
        url: format!("{}/zones/{}/dns_records", ep.cloudflare, percent_encode(zone_id)),
        headers: cf_headers(token),
        body: Some(json!({ "type": "TXT", "name": name, "content": content, "ttl": 60 }).to_string()),
    }
}

pub fn cf_delete_req(ep: &Endpoints, token: &str, zone_id: &str, record_id: &str) -> HttpReq {
    HttpReq {
        method: "DELETE",
        url: format!("{}/zones/{}/dns_records/{}", ep.cloudflare, percent_encode(zone_id), percent_encode(record_id)),
        headers: cf_headers(token),
        body: None,
    }
}

/// 新建记录的回复：取出记录 ID
pub fn cf_parse_created(status: u16, body: &str) -> PResult<String> {
    let v = cf_check(status, body)?;
    v["result"]["id"].as_str().map(str::to_string).ok_or_else(|| ProviderError::new(ErrKind::Other, "Cloudflare：回复里没有记录 ID"))
}

pub fn cf_parse_deleted(status: u16, body: &str) -> PResult<()> {
    cf_check(status, body).map(|_| ())
}

pub fn cf_parse_record(status: u16, body: &str, fqdn: &str) -> PResult<Option<Record>> {
    let v = cf_check(status, body)?;
    let recs = v["result"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    Some((Record { id: r["id"].as_str()?.into(), value: r["content"].as_str()?.into(), line: None, ttl: None, status: None }, true))
                })
                .collect()
        })
        .unwrap_or_default();
    pick_one(recs, fqdn)
}

pub fn cf_parse_update(status: u16, body: &str) -> PResult<()> {
    cf_check(status, body).map(|_| ())
}

// ───────────── 阿里云 ─────────────

/// 一个阿里云云解析 RPC 请求（GET，签名放在查询串里）
pub fn ali_req(ep: &Endpoints, key_id: &str, secret: &str, action: &str, extra: &[(&str, &str)], ts: i64, nonce: &str) -> HttpReq {
    let mut params: Vec<(String, String)> = vec![
        ("Action".into(), action.into()),
        ("Format".into(), "JSON".into()),
        ("Version".into(), "2015-01-09".into()),
        ("AccessKeyId".into(), key_id.into()),
        ("SignatureMethod".into(), "HMAC-SHA1".into()),
        ("SignatureVersion".into(), "1.0".into()),
        ("SignatureNonce".into(), nonce.into()),
        ("Timestamp".into(), utc_iso8601(ts)),
    ];
    params.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    let sig = aliyun_signature("GET", &params, secret);
    params.push(("Signature".into(), sig));
    let q = params.iter().map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v))).collect::<Vec<_>>().join("&");
    HttpReq { method: "GET", url: format!("{}/?{q}", ep.aliyun), headers: Vec::new(), body: None }
}

/// 查记录：DescribeSubDomainRecords（根域名本身用 `@.example.com`）
#[allow(clippy::too_many_arguments)]
pub fn ali_query_req(ep: &Endpoints, key_id: &str, secret: &str, zone: &str, host: &str, f: Family, ts: i64, nonce: &str) -> HttpReq {
    let sub = format!("{}.{zone}", if host.is_empty() { "@" } else { host });
    ali_req(ep, key_id, secret, "DescribeSubDomainRecords", &[("SubDomain", &sub), ("DomainName", zone), ("Type", f.record_type())], ts, nonce)
}

#[allow(clippy::too_many_arguments)]
pub fn ali_update_req(ep: &Endpoints, key_id: &str, secret: &str, host: &str, f: Family, rec: &Record, ip: &str, ts: i64, nonce: &str) -> HttpReq {
    let rr = if host.is_empty() { "@" } else { host };
    let ttl = rec.ttl.map(|t| t.to_string());
    let mut extra = vec![("RecordId", rec.id.as_str()), ("RR", rr), ("Type", f.record_type()), ("Value", ip)];
    // 线路和 TTL 不传的话阿里云会改成 default / 600，所以按查到的原样带回
    if let Some((line, _)) = &rec.line {
        extra.push(("Line", line.as_str()));
    }
    if let Some(t) = &ttl {
        extra.push(("TTL", t.as_str()));
    }
    ali_req(ep, key_id, secret, "UpdateDomainRecord", &extra, ts, nonce)
}

fn ali_check(status: u16, body: &str) -> PResult<Value> {
    let v = json_body(body)?;
    if status_kind(status).is_none() && v.get("Code").is_none() {
        return Ok(v);
    }
    let code = v["Code"].as_str().unwrap_or("");
    let kind = if code.starts_with("InvalidAccessKeyId") || code.starts_with("SignatureDoesNotMatch") || code.starts_with("Forbidden")
        || code.starts_with("IncompleteSignature") || code.contains("NoPermission")
    {
        ErrKind::Auth
    } else if code.starts_with("Throttling") {
        ErrKind::RateLimited
    } else if code.starts_with("InvalidDomainName") || code == "DomainRecordNotBelongToUser" {
        ErrKind::NotFound
    } else {
        status_kind(status).unwrap_or(ErrKind::Other)
    };
    Err(ProviderError::new(kind, format!("阿里云：{code} {}", short(v["Message"].as_str().unwrap_or("")))))
}

pub fn ali_parse_records(status: u16, body: &str, fqdn: &str) -> PResult<Option<Record>> {
    let v = ali_check(status, body)?;
    let recs = v["DomainRecords"]["Record"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    let line = r["Line"].as_str().unwrap_or("default").to_string();
                    let is_default = line == "default";
                    let rec = Record {
                        id: r["RecordId"].as_str()?.into(),
                        value: r["Value"].as_str()?.into(),
                        line: Some((line, String::new())),
                        ttl: r["TTL"].as_u64(),
                        status: None,
                    };
                    Some((rec, is_default))
                })
                .collect()
        })
        .unwrap_or_default();
    pick_one(recs, fqdn)
}

pub fn ali_parse_update(status: u16, body: &str) -> PResult<()> {
    match ali_check(status, body) {
        Ok(_) => Ok(()),
        // 值本来就一样：算成功
        Err(e) if e.message.contains("DomainRecordDuplicate") => Ok(()),
        Err(e) => Err(e),
    }
}

// ───────────── DNSPod（腾讯云 API 3.0） ─────────────

pub fn tc_req(ep: &Endpoints, key_id: &str, secret: &str, action: &str, payload: &Value, ts: i64) -> HttpReq {
    let host = host_of(&ep.dnspod);
    let body = payload.to_string();
    let auth = tc3_authorization(key_id, secret, "dnspod", &host, ts, &body);
    HttpReq {
        method: "POST",
        url: format!("{}/", ep.dnspod.trim_end_matches('/')),
        headers: vec![
            ("Authorization".into(), auth),
            ("Content-Type".into(), "application/json; charset=utf-8".into()),
            ("X-TC-Action".into(), action.into()),
            ("X-TC-Timestamp".into(), ts.to_string()),
            ("X-TC-Version".into(), "2021-03-23".into()),
        ],
        body: Some(body),
    }
}

pub fn tc_query_req(ep: &Endpoints, key_id: &str, secret: &str, zone: &str, host: &str, f: Family, ts: i64) -> HttpReq {
    let sub = if host.is_empty() { "@" } else { host };
    tc_req(ep, key_id, secret, "DescribeRecordList", &json!({ "Domain": zone, "Subdomain": sub, "RecordType": f.record_type() }), ts)
}

#[allow(clippy::too_many_arguments)]
pub fn tc_update_req(ep: &Endpoints, key_id: &str, secret: &str, zone: &str, host: &str, f: Family, rec: &Record, ip: &str, ts: i64) -> HttpReq {
    let sub = if host.is_empty() { "@" } else { host };
    let (line, line_id) = rec.line.clone().unwrap_or_else(|| ("默认".into(), "0".into()));
    let rid: Value = rec.id.parse::<u64>().map(Value::from).unwrap_or_else(|_| Value::from(rec.id.clone()));
    let mut payload = json!({ "Domain": zone, "SubDomain": sub, "RecordType": f.record_type(), "RecordLine": line,
                              "RecordLineId": line_id, "Value": ip, "RecordId": rid });
    // TTL、状态不传的话 DNSPod 会改成 600、启用，所以按查到的原样带回
    if let Some(t) = rec.ttl {
        payload["TTL"] = Value::from(t);
    }
    if let Some(s) = &rec.status {
        payload["Status"] = Value::from(s.clone());
    }
    tc_req(ep, key_id, secret, "ModifyRecord", &payload, ts)
}

/// Ok(Response)；“没有记录”单独返回 NotFound
fn tc_check(status: u16, body: &str) -> PResult<Value> {
    let v = json_body(body)?;
    let r = v["Response"].clone();
    let Some(err) = r.get("Error") else {
        return match status_kind(status) {
            None => Ok(r),
            Some(k) => Err(ProviderError::new(k, format!("DNSPod：HTTP {status}"))),
        };
    };
    let code = err["Code"].as_str().unwrap_or("");
    // AuthFailure.SignatureExpire 是本机时间不准（比如开机后还没对时），等对好时就好了，按普通失败重试
    let kind = if code == "AuthFailure.SignatureExpire" {
        ErrKind::Other
    } else if code.starts_with("AuthFailure") || code.starts_with("UnauthorizedOperation") {
        ErrKind::Auth
    } else if code.starts_with("RequestLimitExceeded") {
        ErrKind::RateLimited
    } else if code.starts_with("ResourceNotFound") || code.contains("DomainNotExists") || code.contains("NoDataOfRecord") {
        ErrKind::NotFound
    } else {
        ErrKind::Other
    };
    Err(ProviderError::new(kind, format!("DNSPod：{code} {}", short(err["Message"].as_str().unwrap_or("")))))
}

pub fn tc_parse_records(status: u16, body: &str, fqdn: &str) -> PResult<Option<Record>> {
    let r = match tc_check(status, body) {
        Ok(r) => r,
        // 记录列表为空时 DNSPod 返回这个错误
        Err(e) if e.message.contains("NoDataOfRecord") => return Ok(None),
        Err(e) => return Err(e),
    };
    let recs = r["RecordList"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    let id = x["RecordId"].as_u64().map(|n| n.to_string()).or_else(|| x["RecordId"].as_str().map(str::to_string))?;
                    let line = x["Line"].as_str().unwrap_or("默认").to_string();
                    let line_id = x["LineId"].as_str().unwrap_or("0").to_string();
                    let is_default = line_id == "0";
                    let ttl = x["TTL"].as_u64();
                    let status = x["Status"].as_str().map(str::to_string);
                    Some((Record { id, value: x["Value"].as_str()?.into(), line: Some((line, line_id)), ttl, status }, is_default))
                })
                .collect()
        })
        .unwrap_or_default();
    pick_one(recs, fqdn)
}

pub fn tc_parse_update(status: u16, body: &str) -> PResult<()> {
    tc_check(status, body).map(|_| ())
}

// ───────────── DuckDNS ─────────────

/// 一次请求同时带上要更新的 IPv4 / IPv6（必须明确带 ip，否则 DuckDNS 会用请求来源地址）
pub fn duck_req(ep: &Endpoints, sub: &str, token: &str, v4: Option<&str>, v6: Option<&str>) -> HttpReq {
    let mut url = format!("{}/update?domains={}&token={}&verbose=true", ep.duckdns, percent_encode(sub), percent_encode(token));
    if let Some(a) = v4 {
        url.push_str(&format!("&ip={}", percent_encode(a)));
    }
    if let Some(a) = v6 {
        url.push_str(&format!("&ipv6={}", percent_encode(a)));
    }
    HttpReq { method: "GET", url, headers: Vec::new(), body: None }
}

pub fn duck_parse(status: u16, body: &str) -> PResult<()> {
    let first = body.lines().next().unwrap_or("").trim();
    if status_kind(status).is_none() && first == "OK" {
        return Ok(());
    }
    // DuckDNS 对令牌错、域名不属于这个令牌都只回 KO
    let kind = if first == "KO" { ErrKind::Auth } else { status_kind(status).unwrap_or(ErrKind::Other) };
    Err(ProviderError::new(kind, if first == "KO" { "DuckDNS 返回 KO：Token 不对或子域名不属于这个账号".into() } else { format!("DuckDNS：HTTP {status} {}", short(body)) }))
}

// ───────────── 自定义 URL ─────────────

/// 模板变量（没有的留空）
#[derive(Debug, Clone, Default)]
pub struct TemplateVars {
    pub ip: String,
    pub ipv4: String,
    pub ipv6: String,
    pub domain: String,
    pub secret: String,
}

impl TemplateVars {
    pub fn sample() -> Self {
        Self { ip: "192.0.2.1".into(), ipv4: "192.0.2.1".into(), ipv6: "2001:db8::1".into(), domain: "home.example.com".into(), secret: "x".into() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Escape {
    /// 放进网址：值做百分号编码
    Url,
    /// 原样
    Raw,
}

pub fn fill_template(t: &str, v: &TemplateVars, esc: Escape) -> String {
    let e = |s: &str| if esc == Escape::Url { percent_encode(s) } else { s.to_string() };
    t.replace("{ipv4}", &e(&v.ipv4))
        .replace("{ipv6}", &e(&v.ipv6))
        .replace("{ip}", &e(&v.ip))
        .replace("{domain}", &e(&v.domain))
        .replace("{secret}", &e(&v.secret))
}

pub fn custom_req(c: &CustomProvider, v: &TemplateVars) -> HttpReq {
    let url = fill_template(&c.url, v, Escape::Url);
    match c.method {
        HttpMethod::Get => HttpReq { method: "GET", url, headers: Vec::new(), body: None },
        HttpMethod::Post => {
            let body = fill_template(&c.body, v, Escape::Raw);
            let ct = if body.trim_start().starts_with('{') { "application/json" } else { "application/x-www-form-urlencoded" };
            HttpReq { method: "POST", url, headers: vec![("Content-Type".into(), ct.into())], body: Some(body) }
        }
    }
}

pub fn custom_parse(status: u16, body: &str, keyword: &str) -> PResult<()> {
    if let Some(k) = status_kind(status) {
        return Err(ProviderError::new(k, format!("HTTP {status} {}", short(body))));
    }
    if !keyword.is_empty() && !body.contains(keyword) {
        return Err(ProviderError::new(ErrKind::Other, format!("响应里没有关键字「{keyword}」：{}", short(body))));
    }
    Ok(())
}

/// 记录日志 / 历史时只写自定义地址的域名部分（路径和查询串里可能有密钥）
pub fn url_host_only(u: &str) -> String {
    url::Url::parse(u).ok().and_then(|x| x.host_str().map(str::to_string)).unwrap_or_else(|| "（地址无法解析）".into())
}
