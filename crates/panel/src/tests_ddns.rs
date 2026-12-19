//! DDNS 全流程测试：panel 真实路由 + 本地假服务商（按官方规则验签、记录收到的每个请求）。
//! 覆盖：未登录 401、密钥不回显 / 留空不改、校验、预览、立即更新、地址不变不调用、地址变化才更新、
//! 记录不存在不创建、失败退避、密钥无效停下 / 改配置后恢复、脱敏、DuckDNS / 自定义 URL / 外部查询、重启后不重复更新。

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    body::Bytes,
    extract::{Query, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
    routing::any,
};
use ferrite_core::ddns::sign::{aliyun_signature, tc3_authorization};
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::{
    config::{Config, DdnsEnv},
    ddns_run,
    state::AppState,
    tests::{app_with, authed_cookie, req, send},
};

const CF_TOKEN: &str = "cf-Token-Secret-111";
const ALI_SECRET: &str = "ali-Secret-222";
const TC_SECRET: &str = "tc-Secret-333";
const DUCK_TOKEN: &str = "duck-Token-444";
const CUSTOM_SECRET: &str = "custom-Secret-555";

/// 假服务商的状态
#[derive(Default)]
struct Fake {
    /// 记录：(服务商, 记录类型) → 值；没有 = 记录不存在
    records: HashMap<(String, String), String>,
    /// 收到的请求：(服务商, 方法, 路径和查询串, 正文)
    log: Vec<(String, String, String, String)>,
    /// 下一次请求返回 500 的次数
    fail_500: u32,
    /// 外部查询返回的 IPv4
    ext_v4: String,
}

type Shared = Arc<Mutex<Fake>>;

fn err(status: StatusCode, body: Value) -> axum::response::Response {
    (status, body.to_string()).into_response()
}

async fn fake(State(s): State<Shared>, method: Method, uri: Uri, headers: HeaderMap, Query(q): Query<HashMap<String, String>>, body: Bytes) -> axum::response::Response {
    let path = uri.path().to_string();
    let body = String::from_utf8_lossy(&body).into_owned();
    let who = path.trim_start_matches('/').split('/').next().unwrap_or("").to_string();
    let mut f = s.lock().unwrap();
    f.log.push((who.clone(), method.to_string(), uri.to_string(), body.clone()));
    if who != "ip4" && f.fail_500 > 0 {
        f.fail_500 -= 1;
        return err(StatusCode::INTERNAL_SERVER_ERROR, json!({ "oops": true }));
    }
    let h = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    match who.as_str() {
        "cf" => {
            if h("authorization") != format!("Bearer {CF_TOKEN}") {
                // 故意把收到的令牌原样带回来，检查脱敏
                return err(StatusCode::FORBIDDEN, json!({ "success": false, "errors": [{ "code": 10000, "message": format!("Authentication error for {}", h("authorization")) }] }));
            }
            if path == "/cf/zones" {
                let ok = q.get("name").map(String::as_str) == Some("example.com");
                return err(StatusCode::OK, json!({ "success": true, "result": if ok { json!([{ "id": "z1" }]) } else { json!([]) } }));
            }
            if path == "/cf/zones/z1/dns_records" && method == Method::GET {
                let t = q.get("type").cloned().unwrap_or_default();
                let v = f.records.get(&("cf".into(), t)).cloned();
                let name_ok = q.get("name").map(String::as_str) == Some("home.example.com");
                let res = match (v, name_ok) {
                    (Some(v), true) => json!([{ "id": "r1", "content": v }]),
                    _ => json!([]),
                };
                return err(StatusCode::OK, json!({ "success": true, "result": res }));
            }
            if path == "/cf/zones/z1/dns_records/r1" && method == Method::PATCH {
                let v: Value = serde_json::from_str(&body).unwrap_or_default();
                let content = v["content"].as_str().unwrap_or("").to_string();
                let t = if content.contains(':') { "AAAA" } else { "A" };
                f.records.insert(("cf".into(), t.into()), content);
                return err(StatusCode::OK, json!({ "success": true, "result": {} }));
            }
            err(StatusCode::NOT_FOUND, json!({ "success": false, "errors": [] }))
        }
        "ali" => {
            // 按阿里云规则重算签名
            let mut params: Vec<(String, String)> = q.iter().filter(|(k, _)| *k != "Signature").map(|(k, v)| (k.clone(), v.clone())).collect();
            params.sort();
            if q.get("Signature").map(String::as_str) != Some(aliyun_signature("GET", &params, ALI_SECRET).as_str()) {
                return err(StatusCode::BAD_REQUEST, json!({ "Code": "SignatureDoesNotMatch", "Message": "bad sig" }));
            }
            let t = q.get("Type").cloned().unwrap_or_default();
            match q.get("Action").map(String::as_str) {
                Some("DescribeSubDomainRecords") => {
                    let recs = match f.records.get(&("ali".into(), t.clone())) {
                        Some(v) if q.get("SubDomain").map(String::as_str) == Some("home.example.com") => {
                            json!([{ "RecordId": "77", "RR": "home", "Type": t, "Value": v, "Line": "default" }])
                        }
                        _ => json!([]),
                    };
                    err(StatusCode::OK, json!({ "TotalCount": recs.as_array().unwrap().len(), "DomainRecords": { "Record": recs } }))
                }
                Some("UpdateDomainRecord") if q.get("RecordId").map(String::as_str) == Some("77") => {
                    f.records.insert(("ali".into(), t), q["Value"].clone());
                    err(StatusCode::OK, json!({ "RecordId": "77" }))
                }
                _ => err(StatusCode::BAD_REQUEST, json!({ "Code": "InvalidParameter", "Message": "x" })),
            }
        }
        "tc" => {
            let ts: i64 = h("x-tc-timestamp").parse().unwrap_or(0);
            let want = tc3_authorization("AKIDtest", TC_SECRET, "dnspod", &h("host"), ts, &body);
            if h("authorization") != want {
                return err(StatusCode::OK, json!({ "Response": { "Error": { "Code": "AuthFailure.SignatureFailure", "Message": "签名错误" }, "RequestId": "r" } }));
            }
            let v: Value = serde_json::from_str(&body).unwrap_or_default();
            let t = v["RecordType"].as_str().unwrap_or("").to_string();
            match h("x-tc-action").as_str() {
                "DescribeRecordList" => match f.records.get(&("tc".into(), t.clone())) {
                    Some(val) => err(StatusCode::OK, json!({ "Response": { "RecordList": [{ "RecordId": 9, "Value": val, "Line": "默认", "LineId": "0", "Type": t }], "RequestId": "r" } })),
                    None => err(StatusCode::OK, json!({ "Response": { "Error": { "Code": "ResourceNotFound.NoDataOfRecord", "Message": "记录列表为空。" }, "RequestId": "r" } })),
                },
                "ModifyRecord" if v["RecordId"] == 9 && v["RecordLine"] == "默认" => {
                    f.records.insert(("tc".into(), t), v["Value"].as_str().unwrap_or("").into());
                    err(StatusCode::OK, json!({ "Response": { "RecordId": 9, "RequestId": "r" } }))
                }
                _ => err(StatusCode::OK, json!({ "Response": { "Error": { "Code": "InvalidParameter", "Message": "x" }, "RequestId": "r" } })),
            }
        }
        "duck" => {
            if q.get("token").map(String::as_str) != Some(DUCK_TOKEN) || q.get("domains").map(String::as_str) != Some("myhome") {
                return (StatusCode::OK, "KO").into_response();
            }
            if let Some(v) = q.get("ip") {
                f.records.insert(("duck".into(), "A".into()), v.clone());
            }
            if let Some(v) = q.get("ipv6") {
                f.records.insert(("duck".into(), "AAAA".into()), v.clone());
            }
            (StatusCode::OK, "OK\nUPDATED").into_response()
        }
        "custom" => {
            if q.get("k").map(String::as_str) != Some(CUSTOM_SECRET) {
                return (StatusCode::UNAUTHORIZED, format!("badauth {}", q.get("k").cloned().unwrap_or_default())).into_response();
            }
            f.records.insert(("custom".into(), "A".into()), q.get("myip").cloned().unwrap_or_default());
            (StatusCode::OK, "good").into_response()
        }
        "ip4" => (StatusCode::OK, f.ext_v4.clone()).into_response(),
        _ => (StatusCode::NOT_FOUND, "").into_response(),
    }
}

struct Env {
    app: Router,
    state: AppState,
    ck: String,
    fake: Shared,
    base: String,
    ipdir: TempDir,
    _data: TempDir,
}

async fn env() -> Env {
    let fake: Shared = Arc::default();
    fake.lock().unwrap().ext_v4 = "198.19.0.77".into();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let mock = Router::new().fallback(any(fake_handler)).with_state(fake.clone());
    tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

    let data = TempDir::new().unwrap();
    let ipdir = TempDir::new().unwrap();
    let mut ddns = DdnsEnv { fake_ip_dir: Some(ipdir.path().to_path_buf()), ..Default::default() };
    ddns.endpoints.cloudflare = format!("{base}/cf");
    ddns.endpoints.aliyun = format!("{base}/ali");
    ddns.endpoints.dnspod = format!("{base}/tc");
    ddns.endpoints.duckdns = format!("{base}/duck");
    let (app, state) = app_with(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        data_dir: data.path().to_path_buf(),
        proxy: None,
        cookie_secure: true,
        agent_socket: "/nonexistent/agent.sock".into(),
        ddns,
    })
    .await;
    let ck = authed_cookie(&app).await;
    // WAN 是 PPPoE：DDNS 读 pppoe-wan 网卡
    let wan: ferrite_core::wan::WanConfig = serde_json::from_value(json!({ "mode": "pppoe", "iface": "eth0", "username": "u",
        "password": "wan-Pass-999", "mtu": 1492, "service_name": null, "use_peer_dns": true })).unwrap();
    std::fs::create_dir_all(data.path().join("config")).unwrap();
    std::fs::write(data.path().join("config/wan.toml"), wan.to_toml().unwrap()).unwrap();
    let e = Env { app, state, ck, fake, base, ipdir, _data: data };
    e.set_wan(Some("198.19.0.5"), Some("240e:1::5"));
    e
}

async fn fake_handler(s: State<Shared>, m: Method, u: Uri, h: HeaderMap, q: Query<HashMap<String, String>>, b: Bytes) -> axum::response::Response {
    fake(s, m, u, h, q, b).await
}

impl Env {
    async fn get(&self, uri: &str) -> (StatusCode, Value) {
        let (s, _, b) = send(&self.app, req("GET", uri, Some(&self.ck), None)).await;
        (s, b)
    }
    async fn post(&self, uri: &str, body: Value) -> (StatusCode, Value) {
        let (s, _, b) = send(&self.app, req("POST", uri, Some(&self.ck), Some(body))).await;
        (s, b)
    }
    fn set_wan(&self, v4: Option<&str>, v6: Option<&str>) {
        let mut infos = Vec::new();
        if let Some(a) = v4 {
            infos.push(json!({ "family": "inet", "local": a, "prefixlen": 32, "scope": "global" }));
        }
        if let Some(a) = v6 {
            infos.push(json!({ "family": "inet6", "local": a, "prefixlen": 64, "scope": "global" }));
        }
        std::fs::write(self.ipdir.path().join("pppoe-wan.json"), json!([{ "ifname": "pppoe-wan", "addr_info": infos }]).to_string()).unwrap();
    }
    fn record(&self, who: &str, t: &str) -> Option<String> {
        self.fake.lock().unwrap().records.get(&(who.to_string(), t.to_string())).cloned()
    }
    fn set_record(&self, who: &str, t: &str, v: &str) {
        self.fake.lock().unwrap().records.insert((who.into(), t.into()), v.into());
    }
    /// 某个服务商收到的请求数
    fn hits(&self, who: &str) -> usize {
        self.fake.lock().unwrap().log.iter().filter(|l| l.0 == who).count()
    }
    async fn save(&self, cfg: Value) -> (StatusCode, Value) {
        self.post("/api/ddns/save", cfg).await
    }
    async fn save_ok(&self, cfg: Value) {
        let (s, b) = self.save(cfg).await;
        assert_eq!(s, StatusCode::OK, "{b}");
    }
    async fn tick(&self) -> Vec<(String, ferrite_core::ddns::Family, ddns_run::Attempt)> {
        ddns_run::tick(&self.state, None).await
    }
    async fn status_of(&self, name: &str) -> Value {
        let (_, b) = self.get("/api/ddns/status").await;
        b["entries"].as_array().unwrap().iter().find(|e| e["name"] == name).cloned().unwrap_or(Value::Null)
    }
}

fn entry(name: &str, provider: Value) -> Value {
    json!({ "name": name, "enabled": true, "zone": "example.com", "host": "home", "ipv4": true, "ipv6": false,
            "v4_source": "wan", "v6_source": "wan", "provider": provider })
}

fn cfg(entries: Vec<Value>) -> Value {
    json!({ "interval_min": 5, "v4_query": [], "v6_query": [], "entries": entries })
}

fn cf() -> Value {
    entry("家里", json!({ "kind": "cloudflare", "token": CF_TOKEN }))
}

#[tokio::test]
async fn every_ddns_endpoint_requires_login() {
    let e = env().await;
    for (m, u) in [("GET", "/api/ddns/config"), ("GET", "/api/ddns/status"), ("GET", "/api/ddns/history"), ("POST", "/api/ddns/save"),
                   ("POST", "/api/ddns/preview"), ("POST", "/api/ddns/update-now")] {
        let (s, _, _) = send(&e.app, req(m, u, None, Some(json!({})))).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{m} {u}");
    }
}

#[tokio::test]
async fn secrets_never_returned_blank_keeps_and_audit_only_says_changed() {
    let e = env().await;
    e.save_ok(cfg(vec![cf()])).await;
    let (_, b) = e.get("/api/ddns/config").await;
    assert!(!b.to_string().contains(CF_TOKEN), "{b}");
    assert_eq!(b["config"]["entries"][0]["provider"]["token"], "");
    assert_eq!(b["secret_set"][0], true);
    // 留空 = 不改：再保存一次（只改主机记录），令牌还在
    let mut c = cfg(vec![cf()]);
    c["entries"][0]["provider"]["token"] = json!("");
    c["entries"][0]["host"] = json!("home");
    e.save_ok(c.clone()).await;
    let saved = crate::api_ddns::load_saved(&e.state.cfg).await.unwrap().unwrap();
    assert_eq!(saved.secrets(), vec![CF_TOKEN.to_string()]);
    // 校验：格式不对的被拒绝
    c["entries"][0]["zone"] = json!("example.com\nx");
    assert_eq!(e.save(c).await.0, StatusCode::BAD_REQUEST);
    let (_, a) = e.get("/api/logs/audit?module=ddns").await;
    let text = a.to_string();
    assert!(!text.contains(CF_TOKEN) && text.contains("entries：0 → 1 项"), "{text}");
}

#[tokio::test]
async fn cloudflare_preview_update_only_when_changed_and_history() {
    let e = env().await;
    e.set_record("cf", "A", "1.1.1.1");
    let (_, p) = e.post("/api/ddns/preview", cfg(vec![cf()])).await;
    let it = &p["entries"][0]["items"][0];
    assert_eq!((it["action"].as_str(), it["record"].as_str(), it["addr"].as_str()), (Some("update"), Some("1.1.1.1"), Some("198.19.0.5")), "{p}");
    assert_eq!(e.record("cf", "A").as_deref(), Some("1.1.1.1"), "预览不能改记录");

    e.save_ok(cfg(vec![cf()])).await;
    let (s, r) = e.post("/api/ddns/update-now", json!({ "name": "家里" })).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r[0]["result"], "updated", "{r}");
    assert_eq!(e.record("cf", "A").as_deref(), Some("198.19.0.5"));
    // 地址没变：后台检查不调用服务商
    let n = e.hits("cf");
    assert!(e.tick().await.is_empty());
    assert_eq!(e.hits("cf"), n, "地址没变不该调用服务商");
    // 地址变了：更新
    e.set_wan(Some("198.19.0.6"), None);
    let r = e.tick().await;
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].2.result, "updated", "{:?}", r[0].2);
    assert_eq!(e.record("cf", "A").as_deref(), Some("198.19.0.6"));
    let st = e.status_of("家里").await;
    let f = &st["families"][0];
    assert_eq!((f["addr"].as_str(), f["record"].as_str(), f["last"]["result"].as_str()), (Some("198.19.0.6"), Some("198.19.0.6"), Some("updated")), "{st}");
    let (_, h) = e.get("/api/ddns/history?name=家里").await;
    assert_eq!(h.as_array().unwrap().len(), 2, "{h}");
    // 立即更新进了审计；后台的自动更新不进
    let (_, a) = e.get("/api/logs/audit?module=ddns").await;
    let actions: Vec<&str> = a["items"].as_array().unwrap().iter().map(|i| i["action"].as_str().unwrap()).collect();
    assert_eq!(actions, vec!["ddns_update_now", "ddns_saved"]);
}

#[tokio::test]
async fn aliyun_and_dnspod_signatures_verified_and_missing_record_not_created() {
    let e = env().await;
    let ali = entry("阿里", json!({ "kind": "aliyun", "key_id": "LTAItest", "secret": ALI_SECRET }));
    let tc = json!({ "name": "腾讯", "enabled": true, "zone": "example.com", "host": "home", "ipv4": true, "ipv6": true,
                     "v4_source": "wan", "v6_source": "wan", "provider": { "kind": "dnspod", "key_id": "AKIDtest", "secret": TC_SECRET } });
    e.set_record("ali", "A", "1.1.1.1");
    e.set_record("tc", "A", "1.1.1.1");
    e.set_record("tc", "AAAA", "240e:1::1");
    e.save_ok(cfg(vec![ali, tc])).await;
    let r = e.tick().await;
    assert_eq!(r.len(), 3, "{r:?}");
    assert!(r.iter().all(|x| x.2.result == "updated"), "{r:?}");
    assert_eq!(e.record("ali", "A").as_deref(), Some("198.19.0.5"));
    assert_eq!(e.record("tc", "A").as_deref(), Some("198.19.0.5"));
    assert_eq!(e.record("tc", "AAAA").as_deref(), Some("240e:1::5"));

    // 记录不存在：报错，不创建
    let e = env().await;
    e.save_ok(cfg(vec![entry("阿里", json!({ "kind": "aliyun", "key_id": "LTAItest", "secret": ALI_SECRET }))])).await;
    let r = e.tick().await;
    assert_eq!(r[0].2.result, "failed");
    assert!(r[0].2.message.contains("还没有") && r[0].2.message.contains("不会自动创建"), "{}", r[0].2.message);
    assert_eq!(e.record("ali", "A"), None);
    assert!(!e.fake.lock().unwrap().log.iter().any(|l| l.2.contains("AddDomainRecord")));
}

#[tokio::test]
async fn failures_back_off_auth_errors_stop_and_secrets_are_masked() {
    let e = env().await;
    e.set_record("cf", "A", "1.1.1.1");
    e.save_ok(cfg(vec![cf()])).await;
    // 服务商 500：失败、退避，马上再检查不会再打扰服务商
    e.fake.lock().unwrap().fail_500 = 1;
    let r = e.tick().await;
    assert_eq!(r[0].2.result, "failed");
    assert!(r[0].2.message.contains("1 分钟后重试"), "{}", r[0].2.message);
    let n = e.hits("cf");
    assert!(e.tick().await.is_empty());
    assert_eq!(e.hits("cf"), n);
    let st = e.status_of("家里").await;
    assert_eq!(st["families"][0]["failures"], 1);
    assert!(st["families"][0]["next_ms"].as_i64().unwrap() > crate::changes::now_ms() + 50_000);

    // 令牌错（服务商还把令牌原样带回来）：停下，不再自动重试；消息里没有令牌
    let mut c = cfg(vec![entry("家里", json!({ "kind": "cloudflare", "token": "Wrong-Token-Leak-777" }))]);
    e.save_ok(c.clone()).await;
    let r = e.tick().await;
    assert_eq!(r[0].2.result, "failed");
    assert!(r[0].2.message.contains("已停止自动重试"), "{}", r[0].2.message);
    assert!(!r[0].2.message.contains("Wrong-Token-Leak-777"), "{}", r[0].2.message);
    let n = e.hits("cf");
    assert!(e.tick().await.is_empty());
    assert_eq!(e.hits("cf"), n, "停下后不再请求");
    assert_eq!(e.status_of("家里").await["families"][0]["stopped"], true);
    for u in ["/api/ddns/status", "/api/ddns/history", "/api/logs/audit"] {
        let (_, b) = e.get(u).await;
        assert!(!b.to_string().contains("Wrong-Token-Leak-777") && !b.to_string().contains(CF_TOKEN), "{u}: {b}");
    }
    // 改对了配置：恢复
    c["entries"][0]["provider"]["token"] = json!(CF_TOKEN);
    e.save_ok(c).await;
    let r = e.tick().await;
    assert_eq!(r[0].2.result, "updated", "{:?}", r[0].2);
    assert_eq!(e.status_of("家里").await["families"][0]["stopped"], false);
}

#[tokio::test]
async fn failed_update_now_is_retried_even_if_address_unchanged() {
    let e = env().await;
    e.set_record("cf", "A", "1.1.1.1");
    e.save_ok(cfg(vec![cf()])).await;
    assert_eq!(e.tick().await[0].2.result, "updated");
    // 地址没变，「立即更新」时服务商出错
    e.fake.lock().unwrap().fail_500 = 1;
    let (_, b) = e.post("/api/ddns/update-now", json!({ "name": "家里" })).await;
    assert_eq!(b[0]["result"], "failed", "{b}");
    // 退避时间没到：不打扰服务商
    let n = e.hits("cf");
    assert!(e.tick().await.is_empty());
    assert_eq!(e.hits("cf"), n);
    // 退避时间到了：后台自己重试，失败计数清零
    e.state.ddns.expire_backoff();
    let r = e.tick().await;
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!(r[0].2.result, "unchanged", "{:?}", r[0].2);
    assert_eq!(e.status_of("家里").await["families"][0]["failures"], 0);
    // 之后地址不变就不再请求
    let n = e.hits("cf");
    assert!(e.tick().await.is_empty());
    assert_eq!(e.hits("cf"), n);
}

#[tokio::test]
async fn duckdns_custom_and_external_query() {
    let e = env().await;
    let duck = json!({ "name": "鸭子", "enabled": true, "zone": "", "host": "myhome", "ipv4": true, "ipv6": true,
                       "v4_source": "wan", "v6_source": "wan", "provider": { "kind": "duckdns", "token": DUCK_TOKEN } });
    let custom = json!({ "name": "自定义", "enabled": true, "zone": "example.com", "host": "nas", "ipv4": true, "ipv6": false,
                         "v4_source": "external", "v6_source": "wan",
                         "provider": { "kind": "custom", "url": format!("{}/custom/u?h={{domain}}&myip={{ip}}&k={{secret}}", e.base),
                                       "method": "GET", "body": "", "success_keyword": "good", "secret": CUSTOM_SECRET, "allow_http": true } });
    e.save_ok(cfg(vec![duck, custom])).await;
    // 外部查询地址只允许 https，测试里直接改文件指向假服务商
    let mut saved = crate::api_ddns::load_saved(&e.state.cfg).await.unwrap().unwrap();
    saved.v4_query = vec![format!("{}/ip4", e.base)];
    std::fs::write(e.state.cfg.data_dir.join("config/ddns.toml"), saved.to_toml().unwrap()).unwrap();
    let r = e.tick().await;
    assert_eq!(r.len(), 3, "{r:?}");
    assert!(r.iter().all(|x| x.2.result == "updated"), "{r:?}");
    assert_eq!(e.record("duck", "A").as_deref(), Some("198.19.0.5"));
    assert_eq!(e.record("duck", "AAAA").as_deref(), Some("240e:1::5"));
    assert_eq!(e.record("custom", "A").as_deref(), Some("198.19.0.77"));
    // 外部查询返回的不是合法外网地址：不采用
    e.fake.lock().unwrap().ext_v4 = "<html>502</html>".into();
    let (_, p) = e.post("/api/ddns/update-now", json!({ "name": "自定义" })).await;
    assert_eq!(p[0]["result"], "failed", "{p}");
    assert_eq!(e.record("custom", "A").as_deref(), Some("198.19.0.77"));
    // 自定义地址的密钥不出现在任何地方
    for u in ["/api/ddns/status", "/api/ddns/history", "/api/ddns/config", "/api/logs/audit"] {
        let (_, b) = e.get(u).await;
        assert!(!b.to_string().contains(CUSTOM_SECRET) && !b.to_string().contains(DUCK_TOKEN), "{u}: {b}");
    }
}

#[tokio::test]
async fn restart_does_not_update_again() {
    let e = env().await;
    e.set_record("cf", "A", "1.1.1.1");
    e.save_ok(cfg(vec![cf()])).await;
    assert_eq!(e.tick().await.len(), 1);
    let n = e.hits("cf");
    // 同一个数据库、新的运行状态（相当于面板重启）
    let st2 = AppState::new(e.state.db.clone(), (*e.state.cfg).clone()).await.unwrap();
    assert!(ddns_run::tick(&st2, None).await.is_empty());
    assert_eq!(e.hits("cf"), n, "重启后地址没变不该再调用服务商");
}

#[tokio::test]
async fn duckdns_waits_until_every_ticked_family_has_an_address() {
    let e = env().await;
    let duck = json!({ "name": "鸭子", "enabled": true, "zone": "", "host": "myhome", "ipv4": true, "ipv6": true,
                       "v4_source": "wan", "v6_source": "wan", "provider": { "kind": "duckdns", "token": DUCK_TOKEN } });
    e.save_ok(cfg(vec![duck])).await;
    // IPv4 还没拨上：不发请求（不带 ip= 的话 DuckDNS 会把 A 记录改成请求来源地址）
    e.set_wan(None, Some("240e:1::5"));
    assert!(e.tick().await.is_empty());
    assert_eq!(e.hits("duck"), 0);
    // 两个地址都有了：一次带上两个
    e.set_wan(Some("198.19.0.5"), Some("240e:1::5"));
    assert_eq!(e.tick().await.len(), 2);
    assert_eq!(e.record("duck", "A").as_deref(), Some("198.19.0.5"));
}

#[tokio::test]
async fn failed_external_query_is_retried_after_a_minute_not_a_whole_interval() {
    let e = env().await;
    let custom = json!({ "name": "自定义", "enabled": true, "zone": "example.com", "host": "nas", "ipv4": true, "ipv6": false,
                         "v4_source": "external", "v6_source": "wan",
                         "provider": { "kind": "custom", "url": format!("{}/custom/u?myip={{ip}}&k={{secret}}", e.base),
                                       "method": "GET", "body": "", "success_keyword": "good", "secret": CUSTOM_SECRET, "allow_http": true } });
    let mut c = cfg(vec![custom]);
    c["interval_min"] = json!(60);
    e.save_ok(c).await;
    let mut saved = crate::api_ddns::load_saved(&e.state.cfg).await.unwrap().unwrap();
    saved.v4_query = vec![format!("{}/ip4", e.base)];
    std::fs::write(e.state.cfg.data_dir.join("config/ddns.toml"), saved.to_toml().unwrap()).unwrap();
    e.fake.lock().unwrap().ext_v4 = "<html>502</html>".into();
    assert!(e.tick().await.is_empty());
    e.fake.lock().unwrap().ext_v4 = "198.19.0.77".into();
    // 1 分钟内不重复查询
    let n = e.hits("ip4");
    assert!(e.tick().await.is_empty());
    assert_eq!(e.hits("ip4"), n);
    // 过了 1 分钟就再查（间隔设的是 60 分钟）
    e.state.ddns.age_ext_cache(61_000);
    assert_eq!(e.tick().await[0].2.result, "updated");
    assert_eq!(e.record("custom", "A").as_deref(), Some("198.19.0.77"));
    // 查到了的结果按间隔缓存：过 1 分钟不会再查
    e.state.ddns.age_ext_cache(61_000);
    let n = e.hits("ip4");
    e.tick().await;
    assert_eq!(e.hits("ip4"), n);
}

#[tokio::test]
async fn update_now_does_not_hang_while_background_check_is_stuck() {
    let e = env().await;
    e.set_record("cf", "A", "1.1.1.1");
    e.save_ok(cfg(vec![cf()])).await;
    let guard = e.state.ddns.hold_busy().await;
    let (s, b) = e.post("/api/ddns/update-now", json!({ "name": "家里" })).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(e.hits("cf"), 0);
    drop(guard);
    let (s, b) = e.post("/api/ddns/update-now", json!({ "name": "家里" })).await;
    assert_eq!((s, b[0]["result"].as_str()), (StatusCode::OK, Some("updated")), "{b}");
}

/// 预览可以填未保存的查询地址，但结果不能进入后台共用的缓存：
/// 否则后台会沿用预览的结果（或失败）去更新真实记录。
#[tokio::test]
async fn preview_with_unsaved_query_urls_does_not_poison_background_cache() {
    let e = env().await;
    let custom = json!({ "name": "自定义", "enabled": true, "zone": "example.com", "host": "nas", "ipv4": true, "ipv6": false,
                         "v4_source": "external", "v6_source": "wan",
                         "provider": { "kind": "custom", "url": format!("{}/custom/u?h={{domain}}&myip={{ip}}&k={{secret}}", e.base),
                                       "method": "GET", "body": "", "success_keyword": "good", "secret": CUSTOM_SECRET, "allow_http": true } });
    e.save_ok(cfg(vec![custom])).await;
    let mut saved = crate::api_ddns::load_saved(&e.state.cfg).await.unwrap().unwrap();
    saved.v4_query = vec![format!("{}/ip4", e.base)];
    std::fs::write(e.state.cfg.data_dir.join("config/ddns.toml"), saved.to_toml().unwrap()).unwrap();
    assert!(e.tick().await.iter().all(|x| x.2.result == "updated"));
    assert_eq!(e.record("custom", "A").as_deref(), Some("198.19.0.77"));

    // 公网地址变了；有人用一个连不上的查询地址预览（不保存）
    e.fake.lock().unwrap().ext_v4 = "198.19.0.88".into();
    let mut draft = saved.clone();
    draft.v4_query = vec!["https://127.0.0.1:9/elsewhere".into()];
    let entry = draft.entries[0].clone();
    let p = ddns_run::preview_entry(&e.state, &draft, &entry).await;
    assert_eq!(p[0].action, "no_addr", "{p:?}");

    // 后台仍按已保存的地址查询并更新
    let r = e.tick().await;
    assert!(r.iter().any(|x| x.2.result == "updated"), "{r:?}");
    assert_eq!(e.record("custom", "A").as_deref(), Some("198.19.0.88"));
}

/// 旧版本允许在自定义地址里直接写密钥：照常运行，但回传打码、再保存要求改用 {secret}
#[tokio::test]
async fn legacy_literal_key_in_custom_url_is_masked_and_must_move_to_secret() {
    let e = env().await;
    const LITERAL: &str = "LiteralKey9876";
    let custom = json!({ "name": "自定义", "enabled": true, "zone": "example.com", "host": "nas", "ipv4": true, "ipv6": false,
                         "v4_source": "wan", "v6_source": "wan",
                         "provider": { "kind": "custom", "url": format!("{}/custom/u?h={{domain}}&myip={{ip}}&key={LITERAL}", e.base),
                                       "method": "GET", "body": "", "success_keyword": "", "secret": "", "allow_http": true } });
    let legacy: ferrite_core::ddns::DdnsConfig = serde_json::from_value(cfg(vec![custom])).unwrap();
    std::fs::write(e.state.cfg.data_dir.join("config/ddns.toml"), legacy.to_toml().unwrap()).unwrap();
    let (_, b) = e.get("/api/ddns/config").await;
    let url = b["config"]["entries"][0]["provider"]["url"].as_str().unwrap().to_string();
    assert!(url.ends_with("&key=******") && !b.to_string().contains(LITERAL), "{b}");
    // 原样回存被拒绝，旧文件不变
    let (s, r) = e.save(json!({ "interval_min": 5, "v4_query": [], "v6_query": [], "entries": b["config"]["entries"] })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{r}");
    assert!(r.to_string().contains("「密钥」栏"), "{r}");
    let saved = crate::api_ddns::load_saved(&e.state.cfg).await.unwrap().unwrap();
    assert!(saved.secrets().iter().any(|s| s == LITERAL));
    // 旧配置继续运行，历史与审计里没有字面量密钥
    let _ = e.tick().await;
    for u in ["/api/ddns/status", "/api/ddns/history", "/api/logs/audit"] {
        let (_, b) = e.get(u).await;
        assert!(!b.to_string().contains(LITERAL), "{u}: {b}");
    }
}
