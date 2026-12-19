//! Bark 后台发送。只把固定消息、设备指纹和调度状态存进 SQLite，不存请求体或服务端原文。
use crate::{
    changes::now_ms,
    ddns_run::{Resp, send},
    error::ApiError,
    state::AppState,
};
use ferrite_core::{
    bark::{Config, Device},
    ddns::provider::HttpReq,
};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::sync::{Notify, RwLock};

pub struct Runtime {
    pub config: RwLock<Config>,
    generation: AtomicU64,
    pub wake: Notify,
    client: reqwest::Client,
}

impl Runtime {
    // 仅在持有 config 的读写锁时读取或递增，版本号与密钥无关。
    pub fn revision(&self) -> String {
        self.generation.load(Ordering::Relaxed).to_string()
    }
    pub fn changed(&self) {
        self.generation.fetch_add(1, Ordering::Relaxed);
    }

    pub async fn new(cfg: &crate::config::Config) -> Self {
        let data = tokio::fs::read_to_string(cfg.data_dir.join("config/bark.toml")).await;
        let config = match data {
            Ok(text) => Config::load(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(Config::default()),
            _ => None,
        }
        .unwrap_or_else(|| {
            tracing::warn!("无法读取 Bark 设置，已暂停通知");
            Config::default()
        });
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10));
        if let Some(path) = std::env::var_os("FERRITE_BARK_CA_FILE") {
            if let Some(cert) = std::fs::read(path).ok().and_then(|b| reqwest::Certificate::from_pem(&b).ok()) {
                builder = builder.tls_certs_merge([cert]);
            } else {
                tracing::warn!("Bark 额外根证书无效");
            }
        }
        Self {
            config: RwLock::new(config),
            generation: AtomicU64::new(u64::from_ne_bytes(crate::auth::random_bytes())),
            wake: Notify::new(),
            client: builder.build().expect("固定 HTTPS 客户端参数"),
        }
    }
}

#[derive(Clone)]
pub struct Notice {
    pub topic: String,
    pub title: String,
    pub summary: String,
    pub addresses: Option<String>,
}

impl Notice {
    pub(crate) fn new(topic: &str, title: &str, summary: impl Into<String>) -> Self {
        Self { topic: topic.into(), title: title.into(), summary: summary.into(), addresses: None }
    }
}

pub(crate) fn target(d: &Device) -> String {
    // 改名、换站、换密钥或取消订阅后，旧任务不能转发给新目标。
    crate::auth::sha256_hex(&serde_json::to_string(d).expect("设备可序列化"))
}

/// 配置变更时立即撤销失效目标的重试，避免关闭后重新开启时补发旧消息。
pub async fn cancel_obsolete(st: &AppState, cfg: &Config) -> Result<(), ApiError> {
    let enabled = cfg.enabled;
    let watch_docker = enabled && cfg.devices.iter().any(|d| d.events.contains(&ferrite_core::bark::Event::Docker));
    let watch_certificates =
        enabled && cfg.devices.iter().any(|d| d.events.contains(&ferrite_core::bark::Event::Certificate));
    let watch_tailscale =
        enabled && cfg.devices.iter().any(|d| d.events.contains(&ferrite_core::bark::Event::Tailscale));
    let targets = serde_json::to_string(&cfg.devices.iter().map(target).collect::<Vec<_>>()).expect("指纹可序列化");
    st.db
        .call(move |c| {
            let tx = c.transaction()?;
            tx.execute(
                "UPDATE bark_history SET due=NULL, addresses=NULL, result='设置已变更，取消发送'
                    WHERE due IS NOT NULL AND ((NOT ?1 AND topic!='test')
                    OR target NOT IN (SELECT value FROM json_each(?2)))",
                params![enabled, targets],
            )?;
            if !watch_docker {
                tx.execute("DELETE FROM module_state WHERE module='docker_watch'", [])?;
            }
            if !watch_certificates {
                tx.execute("DELETE FROM module_state WHERE module='bark_cert_watch'", [])?;
            }
            if !watch_tailscale {
                tx.execute("DELETE FROM module_state WHERE module='bark_tailscale_watch'", [])?;
            }
            if !enabled {
                tx.execute("DELETE FROM module_state WHERE module GLOB 'bark_ddns_*' OR module='bark_watch'", [])?;
            }
            tx.commit()
        })
        .await
}

pub async fn enqueue(st: &AppState, d: &Device, mut n: Notice) -> Result<Option<i64>, ApiError> {
    let device = d.name.clone();
    let dest = target(d);
    if !d.show_addresses {
        n.addresses = None;
    }
    let now = now_ms();
    let window = if n.topic == "test" { 10_000 } else { 300_000 };
    let id = st
        .db
        .call(move |c| {
            let tx = c.transaction()?;
            let inserted = tx.execute(
                "INSERT INTO bark_history(at_ms,device,target,topic,title,summary,addresses,due)
            SELECT ?1,?2,?3,?4,?5,?6,?7,?1 WHERE NOT EXISTS
            (SELECT 1 FROM bark_history WHERE target=?3 AND topic=?4 AND at_ms>?8)",
                params![now, device, dest, n.topic, n.title, n.summary, n.addresses, now - window],
            )?;
            let id = (inserted == 1).then(|| tx.last_insert_rowid());
            if id.is_some() {
                prune(&tx, now)?;
            }
            tx.commit()?;
            Ok(id)
        })
        .await?;
    st.bark.wake.notify_one();
    Ok(id)
}

fn prune(c: &rusqlite::Connection, now: i64) -> rusqlite::Result<()> {
    c.execute(
        "DELETE FROM bark_history WHERE at_ms<?1 OR id IN
        (SELECT id FROM bark_history ORDER BY id DESC LIMIT -1 OFFSET 1000)",
        [now - 30 * 86_400_000],
    )?;
    Ok(())
}

#[derive(Serialize)]
pub struct History {
    id: i64,
    at_ms: i64,
    device: String,
    title: String,
    summary: String,
    attempts: i64,
    due: Option<i64>,
    result: String,
}

pub async fn history(st: &AppState) -> Result<Vec<History>, ApiError> {
    st.db.call(|c|{
        prune(c,now_ms())?;
        c.prepare("SELECT id,at_ms,device,title,summary,attempts,due,result FROM bark_history ORDER BY id DESC LIMIT 1000")?
            .query_map([],|r|Ok(History{id:r.get(0)?,at_ms:r.get(1)?,device:r.get(2)?,title:r.get(3)?,summary:r.get(4)?,
                attempts:r.get(5)?,due:r.get(6)?,result:r.get(7)?}))?.collect()
    }).await
}

fn outcome(resp: Option<Resp>, attempt: usize) -> (String, Option<i64>) {
    let mut delay = [60, 120, 300, 900].get(attempt).copied();
    let msg = match resp {
        None => "网络或证书错误".to_owned(),
        Some(r) => {
            let code = serde_json::from_str::<serde_json::Value>(&r.body).ok().and_then(|v| v["code"].as_u64());
            if (200..300).contains(&r.status) && code == Some(200) {
                return ("成功".into(), None);
            }
            let status = if (200..300).contains(&r.status) { code.unwrap_or(0) } else { u64::from(r.status) };
            if status != 429 && status != 408 && !(500..600).contains(&status) {
                delay = None;
            }
            if let Some(after) = r.retry_after {
                delay = delay.map(|v| v.max(after.min(86400) as i64));
            }
            if status == 0 { "响应格式错误".into() } else { format!("服务返回 {status}") }
        }
    };
    (msg, delay)
}

/// 单消费者按到期顺序发送，网络等待期间不持有数据库或配置锁。
async fn next(st: &AppState, client: &reqwest::Client) -> Result<bool, ApiError> {
    let job = st
        .db
        .call(|c| {
            c.query_row(
                "SELECT id,target,topic,title,summary,addresses,attempts FROM bark_history
        WHERE due<=?1 ORDER BY due,id LIMIT 1",
                [now_ms()],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        Notice { topic: r.get(2)?, title: r.get(3)?, summary: r.get(4)?, addresses: r.get(5)? },
                        r.get::<_, u32>(6)? as usize,
                    ))
                },
            )
            .optional()
        })
        .await?;
    let Some((id, dest, n, attempt)) = job else { return Ok(false) };
    let device = {
        let cfg = st.bark.config.read().await;
        cfg.devices.iter().find(|d| (cfg.enabled || n.topic == "test") && target(d) == dest).cloned()
    };
    let (result, delay) = if let Some(d) = device {
        match d.request(&n.title, &n.summary, n.addresses.as_deref()) {
            Ok((url, body)) => {
                let req = HttpReq {
                    method: "POST",
                    url,
                    headers: vec![("Content-Type".into(), "application/json".into())],
                    body: Some(body),
                };
                // Bark 服务器可以是局域网自建，地址已限定 https 且失败只回固定文字，不做公网限制
                outcome(send(client, false, &req).await.ok(), attempt)
            }
            // 不重用原文、不尝试明文发送。
            Err(message) => (message.to_owned(), None),
        }
    } else {
        ("设置已变更，取消发送".into(), None)
    };
    let due = delay.map(|s| now_ms() + s * 1000);
    st.db
        .call(move |c| {
            c.execute(
                "UPDATE bark_history SET result=?1,due=?2,attempts=attempts+1,
        addresses=CASE WHEN ?2 IS NULL THEN NULL ELSE addresses END WHERE id=?3 AND due IS NOT NULL",
                params![result, due, id],
            )
        })
        .await?;
    Ok(true)
}

pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        let mut shutdown = st.shutdown.subscribe();
        let mut cleanup = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tokio::select! {
                _=shutdown.changed()=>return,
                _=cleanup.tick()=>{let _=st.db.call(|c|prune(c,now_ms())).await;},
                _=st.bark.wake.notified()=>{},
                _=tokio::time::sleep(Duration::from_secs(5))=>{},
            }
            while !*shutdown.borrow() {
                match next(&st, &st.bark.client).await {
                    Ok(true) => continue,
                    Ok(false) => break,
                    Err(_) => {
                        tracing::warn!("Bark 队列暂不可用");
                        break;
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{req, send as api};
    use serde_json::json;

    #[tokio::test]
    async fn bark_invalid_encryption_does_not_send() {
        let t = crate::tests_tls::setup().await;
        let st = &t.state;
        let config: Config = serde_json::from_value(json!({"enabled":true,"devices":[{"name":"模拟",
            "server":"https://127.0.0.1:1","device_key":"fixture","events":["wan"],
            "encryption":{"algorithm":"AES192","mode":"CBC","encryption_key":"short"}}]}))
        .unwrap();
        enqueue(st, &config.devices[0], Notice::new("wan", "测试", "不能改发明文")).await.unwrap();
        *st.bark.config.write().await = config;
        assert!(next(st, &st.bark.client).await.unwrap());
        let rows = history(st).await.unwrap();
        assert!(rows[0].result.contains("加密失败") && rows[0].due.is_none());
    }

    #[test]
    fn bark_backoff() {
        let resp = |status, code| {
            Some(Resp { status, body: json!({"code":code,"message":"fake-key"}).to_string(), retry_after: Some(90) })
        };
        assert_eq!(outcome(resp(200, 200), 0), ("成功".into(), None));
        assert_eq!(outcome(resp(200, 400), 0), ("服务返回 400".into(), None));
        assert_eq!(outcome(resp(429, 200), 0).1, Some(90));
        assert_eq!(outcome(resp(500, 500), 1).1, Some(120));
        assert_eq!(outcome(None, 3).1, Some(900));
        assert_eq!(outcome(None, 4).1, None);
    }

    #[tokio::test]
    async fn bark_private_api_and_https_queue() {
        use axum::{Json, Router, routing::post};
        use std::os::unix::fs::PermissionsExt;
        let t = crate::tests_tls::setup().await;
        let st = &t.state;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
            cert.cert.pem().into_bytes(),
            cert.signing_key.serialize_pem().into_bytes(),
        )
        .await
        .unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .tls_certs_merge([reqwest::Certificate::from_der(cert.cert.der()).unwrap()])
            .build()
            .unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let app = Router::new().route(
            "/push",
            post(move |Json(body): Json<serde_json::Value>| {
                let tx = tx.clone();
                async move {
                    if body.get("ciphertext").is_some() {
                        tx.send(body).await.unwrap();
                        return Json(json!({"code":200}));
                    }

                    assert_eq!(body["device_key"], "fake-test-key");
                    assert_eq!(body["group"], "Ferrite");
                    if body["title"] == "Ferrite · 线路测试" {
                        return Json(json!({"code":500,"message":"fake-test-key"}));
                    }
                    Json(json!({"code":200}))
                }
            }),
        );
        let handle = tokio::spawn(axum_server::from_tcp_rustls(listener, tls).unwrap().serve(app.into_make_service()));
        let cfg = json!({"enabled":false,"devices":[{"name":"手机","server":format!("https://{addr}"),"device_key":"fake-test-key","events":["wan"]}]});
        assert_eq!(api(&t.app, req("POST", "/api/bark/save", None, Some(cfg.clone()))).await.0, 401);
        let (s, _, v) = api(&t.app, req("POST", "/api/bark/save", Some(&t.ck), Some(cfg))).await;
        assert_eq!(s, 200, "{v}");
        assert!(!v.to_string().contains("fake-test-key"));
        assert_eq!(t.dir.path().join("config/bark.toml").metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let runtime = Runtime::new(&st.cfg).await;
        assert_eq!(runtime.config.read().await.devices[0].device_key, "fake-test-key");
        for status in [200, 429] {
            let r = req("POST", "/api/bark/test", Some(&t.ck), Some(json!({"name":"手机"})));
            assert_eq!(api(&t.app, r).await.0, status);
        }
        assert!(next(st, &client).await.unwrap());
        let rows = history(st).await.unwrap();
        assert_eq!(rows[0].result, "成功");
        assert!(!next(st, &client).await.unwrap());
        assert!(!serde_json::to_string(&rows).unwrap().contains("fake-test-key"));
        let mut cfg = runtime.config.into_inner();
        cfg.enabled = true;
        *st.bark.config.write().await = cfg.clone();
        let d = &cfg.devices[0];
        let n = Notice::new("wan", "线路测试", "模拟中断");
        assert!(enqueue(st, d, n.clone()).await.unwrap().is_some());
        assert!(enqueue(st, d, n).await.unwrap().is_none());
        assert!(next(st, &client).await.unwrap());
        let rows = history(st).await.unwrap();
        assert!(rows[0].due.is_some());
        assert_eq!(rows[0].attempts, 1);
        cfg.enabled = false;
        cancel_obsolete(st, &cfg).await.unwrap();
        let rows = history(st).await.unwrap();
        assert!(rows[0].due.is_none());
        assert!(rows[0].result.contains("取消"));
        assert_eq!(rows[1].result, "成功");
        let secure = crate::routes::router(st.clone(), crate::routes::Scheme::Https);
        let mut public = api(&secure, req("GET", "/api/bark/config", Some(&t.ck), None)).await.2;
        const KEY: &str = "0123456789abcdef0123456789abcdef";
        public["devices"][0]["encryption"] = json!({"algorithm":"AES256","mode":"GCM","encryption_key":KEY});
        let save = |v| req("POST", "/api/bark/save", Some(&t.ck), Some(v));
        assert_eq!(api(&t.app, save(public.clone())).await.0, 403);
        let (code, _, saved) = api(&secure, save(public.clone())).await;
        assert_eq!(code, 200);
        assert_eq!(saved["devices"][0]["encryption"]["encryption_key"], "");
        assert_eq!(saved["devices"][0]["device_key"], "");
        assert!(!saved.to_string().contains(KEY));
        assert_eq!(api(&secure, save(public)).await.0, 409);
        let mut legacy = saved.clone();
        legacy.as_object_mut().unwrap().remove("revision");
        legacy["devices"][0].as_object_mut().unwrap().remove("encryption");
        assert_eq!(api(&secure, save(legacy)).await.0, 409);
        let settings = Runtime::new(&st.cfg).await.config.into_inner();
        let d = &settings.devices[0];
        assert_eq!(d.encryption.as_ref().unwrap().encryption_key, KEY);
        let test =
            req("POST", "/api/bark/test", Some(&t.ck), Some(json!({"name":"手机","revision":saved["revision"]})));
        assert_eq!(api(&secure, test).await.0, 200);
        assert!(next(st, &client).await.unwrap());
        let msg = rx.try_recv().unwrap();
        assert_eq!(msg["device_key"], "fake-test-key");
        assert_eq!(msg.as_object().unwrap().len(), 3);
        assert!(!msg.to_string().contains(KEY));
        // 用独立的 AWS-LC 实现验证 TLS 模拟服务收到的 GCM 密文。
        use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
        use base64::{Engine, engine::general_purpose::STANDARD};
        let mut bytes = STANDARD.decode(msg["ciphertext"].as_str().unwrap()).unwrap();
        let nonce = Nonce::try_assume_unique_for_key(msg["iv"].as_str().unwrap().as_bytes()).unwrap();
        let aes = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, KEY.as_bytes()).unwrap());
        let inner = aes.open_in_place(nonce, Aad::empty(), &mut bytes).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(inner).unwrap(),
            json!({"group":"Ferrite","title":"Ferrite · 测试通知","body":"Bark 通知已连接"})
        );
        // 设置变更后排队的旧通知不得改用新密钥或回退到明文。
        enqueue(st, d, Notice::new("wan", "测试", "旧消息")).await.unwrap();
        let mut rotated = saved.clone();
        rotated["devices"][0]["encryption"]["encryption_key"] = json!("fedcba9876543210fedcba9876543210");
        let (code, _, rotated) = api(&secure, save(rotated)).await;
        assert_eq!(code, 200);
        let rows = history(st).await.unwrap();
        assert!(rows[0].result.contains("取消"));
        assert!(!next(st, &client).await.unwrap());
        assert!(rx.try_recv().is_err());
        let mut malformed = rotated.clone();
        malformed["devices"][0]["encryption"]["mode"] = json!("invalid-secret");
        let (code, _, error) = api(&secure, save(malformed)).await;
        assert_eq!(code, 400);
        assert!(!error.to_string().contains("invalid-secret"));
        let secrets = crate::api_logs::known_secrets(st).await;
        assert!(secrets.iter().any(|s| s == "fedcba9876543210fedcba9876543210"));
        for path in ["/api/bark/config", "/api/bark/history", "/api/logs/audit"] {
            let (code, _, body) = api(&secure, req("GET", path, Some(&t.ck), None)).await;
            assert_eq!(code, 200);
            for key in [KEY, "fake-test-key", "fedcba9876543210fedcba9876543210"] {
                assert!(!body.to_string().contains(key));
            }
        }
        let mut off = rotated;
        off["devices"][0].as_object_mut().unwrap().remove("encryption");
        assert_eq!(api(&secure, save(off)).await.0, 200);
        assert!(Runtime::new(&st.cfg).await.config.into_inner().devices[0].encryption.is_none());
        handle.abort();
    }
}
