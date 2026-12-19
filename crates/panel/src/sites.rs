//! 只检查可信代理实际送出的站点证书。不访问站点内容，不解析 nginx 配置或读取私钥。
use crate::{
    api_auth::verify_current_password,
    api_sessions::masked,
    auth::{self, AuthedUser, audit},
    changes,
    db::now_secs,
    error::ApiError,
    health,
    proxy::TrustedProxy,
    routes::Scheme,
    state::AppState,
    tls_certs,
};
use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, State, rejection::JsonRejection},
    routing::{get, post},
};
use ferrite_core::tls::valid_domain;
use futures_util::{StreamExt, stream};
use rustls::{CertificateError, ClientConfig, RootCertStore, pki_types::ServerName};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{io::AsyncWriteExt, net::TcpStream, sync::Mutex};
use tokio_rustls::TlsConnector;

const KEY: &str = "proxy_sites";
const LIMIT: usize = 7;
const TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Default)]
pub struct Runtime {
    edit: Mutex<()>,
    pub(crate) wake: tokio::sync::Notify,
    checks: Mutex<Option<(Instant, Settings, Report)>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Settings {
    domains: Vec<String>,
    revision: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StateCode {
    Valid,
    Expiring,
    Urgent,
    Tomorrow,
    Expired,
    NotYetValid,
    NameMismatch,
    Untrusted,
    Invalid,
    Unavailable,
    Timeout,
    NoRoots,
}

#[derive(Clone, Serialize)]
pub(crate) struct Site {
    pub domain: String,
    pub state: StateCode,
    pub expires_at: Option<i64>,
    pub issuer: Option<String>,
    pub fingerprint: Option<String>,
}

#[derive(Clone, Serialize)]
pub(crate) struct Report {
    pub checked_at: i64,
    pub(crate) nginx: Option<String>,
    pub sites: Vec<Site>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/sites", get(settings).post(save))
        .route("/sites/check", post(check))
        .layer(DefaultBodyLimit::max(4096))
}

fn proxy(st: &AppState) -> Result<&TrustedProxy, ApiError> {
    st.cfg.proxy.as_deref().ok_or_else(|| ApiError::Conflict("仅在同机可信代理模式下检查站点证书".into()))
}

fn normalize(primary: &str, domains: &[String]) -> Result<Vec<String>, ApiError> {
    if domains.len() > LIMIT {
        return Err(ApiError::BadRequest("最多添加 7 个同机站点".into()));
    }
    let mut known = BTreeSet::from([primary.to_owned()]);
    let mut out = Vec::with_capacity(domains.len());
    for name in domains {
        let lower = name.trim().to_ascii_lowercase();
        let name = lower.strip_suffix('.').unwrap_or(&lower);
        if !valid_domain(name) || ServerName::try_from(name).is_err() {
            return Err(ApiError::BadRequest("请填写完整域名，不含协议、端口、路径、IP 或通配符".into()));
        }
        if !known.insert(name.to_owned()) {
            return Err(ApiError::BadRequest("站点域名重复，管理域名已自动包含".into()));
        }
        out.push(name.to_owned());
    }
    Ok(out)
}

async fn load(st: &AppState) -> Result<Settings, ApiError> {
    let mut list = changes::load_json::<Settings>(&st.db, KEY).await?.unwrap_or_default();
    let domain = &proxy(st)?.domain;
    // 变更管理域名后，原来作为附加站点登记的同名项不再重复检查。
    list.domains.retain(|v| v != domain);
    list.domains = normalize(domain, &list.domains)?;
    Ok(list)
}

#[derive(Serialize)]
struct View {
    #[serde(flatten)]
    settings: Settings,
    primary: String,
    port: u16,
    limit: usize,
    alerts: bool,
}

async fn settings(State(st): State<AppState>, _: AuthedUser) -> Result<Json<View>, ApiError> {
    let proxy = proxy(&st)?;
    Ok(Json(View {
        settings: load(&st).await?,
        primary: proxy.domain.clone(),
        port: proxy.tls_endpoint().port(),
        limit: LIMIT,
        alerts: super::site_alerts::enabled(&st).await,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Edit {
    revision: Option<String>,
    domains: Vec<String>,
    password: String,
}

async fn save(
    State(st): State<AppState>,
    AuthedUser(user): AuthedUser,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Extension(scheme): Extension<Scheme>,
    input: Result<Json<Edit>, JsonRejection>,
) -> Result<Json<Settings>, ApiError> {
    let proxy = proxy(&st)?;
    if scheme != Scheme::Https {
        return Err(ApiError::Forbidden("请使用 HTTPS 管理入口"));
    }
    let Json(q) = input.map_err(|_| ApiError::BadRequest("请核对站点列表和管理员密码".into()))?;
    if q.password.is_empty() || q.password.len() > 512 {
        return Err(ApiError::BadRequest("请输入当前管理员密码".into()));
    }
    let domains = normalize(&proxy.domain, &q.domains)?;
    let ip = addr.ip().to_string();
    verify_current_password(&st, &user, &ip, q.password).await?;
    let _lock = st.sites.edit.lock().await;
    if !auth::session_exists(&st.db, &user.token_hash).await? {
        return Err(ApiError::Unauthorized);
    }
    let previous = load(&st).await?;
    if previous.revision != q.revision {
        return Err(ApiError::Conflict("站点列表已变化，请刷新后重试".into()));
    }
    if domains == previous.domains {
        return Ok(Json(previous));
    }
    let list = Settings { domains, revision: Some(auth::new_token()) };
    changes::store_json(&st.db, KEY, &list).await?;
    st.sites.wake.notify_one();
    audit(
        &st.db,
        Some(&user.username),
        "tls_sites_saved",
        &masked(Some(&ip)),
        Some(format!("附加站点 {} 个", list.domains.len())),
    )
    .await;
    Ok(Json(list))
}

fn classify(expires: i64, now: i64) -> StateCode {
    let seconds = expires.saturating_sub(now);
    if seconds <= 0 {
        StateCode::Expired
    } else if seconds <= 86400 {
        StateCode::Tomorrow
    } else if seconds <= 7 * 86400 {
        StateCode::Urgent
    } else if seconds <= tls_certs::RENEW_BEFORE_DAYS * 86400 {
        StateCode::Expiring
    } else {
        StateCode::Valid
    }
}

fn tls_error(err: std::io::Error) -> StateCode {
    let Some(rustls::Error::InvalidCertificate(cause)) = err.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>())
    else {
        return StateCode::Invalid;
    };
    match cause {
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => StateCode::Expired,
        CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => StateCode::NotYetValid,
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => StateCode::NameMismatch,
        CertificateError::UnknownIssuer => StateCode::Untrusted,
        _ => StateCode::Invalid,
    }
}

fn connector(roots: RootCertStore) -> Option<TlsConnector> {
    if roots.is_empty() {
        return None;
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    // 每次都取服务器当前证书，避免会话恢复沿用旧证书。
    config.resumption = rustls::client::Resumption::disabled();
    Some(TlsConnector::from(Arc::new(config)))
}

async fn inspect(
    addr: SocketAddr,
    domain: &str,
    client: Option<TlsConnector>,
) -> Result<tls_certs::CertInfo, StateCode> {
    if !addr.ip().is_loopback() || !valid_domain(domain) {
        return Err(StateCode::Invalid);
    }
    let client = client.ok_or(StateCode::NoRoots)?;
    let name = ServerName::try_from(domain.to_owned()).map_err(|_| StateCode::Invalid)?;
    let tcp = TcpStream::connect(addr).await.map_err(|_| StateCode::Unavailable)?;
    let mut stream = client.connect(name, tcp).await.map_err(tls_error)?;
    let der = stream.get_ref().1.peer_certificates().and_then(|chain| chain.first()).ok_or(StateCode::Invalid)?;
    let cert = tls_certs::cert_info_der(der.as_ref()).map_err(|_| StateCode::Invalid)?;
    let _ = stream.shutdown().await;
    Ok(cert)
}

async fn probe(addr: SocketAddr, domain: String, client: Option<TlsConnector>) -> Site {
    let result = tokio::time::timeout(TIMEOUT, inspect(addr, &domain, client)).await.unwrap_or(Err(StateCode::Timeout));
    match result {
        Ok(cert) => Site {
            domain,
            state: classify(cert.not_after, now_secs()),
            expires_at: Some(cert.not_after),
            issuer: Some(cert.issuer.chars().filter(|c| !c.is_control()).take(160).collect()),
            fingerprint: Some(cert.sha256),
        },
        Err(state) => Site { domain, state, expires_at: None, issuer: None, fingerprint: None },
    }
}

async fn sample(proxy: &TrustedProxy, list: &Settings) -> Report {
    let addr = proxy.tls_endpoint();
    let client = tokio::task::spawn_blocking(|| {
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        connector(roots)
    })
    .await
    .ok()
    .flatten();
    let names = std::iter::once(proxy.domain.clone()).chain(list.domains.iter().cloned()).collect::<Vec<_>>();
    let probes = stream::iter(names).map(|name| probe(addr, name, client.clone())).buffered(2).collect();
    let (sites, nginx) = tokio::join!(probes, health::nginx_state());
    Report { checked_at: now_secs(), sites, nginx }
}

/// 共用一次短期缓存，避免页面重复点击或多标签并行触发握手。
pub(crate) async fn report(st: &AppState) -> Result<Report, ApiError> {
    let proxy = proxy(st)?;
    // 保存列表会同时唤醒订阅和界面检查，后来的调用复用首个结果。
    let mut cache = st.sites.checks.lock().await;
    let list = load(st).await?;
    if let Some((at, saved, report)) = cache.as_ref()
        && at.elapsed() < Duration::from_secs(10)
        && saved == &list
    {
        return Ok(report.clone());
    }
    let report = sample(proxy, &list).await;
    if load(st).await? != list {
        return Err(ApiError::Conflict("检查期间站点列表已变化，请刷新".into()));
    }
    *cache = Some((Instant::now(), list, report.clone()));
    Ok(report)
}

/// 握手时不阻塞编辑。入队前再核实列表，并与编辑操作互斥到入队结束。
pub(crate) async fn lock_current<'a>(
    st: &'a AppState,
    report: &Report,
) -> Result<Option<tokio::sync::MutexGuard<'a, ()>>, ApiError> {
    let guard = st.sites.edit.lock().await;
    let list = load(st).await?;
    let names = std::iter::once(&proxy(st)?.domain).chain(&list.domains);
    Ok(names.eq(report.sites.iter().map(|s| &s.domain)).then_some(guard))
}

async fn check(State(st): State<AppState>, _: AuthedUser) -> Result<Json<Report>, ApiError> {
    report(&st).await.map(Json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        tests::{req, send},
        tests_proxy::{request, setup},
    };
    use serde_json::json;
    const URL: &str = "/api/tls/sites";
    const PW: &str = "a-brand-new-password";

    #[test]
    fn only_exact_domains_on_the_existing_proxy() {
        let main = "router.example.test";
        assert_eq!(normalize(main, &["  Media.Example.test. ".into()]).unwrap(), ["media.example.test"]);
        for invalid in [
            "foo",
            "*.site.test",
            "127.0.0.1",
            "::1",
            "[::1]",
            "https://name.example",
            "a.example:3000",
            "a.example/path",
            "a.example?x",
            "name@a.example",
            "a.example..",
            "name.123",
            "a.\nexample",
            "ROUTER.EXAMPLE.TEST",
        ] {
            assert!(normalize(main, &[invalid.into()]).is_err(), "{invalid}");
        }
        assert!(normalize(main, &["a.test".into(), "A.Test.".into()]).is_err());
        assert!(normalize(main, &(0..=LIMIT).map(|n| format!("a{n}.test")).collect::<Vec<_>>()).is_err());
    }

    #[test]
    fn exact_expiry_boundaries() {
        for (seconds, expected) in [
            (-1, StateCode::Expired),
            (0, StateCode::Expired),
            (1, StateCode::Tomorrow),
            (86400, StateCode::Tomorrow),
            (86401, StateCode::Urgent),
            (7 * 86400, StateCode::Urgent),
            (7 * 86400 + 1, StateCode::Expiring),
            (30 * 86400, StateCode::Expiring),
            (30 * 86400 + 1, StateCode::Valid),
        ] {
            assert_eq!(classify(100 + seconds, 100), expected)
        }
    }

    #[tokio::test]
    async fn read_only_settings_and_revision_guard() {
        let e = setup().await;
        for (verb, path) in [("GET", URL), ("POST", URL), ("POST", "/api/tls/sites/check")] {
            assert_eq!(send(&e.app, request(verb, path, None, None)).await.0, 401);
        }
        let get = || request("GET", URL, Some(&e.ck), None);
        let (code, _, s) = send(&e.app, get()).await;
        assert_eq!(code, 200);
        assert_eq!(s["primary"], "router.example.test");
        assert_eq!(s["port"], 8443);
        assert_eq!(s["alerts"], false);
        assert_eq!(s["domains"], json!([]));
        let post = |body| request("POST", URL, Some(&e.ck), Some(body));
        let mut q = json!({"domains":["MEDIA.Example.test."],"password":PW,"revision":null});
        let mut wrong = q.clone();
        wrong["password"] = json!("wrong");
        assert_eq!(send(&e.app, post(wrong)).await.0, 403);
        for field in ["ip", "port", "url", "path"] {
            let mut extra = q.clone();
            extra[field] = json!("bad");
            assert_eq!(send(&e.app, post(extra)).await.0, 400);
        }
        let (code, _, result) = send(&e.app, post(q.clone())).await;
        assert_eq!(code, 200);
        assert_eq!(result["domains"], json!(["media.example.test"]));
        assert!(!result.to_string().contains(PW));
        assert_eq!(send(&e.app, post(q.clone())).await.0, 409);
        assert_eq!(send(&e.app, get()).await.2["domains"], result["domains"]);
        let site = |domain: &str| Site {
            domain: domain.into(),
            state: StateCode::Valid,
            expires_at: None,
            issuer: None,
            fingerprint: None,
        };
        let report =
            Report { nginx: None, checked_at: 0, sites: vec![site("router.example.test"), site("media.example.test")] };
        assert!(lock_current(&e.state, &report).await.unwrap().is_some());
        q["revision"] = result["revision"].clone();
        q["domains"] = json!([]);
        assert_eq!(send(&e.app, post(q)).await.0, 200);
        assert!(lock_current(&e.state, &report).await.unwrap().is_none());
        let logs = send(&e.app, request("GET", "/api/logs/audit", Some(&e.ck), None)).await.2.to_string();
        assert!(logs.contains("tls_sites_saved") && !logs.contains("media.example.test") && !logs.contains(PW));
        let native = crate::tests_tls::setup().await;
        assert_eq!(send(&native.app, req("GET", URL, Some(&native.ck), None)).await.0, 409);
        assert_eq!(native.post("/api/tls/sites/check", json!({})).await.0, 409);
    }

    #[tokio::test]
    async fn local_handshake_requires_trust_and_matching_sni() {
        let t = crate::tests_tls::setup().await;
        let (_client, _cookie) = t.https_ready().await;
        let addr = SocketAddr::from(([127, 0, 0, 1], t.port));
        let trust = |pem: &str| {
            let mut roots = RootCertStore::empty();
            roots.add(tls_certs::first_der(pem).unwrap().into()).unwrap();
            connector(roots)
        };
        let ok = probe(addr, "ferrite.lan".into(), trust(&t.ca())).await;
        assert_eq!(ok.state, StateCode::Valid);
        assert!(ok.expires_at.unwrap() > now_secs() + 86400 * 30 && ok.fingerprint.unwrap().len() == 95);
        let mismatch = probe(addr, "other.ferrite.lan".into(), trust(&t.ca())).await;
        assert_eq!(mismatch.state, StateCode::NameMismatch);
        assert!(mismatch.issuer.is_none() && mismatch.fingerprint.is_none());
        // 同名 CA 换了密钥会导致签名无效，异名 CA 才是找不到颁发机构。
        let wrong_key = tls_certs::new_local_ca("ferrite.lan").unwrap();
        assert_eq!(probe(addr, "ferrite.lan".into(), trust(&wrong_key.cert)).await.state, StateCode::Invalid);
        let foreign = tls_certs::new_local_ca("unrelated.lan").unwrap();
        assert_eq!(probe(addr, "ferrite.lan".into(), trust(&foreign.cert)).await.state, StateCode::Untrusted);
        assert_eq!(probe(addr, "ferrite.lan".into(), None).await.state, StateCode::NoRoots);
        let outside = SocketAddr::from(([192, 0, 2, 1], 443));
        assert_eq!(probe(outside, "ferrite.lan".into(), trust(&t.ca())).await.state, StateCode::Invalid);
        assert_eq!(
            probe(SocketAddr::from(([127, 0, 0, 1], 0)), "ferrite.lan".into(), trust(&t.ca())).await.state,
            StateCode::Unavailable
        );
    }
}
