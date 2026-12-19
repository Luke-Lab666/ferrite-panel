//! HTTPS 设置接口。流程：保存 → 应用（开 HTTPS，进入待确认）→ 用新的 https 地址打开面板确认 → 否则 5 分钟后自动恢复。
//!
//! Cloudflare 令牌存在 `config/tls.toml`（0600），任何接口都不返回原文；保存时留空 = 不改。
//! 另外两个公开地址（不用登录）：`/ca.crt` 下载本地 CA 证书，`/ca` 是安装说明。

use std::net::SocketAddr;

use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use ferrite_core::{
    tls::{self as tc, TlsConfig, TlsMode},
    wan::{self, Issue},
};
use serde::Serialize;

use crate::{
    auth::{AuthedUser, audit},
    error::ApiError,
    routes::Scheme,
    state::AppState,
    tls_run::{self, Status},
};

pub fn router(proxied: bool) -> Router<AppState> {
    let router = Router::new().route("/status", get(status)).merge(crate::sites::router());
    if proxied {
        // 原生证书设置留在磁盘上供退出代理模式时恢复，不允许两个入口同时管理 HTTPS。
        async fn managed(_: AuthedUser) -> ApiError {
            ApiError::Conflict("HTTPS 由反向代理管理".into())
        }
        return router
            .route("/config", get(managed))
            .route("/save", post(managed))
            .route("/apply", post(managed))
            .route("/confirm", post(managed))
            .route("/rollback-now", post(managed));
    }
    router
        .route("/config", get(get_config))
        .route("/save", post(save))
        .route("/apply", post(apply))
        .route("/confirm", post(confirm))
        .route("/rollback-now", post(rollback_now))
}

// ───────────── GET /config ─────────────

#[derive(Serialize)]
struct ConfigResp {
    config: Option<TlsConfig>,
    token_set: bool,
    suggested: TlsConfig,
    http_port: u16,
}

async fn get_config(State(st): State<AppState>, _user: AuthedUser) -> Result<Json<ConfigResp>, ApiError> {
    let saved = tls_run::load_saved(&st.cfg).await?;
    Ok(Json(ConfigResp {
        token_set: saved.as_ref().is_some_and(|c| !c.acme.token.is_empty()),
        config: saved.map(|c| c.without_secrets()),
        suggested: TlsConfig { mode: TlsMode::LocalCa, port: tc::suggested_port(crate::config::low_ports()), ..TlsConfig::default() },
        http_port: st.cfg.listen.port(),
    }))
}

// ───────────── POST /save ─────────────

#[derive(Serialize)]
struct SaveResp {
    issues: Vec<Issue>,
}

async fn save(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
    Json(input): Json<TlsConfig>,
) -> Result<Json<SaveResp>, ApiError> {
    let old = tls_run::load_saved(&st.cfg).await?;
    let mut cfg = input.normalized();
    if let Some(o) = &old {
        cfg.keep_secrets_from(o);
    }
    let issues = tc::validate(&cfg, st.cfg.listen.port(), crate::config::low_ports());
    if let Some(msg) = wan::first_error(&issues) {
        return Err(ApiError::BadRequest(msg.to_string()));
    }
    tls_run::save(&st.cfg, &cfg).await?;
    // 本地 CA 在保存时就生成：用户可以先下载装好，再点应用
    if cfg.mode == TlsMode::LocalCa {
        tls_run::ensure_ca(&st.cfg, &cfg.domain).await.map_err(ApiError::Internal)?;
    }
    let detail = if cfg.enabled() { format!("{}，{}", cfg.mode.label(), cfg.origin()) } else { cfg.mode.label().to_string() };
    audit(&st.db, Some(&user.username), "tls_saved", &addr.ip().to_string(), Some(detail)).await;
    Ok(Json(SaveResp { issues }))
}

// ───────────── POST /apply ─────────────

#[derive(Serialize)]
struct ApplyResp {
    /// true = 已进入待确认；false = 已直接生效（关闭 HTTPS）
    pending: bool,
    origin: Option<String>,
    deadline_ms: Option<i64>,
}

async fn apply(
    State(st): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AuthedUser(user): AuthedUser,
) -> Result<Json<ApplyResp>, ApiError> {
    let p = st.tls.apply(&st, &user.username, &addr.ip().to_string()).await?;
    Ok(Json(ApplyResp {
        pending: p.is_some(),
        origin: p.as_ref().map(|p| p.cfg.origin()),
        deadline_ms: p.map(|p| p.deadline_ms),
    }))
}

// ───────────── POST /confirm ─────────────

#[derive(Serialize)]
struct ConfirmResp {
    origin: String,
}

async fn confirm(
    State(st): State<AppState>,
    Extension(scheme): Extension<Scheme>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    AuthedUser(user): AuthedUser,
) -> Result<Json<ConfirmResp>, ApiError> {
    if scheme != Scheme::Https {
        return Err(ApiError::Forbidden("必须用新的 https 地址打开面板才能确认"));
    }
    let host = crate::routes::request_host(&headers, &uri).unwrap_or_default();
    let origin = st.tls.confirm(&st, &host, &user.username, &addr.ip().to_string()).await?;
    Ok(Json(ConfirmResp { origin }))
}

// ───────────── POST /rollback-now ─────────────

async fn rollback_now(State(st): State<AppState>, AuthedUser(user): AuthedUser) -> Result<StatusCode, ApiError> {
    st.tls.rollback_now(&st, &user.username).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ───────────── GET /status ─────────────

#[derive(Serialize)]
struct StatusResp {
    #[serde(flatten)]
    status: Status,
    /// 这次请求是不是走的 HTTPS
    via_https: bool,
    proxy_origin: Option<String>,
    /// 能下载的本地 CA（域名）
    ca_domain: Option<String>,
}

async fn status(State(st): State<AppState>, Extension(scheme): Extension<Scheme>, _user: AuthedUser) -> Json<StatusResp> {
    Json(StatusResp {
        status: st.tls.status(&st).await,
        via_https: scheme == Scheme::Https,
        proxy_origin: st.cfg.proxy.as_ref().map(|p| p.origin.clone()),
        ca_domain: if st.cfg.proxy.is_none() { st.tls.ca_domain(&st).await } else { None },
    })
}

// ───────────── 公开：CA 下载与安装说明 ─────────────

/// GET /ca.crt：本地 CA 证书（公钥证书，公开无妨；私钥从不出数据目录）
pub async fn ca_crt(State(st): State<AppState>) -> Response {
    if st.cfg.proxy.is_some() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(domain) = st.tls.ca_domain(&st).await else {
        return (StatusCode::NOT_FOUND, "没有本地 CA：请先在“安全 → HTTPS”里选择本地证书并保存").into_response();
    };
    let Some(pem) = tls_run::ca_cert(&st.cfg, &domain).await else {
        return (StatusCode::NOT_FOUND, "本地 CA 证书文件不存在，请重新保存 HTTPS 设置").into_response();
    };
    let mut resp = pem.into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-x509-ca-cert"));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"ferrite-ca-{domain}.crt\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    resp
}

/// GET /ca：各系统安装 CA 的说明
pub async fn ca_page(State(st): State<AppState>) -> Response {
    if st.cfg.proxy.is_some() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let domain = st.tls.ca_domain(&st).await.unwrap_or_else(|| tc::DEFAULT_LOCAL_DOMAIN.to_string());
    Html(CA_PAGE.replace("{domain}", &domain)).into_response()
}

const CA_PAGE: &str = r#"<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>安装 Ferrite 本地证书</title>
<style>body{font-family:system-ui,sans-serif;max-width:680px;margin:2em auto;padding:0 1em;line-height:1.7;color:#222}
h1{font-size:1.4em}h2{font-size:1.1em;margin-top:1.6em}a.btn{display:inline-block;padding:.5em 1.2em;background:#2563eb;color:#fff;border-radius:6px;text-decoration:none}
code{background:#f2f2f2;padding:0 .3em;border-radius:3px}.note{color:#666;font-size:.9em}</style></head>
<body>
<h1>安装 Ferrite 本地证书（{domain}）</h1>
<p>装好以后，这台设备访问 <code>https://{domain}</code> 不会再提示“不安全”，也才能使用 Passkey 登录。</p>
<p><a class="btn" href="/ca.crt">下载证书</a></p>
<p class="note">这个证书只能用于 {domain} 和局域网私有地址，不能用来冒充其它网站。</p>
<h2>iPhone / iPad</h2>
<ol><li>用 Safari 打开本页，点“下载证书”，选“允许”。</li>
<li>打开“设置 → 已下载描述文件”，点“安装”。</li>
<li>打开“设置 → 通用 → 关于本机 → 证书信任设置”，打开 Ferrite 本地 CA 的开关。</li></ol>
<h2>Mac</h2>
<ol><li>下载后双击证书，加入“登录”钥匙串。</li>
<li>在“钥匙串访问”里双击 Ferrite 本地 CA，展开“信任”，选“始终信任”，关闭窗口并输入开机密码。</li></ol>
<h2>Android</h2>
<ol><li>下载证书。</li>
<li>打开“设置 → 安全 → 更多安全设置 → 加密与凭据 → 安装证书 → CA 证书”（各品牌位置略有不同，可在设置里搜索“CA 证书”），选择下载的文件。</li></ol>
<h2>Windows</h2>
<ol><li>下载后双击证书，点“安装证书”。</li>
<li>选“当前用户”，选“将所有的证书都放入下列存储”，浏览选择“受信任的根证书颁发机构”，完成。</li></ol>
<h2>Linux（Debian / Ubuntu）</h2>
<ol><li><code>sudo cp ferrite-ca-{domain}.crt /usr/local/share/ca-certificates/</code></li>
<li><code>sudo update-ca-certificates</code>；Firefox 需在“设置 → 隐私与安全 → 证书 → 查看证书 → 证书颁发机构 → 导入”。</li></ol>
<p class="note">装完后请完全关闭浏览器再打开。</p>
</body></html>"#;
