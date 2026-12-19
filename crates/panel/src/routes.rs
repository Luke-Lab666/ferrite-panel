//! 路由组装与全局安全中间件。

use axum::{
    Json, Router,
    extract::Request,
    Extension,
    extract::State,
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use serde::Serialize;

use crate::{
    api_auth, api_bark, api_ddns, api_dns, api_firewall, api_ipv6, api_lan, api_logs, api_overview, api_passkey, api_tls, api_wan, error::ApiError, state::AppState,
    static_files,
};

#[derive(Serialize)]
struct Health {
    status: &'static str,
    name: &'static str,
    version: &'static str,
}

/// 健康检查：无需登录，只返回版本信息。
async fn health() -> Json<Health> {
    Json(Health { status: "ok", name: ferrite_core::APP_NAME, version: ferrite_core::VERSION })
}

/// 请求是从哪个监听进来的
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

/// 组装两套路由：返回 HTTP 用的；HTTPS 用的交给 TLS 运行时（开 HTTPS 监听时用）
pub fn build(state: AppState) -> Router {
    if state.cfg.proxy.is_some() {
        return router(state, Scheme::Https);
    }
    state.tls.set_app(router(state.clone(), Scheme::Https));
    router(state, Scheme::Http)
}

/// /api/* 为接口，其余交给静态文件托管。
pub fn router(state: AppState, scheme: Scheme) -> Router {
    let r = Router::new()
        .route("/api/health", get(health))
        .nest("/api/auth", api_auth::router().merge(api_passkey::router()))
        .nest("/api/overview", api_overview::router())
        .nest("/api/policy", crate::api_policy::router())
        .nest("/api/guest", crate::api_guest::router())
        .nest("/api/routing", crate::api_routing::router())
        .nest("/api/traffic", crate::api_traffic::router())
        .nest("/api/maintenance", crate::api_maintenance::router())
        .nest("/api/docker", crate::api_docker::router())
        .nest("/api/nas", crate::api_nas::router())
        .nest("/api/storage", crate::api_storage::router())
        .nest("/api/wan", api_wan::router())
        .nest("/api/lan", api_lan::router())
        .nest("/api/firewall", api_firewall::router())
        .nest("/api/dns", api_dns::router())
        .nest("/api/ipv6", api_ipv6::router())
        .nest("/api/logs", api_logs::router())
        .nest("/api/bark", api_bark::router())
        .nest("/api/ddns", api_ddns::router())
        .nest("/api/tailscale", crate::api_tailscale::router())
        .nest("/api/tls", api_tls::router(state.cfg.proxy.is_some()))
        .route("/ca.crt", get(api_tls::ca_crt))
        .route("/ca", get(api_tls::ca_page))
        .route_layer(middleware::from_fn_with_state(state.clone(), crate::api_backup::serialize_saves))
        .nest("/api/backups", crate::api_backup::router())
        .fallback(static_files::serve)
        .layer(middleware::from_fn(origin_guard));
    let r = match scheme {
        Scheme::Http => r.layer(middleware::from_fn_with_state(state.clone(), http_gate)),
        Scheme::Https => {
            r.layer(middleware::from_fn(secure_cookies)).layer(middleware::from_fn_with_state(state.clone(), hsts))
        }
    };
    let r = match &state.cfg.proxy {
        Some(proxy) => r.layer(middleware::from_fn_with_state(proxy.clone(), crate::proxy::guard)),
        // 代理模式已严格核对外部 Host；直连时另行校验，防 DNS rebinding
        None => r.layer(middleware::from_fn_with_state(state.clone(), host_guard)),
    };
    r.layer(middleware::from_fn(security_headers)).layer(Extension(scheme)).with_state(state)
}

/// HTTPS 确认后，HTTP 只提供 CA 下载、安装说明和健康检查，其余一律跳到 https 地址
async fn http_gate(State(st): State<AppState>, req: Request, next: Next) -> Response {
    if let Some(origin) = st.tls.redirect_origin()
        && !matches!(req.uri().path(), "/ca.crt" | "/ca" | "/api/health")
    {
        let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
        let mut resp = StatusCode::PERMANENT_REDIRECT.into_response();
        if let Ok(v) = HeaderValue::from_str(&format!("{origin}{pq}")) {
            resp.headers_mut().insert(header::LOCATION, v);
        }
        return resp;
    }
    next.run(req).await
}

/// HTTPS 上的会话 cookie 叫 `__Host-ferrite_session`：浏览器只接受带 Secure、Path=/、无 Domain 的同名 cookie，
/// 同网段的 http 页面或兄弟子域无法塞入或覆盖它。内部统一按 `auth::COOKIE_NAME` 处理，这里在边界改名。
const HOST_COOKIE: &str = "__Host-ferrite_session";

/// 走 HTTPS 的请求只认 `__Host-` 会话 cookie；响应里的会话 cookie 改名并一律加 Secure
async fn secure_cookies(mut req: Request, next: Next) -> Response {
    rename_request_cookie(req.headers_mut());
    let mut resp = next.run(req).await;
    let cookies: Vec<HeaderValue> = resp.headers().get_all(header::SET_COOKIE).iter().cloned().collect();
    if cookies.is_empty() {
        return resp;
    }
    let h = resp.headers_mut();
    h.remove(header::SET_COOKIE);
    let plain = format!("{}=", crate::auth::COOKIE_NAME);
    for c in cookies {
        let fixed = match c.to_str() {
            Ok(s) => {
                let s = if s.starts_with(&plain) { format!("__Host-{s}") } else { s.to_string() };
                let s = if s.split(';').any(|p| p.trim().eq_ignore_ascii_case("secure")) { s } else { format!("{s}; Secure") };
                HeaderValue::from_str(&s).unwrap_or(c)
            }
            _ => c,
        };
        h.append(header::SET_COOKIE, fixed);
    }
    resp
}

/// 丢掉请求里的普通会话 cookie（可能是 http 页面塞进来的），把 `__Host-` 那个改回内部名字
fn rename_request_cookie(headers: &mut axum::http::HeaderMap) {
    let values: Vec<String> = headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).map(str::to_string).collect();
    if values.is_empty() {
        return;
    }
    let mut parts = Vec::new();
    for v in &values {
        for part in v.split(';').map(str::trim).filter(|p| !p.is_empty()) {
            match part.split_once('=').map(|(k, _)| k) {
                Some(k) if k == crate::auth::COOKIE_NAME => {}
                Some(k) if k == HOST_COOKIE => parts.push(format!("{}{}", crate::auth::COOKIE_NAME, &part[k.len()..])),
                _ => parts.push(part.to_string()),
            }
        }
    }
    headers.remove(header::COOKIE);
    if let Ok(v) = HeaderValue::from_str(&parts.join("; ")) {
        headers.insert(header::COOKIE, v);
    }
}

/// 请求的主机名：HTTP/1.1 在 Host 头里；HTTP/2 没有 Host 头，在 :authority（即 URI 的 authority）里
pub fn request_host(headers: &axum::http::HeaderMap, uri: &axum::http::Uri) -> Option<String> {
    headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::to_string)
        .or_else(|| uri.authority().map(|a| a.as_str().to_string()))
}

/// 直连模式只接受 IP 地址、localhost、HTTPS 设置里的面板域名和 `FERRITE_ALLOWED_HOSTS` 列出的名称作为 Host。
/// 否则恶意网页可以把自己的域名重新解析到路由器地址（DNS rebinding），借受害者的浏览器访问面板：
/// 这时 Origin 和 Host 都是攻击者的域名，同源检查拦不住。
async fn host_guard(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let Some(host) = request_host(req.headers(), req.uri()) else {
        return next.run(req).await;
    };
    let name = host_name(&host);
    if name.parse::<std::net::IpAddr>().is_ok()
        || name == "localhost"
        || extra_hosts().contains(&name)
        || crate::tls_run::known_domains(&st.cfg).await.contains(&name)
    {
        return next.run(req).await;
    }
    let msg = "不接受这个访问地址。请用路由器 IP 或 HTTPS 设置里的域名访问，其他名称可加入 FERRITE_ALLOWED_HOSTS";
    (StatusCode::MISDIRECTED_REQUEST, Json(serde_json::json!({ "error": "unknown_host", "message": msg }))).into_response()
}

/// Host 头里的主机名：去掉端口和 IPv6 方括号，统一小写、去掉末尾的点
fn host_name(host: &str) -> String {
    let h = host.trim();
    let name = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if h.matches(':').count() == 1 {
        h.split(':').next().unwrap_or("")
    } else {
        h
    };
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// `FERRITE_ALLOWED_HOSTS`：逗号分隔的额外主机名（如局域网 DNS 里的 router.lan）
fn extra_hosts() -> &'static [String] {
    static CACHE: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| {
        std::env::var("FERRITE_ALLOWED_HOSTS")
            .map(|v| v.split(',').map(host_name).filter(|s| !s.is_empty()).collect())
            .unwrap_or_default()
    })
}

/// 防 CSRF：会修改数据的请求如果带 Origin，必须和 Host 一致，否则拒绝。
/// （再叠加 cookie 的 SameSite=Strict，双重保险。）
async fn origin_guard(req: Request, next: Next) -> Response {
    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS)
        && let Some(origin) = req.headers().get(header::ORIGIN) {
            let origin_host = origin.to_str().ok().and_then(|o| o.split_once("://")).map(|(_, host)| host);
            let host = request_host(req.headers(), req.uri());
            if origin_host != host.as_deref() {
                return ApiError::Forbidden("跨站请求已被拒绝").into_response();
            }
        }
    next.run(req).await
}

/// HTTPS 确认后才加 HSTS：待确认期间可能回滚，过早下发会让浏览器无法退回 http。
/// 只覆盖当前域名、不预加载，有效期 7 天，停用 HTTPS 后最迟一周恢复 http 访问（IP 访问不受影响）。
async fn hsts(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    if st.tls.redirect_origin().is_some() {
        resp.headers_mut().insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static("max-age=604800"));
    }
    resp
}

/// 给所有响应加上基础安全头；API 响应禁止缓存。
async fn security_headers(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"),
    );
    if is_api {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

#[cfg(test)]
mod cookie_tests {
    use axum::http::{HeaderMap, HeaderValue, header};

    #[test]
    fn https_only_accepts_host_prefixed_session_cookie() {
        let mut h = HeaderMap::new();
        h.append(header::COOKIE, HeaderValue::from_static("a=1; ferrite_session=planted"));
        h.append(header::COOKIE, HeaderValue::from_static("__Host-ferrite_session=real; b=2"));
        super::rename_request_cookie(&mut h);
        assert_eq!(h.get_all(header::COOKIE).iter().count(), 1);
        assert_eq!(h[header::COOKIE], "a=1; ferrite_session=real; b=2");
        assert_eq!(crate::auth::session_token(&h).as_deref(), Some("real"));
        // 只有普通 cookie：等于没登录
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("ferrite_session=planted"));
        super::rename_request_cookie(&mut h);
        assert_eq!(crate::auth::session_token(&h), None);
    }
}

#[cfg(test)]
mod host_tests {
    use super::host_name;

    #[test]
    fn host_name_strips_port_brackets_and_case() {
        assert_eq!(host_name("192.168.50.1:8080"), "192.168.50.1");
        assert_eq!(host_name("[fd00::1]:8443"), "fd00::1");
        assert_eq!(host_name("fd00::1"), "fd00::1");
        assert_eq!(host_name("Ferrite.LAN.:443"), "ferrite.lan");
        assert_eq!(host_name("localhost"), "localhost");
    }
}
