//! 单跳 HTTPS 反向代理。只接受指定回环地址和管理域名，客户端地址由代理覆盖写入。
use std::{
    net::{IpAddr, SocketAddr},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::Arc,
};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, Method, header},
    middleware::Next,
    response::Response,
};
use ferrite_core::tls::valid_domain;
use subtle::ConstantTimeEq;
use webauthn_rs::prelude::Url;

use crate::error::ApiError;

const TOKEN: &str = "x-ferrite-proxy-token";
const REAL_IP: &str = "x-real-ip";
const PROTO: &str = "x-forwarded-proto";

pub struct TrustedProxy {
    peer: IpAddr,
    pub origin: String,
    pub domain: String,
    pub host: String,
    token_hash: String,
}

// 避免调试输出包含地址或密钥信息。
impl std::fmt::Debug for TrustedProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TrustedProxy { .. }")
    }
}

impl TrustedProxy {
    pub fn from_env(listen: SocketAddr) -> Result<Option<Arc<Self>>, &'static str> {
        let read = |key| match std::env::var(key) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(_) => Err("代理环境变量必须使用 UTF-8"),
        };
        let peer = read("FERRITE_TRUSTED_PROXY")?;
        let origin = read("FERRITE_PUBLIC_ORIGIN")?;
        let path = read("FERRITE_PROXY_TOKEN_FILE")?;
        Self::configure(listen, peer.as_deref(), origin.as_deref(), path.as_deref())
    }

    pub(crate) fn configure(
        listen: SocketAddr,
        peer: Option<&str>,
        origin: Option<&str>,
        path: Option<&str>,
    ) -> Result<Option<Arc<Self>>, &'static str> {
        let (peer, origin, path) = match (peer, origin, path) {
            (None, None, None) => return Ok(None),
            (Some(peer), Some(origin), Some(path)) => (peer, origin, Path::new(path)),
            _ => return Err("必须同时设置 FERRITE_TRUSTED_PROXY、FERRITE_PUBLIC_ORIGIN 和 FERRITE_PROXY_TOKEN_FILE"),
        };
        let peer: IpAddr = peer.parse().map_err(|_| "FERRITE_TRUSTED_PROXY 应为回环 IP")?;
        if !peer.is_loopback() || !listen.ip().is_loopback() || peer.is_ipv4() != listen.is_ipv4() {
            return Err("代理和面板监听地址必须为同一地址族的回环 IP");
        }
        let invalid = "FERRITE_PUBLIC_ORIGIN 应为规范的 https://域名，可带非默认端口，不含路径";
        let url = Url::parse(origin).map_err(|_| invalid)?;
        let domain = url.domain().filter(|d| valid_domain(d)).ok_or(invalid)?;
        if url.scheme() != "https" || url.origin().ascii_serialization() != origin || url.port() == Some(0) {
            return Err(invalid);
        }
        let host = origin.strip_prefix("https://").ok_or(invalid)?;
        let bad_file = "代理密钥文件须使用绝对路径、普通文件、0600 或 0640 等受限权限";
        let meta = path.symlink_metadata().map_err(|_| bad_file)?;
        if !path.is_absolute() || !meta.is_file() || meta.permissions().mode() & 0o7137 != 0 || meta.len() > 65 {
            return Err(bad_file);
        }
        let text = std::fs::read_to_string(path).map_err(|_| "无法读取代理密钥文件")?;
        let token = text.strip_suffix('\n').unwrap_or(&text);
        if token.len() != 64 || !token.bytes().all(|v| v.is_ascii_hexdigit()) {
            return Err("代理密钥须为 32 个随机字节的十六进制表示");
        }
        Ok(Some(Arc::new(Self {
            peer,
            origin: origin.into(),
            host: host.into(),
            domain: domain.into(),
            token_hash: crate::auth::sha256_hex(token),
        })))
    }

    /// 只连接已核实的本机代理。站点列表仅决定 TLS SNI，不决定目标 IP 或端口。
    pub(crate) fn tls_endpoint(&self) -> SocketAddr {
        let port = self.host.split_once(':').and_then(|(_, s)| s.parse().ok()).unwrap_or(443);
        SocketAddr::new(self.peer, port)
    }

    fn client(&self, req: &Request) -> Option<IpAddr> {
        let headers = req.headers();
        if !single(headers, "host")?.eq_ignore_ascii_case(&self.host)
            || req.uri().authority().is_some_and(|a| !a.as_str().eq_ignore_ascii_case(&self.host))
            || req.uri().scheme_str().is_some_and(|s| s != "https")
            || single(headers, PROTO)? != "https"
            || ["forwarded", "x-forwarded-host", "x-forwarded-port", "x-forwarded-for"]
                .iter()
                .any(|k| headers.contains_key(*k))
        {
            return None;
        }
        if headers.contains_key(header::ORIGIN) && !single(headers, "origin")?.eq_ignore_ascii_case(&self.origin) {
            return None;
        }
        let token = single(headers, TOKEN)?;
        if token.len() != 64 || !bool::from(self.token_hash.as_bytes().ct_eq(crate::auth::sha256_hex(token).as_bytes()))
        {
            return None;
        }
        let ip = single(headers, REAL_IP)?.parse::<IpAddr>().ok()?.to_canonical();
        if ip.is_unspecified() || ip.is_multicast() || matches!(ip, IpAddr::V4(v) if v.is_broadcast()) {
            return None;
        }
        Some(ip)
    }
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

pub async fn guard(State(proxy): State<Arc<TrustedProxy>>, mut req: Request, next: Next) -> Result<Response, ApiError> {
    let deny = || ApiError::Forbidden("请求未通过反向代理校验");
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().ok_or_else(deny)?.0.ip();
    // ferrite-ctl 的固定本机探活请求。仅此只读接口可不经过代理。
    if peer.is_loopback()
        && req.method() == Method::GET
        && req.uri().path() == "/api/health"
        && single(req.headers(), "host") == Some("localhost")
        && ![TOKEN, REAL_IP, PROTO].iter().any(|k| req.headers().contains_key(*k))
    {
        return Ok(next.run(req).await);
    }
    if peer != proxy.peer {
        return Err(deny());
    }
    let ip = proxy.client(&req).ok_or_else(deny)?;
    // 后续认证、限速、审计和远程操作保护共用一个地址，不再各自解析代理头。
    for name in [TOKEN, REAL_IP, PROTO] {
        req.headers_mut().remove(name);
    }
    req.extensions_mut().insert(ConnectInfo(SocketAddr::new(ip, 0)));
    Ok(next.run(req).await)
}
