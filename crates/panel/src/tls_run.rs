//! HTTPS 运行时：面板自己用 rustls 提供 HTTPS（不需要 root）。
//!
//! 流程和其它模块一样“先试用再确认”：
//! 保存（`config/tls.toml`）→ 应用（开 HTTPS 监听，进入待确认，记在 `config/tls.pending.json`）
//! → 用户在 5 分钟内用新的 https 地址登录并确认（写 `config/tls.applied.toml`）
//! → 否则自动恢复成原来的设置。面板在待确认时重启，也会恢复原设置。
//!
//! 确认之后 HTTP 只做跳转和提供 CA 证书下载；待确认期间 HTTP 照常可用，保证随时能退回来。
//! 万一被关在门外：`ferrite-panel reset-tls` 把 HTTPS 关掉，重启面板即可。
//!
//! 证书文件在 `<数据目录>/tls/`，权限 0600：
//! `ca-<域名>.pem/.key`（本地 CA）、`local-<域名>.pem/.key`（本地 CA 签的网站证书）、
//! `acme-<域名>.pem/.key`（Let's Encrypt 证书）。按模式和域名分开放，回退时直接读回原来的文件。

use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{OnceLock, RwLock},
    time::Duration,
};

use axum::Router;
use axum_server::{Handle, tls_rustls::RustlsConfig};
use ferrite_core::{
    tls::{self as tc, TlsConfig, TlsMode},
    wan::has_errors,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::{
    api_wan::write_private_atomic,
    auth::audit,
    changes::now_ms,
    config::Config,
    db::Db,
    error::ApiError,
    state::AppState,
    tls_certs::{self, CertInfo, Pem},
};

/// 默认确认时限
const CONFIRM_SECS: u64 = 300;
/// 默认续签检查间隔
const RENEW_TICK_SECS: u64 = 12 * 3600;
/// 关掉旧监听时，给正在进行的请求留的时间
const DRAIN: Duration = Duration::from_secs(3);

pub struct TlsRuntime {
    inner: Mutex<Inner>,
    /// 应用和续签串行（申请证书可能要几分钟，期间不占着 inner，状态查询不受影响）
    busy: Mutex<()>,
    pub acme: crate::tls_acme::AcmeEnv,
    /// HTTPS 确认后，HTTP 请求跳转到这里（`https://域名[:端口]`）
    redirect: RwLock<Option<String>>,
    /// HTTPS 监听用的路由（启动时装进来）
    app: OnceLock<Router>,
    /// 确认时限（毫秒；测试里会调短）
    confirm_ms: std::sync::atomic::AtomicU64,
    pub renew_tick: Duration,
}

#[derive(Default)]
struct Inner {
    running: Option<Running>,
    pending: Option<Pending>,
    last_error: Option<String>,
    /// 每次应用/确认/回退加一，过期的超时任务据此认出自己已经没用了
    generation: u64,
}

struct Running {
    cfg: TlsConfig,
    addr: SocketAddr,
    handle: Handle<SocketAddr>,
    rustls: RustlsConfig,
    cert: CertInfo,
}

/// 待确认的改动（落盘，面板重启时据此恢复原设置）
#[derive(Clone, Serialize, Deserialize)]
pub struct Pending {
    pub cfg: TlsConfig,
    pub previous: TlsConfig,
    pub deadline_ms: i64,
    pub actor: String,
}

#[derive(Serialize)]
pub struct RunningInfo {
    pub mode: TlsMode,
    pub domain: String,
    pub port: u16,
    pub origin: String,
    pub cert: CertInfo,
}

#[derive(Serialize)]
pub struct PendingInfo {
    pub mode: TlsMode,
    pub origin: String,
    pub deadline_ms: i64,
    pub previous_mode: TlsMode,
    pub previous_origin: Option<String>,
}

#[derive(Serialize)]
pub struct Status {
    /// 已确认生效的设置（不含密钥）
    pub applied: TlsConfig,
    pub running: Option<RunningInfo>,
    pub pending: Option<PendingInfo>,
    pub last_error: Option<String>,
    /// HTTP 当前是否只做跳转
    pub redirect: Option<String>,
}

// ───────────── 文件 ─────────────

pub fn saved_path(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("config/tls.toml")
}
fn applied_path(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("config/tls.applied.toml")
}
fn pending_path(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("config/tls.pending.json")
}
pub fn tls_dir(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("tls")
}
/// `kind` = ca / local / acme；域名已经过校验（只有小写字母数字、`-`、`.`），可以直接当文件名
pub fn pem_paths(cfg: &Config, kind: &str, domain: &str) -> (PathBuf, PathBuf) {
    let d = tls_dir(cfg);
    (d.join(format!("{kind}-{domain}.pem")), d.join(format!("{kind}-{domain}.key")))
}

async fn read_cfg(path: &Path) -> Result<Option<TlsConfig>, String> {
    match tokio::fs::read_to_string(path).await {
        Ok(s) => TlsConfig::from_toml(&s).map(|c| Some(c.normalized())).map_err(|_| format!("{} 格式损坏", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("读取 {} 失败：{e}", path.display())),
    }
}

async fn write_cfg(path: &Path, c: &TlsConfig) -> Result<(), String> {
    let text = c.to_toml().map_err(|e| format!("序列化 HTTPS 设置失败：{e}"))?;
    write_private_atomic(path, &text).await.map_err(|e| format!("写入 {} 失败：{e}", path.display()))
}

pub async fn load_saved(cfg: &Config) -> Result<Option<TlsConfig>, ApiError> {
    read_cfg(&saved_path(cfg)).await.map_err(|e| ApiError::Internal(format!("{e}，请重新保存 HTTPS 设置")))
}

pub async fn save(cfg: &Config, c: &TlsConfig) -> Result<(), ApiError> {
    write_cfg(&saved_path(cfg), c).await.map_err(ApiError::Internal)
}

/// 局域网 DNS 里要指向路由器的面板域名：取已保存的 HTTPS 设置（先配 DNS 再应用 HTTPS 也行）
pub async fn lan_host(cfg: &Config) -> Option<String> {
    if cfg.proxy.is_some() {
        return None;
    }
    read_cfg(&saved_path(cfg)).await.ok().flatten().filter(|c| c.enabled() && tc::valid_domain(&c.domain)).map(|c| c.domain)
}

/// 已保存或已确认的 HTTPS 设置里的面板域名（直连模式的 Host 校验用）
pub async fn known_domains(cfg: &Config) -> Vec<String> {
    let mut v = Vec::new();
    for path in [saved_path(cfg), applied_path(cfg)] {
        if let Ok(Some(c)) = read_cfg(&path).await
            && tc::valid_domain(&c.domain)
            && !v.contains(&c.domain)
        {
            v.push(c.domain);
        }
    }
    v
}

/// 已确认的设置；没有或读不出来都当作“没开 HTTPS”
pub async fn load_applied(cfg: &Config) -> TlsConfig {
    match read_cfg(&applied_path(cfg)).await {
        Ok(c) => c.unwrap_or_default(),
        Err(e) => {
            tracing::warn!("{e}，按未开启 HTTPS 处理");
            TlsConfig::default()
        }
    }
}

async fn read_pem(cert: &Path, key: &Path) -> Option<Pem> {
    let cert = tokio::fs::read_to_string(cert).await.ok()?;
    let key = tokio::fs::read_to_string(key).await.ok()?;
    Some(Pem { cert, key })
}

pub(crate) async fn write_pem(paths: &(PathBuf, PathBuf), pem: &Pem) -> Result<(), String> {
    write_private_atomic(&paths.1, &pem.key).await.map_err(|e| format!("写入私钥失败：{e}"))?;
    write_private_atomic(&paths.0, &pem.cert).await.map_err(|e| format!("写入证书失败：{e}"))
}

// ───────────── 证书 ─────────────

/// 本地 CA：已有且完好就用原来的（用户已经装进设备里了），否则新生成
pub async fn ensure_ca(cfg: &Config, domain: &str) -> Result<Pem, String> {
    let paths = pem_paths(cfg, "ca", domain);
    if let Some(p) = read_pem(&paths.0, &paths.1).await
        && tls_certs::cert_info(&p.cert).is_ok_and(|i| i.is_ca)
        && tls_certs::key_matches(&p.cert, &p.key)
    {
        return Ok(p);
    }
    let ca = tls_certs::new_local_ca(domain)?;
    write_pem(&paths, &ca).await?;
    tracing::info!("已生成本地 CA：{}", domain);
    Ok(ca)
}

/// 本地 CA 证书原文（给 /ca.crt 下载）
pub async fn ca_cert(cfg: &Config, domain: &str) -> Option<String> {
    tokio::fs::read_to_string(pem_paths(cfg, "ca", domain).0).await.ok()
}

/// 网站证书里要带的 IP：LAN 地址 + IPv6 ULA 路由器地址（只保留 CA 允许的私有网段）
async fn leaf_ips(st: &AppState) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if let Ok(Some(lan)) = crate::api_lan::load_saved(&st.cfg).await
        && let Some(ip) = lan.address.split('/').next().and_then(|a| a.parse::<IpAddr>().ok())
    {
        ips.push(ip);
    }
    if let Ok(Some(v6)) = crate::api_ipv6::router_v6(st).await {
        ips.push(IpAddr::V6(v6));
    }
    ips.retain(tls_certs::ip_allowed);
    ips.dedup();
    ips
}

/// 本地 CA 签的网站证书。返回 (证书, 是否新签了一张)。
/// 已有的证书还能用（同一个 CA 签的、没到续签期、名字和 IP 都对得上）就不重签。
async fn local_leaf(st: &AppState, domain: &str) -> Result<(Pem, bool), String> {
    let ca = ensure_ca(&st.cfg, domain).await?;
    let ca_subject = tls_certs::cert_info(&ca.cert)?.subject;
    let ips = leaf_ips(st).await;
    let mut want: Vec<String> = std::iter::once(domain.to_string()).chain(ips.iter().map(|i| i.to_string())).collect();
    want.sort();
    let paths = pem_paths(&st.cfg, "local", domain);
    if let Some(p) = read_pem(&paths.0, &paths.1).await
        && tls_certs::key_matches(&p.cert, &p.key)
        && let Ok(info) = tls_certs::cert_info(&p.cert)
    {
        let mut have = info.names.clone();
        have.sort();
        if info.issuer == ca_subject && !info.needs_renewal(now_ms() / 1000) && have == want {
            return Ok((p, false));
        }
    }
    let leaf = tls_certs::issue_leaf(&ca, domain, &ips)?;
    write_pem(&paths, &leaf).await?;
    Ok((leaf, true))
}

/// Let's Encrypt 证书：读已有的文件。返回 (证书, 是否该续签了：快到期或者名字对不上)
async fn acme_existing(cfg: &Config, c: &TlsConfig) -> Option<(Pem, bool)> {
    let paths = pem_paths(cfg, "acme", &c.domain);
    let p = read_pem(&paths.0, &paths.1).await.filter(|p| tls_certs::key_matches(&p.cert, &p.key))?;
    let info = tls_certs::cert_info(&p.cert).ok()?;
    let mut have = info.names.clone();
    have.sort();
    let mut want = c.cert_names();
    want.sort();
    let stale = info.needs_renewal(now_ms() / 1000) || have != want;
    Some((p, stale))
}

/// 向 Let's Encrypt 申请并存盘
async fn acme_issue(st: &AppState, c: &TlsConfig) -> Result<Pem, String> {
    let pem = crate::tls_acme::issue(st, c, &st.tls.acme).await?;
    write_pem(&pem_paths(&st.cfg, "acme", &c.domain), &pem).await?;
    Ok(pem)
}

/// 准备证书。`allow_issue` = 允许联网申请（只在“应用”时），启动和回退只用本地已有的
async fn prepare(st: &AppState, c: &TlsConfig, allow_issue: bool) -> Result<Pem, String> {
    match c.mode {
        TlsMode::Off => Err("没有开启 HTTPS".into()),
        TlsMode::LocalCa => local_leaf(st, &c.domain).await.map(|(p, _)| p),
        TlsMode::AcmeCloudflare => match acme_existing(&st.cfg, c).await {
            Some((p, false)) => Ok(p),
            Some((p, true)) if !allow_issue => Ok(p),
            None if !allow_issue => Err("还没有 Cloudflare 证书".into()),
            _ => acme_issue(st, c).await,
        },
    }
}

// ───────────── 运行时 ─────────────

fn host_of(c: &TlsConfig) -> String {
    if c.port == 443 { c.domain.clone() } else { format!("{}:{}", c.domain, c.port) }
}

impl TlsRuntime {
    pub fn from_env() -> Self {
        let secs = |k: &str, d: u64| std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
        Self {
            inner: Mutex::default(),
            busy: Mutex::default(),
            acme: crate::tls_acme::AcmeEnv::from_env(),
            redirect: RwLock::new(None),
            app: OnceLock::new(),
            confirm_ms: secs("FERRITE_TLS_CONFIRM_SECS", CONFIRM_SECS).saturating_mul(1000).into(),
            renew_tick: Duration::from_secs(secs("FERRITE_TLS_RENEW_TICK_SECS", RENEW_TICK_SECS)),
        }
    }

    pub fn confirm_window(&self) -> Duration {
        Duration::from_millis(self.confirm_ms.load(std::sync::atomic::Ordering::Relaxed))
    }

    #[cfg(test)]
    pub fn set_confirm_window(&self, d: Duration) {
        self.confirm_ms.store(d.as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn set_app(&self, app: Router) {
        let _ = self.app.set(app);
    }

    pub fn redirect_origin(&self) -> Option<String> {
        self.redirect.read().ok().and_then(|r| r.clone())
    }

    fn set_redirect(&self, v: Option<String>) {
        if let Ok(mut r) = self.redirect.write() {
            *r = v;
        }
    }

    /// 让 HTTPS 监听切到这套设置；`pem = None` 表示关掉
    async fn activate(&self, st: &AppState, inner: &mut Inner, c: &TlsConfig, pem: Option<Pem>) -> Result<(), String> {
        let Some(pem) = pem else {
            if let Some(old) = inner.running.take() {
                old.handle.graceful_shutdown(Some(DRAIN));
            }
            return Ok(());
        };
        let cert = tls_certs::cert_info(&pem.cert)?;
        let addr = SocketAddr::new(st.cfg.listen.ip(), c.port);
        if let Some(r) = inner.running.as_mut()
            && r.addr == addr
        {
            // 同一个端口：直接换证书，已有连接不断
            r.rustls
                .reload_from_pem(pem.cert.into_bytes(), pem.key.into_bytes())
                .await
                .map_err(|e| format!("证书加载失败：{e}"))?;
            r.cfg = c.clone();
            r.cert = cert;
            return Ok(());
        }
        // 换端口：先把新的开起来，成功了再关旧的
        let app = self.app.get().cloned().ok_or("HTTPS 路由还没准备好")?;
        let rustls = RustlsConfig::from_pem(pem.cert.into_bytes(), pem.key.into_bytes())
            .await
            .map_err(|e| format!("证书加载失败：{e}"))?;
        let l = std::net::TcpListener::bind(addr).map_err(|e| format!("无法监听 {addr}：{e}"))?;
        l.set_nonblocking(true).map_err(|e| format!("无法监听 {addr}：{e}"))?;
        let handle = Handle::new();
        let server = axum_server::from_tcp_rustls(l, rustls.clone()).map_err(|e| format!("无法监听 {addr}：{e}"))?.handle(handle.clone());
        let svc = app.into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move {
            if let Err(e) = server.serve(svc).await {
                tracing::warn!("HTTPS 监听 {addr} 退出：{e}");
            }
        });
        tracing::info!("HTTPS 已在 https://{}（{addr}）提供服务", host_of(c));
        if let Some(old) = inner.running.replace(Running { cfg: c.clone(), addr, handle, rustls, cert }) {
            old.handle.graceful_shutdown(Some(DRAIN));
        }
        Ok(())
    }

    /// 应用已保存的设置：开启/切换后进入待确认；关闭 HTTPS 直接生效
    pub async fn apply(&self, st: &AppState, actor: &str, ip: &str) -> Result<Option<Pending>, ApiError> {
        let target = load_saved(&st.cfg).await?.ok_or_else(|| ApiError::BadRequest("还没有保存 HTTPS 设置".into()))?;
        let issues = tc::validate(&target, st.cfg.listen.port(), crate::config::low_ports());
        if has_errors(&issues) {
            let msg = issues.iter().map(|i| i.message.as_str()).collect::<Vec<_>>().join("；");
            return Err(ApiError::BadRequest(msg));
        }
        let _busy = self.busy.try_lock().map_err(|_| ApiError::Conflict("正在应用或续签证书，请稍后再试".into()))?;
        if self.inner.lock().await.pending.is_some() {
            return Err(ApiError::Conflict("上一次 HTTPS 改动还在等确认，请先确认或撤销".into()));
        }
        // 与网络变更互斥：两个回滚计时同时进行时，管理员容易失去访问入口。agent 不在线时不影响 HTTPS 本身。
        if crate::changes::agent_status(st).await.is_ok_and(|s| s.pending.is_some()) {
            return Err(ApiError::Conflict("网络设置有待确认的变更，请先确认或回滚，再应用 HTTPS".into()));
        }
        // 申请证书可能要几分钟，这期间不锁 inner
        let pem = if target.enabled() { Some(prepare(st, &target, true).await) } else { None };
        let mut inner = self.inner.lock().await;

        let Some(pem) = pem else {
            // 先落盘再关闭监听，写入失败时原 HTTPS 和 HTTP 跳转必须仍然可用。
            write_cfg(&applied_path(&st.cfg), &target).await.map_err(ApiError::Internal)?;
            self.activate(st, &mut inner, &target, None).await.map_err(ApiError::Internal)?;
            self.set_redirect(None);
            inner.last_error = None;
            inner.generation += 1;
            audit(&st.db, Some(actor), "tls_disabled", ip, Some("已关闭 HTTPS".into())).await;
            return Ok(None);
        };

        let window = self.confirm_window();
        let pending = Pending {
            cfg: target.clone(),
            previous: load_applied(&st.cfg).await,
            deadline_ms: now_ms() + window.as_millis() as i64,
            actor: actor.to_string(),
        };
        let deadline = tokio::time::Instant::now() + window;
        let res = match pem {
            Ok(pem) => {
                // 先写恢复记录，再换证书或端口。监听失败时仍由原设置提供服务。
                let path = pending_path(&st.cfg);
                let text = serde_json::to_string(&pending).map_err(|e| ApiError::Internal(e.to_string()))?;
                write_private_atomic(&path, &text).await.map_err(|e| ApiError::Internal(format!("写入待确认记录失败：{e}")))?;
                let result = self.activate(st, &mut inner, &target, Some(pem)).await;
                if result.is_err() {
                    tokio::fs::remove_file(path).await.map_err(|e| ApiError::Internal(format!("清理待确认记录失败：{e}")))?;
                }
                result
            }
            Err(e) => Err(e),
        };
        if let Err(e) = res {
            inner.last_error = Some(e.clone());
            audit(&st.db, Some(actor), "tls_failed", ip, Some(e.clone())).await;
            // 新监听没起来时旧的还在；同端口换证书失败也不影响旧证书
            return Err(ApiError::BadRequest(e));
        }
        inner.last_error = None;
        inner.generation += 1;
        // 待确认期间 HTTP 照常可用，确认不了也能从原地址回来
        self.set_redirect(None);
        inner.pending = Some(pending.clone());
        // 在下一次等待前启动超时任务，即使发起请求的连接断开也能恢复。
        let generation = inner.generation;
        let st2 = st.clone();
        tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            let rt = &st2.tls;
            let mut inner = rt.inner.lock().await;
            if inner.generation == generation && inner.pending.is_some() {
                rt.revert_locked(&st2, &mut inner, "到时间没有确认，已恢复原设置", "system").await;
            }
        });
        drop(inner);
        audit(
            &st.db,
            Some(actor),
            "tls_applied_pending",
            ip,
            Some(format!("{}，{}，{} 秒内确认", target.mode.label(), target.origin(), window.as_secs())),
        )
        .await;
        Ok(Some(pending))
    }

    /// 确认：必须是通过新地址（Host 对得上）进来的 HTTPS 请求
    pub async fn confirm(&self, st: &AppState, host: &str, actor: &str, ip: &str) -> Result<String, ApiError> {
        let mut inner = self.inner.lock().await;
        let p = inner.pending.clone().ok_or_else(|| ApiError::Conflict("没有等待确认的 HTTPS 改动".into()))?;
        if !host.eq_ignore_ascii_case(&host_of(&p.cfg)) {
            return Err(ApiError::BadRequest(format!("请用 {} 打开面板后再确认", p.cfg.origin())));
        }
        write_cfg(&applied_path(&st.cfg), &p.cfg).await.map_err(ApiError::Internal)?;
        let _ = tokio::fs::remove_file(pending_path(&st.cfg)).await;
        inner.pending = None;
        inner.generation += 1;
        let origin = p.cfg.origin();
        self.set_redirect(Some(origin.clone()));
        audit(&st.db, Some(actor), "tls_confirmed", ip, Some(format!("{}，{}", p.cfg.mode.label(), origin))).await;
        Ok(origin)
    }

    /// 立即撤销待确认的改动
    pub async fn rollback_now(&self, st: &AppState, actor: &str) -> Result<(), ApiError> {
        let mut inner = self.inner.lock().await;
        if inner.pending.is_none() {
            return Err(ApiError::Conflict("没有等待确认的 HTTPS 改动".into()));
        }
        self.revert_locked(st, &mut inner, "手动撤销，已恢复原设置", actor).await;
        Ok(())
    }

    async fn revert_locked(&self, st: &AppState, inner: &mut Inner, reason: &str, actor: &str) {
        let Some(p) = inner.pending.take() else { return };
        inner.generation += 1;
        let _ = tokio::fs::remove_file(pending_path(&st.cfg)).await;
        let prev = p.previous;
        let res = if prev.enabled() {
            match prepare(st, &prev, false).await {
                Ok(pem) => self.activate(st, inner, &prev, Some(pem)).await,
                Err(e) => Err(e),
            }
        } else {
            self.activate(st, inner, &prev, None).await
        };
        match res {
            Ok(()) => {
                self.set_redirect(prev.enabled().then(|| prev.origin()));
                inner.last_error = None;
            }
            Err(e) => {
                // 原来的 HTTPS 起不来：关掉 HTTPS，HTTP 保持完整可用
                let _ = self.activate(st, inner, &prev, None).await;
                self.set_redirect(None);
                inner.last_error = Some(format!("恢复原来的 HTTPS 失败：{e}"));
            }
        }
        tracing::warn!("HTTPS：{reason}");
        audit(&st.db, Some(actor), "tls_reverted", "-", Some(reason.to_string())).await;
    }

    /// 面板启动：清掉没确认的改动，按已确认的设置开 HTTPS
    pub async fn startup(&self, st: &AppState) {
        let mut inner = self.inner.lock().await;
        if tokio::fs::try_exists(pending_path(&st.cfg)).await.unwrap_or(false) {
            let _ = tokio::fs::remove_file(pending_path(&st.cfg)).await;
            tracing::warn!("HTTPS：上次的改动在面板重启前没有确认，已恢复原设置");
            audit(&st.db, Some("system"), "tls_reverted", "-", Some("面板重启时改动还没确认，已恢复原设置".into())).await;
        }
        let applied = load_applied(&st.cfg).await;
        if !applied.enabled() {
            return;
        }
        let res = match prepare(st, &applied, false).await {
            Ok(pem) => self.activate(st, &mut inner, &applied, Some(pem)).await,
            Err(e) => Err(e),
        };
        match res {
            Ok(()) => self.set_redirect(Some(applied.origin())),
            Err(e) => {
                tracing::warn!("HTTPS 没能启动，HTTP 保持完整可用：{e}");
                inner.last_error = Some(e);
            }
        }
    }

    /// 续签检查：本地证书快到期或局域网 IP 变了就重签；Let's Encrypt 证书剩不到 30 天就续签。
    /// 失败时继续用旧证书，下一轮再试。
    pub async fn renew_once(&self, st: &AppState) {
        let Ok(_busy) = self.busy.try_lock() else { return };
        let c = {
            let inner = self.inner.lock().await;
            if inner.pending.is_some() {
                return;
            }
            let Some(r) = inner.running.as_ref() else { return };
            r.cfg.clone()
        };
        let res = match c.mode {
            TlsMode::Off => return,
            TlsMode::LocalCa => local_leaf(st, &c.domain).await.map(|(p, fresh)| fresh.then_some(p)),
            TlsMode::AcmeCloudflare => match acme_existing(&st.cfg, &c).await {
                Some((_, false)) => Ok(None),
                _ => acme_issue(st, &c).await.map(Some),
            },
        };
        let mut inner = self.inner.lock().await;
        // 续签期间设置变了（被应用或关掉了）：这次的结果不要了
        if inner.pending.is_some() || inner.running.as_ref().is_none_or(|r| r.cfg != c) {
            return;
        }
        match res {
            Ok(None) => {}
            Ok(Some(pem)) => match self.activate(st, &mut inner, &c, Some(pem)).await {
                Ok(()) => {
                    inner.last_error = None;
                    audit(&st.db, Some("system"), "tls_renewed", "-", Some(format!("已续签 {} 的证书（{}）", c.domain, c.mode.label()))).await
                }
                Err(e) => inner.last_error = Some(e),
            },
            Err(e) => {
                tracing::warn!("证书续签失败，继续用旧证书：{e}");
                audit(&st.db, Some("system"), "tls_failed", "-", Some(format!("续签失败，继续用旧证书：{e}"))).await;
                inner.last_error = Some(format!("续签失败，继续用旧证书：{e}"));
            }
        }
    }

    pub async fn status(&self, st: &AppState) -> Status {
        let inner = self.inner.lock().await;
        Status {
            applied: if st.cfg.proxy.is_some() { TlsConfig::default() } else { load_applied(&st.cfg).await.without_secrets() },
            running: inner.running.as_ref().map(|r| RunningInfo {
                mode: r.cfg.mode,
                domain: r.cfg.domain.clone(),
                port: r.cfg.port,
                origin: r.cfg.origin(),
                cert: r.cert.clone(),
            }),
            pending: inner.pending.as_ref().map(|p| PendingInfo {
                mode: p.cfg.mode,
                origin: p.cfg.origin(),
                deadline_ms: p.deadline_ms,
                previous_mode: p.previous.mode,
                previous_origin: p.previous.enabled().then(|| p.previous.origin()),
            }),
            last_error: inner.last_error.clone(),
            redirect: self.redirect_origin(),
        }
    }

    /// Passkey 用的 RP：正在提供 HTTPS 的域名。返回 (域名, origin, Host, 是否已确认)
    pub async fn passkey_rp(&self) -> Option<(String, String, String, bool)> {
        let inner = self.inner.lock().await;
        let r = inner.running.as_ref()?;
        Some((r.cfg.domain.clone(), r.cfg.origin(), host_of(&r.cfg), inner.pending.is_none()))
    }

    /// 给 /ca.crt 用：正在用的本地 CA，否则已保存设置里的本地 CA
    pub async fn ca_domain(&self, st: &AppState) -> Option<String> {
        {
            let inner = self.inner.lock().await;
            if let Some(r) = inner.running.as_ref().filter(|r| r.cfg.mode == TlsMode::LocalCa) {
                return Some(r.cfg.domain.clone());
            }
        }
        load_saved(&st.cfg).await.ok().flatten().filter(|c| c.mode == TlsMode::LocalCa).map(|c| c.domain)
    }

    /// 面板退出时关掉 HTTPS 监听
    pub async fn stop(&self) {
        if let Some(r) = self.inner.lock().await.running.take() {
            r.handle.graceful_shutdown(Some(DRAIN));
        }
    }
}

/// 启动 HTTPS（按已确认的设置）和定时续签
pub fn spawn(st: AppState) {
    tokio::spawn(async move {
        st.tls.startup(&st).await;
        let mut stop = st.shutdown.subscribe();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(st.tls.renew_tick) => st.tls.renew_once(&st).await,
                _ = stop.changed() => break,
            }
        }
    });
}

/// 命令行兜底：关掉 HTTPS（已保存的设置也改成关闭），重启面板后生效
pub async fn reset(cfg: &Config, db: &Db) -> Result<(), String> {
    if let Ok(Some(mut s)) = read_cfg(&saved_path(cfg)).await {
        s.mode = TlsMode::Off;
        write_cfg(&saved_path(cfg), &s).await?;
    }
    write_cfg(&applied_path(cfg), &TlsConfig::default()).await?;
    let _ = tokio::fs::remove_file(pending_path(cfg)).await;
    audit(db, Some("cli"), "tls_reset", "-", Some("命令行关闭了 HTTPS".into())).await;
    Ok(())
}
