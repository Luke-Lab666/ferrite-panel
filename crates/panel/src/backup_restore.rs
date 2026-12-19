//! 一次恢复一个模块。复用原有保存校验，禁止从备份直接调用应用、服务控制和路由发布。
use crate::{
    api_bark, api_ddns, api_dns, api_firewall, api_ipv6, api_journald, api_lan, api_tailscale, api_wan,
    auth::{self, AuthedUser, SessionUser},
    backup::{self, Entry, Module, Snapshot},
    changes,
    error::ApiError,
    state::AppState,
};
use axum::{
    Json,
    extract::{ConnectInfo, State},
};
use serde::Serialize;
use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, ApiError>;

pub struct Ticket {
    id: i64,
    module: Module,
    session: String,
    token: String,
    at: Instant,
    baseline: String,
    source: String,
}
#[derive(Serialize)]
pub struct Preview {
    pub token: Option<String>,
    module: Module,
    current: Option<String>,
    target: String,
    fields: Vec<String>,
    changed: bool,
    notice: &'static str,
}

fn stale() -> ApiError {
    ApiError::Conflict("备份、配置或会话已变化，请重新预览".into())
}
fn invalid() -> ApiError {
    ApiError::BadRequest("该模块配置未通过校验，请核对版本、网口和关联设置".into())
}
fn hash(v: &impl Serialize) -> Result<String> {
    let s = zeroize::Zeroizing::new(serde_json::to_string(v).map_err(|_| invalid())?);
    Ok(auth::sha256_hex(&s))
}
// 只展示领域模型的字段名。数组及嵌套字段不展开，避免暴露密钥、URL 或设备名称。
fn fields(original: Option<&Entry>, target: &Entry) -> Result<Vec<String>> {
    let old = serde_json::to_value(original).map_err(|_| invalid())?;
    let new = serde_json::to_value(target).map_err(|_| invalid())?;
    let keys = [&old, &new]
        .into_iter()
        .filter_map(|v| v["settings"].as_object())
        .flat_map(|object| object.keys())
        .collect::<std::collections::BTreeSet<_>>();
    Ok(keys.into_iter().filter(|key| old["settings"][*key] != new["settings"][*key]).cloned().collect())
}
fn summary(e: &Entry) -> String {
    use ferrite_core::wan::WanConfig;
    let state = |yes| if yes { "开启" } else { "关闭" };
    match e {
        Entry::Wan(c) => match c {
            WanConfig::Dhcp { .. } => "DHCP".into(),
            WanConfig::Static { .. } => "静态地址".into(),
            WanConfig::Pppoe { .. } => "PPPoE（含拨号凭据）".into(),
        },
        Entry::Lan(c) => format!(
            "{} 个网口，DHCP {}，{} 条固定分配",
            c.members.len(),
            state(c.dhcp.enabled),
            c.dhcp.static_leases.len()
        ),
        Entry::Dns(c) => format!("解析{}，{} 条自定义记录", state(c.enabled), c.records.len()),
        Entry::Firewall(c) => format!("{} 条转发，{} 条开放端口", c.forwards.len(), c.open_ports.len()),
        Entry::Ipv6(c) => format!("IPv6 {}，{} 台设备", state(c.enabled), c.devices.len()),
        Entry::Journald(c) => c.max_use_mb.map(|v| format!("{v} MB")).unwrap_or_else(|| "系统默认".into()),
        Entry::Tailscale(c) => {
            format!("{} 条子网，接受路由{}，接受 DNS {}", c.routes.len(), state(c.accept_routes), state(c.accept_dns))
        }
        Entry::Tls(c) => c.mode.label().into(),
        Entry::Ddns(c) => {
            format!("{} 条记录，{} 条启用", c.entries.len(), c.entries.iter().filter(|e| e.enabled).count())
        }
        Entry::Bark(c) => format!("{} 台设备，{} 台加密，自动通知{}", c.devices.len(),
            c.devices.iter().filter(|d| d.encryption.is_some()).count(), state(c.enabled)),
    }
}

fn target(mut snapshot: Snapshot, module: Module) -> Result<Entry> {
    let mut e = snapshot.entries.drain(..).find(|e| e.module() == module).ok_or_else(stale)?;
    match &mut e {
        Entry::Ddns(c) => {
            for record in &mut c.entries {
                record.enabled = false
            }
        }
        Entry::Bark(c) => {
            c.enabled = false;
            c.validate(&Default::default()).map_err(|_| invalid())?;
        }
        Entry::Tailscale(p) => p.validate().map_err(|_| invalid())?,
        Entry::Wan(c) if ferrite_core::wan::has_errors(&ferrite_core::wan::validate(c, &[])) => return Err(invalid()),
        _ => {}
    }
    Ok(e)
}

async fn compatible(st: &AppState, e: &Entry) -> Result<()> {
    match e {
        Entry::Tls(_) if st.cfg.proxy.is_some() => {
            return Err(ApiError::Conflict("当前 HTTPS 由可信代理管理，不能覆盖原生证书设置".into()));
        }
        Entry::Tls(c)
            if ferrite_core::wan::has_errors(&ferrite_core::tls::validate(
                c,
                st.cfg.listen.port(),
                crate::config::low_ports(),
            )) =>
        {
            return Err(invalid());
        }
        Entry::Ipv6(c) if api_ipv6::applied_ula(st).await?.is_some_and(|ula| ula != c.ula_prefix) => {
            return Err(ApiError::Conflict("备份的 ULA 与已生效网段不同，未恢复".into()));
        }
        _ => {}
    }
    Ok(())
}

pub async fn preview(st: &AppState, user: &SessionUser, id: i64, module: Module) -> Result<Preview> {
    let source = target(backup::get(st, id).await?, module)?;
    compatible(st, &source).await?;
    let current = backup::capture(st).await?;
    let original = current.entries.iter().find(|e| e.module() == module);
    let signature = hash(&source)?;
    let changed = original.map(hash).transpose()?.as_ref() != Some(&signature);
    let token = changed.then(auth::new_token);
    let mut slots = st.backups.tickets.lock().await;
    slots.retain(|v| v.at.elapsed() < Duration::from_secs(300) && v.session != user.token_hash);
    if let Some(key) = &token {
        if slots.len() >= 32 {
            slots.remove(0);
        }
        slots.push(Ticket {
            id,
            module,
            session: user.token_hash.clone(),
            token: key.clone(),
            at: Instant::now(),
            baseline: hash(&current.entries)?,
            source: signature,
        });
    }
    let notice = match module {
        Module::Ddns => "恢复会替换 DDNS 设置并暂停全部记录。核对服务商和目标后再逐条启用。",
        Module::Bark => "恢复会替换接收设备并关闭自动通知，可能取消待发送通知。核对后再启用。",
        Module::Tls => "只恢复 HTTPS 草稿，不含证书和私钥，不切换监听地址。",
        Module::Tailscale => "仅保存偏好草稿，不改变登录身份、服务或实际发布的路由。",
        _ => "仅恢复已保存的设置。请在对应模块检查差异，再决定是否应用。",
    };
    Ok(Preview {
        token,
        module,
        current: original.map(summary),
        target: summary(&source),
        fields: fields(original, &source)?,
        changed,
        notice,
    })
}

async fn save(st: &AppState, user: &SessionUser, addr: SocketAddr, entry: Entry) -> Result<()> {
    let state = State(st.clone());
    let peer = ConnectInfo(addr);
    let who = AuthedUser(user.clone());
    match entry {
        Entry::Wan(c) => {
            let _ = api_wan::save(state, peer, who, Json(c)).await?;
        }
        Entry::Lan(c) => {
            let _ = api_lan::save(state, peer, who, Json(c)).await?;
        }
        Entry::Dns(c) => {
            let _ = api_dns::save(state, peer, who, Json(c)).await?;
        }
        Entry::Firewall(c) => {
            let _ = api_firewall::save(state, peer, who, Json(c)).await?;
        }
        Entry::Ipv6(c) => {
            let _ = api_ipv6::save(state, peer, who, Json(c)).await?;
        }
        Entry::Journald(c) => {
            let _ = api_journald::save(state, peer, who, Json(c)).await?;
        }
        Entry::Tailscale(prefs) => {
            let revision = api_tailscale::saved(st).await?.map(|draft| draft.revision);
            let _ = api_tailscale::save(state, peer, who, Json(api_tailscale::Save { revision, prefs })).await?;
        }
        Entry::Ddns(c) => {
            api_ddns::save_config(st, &user.username, &addr.ip().to_string(), c, false).await?;
        }
        Entry::Bark(c) => {
            api_bark::restore(st, &user.username, addr, c).await?;
        }
        // 不触发证书生成，也不继承当前站点的令牌。
        Entry::Tls(c) => crate::tls_run::save(&st.cfg, &c).await?,
    }
    Ok(())
}

pub async fn restore(st: &AppState, user: &SessionUser, addr: SocketAddr, token: &str) -> Result<Option<i64>> {
    let ticket = {
        let mut slots = st.backups.tickets.lock().await;
        let idx = slots.iter().position(|p| p.token == token && p.session == user.token_hash).ok_or_else(stale)?;
        slots.remove(idx)
    };
    if ticket.at.elapsed() >= Duration::from_secs(300) {
        return Err(stale());
    }
    let _guard = st.apply_lock.try_lock().map_err(|_| ApiError::Conflict("已有应用操作正在执行".into()))?;
    changes::ensure_can_apply(&changes::agent_status(st).await?)?;
    if st.tls.status(st).await.pending.is_some()
        || tokio::fs::try_exists(st.cfg.data_dir.join("config/tls.pending.json")).await.unwrap_or(true)
    {
        return Err(ApiError::Conflict("HTTPS 设置待确认，请先确认或撤销".into()));
    }
    let entry = target(backup::get(st, ticket.id).await?, ticket.module)?;
    compatible(st, &entry).await?;
    let before = backup::capture(st).await?;
    if hash(&before.entries)? != ticket.baseline || hash(&entry)? != ticket.source {
        return Err(stale());
    }
    if !auth::session_exists(&st.db, &user.token_hash).await? {
        return Err(ApiError::Unauthorized);
    }
    let path = ticket.module.path(st);
    let old = match tokio::fs::read_to_string(&path).await {
        Ok(text) => Some(zeroize::Zeroizing::new(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(invalid()),
    };
    // 恢复点先写入不轮转；恢复失败就删掉它，反复失败也不会挤掉真实的恢复点
    let previous = if before.entries.is_empty() {
        None
    } else {
        Some(backup::store_unrotated(st, &before, backup::PREVIOUS).await?)
    };
    if let Err(error) = save(st, user, addr, entry).await {
        if let Some(id) = previous {
            let _ = backup::remove(st, id).await;
        }
        // 模块的文件写入和数据库版本号更新分两步。后者失败时恢复旧文件，拒绝留下半次写入。
        if matches!(error, ApiError::Internal(_)) {
            let rollback = match old {
                Some(text) => api_wan::write_private_atomic(&path, &text).await,
                None => match tokio::fs::remove_file(&path).await {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    r => r,
                },
            };
            if rollback.is_err() {
                return Err(ApiError::Conflict("写入失败且未能恢复原文件，请核对恢复点与设备存储".into()));
            }
            if ticket.module == Module::Bark {
                let mut config = st.bark.config.write().await;
                *config = before
                    .entries
                    .into_iter()
                    .find_map(|e| if let Entry::Bark(b) = e { Some(b) } else { None })
                    .unwrap_or_default();
                st.bark.changed();
            }
        }
        return Err(invalid());
    }
    if previous.is_some() {
        let _ = backup::rotate(st, backup::PREVIOUS).await;
    }
    auth::audit(
        &st.db,
        Some(&user.username),
        "backup_restored",
        &addr.ip().to_string(),
        Some(format!("{}，备份 #{}，已保存", ticket.module.name(), ticket.id)),
    )
    .await;
    Ok(previous)
}
