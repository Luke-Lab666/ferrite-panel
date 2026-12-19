//! 用 Cloudflare 做 DNS 验证，向 Let's Encrypt 申请证书（ACME DNS-01）。
//!
//! 流程：在 Cloudflare 加一条 `_acme-challenge` TXT 记录 → 让 Let's Encrypt 来查 → 拿到证书 → 删掉 TXT 记录。
//! 不需要对公网开任何端口。默认申请通配符证书 `*.上一级域名`，证书透明日志里看不到面板的具体主机名。
//!
//! 测试用环境变量（只在实验环境出现）：
//! `FERRITE_ACME_DIRECTORY`（ACME 目录地址，例如 Pebble）、`FERRITE_ACME_CA_FILE`（ACME 服务器的根证书）、
//! `FERRITE_ACME_DNS_WAIT_SECS`（加完 TXT 后等多久再让对方验证，默认 20 秒）。
//! Cloudflare 接口地址和额外根证书沿用 DDNS 的 `FERRITE_DDNS_ENDPOINTS` / `FERRITE_DDNS_CA_FILE`。

use std::{path::PathBuf, time::Duration};

use ferrite_core::{
    ddns::provider::{self as pv, ErrKind, HttpReq},
    tls::TlsConfig,
};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use serde::{Deserialize, Serialize};

use crate::{api_wan::write_private_atomic, ddns_run, state::AppState, tls_certs::Pem};

pub struct AcmeEnv {
    pub directory: String,
    pub ca_file: Option<PathBuf>,
    pub dns_wait: Duration,
}

impl AcmeEnv {
    pub fn from_env() -> Self {
        Self {
            directory: std::env::var("FERRITE_ACME_DIRECTORY").unwrap_or_else(|_| LetsEncrypt::Production.url().to_string()),
            ca_file: std::env::var("FERRITE_ACME_CA_FILE").ok().map(PathBuf::from),
            dns_wait: Duration::from_secs(std::env::var("FERRITE_ACME_DNS_WAIT_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(20)),
        }
    }
}

/// 存在 `tls/acme-account.json`（0600）：账号私钥，换了 ACME 服务器就重新注册
#[derive(Serialize, Deserialize)]
struct SavedAccount {
    directory: String,
    credentials: AccountCredentials,
}

fn account_path(st: &AppState) -> PathBuf {
    crate::tls_run::tls_dir(&st.cfg).join("acme-account.json")
}

fn acme_err(e: instant_acme::Error) -> String {
    format!("Let's Encrypt：{e}")
}

async fn account(st: &AppState, env: &AcmeEnv, email: &str) -> Result<Account, String> {
    let builder = || match &env.ca_file {
        Some(p) => Account::builder_with_root(p),
        None => Account::builder(),
    };
    let path = account_path(st);
    if let Ok(text) = tokio::fs::read_to_string(&path).await
        && let Ok(saved) = serde_json::from_str::<SavedAccount>(&text)
        && saved.directory == env.directory
    {
        return builder().map_err(acme_err)?.from_credentials(saved.credentials).await.map_err(acme_err);
    }
    let contact = (!email.is_empty()).then(|| format!("mailto:{email}"));
    let contacts: Vec<&str> = contact.iter().map(String::as_str).collect();
    let (acc, credentials) = builder()
        .map_err(acme_err)?
        .create(&NewAccount { contact: &contacts, terms_of_service_agreed: true, only_return_existing: false }, env.directory.clone(), None)
        .await
        .map_err(acme_err)?;
    let text = serde_json::to_string(&SavedAccount { directory: env.directory.clone(), credentials }).map_err(|e| e.to_string())?;
    write_private_atomic(&path, &text).await.map_err(|e| format!("保存 ACME 账号失败：{e}"))?;
    Ok(acc)
}

// ───────────── Cloudflare ─────────────

struct Cf<'a> {
    st: &'a AppState,
    token: &'a str,
}

impl Cf<'_> {
    async fn send(&self, req: &HttpReq) -> Result<ddns_run::Resp, String> {
        ddns_run::send(&self.st.ddns.http.api, self.st.ddns.http.restrict, req).await.map_err(|e| format!("Cloudflare：{}", e.message))
    }

    /// 从记录名往上找 Cloudflare 里的域名（zone）
    async fn zone_for(&self, name: &str) -> Result<String, String> {
        let ep = &self.st.cfg.ddns.endpoints;
        let mut cand = name.split_once('.').map(|(_, r)| r).unwrap_or(name);
        loop {
            let r = self.send(&pv::cf_zone_req(ep, self.token, cand)).await?;
            match pv::cf_parse_zone(r.status, &r.body, cand) {
                Ok(id) => return Ok(id),
                Err(e) if e.kind == ErrKind::NotFound => {}
                Err(e) => return Err(e.message),
            }
            match cand.split_once('.') {
                Some((_, rest)) if rest.contains('.') => cand = rest,
                _ => return Err(format!("Cloudflare 账号里找不到 {name} 所在的域名，或令牌没有它的权限")),
            }
        }
    }

    async fn add_txt(&self, zone: &str, name: &str, value: &str) -> Result<String, String> {
        let r = self.send(&pv::cf_txt_create_req(&self.st.cfg.ddns.endpoints, self.token, zone, name, value)).await?;
        pv::cf_parse_created(r.status, &r.body).map_err(|e| e.message)
    }

    async fn delete(&self, zone: &str, id: &str) -> Result<(), String> {
        let r = self.send(&pv::cf_delete_req(&self.st.cfg.ddns.endpoints, self.token, zone, id)).await?;
        pv::cf_parse_deleted(r.status, &r.body).map_err(|e| e.message)
    }
}

// ───────────── 申请 ─────────────

/// 申请一张证书。不论成功失败，加过的 TXT 记录都会删掉。
pub async fn issue(st: &AppState, c: &TlsConfig, env: &AcmeEnv) -> Result<Pem, String> {
    if c.acme.token.is_empty() {
        return Err("还没有填写 Cloudflare 令牌".into());
    }
    let cf = Cf { st, token: &c.acme.token };
    let name = c.challenge_name();
    let zone = cf.zone_for(&name).await?;
    let mut added = Vec::new();
    let res = issue_inner(st, c, env, &cf, &zone, &name, &mut added).await;
    for id in &added {
        if let Err(e) = cf.delete(&zone, id).await {
            tracing::warn!("删除临时 TXT 记录 {name} 失败（可以去 Cloudflare 后台手动删）：{e}");
        }
    }
    res
}

async fn issue_inner(
    st: &AppState,
    c: &TlsConfig,
    env: &AcmeEnv,
    cf: &Cf<'_>,
    zone: &str,
    name: &str,
    added: &mut Vec<String>,
) -> Result<Pem, String> {
    let acc = account(st, env, &c.acme.email).await?;
    let names = c.cert_names();
    let ids: Vec<Identifier> = names.iter().map(|n| Identifier::Dns(n.clone())).collect();
    let mut order = acc.new_order(&NewOrder::new(&ids)).await.map_err(acme_err)?;

    let mut authzs = order.authorizations();
    while let Some(a) = authzs.next().await {
        let mut a = a.map_err(acme_err)?;
        match a.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            s => return Err(format!("Let's Encrypt：验证状态异常（{s:?}）")),
        }
        let mut ch = a.challenge(ChallengeType::Dns01).ok_or("Let's Encrypt 没有提供 DNS 验证方式")?;
        let value = ch.key_authorization().dns_value();
        added.push(cf.add_txt(zone, name, &value).await?);
        // 等 Cloudflare 把记录同步到各个权威服务器
        tokio::time::sleep(env.dns_wait).await;
        ch.set_ready().await.map_err(acme_err)?;
    }

    let retry = RetryPolicy::new().timeout(Duration::from_secs(180));
    let status = order.poll_ready(&retry).await.map_err(acme_err)?;
    if status != OrderStatus::Ready {
        return Err(format!("Let's Encrypt 没有通过验证（{status:?}）：请检查令牌是否有这个域名的 DNS 编辑权限"));
    }
    let key = rcgen::KeyPair::generate().map_err(|e| e.to_string())?;
    let csr = rcgen::CertificateParams::new(names)
        .and_then(|p| p.serialize_request(&key))
        .map_err(|e| format!("生成证书请求失败：{e}"))?;
    order.finalize_csr(csr.der()).await.map_err(acme_err)?;
    let chain = order.poll_certificate(&retry).await.map_err(acme_err)?;
    Ok(Pem { cert: chain, key: key.serialize_pem() })
}
