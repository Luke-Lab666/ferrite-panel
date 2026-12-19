//! 配置备份。只从固定的 TOML 列表读取并反序列化为领域模型，不打包目录、会话或证书。
//! 本机记录用数据目录内的独立随机密钥加密，下载文件重新用用户口令派生的密钥加密。
use std::{
    collections::BTreeSet,
    os::unix::fs::{MetadataExt, PermissionsExt},
};

use argon2::{Algorithm, Argon2, Params, Version};
use aws_lc_rs::aead::{AES_256_GCM, Aad, Nonce, RandomizedNonceKey};
use base64::{Engine, engine::general_purpose::STANDARD};
use ferrite_core::{
    bark, ddns::DdnsConfig, dns::DnsConfig, firewall::FirewallConfig, ipv6::Ipv6Config, journald::JournaldConfig,
    lan::LanConfig, tailscale::Draft, tls::TlsConfig, wan::WanConfig,
};
use ferrite_proto::tailscale::Prefs;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use tokio::fs;
use zeroize::Zeroizing;

use crate::{api_wan::write_private_atomic, auth, db::now_secs, error::ApiError, state::AppState};

type Result<T> = std::result::Result<T, ApiError>;
const LOCAL: &[u8] = b"Ferrite local config v1";
const PORTABLE: &[u8] = b"Ferrite portable config v1";
const MAX: usize = 1024 * 1024;
pub const AUTO: &str = "automatic";
pub const PREVIOUS: &str = "previous";

fn internal() -> ApiError {
    ApiError::Internal("备份存储不可用，请检查文件权限及磁盘空间".into())
}
fn invalid() -> ApiError {
    ApiError::BadRequest("备份口令不正确、文件损坏或格式不受支持".into())
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Module {
    Wan,
    Lan,
    Dns,
    Firewall,
    Ipv6,
    Journald,
    Tailscale,
    Tls,
    Ddns,
    Bark,
}

impl Module {
    pub const ALL: [Self; 10] = [
        Self::Wan,
        Self::Lan,
        Self::Dns,
        Self::Firewall,
        Self::Ipv6,
        Self::Journald,
        Self::Tailscale,
        Self::Tls,
        Self::Ddns,
        Self::Bark,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Wan => "wan",
            Self::Lan => "lan",
            Self::Dns => "dns",
            Self::Firewall => "firewall",
            Self::Ipv6 => "ipv6",
            Self::Journald => "journald",
            Self::Tailscale => "tailscale",
            Self::Tls => "tls",
            Self::Ddns => "ddns",
            Self::Bark => "bark",
        }
    }
    pub fn path(self, st: &AppState) -> std::path::PathBuf {
        st.cfg.data_dir.join("config").join(format!("{}.toml", self.name()))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "module", content = "settings", rename_all = "lowercase", deny_unknown_fields)]
pub enum Entry {
    Wan(WanConfig),
    Lan(LanConfig),
    Dns(DnsConfig),
    Firewall(FirewallConfig),
    Ipv6(Ipv6Config),
    Journald(JournaldConfig),
    Tailscale(Prefs),
    Tls(TlsConfig),
    Ddns(DdnsConfig),
    Bark(bark::Config),
}

impl Entry {
    pub fn module(&self) -> Module {
        match self {
            Self::Wan(_) => Module::Wan,
            Self::Lan(_) => Module::Lan,
            Self::Dns(_) => Module::Dns,
            Self::Firewall(_) => Module::Firewall,
            Self::Ipv6(_) => Module::Ipv6,
            Self::Journald(_) => Module::Journald,
            Self::Tailscale(_) => Module::Tailscale,
            Self::Tls(_) => Module::Tls,
            Self::Ddns(_) => Module::Ddns,
            Self::Bark(_) => Module::Bark,
        }
    }

    fn parse(m: Module, text: &str) -> Option<Self> {
        Some(match m {
            Module::Wan => Self::Wan(WanConfig::from_toml(text).ok()?),
            Module::Lan => Self::Lan(LanConfig::from_toml(text).ok()?),
            Module::Dns => Self::Dns(DnsConfig::from_toml(text).ok()?),
            Module::Firewall => Self::Firewall(FirewallConfig::from_toml(text).ok()?),
            Module::Ipv6 => Self::Ipv6(Ipv6Config::from_toml(text).ok()?),
            Module::Journald => Self::Journald(JournaldConfig::from_toml(text).ok()?),
            Module::Tailscale => Self::Tailscale(Draft::decode(text).ok()?.prefs),
            Module::Tls => Self::Tls(TlsConfig::from_toml(text).ok()?),
            Module::Ddns => Self::Ddns(DdnsConfig::from_toml(text).ok()?),
            Module::Bark => Self::Bark(bark::Config::load(text)?),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    format: u8,
    pub version: String,
    pub created_at: i64,
    pub entries: Vec<Entry>,
}

pub async fn capture(st: &AppState) -> Result<Snapshot> {
    let dir = st.cfg.data_dir.join("config");
    if fs::try_exists(&dir).await.map_err(|_| internal())?
        && !fs::symlink_metadata(&dir).await.map_err(|_| internal())?.is_dir()
    {
        return Err(internal());
    }
    let mut entries = Vec::new();
    let mut total = 0;
    for m in Module::ALL {
        let path = m.path(st);
        let meta = match fs::symlink_metadata(&path).await {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(internal()),
        };
        total += meta.len();
        if !meta.is_file() || meta.nlink() != 1 || total > MAX as u64 {
            return Err(ApiError::Conflict("配置含非普通文件或总量超过 1 MiB".into()));
        }
        let text = Zeroizing::new(fs::read_to_string(path).await.map_err(|_| internal())?);
        entries.push(
            Entry::parse(m, &text).ok_or_else(|| ApiError::Conflict(format!("{} 配置格式异常，请先核实", m.name())))?,
        );
    }
    Ok(Snapshot { format: 1, version: ferrite_core::VERSION.into(), created_at: now_secs(), entries })
}

fn encode(s: &Snapshot) -> Result<Zeroizing<Vec<u8>>> {
    let bytes = Zeroizing::new(serde_json::to_vec(s).map_err(|_| internal())?);
    if bytes.len() > MAX {
        return Err(ApiError::BadRequest("配置备份超过 1 MiB".into()));
    }
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> Result<Snapshot> {
    if bytes.len() > MAX {
        return Err(invalid());
    }
    let s: Snapshot = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let mut seen = BTreeSet::new();
    if s.format != 1
        || s.entries.is_empty()
        || s.entries.len() > Module::ALL.len()
        || !s.entries.iter().all(|e| seen.insert(e.module()))
        || !(0..=253402300799).contains(&s.created_at)
        || s.version.is_empty()
        || s.version.len() > 64
        || !s.version.bytes().all(|b| b.is_ascii_alphanumeric() || b".+~-".contains(&b))
    {
        return Err(invalid());
    }
    Ok(s)
}

fn seal(s: &Snapshot, key: &RandomizedNonceKey, aad: &[u8]) -> Result<Vec<u8>> {
    let mut plain = encode(s)?;
    let nonce = key.seal_in_place_append_tag(Aad::from(aad), &mut *plain).map_err(|_| internal())?;
    Ok([nonce.as_ref(), plain.as_slice()].concat())
}

fn open(mut blob: Vec<u8>, key: &RandomizedNonceKey, aad: &[u8]) -> Result<Snapshot> {
    if !(28..=MAX + 28).contains(&blob.len()) {
        return Err(invalid());
    }
    let nonce = Nonce::try_assume_unique_for_key(&blob[..12]).map_err(|_| invalid())?;
    let mut data = Zeroizing::new(blob.split_off(12));
    let plain = key.open_in_place(nonce, Aad::from(aad), &mut data).map_err(|_| invalid())?;
    decode(plain)
}

fn derived(password: &str, salt: &[u8]) -> Result<RandomizedNonceKey> {
    if !(12..=128).contains(&password.chars().count()) || password.trim().is_empty() {
        return Err(ApiError::BadRequest("备份口令需为 12～128 个字符".into()));
    }
    // 固定参数，不接受文件指定的工作量。计算在阻塞线程执行，同一面板单次只处理一份。
    let params = Params::new(19456, 2, 1, Some(32)).map_err(|_| internal())?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut key[..])
        .map_err(|_| internal())?;
    RandomizedNonceKey::new(&AES_256_GCM, &key[..]).map_err(|_| internal())
}

pub fn export(s: &Snapshot, password: &str) -> Result<String> {
    let salt = auth::random_bytes::<16>();
    let blob = seal(s, &derived(password, &salt)?, PORTABLE)?;
    Ok(format!("FERRITE1.{}", STANDARD.encode([salt.as_slice(), &blob].concat())))
}

pub fn import(file: &str, password: &str) -> Result<Snapshot> {
    if file.len() > 1_400_000 {
        return Err(invalid());
    }
    let bytes = STANDARD.decode(file.trim().strip_prefix("FERRITE1.").ok_or_else(invalid)?).map_err(|_| invalid())?;
    if !(44..=MAX + 44).contains(&bytes.len()) {
        return Err(invalid());
    }
    let (salt, blob) = bytes.split_at(16);
    open(blob.to_vec(), &derived(password, salt)?, PORTABLE)
}

// key 文件随面板数据一起备份。丢失时不能自动重建并覆盖既有快照。
async fn local_key(st: &AppState) -> Result<RandomizedNonceKey> {
    let path = st.cfg.data_dir.join("backup.key");
    match fs::symlink_metadata(&path).await {
        Ok(meta)
            if meta.is_file() && meta.nlink() == 1 && meta.len() == 44 && meta.permissions().mode() & 0o077 == 0 => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let any: bool =
                st.db.call(|db| db.query_row("SELECT EXISTS(SELECT 1 FROM config_backups)", [], |r| r.get(0))).await?;
            if any {
                return Err(ApiError::Conflict("本机备份密钥缺失，请找回原密钥".into()));
            }
            let text = Zeroizing::new(STANDARD.encode(auth::random_bytes::<32>()));
            write_private_atomic(&path, &text).await.map_err(|_| internal())?;
        }
        _ => return Err(internal()),
    }
    let text = Zeroizing::new(fs::read_to_string(path).await.map_err(|_| internal())?);
    let key = Zeroizing::new(STANDARD.decode(text.as_bytes()).map_err(|_| internal())?);
    RandomizedNonceKey::new(&AES_256_GCM, &key).map_err(|_| internal())
}

#[derive(Serialize)]
pub struct Item {
    pub id: i64,
    pub kind: String,
    pub created_at: i64,
    version: String,
    modules: Vec<Module>,
    bytes: i64,
}

pub async fn list(st: &AppState) -> Result<Vec<Item>> {
    st.db
        .call(|db| {
            let mut q = db.prepare(
                "SELECT id,kind,created_at,version,modules,length(payload) FROM config_backups ORDER BY id DESC",
            )?;
            q.query_map([], |row| {
                let modules: String = row.get(4)?;
                Ok(Item {
                    id: row.get(0)?,
                    kind: row.get(1)?,
                    created_at: row.get(2)?,
                    version: row.get(3)?,
                    modules: serde_json::from_str(&modules).map_err(|_| rusqlite::Error::InvalidQuery)?,
                    bytes: row.get(5)?,
                })
            })?
            .collect()
        })
        .await
}

pub async fn get(st: &AppState, id: i64) -> Result<Snapshot> {
    let data: Option<Vec<u8>> = st
        .db
        .call(move |db| {
            db.query_row("SELECT payload FROM config_backups WHERE id=?1", [id], |row| row.get(0)).optional()
        })
        .await?;
    let data = data.ok_or_else(|| ApiError::Conflict("找不到此备份，请刷新列表".into()))?;
    open(data, &local_key(st).await?, LOCAL)
}

pub async fn store(st: &AppState, s: &Snapshot, kind: &'static str) -> Result<i64> {
    store_with(st, s, kind, true).await
}

fn cap(kind: &str) -> i64 {
    match kind {
        AUTO => 7,
        PREVIOUS => 5,
        _ => 10,
    }
}

/// 先写入、暂不轮转：操作失败时删掉这条，不会挤掉已有的同类恢复点。成功后再调用 `rotate`。
pub async fn store_unrotated(st: &AppState, s: &Snapshot, kind: &'static str) -> Result<i64> {
    store_with(st, s, kind, false).await
}

/// 同类备份只保留最新的若干条
pub async fn rotate(st: &AppState, kind: &'static str) -> Result<()> {
    let cap = cap(kind);
    st.db
        .call(move |db| {
            db.execute(
                "DELETE FROM config_backups WHERE kind=?1 AND id NOT IN
             (SELECT id FROM config_backups WHERE kind=?1 ORDER BY id DESC LIMIT ?2)",
                params![kind, cap],
            )
        })
        .await?;
    Ok(())
}

async fn store_with(st: &AppState, s: &Snapshot, kind: &'static str, rotate: bool) -> Result<i64> {
    if s.entries.is_empty() {
        return Err(ApiError::BadRequest("暂时没有已保存的模块设置".into()));
    }
    let key = local_key(st).await?;
    let payload = seal(s, &key, LOCAL)?;
    // 写入前读回验证，防止生成当前版本无法打开的备份。
    let checked = open(payload.clone(), &key, LOCAL)?;
    let modules = serde_json::to_string(&checked.entries.iter().map(Entry::module).collect::<Vec<_>>())
        .map_err(|_| internal())?;
    let cap = cap(kind);
    st.db
        .call(move |db| {
            let tx = db.transaction()?;
            tx.execute(
                "INSERT INTO config_backups(kind,created_at,version,modules,payload) VALUES (?1,?2,?3,?4,?5)",
                params![kind, checked.created_at, checked.version, modules, payload],
            )?;
            let id = tx.last_insert_rowid();
            if rotate {
                tx.execute(
                    "DELETE FROM config_backups WHERE kind=?1 AND id NOT IN
             (SELECT id FROM config_backups WHERE kind=?1 ORDER BY id DESC LIMIT ?2)",
                    params![kind, cap],
                )?;
            }
            tx.commit()?;
            Ok(id)
        })
        .await
}

pub async fn remove(st: &AppState, id: i64) -> Result<()> {
    let n = st.db.call(move |db| db.execute("DELETE FROM config_backups WHERE id=?1", [id])).await?;
    if n == 0 {
        return Err(ApiError::Conflict("备份已删除".into()));
    }
    Ok(())
}
