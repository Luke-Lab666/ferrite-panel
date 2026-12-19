//! SQLite 存储：用户、会话、恢复码、审计日志（写入、查询、清理见 [`crate::audit_log`]）。
//! rusqlite 是同步库，这里用 spawn_blocking 包一层，避免阻塞 Tokio 线程。

use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use rusqlite::Connection;

use crate::error::ApiError;

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    must_change_password INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
);
-- 只读账号的来源范围和状态。内置管理员不使用这张表。
CREATE TABLE IF NOT EXISTS viewer_access (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
    sources TEXT NOT NULL,
    revision TEXT NOT NULL UNIQUE
);
-- 会话令牌只存 SHA-256 哈希，数据库泄露也不能直接冒用登录
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    ip TEXT,
    last_seen INTEGER
);
-- 展示信息与登录凭据分开。撤销、过期清理和改密时由外键级联删除。
CREATE TABLE IF NOT EXISTS session_details (
    token_hash TEXT PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE,
    public_id TEXT NOT NULL UNIQUE DEFAULT (lower(hex(randomblob(16)))),
    method TEXT NOT NULL DEFAULT 'unknown',
    browser TEXT NOT NULL DEFAULT '未知',
    system TEXT NOT NULL DEFAULT '未知',
    passkey_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_time ON sessions(user_id, expires_at);
-- 一次性恢复码，同样只存哈希
CREATE TABLE IF NOT EXISTS recovery_codes (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_recovery_hash ON recovery_codes(code_hash);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    actor TEXT,
    action TEXT NOT NULL,
    ip TEXT,
    detail TEXT
);
-- 各配置模块的“已生效状态”快照（比如 WAN 当前实际应用的渲染结果），
-- 用来算 diff、判断待确认变更最终是该晋升为“已生效”还是原样作废。
-- 意图配置（用户填的表单）本身存在 TOML 文件里，不在这张表里。
-- 通知队列和历史共用一行，完成后清除发送用的地址详情。密钥只在私有 TOML 中。
CREATE TABLE IF NOT EXISTS bark_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at_ms INTEGER NOT NULL, device TEXT NOT NULL, target TEXT NOT NULL,
    topic TEXT NOT NULL, title TEXT NOT NULL, summary TEXT NOT NULL, addresses TEXT,
    due INTEGER, attempts INTEGER NOT NULL DEFAULT 0, result TEXT NOT NULL DEFAULT '等待发送'
);
CREATE INDEX IF NOT EXISTS bark_due ON bark_history(due);
CREATE INDEX IF NOT EXISTS bark_recent ON bark_history(target,topic,at_ms);
CREATE TABLE IF NOT EXISTS ddns_state (
    key TEXT PRIMARY KEY,
    last_ok TEXT,
    verified_ms INTEGER NOT NULL DEFAULT 0,
    record TEXT
);
CREATE TABLE IF NOT EXISTS ddns_history (
    id INTEGER PRIMARY KEY,
    at_ms INTEGER NOT NULL,
    entry TEXT NOT NULL,
    family TEXT NOT NULL,
    result TEXT NOT NULL,
    address TEXT,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ddns_history_entry ON ddns_history(entry, id);
-- Passkey：只存公钥、credential ID、签名计数器等公开信息（data 是 webauthn-rs 的 Passkey JSON），私钥永远在用户设备里
CREATE TABLE IF NOT EXISTS passkeys (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    cred_id TEXT NOT NULL UNIQUE,
    rp_id TEXT NOT NULL,
    data TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
);
-- WebAuthn 里代表用户的随机 ID（不用数据库自增 ID，避免泄露账号顺序）
CREATE TABLE IF NOT EXISTS webauthn_users (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    uuid TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS config_backups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    version TEXT NOT NULL,
    modules TEXT NOT NULL,
    payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS device_info (
    mac TEXT PRIMARY KEY,
    info TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS device_daily (
    mac TEXT NOT NULL REFERENCES device_info(mac) ON DELETE CASCADE,
    day INTEGER NOT NULL,
    up INTEGER NOT NULL,
    down INTEGER NOT NULL,
    PRIMARY KEY(mac,day)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS module_state (
    module TEXT PRIMARY KEY,
    data TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
";

impl Db {
    /// 打开（必要时创建）数据库文件，并建表。
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        // 数据目录里有密码哈希、PPPoE 密码（wan.toml 和已生效快照），只允许属主进入
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        let conn = Connection::open(path)?;
        // 数据库里有密码哈希，只允许属主读写
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        conn.pragma_update(None, "journal_mode", "WAL")?;
        Self::init(conn)
    }

    /// 内存数据库，仅供测试。
    #[cfg(test)]
    pub fn open_memory() -> rusqlite::Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> rusqlite::Result<Self> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
        Ok(Self { conn: Arc::new(Mutex::new(conn)) })
    }

    /// 在阻塞线程里执行一段数据库操作。
    pub async fn call<T, F>(&self, f: F) -> Result<T, ApiError>
    where
        F: FnOnce(&mut Connection) -> rusqlite::Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().unwrap_or_else(|p| p.into_inner());
            f(&mut guard)
        })
        .await?
        .map_err(ApiError::from)
    }
}

/// 老数据库升级：
/// - 审计表补上 分类 / 结果 / 模块 三列，按动作名回填，并加索引；
/// - 切换成增量空间回收（清理旧审计后能把空间还给磁盘）。只在第一次做一次完整 VACUUM。
fn migrate(conn: &Connection) -> rusqlite::Result<()> {
    // 只在旧库首次迁移时按旧规则识别管理员，此后身份随用户行保留，改名不会改变权限。
    let tx = conn.unchecked_transaction()?;
    if !tx.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('users') WHERE name='is_admin')", [], |r| r.get::<_, bool>(0))? {
        tx.execute_batch("ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0 CHECK(is_admin IN (0,1));")?;
        tx.execute(
            "UPDATE users SET is_admin=1 WHERE username=?1 AND NOT EXISTS
             (SELECT 1 FROM viewer_access WHERE user_id=users.id)",
            [crate::auth::DEFAULT_ADMIN_USERNAME],
        )?;
    }
    tx.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS users_single_admin ON users(is_admin) WHERE is_admin=1;
         CREATE TRIGGER IF NOT EXISTS users_reserve_admin BEFORE INSERT ON users
         WHEN NEW.username='admin' AND NEW.is_admin=0
         BEGIN SELECT RAISE(ABORT,'reserved administrator name'); END;",
    )?;
    tx.commit()?;
    // 旧会话继续沿用原来的令牌和到期时间。仅在缺少展示记录时分配独立编号。
    conn.execute(
        "INSERT INTO session_details (token_hash)
         SELECT s.token_hash FROM sessions s WHERE s.expires_at>?1 AND NOT EXISTS
         (SELECT 1 FROM session_details d WHERE d.token_hash=s.token_hash)",
        [now_secs()],
    )?;
    // 会话空闲过期和按 Passkey 撤销用的两列
    for (table, col) in [("sessions", "last_seen"), ("session_details", "passkey_id")] {
        let has: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name=?2)",
            [table, col],
            |r| r.get(0),
        )?;
        if !has {
            conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {col} INTEGER;"))?;
            // 升级时已有会话从现在开始计空闲时间，不因为升级被一并踢出
            if col == "last_seen" {
                conn.execute("UPDATE sessions SET last_seen=?1", [now_secs()])?;
            }
        }
    }
    let cols: Vec<String> = conn
        .prepare("SELECT name FROM pragma_table_info('audit_log')")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for col in ["category", "result", "module"] {
        if !cols.iter().any(|c| c == col) {
            conn.execute_batch(&format!("ALTER TABLE audit_log ADD COLUMN {col} TEXT;"))?;
        }
    }
    let actions: Vec<String> = conn
        .prepare("SELECT DISTINCT action FROM audit_log WHERE category IS NULL")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    for action in actions {
        let (category, result, module) = crate::audit_log::classify(&action);
        conn.execute(
            "UPDATE audit_log SET category = ?1, result = ?2, module = ?3 WHERE action = ?4 AND category IS NULL",
            rusqlite::params![category, result, module, action],
        )?;
    }
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts);
         CREATE INDEX IF NOT EXISTS idx_audit_cat ON audit_log(category, result);",
    )?;
    let mode: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
    if mode != 2 {
        conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;")?;
    }
    Ok(())
}

/// 当前 Unix 时间（秒）。
pub fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// 读取某个模块存的状态快照（原始字符串，调用方自己反序列化）。
pub async fn get_module_state(db: &Db, module: &'static str) -> Result<Option<String>, ApiError> {
    use rusqlite::OptionalExtension;
    db.call(move |c| {
        c.query_row("SELECT data FROM module_state WHERE module = ?1", [module], |r| r.get(0)).optional()
    })
    .await
}

/// 写入/覆盖某个模块的状态快照。
pub async fn set_module_state(db: &Db, module: &'static str, data: String) -> Result<(), ApiError> {
    let now = now_secs();
    db.call(move |c| {
        c.execute(
            "INSERT INTO module_state (module, data, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(module) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at",
            rusqlite::params![module, data, now],
        )
    })
    .await?;
    Ok(())
}

/// 删除某个模块的状态快照（没有就当作成功）。
pub async fn clear_module_state(db: &Db, module: &'static str) -> Result<(), ApiError> {
    db.call(move |c| c.execute("DELETE FROM module_state WHERE module = ?1", [module])).await?;
    Ok(())
}
