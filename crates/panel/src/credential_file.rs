//! 首次登录与非交互重置的私有口令文件。写入出错时绝不向日志、管道或已有文件输出口令。
use crate::{config::Config, error::ApiError, password};
use std::{
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

pub fn initial_path(cfg: &Config) -> PathBuf {
    std::env::var_os("FERRITE_INITIAL_PASSWORD_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| cfg.data_dir.join("initial-password"))
}

pub struct PendingFile {
    path: PathBuf,
    dev: u64,
    ino: u64,
    committed: bool,
}

impl PendingFile {
    pub fn create(path: &Path, secret: &str) -> Result<Self, ApiError> {
        let fail = |_| ApiError::Internal("未能安全写入口令文件，未提交管理员凭据".into());
        let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(fail)?;
        let meta = file.metadata().map_err(fail)?;
        let pending = Self { path: path.to_owned(), dev: meta.dev(), ino: meta.ino(), committed: false };
        if meta.mode() & 0o777 != 0o600 || meta.nlink() != 1 {
            return Err(ApiError::Internal("口令文件权限或链接异常，未提交管理员凭据".into()));
        }
        writeln!(file, "{secret}").map_err(fail)?;
        file.sync_all().map_err(fail)?;
        #[cfg(target_os = "linux")]
        {
            let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
            fs::File::open(parent).and_then(|dir| dir.sync_all()).map_err(fail)?;
        }
        Ok(pending)
    }

    /// 只有凭据与数据库同步成功后，才允许口令文件在函数返回后保留。
    pub fn commit(mut self) {
        self.committed = true;
    }

    fn remove_same_file(&self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.is_file()
            && meta.dev() == self.dev
            && meta.ino() == self.ino
            && fs::remove_file(&self.path).is_err()
        {
            tracing::warn!("请在本机清理已失效的管理员口令文件");
        }
    }

    /// 仅清理与刚失效的口令匹配的原文件，避免删除用户后来替换的文件。
    pub async fn clear_initial(path: &Path, old_hash: String) {
        let Ok(meta) = fs::symlink_metadata(path) else { return };
        if !meta.is_file() || meta.nlink() != 1 || meta.len() != 17 || meta.mode() & 0o777 != 0o600 {
            return;
        }
        let Ok(mut value) = fs::read_to_string(path) else { return };
        if value.pop() != Some('\n') || !password::verify(value, old_hash).await.unwrap_or(false) {
            return;
        }
        Self { path: path.to_owned(), dev: meta.dev(), ino: meta.ino(), committed: true }.remove_same_file();
    }
}

impl Drop for PendingFile {
    fn drop(&mut self) {
        if !self.committed {
            self.remove_same_file();
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        auth,
        config::Config,
        db::Db,
        routes,
        state::AppState,
        tests::{cookie_pair, login, req, send},
    };
    use serde_json::json;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    use tempfile::tempdir;

    #[tokio::test]
    async fn occupied_path_never_changes_accounts_or_overwrites_files() {
        let root = tempdir().unwrap();
        let db = Db::open_memory().unwrap();
        let path = root.path().join("initial-password");
        let existing = root.path().join("existing");
        fs::write(&existing, "fixture").unwrap();
        symlink(&existing, &path).unwrap();
        assert!(auth::ensure_admin(&db, &path).await.is_err());
        assert_eq!(fs::read_to_string(&existing).unwrap(), "fixture");
        assert!(auth::ensure_admin(&db, &existing).await.is_err());
        let reset = root.path().join("reset-password");
        assert!(auth::reset_admin_password(&db, Some(&reset)).await.is_err());
        assert!(!reset.exists());
        fs::remove_file(&path).unwrap();
        assert!(auth::ensure_admin(&db, &path).await.unwrap());
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let original = fs::read(&path).unwrap();
        assert!(auth::reset_admin_password(&db, Some(&path)).await.is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        assert!(auth::reset_admin_password(&db, Some(&reset)).await.unwrap().is_none());
        assert_eq!(fs::metadata(&reset).unwrap().permissions().mode() & 0o777, 0o600);
        assert_ne!(fs::read(&reset).unwrap(), original);
    }

    #[tokio::test]
    async fn credential_file_and_codes_follow_successful_transaction_only() {
        let root = tempdir().unwrap();
        let db = Db::open_memory().unwrap();
        let cfg = Config {
            data_dir: root.path().into(),
            listen: "127.0.0.1:0".parse().unwrap(),
            cookie_secure: true,
            proxy: None,
            agent_socket: root.path().join("unused.sock"),
            ddns: Default::default(),
        };
        let path = cfg.data_dir.join("initial-password");
        assert!(auth::ensure_admin(&db, &path).await.unwrap());
        let original = fs::read_to_string(&path).unwrap();
        let st = AppState::new(db.clone(), cfg).await.unwrap();
        let app = routes::build(st);
        let cookie = cookie_pair(&login(&app, original.trim()).await.1.unwrap());
        let change = || {
            req(
                "POST",
                "/api/auth/change-password",
                Some(&cookie),
                Some(json!({"new_password":"new-fixture-password"})),
            )
        };
        // 模拟数据库无法新增恢复码，口令和会话也应回到首次登录状态。
        db.call(|c| {
            c.execute_batch(
                "CREATE TRIGGER abort_codes BEFORE INSERT ON recovery_codes BEGIN SELECT RAISE(ABORT, 'test'); END;",
            )
        })
        .await
        .unwrap();
        assert_eq!(send(&app, change()).await.0, 500);
        assert!(path.exists());
        assert_eq!(login(&app, original.trim()).await.0, 200);
        db.call(|c| c.execute_batch("DROP TRIGGER abort_codes")).await.unwrap();
        let (status, _, body) = send(&app, change()).await;
        assert_eq!(status, 200);
        assert_eq!(body["recovery_codes"].as_array().unwrap().len(), auth::RECOVERY_CODE_COUNT);
        assert!(!path.exists());
        assert_eq!(login(&app, original.trim()).await.0, 401);
        assert_eq!(login(&app, "new-fixture-password").await.0, 200);
    }
}
