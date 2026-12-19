//! 最底层的执行原语：原子写文件、跑固定命令。
//!
//! 写文件 = 同目录临时文件（先设好权限）+ fsync + rename，不会出现“写一半”的状态，
//! 也不会有“先以 0644 写出密码、再改成 0600”的窗口期。
//! 跑命令 = 固定的程序名 + 参数数组，不经过 shell；环境变量清空后只给固定的 PATH，
//! 防止被调用方的环境影响要执行哪个程序。

use std::{
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use tokio::{fs, io::AsyncWriteExt, process::Command};

const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// 读取文件当前内容；文件不存在返回 `Ok(None)`（“之前没有这个文件”是合法状态，回滚时删掉即可）。
pub async fn read_if_exists(path: &Path) -> std::io::Result<Option<String>> {
    match fs::read_to_string(path).await {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 原子写入（content 为 Some）或删除（content 为 None）。
pub async fn write_or_remove(path: &Path, content: Option<&str>, mode: u32) -> std::io::Result<()> {
    let Some(content) = content else {
        return match fs::remove_file(path).await {
            Ok(()) => sync_parent(path).await,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        };
    };
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).await?;
    }
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = path.file_name().and_then(|f| f.to_str()).unwrap_or("file");
    let tmp = path.with_file_name(format!(".{file_name}.ferrite-tmp-{}-{n}", std::process::id()));

    let result = async {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp).await?;
        f.write_all(content.as_bytes()).await?;
        f.sync_all().await?;
        drop(f);
        fs::rename(&tmp, path).await?;
        sync_parent(path).await
    }
    .await;
    if result.is_err() {
        let _ = fs::remove_file(&tmp).await;
    }
    result
}

/// fsync 文件所在目录，让 rename / 删除本身也落盘——否则断电后可能“文件内容写好了，
/// 但目录里还是旧的那个”，回滚日志和受控文件就会对不上。
async fn sync_parent(path: &Path) -> std::io::Result<()> {
    let Some(dir) = path.parent() else { return Ok(()) };
    let dir = dir.to_path_buf();
    tokio::task::spawn_blocking(move || std::fs::File::open(&dir)?.sync_all())
        .await
        .map_err(std::io::Error::other)?
}

/// 命令执行结果。
#[derive(Debug, Clone)]
pub struct Output {
    pub ok: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    /// 合并 stdout/stderr，只保留最后 `max_lines` 行，供报告用。
    pub fn tail(&self, max_lines: usize) -> String {
        let all = format!("{}{}", self.stdout, self.stderr);
        let lines: Vec<&str> = all.lines().filter(|l| !l.trim().is_empty()).collect();
        lines[lines.len().saturating_sub(max_lines)..].join("\n")
    }
}

/// 运行固定命令（不经过 shell），带超时；超时会杀掉子进程。
pub async fn run(program: &str, args: &[&str], timeout: Duration) -> Output {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("PATH", SAFE_PATH)
        .env("LANG", "C")
        .env("SYSTEMD_COLORS", "0")
        .env("SYSTEMD_PAGER", "cat")
        .kill_on_drop(true);
    match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(Ok(out)) => Output {
            ok: out.status.success(),
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        },
        Ok(Err(e)) => Output { ok: false, code: None, stdout: String::new(), stderr: format!("无法执行 {program}: {e}") },
        Err(_) => Output {
            ok: false,
            code: None,
            stdout: String::new(),
            stderr: format!("{program} 在 {} 秒内没有结束，已终止", timeout.as_secs()),
        },
    }
}

/// 假执行模式：把本来要执行的动作记一笔，供测试断言“确实被调用了、顺序对不对”。
pub async fn fake_log(root: &Path, line: &str) {
    let log = root.join("fake-actions.log");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&log).await {
        // tokio 的文件写入是交给后台线程做的：不 flush 就返回的话，调用方马上读日志可能还看不到这一行
        let _ = f.write_all(format!("{line}\n").as_bytes()).await;
        let _ = f.flush().await;
    }
}
