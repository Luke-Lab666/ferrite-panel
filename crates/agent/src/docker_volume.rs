//! 仅在 Docker 默认数据根下复制离线、独占的本地卷。目标必须是本次新建的空卷。
use crate::{
    docker_engine::Engine,
    docker_ops::{Record, Result},
    executor::run,
};
use std::{os::unix::fs::MetadataExt, path::Path, time::Duration};
const BUSY: &str = "数据卷被其他容器使用，或卷身份已发生变化";
const BAD: &str = "仅支持不含链接、特殊文件或子挂载的本地卷，最多 2 GiB 和 5 万项";
pub fn space(extra: u64) -> Result<()> {
    // 固定路径，绝不接受浏览器传入文件名。
    let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: 路径以 NUL 结尾，调用成功后才读取输出。
    let free = unsafe {
        if libc::statvfs(c"/var/lib/docker".as_ptr(), info.as_mut_ptr()) != 0 {
            return Err("无法检查 Docker 数据盘".into());
        }
        let st = info.assume_init();
        (st.f_bavail as u128).saturating_mul(st.f_frsize as u128)
    };
    if free < u128::from(extra) + 1024 * 1024 * 1024 {
        return Err("请为 Docker 数据盘保留至少 1 GiB 可用空间".into());
    }
    Ok(())
}
pub async fn exclusive(e: &Engine, n: &str, allow: Option<&String>) -> Result<()> {
    let v = e.get(&format!("/containers/json?all=1&filters={{\"volume\":[\"{n}\"]}}")).await?;
    if v.as_array().is_none_or(|rows| rows.iter().any(|row| allow.is_none_or(|cid| row["Id"] != *cid))) {
        return Err(BUSY.into());
    }
    Ok(())
}
pub async fn offline(e: &Engine, r: &Record, n: &str) -> Result<()> {
    let v = e.get(&format!("/volumes/{n}")).await?;
    if !r.volume_matches(n, &v) {
        return Err(BUSY.into());
    }
    let key = n.strip_prefix("ferrite-").ok_or(BUSY)?;
    let cid = r.config.services.iter().find(|(_, a)| a.volume == key).and_then(|(k, _)| r.ids.get(k));
    exclusive(e, n, cid).await?;
    if let Some(cid) = cid {
        let v = e.get(&format!("/containers/{cid}/json")).await?;
        if v["State"]["Running"] != false {
            return Err(BUSY.into());
        }
    }
    Ok(())
}
fn check_tree(path: &Path, dev: u64, count: &mut u64, size: &mut u64, depth: u8) -> Result<()> {
    use std::fs;
    let m = fs::symlink_metadata(path).map_err(|_| BAD)?;
    *count += 1;
    *size = size.saturating_add(m.len());
    if depth > 48 || *count > 50000 || *size > 2 * 1024 * 1024 * 1024 || m.dev() != dev || m.mode() & 0o6000 != 0 {
        return Err(BAD.into());
    }
    if m.is_dir() {
        for ent in fs::read_dir(path).map_err(|_| BAD)? {
            check_tree(&ent.map_err(|_| BAD)?.path(), dev, count, size, depth + 1)?;
        }
    } else if !m.is_file() || m.nlink() != 1 {
        return Err(BAD.into());
    }
    Ok(())
}
pub async fn copy(from: &str, to: &str) -> Result<()> {
    let src = format!("/var/lib/docker/volumes/{from}/_data");
    let dst = format!("/var/lib/docker/volumes/{to}/_data");
    let a = src.clone();
    let b = dst.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mounts = std::fs::read_to_string("/proc/self/mountinfo").map_err(|_| BAD)?;
        for key in [&a, &b] {
            if Path::new(key).canonicalize().map_err(|_| BAD)? != Path::new(key)
                || mounts.lines().any(|l| l.split_whitespace().nth(4).is_some_and(|s| s.starts_with(key)))
            {
                return Err(BAD.into());
            }
        }
        if std::fs::read_dir(&b).map_err(|_| BAD)?.next().is_some() {
            return Err(BUSY.into());
        }
        let mut size = 0;
        check_tree(Path::new(&a), std::fs::metadata(&a).map_err(|_| BAD)?.dev(), &mut 0, &mut size, 0)?;
        space(size)
    })
    .await
    .map_err(|_| BAD)??;
    let result = run(
        "/usr/bin/cp",
        &["-a", "--no-preserve=xattr", "--one-file-system", "--reflink=auto", "--", &format!("{src}/."), &dst],
        Duration::from_secs(50),
    )
    .await;
    if !result.ok {
        return Err("复制未完成，已保留原卷，目标卷未登记，请在本机核对".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn copy_rejects_special_files_and_links() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let dev = fs::metadata(dir).unwrap().dev();
        let file = dir.join("backup");
        let link = dir.join("link");
        fs::write(&file, "hello").unwrap();
        let inspect = || check_tree(dir, dev, &mut 0, &mut 0, 0);
        assert!(inspect().is_ok());
        symlink(&file, &link).unwrap();
        assert!(inspect().is_err());
        fs::remove_file(&link).unwrap();
        fs::hard_link(&file, &link).unwrap();
        assert!(inspect().is_err());
        fs::remove_file(&link).unwrap();
        let _socket = std::os::unix::net::UnixListener::bind(&link).unwrap();
        assert!(inspect().is_err());
    }
}
