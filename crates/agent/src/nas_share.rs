//! 仅在受管卷上提供两个独立目录，复用本机 Samba 用户。外部 smbd 与原配置不受接管。
use crate::{
    AgentConfig,
    executor::{run, write_or_remove},
    nas_disk,
    wan_ops::PreflightDir,
};
use ferrite_proto::{
    nas::{Access, Config, MOUNT, Volume},
    routing::lan_address,
};
use std::{
    fs::{self, File},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

type Result<T> = std::result::Result<T, String>;
const CONF: &str = "/run/ferrite/nas/smb.conf";
pub const UNIT: &str = "ferrite-nas-smb.service";
const TREE: &str = "FerriteShares";
const UNSAFE: &str = "共享目录归属或权限不安全，拒绝复用";
const WAIT: Duration = Duration::from_secs(5);

pub fn tools() -> (bool, bool) {
    let smb = ["/usr/sbin/smbd", "/usr/bin/pdbedit", "/usr/bin/testparm", "/usr/bin/systemd-run", "/usr/bin/ss"]
        .iter()
        .all(|p| Path::new(p).is_file());
    let path = if cfg!(target_arch = "x86_64") {
        "/usr/lib/x86_64-linux-gnu/samba/vfs"
    } else {
        "/usr/lib/aarch64-linux-gnu/samba/vfs"
    };
    (smb, ["fruit.so", "streams_xattr.so", "catia.so"].iter().all(|n| Path::new(path).join(n).is_file()))
}

fn body(c: &Config, lan: &str) -> Result<String> {
    c.validate()?;
    let net = lan_address(lan)?;
    if !c.shares() || !net.addr().is_private() {
        return Err("共享地址或配置无效".into());
    }
    let mut s = format!(
        "[global]
    server role = standalone server
    security = user
    passdb backend = tdbsam
    interfaces = {lan}
    bind interfaces only = yes
    hosts allow = {}
    hosts deny = ALL
    smb ports = 445
    server min protocol = SMB2_10
    server signing = mandatory
    disable netbios = yes
    multicast dns register = no
    load printers = no
    disable spoolss = yes
    printing = bsd
    printcap name = /dev/null
    usershare max shares = 0
    map to guest = Never
    guest ok = no
    wide links = no
    follow symlinks = no
    valid users = {}
    invalid users = root
    create mask = 0600
    directory mask = 0700
    pid directory = /run/ferrite/nas
    lock directory = /run/ferrite/nas
    logging = systemd
",
        net.trunc(),
        c.user
    );
    // macOS 在首次连接时协商 AAPL，同一服务的两个共享需一致加载 fruit。
    if c.time_machine_gib > 0 {
        s.push_str("    vfs objects = catia fruit streams_xattr\n    fruit:metadata = stream\n");
    }
    if c.files != Access::Off {
        let ro = if c.files == Access::Read { "yes" } else { "no" };
        s.push_str(&format!(
            "
[FerriteFiles]
    path = {MOUNT}/{TREE}/Files
    read only = {ro}
"
        ));
    }
    if c.time_machine_gib > 0 {
        s.push_str(&format!(
            "
[FerriteBackup]
    path = {MOUNT}/{TREE}/TimeMachine
    read only = no
    fruit:time machine = yes
    fruit:time machine max size = {}G
",
            c.time_machine_gib
        ));
    }
    Ok(s)
}

async fn account(name: &str) -> Result<(u32, u32)> {
    let bad = "需要已有的普通本地账号及 Samba 账号";
    let passwd = tokio::fs::read_to_string("/etc/passwd").await.map_err(|_| bad)?;
    let fields = passwd.lines().find(|l| l.split(':').next() == Some(name)).ok_or(bad)?.split(':').collect::<Vec<_>>();
    let uid = fields.get(2).and_then(|v| v.parse::<u32>().ok()).filter(|v| (1000..60000).contains(v)).ok_or(bad)?;
    let gid = fields.get(3).and_then(|v| v.parse::<u32>().ok()).filter(|v| *v > 0).ok_or(bad)?;
    if !Path::new("/var/lib/samba/private/passdb.tdb").is_file() {
        return Err(bad.into());
    }
    let r = run("/usr/bin/pdbedit", &["-L", "-u", name], WAIT).await;
    if !r.ok || !r.stdout.lines().any(|line| line.split(':').next() == Some(name)) {
        return Err(bad.into());
    }
    Ok((uid, gid))
}

// 固定路径逐层检查，持有挂载根目录描述符，防止拔盘后在系统盘上创建共享目录。
fn directories(v: &Volume, c: &Config, (uid, gid): (u32, u32), create: bool) -> Result<()> {
    use std::os::fd::AsRawFd;
    let expected = nas_disk::device(v)?;
    let root = File::open(MOUNT).map_err(|_| UNSAFE)?;
    let base = PathBuf::from(format!("/proc/self/fd/{}", root.as_raw_fd()));
    let check = |m: fs::Metadata, owner: u32| -> Result<()> {
        if !m.is_dir() || m.uid() != owner || m.dev() != expected || m.mode() & 0o022 != 0 {
            return Err(UNSAFE.into());
        }
        Ok(())
    };
    check(root.metadata().map_err(|_| UNSAFE)?, 0)?;
    let tree = base.join(TREE);
    let ensure = |path: &Path, owner: u32, mode: u32| -> Result<()> {
        match path.symlink_metadata() {
            Ok(m) => {
                if m.mode() & 0o7777 != mode {
                    return Err(UNSAFE.into());
                }
                check(m, owner)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !create {
                    return Ok(());
                }
                fs::create_dir(path).map_err(|_| "无法建立专用共享目录")?;
                fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|_| UNSAFE)?;
                if owner != 0 {
                    std::os::unix::fs::chown(path, Some(owner), Some(gid)).map_err(|_| UNSAFE)?;
                }
                check(path.symlink_metadata().map_err(|_| UNSAFE)?, owner)
            }
            _ => Err(UNSAFE.into()),
        }
    };
    ensure(&tree, 0, 0o711)?;
    if c.files != Access::Off {
        ensure(&tree.join("Files"), uid, 0o700)?
    }
    if c.time_machine_gib > 0 {
        ensure(&tree.join("TimeMachine"), uid, 0o700)?
    }
    Ok(())
}

async fn listeners() -> Result<Vec<String>> {
    let out = run("/usr/bin/ss", &["-H", "-ltn", "sport = :445"], WAIT).await;
    if !out.ok {
        return Err("无法核实 SMB 端口".into());
    }
    out.stdout
        .lines()
        .map(|l| l.split_whitespace().nth(3).map(String::from).ok_or_else(|| "SMB 监听状态无法识别".into()))
        .collect()
}
pub async fn healthy(lan: &str) -> bool {
    let Ok(net) = lan_address(lan) else { return false };
    listeners().await.is_ok_and(|l| l == [format!("{}:445", net.addr())])
}

pub async fn ensure_unused() -> Result<()> {
    let out = run("/usr/bin/ss", &["-H", "-tn", "state", "established", "sport = :445"], WAIT).await;
    if !out.ok || !out.stdout.trim().is_empty() {
        return Err("请先退出 SMB 连接并停止正在进行的备份，再更改共享或卸载".into());
    }
    Ok(())
}

pub async fn unchanged(c: &Config, lan: &str) -> Result<bool> {
    let expected = body(c, lan)?;
    Ok(tokio::fs::read_to_string(CONF).await.is_ok_and(|s| s == expected) && healthy(lan).await)
}

pub async fn preflight(cfg: &AgentConfig, c: &Config, lan: &str, own: bool, volume: Option<&Volume>) -> Result<()> {
    let text = body(c, lan)?;
    if cfg.fake.is_some() {
        if cfg.fake_flag("fake-nas-conflict") {
            return Err("已有 SMB 服务或 445 端口冲突".into());
        }
        return Ok(());
    }
    let (smb, fruit) = tools();
    if !smb || (c.time_machine_gib > 0 && !fruit) {
        return Err("缺少 Samba 或 Time Machine 所需的 samba-vfs-modules".into());
    }
    if !own
        && (!listeners().await?.is_empty()
            || run("/usr/bin/systemctl", &["is-active", "--quiet", "smbd.service"], WAIT).await.ok)
    {
        return Err("已有 SMB 服务或 445 端口冲突，保留原服务".into());
    }
    let ids = account(&c.user).await?;
    if let Some(v) = volume {
        directories(v, c, ids, false)?
    }
    let tmp = PreflightDir::create(&cfg.run_dir).await.map_err(|_| "无法建立预检目录")?;
    let file = tmp.path.join("smb.conf");
    let ok = write_or_remove(&file, Some(&text), 0o600).await.is_ok()
        && run("/usr/bin/testparm", &["-s", &file.to_string_lossy()], WAIT).await.ok;
    tmp.remove().await;
    if !ok {
        return Err("Samba 配置预检未通过".into());
    }
    Ok(())
}

pub async fn start(cfg: &AgentConfig, c: &Config, v: &Volume, lan: &str) -> Result<()> {
    preflight(cfg, c, lan, false, Some(v)).await?;
    let ids = account(&c.user).await?;
    directories(v, c, ids, true)?;
    let path = Path::new(CONF);
    let parent = path.parent().unwrap();
    fs::create_dir_all(parent).map_err(|_| UNSAFE)?;
    let m = parent.symlink_metadata().map_err(|_| UNSAFE)?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(UNSAFE.into());
    }
    write_or_remove(path, Some(&body(c, lan)?), 0o600).await.map_err(|_| "写入独立 Samba 配置失败")?;
    let r = run(
        "/usr/bin/systemd-run",
        &[
            "--no-ask-password",
            "--quiet",
            "--collect",
            "--service-type=exec",
            "--unit=ferrite-nas-smb.service",
            &format!("--description=Ferrite-NAS-{}", v.id),
            "--property=BindsTo=srv-ferrite-data.mount",
            "--property=After=srv-ferrite-data.mount",
            "--property=ConditionPathIsMountPoint=/srv/ferrite/data",
            "--property=TimeoutStopSec=10",
            "/usr/sbin/smbd",
            "--foreground",
            "--no-process-group",
            "--configfile=/run/ferrite/nas/smb.conf",
        ],
        WAIT,
    )
    .await;
    if r.ok {
        for _ in 0..25 {
            if healthy(lan).await {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    Err("独立 SMB 服务未能仅在主网地址提供 445 端口".into())
}
