//! 数据卷只通过 systemd 临时挂载单元操作，保留宿主机 fstab、原 Samba 服务和已有数据。
use crate::{
    AgentConfig,
    executor::{fake_log, read_if_exists, run, write_or_remove},
    nas_disk::{self, Candidate},
    nas_share, routing_ops,
    wan_ops::{fail, pass},
};
use ferrite_proto::{
    Check,
    nas::{Config, MOUNT, Plan, Status, Volume},
};
use serde::{Deserialize, Serialize};
use std::{fs, os::unix::fs::MetadataExt, path::Path, time::Duration};
type Result<T> = std::result::Result<T, String>;
const STATE: &str = "agent-nas.json";
const UNIT: &str = "srv-ferrite-data.mount";
const CTL: &str = "/usr/bin/systemctl";
const CONFLICT: &str = "挂载点或服务由外部管理，未执行接管";
const CHANGED: &str = "设备身份或运行状态已变化，请刷新后重新预览";
const WAIT: Duration = Duration::from_secs(12);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    nas_change: Plan,
    previous_lan: Option<String>,
}
#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Record {
    config: Config,
    lan: Option<String>,
}

fn allowed(cfg: &AgentConfig) -> Result<()> {
    if (cfg.fake.is_some() && cfg.root != Path::new("/"))
        || (cfg.fake.is_none() && cfg.root == Path::new("/") && cfg!(target_os = "linux"))
    {
        return Ok(());
    }
    Err("当前环境不允许管理数据卷".into())
}
async fn record(cfg: &AgentConfig) -> Result<Record> {
    let bad = "数据卷记录损坏，暂停操作";
    let Some(text) = read_if_exists(&cfg.state_dir.join(STATE)).await.map_err(|_| bad)? else {
        return Ok(Record::default());
    };
    let r: Record = serde_json::from_str(&text).map_err(|_| bad)?;
    r.config.validate()?;
    if r.config.volume.is_none() || r.lan.is_some() != r.config.shares() {
        return Err(bad.into());
    }
    Ok(r)
}
async fn save(cfg: &AgentConfig, c: &Config, lan: Option<&str>) -> Result<()> {
    let body = if c.volume.is_some() {
        Some(serde_json::to_string(&Record { config: c.clone(), lan: lan.map(str::to_owned) }).map_err(|_| CHANGED)?)
    } else {
        None
    };
    write_or_remove(&cfg.state_dir.join(STATE), body.as_deref(), 0o600).await.map_err(|_| "保存数据卷状态失败".into())
}

pub async fn protects_lan(cfg: &AgentConfig) -> bool {
    record(cfg).await.map(|r| r.config.shares()).unwrap_or(true)
}

// 只有本程序创建、带卷身份、仍在运行的临时单元才允许停止。
async fn owned(unit: &str, id: &str) -> Result<bool> {
    let r = run(
        CTL,
        &["show", unit, "-p", "ActiveState", "-p", "LoadState", "-p", "Transient", "-p", "Description"],
        Duration::from_secs(3),
    )
    .await;
    let has = |s: &str| r.stdout.lines().any(|l| l == s);
    if has("LoadState=not-found") && has("ActiveState=inactive") {
        return Ok(false);
    }
    if !r.ok || !has("Transient=yes") || !has(&format!("Description=Ferrite-NAS-{id}")) {
        return Err(CONFLICT.into());
    }
    if has("ActiveState=active") {
        Ok(true)
    } else if has("ActiveState=inactive") || has("ActiveState=failed") {
        Ok(false)
    } else {
        Err("数据卷服务正在切换".into())
    }
}
fn mount_info(v: &Volume, writable: bool) -> Result<()> {
    let text = fs::read_to_string("/proc/self/mountinfo").map_err(|_| CHANGED)?;
    let mut mounts = text.lines().filter(|l| l.split_whitespace().nth(4) == Some(MOUNT));
    let line = mounts.next().ok_or(CHANGED)?;
    let options = line.split_whitespace().nth(5).ok_or(CHANGED)?;
    let required = [if writable { "rw" } else { "ro" }, "nodev", "nosuid", "noexec"];
    if mounts.next().is_some()
        || !line.contains(" - ext4 ")
        || line.split_whitespace().nth(3) != Some("/")
        || !required.iter().all(|o| options.split(',').any(|v| v == *o))
        || fs::symlink_metadata(MOUNT).map_err(|_| CHANGED)?.dev() != nas_disk::device(v)?
    {
        return Err(CHANGED.into());
    }
    Ok(())
}

fn mountpoint(create: bool) -> Result<()> {
    for dir in ["/srv", "/srv/ferrite", MOUNT] {
        let path = Path::new(dir);
        match path.symlink_metadata() {
            Ok(m) if m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0 => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if !create {
                    return Ok(());
                }
                fs::create_dir(path).map_err(|_| CONFLICT)?;
            }
            _ => return Err(CONFLICT.into()),
        }
    }
    if fs::read_dir(MOUNT).map_err(|_| CONFLICT)?.next().is_some() {
        return Err("固定挂载点非空，拒绝遮盖已有数据".into());
    }
    Ok(())
}
fn flags(c: &Config) -> &'static str {
    if c.writable { "rw,nodev,nosuid,noexec,noatime" } else { "ro,noload,nodev,nosuid,noexec,noatime" }
}
async fn mount(cfg: &AgentConfig, v: &Volume, c: &Config) -> Result<()> {
    mountpoint(true)?;
    let source = nas_disk::verify(cfg, v).await?;
    let r = run(
        "/usr/bin/systemd-mount",
        &[
            "--quiet",
            "--no-ask-password",
            "--collect",
            "--automount=no",
            "--fsck=no",
            "--bind-device",
            "--type=ext4",
            &format!("--description=Ferrite-NAS-{}", v.id),
            "--property=TimeoutSec=8s",
            "--options",
            flags(c),
            &source,
            MOUNT,
        ],
        WAIT,
    )
    .await;
    if !r.ok || !owned(UNIT, &v.id).await? {
        return Err("挂载失败，请核对文件系统与设备状态".into());
    }
    mount_info(v, c.writable)
}
async fn stop(unit: &str, id: &str) -> Result<()> {
    if !owned(unit, id).await? {
        return Ok(());
    }
    let r = run(CTL, &["stop", unit], WAIT).await;
    if !r.ok || owned(unit, id).await? {
        return Err("停止服务或卸载失败，请检查仍在使用该卷的程序".into());
    }
    Ok(())
}
fn find<'a>(items: &'a [Candidate], id: &str) -> Result<&'a Volume> {
    items.iter().find(|v| v.info.id == id).map(|c| &c.info).ok_or_else(|| CHANGED.into())
}

pub async fn status(cfg: &AgentConfig) -> Result<Status> {
    allowed(cfg)?;
    let r = record(cfg).await?;
    let simulated = cfg.fake.is_some();
    let candidates = nas_disk::scan(cfg).await?;
    let id = r.config.volume.as_deref().unwrap_or("");
    let attached = candidates.iter().any(|c| c.info.id == id);
    let (mounted, sharing) = if simulated {
        let on = attached && cfg.fake_flag("fake-nas-mounted");
        (on, on && cfg.fake_flag("fake-nas-smb"))
    } else if id.is_empty() {
        (false, false)
    } else {
        let mounted = owned(UNIT, id).await?;
        if mounted {
            mount_info(find(&candidates, id)?, r.config.writable)?;
        }
        let sharing = owned(nas_share::UNIT, id).await?;
        (mounted, sharing)
    };
    let volumes =
        candidates.into_iter().filter(|c| !c.mounted || (mounted && c.info.id == id)).map(|c| c.info).collect();
    let (samba, fruit) = if simulated { (true, true) } else { nas_share::tools() };
    Ok(Status {
        config: r.config,
        volumes,
        mounted,
        sharing,
        lan: routing_ops::lan(cfg).await.ok(),
        samba,
        fruit,
        simulated,
        hdparm: simulated || Path::new("/usr/sbin/hdparm").is_file(),
    })
}

async fn check(cfg: &AgentConfig, p: &Plan) -> Result<()> {
    p.validate()?;
    let live = status(cfg).await?;
    if live.plan(p.after.clone())? != *p {
        return Err(CHANGED.into());
    }
    if cfg.fake.is_none() && p.sharing {
        let keep = match &p.lan {
            Some(lan) => nas_share::unchanged(&p.after, lan).await?,
            None => false,
        };
        if !keep {
            nas_share::ensure_unused().await?;
        }
    }
    if p.after.volume.is_none() {
        return Ok(());
    }
    let v = p.target.as_ref().ok_or(CHANGED)?;
    if p.after.idle_minutes > 0 && !live.hdparm {
        return Err("未安装 hdparm，无法设置休眠".into());
    }
    if !p.mounted && cfg.fake.is_none() {
        if owned(UNIT, &v.id).await? {
            return Err(CONFLICT.into());
        }
        mountpoint(false)?;
        nas_disk::verify(cfg, v).await?;
    }
    if let Some(lan) = &p.lan {
        nas_share::preflight(cfg, &p.after, lan, p.sharing, p.mounted.then_some(v)).await?;
    }
    Ok(())
}
pub async fn preflight(cfg: &AgentConfig, p: &Plan) -> Vec<Check> {
    match check(cfg, p).await {
        Ok(()) => {
            let mut list = vec![pass(
                "数据卷身份与占用",
                if p.after.volume.is_none() {
                    "只停止受管服务并正常卸载，保留目录和数据"
                } else {
                    "已核对系统盘、文件系统、设备身份与挂载点"
                },
            )];
            if p.after.shares() {
                list.push(pass("主网共享", "仅绑定主网 IPv4 的 TCP 445，使用独立目录，禁止匿名访问"))
            }
            if p.after.idle_minutes > 0 {
                list.push(pass("空闲休眠", "确认后仅在设备持续无 I/O 时尝试待机"))
            }
            if cfg.fake.is_some() {
                list.push(crate::wan_ops::skipped("模拟环境", "未执行挂载或调用系统服务"))
            }
            list
        }
        Err(e) => vec![fail("存储预检", e)],
    }
}
pub async fn capture(cfg: &AgentConfig, p: &Plan) -> std::io::Result<Snapshot> {
    let previous_lan = record(cfg).await.map_err(std::io::Error::other)?.lan;
    Ok(Snapshot { nas_change: p.clone(), previous_lan })
}

// 状态收敛只处理属于本卷的两个单元。卸载不使用强制或延迟方式，不删除卷中目录。
async fn reconcile(
    cfg: &AgentConfig,
    c: &Config,
    id: &str,
    lan: Option<&str>,
    want_mount: bool,
    want_smb: bool,
) -> Result<()> {
    allowed(cfg)?;
    c.validate()?;
    if id.len() != 64
        || !id.bytes().all(|x| x.is_ascii_hexdigit())
        || (want_mount && c.volume.as_deref() != Some(id))
        || (want_smb && (!want_mount || !c.shares()))
    {
        return Err(CHANGED.into());
    }
    if cfg.fake.is_some() {
        fake_log(&cfg.root, "nas: reconcile").await;
        for (flag, on) in [("fake-nas-mounted", want_mount), ("fake-nas-smb", want_smb)] {
            write_or_remove(&cfg.root.join(flag), on.then_some("1"), 0o600).await.map_err(|_| CHANGED)?;
        }
        return Ok(());
    }
    if owned(nas_share::UNIT, id).await? {
        if want_smb
            && let Some(lan) = lan
            && nas_share::unchanged(c, lan).await?
            && owned(UNIT, id).await?
        {
            let candidates = nas_disk::scan(cfg).await?;
            return mount_info(find(&candidates, id)?, c.writable);
        }
        stop(nas_share::UNIT, id).await?
    }
    if !want_mount {
        if owned(UNIT, id).await? {
            let candidates = nas_disk::scan(cfg).await?;
            let v = find(&candidates, id)?;
            if fs::symlink_metadata(MOUNT).map_err(|_| CHANGED)?.dev() != nas_disk::device(v)? {
                return Err(CHANGED.into());
            }
            stop(UNIT, id).await?;
        }
        return Ok(());
    }
    let candidates = nas_disk::scan(cfg).await?;
    let v = find(&candidates, id)?;
    if !owned(UNIT, id).await? {
        mount(cfg, v, c).await?
    }
    mount_info(v, c.writable)?;
    if want_smb {
        let lan = lan.ok_or(CHANGED)?;
        if routing_ops::lan(cfg).await? != lan {
            return Err("主网地址发生变化，暂停共享".into());
        }
        if let Err(e) = nas_share::start(cfg, c, v, lan).await {
            stop(nas_share::UNIT, id).await?;
            return Err(e);
        }
    }
    Ok(())
}

pub async fn activate(cfg: &AgentConfig, p: &Plan) -> Result<()> {
    check(cfg, p).await?;
    let id = p.after.volume.as_ref().or(p.before.volume.as_ref()).ok_or(CHANGED)?;
    let c = &p.after;
    reconcile(cfg, c, id, p.lan.as_deref(), c.volume.is_some(), c.shares()).await?;
    save(cfg, c, p.lan.as_deref()).await
}
pub async fn health(cfg: &AgentConfig, p: &Plan) -> Vec<Check> {
    let ok = async {
        let s = status(cfg).await.ok()?;
        if s.config != p.after
            || s.mounted != p.after.volume.is_some()
            || s.sharing != p.after.shares()
            || cfg.fake_flag("fake-nas-health-fail")
        {
            return None;
        }
        if cfg.fake.is_none() {
            if let Some(lan) = &p.lan
                && !nas_share::healthy(lan).await
            {
                return None;
            }
            if p.after.volume.is_none()
                && fs::read_to_string("/proc/self/mountinfo")
                    .ok()?
                    .lines()
                    .any(|l| l.split_whitespace().nth(4) == Some(MOUNT))
            {
                return None;
            }
        }
        Some(())
    }
    .await
    .is_some();
    vec![if ok {
        pass("存储运行状态", "挂载和共享状态与计划一致")
    } else {
        fail("存储运行状态", "设备、挂载或服务状态不符合预期")
    }]
}
pub async fn rollback(cfg: &AgentConfig, s: &Snapshot) -> (bool, Vec<String>) {
    let p = &s.nas_change;
    let Some(id) = p.before.volume.as_ref().or(p.after.volume.as_ref()) else { return (false, vec![CHANGED.into()]) };
    let mut errors = vec![];
    if let Err(e) = reconcile(cfg, &p.before, id, s.previous_lan.as_deref(), p.mounted, p.sharing).await {
        errors.push(e)
    }
    if let Err(e) = save(cfg, &p.before, s.previous_lan.as_deref()).await {
        errors.push(e)
    }
    (errors.is_empty(), errors)
}

pub fn present(cfg: &AgentConfig) -> bool {
    cfg.state_dir.join(STATE).exists()
}

pub async fn resume(cfg: &AgentConfig) -> Result<bool> {
    allowed(cfg)?;
    let r = record(cfg).await?;
    let c = &r.config;
    let Some(id) = c.volume.as_deref().filter(|_| c.auto_mount) else { return Ok(true) };
    let s = status(cfg).await?;
    if s.mounted && s.sharing == c.shares() {
        return Ok(true);
    }
    if !s.volumes.iter().any(|v| v.id == id) {
        return Ok(false);
    }
    if c.shares() && s.lan != r.lan {
        return Ok(false);
    }
    reconcile(cfg, c, id, r.lan.as_deref(), true, c.shares()).await?;
    Ok(true)
}

#[derive(Default)]
pub struct Idle {
    last: Option<(String, String, std::time::Instant)>,
    slept: bool,
}
impl Idle {
    fn due(&mut self, identity: String, io: String, now: std::time::Instant, minutes: u16) -> bool {
        match &self.last {
            Some((prev, last, since)) if prev == &identity && *last == io => {
                if !self.slept && now.duration_since(*since) >= Duration::from_secs(minutes as u64 * 60) {
                    self.slept = true;
                    return true;
                }
            }
            _ => {
                self.last = Some((identity, io, now));
                self.slept = false;
            }
        }
        false
    }
    pub async fn tick(&mut self, cfg: &AgentConfig) -> Result<()> {
        allowed(cfg)?;
        let c = record(cfg).await?.config;
        if c.idle_minutes == 0 || cfg.fake.is_some() {
            *self = Self::default();
            return Ok(());
        }
        let id = c.volume.as_deref().ok_or(CHANGED)?;
        if !owned(UNIT, id).await? {
            return Err(CHANGED.into());
        }
        let candidates = nas_disk::scan(cfg).await?;
        let v = find(&candidates, id)?;
        if !v.standby {
            return Err(CHANGED.into());
        }
        mount_info(v, c.writable)?;
        let path = Path::new("/sys/class/block").join(&v.disk).join("stat");
        let io = fs::read_to_string(&path).map_err(|_| CHANGED)?;
        if io.split_whitespace().nth(8) != Some("0") {
            *self = Self::default();
            return Ok(());
        }
        if self.due(
            format!("{}:{}:{}", v.id, v.sequence, c.idle_minutes),
            io.clone(),
            std::time::Instant::now(),
            c.idle_minutes,
        ) {
            nas_disk::device(v)?;
            if fs::read_to_string(&path).map_err(|_| CHANGED)? != io {
                *self = Self::default();
                return Ok(());
            }
            if !run("/usr/sbin/hdparm", &["-y", &format!("/dev/{}", v.disk)], Duration::from_secs(6)).await.ok {
                tracing::warn!("数据卷未能进入待机，请核对 hdparm 和磁盘支持情况");
                return Err("磁盘待机失败".into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn standby_requires_a_whole_idle_window_and_only_fires_once() {
        let mut s = Idle::default();
        let start = std::time::Instant::now();
        let mut at = |t, n: &str, io: &str| s.due(n.into(), io.into(), start + Duration::from_secs(t), 10);
        assert!(!at(0, "a", "1"));
        assert!(!at(590, "a", "1"));
        assert!(!at(600, "a", "2"));
        assert!(!at(1199, "a", "2"));
        assert!(at(1200, "a", "2"));
        assert!(!at(1800, "a", "2"));
        assert!(!at(1900, "b", "2"));
        assert!(at(2500, "b", "2"));
    }
}
