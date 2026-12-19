//! 只枚举有稳定身份、未被系统使用的现有 ext4 数据卷，不把 UUID、硬件序列或挂载路径发给面板。
use crate::{AgentConfig, executor::run, wan_ops::read_limited};
use ferrite_proto::nas::{MOUNT, Volume};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, path::Path, time::Duration};

type Result<T> = std::result::Result<T, String>;
const BAD: &str = "无法核实数据盘归属，请检查磁盘、主机挂载和设备状态";
#[derive(Deserialize)]
struct Tree {
    blockdevices: Vec<Node>,
}
#[derive(Deserialize)]
struct Node {
    kname: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "disk-seq")]
    seq: Option<u64>,
    size: u64,
    ro: bool,
    rota: Option<bool>,
    tran: Option<String>,
    serial: Option<String>,
    wwn: Option<String>,
    uuid: Option<String>,
    partuuid: Option<String>,
    label: Option<String>,
    fstype: Option<String>,
    mountpoints: Vec<Option<String>>,
    #[serde(default)]
    children: Vec<Node>,
}
impl Node {
    fn mounts(&self) -> impl Iterator<Item = &str> {
        self.mountpoints.iter().flatten().map(String::as_str)
    }
    fn system_root(&self) -> bool {
        self.mounts().any(|m| m == "/") || self.children.iter().any(Node::system_root)
    }
    fn occupied(&self) -> bool {
        self.mounts().any(|m| !m.is_empty() && m != MOUNT)
            || self.children.iter().any(|c| c.kind != "part" || c.occupied())
    }
    fn count_uuids(&self, seen: &mut BTreeSet<String>, duplicates: &mut BTreeSet<String>) {
        if let Some(uuid) = &self.uuid
            && !seen.insert(uuid.to_lowercase())
        {
            duplicates.insert(uuid.to_lowercase());
        }
        for c in &self.children {
            c.count_uuids(seen, duplicates)
        }
    }
}
#[derive(Clone)]
pub struct Candidate {
    pub info: Volume,
    uuid: String,
    pub mounted: bool,
}
fn direct_name(s: &str) -> bool {
    if let Some(suffix) = s.strip_prefix("vd") {
        return (1..=3).contains(&suffix.len()) && suffix.bytes().all(|b| b.is_ascii_lowercase());
    }
    ferrite_proto::storage::Target { name: s.into(), sequence: 1 }.valid()
}
fn part_name(device: &str, n: &str) -> bool {
    let Some(tail) = n.strip_prefix(device) else { return false };
    let suffix = if device.starts_with("nvme") { tail.strip_prefix('p').unwrap_or_default() } else { tail };
    !suffix.starts_with('0') && suffix.len() <= 5 && !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
}
fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value
            .bytes()
            .enumerate()
            .all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() })
}
fn reserved(n: &Node, fstab: &str) -> bool {
    fstab.lines().filter_map(|line| line.split('#').next()?.split_whitespace().next()).any(|src| {
        let src = src.trim_matches('"');
        [("UUID=", n.uuid.as_ref()), ("PARTUUID=", n.partuuid.as_ref()), ("LABEL=", n.label.as_ref())].iter().any(
            |(prefix, val)| {
                src.strip_prefix(prefix)
                    .is_some_and(|s| val.is_some_and(|v| v.eq_ignore_ascii_case(s.trim_matches('"'))))
            },
        ) || src == format!("/dev/{}", n.kname)
            || (src.starts_with("/dev/")
                && std::fs::canonicalize(src).is_ok_and(|p| p == Path::new("/dev").join(&n.kname)))
    })
}
fn candidates(raw: &str, fstab: &str) -> Result<Vec<Candidate>> {
    let data: Tree = serde_json::from_str(raw).map_err(|_| BAD)?;
    if !data.blockdevices.iter().any(Node::system_root) {
        return Ok(vec![]);
    }
    let (mut seen, mut duplicates) = (BTreeSet::new(), BTreeSet::new());
    for d in &data.blockdevices {
        d.count_uuids(&mut seen, &mut duplicates)
    }
    let mut output = vec![];
    for disk in &data.blockdevices {
        let Some(seq) = disk.seq.filter(|s| *s > 0) else { continue };
        if disk.kind != "disk"
            || !direct_name(&disk.kname)
            || disk.occupied()
            || disk.system_root()
            || reserved(disk, fstab)
            || disk.children.iter().any(|n| !n.children.is_empty() || reserved(n, fstab))
        {
            continue;
        }
        let Some(hardware) = disk
            .wwn
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or(disk.serial.as_deref())
            .filter(|s| !s.trim().is_empty())
        else {
            continue;
        };
        for n in std::iter::once(disk).chain(&disk.children) {
            if n.fstype.as_deref() != Some("ext4")
                || !n.children.is_empty()
                || n.size == 0
                || (n.kind == "part" && !part_name(&disk.kname, &n.kname))
            {
                continue;
            }
            let Some(uuid) = n.uuid.as_ref().filter(|v| valid_uuid(v) && !duplicates.contains(&v.to_lowercase()))
            else {
                continue;
            };
            use std::fmt::Write;
            let identity = format!("v1|{}|{}|{}|{hardware}", uuid.to_lowercase(), disk.size, n.size);
            let id = Sha256::digest(identity.as_bytes()).iter().fold(String::with_capacity(64), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            });
            let info = Volume {
                id,
                name: n.kname.clone(),
                disk: disk.kname.clone(),
                sequence: seq,
                size: n.size,
                read_only: disk.ro || n.ro,
                standby: disk.rota == Some(true)
                    && matches!(disk.tran.as_deref(), Some("ata" | "sata"))
                    && disk.kname.starts_with("sd")
                    && disk.children.len() <= 1,
            };
            output.push(Candidate { info, uuid: uuid.clone(), mounted: n.mounts().any(|m| m == MOUNT) });
            if output.len() > 64 {
                return Err(BAD.into());
            }
        }
    }
    Ok(output)
}

pub async fn scan(cfg: &AgentConfig) -> Result<Vec<Candidate>> {
    if cfg.fake.is_some() {
        let body =
            read_limited(&cfg.root.join("fake-nas.json")).await.unwrap_or_else(|| r#"{"blockdevices":[]}"#.into());
        return candidates(&body, "");
    }
    let out = run(
        "/usr/bin/lsblk",
        &[
            "--json",
            "--bytes",
            "--tree",
            "--exclude",
            "1,7",
            "--properties-by",
            "udev,none",
            "--output",
            "KNAME,TYPE,SIZE,RO,ROTA,TRAN,FSTYPE,MOUNTPOINTS,UUID,SERIAL,WWN,DISK-SEQ,PARTUUID,LABEL",
        ],
        Duration::from_secs(4),
    )
    .await;
    if !out.ok || out.stdout.len() > 1024 * 1024 {
        return Err(BAD.into());
    }
    let fstab = tokio::fs::read_to_string("/etc/fstab").await.map_err(|_| BAD)?;
    if fstab.lines().filter_map(|l| l.split('#').next()?.split_whitespace().nth(1)).any(|s| s == MOUNT) {
        return Err("固定挂载点已由 fstab 管理".into());
    }
    candidates(&out.stdout, &fstab)
}

#[cfg(target_os = "linux")]
pub fn device(v: &Volume) -> Result<u64> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    if !direct_name(&v.disk) || (v.name != v.disk && !part_name(&v.disk, &v.name)) {
        return Err(BAD.into());
    }
    let base = Path::new("/sys/class/block").join(&v.disk);
    let node = Path::new("/sys/class/block").join(&v.name);
    let dev = std::fs::symlink_metadata(Path::new("/dev").join(&v.name)).map_err(|_| BAD)?;
    let seq = std::fs::read_to_string(base.join("diskseq")).map_err(|_| BAD)?;
    let major_minor = std::fs::read_to_string(node.join("dev")).map_err(|_| BAD)?;
    if !dev.file_type().is_block_device()
        || seq.trim() != v.sequence.to_string()
        || major_minor.trim() != format!("{}:{}", libc::major(dev.rdev()), libc::minor(dev.rdev()))
        || node.join("holders").read_dir().map_err(|_| BAD)?.next().is_some()
        || !node.canonicalize().map_err(|_| BAD)?.starts_with(base.canonicalize().map_err(|_| BAD)?)
    {
        return Err(BAD.into());
    }
    Ok(dev.rdev())
}
#[cfg(not(target_os = "linux"))]
pub fn device(_: &Volume) -> Result<u64> {
    Err(BAD.into())
}

pub async fn verify(cfg: &AgentConfig, v: &Volume) -> Result<String> {
    device(v)?;
    let c = scan(cfg).await?.into_iter().find(|c| c.info == *v && !c.mounted).ok_or(BAD)?;
    let path = format!("/dev/{}", v.name);
    let result = run("/usr/sbin/blkid", &["-p", "-o", "export", &path], Duration::from_secs(5)).await;
    if !result.ok
        || !result.stdout.lines().any(|l| l == "TYPE=ext4")
        || !result.stdout.lines().any(|l| l == format!("UUID={}", c.uuid))
    {
        return Err("文件系统签名、类型或卷身份发生变化".into());
    }
    device(v)?;
    let stable = format!("/dev/disk/by-uuid/{}", c.uuid);
    if std::fs::canonicalize(&stable).map_err(|_| BAD)? != Path::new(&path) {
        return Err(BAD.into());
    }
    Ok(stable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn disk(name: &str) -> Value {
        json!({"kname":name,"type":"disk","size":2147483648u64,"ro":false,"rota":true,"tran":"sata","fstype":"ext4",
            "serial":"test-device","disk-seq":12,"mountpoints":[null],"uuid":"87654321-1234-1234-1234-123456789abc"})
    }
    fn base() -> Value {
        let mut root = disk("sda");
        root["mountpoints"] = json!(["/"]);
        root["uuid"] = json!("12345678-1234-1234-1234-123456789abc");
        json!({"blockdevices":[root,disk("sdb")]})
    }
    #[test]
    fn identity_is_independent_of_device_name_but_not_replacement() {
        let mut data = base();
        let parse = |v: &Value| candidates(&v.to_string(), "").unwrap();
        let s = parse(&data);
        assert_eq!(s.len(), 1);
        assert!(s[0].info.standby);
        data["blockdevices"][1]["kname"] = json!("sdz");
        assert_eq!(parse(&data)[0].info.id, s[0].info.id);
        data["blockdevices"][1]["serial"] = json!("replacement");
        assert_ne!(parse(&data)[0].info.id, s[0].info.id);
        data["blockdevices"][1]["tran"] = json!("usb");
        assert!(!parse(&data)[0].info.standby);
        data["blockdevices"][1]["serial"] = json!(null);
        assert!(parse(&data).is_empty());
    }
    #[test]
    fn missing_root_duplicate_uuid_mounts_and_fstab_exclude_candidates() {
        let invalid = |v: &Value| assert!(candidates(&v.to_string(), "").unwrap().is_empty());
        for p in ["/", "/boot/efi", "[SWAP]", "/mnt/external"] {
            let mut data = base();
            data["blockdevices"][1]["mountpoints"] = json!([p]);
            invalid(&data);
        }
        let mut data = base();
        data["blockdevices"][0]["mountpoints"] = json!(["/boot"]);
        invalid(&data);
        let mut data = base();
        data["blockdevices"].as_array_mut().unwrap().push(disk("sdc"));
        invalid(&data);
        for text in
            ["UUID=87654321-1234-1234-1234-123456789abc /mnt/a ext4 defaults 0 0", "/dev/sdb /srv/b ext4 defaults 0 0"]
        {
            assert!(candidates(&base().to_string(), text).unwrap().is_empty())
        }
        let mut data = base();
        let mut part = disk("sdb1");
        part["type"] = json!("part");
        data["blockdevices"][1]["uuid"] = json!(null);
        data["blockdevices"][1]["children"] = json!([part]);
        assert_eq!(candidates(&data.to_string(), "").unwrap()[0].info.name, "sdb1");
        data["blockdevices"][1]["children"][0]["kname"] = json!("../sda1");
        invalid(&data);
    }
}
