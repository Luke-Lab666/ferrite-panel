//! 只读块设备清单。通过 udev 和内核树识别系统盘，避免 blkid 探测休眠设备。
use crate::{AgentConfig, executor::run, state::now_ms, wan_ops::read_limited};
use ferrite_proto::{
    AgentResponse,
    storage::{Disk, Health, Inventory, Smart, Space, Target, Usage, Volume},
};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeSet, VecDeque},
    path::Path,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

const SMARTCTL: &str = "/usr/sbin/smartctl";
const INVALID: &str = "磁盘清单不完整，请刷新后重试";
const STALE: &str = "磁盘已变化或不支持此项读取，请刷新清单";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
struct Tree {
    blockdevices: Vec<Node>,
}

#[derive(Deserialize)]
struct Node {
    kname: String,
    #[serde(rename = "type")]
    kind: String,
    size: u64,
    ro: bool,
    rm: bool,
    rota: Option<bool>,
    tran: Option<String>,
    model: Option<String>,
    #[serde(rename = "disk-seq")]
    seq: Option<u64>,
    fstype: Option<String>,
    mountpoints: Vec<Option<String>>,
    fssize: Option<u64>,
    fsused: Option<u64>,
    fsavail: Option<u64>,
    #[serde(default)]
    children: Vec<Node>,
}

fn token(v: &str) -> bool {
    (1..=64).contains(&v.len()) && v.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-+".contains(&c))
}

fn usage(n: &Node) -> Usage {
    let paths = || n.mountpoints.iter().flatten().map(String::as_str);
    if paths().any(|p| p == "/") {
        return Usage::Root;
    }
    if paths().any(|p| p == "/boot" || p.starts_with("/boot/")) {
        return Usage::Boot;
    }
    if paths().any(|p| p == "[SWAP]") {
        return Usage::Swap;
    }
    if paths().any(|p| matches!(p, "/usr" | "/var" | "/etc" | "/opt" | "/home" | "/var/lib" | "/var/lib/ferrite")) {
        return Usage::System;
    }
    if paths().any(|p| !p.is_empty()) { Usage::Mounted } else { Usage::Unmounted }
}
fn space(n: &Node) -> Option<Space> {
    let (total, used, available) = (n.fssize?, n.fsused?, n.fsavail?);
    (total > 0 && used.checked_add(available)? <= total).then_some(Space { total, used, available })
}

fn volumes(n: &Node, depth: u8, out: &mut Vec<Volume>, system: &mut bool, root: &mut bool) -> Result<()> {
    if depth > 12 || out.len() >= 256 || !token(&n.kname) || !token(&n.kind) {
        return Err(INVALID);
    }
    let purpose = usage(n);
    *system |= matches!(purpose, Usage::Root | Usage::Boot | Usage::System | Usage::Swap);
    *root |= purpose == Usage::Root;
    if depth > 0 || purpose != Usage::Unmounted || n.fstype.is_some() {
        out.push(Volume {
            name: n.kname.clone(),
            kind: n.kind.clone(),
            depth,
            size: n.size,
            read_only: n.ro,
            filesystem: n.fstype.clone().filter(|s| token(s)),
            usage: purpose,
            space: space(n),
        });
    }
    for child in &n.children {
        volumes(child, depth + 1, out, system, root)?
    }
    Ok(())
}

fn transport(n: &Node, simulated: bool) -> Option<String> {
    let mut value = n.tran.clone().filter(|s| token(s));
    if !simulated && let Ok(p) = std::fs::canonicalize(Path::new("/sys/class/block").join(&n.kname)) {
        let bus = |prefix: &str| {
            p.iter()
                .filter_map(|s| s.to_str()?.strip_prefix(prefix))
                .any(|id| !id.is_empty() && id.bytes().all(|c| c.is_ascii_digit()))
        };
        if bus("usb") {
            value = Some("usb".into())
        } else if bus("ata") {
            value = Some("sata".into())
        } else if bus("nvme") && value.is_none() {
            value = Some("nvme".into())
        }
    }
    value
}

fn inventory(text: &str, simulated: bool, smartctl: bool) -> Result<Inventory> {
    let data: Tree = serde_json::from_str(text).map_err(|_| INVALID)?;
    let mut disks = Vec::new();
    let mut root_known = false;
    let mut names = BTreeSet::new();
    for n in data.blockdevices {
        if n.kind != "disk" || n.size == 0 || ["zram", "ram", "loop", "nbd"].iter().any(|p| n.kname.starts_with(p)) {
            continue;
        }
        if disks.len() >= 64 || !token(&n.kname) || !names.insert(n.kname.clone()) {
            return Err(INVALID);
        }
        let mut system = false;
        let mut parts = Vec::new();
        volumes(&n, 0, &mut parts, &mut system, &mut root_known)?;
        let transport = transport(&n, simulated);
        let target = Target { name: n.kname.clone(), sequence: n.seq.unwrap_or_default() };
        let direct = match transport.as_deref() {
            Some("ata" | "sata") => n.kname.starts_with("sd"),
            Some("nvme") => n.kname.starts_with("nvme"),
            _ => false,
        };
        let model = n
            .model
            .map(|s| s.trim().chars().filter(|c| !c.is_control()).take(80).collect::<String>())
            .filter(|s| !s.is_empty());
        disks.push(Disk {
            name: n.kname,
            model,
            transport,
            rotational: n.rota,
            removable: n.rm,
            read_only: n.ro,
            size: n.size,
            system,
            volumes: parts,
            target: (direct && target.valid()).then_some(target),
        });
    }
    disks.sort_by(|a, b| b.system.cmp(&a.system).then(a.name.cmp(&b.name)));
    Ok(Inventory { disks, root_known, smartctl, simulated, at: now_ms() / 1000 })
}

async fn scan(cfg: &AgentConfig) -> Result<Inventory> {
    if cfg.fake.is_some() {
        let fixture =
            read_limited(&cfg.root.join("fake-disks.json")).await.unwrap_or_else(|| r#"{"blockdevices":[]}"#.into());
        return inventory(&fixture, true, !cfg.fake_flag("fake-no-smartctl"));
    }
    if !cfg!(target_os = "linux") || cfg.root != Path::new("/") {
        return Err("仅支持 Linux 主机");
    }
    let output = run(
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
            "KNAME,TYPE,SIZE,RO,RM,ROTA,TRAN,MODEL,FSTYPE,MOUNTPOINTS,FSAVAIL,FSUSED,FSSIZE,DISK-SEQ",
        ],
        Duration::from_secs(4),
    )
    .await;
    if !output.ok || output.stdout.len() > 1024 * 1024 {
        return Err("无法读取磁盘清单，请核对 Debian 13 的 lsblk");
    }
    inventory(&output.stdout, false, Path::new(SMARTCTL).is_file())
}

// 按当前内核分配的盘序号核对同名热插拔，拒绝分区、设备别名和软链接。
#[cfg(target_os = "linux")]
fn matches_device(target: &Target) -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let check = || {
        let dev = std::fs::symlink_metadata(Path::new("/dev").join(&target.name)).ok()?;
        let root = Path::new("/sys/class/block").join(&target.name);
        let seq = std::fs::read_to_string(root.join("diskseq")).ok()?.trim().parse::<u64>().ok()?;
        let id = std::fs::read_to_string(root.join("dev")).ok()?;
        let kernel = format!("{}:{}", libc::major(dev.rdev()), libc::minor(dev.rdev()));
        Some(
            dev.file_type().is_block_device()
                && seq == target.sequence
                && id.trim() == kernel
                && !root.join("partition").exists(),
        )
    };
    target.valid() && check() == Some(true)
}
#[cfg(not(target_os = "linux"))]
fn matches_device(_: &Target) -> bool {
    false
}

fn attribute(doc: &Value, id: u64, prefix: &str) -> Option<u64> {
    doc["ata_smart_attributes"]["table"]
        .as_array()?
        .iter()
        .find(|a| a["id"] == id && a["name"].as_str().is_some_and(|v| v.starts_with(prefix)))?["raw"]["value"]
        .as_u64()
}

fn parse_smart(text: &str, code: i32, ata: bool) -> Result<Smart> {
    if text.len() > 512 * 1024 || !(0..=255).contains(&code) {
        return Err("健康报告超出限制");
    }
    let doc: Value = serde_json::from_str(text).map_err(|_| "无法解析 SMART 报告")?;
    if doc["smartctl"]["exit_status"] != code {
        return Err("SMART 工具返回状态不一致");
    }
    let mut report = Smart { at: now_ms() / 1000, ..Default::default() };
    // 3 和 5 是 ATA -n 指定的独立退出码，不把休眠、无法判断电源模式当成硬盘故障。
    if ata && matches!(code, 3 | 5) {
        report.health = if code == 3 { Health::Standby } else { Health::Unsupported };
        return Ok(report);
    }
    if code & 3 != 0 {
        return Err("设备不支持读取或已离线，请刷新清单");
    }
    let nvme = &doc["nvme_smart_health_information_log"];
    report.celsius = doc["temperature"]["current"]
        .as_i64()
        .or_else(|| nvme["temperature"].as_i64())
        .filter(|n| (-50..=150).contains(n));
    report.hours = doc["power_on_time"]["hours"].as_u64().or_else(|| nvme["power_on_hours"].as_u64());
    report.cycles = doc["power_cycle_count"].as_u64().or_else(|| nvme["power_cycles"].as_u64());
    if ata {
        report.reallocated = attribute(&doc, 5, "Reallocated_Sector");
        report.pending = attribute(&doc, 197, "Current_Pending_Sector");
        report.uncorrectable = attribute(&doc, 198, "Offline_Uncorrectable");
    } else {
        report.wear = nvme["percentage_used"].as_u64().filter(|n| *n <= 255);
        report.spare = nvme["available_spare"].as_u64().filter(|n| *n <= 100);
        report.media_errors = nvme["media_errors"].as_u64();
        report.critical_warning = nvme["critical_warning"].as_u64();
    }
    let passed = doc["smart_status"]["passed"].as_bool();
    let warning =
        [report.reallocated, report.pending, report.uncorrectable, report.media_errors, report.critical_warning]
            .iter()
            .flatten()
            .any(|n| *n > 0)
            || report.wear.is_some_and(|v| v >= 100)
            || report
                .spare
                .zip(nvme["available_spare_threshold"].as_u64())
                .is_some_and(|(left, threshold)| left < threshold);
    report.health = if passed == Some(false) || code & 0x18 != 0 {
        Health::Failed
    } else if code & 0xe0 != 0 || warning {
        Health::Warning
    } else if code & 4 != 0 || passed.is_none() {
        Health::Unknown
    } else {
        Health::Passed
    };
    Ok(report)
}

async fn read_health(cfg: &AgentConfig, target: &Target) -> Result<Smart> {
    let ata = target.name.starts_with("sd");
    if cfg.fake.is_some() {
        let text = read_limited(&cfg.root.join(format!("fake-smart-{}.json", target.name)))
            .await
            .ok_or("未提供模拟健康报告")?;
        let v: Value = serde_json::from_str(&text).map_err(|_| INVALID)?;
        let code = v["smartctl"]["exit_status"].as_u64().filter(|n| *n < 256).ok_or(INVALID)?;
        let mut report = parse_smart(&text, code as i32, ata)?;
        report.simulated = true;
        return Ok(report);
    }
    if !matches_device(target) {
        return Err(STALE);
    }
    let dev = format!("/dev/{}", target.name);
    let mut args = vec!["-j", "-H", "-A", "-d", if ata { "ata" } else { "nvme" }];
    if ata {
        args.extend(["-n", "standby,3,5"])
    }
    args.push(&dev);
    let result = run(SMARTCTL, &args, Duration::from_secs(8)).await;
    if !matches_device(target) {
        return Err(STALE);
    }
    parse_smart(&result.stdout, result.code.ok_or("SMART 读取超时或工具不可用")?, ata)
}

#[derive(Default)]
pub struct Runtime {
    cache: Mutex<VecDeque<(Target, Instant, Smart)>>,
}
impl Runtime {
    async fn list(&self, cfg: &AgentConfig) -> Result<Inventory> {
        // 限制多标签页同时刷新带来的进程数量。每次刷新仍重新识别拔插。
        let _guard = self.cache.try_lock().map_err(|_| "正在读取磁盘信息，请稍后再试")?;
        scan(cfg).await
    }

    async fn smart(&self, cfg: &AgentConfig, target: Target) -> Result<Smart> {
        if !target.valid() {
            return Err(STALE);
        }
        let mut cache = self.cache.try_lock().map_err(|_| "正在读取另一块磁盘，请稍后再试")?;
        let current = scan(cfg).await?;
        if !current.disks.iter().any(|d| d.target.as_ref() == Some(&target)) {
            return Err(STALE);
        }
        if !current.smartctl {
            return Err("未安装 smartmontools，仍可查看磁盘清单");
        }
        cache.retain(|(_, at, _)| at.elapsed() < Duration::from_secs(30));
        if let Some((_, _, r)) = cache.iter().find(|(t, _, _)| t == &target) {
            return Ok(r.clone());
        }
        let r = read_health(cfg, &target).await?;
        if cache.len() >= 64 {
            cache.pop_front();
        }
        cache.push_back((target, Instant::now(), r.clone()));
        Ok(r)
    }
    pub async fn request(&self, cfg: &AgentConfig, target: Option<Target>) -> AgentResponse {
        let response = match target {
            None => self.list(cfg).await.map(|inventory| AgentResponse::Disks { inventory }),
            Some(t) => self.smart(cfg, t).await.map(|v| AgentResponse::Smart { report: Box::new(v) }),
        };
        response.unwrap_or_else(|message| AgentResponse::Error { message: message.into() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn node(name: &str, kind: &str) -> Value {
        json!({"kname":name,"type":kind,"size":100000,"ro":false,"rm":false,"mountpoints":[null]})
    }

    #[test]
    fn follows_encrypted_root_and_hides_identifiers_and_paths() {
        let mut root = node("dm-1", "lvm");
        root["mountpoints"] = json!(["/", "/home/private-user"]);
        root["fstype"] = json!("ext4");
        root["fsused"] = json!(5000);
        root["fsavail"] = json!(3400);
        root["fssize"] = json!(10000);
        let mut luks = node("dm-0", "crypt");
        luks["children"] = json!([root]);
        let mut part = node("sda2", "part");
        part["children"] = json!([luks]);
        let mut other = node("sda3", "part");
        other["mountpoints"] = json!(["/srv/private-archive"]);
        other["fsused"] = json!(4000);
        other["fsavail"] = json!(3400);
        other["fssize"] = json!(6000);
        let mut drive = node("sda", "disk");
        drive["children"] = json!([part, other]);
        drive["disk-seq"] = json!(13);
        drive["tran"] = json!("sata");
        drive["serial"] = json!("private-serial");
        drive["uuid"] = json!("private-uuid");
        let raw = json!({"blockdevices":[node("loop0","loop"),node("sr0","rom"),drive]}).to_string();
        let r = inventory(&raw, true, true).unwrap();
        assert!(r.root_known && r.disks.len() == 1);
        let d = &r.disks[0];
        assert!(d.system);
        assert_eq!(d.target.as_ref().unwrap().sequence, 13);
        assert_eq!(d.volumes[2].usage, Usage::Root);
        assert_eq!(d.volumes[2].depth, 3);
        assert_eq!(d.volumes[2].space.as_ref().unwrap().available, 3400);
        assert_eq!(d.volumes[3].usage, Usage::Mounted);
        assert!(d.volumes[3].space.is_none());
        assert!(!serde_json::to_string(&r).unwrap().contains("private-"));
    }

    #[test]
    fn boot_and_swap_protect_their_parents_unknown_is_not_empty() {
        let mut nodes = Vec::new();
        for (name, mount, bus) in
            [("sdc", "/mnt/backup", "usb"), ("sdb", "[SWAP]", "sata"), ("vda", "/boot/efi", "virtio")]
        {
            let mut d = node(name, "disk");
            d["mountpoints"] = json!([mount]);
            d["tran"] = json!(bus);
            d["disk-seq"] = json!(4);
            nodes.push(d);
        }
        let r = inventory(&json!({"blockdevices":nodes}).to_string(), true, false).unwrap();
        assert!(!r.root_known && !r.smartctl);
        assert!(r.disks[0].system && r.disks[1].system && !r.disks[2].system);
        assert!(r.disks[1].target.is_none() && r.disks[2].target.is_none());
        let d = node("sda", "disk");
        assert!(inventory(&json!({"blockdevices":[d,d]}).to_string(), true, false).is_err());
        assert!(inventory(&json!({"blockdevices":[node("../sda","disk")]}).to_string(), true, false).is_err());
        assert!(inventory("{}", true, true).is_err());
    }

    #[test]
    fn ata_distinguishes_standby_unknown_and_failing_attributes() {
        let run = |code| {
            parse_smart(
                &json!({"smartctl":{"exit_status":code},"smart_status":{"passed":true},
            "temperature":{"current":35},"power_on_time":{"hours":200},"power_cycle_count":15,
            "serial_number":"fixture-secret"})
                .to_string(),
                code,
                true,
            )
        };
        for (code, expected) in [
            (0, Health::Passed),
            (3, Health::Standby),
            (5, Health::Unsupported),
            (4, Health::Unknown),
            (8, Health::Failed),
            (16, Health::Failed),
            (32, Health::Warning),
            (128, Health::Warning),
        ] {
            let v = run(code).unwrap();
            assert_eq!(v.health, expected);
            assert_eq!(v.celsius, if code == 3 || code == 5 { None } else { Some(35) });
            assert!(!serde_json::to_string(&v).unwrap().contains("fixture-secret"));
        }
        assert!(run(2).is_err());
        let mut v = json!({"smartctl":{"exit_status":0},"smart_status":{"passed":true},"ata_smart_attributes":{"table":[
          {"id":5,"name":"Other_Vendor_Field","raw":{"value":999}},{"id":197,"name":"Current_Pending_Sector","raw":{"value":3}},
          {"id":198,"name":"Offline_Uncorrectable","raw":{"value":0}}]}});
        let report = parse_smart(&v.to_string(), 0, true).unwrap();
        assert_eq!(
            (report.health, report.reallocated, report.pending, report.uncorrectable),
            (Health::Warning, None, Some(3), Some(0))
        );
        v["smart_status"]["passed"] = json!(false);
        assert_eq!(parse_smart(&v.to_string(), 0, true).unwrap().health, Health::Failed);
    }

    #[test]
    fn nvme_status_requires_explicit_pass_and_valid_metrics() {
        let mut v = json!({"smartctl":{"exit_status":0},"nvme_smart_health_information_log":{
            "percentage_used":99,"temperature":999,"available_spare":90,"available_spare_threshold":10,"media_errors":0,"critical_warning":0}});
        let parse = |v: &Value| parse_smart(&v.to_string(), 0, false).unwrap();
        assert_eq!(parse(&v).health, Health::Unknown);
        v["smart_status"] = json!({"passed":true});
        assert_eq!(parse(&v).health, Health::Passed);
        assert!(parse(&v).celsius.is_none());
        for (field, value) in
            [("percentage_used", 102), ("critical_warning", 1), ("media_errors", 2), ("available_spare", 5)]
        {
            let mut w = v.clone();
            w["nvme_smart_health_information_log"][field] = json!(value);
            assert_eq!(parse(&w).health, Health::Warning);
        }
        assert!(parse_smart("bad", 0, false).is_err());
        assert!(parse_smart(&v.to_string(), 4, false).is_err());
        assert!(parse_smart(&v.to_string(), 3, false).is_err());
    }
}
