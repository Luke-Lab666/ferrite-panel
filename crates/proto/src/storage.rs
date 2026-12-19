//! 只读存储协议。目标由本次枚举产生，不接受设备路径、挂载路径或工具参数。
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub name: String,
    pub sequence: u64,
}

impl Target {
    pub fn valid(&self) -> bool {
        if self.sequence == 0 || self.name.len() > 24 {
            return false;
        }
        if let Some(suffix) = self.name.strip_prefix("sd") {
            return (1..=4).contains(&suffix.len()) && suffix.bytes().all(|b| b.is_ascii_lowercase());
        }
        let Some((ctrl, ns)) = self.name.strip_prefix("nvme").and_then(|t| t.split_once('n')) else { return false };
        [ctrl, ns].iter().all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            && ns.parse::<u32>().is_ok_and(|v| v > 0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Usage {
    Root,
    Boot,
    Swap,
    System,
    Mounted,
    Unmounted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Space {
    pub total: u64,
    pub used: u64,
    pub available: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Volume {
    pub name: String,
    pub kind: String,
    pub depth: u8,
    pub size: u64,
    pub read_only: bool,
    pub filesystem: Option<String>,
    pub usage: Usage,
    pub space: Option<Space>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Disk {
    pub name: String,
    pub model: Option<String>,
    pub transport: Option<String>,
    pub rotational: Option<bool>,
    pub removable: bool,
    pub read_only: bool,
    pub size: u64,
    pub system: bool,
    pub volumes: Vec<Volume>,
    pub target: Option<Target>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub disks: Vec<Disk>,
    pub root_known: bool,
    pub smartctl: bool,
    pub simulated: bool,
    pub at: i64,
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    Passed,
    Warning,
    Failed,
    Standby,
    Unsupported,
    #[default]
    Unknown,
}

#[derive(Default, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Smart {
    pub health: Health,
    pub celsius: Option<i64>,
    pub hours: Option<u64>,
    pub cycles: Option<u64>,
    pub reallocated: Option<u64>,
    pub pending: Option<u64>,
    pub uncorrectable: Option<u64>,
    pub wear: Option<u64>,
    pub spare: Option<u64>,
    pub media_errors: Option<u64>,
    pub critical_warning: Option<u64>,
    pub at: i64,
    pub simulated: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn target_is_a_whole_drive_and_has_no_command_options() {
        let valid = |name: &str| Target { name: name.into(), sequence: 1 }.valid();
        for n in ["sda", "sdaz", "nvme0n1", "nvme12n2"] {
            assert!(valid(n));
        }
        for n in [
            "",
            "sd",
            "sda1",
            "nvme0n1p2",
            "nvmen1",
            "nvme0n0",
            "loop1",
            "/dev/sda",
            "sd../a",
            "sda\n",
            "sda -s on",
            "--test",
            "dm-1",
        ] {
            assert!(!valid(n));
        }
        assert!(!Target { name: "sda".into(), sequence: 0 }.valid());
        assert!(serde_json::from_str::<Target>(r#"{"name":"sda","sequence":1,"path":"/dev/sda"}"#).is_err());
    }
}
