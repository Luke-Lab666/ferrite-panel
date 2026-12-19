//! 单个受管数据卷。挂载点、服务、共享目录和命令均由 agent 固定。
use serde::{Deserialize, Serialize};

pub const MOUNT: &str = "/srv/ferrite/data";
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    #[default]
    Off,
    Read,
    Write,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub volume: Option<String>,
    pub writable: bool,
    pub auto_mount: bool,
    pub idle_minutes: u16,
    pub files: Access,
    pub user: String,
    pub time_machine_gib: u32,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Volume {
    pub id: String,
    pub name: String,
    pub disk: String,
    pub sequence: u64,
    pub size: u64,
    pub read_only: bool,
    pub standby: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub config: Config,
    pub volumes: Vec<Volume>,
    pub mounted: bool,
    pub sharing: bool,
    pub lan: Option<String>,
    pub samba: bool,
    pub fruit: bool,
    pub hdparm: bool,
    pub simulated: bool,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub before: Config,
    pub after: Config,
    pub target: Option<Volume>,
    pub lan: Option<String>,
    pub mounted: bool,
    pub sharing: bool,
}
type Result<T> = std::result::Result<T, &'static str>;

impl Config {
    pub fn shares(&self) -> bool {
        self.files != Access::Off || self.time_machine_gib > 0
    }
    pub fn validate(&self) -> Result<()> {
        let Some(id) = self.volume.as_ref() else {
            return if self == &Self::default() { Ok(()) } else { Err("卸载时请同时关闭共享和休眠") };
        };
        if id.len() != 64 || !id.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
            return Err("请重新选择数据卷");
        }
        if !matches!(self.idle_minutes, 0 | 10 | 30 | 60 | 120) {
            return Err("请选择支持的空闲时长");
        }
        if self.shares() {
            if !self.writable {
                return Err("需要可写挂载才能使用独立共享目录");
            }
            if !(1..=32).contains(&self.user.len())
                || !self.user.as_bytes()[0].is_ascii_lowercase()
                || !self.user.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
                || matches!(self.user.as_str(), "root" | "nobody" | "ferrite" | "guest")
            {
                return Err("请使用已有普通 Samba 账号，限小写字母、数字、下划线和短横线");
            }
            if self.time_machine_gib > 1048576 {
                return Err("Time Machine 容量过大");
            }
        } else if !self.user.is_empty() {
            return Err("关闭共享后请清空账号");
        }
        Ok(())
    }
}
impl Status {
    pub fn plan(&self, after: Config) -> Result<Plan> {
        let id = after.volume.as_ref().or(self.config.volume.as_ref());
        let plan = Plan {
            before: self.config.clone(),
            target: self.volumes.iter().find(|v| Some(&v.id) == id).cloned(),
            lan: if after.shares() { self.lan.clone() } else { None },
            after,
            mounted: self.mounted,
            sharing: self.sharing,
        };
        plan.validate()?;
        Ok(plan)
    }
}
impl Plan {
    pub fn validate(&self) -> Result<()> {
        self.before.validate()?;
        self.after.validate()?;
        if self.before == self.after
            && (self.after.volume.is_none() || (self.mounted && self.sharing == self.after.shares()))
        {
            return Err("没有需要应用的修改");
        }
        let Some(id) = &self.after.volume else { return Ok(()) };
        if self.before.volume.is_some()
            && (self.before.volume != self.after.volume || self.before.writable != self.after.writable)
        {
            return Err("请先卸载原数据卷，再换盘或更改挂载读写模式");
        }
        let vol =
            self.target.as_ref().filter(|v| &v.id == id && v.sequence != 0).ok_or("数据卷不可用，请刷新并核对设备")?;
        if self.after.writable && vol.read_only {
            return Err("设备只读，不能请求写入");
        }
        if self.after.idle_minutes != 0 && !vol.standby {
            return Err("仅独占的直连 SATA 机械盘支持空闲休眠");
        }
        if self.after.shares() {
            if !self.mounted && !self.before.shares() {
                return Err("请先单独挂载并确认数据卷，再启用共享");
            }
            if u64::from(self.after.time_machine_gib) * 1024 * 1024 * 1024 > vol.size {
                return Err("Time Machine 声明容量超出卷容量");
            }
            let lan = crate::routing::lan_address(self.lan.as_deref().ok_or("请先确认主网地址")?)?;
            if !lan.addr().is_private() {
                return Err("共享只允许私有 IPv4 主网");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_paths_injection_and_inconsistent_settings() {
        let mut c = Config {
            volume: Some("a".repeat(64)),
            writable: true,
            user: "tester".into(),
            files: Access::Read,
            ..Default::default()
        };
        assert!(c.validate().is_ok());
        for u in ["root", "nobody", "ferrite", "-x", "../d", "a\npath", "a b", "a%S", "@staff", ""] {
            c.user = u.into();
            assert!(c.validate().is_err())
        }
        c.user = "tester".into();
        c.writable = false;
        assert!(c.validate().is_err());
        c.writable = true;
        c.volume = Some("/dev/sda".into());
        assert!(c.validate().is_err());
        assert!(serde_json::from_str::<Config>(r#"{"volume":null,"path":"/tmp"}"#).is_err());
    }
}
