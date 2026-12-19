//! Docker 只传递结构化意图。没有宿主路径、命令、任意环境变量或 Engine 请求入口。
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub fn name(s: &str) -> bool {
    (1..=30).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.ends_with('-')
}
pub fn id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
/// 只允许 Docker Hub 的公开仓库和显式标签，拒绝 registry、URL、查询参数及转义。
pub fn image(s: &str) -> bool {
    let Some((repo, tag)) = s.split_once(':') else { return false };
    let word = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
            && !s.contains("..")
    };
    word(tag)
        && repo.split('/').count() <= 2
        && !repo.contains('.')
        && repo.split('/').all(|s| word(s) && s != "localhost" && s == s.to_ascii_lowercase())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct App {
    pub image: String,
    pub digest: String,
    pub running: bool,
    pub revision: u32,
    pub network: String,
    pub port: u16,
    pub target: u16,
    pub volume: String,
    pub mount: String,
    pub memory: u32,
    pub cpu: u16,
    pub restart: bool,
    pub environment: BTreeMap<String, String>,
    /// 加固运行：只读根文件系统（/tmp、/run 为内存盘）并以 nobody（65534）运行。
    /// 镜像需支持非 root，数据卷需对该用户可写，所以默认关闭。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hardened: bool,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub services: BTreeMap<String, App>,
}
impl Config {
    pub fn validate(&self) -> Result<(), &'static str> {
        let mut ports = BTreeSet::new();
        let mut volumes = BTreeSet::new();
        let mut memory = 0;
        let mut cpu = 0;
        if self.services.len() > 12 {
            return Err("最多管理 12 个服务");
        }
        for (key, a) in &self.services {
            if !name(key) || !image(&a.image) || !id(&a.digest) {
                return Err("请核对服务名和本地镜像版本");
            }
            if !name(&a.network) || a.network == "host" {
                return Err("请选择独立网络或关闭联网");
            }
            if (a.port == 0) != (a.target == 0)
                || (a.port != 0 && (!(10000..=60999).contains(&a.port) || !ports.insert(a.port) || a.network == "none"))
            {
                return Err("请使用不重复的 10000～60999 TCP 端口，或将两端设为 0");
            }
            if !(64..=1024).contains(&a.memory) || !(5..=100).contains(&a.cpu) {
                return Err("单个应用限 64～1024 MiB 和 5～100% 单核");
            }
            cpu += a.cpu;
            memory += a.memory;
            if a.volume.is_empty() && !a.mount.is_empty()
                || !a.volume.is_empty()
                    && (!name(&a.volume)
                        || !volumes.insert(&a.volume)
                        || !matches!(
                            a.mount.as_str(),
                            "/data"
                                | "/config"
                                | "/app/data"
                                | "/var/lib/data"
                                | "/srv"
                                | "/usr/share/nginx/html"
                                | "/pastebin"
                                | "/app/backend/data"
                                | "/home/node/.n8n"
                        ))
            {
                return Err("每个服务限一个独占命名卷，请选择受支持的容器目录");
            }
            for (k, v) in &a.environment {
                let ok = match k.as_str() {
                    "TZ" => matches!(
                        v.as_str(),
                        "Asia/Shanghai" | "Asia/Tokyo" | "UTC" | "Europe/London" | "America/New_York"
                    ),
                    "LANG" => matches!(v.as_str(), "C" | "C.UTF-8" | "zh_CN.UTF-8" | "en_US.UTF-8"),
                    "LOG_LEVEL" => matches!(v.as_str(), "warn" | "info" | "error"),
                    _ => false,
                };
                if !ok {
                    return Err("环境变量仅限预设时区、语言和日志等级");
                }
            }
        }
        if memory > 3072 || cpu > 200 {
            return Err("为路由保留资源，应用合计不得超过 3 GiB 和 2 核");
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub before: Config,
    pub after: Config,
    pub lan: Option<std::net::Ipv4Addr>,
    pub epoch: u64,
}
impl Plan {
    pub fn changes(&self) -> Vec<String> {
        self.before
            .services
            .keys()
            .chain(self.after.services.keys())
            .filter(|k| self.before.services.get(*k) != self.after.services.get(*k))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        self.before.validate()?;
        self.after.validate()?;
        if !(1..=4).contains(&self.changes().len()) {
            return Err("每次请变更 1～4 个服务");
        }
        if self.after.services.values().any(|a| a.port != 0) && !self.lan.is_some_and(|ip| ip.is_private()) {
            return Err("发布端口需要已核实的主网私有 IPv4 地址");
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    pub config: Config,
    pub previous: Option<Config>,
    pub version: Option<String>,
    pub lan: Option<std::net::Ipv4Addr>,
    pub epoch: u64,
    pub simulated: bool,
    pub containers: Vec<Container>,
    pub images: Vec<Image>,
    pub networks: Vec<Resource>,
    pub volumes: Vec<Resource>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub managed: bool,
    pub unhealthy: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Image {
    pub digest: String,
    pub tag: String,
    pub bytes: u64,
    pub owned: bool,
    pub used: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Resource {
    pub name: String,
    pub managed: bool,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Sample {
    pub cpu: Option<u64>,
    pub memory: u64,
    pub limit: u64,
    pub rx: u64,
    pub tx: u64,
    pub read: u64,
    pub write: u64,
    pub logs: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Diagnostic {
    Identity,
    Uptime,
    Disk,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Pull { tag: String },
    RemoveImage { tag: String, digest: String },
    Restart { container: String },
    Terminal { container: String, command: Diagnostic },
    CopyVolume { source: String, destination: String },
    RemoveNetwork { name: String },
}
impl Action {
    pub fn valid(&self) -> bool {
        match self {
            Self::Pull { tag } => image(tag),
            Self::RemoveImage { tag, digest } => image(tag) && id(digest),
            Self::Restart { container } | Self::Terminal { container, .. } => id(container),
            Self::CopyVolume { source, destination } => name(source) && name(destination) && source != destination,
            Self::RemoveNetwork { name: n } => name(n),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_inputs() {
        for s in [
            "registry.local/p:x",
            "other:5000/name:tag",
            "https://foo/app:x",
            "repo",
            "../name:t",
            "local/a:q?b",
            "a:b%20",
            "localhost/a:v",
        ] {
            assert!(!image(s), "{s}")
        }
        assert!(image("library/nginx:1.27-alpine"));
        for s in ["-n", "/tmp", "../x", "/run/docker.sock", "abc?", "a\n"] {
            assert!(!name(s))
        }
        assert!(serde_json::from_str::<Action>(r#"{"action":"terminal","container":"a","command":"sh"}"#).is_err());
        assert!(serde_json::from_str::<Action>(r#"{"action":"pull","tag":"redis:7","url":"test"}"#).is_err());
    }
}
