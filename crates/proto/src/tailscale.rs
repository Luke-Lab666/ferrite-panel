//! 只描述 Ferrite 可管理的偏好，不传原始状态、密钥、命令行或服务名。
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Prefs {
    pub accept_dns: bool,
    pub accept_routes: bool,
    pub routes: Vec<String>,
    pub advertise_exit: bool,
    pub exit_node: Option<IpAddr>,
    pub allow_lan: bool,
}

pub fn is_tail_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.octets()[0] == 100 && (64..128).contains(&a.octets()[1]),
        IpAddr::V6(a) => {
            a.to_ipv4_mapped().map_or_else(|| a.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0], |v| is_tail_ip(v.into()))
        }
    }
}

impl Prefs {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.routes.len() > 64 {
            return Err("最多发布 64 个网段");
        }
        for (i, r) in self.routes.iter().enumerate() {
            let n: IpNet = r.parse().map_err(|_| "请使用 IPv4 或 IPv6 的 CIDR 网段")?;
            let a = n.addr();
            if n.prefix_len() == 0
                || n.network() != a
                || n.to_string() != *r
                || a.is_unspecified()
                || a.is_loopback()
                || a.is_multicast()
                || is_tail_ip(a)
                || self.routes[..i].contains(r)
            {
                return Err("网段须为规范、非重复的网络地址，不能发布默认路由、回环、组播或 Tailscale 地址");
            }
        }
        if self.exit_node.is_some_and(|a| !is_tail_ip(a)) {
            return Err("请从可用出口节点中选择");
        }
        if self.exit_node.is_some() && self.advertise_exit {
            return Err("不能同时提供和使用出口节点");
        }
        if self.allow_lan && self.exit_node.is_none() {
            return Err("允许访问本地网络需要先选择出口节点");
        }
        Ok(())
    }

    /// 前后状态都必须校验，回滚也只改本次涉及的字段。
    pub fn delta(&self, next: &Self) -> Result<Vec<String>, &'static str> {
        self.validate()?;
        next.validate()?;
        let mut out = Vec::new();
        if self.accept_dns != next.accept_dns {
            out.push(format!("--accept-dns={}", next.accept_dns));
        }
        if self.accept_routes != next.accept_routes {
            out.push(format!("--accept-routes={}", next.accept_routes));
        }
        if self.routes != next.routes {
            out.push(format!("--advertise-routes={}", next.routes.join(",")));
        }
        if self.advertise_exit != next.advertise_exit {
            out.push(format!("--advertise-exit-node={}", next.advertise_exit));
        }
        if self.exit_node != next.exit_node {
            out.push(format!("--exit-node={}", next.exit_node.map(|a| a.to_string()).unwrap_or_default()));
        }
        if self.allow_lan != next.allow_lan {
            out.push(format!("--exit-node-allow-lan-access={}", next.allow_lan));
        }
        Ok(out)
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Enable,
    Disable,
}

impl ServiceAction {
    pub fn verb(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Enable => "enable",
            Self::Disable => "disable",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub running: bool,
    pub enabled: bool,
}

impl Service {
    pub fn after(mut self, action: ServiceAction) -> Self {
        match action {
            ServiceAction::Start | ServiceAction::Restart => self.running = true,
            ServiceAction::Stop => self.running = false,
            ServiceAction::Enable => self.enabled = true,
            ServiceAction::Disable => self.enabled = false,
        }
        self
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Plan {
    Settings { before: Prefs, after: Prefs },
    Service { before: Service, action: ServiceAction },
}

impl Plan {
    pub fn validate(&self) -> Result<(), &'static str> {
        match self {
            Self::Settings { before, after } if before.delta(after)?.is_empty() => Err("设置没有变化"),
            Self::Service { before, action: ServiceAction::Restart } if !before.running => {
                Err("服务未运行，请使用启动")
            }
            Self::Service { before, action }
                if *action != ServiceAction::Restart && *before == before.after(*action) =>
            {
                Err("服务已经处于目标状态")
            }
            _ => Ok(()),
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Link {
    Direct,
    Derp,
    PeerRelay,
    Offline,
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Peer {
    pub name: String,
    pub os: String,
    pub ips: Vec<IpAddr>,
    pub online: Option<bool>,
    pub last_seen: Option<String>,
    pub link: Link,
    pub exit_option: bool,
    pub selected: bool,
}

#[derive(Clone, Default, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    pub installed: bool,
    pub service: Option<Service>,
    pub version: String,
    pub backend: String,
    pub local: Option<Peer>,
    pub peers: Vec<Peer>,
    pub prefs: Option<Prefs>,
    pub approved: Option<Vec<String>>,
    pub exit_approved: Option<bool>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Account {
    Login,
    Logout,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incremental_and_reversible() {
        let a = Prefs { accept_dns: true, routes: vec!["192.168.1.0/24".into()], ..Default::default() };
        let b = Prefs { routes: vec![], ..a.clone() };
        assert_eq!(a.delta(&b).unwrap(), ["--advertise-routes="]);
        assert_eq!(b.delta(&a).unwrap(), ["--advertise-routes=192.168.1.0/24"]);
        assert!(Plan::Settings { before: a.clone(), after: a }.validate().is_err());
    }
    #[test]
    fn closed_arguments() {
        for r in [
            "--reset",
            "0.0.0.0/0",
            "::/0",
            "192.168.0.1/24",
            "10.0.0.0/8,::/0",
            "100.64.0.0/10",
            "127.0.0.1/32",
            "10.0.0.0/8\n--reset",
        ] {
            assert!(Prefs { routes: vec![r.into()], ..Default::default() }.validate().is_err(), "{r}");
        }
        assert!(is_tail_ip("::ffff:100.80.0.1".parse().unwrap()));
        assert!(is_tail_ip("fd7a:115c:a1e0::123".parse().unwrap()));
        assert!(serde_json::from_str::<ServiceAction>("\"reload\"").is_err());
        let p = Prefs { exit_node: Some("100.100.1.3".parse().unwrap()), advertise_exit: true, ..Default::default() };
        assert!(p.validate().is_err());
    }
}
