//! Tailscale 的本地草稿与预览。只保存受管字段，不保存身份或授权链接。
use ferrite_proto::tailscale::{Plan, Prefs};
use serde::{Deserialize, Serialize};
use similar::TextDiff;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub revision: String,
    pub prefs: Prefs,
}
impl Draft {
    pub fn encode(&self) -> Result<String, toml::ser::Error> {
        toml::to_string(self)
    }
    pub fn decode(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }
}

pub fn lan_network(cidr: &str) -> Option<String> {
    let net: ipnet::Ipv4Net = cidr.parse().ok()?;
    Some(net.trunc().to_string())
}

pub fn preview(plan: &Plan) -> Result<String, &'static str> {
    plan.validate()?;
    match plan {
        Plan::Settings { before, after } => {
            let render = |p: &Prefs| {
                format!(
                    "接受 DNS = {}\n接受路由 = {}\n发布网段 = {}\n提供出口 = {}\n使用出口 = {}\n保留本地访问 = {}\n",
                    p.accept_dns,
                    p.accept_routes,
                    p.routes.join(", "),
                    p.advertise_exit,
                    p.exit_node.map(|a| a.to_string()).unwrap_or_else(|| "无".into()),
                    p.allow_lan
                )
            };
            Ok(TextDiff::from_lines(render(before), render(after))
                .unified_diff()
                .header("当前偏好", "应用后")
                .to_string())
        }
        Plan::Service { before, action } => {
            let after = before.after(*action);
            Ok(format!(
                "systemctl {} tailscaled.service\n-运行 = {}，自启 = {}\n+运行 = {}，自启 = {}",
                action.verb(),
                before.running,
                before.enabled,
                after.running,
                after.enabled
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn draft_and_diff() {
        let before = Prefs::default();
        let after = Prefs { routes: vec![lan_network("192.168.1.1/24").unwrap()], ..before.clone() };
        let draft = Draft { revision: "r1".into(), prefs: after.clone() };
        assert_eq!(Draft::decode(&draft.encode().unwrap()).unwrap(), draft);
        let diff = preview(&Plan::Settings { before, after }).unwrap();
        assert!(diff.contains("+发布网段 = 192.168.1.0/24"));
    }
}
