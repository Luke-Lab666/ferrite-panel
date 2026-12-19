//! 只在本地临时目录用模拟 agent 输出固定样例，真实网络实验另行确认。
use ferrite_agent::{config::test_config, state::SharedState, validate};
use ferrite_proto::{
    AgentResponse,
    firewall::{FirewallSpec, render},
    guest::{Config, Plan},
};
use std::{collections::BTreeMap, fs};

#[tokio::main]
async fn main() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let state = SharedState::load(cfg).await;
    let c = Config {
        port: "lan0".into(),
        wan: "wan0".into(),
        vlan: 33,
        gateway: "192.168.77.1".parse().unwrap(),
        prefix: 24,
        start: "192.168.77.20".parse().unwrap(),
        end: "192.168.77.50".parse().unwrap(),
        dns: "1.1.1.1".parse().unwrap(),
    };
    let plan = Plan { before: None, after: Some(c) };
    let AgentResponse::Applied { change_id, .. } = state.apply(validate::Plan::Guest(plan), 1).await else {
        panic!("模拟执行失败")
    };
    let mut result = BTreeMap::new();
    for path in [
        "etc/ferrite/guest.nft",
        "etc/ferrite/guest-dhcp.conf",
        "etc/systemd/system/ferrite-guest-link.service",
        "etc/systemd/system/ferrite-guest.service",
        "etc/systemd/network/09-ferrite-guest.network",
    ] {
        result.insert(path.rsplit('/').next().unwrap(), fs::read_to_string(dir.path().join(path)).unwrap());
    }
    state.rollback_now(change_id, None).await.unwrap();
    let fw = FirewallSpec { traffic_wan: Some("wan0".into()), ipv6: true, ..Default::default() };
    result.insert("main.nft", render(&fw));
    println!("{}", serde_json::to_string(&result).unwrap());
}
