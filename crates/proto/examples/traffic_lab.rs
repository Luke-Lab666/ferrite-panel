//! 只生成隔离实验用规则，交给 scripts/vm-lab/traffic-netns.sh 在空网络命名空间验证。
use ferrite_proto::firewall::{FirewallSpec, FwProto, OpenPort, PortForward, check_spec, render, self_check};
fn main() {
    let mut spec = FirewallSpec { traffic_wan: Some("wan0".into()), ipv6: true, ..Default::default() };
    if std::env::args().nth(1).as_deref() == Some("--rule-stats") {
        spec.rule_stats = true;
        spec.force_dns = true;
        spec.force_dns_v6 = Some("fd00:1:2:3::1".parse().unwrap());
        spec.forward_ifaces = vec!["br-*".into()];
        spec.forward_dns = true;
        spec.open_ports = vec![OpenPort { proto: FwProto::Udp, port: 41001 }, OpenPort { proto: FwProto::Udp, port: 41002 }];
        spec.forwards.push(PortForward {
            proto: FwProto::Udp, external_port: 42000, internal_ip: "192.0.2.2".parse().unwrap(), internal_port: 42001,
        });
    }
    check_spec(&spec).unwrap();
    let rules = render(&spec);
    self_check(&rules).unwrap();
    print!("{rules}");
}
