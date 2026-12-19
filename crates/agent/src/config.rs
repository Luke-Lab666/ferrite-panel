//! agent 运行配置：真实路径前缀、谁可以连接、是否为开发用的假执行模式等。

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use ferrite_proto::{DEFAULT_AGENT_SOCKET, DEFAULT_ROLLBACK_SECS, ManagedFile};

/// 开发/测试用的假执行模式：不跑任何真实命令（networkctl、systemctl、pppd 都不碰），
/// 只把“本来要执行的动作”记到 `<root>/fake-actions.log`；文件写入照常发生，但落在临时目录里。
/// 只允许在 root 不是 "/" 时启用，从根上杜绝在真实系统上“假装成功”。
///
/// 想演示失败分支时，在临时 root 下放哨兵文件即可（无需重启 agent）：
/// - `<root>/fake-preflight-fail`：预检报告失败
/// - `<root>/fake-health-fail`：应用后健康检查报告失败
/// - `<root>/fake-inbound-ifaces`：每行一个网卡名，模拟“这些网卡上有入站连接”（防火墙防锁死预检）
/// - `<root>/fake-nft-live`：假的“内核里的 inet ferrite 表”（防火墙应用/回滚会读写它）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fake;

#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// 所有受控路径的前缀。生产环境固定是 "/"；开发/测试指向临时目录，绝不碰真实系统文件。
    pub root: PathBuf,
    /// 持久化状态目录（待确认变更、最近一次结局）
    pub state_dir: PathBuf,
    /// 预检时存放候选配置的临时目录（仅 root 可读）
    pub run_dir: PathBuf,
    /// 未确认变更的回滚时限
    pub rollback_after: Duration,
    /// networkd 接口进入 configured 状态的最长等待
    pub link_timeout: Duration,
    /// PPPoE 拨号拿到 IP 的最长等待
    pub pppoe_timeout: Duration,
    pub fake: Option<Fake>,
    pub socket_path: PathBuf,
    /// 允许连接的 uid（root 永远允许）。生产环境应设为 panel 进程的用户。
    pub allowed_uids: Vec<u32>,
    /// socket 文件的属组（`FERRITE_AGENT_SOCKET_GID`）。设了就是 root:该组 0660，没设是 0666；
    /// 两种情况下真正的身份校验都在每条连接的 peer_cred 上
    pub socket_gid: Option<u32>,
    /// DNS“跟随 WAN”时，检查 WAN 上游 DNS 是否变化的间隔
    pub dns_sync_interval: Duration,
}

pub const UNIT_NAME: &str = "ferrite-pppoe.service";

/// PPPoE 拨号服务的 unit 文件内容：写死在 agent 里，不接受 panel 传入，
/// 否则谁能改 unit 的 ExecStart，谁就能以 root 执行任意程序。
pub const PPPOE_UNIT: &str = "# 由 Ferrite agent 生成，请勿手工修改
[Unit]
Description=Ferrite WAN PPPoE 拨号
After=systemd-networkd.service
Wants=systemd-networkd.service

[Service]
Type=simple
ExecStart=/usr/sbin/pppd call ferrite-wan nodetach
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
";

pub const DNSMASQ_UNIT_NAME: &str = "ferrite-dnsmasq.service";

/// 系统日志服务（只重启它，不改它的 unit）
pub const JOURNALD_UNIT_NAME: &str = "systemd-journald.service";

/// 防火墙：规则文件、开机打开转发的 sysctl 配置、开机加载规则的服务——都是写死的真实路径。
pub const FIREWALL_RULES: &str = "/etc/ferrite/firewall.nft";
pub const FIREWALL_SYSCTL: &str = "/etc/sysctl.d/90-ferrite-forward.conf";
pub const FIREWALL_UNIT_NAME: &str = "ferrite-firewall.service";
pub const IP_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
pub const IP6_FORWARD: &str = "/proc/sys/net/ipv6/conf/all/forwarding";

/// 开机加载防火墙规则：网络起来之前（network-pre.target）加载；排在系统 nftables.service 之后，
/// 因为 Debian 自带的 /etc/nftables.conf 第一行是 `flush ruleset`，排在它前面会被清掉。
/// 运行中的应用不经过这个服务（agent 直接 `nft -f`），它只管开机。
pub const FIREWALL_UNIT: &str = "# 由 Ferrite agent 生成，请勿手工修改
[Unit]
Description=Ferrite 防火墙规则（nftables）
DefaultDependencies=no
Wants=network-pre.target
Before=network-pre.target shutdown.target
After=local-fs.target nftables.service
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/ferrite/firewall.nft

[Install]
WantedBy=sysinit.target
";

/// LAN DHCP 服务（dnsmasq）的配置文件、租约文件：写死的真实路径。
pub const DNSMASQ_CONF: &str = "/etc/ferrite/dnsmasq-lan.conf";
pub const DNSMASQ_LEASES: &str = "/var/lib/misc/ferrite-dnsmasq.leases";

/// LAN 的 DHCP 和 DNS 模块的 DNS 共用这一个 dnsmasq 进程，各管一个配置文件：
/// - `dnsmasq-lan.conf`（LAN 模块）：DHCP；不写 `port`；
/// - `dnsmasq-dns.conf`（DNS 模块）：唯一的 `port` 行（DNS 关闭时 `port=0`）。dnsmasq 不允许同一个关键字出现两次，
///   所以 `port` 只能在一个文件里。这个文件不存在时 `--test` 失败、服务不启动——绝不会意外在 53 端口开 DNS。
pub const DNS_CONF: &str = "/etc/ferrite/dnsmasq-dns.conf";
/// 跟随 WAN 时的备用上游（`nameserver IP` 行），由 DNS 模块写入、上游同步任务读取
pub const DNS_FALLBACK: &str = "/etc/ferrite/dns-fallback.conf";

/// LAN DHCP / DNS 服务的 unit：同样写死在 agent 里。
/// - `--conf-file` 只读 Ferrite 自己的配置，不读系统的 /etc/dnsmasq.conf，不和系统可能装的 dnsmasq 冲突；
/// - 租约文件、pid 文件放在命令行里写死，配置文件白名单里就不必（也不允许）出现这些路径；
/// - 启动前先 `--test` 一遍，配置有语法错误就不启动。
pub const DNSMASQ_UNIT: &str = "# 由 Ferrite agent 生成，请勿手工修改
[Unit]
Description=Ferrite LAN DHCP / DNS 服务（dnsmasq）
After=systemd-networkd.service
Wants=systemd-networkd.service

[Service]
Type=simple
ExecStartPre=/usr/sbin/dnsmasq --test --conf-file=/etc/ferrite/dnsmasq-lan.conf --conf-file=/etc/ferrite/dnsmasq-dns.conf
ExecStart=/usr/sbin/dnsmasq --keep-in-foreground --conf-file=/etc/ferrite/dnsmasq-lan.conf --conf-file=/etc/ferrite/dnsmasq-dns.conf --dhcp-leasefile=/var/lib/misc/ferrite-dnsmasq.leases --pid-file=/run/ferrite-dnsmasq.pid
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
";

/// IPv6：Ferrite 自己的 radvd 服务（局域网里**只有它**发 RA）。unit 同样写死在 agent 里，
/// 配置文件路径写死在命令行；`IgnoreIfMissing` 在配置里，开机时 br-lan 还没起来也不会退出。
pub const RADVD_UNIT_NAME: &str = "ferrite-radvd.service";
pub const RADVD_CONF: &str = "/etc/ferrite/radvd.conf";
pub const RADVD_UNIT: &str = "# 由 Ferrite agent 生成，请勿手工修改
[Unit]
Description=Ferrite LAN IPv6 路由通告（radvd）
After=systemd-networkd.service
Wants=systemd-networkd.service

[Service]
Type=simple
ExecStartPre=/usr/sbin/radvd --configtest -C /etc/ferrite/radvd.conf
ExecStart=/usr/sbin/radvd --nodaemon -C /etc/ferrite/radvd.conf --pidfile /run/ferrite-radvd.pid
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
";
/// networkd：PPPoE 时 WAN 的 IPv6 配置是独立文件（排在 WAN 模块那份前面）；DHCP 网卡时是 WAN 那份的 drop-in
pub const IPV6_WAN_NETWORK: &str = "/etc/systemd/network/05-ferrite-wan-ipv6.network";
pub const IPV6_WAN_DROPIN: &str = "/etc/systemd/network/10-ferrite-wan.network.d/20-ferrite-ipv6.conf";
pub const IPV6_LAN_DROPIN: &str = "/etc/systemd/network/21-ferrite-lan-bridge.network.d/20-ferrite-ipv6.conf";
/// PPPoE 拨号服务加 `+ipv6`：用 drop-in，不改 WAN 模块那份 unit
pub const IPV6_PPPOE_DROPIN: &str = "/etc/systemd/system/ferrite-pppoe.service.d/20-ferrite-ipv6.conf";
pub const IPV6_PPPOE_DROPIN_TEXT: &str = "# 由 Ferrite agent 生成，请勿手工修改\n[Service]\nExecStart=\nExecStart=/usr/sbin/pppd call ferrite-wan nodetach +ipv6\n";

pub fn current_euid() -> u32 {
    // SAFETY: geteuid 没有前置条件，总是成功
    unsafe { libc::geteuid() }
}

impl AgentConfig {
    /// 从环境变量加载；没设置的都是生产默认值。
    pub fn from_env() -> Self {
        let root = std::env::var("FERRITE_AGENT_ROOT").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from("/"));
        let socket_path = std::env::var("FERRITE_AGENT_SOCKET")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(DEFAULT_AGENT_SOCKET));
        let rollback_after = std::env::var("FERRITE_AGENT_ROLLBACK_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .map(Duration::from_secs)
            .unwrap_or(Duration::from_secs(DEFAULT_ROLLBACK_SECS));
        let fake = std::env::var("FERRITE_AGENT_FAKE").is_ok_and(|v| v == "1").then_some(Fake);

        let mut allowed_uids: Vec<u32> = std::env::var("FERRITE_AGENT_ALLOWED_UID")
            .unwrap_or_default()
            .split(',')
            .filter_map(|s| s.trim().parse().ok())
            .collect();
        // 开发模式（root 指向临时目录）下，允许启动 agent 的这个用户自己连接
        if root != Path::new("/") {
            allowed_uids.push(current_euid());
        }

        Self {
            state_dir: root.join("var/lib/ferrite"),
            run_dir: root.join("run/ferrite/preflight"),
            root,
            rollback_after,
            dns_sync_interval: Duration::from_secs(3),
            link_timeout: Duration::from_secs(20),
            pppoe_timeout: Duration::from_secs(30),
            fake,
            socket_path,
            allowed_uids,
            socket_gid: std::env::var("FERRITE_AGENT_SOCKET_GID").ok().and_then(|v| v.trim().parse().ok()),
        }
    }

    /// 启动前的安全自检：返回 Err 时 agent 拒绝启动。
    pub fn sanity_check(&self) -> Result<(), String> {
        let real_root = self.root == Path::new("/");
        if real_root && self.fake.is_some() {
            return Err(
                "FERRITE_AGENT_FAKE=1 只能和 FERRITE_AGENT_ROOT（临时目录）一起用，不能在真实系统上假装执行".into()
            );
        }
        if real_root && current_euid() != 0 {
            return Err("agent 需要以 root 运行（或设置 FERRITE_AGENT_ROOT 指向临时目录做开发测试）".into());
        }
        Ok(())
    }

    pub(crate) fn join(&self, absolute: &str) -> PathBuf {
        self.root.join(absolute.trim_start_matches('/'))
    }

    /// 受控文件对应的真实路径和权限位。
    pub fn managed_path(&self, file: ManagedFile) -> (PathBuf, u32) {
        match file {
            ManagedFile::WanNetwork => (self.join("/etc/systemd/network/10-ferrite-wan.network"), 0o644),
            // 含明文密码，只允许 root 读
            ManagedFile::WanPppPeer => (self.join("/etc/ppp/peers/ferrite-wan"), 0o600),
            ManagedFile::LanNetdev => (self.join("/etc/systemd/network/20-ferrite-lan.netdev"), 0o644),
            ManagedFile::LanBridgeNetwork => (self.join("/etc/systemd/network/21-ferrite-lan-bridge.network"), 0o644),
            ManagedFile::LanPortsNetwork => (self.join("/etc/systemd/network/22-ferrite-lan-ports.network"), 0o644),
            ManagedFile::LanDnsmasq => (self.join(DNSMASQ_CONF), 0o644),
        }
    }

    pub fn unit_path(&self) -> PathBuf {
        self.join(&format!("/etc/systemd/system/{UNIT_NAME}"))
    }

    pub fn dns_conf_path(&self) -> PathBuf {
        self.join(DNS_CONF)
    }

    pub fn dns_fallback_path(&self) -> PathBuf {
        self.join(DNS_FALLBACK)
    }

    pub fn dns_upstream_path(&self) -> PathBuf {
        self.join(ferrite_proto::dns::UPSTREAM_FILE)
    }

    pub fn dnsmasq_unit_path(&self) -> PathBuf {
        self.join(&format!("/etc/systemd/system/{DNSMASQ_UNIT_NAME}"))
    }

    pub fn journald_dropin_path(&self) -> PathBuf {
        self.join(ferrite_proto::logs::JOURNALD_DROPIN)
    }

    pub fn fw_rules_path(&self) -> PathBuf {
        self.join(FIREWALL_RULES)
    }

    pub fn fw_sysctl_path(&self) -> PathBuf {
        self.join(FIREWALL_SYSCTL)
    }

    pub fn fw_unit_path(&self) -> PathBuf {
        self.join(&format!("/etc/systemd/system/{FIREWALL_UNIT_NAME}"))
    }

    /// 真实系统是 /proc 下的内核开关；假执行模式下落在临时目录里
    pub fn ip_forward_path(&self) -> PathBuf {
        self.join(IP_FORWARD)
    }

    pub fn radvd_conf_path(&self) -> PathBuf {
        self.join(RADVD_CONF)
    }

    pub fn radvd_unit_path(&self) -> PathBuf {
        self.join(&format!("/etc/systemd/system/{RADVD_UNIT_NAME}"))
    }

    /// 应用 IPv6 时存下的规格（前缀监视据此渲染 radvd）。参与 30 秒回滚。
    pub fn ipv6_spec_file(&self) -> PathBuf {
        self.state_dir.join("agent-ipv6-spec.json")
    }

    /// 前缀监视自己维护的运行状态（当前前缀、旧前缀、最近变化时间）。不进回滚。
    pub fn ipv6_run_file(&self) -> PathBuf {
        self.state_dir.join("agent-ipv6-run.json")
    }

    pub fn ip6_forward_path(&self) -> PathBuf {
        self.join(IP6_FORWARD)
    }

    pub fn leases_path(&self) -> PathBuf {
        self.join(DNSMASQ_LEASES)
    }

    pub fn pending_file(&self) -> PathBuf {
        self.state_dir.join("agent-pending.json")
    }

    pub fn outcome_file(&self) -> PathBuf {
        self.state_dir.join("agent-last-outcome.json")
    }

    /// 假执行模式下的哨兵文件是否存在。
    pub fn fake_flag(&self, name: &str) -> bool {
        self.fake.is_some() && self.root.join(name).exists()
    }
}

/// 测试/开发用配置：受控文件落在给定目录下，假执行，回滚时限 200ms，允许当前用户连接。
pub fn test_config(dir: &Path) -> AgentConfig {
    AgentConfig {
        root: dir.to_path_buf(),
        state_dir: dir.join("var/lib/ferrite"),
        run_dir: dir.join("run/ferrite/preflight"),
        rollback_after: Duration::from_millis(200),
        dns_sync_interval: Duration::from_millis(50),
        link_timeout: Duration::from_millis(200),
        pppoe_timeout: Duration::from_millis(200),
        fake: Some(Fake),
        socket_path: dir.join("agent.sock"),
        allowed_uids: vec![current_euid()],
        socket_gid: None,
    }
}
