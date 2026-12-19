//! panel 与 agent 之间的通信协议。
//!
//! agent 以 root 运行，只接受白名单内的操作，禁止任意 shell：
//! - 能写的文件是封闭的枚举 [`ManagedFile`]，每个变体对应 agent 里写死的真实路径，
//!   协议本身不能携带任意路径。
//! - 能触发的动作是封闭的枚举 [`ReloadAction`]，对应 agent 里写死的命令和参数数组
//!   （不经过 shell，不做字符串拼接）。
//! - 文件内容也不是照单全收：agent 会自己再校验一遍（比如 pppd 配置只允许白名单选项，
//!   防止有人借 `pty "命令"` 之类的选项以 root 执行任意程序）。
//! - 同一时间只允许存在一个“待确认”的变更：[`AgentRequest::Apply`] 成功后进入待确认，
//!   30 秒内没有 [`AgentRequest::Confirm`] 就由 agent 自己回滚，不依赖 panel 还活着。

pub mod tailscale;
pub mod dns;
pub mod firewall;
pub mod ipv6;
pub mod logs;
pub mod maintenance;
pub mod storage;
pub mod nas;
pub mod docker;
pub mod traffic;
pub mod policy;
pub mod guest;
pub mod routing;

use serde::{Deserialize, Serialize};

/// agent 默认监听的 Unix socket 路径。
pub const DEFAULT_AGENT_SOCKET: &str = "/run/ferrite/agent.sock";

/// 未确认变更的默认回滚时限（秒）。
pub const DEFAULT_ROLLBACK_SECS: u64 = 30;

/// PPPoE 拨号成功后 ppp 接口的固定名字（pppd 的 `ifname` 选项）。
/// 写死成常量，agent 的健康检查就知道去哪里找拨号拿到的 IP。
pub const PPPOE_IFNAME: &str = "pppoe-wan";

/// LAN 网桥的固定名字。LAN 的地址、DHCP 都绑在它上面，
/// 以后加网口、做 VLAN 和防火墙时 LAN 的名字始终不变。
pub const LAN_BRIDGE: &str = "br-lan";

/// LAN 网桥最多能挂几个网口（够 Atom 小主机用，也给白名单校验一个上限）
pub const MAX_LAN_MEMBERS: usize = 8;

/// 一次变更属于哪个功能模块。agent 同一时间只允许一个待确认变更（不分模块），
/// 带上模块名是为了让各模块的页面知道“待确认的是不是自己的”。
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ChangeModule {
    /// 旧版本 agent 落盘的状态没有这个字段，按 WAN 处理（那时只有 WAN）
    #[default]
    Wan,
    Lan,
    Firewall,
    Dns,
    /// 系统日志（journald）占用上限
    Journald,
    /// IPv6（DHCPv6-PD + radvd）
    Ipv6,
    Tailscale,
    Policy,
    Guest,
    Routing,
    Nas,
    Docker,
}

/// agent 允许写入的受控文件。每个变体在 agent 内部对应一个固定的真实路径。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ManagedFile {
    /// systemd-networkd：WAN 网卡的 .network 配置
    WanNetwork,
    /// pppd：WAN 拨号的 peer 配置（含账号密码，agent 以 0600 权限写入）
    WanPppPeer,
    /// systemd-networkd：创建 LAN 网桥 br-lan 的 .netdev
    LanNetdev,
    /// systemd-networkd：br-lan 自己的地址配置
    LanBridgeNetwork,
    /// systemd-networkd：把各个 LAN 网口挂到 br-lan 上
    LanPortsNetwork,
    /// dnsmasq：LAN 的 DHCP 服务配置（本期只做 DHCP，不提供 DNS）
    LanDnsmasq,
}

/// agent 允许执行的动作：固定命令 + 固定参数。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReloadAction {
    /// 让 WAN 配置生效：networkd 重新加载并重配网卡；
    /// `pppoe` 为 true 时启用并重启 PPPoE 拨号服务，为 false 时停用它。
    Wan { iface: String, pppoe: bool },
    /// 让 LAN 配置生效：networkd 重新加载、建网桥、把 `members` 挂上去；
    /// `dhcp` 为 true 时启用并重启 LAN 的 DHCP 服务，为 false 时停用它。
    ///
    /// `final_bridge`：改 LAN 地址时用。应用时写入的 br-lan 配置同时带着新旧两个地址
    /// （正通过旧地址访问面板的电脑不会立刻断开，才能点“确认”）；用户确认后，
    /// agent 再把 br-lan 配置换成这份只有新地址的内容。agent 会校验它只是去掉了地址行。
    Lan {
        members: Vec<String>,
        dhcp: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        final_bridge: Option<String>,
    },
    /// 让防火墙规则生效。**不带任何规则文本**：agent 用 [`firewall::render`] 自己渲染，
    /// `writes` 必须为空。规则原子替换 Ferrite 自己的 `inet ferrite` 表，并打开 IPv4 转发。
    Firewall { spec: firewall::FirewallSpec },
    /// 让 DNS 配置生效。和防火墙一样**不带配置文本**：agent 用 [`dns::render`] 渲染 dnsmasq-dns.conf，
    /// `writes` 必须为空；然后重启 LAN 和 DNS 共用的 dnsmasq。
    Dns { spec: dns::DnsSpec },
    /// 设置系统日志（journald）占用上限。同样**不带配置文本**：agent 用 [`logs::render_journald`] 渲染附加配置，
    /// `writes` 必须为空；然后重启 systemd-journald。
    Journald { spec: logs::JournaldSpec },
    /// 启用 / 更新 / 关闭 IPv6。**不带配置文本**：agent 用 [`ipv6`] 渲染 networkd、radvd 等全部文件，`writes` 必须为空。
    /// `spec` 为 None 表示关闭 IPv6（删掉 Ferrite 的全部 IPv6 配置，停 radvd，PPPoE 去掉 `+ipv6`）。
    /// 防火墙规则要一起换（要放行 DHCPv6 回包），所以防火墙规格一并带来，由 agent 渲染，和 IPv6 文件一起回滚。
    /// 只有一个服务发 RA：agent 预检发现别的 RA 服务（系统自带的 radvd、dnsmasq 的 enable-ra、networkd 的 IPv6SendRA）就拒绝。
    Ipv6 { spec: Option<ipv6::Ipv6Spec>, firewall: firewall::FirewallSpec },
    Tailscale { plan: tailscale::Plan },
    Policy { plan: policy::Plan },
    Guest { plan: guest::Plan },
    Docker { plan: Box<docker::Plan> },
    Nas { plan: Box<nas::Plan> },
    Routing { plan: routing::Plan },
}

/// 一次写入请求：写哪个受控文件、写什么内容。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileWrite {
    pub file: ManagedFile,
    pub content: String,
}

/// panel 发给 agent 的请求（仅白名单操作）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AgentRequest {
    /// 连通性检查，不产生任何副作用。
    Ping,
    /// 只做预检，不写任何系统文件：用真实工具（如 `pppd dryrun`）校验候选配置，
    /// 并检查运行环境（networkd 是否在运行、网卡是否存在、是否与 ifupdown 冲突等）。
    Preflight { writes: Vec<FileWrite>, reload: ReloadAction },
    /// 预检 → 原子写入 → 执行动作 → 检查服务实际状态；
    /// 任何一步失败都立即回滚并返回 [`AgentResponse::ApplyFailed`]；
    /// 全部通过才进入“待确认”状态。已有待确认变更时会被拒绝。
    ///
    /// `request_id` 由 panel 在发请求之前生成并先记下来；agent 把它带进待确认状态和结局里。
    /// 这样即使 panel 在等待期间被取消、超时或重启，事后也能对上账。
    Apply { writes: Vec<FileWrite>, reload: ReloadAction, request_id: u64 },
    /// 确认待确认的变更，取消自动回滚。必须指明 change_id，迟到的确认不会误伤后来的变更。
    /// `module` 是发起页面所属模块，agent 在同一把锁内核对，防止从别的页面确认（旧 panel 不带则不核对）。
    Confirm {
        change_id: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        module: Option<ChangeModule>,
    },
    /// 立即回滚待确认的变更，不必等 30 秒。同样必须指明 change_id 和模块。
    RollbackNow {
        change_id: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        module: Option<ChangeModule>,
    },
    /// 查询是否有待确认变更，以及最近一次变更的结局。
    Status,
    /// 只读：取 Ferrite 受控文件在磁盘上的真实内容，作为预览 diff 的对比基准。
    /// 返回前 agent 会把密码打码；`candidate_password` 是即将写入的密码，
    /// agent 只回答它和磁盘上的是否相同，不把磁盘上的密码交给 panel。
    ReadCurrent { candidate_password: Option<String> },
    /// 只读：取 LAN 各受控文件在磁盘上的真实内容（里面没有秘密）。
    ReadCurrentLan,
    /// 只读：LAN DHCP 服务当前发出去的租约。
    ReadLeases,
    ReadTraffic,
    /// 仅统计 inet ferrite 中由模板标记的规则。
    ReadRuleStats,
    ReadDocker,
    DockerSample { container: String },
    DockerAction { task: docker::Action },
    ReadNas,
    ReadDisks,
    ReadSmart { target: storage::Target },
    ReadPolicy,
    ReadGuest,
    ReadRouting,
    /// 仅允许刷新已确认策略的用量，设备地址由 agent 自行核实。
    SyncPolicy { config: policy::Config, exceeded: Vec<String> },
    /// 只允许从 br-lan 唤醒已有租约或静态分配的终端。
    WakeLan { mac: String },
    ReadReboot,
    /// 只能安排未来任务或取消，协议不提供立即重启。
    SetReboot { revision: u64, next: Option<maintenance::Schedule> },
    /// 只读：防火墙规则文件，以及内核里实际生效的 `inet ferrite` 表。
    ReadCurrentFirewall,
    /// 只读：DNS 配置文件，以及“跟随 WAN”时当前同步到的上游。
    ReadCurrentDns,
    /// 仅按协议返回本机 53 端口的服务类别，不返回进程和地址。
    ReadDnsListeners,
    /// 只读：查系统日志。来源是封闭枚举，参数有上限；返回前 agent 已脱敏。
    ReadJournal { query: logs::JournalQuery },
    /// 只读：Ferrite 的 journald 附加配置，以及日志当前占用。
    ReadCurrentJournald,
    /// 只读：IPv6 的各受控文件、WAN 拿到的前缀、br-lan 上的前缀、radvd 状态。
    ReadCurrentIpv6,
    /// 只读，后台通知只取摘要。
    ReadTailscale { detail: bool },
    TailscaleAccount { action: tailscale::Account },
}

/// 单项检查的结论。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    Pass,
    Fail,
    /// 没有可用的校验手段，或当前环境下无法执行（detail 里写明原因）
    Skipped,
}

/// 一项检查（预检或应用后的健康检查）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    pub outcome: CheckOutcome,
    /// 说明或工具输出（agent 已去掉其中的密码）
    pub detail: String,
}

impl Check {
    pub fn is_fail(&self) -> bool {
        self.outcome == CheckOutcome::Fail
    }
}

/// 应用失败发生在哪个阶段。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApplyStage {
    /// 预检没过，什么都没改
    Preflight,
    /// 写文件失败（已还原）
    Write,
    /// 执行 reload/启停服务失败（已回滚）
    Activate,
    /// 应用后服务实际状态不对（已回滚）
    Health,
}

/// 待确认变更的信息（毫秒级 Unix 时间戳）。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingInfo {
    pub change_id: i64,
    /// panel 发起这次应用时生成的请求号
    pub request_id: u64,
    pub applied_at_ms: i64,
    pub deadline_ms: i64,
    /// 待确认的是哪个模块的变更
    #[serde(default)]
    pub module: ChangeModule,
}

/// 一次变更最终的结局。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeKind {
    Confirmed,
    /// 超时未确认，agent 自动回滚
    RolledBackTimeout,
    /// 用户主动要求立即回滚
    RolledBackManual,
    /// 应用进行到一半时断电或 agent 被杀，重启后自动回滚
    RolledBackInterrupted,
}

/// 最近一次变更的结局（agent 持久化保存，重启也不丢）。
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct LastOutcome {
    pub change_id: i64,
    pub request_id: u64,
    pub at_ms: i64,
    pub kind: OutcomeKind,
    /// 回滚类结局：文件和服务是否都完全恢复了。为 false 时必须提示用户人工检查。
    /// 确认类结局恒为 true。
    pub clean: bool,
    #[serde(default)]
    pub module: ChangeModule,
}

/// dnsmasq 发出去的一条租约（来自它的租约文件）。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DhcpLease {
    /// 到期时间（Unix 秒）；0 表示永久
    pub expires_unix: i64,
    pub mac: String,
    pub ip: String,
    /// 设备上报的主机名；没上报为 None
    pub hostname: Option<String>,
}

/// agent 返回给 panel 的响应。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AgentResponse {
    Pong,
    Policy { state: Box<policy::Status> },
    Guest { state: Box<guest::Status> },
    Routing { state: Box<routing::Status> },
    Traffic { snapshot: Box<traffic::Snapshot> },
    WakeSent { simulated: bool },
    RebootState { state: maintenance::RebootState, simulated: bool },
    TailscaleAccountResult { login_url: Option<String> },
    TailscaleStatus { state: Box<tailscale::Status> },
    Preflight {
        checks: Vec<Check>,
    },
    /// 已生效且健康检查通过，进入待确认；`checks` 是预检 + 健康检查的全部结果
    Applied {
        change_id: i64,
        deadline_ms: i64,
        checks: Vec<Check>,
    },
    /// 应用失败；`rolled_back` 表示系统是否已恢复到应用前的样子
    ApplyFailed {
        stage: ApplyStage,
        message: String,
        checks: Vec<Check>,
        rolled_back: bool,
    },
    Confirmed,
    RolledBack,
    Status {
        pending: Option<PendingInfo>,
        last: Option<LastOutcome>,
        /// agent 正在执行应用/确认/回滚（还没出结果）
        busy: bool,
    },
    /// ReadCurrent 的结果：文件不存在为 None；内容里的密码已打码
    Current {
        network: Option<String>,
        ppp_peer: Option<String>,
        /// 磁盘上的 PPPoE 密码和 candidate_password 是否相同；任一方没有密码时为 None
        password_matches: Option<bool>,
    },
    /// ReadCurrentLan 的结果：文件不存在为 None
    CurrentLan {
        netdev: Option<String>,
        bridge_network: Option<String>,
        ports_network: Option<String>,
        dnsmasq: Option<String>,
    },
    Leases {
        leases: Vec<DhcpLease>,
    },
    RuleStats { snapshot: firewall::RuleSnapshot },
    Docker { state: Box<docker::Status> },
    DockerSample { sample: Box<docker::Sample> },
    DockerResult { summary: String },
    Nas { state: Box<nas::Status> },
    Disks { inventory: storage::Inventory },
    Smart { report: Box<storage::Smart> },
    /// ReadCurrentFirewall 的结果：`rules` 是规则文件，`live` 是 `nft list table inet ferrite` 的输出；不存在为 None
    CurrentFirewall {
        rules: Option<String>,
        live: Option<String>,
    },
    DnsListeners { udp: Vec<dns::Listener>, tcp: Vec<dns::Listener>, simulated: bool },
    /// ReadCurrentDns 的结果。`conf` 是 dnsmasq-dns.conf、`fallback` 是备用上游文件（不存在为 None）
    CurrentDns {
        conf: Option<String>,
        fallback: Option<String>,
        upstream: DnsUpstreamStatus,
    },
    /// ReadCurrentIpv6 的结果
    CurrentIpv6 {
        /// 各受控文件在磁盘上的内容：(wan_network, lan_dropin, radvd)，不存在为 None
        files: [Option<String>; 3],
        state: ipv6::Ipv6Status,
    },
    /// ReadJournal 的结果（已脱敏）。`truncated`：扫描到上限还没凑够条数，更早的没看完，可以缩小时间范围再查
    /// `last_cursor`：最后**扫描到**的那条的游标（不论是否匹配），实时跟随时下次从它之后接着读，
    /// 带关键字时不会反复扫描同一批不匹配的日志
    Journal {
        entries: Vec<logs::JournalEntry>,
        truncated: bool,
        #[serde(default)]
        last_cursor: Option<String>,
    },
    /// ReadCurrentJournald 的结果。`usage_bytes`：日志当前占用（读不到为 None）；`persistent`：日志是否存在磁盘上
    CurrentJournald {
        conf: Option<String>,
        usage_bytes: Option<u64>,
        persistent: bool,
    },
    Error {
        message: String,
    },
}

/// “跟随 WAN”模式下 agent 同步任务的最新结果。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsUpstreamStatus {
    /// 上游来自哪里：pppoe / dhcp / static / fallback（WAN 没给，用备用）/ none（什么都没有）/ off（不是跟随 WAN 模式）
    pub source: String,
    pub servers: Vec<String>,
    /// 上游最后一次变化的时间（毫秒）；从没写过为 0
    pub changed_at_ms: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_roundtrip() {
        let json = serde_json::to_string(&AgentRequest::Ping).unwrap();
        assert_eq!(json, r#"{"op":"ping"}"#);
        assert_eq!(serde_json::from_str::<AgentRequest>(&json).unwrap(), AgentRequest::Ping);
    }

    #[test]
    fn apply_request_roundtrip_is_single_line() {
        let req = AgentRequest::Apply {
            writes: vec![FileWrite { file: ManagedFile::WanNetwork, content: "hello\nworld".into() }],
            reload: ReloadAction::Wan { iface: "eth0".into(), pppoe: false },
            request_id: 7,
        };
        let json = serde_json::to_string(&req).unwrap();
        // agent 以“一行一个 JSON”读请求，内容里的换行必须被转义
        assert!(!json.contains('\n'), "序列化结果不能包含字面换行: {json}");
        assert_eq!(serde_json::from_str::<AgentRequest>(&json).unwrap(), req);
    }

    /// 旧版本 agent 落盘的结局里没有 module 字段，升级后必须仍能读，并按 WAN 处理。
    #[test]
    fn outcome_without_module_field_is_treated_as_wan() {
        let old = r#"{"change_id":1,"request_id":2,"at_ms":3,"kind":"confirmed","clean":true}"#;
        let o: LastOutcome = serde_json::from_str(old).unwrap();
        assert_eq!(o.module, ChangeModule::Wan);
    }

    #[test]
    fn lan_action_omits_final_bridge_when_absent() {
        let a = ReloadAction::Lan { members: vec!["lan0".into()], dhcp: true, final_bridge: None };
        let json = serde_json::to_string(&a).unwrap();
        assert!(!json.contains("final_bridge"), "{json}");
        assert_eq!(serde_json::from_str::<ReloadAction>(&json).unwrap(), a);
    }
}
