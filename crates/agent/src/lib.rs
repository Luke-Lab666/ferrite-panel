//! Ferrite agent：root 权限运行，只监听 Unix socket，只接受白名单操作
//! （写指定配置文件、让指定服务生效、运行预检命令），禁止任意 shell。
//!
//! agent 不理解“WAN 该怎么配”这种业务，渲染配置在 panel 一侧（ferrite-core）完成；
//! 但 agent 不盲目信任送来的内容，会按白名单再校验一遍（见 [`validate`]）。

pub mod config;
pub mod dns_ops;
pub mod dns_upstream;
pub mod ipv6_ops;
pub mod ipv6_watch;
pub mod journal_ops;
pub mod executor;
pub mod fw_ops;
pub mod lan_ops;
mod maintenance;
mod storage;
mod nas_ops;
mod docker_engine;
mod docker_ops;
mod docker_volume;
mod nas_disk;
mod nas_share;
mod traffic;
mod rule_stats;
mod policy_ops;
mod guest_ops;
mod routing_ops;
pub mod server;
pub mod state;
mod tailscale_ops;
pub mod validate;
pub mod wan_ops;

pub use config::AgentConfig;
