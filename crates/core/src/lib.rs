//! Ferrite 公共业务逻辑。
//!
//! 这里的代码不直接改动系统，只做“生成”和“校验”；真正写文件、reload 由 agent 执行。

pub mod bark;
pub mod ddns;
pub mod tailscale;
pub mod dns;
pub mod firewall;
pub mod ipv6;
pub mod journald;
pub mod lan;
pub mod tls;
pub mod wan;

/// 项目版本号：打包时由 `FERRITE_BUILD_VERSION` 指定（如 `0.1.0+abcdef1`，升级时健康检查靠它确认跑的是新版本），
/// 平时用 Cargo.toml 里的版本。
pub const VERSION: &str = match option_env!("FERRITE_BUILD_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

/// 项目名称。
pub const APP_NAME: &str = "Ferrite";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_not_empty() {
        assert!(!VERSION.is_empty());
    }
}
