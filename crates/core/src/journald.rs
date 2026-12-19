//! 系统日志（journald）占用上限的意图配置：校验、转成给 agent 的规格、预览 diff。
//! 配置文本由 agent 用 `ferrite_proto::logs::render_journald` 渲染，这里只用同一个函数做预览。

use ferrite_proto::logs::{JOURNALD_DEFAULT_MB, JOURNALD_MAX_MB, JOURNALD_MIN_MB, JournaldSpec, render_journald};
use serde::{Deserialize, Serialize};
use similar::TextDiff;

use crate::wan::{Issue, IssueLevel};

/// 意图配置（journald.toml）。`max_use_mb` 为 None = 不设上限（用系统默认：所在分区的 10%，最多 4G）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournaldConfig {
    pub max_use_mb: Option<u32>,
}

impl Default for JournaldConfig {
    fn default() -> Self {
        Self { max_use_mb: Some(JOURNALD_DEFAULT_MB) }
    }
}

impl JournaldConfig {
    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        toml::to_string(self)
    }

    pub fn from_toml(s: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(s)
    }
}

/// `usage_bytes`：日志当前占用（读得到时），新上限比它小会提醒“最旧的日志会被删掉、回滚也恢复不了”。
pub fn validate(cfg: &JournaldConfig, usage_bytes: Option<u64>) -> Vec<Issue> {
    let mut out = Vec::new();
    match cfg.max_use_mb {
        Some(n) if !(JOURNALD_MIN_MB..=JOURNALD_MAX_MB).contains(&n) => out.push(Issue {
            level: IssueLevel::Error,
            message: format!("日志占用上限必须是 {JOURNALD_MIN_MB}～{JOURNALD_MAX_MB} MB"),
        }),
        Some(n) => {
            if let Some(u) = usage_bytes.filter(|u| *u > u64::from(n) * 1024 * 1024) {
                out.push(Issue {
                    level: IssueLevel::Warning,
                    message: format!(
                        "日志现在占用约 {} MB，超过新上限 {n} MB：应用后 journald 会删掉最旧的那部分日志，回滚只能恢复设置，删掉的日志恢复不了",
                        u / 1024 / 1024
                    ),
                });
            }
        }
        None => out.push(Issue {
            level: IssueLevel::Warning,
            message: "不设上限时用系统默认（日志所在分区的 10%，最多 4 GB），小容量存储上可能占用过多".into(),
        }),
    }
    out
}

pub fn to_spec(cfg: &JournaldConfig) -> JournaldSpec {
    JournaldSpec { max_use_mb: cfg.max_use_mb }
}

pub fn render(cfg: &JournaldConfig) -> Option<String> {
    render_journald(&to_spec(cfg))
}

pub fn diff(old: Option<&str>, new: Option<&str>) -> Vec<(&'static str, String)> {
    let (a, b) = (old.unwrap_or(""), new.unwrap_or(""));
    if a == b {
        return Vec::new();
    }
    vec![("journald", TextDiff::from_lines(a, b).unified_diff().header("journald", "journald").to_string())]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_range_and_warns_about_deleting_old_logs() {
        let ok = JournaldConfig::default();
        assert!(validate(&ok, Some(10 * 1024 * 1024)).is_empty());
        let w = validate(&ok, Some(300 * 1024 * 1024));
        assert!(w.len() == 1 && w[0].level == IssueLevel::Warning && w[0].message.contains("恢复不了"), "{w:?}");
        assert!(crate::wan::has_errors(&validate(&JournaldConfig { max_use_mb: Some(10) }, None)));
        assert!(!crate::wan::has_errors(&validate(&JournaldConfig { max_use_mb: None }, None)));
    }

    #[test]
    fn renders_and_diffs() {
        let r = render(&JournaldConfig::default()).unwrap();
        assert!(r.contains("SystemMaxUse=200M"));
        assert!(render(&JournaldConfig { max_use_mb: None }).is_none());
        assert!(diff(Some(&r), Some(&r)).is_empty());
        assert_eq!(diff(None, Some(&r))[0].0, "journald");
        let t = JournaldConfig { max_use_mb: Some(300) }.to_toml().unwrap();
        assert_eq!(JournaldConfig::from_toml(&t).unwrap().max_use_mb, Some(300));
        assert!(JournaldConfig::from_toml("max_use_mb = 1\nstorage = \"none\"\n").is_err());
    }
}
