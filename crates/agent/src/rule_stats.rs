//! 固定读取主防火墙的匿名计数器。只接收磁盘模板和内核共同标记的规则。
use crate::{AgentConfig, executor::run, wan_ops::read_limited};
use ferrite_proto::firewall::{FW_TABLE, RuleCounter, RuleSnapshot};
use serde_json::Value;
use std::{collections::BTreeSet, path::Path, time::Duration};

type Result<T> = std::result::Result<T, &'static str>;
type Tags = BTreeSet<(String, String)>;
const MISMATCH: &str = "规则计数器与已应用设置不一致";

fn tags(text: &str) -> Result<Tags> {
    let mut chain = "";
    let mut tags = Tags::new();
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix("chain ").and_then(|s| s.strip_suffix(" {")) {
            chain = name;
        }
        let Some((_, tail)) = line.split_once(" comment \"fr1:") else { continue };
        let tag = tail.strip_suffix('"').ok_or(MISMATCH)?;
        if !matches!(chain, "input" | "forward" | "prerouting" | "postrouting")
            || tag.is_empty()
            || tag.len() > 123
            || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || b" .:_*,-".contains(&b))
            || !tags.insert((chain.to_owned(), tag.to_owned()))
            || tags.len() > 384
        {
            return Err(MISMATCH);
        }
    }
    if !tags.is_empty() && ["input", "forward"].iter().any(|n| !tags.contains(&(n.to_string(), "default".into()))) {
        return Err(MISMATCH);
    }
    Ok(tags)
}

pub(crate) fn matches_plan(plan: &str, live: &str) -> bool {
    matches!((tags(plan), tags(live)), (Ok(a), Ok(b)) if !a.is_empty() && a == b)
}

/// 备份保留原值。恢复后到复核前，管理连接本身就可能使匿名计数增长。
/// 只允许带本模板标记的两个数字递增，匹配条件、动作、顺序和标记仍逐字比较。
pub(crate) fn restored(before: &str, after: &str) -> bool {
    fn split(line: &str) -> Option<(&str, u64, u64, &str)> {
        let (prefix, rest) = line.split_once("counter packets ")?;
        let (packets, rest) = rest.split_once(" bytes ")?;
        let (bytes, tail) = rest.split_once(' ')?;
        let tag = tail.rsplit_once("comment \"fr1:")?.1.strip_suffix('"')?;
        if tag.is_empty() || tag.contains('"') {
            return None;
        }
        Some((prefix, packets.parse().ok()?, bytes.parse().ok()?, tail))
    }
    let mut lines = after.lines();
    for old in before.lines() {
        let Some(new) = lines.next() else { return false };
        if old == new {
            continue;
        }
        let (Some((a, p, b, z)), Some((c, q, d, y))) = (split(old), split(new)) else { return false };
        if a != c || z != y || p > q || b > d {
            return false;
        }
    }
    lines.next().is_none()
}

fn parse(raw: &str, mut expected: Tags) -> Result<RuleSnapshot> {
    let json: Value = serde_json::from_str(raw).map_err(|_| MISMATCH)?;
    let mut snap = RuleSnapshot::default();
    let mut filters = BTreeSet::new();
    for row in json["nftables"].as_array().ok_or(MISMATCH)? {
        if let Some(table) = row.get("table") {
            if table["family"] != "inet" || table["name"] != FW_TABLE || snap.generation != 0 {
                return Err(MISMATCH);
            }
            snap.generation = table["handle"].as_u64().filter(|h| *h > 0).ok_or(MISMATCH)?;
        }
        if let Some(c) = row.get("chain")
            && c["policy"] == "drop"
            && c["name"] == c["hook"]
            && c["table"] == FW_TABLE
            && c["family"] == "inet"
        {
            filters.insert(c["name"].as_str().ok_or(MISMATCH)?);
        }
        let Some(rule) = row.get("rule") else { continue };
        let Some(tag) = rule["comment"].as_str().and_then(|c| c.strip_prefix("fr1:")) else { continue };
        let chain = rule["chain"].as_str().ok_or(MISMATCH)?;
        if rule["family"] != "inet"
            || rule["table"] != FW_TABLE
            || !expected.remove(&(chain.to_owned(), tag.to_owned()))
        {
            return Err(MISMATCH);
        }
        let expr = rule["expr"].as_array().ok_or(MISMATCH)?;
        let mut counters = expr.iter().filter_map(|x| x.get("counter"));
        let counter = counters.next().ok_or(MISMATCH)?;
        if counters.next().is_some() || (tag == "default" && expr.len() != 1) {
            return Err(MISMATCH);
        }
        snap.rules.push(RuleCounter {
            chain: chain.to_owned(),
            tag: tag.to_owned(),
            packets: counter["packets"].as_u64().ok_or(MISMATCH)?,
            bytes: counter["bytes"].as_u64().ok_or(MISMATCH)?,
        });
    }
    if snap.generation == 0 || !expected.is_empty() || !filters.contains("input") || !filters.contains("forward") {
        return Err(MISMATCH);
    }
    Ok(snap)
}

pub async fn read(cfg: &AgentConfig) -> Result<RuleSnapshot> {
    let path = cfg.fw_rules_path();
    let missing = "无法读取防火墙统计设置";
    let disk = match read_limited(&path).await {
        Some(body) if body.starts_with("# （文件有") => return Err(missing),
        Some(body) => body,
        None if !tokio::fs::try_exists(&path).await.map_err(|_| missing)? => String::new(),
        None => return Err(missing),
    };
    let expected = tags(&disk)?;
    let simulated = cfg.fake.is_some();
    if expected.is_empty() {
        return Ok(RuleSnapshot { simulated, ..Default::default() });
    }
    if simulated {
        let live = read_limited(&cfg.root.join("fake-nft-live")).await.ok_or(MISMATCH)?;
        if !matches_plan(&disk, &live) {
            return Err(MISMATCH);
        }
        return Ok(RuleSnapshot {
            simulated: true,
            generation: 1,
            rules: expected.into_iter().map(|(chain, tag)| RuleCounter { chain, tag, packets: 0, bytes: 0 }).collect(),
        });
    }
    if !cfg!(target_os = "linux") || cfg.root != Path::new("/") {
        return Err("当前系统不支持规则计数");
    }
    // --terse 跳过设备动态集合元素，避免传输全部设备地址。
    let r = run("/usr/sbin/nft", &["-j", "-t", "list", "table", "inet", FW_TABLE], Duration::from_secs(3)).await;
    if !r.ok || r.stdout.len() > 1024 * 1024 {
        return Err("无法读取防火墙规则计数");
    }
    parse(&r.stdout, expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrite_proto::firewall::{FirewallSpec, render};
    use serde_json::json;
    #[test]
    fn restored_rules_allow_only_growth_of_marked_counters() {
        let line = "ct state invalid counter packets 1 bytes 44 drop comment \"fr1:invalid\"";
        let newer = line.replace("1 bytes 44", "3 bytes 152");
        assert!(restored(line, &newer));
        assert!(!restored(&newer, line));
        for change in [
            newer.replace("drop", "accept"),
            newer.replace("invalid", "other"),
            newer.replace("fr1:", "fr2:"),
            format!("{newer}\ndrop"),
        ] {
            assert!(!restored(line, &change));
        }
        assert!(!restored(&line.replace("fr1:", "other:"), &newer.replace("fr1:", "other:")));
    }

    #[test]
    fn reads_only_scoped_counters_and_requires_complete_snapshot() {
        let mut rows = vec![json!({"table":{"family":"inet","name":"ferrite","handle":22}})];
        let disk = render(&FirewallSpec { rule_stats: true, ..Default::default() });
        let expected = tags(&disk).unwrap();
        for c in ["input", "forward"] {
            rows.push(json!({"chain":{"family":"inet","table":"ferrite","name":c,"hook":c,"policy":"drop"}}));
        }
        rows.push(
            json!({"rule":{"chain":"forward","comment":"other","expr":[{"counter":{"packets":900,"bytes":900}}]}}),
        );
        for (c, t) in &expected {
            rows.push(json!({"rule":{"family":"inet","table":"ferrite","chain":c,"comment":format!("fr1:{t}"),"expr":[{"counter":{"packets":4,"bytes":256}}]}}));
        }
        let read = |rows: &[Value]| parse(&json!({"nftables":rows}).to_string(), expected.clone());
        let snap = read(&rows).unwrap();
        assert!(
            snap.generation == 22 && snap.rules.len() == expected.len() && snap.rules.iter().all(|r| r.bytes == 256)
        );
        assert!(read(&rows[..rows.len() - 1]).is_err());
        rows.push(rows.last().unwrap().clone());
        assert!(read(&rows).is_err());
        rows.pop();
        let i = rows.len() - 1;
        rows[i]["rule"]["table"] = json!("another");
        assert!(read(&rows).is_err());
        rows[i]["rule"]["table"] = json!("ferrite");
        rows[i]["rule"]["expr"][0]["counter"]["bytes"] = json!(-1);
        assert!(read(&rows).is_err());
        assert!(!matches_plan(&disk, &disk.replace("fr1:invalid", "fr1:wrong")));
    }
}
