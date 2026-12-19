//! 系统日志：只读查询（[`read_journal`]），以及 journald 占用上限的预检、生效、健康检查、回滚。
//!
//! 查询：journalctl 的参数全部由 [`journal_args`] 用固定值拼成数组（不经过 shell），panel 送来的关键字
//! **不进参数**，而是在脱敏之后由这里逐行比对；输出按条数、字节、时间三重封顶。
//!
//! 占用上限：只改 Ferrite 自己的附加配置 `/etc/systemd/journald.conf.d/90-ferrite.conf`，
//! 然后重启 systemd-journald（它会把正在运行的服务的日志连接保存在 fd store 里，重启不丢连接）。
//! 注意：上限调低后 journald 会删掉超出部分最旧的日志，**回滚只能恢复配置，删掉的日志恢复不了**，
//! panel 在应用前会提示。

use std::{
    path::PathBuf,
    process::Stdio,
    time::{Duration, Instant},
};

use ferrite_proto::{
    Check,
    logs::{JournalEntry, JournalQuery, redact, truncate_message},
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};

use crate::{
    config::{AgentConfig, JOURNALD_UNIT_NAME},
    executor::{self, fake_log, run},
    validate::JournaldPlan,
    wan_ops::{CMD_TIMEOUT, FileBackup, fail, pass, read_limited, skipped},
};

/// 一次查询最多扫描多少条（关键字筛选时可能要往前翻很多条才凑够）
pub const SCAN_MAX: usize = 20_000;
/// 一次查询最多读 journalctl 多少字节的输出
const READ_MAX_BYTES: usize = 16 * 1024 * 1024;
/// 一次查询最长多久
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

// ───────────── 查询 ─────────────

/// journalctl 的参数（全部是固定值或数字；游标已在 `check_query` 校验过字符集）。
/// 时间只精确到秒交给 journalctl，精确的微秒边界由 [`select`] 再筛一遍。
pub fn journal_args(q: &JournalQuery) -> Vec<String> {
    let mut a: Vec<String> = ["--no-pager", "--quiet", "-o", "json"].iter().map(|s| s.to_string()).collect();
    a.push("--output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_COMM,_PID".into());
    a.push(format!("--priority=0..{}", q.max_priority));
    if let Some(s) = q.since_us {
        a.push(format!("--since=@{}", s / 1_000_000));
    }
    if let Some(u) = q.until_us {
        a.push(format!("--until=@{}", u.div_ceil(1_000_000)));
    }
    match &q.after_cursor {
        Some(c) => a.push(format!("--after-cursor={c}")),
        None => a.push("--reverse".into()),
    }
    a.push(format!("--lines={SCAN_MAX}"));
    a.push(q.source.journal_match().into());
    a
}

/// 解析一行 `journalctl -o json`。MESSAGE 可能是字符串、字节数组（含非 UTF-8 内容时）或 null。
pub fn parse_entry(line: &str) -> Option<JournalEntry> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    let field = |k: &str| -> Option<String> {
        match v.get(k)? {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Array(bytes) => {
                let raw: Vec<u8> = bytes.iter().filter_map(|b| b.as_u64().map(|n| n as u8)).collect();
                Some(String::from_utf8_lossy(&raw).into_owned())
            }
            _ => None,
        }
    };
    let ts_us = field("__REALTIME_TIMESTAMP")?.parse().ok()?;
    let cursor = field("__CURSOR")?;
    // 这里不截断：要先脱敏再截断（见 select）
    let message = field("MESSAGE").unwrap_or_default();
    Some(JournalEntry {
        ts_us,
        priority: field("PRIORITY").and_then(|p| p.parse().ok()).unwrap_or(6),
        ident: field("SYSLOG_IDENTIFIER").or_else(|| field("_COMM")).unwrap_or_default(),
        pid: field("_PID").and_then(|p| p.parse().ok()),
        message,
        cursor,
    })
}

/// 先脱敏，再按级别、精确时间、关键字筛选。返回 true 表示这条要。
pub fn select(e: &mut JournalEntry, q: &JournalQuery, secrets: &[String]) -> bool {
    e.message = redact(&e.message, secrets);
    truncate_message(&mut e.message);
    e.ident = redact(&e.ident, secrets);
    if e.priority > q.max_priority {
        return false;
    }
    if q.since_us.is_some_and(|s| e.ts_us < s) || q.until_us.is_some_and(|u| e.ts_us > u) {
        return false;
    }
    match &q.keyword {
        Some(k) if !k.is_empty() => {
            let k = k.to_lowercase();
            e.message.to_lowercase().contains(&k) || e.ident.to_lowercase().contains(&k)
        }
        _ => true,
    }
}

/// 查询结果
#[derive(Debug, Default)]
pub struct JournalPage {
    pub entries: Vec<JournalEntry>,
    /// 扫描到上限（条数 / 字节 / 时间）还没凑够
    pub truncated: bool,
    /// 最后扫描到的那条的游标（不论是否匹配）
    pub last_cursor: Option<String>,
}

/// 查系统日志。
pub async fn read_journal(cfg: &AgentConfig, q: &JournalQuery) -> Result<JournalPage, String> {
    ferrite_proto::logs::check_query(q)?;
    let secrets = crate::wan_ops::current_secrets(cfg).await;
    let args = journal_args(q);
    if cfg.fake.is_some() {
        fake_log(&cfg.root, &format!("journalctl {}", args.join(" "))).await;
        return Ok(fake_read(cfg, q, &secrets).await);
    }

    let mut child = tokio::process::Command::new("journalctl")
        .args(&args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C.UTF-8")
        .env("SYSTEMD_COLORS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("无法执行 journalctl: {e}"))?;
    let stdout = child.stdout.take().ok_or("拿不到 journalctl 的输出")?;
    let mut lines = BufReader::new(stdout).lines();
    let start = Instant::now();
    let (mut out, mut scanned, mut bytes) = (Vec::new(), 0usize, 0usize);
    let (mut cut_short, mut last_cursor) = (false, None);
    loop {
        let left = QUERY_TIMEOUT.saturating_sub(start.elapsed());
        let line = match tokio::time::timeout(left, lines.next_line()).await {
            Ok(Ok(Some(l))) => l,
            Ok(Ok(None)) => break,
            Ok(Err(e)) => return Err(format!("读取 journalctl 输出失败: {e}")),
            Err(_) => {
                cut_short = true;
                break;
            }
        };
        scanned += 1;
        bytes += line.len();
        if let Some(mut e) = parse_entry(&line) {
            last_cursor = Some(e.cursor.clone());
            if select(&mut e, q, &secrets) {
                out.push(e);
                if out.len() >= q.limit as usize {
                    break;
                }
            }
        }
        if bytes > READ_MAX_BYTES {
            cut_short = true;
            break;
        }
    }
    // 凑够了就不再读，直接结束 journalctl（kill_on_drop 兜底）
    let _ = child.start_kill();
    let truncated = cut_short || (out.len() < q.limit as usize && scanned >= SCAN_MAX);
    Ok(JournalPage { entries: out, truncated, last_cursor })
}

/// 假执行模式：从 `<root>/fake-journal.jsonl` 读（每行一条 journal JSON，按时间正序，
/// 额外带一个 `_FAKE_SOURCE` 字段表示来源），模拟 journalctl 的来源 / 倒序 / 游标行为。
async fn fake_read(cfg: &AgentConfig, q: &JournalQuery, secrets: &[String]) -> JournalPage {
    let text = tokio::fs::read_to_string(cfg.root.join("fake-journal.jsonl")).await.unwrap_or_default();
    let source = serde_json::to_value(q.source).ok();
    let mut lines: Vec<&str> = text
        .lines()
        .filter(|l| serde_json::from_str::<serde_json::Value>(l).ok().and_then(|v| v.get("_FAKE_SOURCE").cloned()) == source)
        .collect();
    match &q.after_cursor {
        Some(c) => {
            let pos = lines.iter().position(|l| parse_entry(l).is_some_and(|e| &e.cursor == c));
            lines = pos.map(|p| lines[p + 1..].to_vec()).unwrap_or_default();
        }
        None => lines.reverse(),
    }
    let mut page = JournalPage::default();
    for (i, l) in lines.iter().enumerate() {
        if i >= SCAN_MAX {
            page.truncated = true;
            break;
        }
        if let Some(mut e) = parse_entry(l) {
            page.last_cursor = Some(e.cursor.clone());
            if select(&mut e, q, secrets) {
                page.entries.push(e);
                if page.entries.len() >= q.limit as usize {
                    break;
                }
            }
        }
    }
    page
}

// ───────────── 现状 ─────────────

/// (Ferrite 的附加配置, 日志当前占用字节数, 日志是否持久保存在磁盘上)
pub async fn read_current(cfg: &AgentConfig) -> (Option<String>, Option<u64>, bool) {
    let conf = read_limited(&cfg.journald_dropin_path()).await;
    let persistent = cfg.join("/var/log/journal").is_dir();
    let usage = if cfg.fake.is_some() {
        std::fs::read_to_string(cfg.root.join("fake-journal-usage")).ok().and_then(|s| s.trim().parse().ok())
    } else {
        let r = run("journalctl", &["--disk-usage", "--no-pager"], CMD_TIMEOUT).await;
        r.ok.then(|| parse_disk_usage(&r.stdout)).flatten()
    };
    (conf, usage, persistent)
}

/// `Archived and active journals take up 24.0M in the file system.` → 字节数
pub fn parse_disk_usage(out: &str) -> Option<u64> {
    let tok = out.split_whitespace().find(|w| {
        w.chars().next().is_some_and(|c| c.is_ascii_digit()) && w.ends_with(|c: char| "BKMGT".contains(c))
    })?;
    let (num, unit) = tok.split_at(tok.len() - 1);
    let n: f64 = num.parse().ok()?;
    let mul = match unit {
        "B" => 1.0,
        "K" => 1024.0,
        "M" => 1024.0 * 1024.0,
        "G" => 1024.0 * 1024.0 * 1024.0,
        _ => 1024.0f64.powi(4),
    };
    Some((n * mul) as u64)
}

// ───────────── 占用上限：预检 / 生效 / 健康检查 / 回滚 ─────────────

/// 回滚所需的备份。`journald_files` 是本模块独有的字段名，反序列化时靠它和其他模块的备份区分开。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournaldSnapshot {
    pub journald_files: Vec<FileBackup>,
}

pub fn targets(cfg: &AgentConfig, plan: &JournaldPlan) -> Vec<(PathBuf, u32, Option<String>)> {
    vec![(cfg.journald_dropin_path(), 0o644, plan.conf.clone())]
}

pub async fn capture(cfg: &AgentConfig, plan: &JournaldPlan) -> std::io::Result<JournaldSnapshot> {
    let mut files = Vec::new();
    for (path, mode, _) in targets(cfg, plan) {
        let previous = executor::read_if_exists(&path).await?;
        files.push(FileBackup { path, mode, previous });
    }
    Ok(JournaldSnapshot { journald_files: files })
}

pub async fn preflight(cfg: &AgentConfig, plan: &JournaldPlan) -> Vec<Check> {
    let mut checks = vec![override_check(cfg).await];
    if cfg.fake.is_some() {
        fake_log(&cfg.root, &format!("preflight journald max_use_mb={:?}", plan.spec.max_use_mb)).await;
        checks.push(skipped("systemd-journald 正在运行", "开发模式：未执行真实工具"));
        if cfg.fake_flag("fake-preflight-fail") {
            checks.push(fail("（开发模式模拟）预检失败", "存在哨兵文件 fake-preflight-fail"));
        }
        return checks;
    }
    let r = run("systemctl", &["is-active", "--quiet", JOURNALD_UNIT_NAME], CMD_TIMEOUT).await;
    checks.push(if r.ok { pass("systemd-journald 正在运行", "") } else { fail("systemd-journald 正在运行", "它没有在运行") });
    checks
}

/// 排在 Ferrite 附加配置后面、又设了同样上限的别的附加配置，会让我们的设置不生效。
async fn override_check(cfg: &AgentConfig) -> Check {
    let name = "没有别的配置覆盖这个上限";
    let ours = cfg.journald_dropin_path();
    let ours_name = ours.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
    let mut later = Vec::new();
    for dir in ["/etc/systemd/journald.conf.d", "/run/systemd/journald.conf.d", "/usr/lib/systemd/journald.conf.d"] {
        let Ok(mut rd) = tokio::fs::read_dir(cfg.join(dir)).await else { continue };
        while let Ok(Some(ent)) = rd.next_entry().await {
            let n = ent.file_name().to_string_lossy().into_owned();
            if !n.ends_with(".conf") || n <= ours_name {
                continue;
            }
            let text = read_limited(&ent.path()).await.unwrap_or_default();
            if text.lines().any(|l| {
                let l = l.trim_start();
                l.starts_with("SystemMaxUse=") || l.starts_with("RuntimeMaxUse=")
            }) {
                later.push(format!("{dir}/{n}"));
            }
        }
    }
    if later.is_empty() {
        pass(name, "")
    } else {
        fail(name, format!("这些文件排在 Ferrite 的配置之后，也设了上限，会覆盖我们的设置：{}", later.join("、")))
    }
}

pub async fn activate(cfg: &AgentConfig) -> Result<(), String> {
    restart_journald(cfg, "").await
}

async fn restart_journald(cfg: &AgentConfig, prefix: &str) -> Result<(), String> {
    if cfg.fake.is_some() {
        fake_log(&cfg.root, &format!("{prefix}systemctl restart {JOURNALD_UNIT_NAME}")).await;
        return Ok(());
    }
    let r = run("systemctl", &["restart", JOURNALD_UNIT_NAME], CMD_TIMEOUT).await;
    if r.ok { Ok(()) } else { Err(format!("重启 systemd-journald 失败：{}", r.tail(10))) }
}

/// journald 在运行，并且能写进、读出一条新日志。
pub async fn health(cfg: &AgentConfig, started_ms: i64) -> Vec<Check> {
    let name = "系统日志能正常写入和读出";
    if cfg.fake.is_some() {
        fake_log(&cfg.root, "health-check journald").await;
        if cfg.fake_flag("fake-health-fail") {
            return vec![fail(&format!("（开发模式模拟）{name}"), "存在哨兵文件 fake-health-fail")];
        }
        return vec![pass("健康检查", "开发模式：未检查真实服务")];
    }
    let active = run("systemctl", &["is-active", "--quiet", JOURNALD_UNIT_NAME], CMD_TIMEOUT).await.ok;
    if !active {
        return vec![fail(name, "systemd-journald 没有在运行")];
    }
    let marker = format!("ferrite-journald-check-{started_ms}");
    let tag = "ferrite-journal-check";
    let w = run("logger", &["-t", tag, &marker], CMD_TIMEOUT).await;
    if !w.ok {
        return vec![fail(name, format!("logger 写入失败：{}", w.tail(3)))];
    }
    let since = format!("@{}", started_ms / 1000 - 1);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(5) {
        let r = run("journalctl", &["--no-pager", "-o", "cat", "-t", tag, "--since", &since], CMD_TIMEOUT).await;
        if r.stdout.lines().any(|l| l.trim() == marker) {
            return vec![pass(name, "")];
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    vec![fail(name, "写入的测试日志 5 秒内没有读出来")]
}

pub async fn rollback(cfg: &AgentConfig, snap: &JournaldSnapshot) -> (bool, Vec<String>) {
    let mut problems = Vec::new();
    let mut files_ok = true;
    for f in &snap.journald_files {
        if let Err(e) = executor::write_or_remove(&f.path, f.previous.as_deref(), f.mode).await {
            files_ok = false;
            problems.push(format!("恢复 {} 失败: {e}", f.path.display()));
        }
    }
    if let Err(e) = restart_journald(cfg, "rollback: ").await {
        problems.push(e);
    }
    (files_ok, problems)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrite_proto::logs::LogSource;

    /// 不加任何筛选
    fn all() -> JournalQuery {
        JournalQuery { since_us: None, until_us: None, max_priority: 7, keyword: None, ..q() }
    }

    fn q() -> JournalQuery {
        JournalQuery {
            source: LogSource::Dnsmasq,
            since_us: Some(1_700_000_000_123_456),
            until_us: Some(1_700_000_100_000_001),
            max_priority: 4,
            keyword: Some("--rm -rf /; `x`".into()),
            limit: 50,
            after_cursor: None,
        }
    }

    #[test]
    fn args_are_fixed_and_keyword_never_reaches_journalctl() {
        let a = journal_args(&q());
        assert!(a.iter().all(|x| !x.contains("rm -rf")), "{a:?}");
        assert!(a.contains(&"--priority=0..4".to_string()));
        assert!(a.contains(&"--since=@1700000000".to_string()));
        assert!(a.contains(&"--until=@1700000101".to_string()));
        assert!(a.contains(&"--reverse".to_string()));
        assert_eq!(a.last().unwrap(), "--unit=ferrite-dnsmasq.service");
        let f = journal_args(&JournalQuery { after_cursor: Some("s=1;i=2".into()), ..q() });
        assert!(f.contains(&"--after-cursor=s=1;i=2".to_string()) && !f.contains(&"--reverse".to_string()));
    }

    #[test]
    fn parses_string_and_byte_array_messages() {
        let l = r#"{"__REALTIME_TIMESTAMP":"1700000000000001","__CURSOR":"s=a","PRIORITY":"3","SYSLOG_IDENTIFIER":"pppd","_PID":"42","MESSAGE":"hello"}"#;
        let e = parse_entry(l).unwrap();
        assert_eq!((e.ts_us, e.priority, e.ident.as_str(), e.pid, e.message.as_str()), (1700000000000001, 3, "pppd", Some(42), "hello"));
        let b = r#"{"__REALTIME_TIMESTAMP":"1","__CURSOR":"s=b","MESSAGE":[104,105,255],"_COMM":"dnsmasq"}"#;
        let e = parse_entry(b).unwrap();
        assert_eq!((e.message.as_str(), e.ident.as_str(), e.priority), ("hi\u{fffd}", "dnsmasq", 6));
        let long = format!(r#"{{"__REALTIME_TIMESTAMP":"1","__CURSOR":"c","MESSAGE":"{}"}}"#, "中".repeat(2000));
        let mut e = parse_entry(&long).unwrap();
        assert!(select(&mut e, &all(), &[]) && e.message.ends_with("（已截断）"));
        assert!(parse_entry("not json").is_none());
    }

    #[test]
    fn keyword_matches_only_after_redaction() {
        let mut e = parse_entry(
            r#"{"__REALTIME_TIMESTAMP":"1700000050000000","__CURSOR":"c","PRIORITY":"3","MESSAGE":"password=Secr3t user=bob"}"#,
        )
        .unwrap();
        let query = JournalQuery { keyword: Some("secr3t".into()), ..q() };
        assert!(!select(&mut e.clone(), &query, &[]), "不能用关键字试出密码");
        assert!(select(&mut e, &JournalQuery { keyword: Some("BOB".into()), ..q() }, &[]));
        assert_eq!(e.message, "password=****** user=bob");
    }

    #[test]
    fn secret_on_truncation_boundary_is_masked() {
        // agent 知道的秘密：先脱敏再截断，不会漏出前半截
        let secret = "Edge-Secret-9876".to_string();
        let msg = format!("{}{secret} tail", "x".repeat(2040));
        let line = serde_json::json!({"__REALTIME_TIMESTAMP": "1", "__CURSOR": "c", "MESSAGE": msg}).to_string();
        let mut e = parse_entry(&line).unwrap();
        assert!(select(&mut e, &all(), std::slice::from_ref(&secret)));
        assert!(!e.message.contains("Edge-Se"), "{}", &e.message[2000..]);
        // 只有 panel 知道的秘密：消息已截断，末尾的前半截也要打码
        let mut cut = msg.clone();
        cut.truncate(2048);
        cut.push_str(ferrite_proto::logs::TRUNCATED_MARK);
        let masked = ferrite_proto::logs::redact(&cut, std::slice::from_ref(&secret));
        assert!(masked.ends_with("******…（已截断）") && !masked.contains("Edge-Se"), "{}", &masked[2000..]);
    }

    #[test]
    fn disk_usage_parses() {
        assert_eq!(parse_disk_usage("Archived and active journals take up 24.0M in the file system."), Some(25_165_824));
        assert_eq!(parse_disk_usage("... take up 1.5G in ..."), Some(1_610_612_736));
        assert_eq!(parse_disk_usage("nothing"), None);
    }
}
