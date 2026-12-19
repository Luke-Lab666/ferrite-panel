//! 审计日志：写入（统一入口，自动分类 + 脱敏）、查询、导出格式、留存清理。
//!
//! - 所有写入都经过 [`record`]：分类 / 结果 / 模块由动作名推出来；详情先过一遍脱敏规则再截断，
//!   配置变更只记“改了哪些项”（[`changed_fields`]），敏感项只写“已修改”，不写值。
//! - 留存：保留 [`RETAIN_DAYS`] 天、总共最多 [`MAX_ROWS`] 条；“认证失败”单独最多 [`MAX_AUTH_FAIL`] 条，
//!   有人狂刷错误登录也挤不掉配置变更记录。启动时和之后每小时清理一次，清理后归还磁盘空间。
//! - 只能看、不能改：没有删除接口，只有清理任务会删旧记录。

use std::time::Duration;

use ferrite_proto::logs::redact;
use rusqlite::params;
use serde::Serialize;
use serde_json::Value;

use crate::{
    db::{Db, now_secs},
    error::ApiError,
};

pub const RETAIN_DAYS: i64 = 180;
pub const MAX_ROWS: i64 = 50_000;
pub const MAX_AUTH_FAIL: i64 = 10_000;
/// 一次导出最多多少条 / 多少字节
pub const EXPORT_MAX_ROWS: usize = 10_000;
pub const EXPORT_MAX_BYTES: usize = 5 * 1024 * 1024;
/// 详情最长多少字符
const MAX_DETAIL: usize = 2000;

/// 各模块意图配置里属于秘密的字段名：变更摘要里只写“已修改”，不写值
pub const SECRET_FIELDS: &[&str] = &["password", "secret", "private_key", "psk", "token"];

/// 保存配置时的审计详情：改了哪些项（秘密字段只写“已修改”）。
pub fn save_summary<T: serde::Serialize>(old: Option<&T>, new: &T) -> String {
    let old = old.and_then(|o| serde_json::to_value(o).ok());
    changed_fields(old.as_ref(), &serde_json::to_value(new).unwrap_or_default(), SECRET_FIELDS)
}

// ───────────── 分类 ─────────────

/// 由动作名推出 (分类, 结果, 模块)。
/// 分类：auth（登录与账号）/ config（配置保存）/ apply（应用与回滚）/ system（其他，比如导出）。
/// 结果：ok / fail / rollback（变更被回滚了）。
pub fn classify(action: &str) -> (&'static str, &'static str, Option<&'static str>) {
    let module = [("docker_", "docker"), ("nas_", "nas"), ("wan_", "wan"), ("lan_", "lan"), ("fw_", "firewall"), ("policy_", "policy"), ("dns_", "dns"), ("journald_", "journald"), ("ddns_", "ddns"), ("bark_", "bark"), ("tailscale_", "tailscale"), ("ipv6_", "ipv6"), ("tls_", "tls")]
        .iter()
        .find(|(p, _)| action.starts_with(p))
        .map(|(_, m)| *m);
    let category = if matches!(
        action,
        "login_ok"
            | "login_failed"
            | "logout"
            | "session_revoked"
            | "sessions_revoked"
            | "password_changed"
            | "username_changed"
            | "password_verify_failed"
            | "recovery_codes_generated"
            | "recovery_codes_regenerated"
            | "recovery_login_ok"
            | "recovery_login_failed"
    ) || action.starts_with("passkey_") || action.starts_with("viewer_")
    {
        "auth"
    } else if matches!(action, "bark_test" | "ipv6_prefix_changed" | "tls_renewed" | "tls_reset") {
        "system"
    } else if module.is_some() && action.ends_with("_saved") {
        "config"
    } else if module.is_some() {
        "apply"
    } else {
        "system"
    };
    let result = if action.contains("failed") || action.ends_with("not_completed") {
        "fail"
    } else if action == "tls_reverted" || ["_rollback_manual", "_rollback_timeout", "_rollback_interrupted"].iter().any(|s| action.ends_with(s)) {
        "rollback"
    } else {
        "ok"
    };
    (category, result, module)
}

/// 动作的中文说明（页面和导出都用这一份）。
pub fn action_text(action: &str) -> String {
    let fixed = match action {
        "test_overrides_active" => "启动时启用了实验用环境变量",
        "viewer_created" => "创建只读账号",
        "viewer_disabled" => "停用只读账号",
        "viewer_enabled" => "启用只读账号",
        "viewer_sources" => "修改只读账号来源",
        "viewer_deleted" => "删除只读账号",
        "viewer_reset" => "重置只读账号密码",
        "login_ok" => "登录成功",
        "login_failed" => "登录失败",
        "logout" => "退出登录",
        "session_revoked" => "退出指定会话",
        "sessions_revoked" => "退出其他所有会话",
        "password_changed" => "修改密码",
        "username_changed" => "修改管理员用户名",
        "password_verify_failed" => "密码复核失败",
        "recovery_codes_generated" => "生成恢复码",
        "recovery_codes_regenerated" => "重新生成恢复码",
        "recovery_login_ok" => "用恢复码登录",
        "recovery_login_failed" => "恢复码登录失败",
        "quota_reached" => "设备用量达到配额",
        "device_alias" => "修改设备别名",
        "traffic_cleared" => "清空设备流量统计",
        "traffic_quality_test" => "发起连接质量检查",
        "traffic_speed_test" => "发起限量测速",
        "maintenance_wake" => "发送局域网唤醒请求",
        "maintenance_wake_failed" => "局域网唤醒请求失败",
        "maintenance_scheduled" => "设置定时重启",
        "maintenance_cancelled" => "取消定时重启",
        "maintenance_schedule_failed" => "修改定时重启失败",
        "maintenance_diagnostics" => "导出脱敏诊断摘要",
        "resource_failed" => "系统资源持续超限",
        "resource_recovered" => "系统资源恢复正常",
        "backup_created" => "创建配置备份",
        "backup_auto" => "自动备份配置",
        "backup_auto_failed" => "自动备份失败",
        "backup_policy" => "修改自动备份设置",
        "backup_imported" => "导入加密备份",
        "backup_exported" => "下载加密备份",
        "backup_deleted" => "删除配置备份",
        "backup_restored" => "从备份恢复配置",
        "backup_restore_failed" => "恢复配置失败",
        "audit_exported" => "导出审计日志",
        "syslog_exported" => "导出系统日志",
        "audit_pruned" => "自动清理审计日志",
        "tailscale_login_requested" => "Tailscale：请求登录",
        "tailscale_logout" => "Tailscale：注销",
        "tailscale_account_failed" => "Tailscale：账号操作失败",
        "docker_operation" => "应用操作",
        "docker_operation_failed" => "应用操作失败",
        "bark_saved" => "Bark：保存通知设置",
        "bark_test" => "Bark：请求测试通知",
        "ddns_update_now" => "DDNS：立即更新",
        "ddns_update_failed" => "DDNS：立即更新失败",
        "ipv6_prefix_changed" => "IPv6：局域网前缀变化",
        "tls_sites_saved" => "修改本机证书检查列表",
        "tls_saved" => "HTTPS：保存设置",
        "tls_applied_pending" => "HTTPS：已开启，等待确认",
        "tls_confirmed" => "HTTPS：已确认生效",
        "tls_reverted" => "HTTPS：已恢复原设置",
        "tls_disabled" => "HTTPS：已关闭",
        "tls_failed" => "HTTPS：证书申请或加载失败",
        "tls_renewed" => "HTTPS：证书已续签",
        "tls_reset" => "HTTPS：命令行关闭",
        "passkey_registered" => "绑定 Passkey",
        "passkey_register_failed" => "绑定 Passkey 失败",
        "passkey_renamed" => "Passkey 改名",
        "passkey_revoked" => "吊销 Passkey",
        "passkey_login_ok" => "用 Passkey 登录",
        "passkey_login_failed" => "Passkey 登录失败",
        _ => "",
    };
    if !fixed.is_empty() {
        return fixed.into();
    }
    let (_, _, module) = classify(action);
    let label = match module {
        Some("docker") => "应用与容器",
        Some("nas") => "数据卷与共享",
        Some("wan") => "WAN",
        Some("lan") => "LAN",
        Some("policy") => "设备策略",
        Some("firewall") => "防火墙",
        Some("dns") => "DNS",
        Some("journald") => "日志上限",
        Some("ddns") => "DDNS",
        Some("tailscale") => "Tailscale",
        Some("ipv6") => "IPv6",
        _ => return action.into(),
    };
    let what = [
        ("_saved", "保存配置"),
        ("_apply_requested", "发起应用"),
        ("_applied_pending", "已应用，等待确认"),
        ("_apply_failed", "应用失败"),
        ("_apply_confirmed", "变更已确认生效"),
        ("_rollback_manual", "已立即回滚"),
        ("_rollback_timeout", "超时未确认，已自动回滚"),
        ("_rollback_interrupted", "应用被中断，已自动回滚"),
        ("_apply_not_completed", "应用没有完成"),
        ("_confirm_clicked", "点击确认"),
        ("_rollback_clicked", "点击立即回滚"),
    ]
    .iter()
    .find(|(suffix, _)| action.ends_with(suffix))
    .map_or(action, |(_, t)| t);
    format!("{label}：{what}")
}

pub fn category_text(c: &str) -> &'static str {
    match c {
        "auth" => "登录与账号",
        "config" => "配置保存",
        "apply" => "应用与回滚",
        _ => "系统",
    }
}

pub fn result_text(r: &str) -> &'static str {
    match r {
        "fail" => "失败",
        "rollback" => "已回滚",
        _ => "成功",
    }
}

// ───────────── 写入 ─────────────

/// 写一条审计。详情先脱敏（兜底：调用方本来就不该传秘密进来）再截断。写失败只记警告，不影响请求本身。
pub async fn record(db: &Db, actor: Option<&str>, action: &'static str, ip: &str, detail: Option<String>) {
    let (category, result, module) = classify(action);
    let (actor, ip) = (actor.map(str::to_owned), ip.to_owned());
    let detail = detail.map(|d| truncate(&redact(&d, &[]), MAX_DETAIL));
    let now = now_secs();
    let r = db
        .call(move |c| {
            c.execute(
                "INSERT INTO audit_log (ts, actor, action, ip, detail, category, result, module)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![now, actor, action, ip, detail, category, result, module],
            )
        })
        .await;
    if let Err(e) = r {
        tracing::warn!("写审计日志失败: {e:?}");
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// 应用失败的详情：阶段、是否已回滚、没通过的检查项名称（不带检查输出，输出里可能有工具的原文）。
pub fn fail_detail(stage: ferrite_proto::ApplyStage, rolled_back: bool, checks: &[ferrite_proto::Check]) -> String {
    let failed: Vec<&str> = checks.iter().filter(|c| c.is_fail()).map(|c| c.name.as_str()).collect();
    let mut s = format!("stage={stage:?} rolled_back={rolled_back}");
    if !failed.is_empty() {
        s.push_str(&format!(" 未通过：{}", failed.join("、")));
    }
    s
}

/// 配置变更摘要：比较保存前后的意图配置，列出改了哪些项。
/// 普通项写“旧 → 新”；`secret_keys` 里的项（比如 PPPoE 密码）只写“（已修改 / 已设置 / 已移除）”，绝不写值；
/// 列表只写条数变化。
pub fn changed_fields(old: Option<&Value>, new: &Value, secret_keys: &[&str]) -> String {
    let mut out = Vec::new();
    walk("", old.unwrap_or(&Value::Null), new, secret_keys, &mut out);
    if out.is_empty() {
        return "没有改动".into();
    }
    let total = out.len();
    let mut s = String::new();
    for (i, item) in out.iter().enumerate() {
        if s.chars().count() + item.chars().count() > 900 {
            s.push_str(&format!("…等共 {total} 项"));
            return s;
        }
        if i > 0 {
            s.push('；');
        }
        s.push_str(item);
    }
    s
}

fn walk(path: &str, old: &Value, new: &Value, secret_keys: &[&str], out: &mut Vec<String>) {
    if old == new {
        return;
    }
    let key = path.rsplit('.').next().unwrap_or(path);
    if secret_keys.contains(&key) {
        out.push(match (old.is_null(), new.is_null()) {
            // 用括号而不是冒号：写入时的脱敏会把“键：值”的值打码
            (true, false) => format!("{path}（已设置）"),
            (false, true) => format!("{path}（已移除）"),
            _ => format!("{path}（已修改）"),
        });
        return;
    }
    match (old, new) {
        (Value::Object(a), Value::Object(b)) => {
            let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
            keys.sort();
            keys.dedup();
            for k in keys {
                let p = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                walk(&p, a.get(k).unwrap_or(&Value::Null), b.get(k).unwrap_or(&Value::Null), secret_keys, out);
            }
        }
        // 整个对象新增或移除：逐项展开，不把整个对象原样打印出来（里面可能有敏感项）
        (Value::Null, Value::Object(b)) => {
            for (k, v) in b {
                let p = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                walk(&p, &Value::Null, v, secret_keys, out);
            }
        }
        (Value::Object(a), Value::Null) => {
            for (k, v) in a {
                let p = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                walk(&p, v, &Value::Null, secret_keys, out);
            }
        }
        _ if old.is_array() || new.is_array() => {
            let n_old = old.as_array().map_or(0, Vec::len);
            let n_new = new.as_array().map_or(0, Vec::len);
            if n_old == n_new {
                out.push(format!("{path}：已修改（{n_new} 项）"));
            } else {
                out.push(format!("{path}：{n_old} → {n_new} 项"));
            }
        }
        _ => out.push(format!("{path}：{} → {}", short(old), short(new))),
    }
}

fn short(v: &Value) -> String {
    let s = match v {
        Value::Null => "（无）".to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    truncate(&s, 60)
}

// ───────────── 查询 ─────────────

#[derive(Debug, Default, Clone)]
pub struct Filter {
    /// 秒
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub category: Option<String>,
    pub result: Option<String>,
    pub module: Option<String>,
    pub actor: Option<String>,
    /// 关键字：在用户、动作、IP、详情里找（纯文本，不是通配符）
    pub q: Option<String>,
    /// 翻页：只要 id 比它小的
    pub before_id: Option<i64>,
}

#[derive(Debug, Serialize, Clone)]
pub struct Item {
    pub id: i64,
    /// 秒
    pub ts: i64,
    pub actor: Option<String>,
    pub action: String,
    /// 动作的中文说明
    pub text: String,
    pub category: String,
    pub result: String,
    pub module: Option<String>,
    pub ip: Option<String>,
    pub detail: Option<String>,
}

/// 按条件查，最新的在前。所有条件都走 SQL 参数，不拼接语句。
pub async fn query(db: &Db, f: Filter, limit: usize) -> Result<Vec<Item>, ApiError> {
    let limit = limit as i64;
    db.call(move |c| {
        let mut stmt = c.prepare(
            "SELECT id, ts, actor, action, category, result, module, ip, detail FROM audit_log
             WHERE (?1 IS NULL OR ts >= ?1) AND (?2 IS NULL OR ts <= ?2)
               AND (?3 IS NULL OR category = ?3) AND (?4 IS NULL OR result = ?4) AND (?5 IS NULL OR module = ?5)
               AND (?6 IS NULL OR actor = ?6)
               AND (?7 IS NULL OR instr(lower(coalesce(actor,'') || ' ' || action || ' ' || coalesce(ip,'') || ' ' ||
                                              coalesce(detail,'')), lower(?7)) > 0)
               AND (?8 IS NULL OR id < ?8)
             ORDER BY id DESC LIMIT ?9",
        )?;
        let rows = stmt.query_map(
            params![f.from, f.to, f.category, f.result, f.module, f.actor, f.q, f.before_id, limit],
            |r| {
                Ok(Item {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    actor: r.get(2)?,
                    action: r.get(3)?,
                    text: action_text(&r.get::<_, String>(3)?),
                    category: r.get::<_, Option<String>>(4)?.unwrap_or_else(|| "system".into()),
                    result: r.get::<_, Option<String>>(5)?.unwrap_or_else(|| "ok".into()),
                    module: r.get(6)?,
                    ip: r.get(7)?,
                    detail: r.get(8)?,
                })
            },
        )?;
        rows.collect()
    })
    .await
}

// ───────────── 留存 ─────────────

/// 清理一次，返回删掉的条数。
pub async fn prune(db: &Db, now: i64) -> Result<usize, ApiError> {
    db.call(move |c| {
        let tx = c.transaction()?;
        let mut n = tx.execute("DELETE FROM audit_log WHERE ts < ?1", [now - RETAIN_DAYS * 86_400])?;
        // 认证失败单独限额（先删它们，避免挤掉别的记录）
        n += tx.execute(
            "DELETE FROM audit_log WHERE category = 'auth' AND result = 'fail' AND id NOT IN
               (SELECT id FROM audit_log WHERE category = 'auth' AND result = 'fail' ORDER BY id DESC LIMIT ?1)",
            [MAX_AUTH_FAIL],
        )?;
        n += tx.execute(
            "DELETE FROM audit_log WHERE id NOT IN (SELECT id FROM audit_log ORDER BY id DESC LIMIT ?1)",
            [MAX_ROWS],
        )?;
        tx.commit()?;
        if n > 0 {
            // 把删掉的空间还给磁盘（数据库已设为增量回收模式）
            c.execute_batch("PRAGMA incremental_vacuum;")?;
        }
        Ok(n)
    })
    .await
}

/// 启动时清理一次，之后每小时一次。删了东西会记一条审计（system 类）。
pub fn spawn_retention(db: Db, mut shutdown: tokio::sync::watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(3600));
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = shutdown.changed() => break,
            }
            match prune(&db, now_secs()).await {
                Ok(0) => {}
                Ok(n) => {
                    record(&db, None, "audit_pruned", "panel", Some(format!("清理了 {n} 条过期或超额的记录"))).await;
                    // 这条记录本身也算数：再清一次，保证清理后总数不超过上限
                    if let Err(e) = prune(&db, now_secs()).await {
                        tracing::warn!("清理审计日志失败: {e:?}");
                    }
                }
                Err(e) => tracing::warn!("清理审计日志失败: {e:?}"),
            }
        }
    });
}

// ───────────── 导出格式 ─────────────

/// Unix 秒 + 时区偏移（分钟）→ `YYYY-MM-DD HH:MM:SS`
pub fn fmt_time(secs: i64, offset_min: i32) -> String {
    let t = secs + i64::from(offset_min) * 60;
    let (days, rem) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    // Howard Hinnant 的 civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// CSV 单元格：一律加引号、引号加倍；以 `= + - @` 或制表符 / 回车开头的前面加 `'`，
/// 防止用 Excel 打开时被当成公式执行（CSV 注入）。
pub fn csv_cell(s: &str) -> String {
    // 表格软件会把这些开头的单元格当公式执行（含全角写法，部分输入法下 Excel 也认）
    let guarded = if s.starts_with(['=', '+', '-', '@', '\t', '\r', '\n', '＝', '＋', '－', '＠']) { format!("'{s}") } else { s.to_string() };
    format!("\"{}\"", guarded.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn classifies_actions() {
        assert_eq!(classify("login_failed"), ("auth", "fail", None));
        assert_eq!(classify("logout"), ("auth", "ok", None));
        assert_eq!(classify("wan_saved"), ("config", "ok", Some("wan")));
        assert_eq!(classify("fw_apply_failed"), ("apply", "fail", Some("firewall")));
        assert_eq!(classify("dns_rollback_timeout"), ("apply", "rollback", Some("dns")));
        assert_eq!(classify("lan_rollback_clicked"), ("apply", "ok", Some("lan")));
        assert_eq!(classify("journald_apply_not_completed"), ("apply", "fail", Some("journald")));
        assert_eq!(classify("audit_exported"), ("system", "ok", None));
        assert_eq!(action_text("dns_rollback_timeout"), "DNS：超时未确认，已自动回滚");
        assert_eq!(action_text("login_failed"), "登录失败");
        assert_eq!(action_text("weird_thing"), "weird_thing");
    }

    #[test]
    fn changed_fields_never_prints_secret_values() {
        let old = json!({"mode":"dhcp","iface":"eth0","use_dns":true});
        let new = json!({"mode":"pppoe","iface":"eth0","username":"u@isp","password":"Hunter2!","mtu":1492});
        let s = changed_fields(Some(&old), &new, &["password"]);
        assert!(!s.contains("Hunter2"), "{s}");
        assert!(s.contains("password（已设置）") && s.contains("mode：dhcp → pppoe") && s.contains("use_dns：true → （无）"), "{s}");
        let s2 = changed_fields(Some(&new), &json!({"mode":"pppoe","iface":"eth0","username":"u@isp","password":"X","mtu":1492}), &["password"]);
        assert_eq!(s2, "password（已修改）");
        assert_eq!(redact(&s2, &[]), s2, "摘要写入时的脱敏不能把它吃掉");
        assert_eq!(changed_fields(Some(&new), &new, &["password"]), "没有改动");
        let l = changed_fields(Some(&json!({"records":[1,2]})), &json!({"records":[1,2,3]}), &[]);
        assert_eq!(l, "records：2 → 3 项");
        let first = changed_fields(None, &json!({"dhcp":{"enabled":true}}), &[]);
        assert_eq!(first, "dhcp.enabled：（无） → true");
    }

    #[test]
    fn time_and_csv_formatting() {
        assert_eq!(fmt_time(0, 0), "1970-01-01 00:00:00");
        assert_eq!(fmt_time(1_797_350_000, 480), "2026-12-15 23:53:20");
        assert_eq!(fmt_time(951_782_400, 0), "2000-02-29 00:00:00");
        assert_eq!(csv_cell("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_cell("-1+1"), "\"'-1+1\"");
        assert_eq!(csv_cell("普通 文本"), "\"普通 文本\"");
    }

    #[tokio::test]
    async fn prune_keeps_caps_and_auth_failures_cannot_evict_config_changes() {
        let db = Db::open_memory().unwrap();
        let now = now_secs();
        db.call(move |c| {
            let tx = c.transaction()?;
            {
                let mut ins = tx.prepare(
                    "INSERT INTO audit_log (ts, actor, action, ip, detail, category, result, module) VALUES (?1,?2,?3,?4,NULL,?5,?6,?7)",
                )?;
                // 很旧的
                ins.execute(params![now - (RETAIN_DAYS + 1) * 86_400, "admin", "wan_saved", "1.1.1.1", "config", "ok", "wan"])?;
                // 一批配置变更
                for _ in 0..100 {
                    ins.execute(params![now - 60, "admin", "lan_saved", "1.1.1.1", "config", "ok", "lan"])?;
                }
                // 之后有人狂刷错误登录
                for _ in 0..(MAX_AUTH_FAIL + 2000) {
                    ins.execute(params![now, "ad***", "login_failed", "6.6.6.6", "auth", "fail", Option::<&str>::None])?;
                }
            }
            tx.commit()
        })
        .await
        .unwrap();
        let n = prune(&db, now).await.unwrap();
        assert_eq!(n, 1 + 2000);
        let (cfg, fails): (i64, i64) = db
            .call(|c| {
                c.query_row(
                    "SELECT sum(category='config'), sum(category='auth' AND result='fail') FROM audit_log",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })
            .await
            .unwrap();
        assert_eq!((cfg, fails), (100, MAX_AUTH_FAIL));
    }
}
