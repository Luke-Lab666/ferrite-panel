//! 日志全流程测试：panel 真实路由 + 进程内真实 agent（假执行，系统日志读 `fake-journal.jsonl`）。
//! 覆盖：未登录 401、审计记录与脱敏、筛选与翻页、导出（CSV 防注入、上限、导出本身记审计）、
//! 系统日志查询 / 翻页 / 导出 / 实时跟随、两道脱敏、journald 占用上限完整流程与互斥、老数据库升级。

use std::time::Duration;

use axum::{body::Body, http::StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::{
    tests::{req, send},
    tests_lan::{Env, env},
};

const MARKER: &str = "Pw-Marker-7Q!";

async fn raw(e: &Env, uri: &str) -> (StatusCode, String, String) {
    let resp = e.app.clone().oneshot(req("GET", uri, Some(&e.ck), None)).await.unwrap();
    let status = resp.status();
    let disp = resp
        .headers()
        .get("content-disposition")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    let bytes = axum::body::to_bytes(resp.into_body(), 64 << 20).await.unwrap();
    (status, disp, String::from_utf8_lossy(&bytes).into_owned())
}

fn pppoe(password: &str) -> Value {
    json!({ "mode": "pppoe", "iface": "eth0", "username": "u@isp", "password": password, "mtu": 1492,
            "service_name": null, "use_peer_dns": true })
}

fn entry(source: &str, ts_s: u64, prio: u8, ident: &str, msg: &str) -> String {
    json!({
        "_FAKE_SOURCE": source,
        "__REALTIME_TIMESTAMP": (ts_s * 1_000_000).to_string(),
        "__CURSOR": format!("s=fake;i={ts_s}"),
        "PRIORITY": prio.to_string(),
        "SYSLOG_IDENTIFIER": ident,
        "_PID": "42",
        "MESSAGE": msg,
    })
    .to_string()
}

fn journal(e: &Env, lines: &[String]) {
    std::fs::write(e.agent_file("fake-journal.jsonl"), lines.join("\n") + "\n").unwrap();
}

async fn audit_rows(e: &Env, query: &str) -> Vec<Value> {
    let (s, b) = e.get(&format!("/api/logs/audit?{query}")).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b["items"].as_array().unwrap().clone()
}

#[tokio::test]
async fn every_log_endpoint_requires_login() {
    let e = env(Duration::from_secs(5)).await;
    for (m, uri) in [
        ("GET", "/api/logs/audit"),
        ("GET", "/api/logs/audit/export"),
        ("GET", "/api/logs/system?source=kernel"),
        ("GET", "/api/logs/system/stream?source=kernel"),
        ("GET", "/api/logs/system/export?source=kernel"),
        ("GET", "/api/logs/journald/config"),
        ("GET", "/api/logs/journald/status"),
        ("POST", "/api/logs/journald/preview"),
        ("POST", "/api/logs/journald/save"),
        ("POST", "/api/logs/journald/apply"),
        ("POST", "/api/logs/journald/confirm"),
        ("POST", "/api/logs/journald/rollback-now"),
    ] {
        let body = (m == "POST").then(|| json!({ "max_use_mb": 200 }));
        let (s, _, _) = send(&e.app, req(m, uri, None, body)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "未登录 {m} {uri}");
    }
    // 没有任何删除 / 修改审计的接口
    for m in ["DELETE", "POST", "PUT"] {
        let (s, _, _) = send(&e.app, req(m, "/api/logs/audit", Some(&e.ck), None)).await;
        assert_ne!(s, StatusCode::OK, "{m} /api/logs/audit 不应存在");
    }
}

#[tokio::test]
async fn audit_records_who_what_and_never_the_password() {
    let e = env(Duration::from_secs(5)).await;
    // 登录失败（把密码误填进用户名）
    let (s, _, _) = send(
        &e.app,
        req("POST", "/api/auth/login", None, Some(json!({ "username": MARKER, "password": "x" }))),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // 保存 PPPoE：密码只记“已设置”；再改密码：只记“已修改”
    e.save_ok("wan", json!({ "mode": "dhcp", "iface": "eth0", "use_dns": true, "send_hostname": true })).await;
    e.save_ok("wan", pppoe(MARKER)).await;
    e.save_ok("wan", pppoe("another-Secret-1")).await;

    let rows = audit_rows(&e, "limit=200").await;
    let all = serde_json::to_string(&rows).unwrap();
    assert!(!all.contains(MARKER) && !all.contains("another-Secret-1"), "{all}");
    let saves: Vec<&Value> = rows.iter().filter(|r| r["action"] == "wan_saved").collect();
    assert_eq!(saves.len(), 3);
    assert!(saves[1]["detail"].as_str().unwrap().contains("password（已设置）"), "{}", saves[1]);
    assert!(saves[1]["detail"].as_str().unwrap().contains("mode：dhcp → pppoe"), "{}", saves[1]);
    assert_eq!(saves[0]["detail"], "password（已修改）");
    assert_eq!(saves[0]["text"], "WAN：保存配置");
    assert_eq!((saves[0]["category"].as_str(), saves[0]["module"].as_str()), (Some("config"), Some("wan")));
    assert_eq!(saves[0]["actor"], "admin");
    let failed = rows.iter().find(|r| r["action"] == "login_failed").unwrap();
    assert_eq!((failed["category"].as_str(), failed["result"].as_str()), (Some("auth"), Some("fail")));
    assert!(failed["actor"].as_str().unwrap().contains("***"), "{failed}");

    // 退出登录记下是谁
    let (s, _, _) = send(&e.app, req("POST", "/api/auth/logout", Some(&e.ck), None)).await;
    assert_eq!(s, StatusCode::OK);
    let n: (Option<String>,) = e
        .state
        .db
        .call(|c| c.query_row("SELECT actor FROM audit_log WHERE action='logout'", [], |r| Ok((r.get(0)?,))))
        .await
        .unwrap();
    assert_eq!(n.0.as_deref(), Some("admin"));
}

#[tokio::test]
async fn audit_filters_paging_and_bad_input() {
    let e = env(Duration::from_secs(5)).await;
    for _ in 0..3 {
        send(&e.app, req("POST", "/api/auth/login", None, Some(json!({ "username": "admin", "password": "bad" })))).await;
    }
    e.save_ok("wan", json!({ "mode": "dhcp", "iface": "eth0", "use_dns": true, "send_hostname": true })).await;

    assert!(audit_rows(&e, "category=auth&result=fail").await.len() >= 3);
    assert_eq!(audit_rows(&e, "module=wan").await.len(), 1);
    assert_eq!(audit_rows(&e, "q=dhcp").await.len(), 1);
    // 关键字是纯文本，不是 SQL 也不是通配符
    assert!(audit_rows(&e, "q=%27%20OR%201%3D1%20--").await.is_empty());
    assert!(audit_rows(&e, "q=%25").await.is_empty());
    // 翻页
    let (_, b) = e.get("/api/logs/audit?limit=2").await;
    let next = b["next_before_id"].as_i64().unwrap();
    let rest = audit_rows(&e, &format!("limit=200&before_id={next}")).await;
    assert!(rest.iter().all(|r| r["id"].as_i64().unwrap() < next));
    // 非法参数
    for q in ["category=root", "result=maybe", "module=ssh", "limit=abc", "evil=1", &format!("q={}", "x".repeat(65))] {
        let (s, _) = e.get(&format!("/api/logs/audit?{q}")).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{q}");
    }
}

#[tokio::test]
async fn audit_export_csv_is_injection_safe_capped_and_itself_audited() {
    let e = env(Duration::from_secs(5)).await;
    send(&e.app, req("POST", "/api/auth/login", None, Some(json!({ "username": "=cmd|' /C calc'!A0", "password": "x" }))))
        .await;
    let (s, disp, csv) = raw(&e, "/api/logs/audit/export?format=csv&tz=480").await;
    assert_eq!(s, StatusCode::OK);
    assert!(disp.contains("attachment") && disp.contains(".csv"), "{disp}");
    assert!(csv.starts_with('\u{FEFF}') && csv.contains("时间,用户,分类,动作"), "{csv}");
    assert!(csv.contains("\"'=c"), "公式开头的单元格要加 ' 前缀：{csv}");
    assert!(!csv.contains(",\"=c"), "{csv}");
    let (s, _, js) = raw(&e, "/api/logs/audit/export?format=json").await;
    assert_eq!(s, StatusCode::OK);
    assert!(serde_json::from_str::<Value>(&js).unwrap().is_array());
    assert_eq!(audit_rows(&e, "category=system").await.iter().filter(|r| r["action"] == "audit_exported").count(), 2);
    for q in ["format=xls", "tz=9999"] {
        assert_eq!(raw(&e, &format!("/api/logs/audit/export?{q}")).await.0, StatusCode::BAD_REQUEST, "{q}");
    }
    // 超过 1 万条：拒绝导出，提示缩小范围
    e.state
        .db
        .call(|c| {
            let tx = c.transaction()?;
            for _ in 0..10_001 {
                tx.execute("INSERT INTO audit_log (ts, action, category, result) VALUES (1, 'x', 'system', 'ok')", [])?;
            }
            tx.commit()
        })
        .await
        .unwrap();
    let (s, _, body) = raw(&e, "/api/logs/audit/export").await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("缩小"), "{body}");
}

#[tokio::test]
async fn system_logs_are_filtered_paged_redacted_twice_and_exported() {
    let e = env(Duration::from_secs(5)).await;
    // 面板保存了 PPPoE 密码，但还没应用（agent 不知道它）——面板这一道也要打码
    e.save_ok("wan", pppoe(MARKER)).await;
    let mut lines: Vec<String> = (0..30).map(|i| entry("pppoe", 1000 + i, 6, "pppd", &format!("line {i}"))).collect();
    lines.push(entry("pppoe", 2000, 3, "pppd", &format!("auth with {MARKER} failed")));
    lines.push(entry("kernel", 2001, 4, "kernel", "eth0: link down"));
    journal(&e, &lines);

    let (s, b) = e.get("/api/logs/system?source=pppoe&limit=10").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let entries = b["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 10);
    assert!(!b.to_string().contains(MARKER), "{b}");
    assert!(entries[0]["message"].as_str().unwrap().contains("******"));
    // 翻页：比上一页最旧的还早
    let before = b["next_before_us"].as_u64().unwrap();
    let (_, b2) = e.get(&format!("/api/logs/system?source=pppoe&limit=10&before_us={before}")).await;
    assert!(b2["entries"].as_array().unwrap().iter().all(|x| x["ts_us"].as_u64().unwrap() < before));
    // 级别、关键字
    let (_, b3) = e.get("/api/logs/system?source=pppoe&priority=3").await;
    assert_eq!(b3["entries"].as_array().unwrap().len(), 1);
    let (_, b4) = e.get(&format!("/api/logs/system?source=pppoe&q={}", &MARKER[..6])).await;
    assert!(b4["entries"].as_array().unwrap().is_empty(), "关键字试不出密码：{b4}");
    // 非法参数
    for q in ["source=ssh", "source=kernel&priority=9", "source=kernel&limit=-1", "source=kernel&unit=ssh", "source=kernel&cursor=x"] {
        assert_eq!(e.get(&format!("/api/logs/system?{q}")).await.0, StatusCode::BAD_REQUEST, "{q}");
    }
    // 导出：正序、带时间、脱敏、记审计
    let (s, disp, txt) = raw(&e, "/api/logs/system/export?source=pppoe&format=txt&tz=480").await;
    assert_eq!(s, StatusCode::OK);
    assert!(disp.contains("ferrite-pppoe-"), "{disp}");
    assert!(!txt.contains(MARKER), "{txt}");
    let first = txt.lines().next().unwrap();
    assert!(first.contains("pppd[42] <信息> line 0"), "{first}");
    assert_eq!(txt.lines().count(), 31);
    assert_eq!(audit_rows(&e, "category=system").await[0]["action"], "syslog_exported");
}

/// 页面上看到的不隐藏；导出（会发给别人）隐藏公网 IPv6 前缀、公网 IPv4 和 DUID，私网地址原样保留
#[tokio::test]
async fn exports_hide_public_addresses_and_duids_but_pages_do_not() {
    let e = env(Duration::from_secs(5)).await;
    let lines = vec![
        entry("network", 1000, 6, "systemd-networkd", "pppoe-wan: DHCPv6 PD prefix 240e:1:2:3::/60 from 203.0.113.9"),
        entry("network", 1001, 6, "systemd-networkd", "pppoe-wan: DHCP6 CLIENT: DUID: 00:03:00:01:aa:bb:cc:dd:ee:ff"),
        entry("network", 1002, 6, "systemd-networkd", "br-lan: gained fd12:3456:789a:1::1 and 192.168.50.1"),
        entry("ipv6", 1003, 6, "radvd", "sending RA with prefix 240e:1:2:3::/64"),
    ];
    journal(&e, &lines);
    let (_, page) = e.get("/api/logs/system?source=network").await;
    assert!(page.to_string().contains("240e:1:2:3::/60") && page.to_string().contains("203.0.113.9"), "页面不隐藏：{page}");
    let (_, radvd) = e.get("/api/logs/system?source=ipv6").await;
    assert!(radvd.to_string().contains("sending RA"), "radvd 日志来源可查：{radvd}");

    for format in ["txt", "json"] {
        let (s, _, out) = raw(&e, &format!("/api/logs/system/export?source=network&format={format}&tz=480")).await;
        assert_eq!(s, StatusCode::OK);
        for leaked in ["240e:1:2:3", "203.0.113.9", "aa:bb:cc:dd:ee:ff"] {
            assert!(!out.contains(leaked), "{format} 导出不能含 {leaked}：{out}");
        }
        assert!(out.contains("/60") && out.contains("fd12:3456:789a:1::1") && out.contains("192.168.50.1"), "{out}");
    }

    // 审计日志的导出也一样
    crate::auth::audit(&e.state.db, None, "ipv6_prefix_changed", "-", Some("当前前缀 [\"240e:1:2:3::\"]".into())).await;
    let rows = audit_rows(&e, "category=system").await;
    assert!(rows.iter().any(|r| r["detail"].as_str().is_some_and(|d| d.contains("240e:1:2:3::"))), "页面不隐藏：{rows:?}");
    let (s, _, csv) = raw(&e, "/api/logs/audit/export?format=csv&tz=480").await;
    assert_eq!(s, StatusCode::OK);
    assert!(csv.contains("ipv6_prefix_changed") && !csv.contains("240e:1:2:3"), "{csv}");
}

#[tokio::test]
async fn system_log_stream_pushes_new_entries() {
    let e = env(Duration::from_secs(5)).await;
    let mut lines = vec![entry("dnsmasq", 1000, 6, "dnsmasq", "old line")];
    journal(&e, &lines);
    let resp = e.app.clone().oneshot(req("GET", "/api/logs/system/stream?source=dnsmasq", Some(&e.ck), None)).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // 流是懒执行的：放到后台持续读，第一轮（只拿游标）跑完之后再追加新日志
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut body: Body = resp.into_body();
        loop {
            let f = crate::tests::next_frame_wait(&mut body, Duration::from_secs(30)).await;
            if tx.send(f).is_err() {
                break;
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    lines.push(entry("dnsmasq", 1001, 6, "dnsmasq-dhcp", "DHCPACK(br-lan) 192.168.50.10 lab-pc"));
    journal(&e, &lines);
    let frame = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let f = rx.recv().await.unwrap();
            if f.contains("event: entries") {
                return f;
            }
        }
    })
    .await
    .expect("5 秒内应推送新日志");
    assert!(frame.contains("DHCPACK") && !frame.contains("old line"), "{frame}");
}

#[tokio::test]
async fn journald_cap_full_flow() {
    let e = env(Duration::from_secs(5)).await;
    std::fs::write(e.agent_file("fake-journal-usage"), (300u64 * 1024 * 1024).to_string()).unwrap();
    // 范围外的值拒绝保存
    let (s, _) = e.post("/api/logs/journald/save", json!({ "max_use_mb": 10 })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // 预览：diff + 预检 + “会删旧日志”的警告
    let (_, p) = e.post("/api/logs/journald/preview", json!({ "max_use_mb": 200 })).await;
    assert!(p["diff"][0]["diff"].as_str().unwrap().contains("+SystemMaxUse=200M"), "{p}");
    assert!(p["issues"].to_string().contains("恢复不了"), "{p}");
    e.save_ok("logs/journald", json!({ "max_use_mb": 200 })).await;
    let (_, b) = e.apply("logs/journald").await;
    assert_eq!(b["result"], "applied", "{b}");
    // 待确认期间别的模块不能应用
    e.save_ok("wan", json!({ "mode": "dhcp", "iface": "eth0", "use_dns": true, "send_hostname": true })).await;
    assert_eq!(e.apply("wan").await.0, StatusCode::CONFLICT);
    assert_eq!(e.decide("logs/journald", "confirm", &b["change_id"]).await.0, StatusCode::OK);
    let (_, st) = e.get("/api/logs/journald/status").await;
    assert_eq!((st["current_mb"].as_u64(), st["usage_bytes"].as_u64()), (Some(200), Some(300 * 1024 * 1024)), "{st}");
    assert_eq!(st["unapplied_changes"], false);
    assert!(e.read("etc/systemd/journald.conf.d/90-ferrite.conf").contains("SystemMaxUse=200M"));
    let rows = audit_rows(&e, "module=journald").await;
    let actions: Vec<&str> = rows.iter().map(|r| r["action"].as_str().unwrap()).collect();
    assert!(actions.contains(&"journald_saved") && actions.contains(&"journald_apply_confirmed"), "{actions:?}");
    let saved = rows.iter().find(|r| r["action"] == "journald_saved").unwrap();
    assert_eq!(saved["detail"], "max_use_mb：（无） → 200");
}

#[tokio::test]
async fn old_database_is_upgraded_in_place() {
    let dir = tempfile::TempDir::new().unwrap();
    let path = dir.path().join("ferrite.db");
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "CREATE TABLE audit_log (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT, action TEXT NOT NULL, ip TEXT, detail TEXT);
             INSERT INTO audit_log (ts, actor, action) VALUES (1, 'admin', 'login_failed'), (2, 'admin', 'dns_rollback_timeout');",
        )
        .unwrap();
    }
    let db = crate::db::Db::open(&path).unwrap();
    let rows: Vec<(String, String, Option<String>)> = db
        .call(|c| {
            c.prepare("SELECT category, result, module FROM audit_log ORDER BY id")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect()
        })
        .await
        .unwrap();
    assert_eq!(rows, vec![("auth".into(), "fail".into(), None), ("apply".into(), "rollback".into(), Some("dns".into()))]);
    let vacuum: i64 = db.call(|c| c.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))).await.unwrap();
    assert_eq!(vacuum, 2);
}

#[tokio::test]
async fn hardening_truncation_keyword_txt_and_csv() {
    let e = env(Duration::from_secs(5)).await;
    // 只有 panel 知道的密码（已保存、未应用），正好横跨 agent 的 2048 字节截断位置
    e.save_ok("wan", pppoe(MARKER)).await;
    let long = format!("{}{MARKER} tail", "x".repeat(2042));
    journal(&e, &[
        entry("pppoe", 3000, 6, "pppd", &long),
        entry("pppoe", 3001, 6, "pppd", "first\nFAKE 2026-01-01 forged line\u{1b}[31m red"),
    ]);
    let (_, b) = e.get("/api/logs/system?source=pppoe").await;
    let msgs: Vec<&str> = b["entries"].as_array().unwrap().iter().map(|x| x["message"].as_str().unwrap()).collect();
    assert!(msgs.iter().all(|m| !m.contains(&MARKER[..4])), "截断处不能漏出密码前半截：{b}");
    assert!(msgs.iter().any(|m| m.ends_with("******…（已截断）")), "{b}");
    // TXT 导出：一条一行，换行和终端转义都被写成可见的转义
    let (_, _, txt) = raw(&e, "/api/logs/system/export?source=pppoe&format=txt&tz=480").await;
    assert_eq!(txt.lines().count(), 2, "{txt}");
    assert!(txt.contains("first\\nFAKE") && txt.contains("\\u{1b}[31m") && !txt.contains('\u{1b}'), "{txt}");

    // 审计：详情原文里带着只有 panel 知道的密码时，关键字也试不出来
    crate::audit_log::record(&e.state.db, Some("admin"), "dns_saved", "127.0.0.1", Some(format!("note {MARKER}"))).await;
    let rows = audit_rows(&e, "module=dns").await;
    assert!(!rows.is_empty() && rows.iter().all(|r| !r.to_string().contains(MARKER)), "{rows:?}");
    assert!(audit_rows(&e, &format!("q={}", &MARKER[..6])).await.is_empty(), "关键字试不出密码");
    let (_, _, csv) = raw(&e, &format!("/api/logs/audit/export?format=csv&q={}", &MARKER[..6])).await;
    assert_eq!(csv.lines().count(), 1, "导出也要复筛：{csv}");
    // CSV：全角等号开头也当公式处理
    assert_eq!(crate::audit_log::csv_cell("＝1+1"), "\"'＝1+1\"");
}

/// Cloudflare 证书令牌只在面板侧知道，系统日志和导出也要打码
#[tokio::test]
async fn acme_token_is_redacted_from_system_logs() {
    let e = env(Duration::from_secs(5)).await;
    let token = format!("cfTok-{}", "Z".repeat(34));
    let c = ferrite_core::tls::TlsConfig {
        mode: ferrite_core::tls::TlsMode::AcmeCloudflare,
        domain: "router.home.example.com".into(),
        acme: ferrite_core::tls::AcmeCfg { token: token.clone(), ..Default::default() },
        ..Default::default()
    };
    crate::tls_run::save(&e.state.cfg, &c).await.unwrap();
    journal(&e, &[entry("kernel", 3000, 4, "kernel", &format!("leaked {token} here"))]);
    let (s, b) = e.get("/api/logs/system?source=kernel").await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(!b.to_string().contains(&token) && b.to_string().contains("leaked ****** here"), "{b}");
    let (_, _, txt) = raw(&e, "/api/logs/system/export?source=kernel&format=txt&tz=0").await;
    assert!(!txt.contains(&token), "{txt}");
}
