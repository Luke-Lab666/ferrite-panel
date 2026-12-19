//! 内存数据库、临时配置目录和假执行 agent，覆盖备份、加密迁移与恢复边界。
use crate::{
    api_backup, backup,
    tests::{cookie_pair, login, req, req_from, send},
    tests_lan::{Env, env, lan50},
};
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    time::Duration,
};
const PW: &str = "a-brand-new-password";
const PASSPHRASE: &str = "independent-backup-test-passphrase";
const KEY: &str = "synthetic-device-key";
async fn setup() -> Env {
    let e = env(Duration::from_secs(15)).await;
    e.save_ok("logs/journald", json!({"max_use_mb":120})).await;
    e
}
async fn action(e: &Env, op: &str, body: Value) -> (u16, Value) {
    let r = req_from("POST", &format!("/api/backups/{op}"), Some(&e.ck), Some(body), "127.0.0.1");
    let (s, _, v) = send(&e.app, r).await;
    (s.as_u16(), v)
}
async fn ok(e: &Env, op: &str, body: Value) -> Value {
    let (s, v) = action(e, op, body).await;
    assert_eq!(s, 200, "{op} 请求失败");
    v
}
async fn create(e: &Env) -> Value {
    ok(e, "create", json!({})).await["id"].clone()
}
async fn plan(e: &Env, id: &Value, module: &str) -> Value {
    ok(e, "preview", json!({"id":id,"module":module})).await["token"].clone()
}
fn confirm(token: &Value) -> Value {
    json!({"token":token,"password":PW,"acknowledge":true})
}
fn bark(enabled: bool) -> Value {
    json!({"enabled":enabled,"devices":[{"name":"手机","device_key":KEY,"server":"https://example.test","events":["wan"]}]})
}

#[tokio::test]
async fn backup_endpoints_require_authentication_and_sensitive_operations_require_verification() {
    let e = setup().await;
    for op in ["list", "create", "policy", "preview", "export", "import", "delete", "restore"] {
        let method = if op == "list" { "GET" } else { "POST" };
        let r = req(method, &format!("/api/backups/{op}"), None, Some(json!({})));
        assert_eq!(send(&e.app, r).await.0, 401);
    }
    let id = create(&e).await;
    let (_, list) = e.get("/api/backups/list").await;
    assert_eq!(list["secure"], false);
    assert_eq!(e.post("/api/backups/delete", json!({"id":id,"password":PW})).await.0, 403);
    assert_eq!(action(&e, "delete", json!({"id":id,"password":"wrong"})).await.0, 403);
    assert_eq!(action(&e, "export", json!({"id":id,"password":PW,"passphrase":PW})).await.0, 400);
    assert_eq!(action(&e, "export", json!({"id":id,"password":PW,"passphrase":"short"})).await.0, 400);
    ok(&e, "delete", json!({"id":id,"password":PW})).await;
    assert!(backup::list(&e.state).await.unwrap().is_empty());
}

#[tokio::test]
async fn snapshots_include_only_saved_settings_and_reject_links() {
    let e = setup().await;
    e.save_ok("bark", bark(true)).await;
    let dir = e.data_dir.path();
    fs::write(dir.join("config/other.toml"), "invalid secret").unwrap();
    fs::write(dir.join("config/tls.applied.toml"), "private").unwrap();
    let id = create(&e).await;
    let (_, list) = e.get("/api/backups/list").await;
    assert_eq!(list["items"][0]["modules"], json!(["journald", "bark"]));
    assert!(!list.to_string().contains(KEY));
    assert_eq!(fs::metadata(dir.join("backup.key")).unwrap().permissions().mode() & 0o777, 0o600);
    let blob: Vec<u8> =
        e.state.db.call(|db| db.query_row("SELECT payload FROM config_backups", [], |r| r.get(0))).await.unwrap();
    assert!(!blob.windows(KEY.len()).any(|w| w == KEY.as_bytes()));
    assert_eq!(backup::get(&e.state, id.as_i64().unwrap()).await.unwrap().entries.len(), 2);
    symlink(dir.join("config/other.toml"), dir.join("config/lan.toml")).unwrap();
    assert_eq!(action(&e, "create", json!({})).await.0, 409);
    fs::remove_file(dir.join("backup.key")).unwrap();
    assert!(backup::get(&e.state, id.as_i64().unwrap()).await.is_err());
    assert!(!dir.join("backup.key").exists());
}

#[tokio::test]
async fn portable_round_trip_preserves_secrets_without_notifying() {
    let e = setup().await;
    const CIPHER: &str = "backup-fixture-1";
    let mut settings = bark(true);
    settings["devices"][0]["encryption"] = json!({"algorithm":"AES128","mode":"CBC","encryption_key":CIPHER});
    let r = req_from("POST", "/api/bark/save", Some(&e.ck), Some(settings), "127.0.0.1");
    assert_eq!(send(&e.app, r).await.0, 200);
    let id = create(&e).await;
    let file = ok(&e, "export", json!({"id":id,"password":PW,"passphrase":PASSPHRASE})).await["file"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(file.starts_with("FERRITE1.") && !file.contains(KEY) && !file.contains(CIPHER));
    let other = setup().await;
    let upload = |f: &str, p: &str| json!({"file":f,"password":PW,"passphrase":p});
    let (s, msg) = action(&other, "import", upload(&file, "wrong-password-test")).await;
    assert_eq!(s, 400);
    assert!(!msg.to_string().contains("wrong-password-test"));
    let mut bad = file.clone().into_bytes();
    bad[70] = if bad[70] == b'A' { b'B' } else { b'A' };
    assert_eq!(action(&other, "import", upload(std::str::from_utf8(&bad).unwrap(), PASSPHRASE)).await.0, 400);
    assert!(backup::list(&other.state).await.unwrap().is_empty());
    let imported = ok(&other, "import", upload(&file, PASSPHRASE)).await;
    assert!(!other.data_dir.path().join("config/bark.toml").exists());
    let p = ok(&other, "preview", json!({"id":imported["id"],"module":"bark"})).await;
    assert!(!p.to_string().contains(KEY) && !p.to_string().contains(CIPHER));
    assert!(p["target"].as_str().unwrap().contains("关闭"));
    let result = ok(&other, "restore", confirm(&p["token"])).await;
    assert!(result["previous"].is_i64());
    let cfg = other.state.bark.config.read().await;
    assert!(!cfg.enabled && cfg.devices[0].device_key == KEY);
    assert_eq!(cfg.devices[0].encryption.as_ref().unwrap().encryption_key, CIPHER);
    let (_, logs) = other.get("/api/logs/audit").await;
    let log = logs.to_string();
    assert!(!log.contains(KEY) && !log.contains(CIPHER) && !log.contains(PASSPHRASE) && !log.contains(&file));
    assert!(log.contains("backup_restored"));
}

#[tokio::test]
async fn restore_checks_session_staleness_ack_and_replay_and_keeps_a_restore_point() {
    let e = setup().await;
    let id = create(&e).await;
    let noop = ok(&e, "preview", json!({"id":id,"module":"journald"})).await;
    assert!(noop["token"].is_null());
    e.save_ok("logs/journald", json!({"max_use_mb":300})).await;
    let token = plan(&e, &id, "journald").await;
    e.save_ok("logs/journald", json!({"max_use_mb":350})).await;
    assert_eq!(action(&e, "restore", confirm(&token)).await.0, 409);
    let token = plan(&e, &id, "journald").await;
    let (_, other_ck, _) = login(&e.app, PW).await;
    let different = req_from(
        "POST",
        "/api/backups/restore",
        Some(&cookie_pair(&other_ck.unwrap())),
        Some(confirm(&token)),
        "127.0.0.1",
    );
    assert_eq!(send(&e.app, different).await.0, 409);
    assert_eq!(action(&e, "restore", json!({"token":token,"password":PW,"acknowledge":false})).await.0, 400);
    assert_eq!(action(&e, "restore", json!({"token":token,"password":"bad","acknowledge":true})).await.0, 403);
    let (_, before) = e.get("/api/logs/journald/config").await;
    let restored = ok(&e, "restore", confirm(&token)).await;
    assert_eq!(action(&e, "restore", confirm(&token)).await.0, 409);
    let (_, after) = e.get("/api/logs/journald/config").await;
    assert_ne!(after["revision"], before["revision"]);
    assert_eq!(after["config"]["max_use_mb"], 120);
    let back = plan(&e, &restored["previous"], "journald").await;
    ok(&e, "restore", confirm(&back)).await;
    assert_eq!(e.get("/api/logs/journald/config").await.1["config"]["max_use_mb"], 350);
}

#[tokio::test]
async fn restore_never_applies_lan_or_tailscale_and_respects_pending_changes() {
    let e = env(Duration::from_secs(30)).await;
    let first = lan50();
    e.save_ok("lan", first.clone()).await;
    e.save_ok("tailscale",json!({"prefs":{"accept_dns":false,"accept_routes":false,"routes":["192.0.2.0/24"],"advertise_exit":false,"exit_node":null,"allow_lan":false}})).await;
    let id = create(&e).await;
    let mut second = first.clone();
    second["dhcp"]["lease_minutes"] = json!(120);
    e.save_ok("lan", second).await;
    let p = plan(&e, &id, "lan").await;
    let path = e.data_dir.path().join("config/tls.pending.json");
    fs::write(&path, "{}").unwrap();
    assert_eq!(action(&e, "restore", confirm(&p)).await.0, 409);
    fs::remove_file(path).unwrap();
    let p = plan(&e, &id, "lan").await;
    let (_, change) = e.apply("lan").await;
    assert_eq!(change["result"], "applied");
    assert_eq!(action(&e, "restore", confirm(&p)).await.0, 409);
    e.decide("lan", "rollback-now", &change["change_id"]).await;
    let p = plan(&e, &id, "lan").await;
    ok(&e, "restore", confirm(&p)).await;
    assert_eq!(e.get("/api/lan/config").await.1["config"]["dhcp"]["lease_minutes"], 720);
    assert!(!e.agent_file("etc/ferrite/dnsmasq-lan.conf").exists());
    fs::remove_file(e.data_dir.path().join("config/tailscale.toml")).unwrap();
    let p = plan(&e, &id, "tailscale").await;
    ok(&e, "restore", confirm(&p)).await;
    assert!(!e.agent_file("fake-tailscale.json").exists());
    assert_eq!(e.get("/api/tailscale/config").await.1["prefs"]["routes"], json!(["192.0.2.0/24"]));
}

#[tokio::test]
async fn auto_is_opt_in_and_retention_is_separate() {
    let e = setup().await;
    assert!(!api_backup::automatic(&e.state).await.unwrap());
    ok(&e, "policy", json!({"enabled":true})).await;
    assert!(api_backup::automatic(&e.state).await.unwrap());
    assert!(!api_backup::automatic(&e.state).await.unwrap());
    for _ in 0..11 {
        create(&e).await;
    }
    let items = backup::list(&e.state).await.unwrap();
    assert_eq!(items.len(), 11);
    assert_eq!(items.iter().filter(|i| i.kind == backup::AUTO).count(), 1);
    ok(&e, "policy", json!({"enabled":false})).await;
}

#[tokio::test]
async fn malformed_or_unexpected_inputs_cannot_write_files() {
    let e = setup().await;
    assert_eq!(action(&e, "preview", json!({"id":42,"module":"../../etc/shadow"})).await.0, 400);
    let (s, b) = action(&e, "import", json!({"file":KEY,"password":PW,"passphrase":PASSPHRASE,"unexpected":KEY})).await;
    assert_eq!(s, 400);
    assert!(!b.to_string().contains(KEY));
    assert!(backup::import(&"x".repeat(1_400_001), PASSPHRASE).is_err());
    let id = create(&e).await;
    e.state.db.call(|db| db.execute("UPDATE config_backups SET payload=zeroblob(64)", [])).await.unwrap();
    assert_eq!(action(&e, "preview", json!({"id":id,"module":"journald"})).await.0, 400);
    assert!(backup::list(&e.state).await.unwrap().len() == 1);
}

#[tokio::test]
async fn ddns_restores_disabled_without_contacting_provider() {
    let e = setup().await;
    let record = json!({"name":"示例","enabled":true,"zone":"","host":"test-home","ipv4":true,"ipv6":false,
        "v4_source":"wan","v6_source":"wan","provider":{"kind":"duckdns","token":KEY}});
    e.save_ok("ddns", json!({"interval_min":8,"entries":[record]})).await;
    let id = create(&e).await;
    e.save_ok("ddns", json!({"interval_min":12,"entries":[]})).await;
    let p = ok(&e, "preview", json!({"id":id,"module":"ddns"})).await;
    assert!(!p.to_string().contains(KEY));
    assert_eq!(p["fields"], json!(["entries", "interval_min"]));
    ok(&e, "restore", confirm(&p["token"])).await;
    let saved = crate::api_ddns::load_saved(&e.state.cfg).await.unwrap().unwrap();
    assert!(!saved.entries[0].enabled);
    assert!(saved.entries[0].provider.secrets()[0] == KEY);
    assert!(crate::ddns_run::tick(&e.state, None).await.is_empty());
}

#[tokio::test]
async fn failed_revision_write_restores_saved_file() {
    let e = setup().await;
    let id = create(&e).await;
    e.save_ok("logs/journald", json!({"max_use_mb":200})).await;
    let (_, before) = e.get("/api/logs/journald/config").await;
    // 已有 5 个恢复点（上限）
    let snapshot = backup::capture(&e.state).await.unwrap();
    for _ in 0..5 {
        backup::store(&e.state, &snapshot, backup::PREVIOUS).await.unwrap();
    }
    let previous_ids = |items: Vec<backup::Item>| -> Vec<i64> {
        items.into_iter().filter(|i| i.kind == backup::PREVIOUS).map(|i| i.id).collect()
    };
    let kept = previous_ids(backup::list(&e.state).await.unwrap());
    e.state.db.call(|db|db.execute_batch("CREATE TRIGGER fail_revision BEFORE UPDATE ON module_state WHEN NEW.module='journald_saved_rev' BEGIN SELECT RAISE(ABORT, 'simulation'); END;")).await.unwrap();
    // 反复失败也不新增恢复点、不挤掉已有的
    for _ in 0..3 {
        let token = plan(&e, &id, "journald").await;
        assert_eq!(action(&e, "restore", confirm(&token)).await.0, 400);
    }
    assert_eq!(e.get("/api/logs/journald/config").await.1, before);
    assert_eq!(previous_ids(backup::list(&e.state).await.unwrap()), kept);
    // 成功恢复后才新增并轮转
    e.state.db.call(|db| db.execute_batch("DROP TRIGGER fail_revision;")).await.unwrap();
    let token = plan(&e, &id, "journald").await;
    let restored = ok(&e, "restore", confirm(&token)).await;
    let now = previous_ids(backup::list(&e.state).await.unwrap());
    assert_eq!(now.len(), 5);
    assert_eq!(now.iter().max().copied(), restored["previous"].as_i64());
    assert!(!now.contains(kept.iter().min().unwrap()));
}

#[tokio::test]
async fn backup_lock_blocks_competing_saves_and_releases_cleanly() {
    let e = setup().await;
    let path = "/api/logs/journald/save";
    let body = json!({"max_use_mb":200});
    let exclusive = e.state.backups.gate.write().await;
    assert_eq!(e.post(path, body.clone()).await.0, 409);
    assert_eq!(action(&e, "create", json!({})).await.0, 409);
    assert_eq!(e.get("/api/logs/journald/config").await.1["config"]["max_use_mb"], 120);
    drop(exclusive);
    assert_eq!(e.post(path, body).await.0, 200);
}

#[tokio::test]
async fn automatic_ignores_unchanged_config_and_rotates_separately() {
    let e = setup().await;
    ok(&e, "policy", json!({"enabled":true})).await;
    assert!(api_backup::automatic(&e.state).await.unwrap());
    e.state.db.call(|db| db.execute("UPDATE config_backups SET created_at=1", [])).await.unwrap();
    assert!(!api_backup::automatic(&e.state).await.unwrap());
    e.save_ok("logs/journald", json!({"max_use_mb":250})).await;
    assert!(api_backup::automatic(&e.state).await.unwrap());
    let snapshot = backup::capture(&e.state).await.unwrap();
    for kind in [backup::AUTO, backup::PREVIOUS] {
        for _ in 0..8 {
            backup::store(&e.state, &snapshot, kind).await.unwrap();
        }
    }
    let items = backup::list(&e.state).await.unwrap();
    assert_eq!(items.iter().filter(|i| i.kind == backup::AUTO).count(), 7);
    assert_eq!(items.iter().filter(|i| i.kind == backup::PREVIOUS).count(), 5);
}

#[tokio::test]
async fn proxy_disallows_restoring_native_https() {
    use crate::tests_proxy::{request, setup as proxy_setup};
    let local = setup().await;
    local.save_ok("tls", json!({"mode":"local_ca","domain":"ferrite.lan","port":8443})).await;
    let snapshot = backup::capture(&local.state).await.unwrap();
    let file = backup::export(&snapshot, PASSPHRASE).unwrap();
    let e = proxy_setup().await;
    let upload = json!({"password":PW,"passphrase":PASSPHRASE,"file":file});
    let (s, _, imported) = send(&e.app, request("POST", "/api/backups/import", Some(&e.ck), Some(upload))).await;
    assert_eq!(s, 200);
    let p = json!({"id":imported["id"],"module":"tls"});
    let (s, _, _) = send(&e.app, request("POST", "/api/backups/preview", Some(&e.ck), Some(p))).await;
    assert_eq!(s, 409);
}

#[tokio::test]
async fn ten_module_migration_revalidates_and_never_replaces_identity() {
    let e = setup().await;
    e.save_ok("wan", json!({"mode":"pppoe","iface":"eth0","username":"synthetic","password":KEY,"mtu":1492})).await;
    e.save_ok("lan", lan50()).await;
    e.save_ok("firewall", json!({"trusted_ifaces":[],"allow_wan_ping":false,"forwards":[]})).await;
    e.save_ok("ipv6", json!({"enabled":false,"subnet_id":0,"pd_prefix_len":null,"ula_prefix":"","devices":[]})).await;
    e.save_ok("dns", json!({"enabled":false,"domain":"lan","router_name":"gateway"})).await;
    e.save_ok("ddns", json!({"interval_min":7,"entries":[]})).await;
    e.save_ok("tls", json!({"mode":"local_ca","port":8443,"domain":"ferrite.lan"})).await;
    e.save_ok("tailscale",json!({"prefs":{"accept_dns":false,"accept_routes":false,"routes":[],"advertise_exit":false,"exit_node":null,"allow_lan":false}})).await;
    e.save_ok("bark", bark(true)).await;
    let snap = backup::capture(&e.state).await.unwrap();
    assert_eq!(snap.entries.len(), 10);
    let dest = env(Duration::from_secs(30)).await;
    let file = backup::export(&snap, PASSPHRASE).unwrap();
    let id = ok(&dest, "import", json!({"file":file,"password":PW,"passphrase":PASSPHRASE})).await["id"].clone();
    for module in backup::Module::ALL {
        let p = ok(&dest, "preview", json!({"id":id,"module":module.name()})).await;
        assert!(!p.to_string().contains(KEY));
        let (s, _) = action(&dest, "restore", confirm(&p["token"])).await;
        assert_eq!(s, 200, "{} 恢复失败", module.name());
        assert!(module.path(&dest.state).exists());
    }
    assert!(dest.get("/api/wan/config").await.1["password_set"].as_bool().unwrap());
    assert!(dest.get("/api/tls/status").await.1["running"].is_null());
    assert!(!dest.data_dir.path().join("tls/ca-ferrite.lan.key").exists());
    assert!(!dest.agent_file("etc/ferrite/firewall.nft").exists());
    assert!(!dest.agent_file("fake-tailscale.json").exists());
    assert_eq!(dest.get("/api/auth/me").await.0, 200);
    assert!(!dest.get("/api/logs/audit").await.1.to_string().contains(KEY));
}
