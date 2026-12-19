//! Passkey 端到端测试：真的开 HTTPS，用软件模拟的验证器（ECDSA P-256，"none" 证明）走完整的绑定和登录。

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use axum::http::StatusCode;
use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::tests::{req, send};
use crate::tests_tls::{T, setup};

const PW: &str = "a-brand-new-password";

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}
fn unb64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).unwrap()
}

// ───────────── 最小 CBOR 编码 ─────────────

fn cbor_head(major: u8, n: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend([m | 24, n as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes());
        }
        _ => {
            out.push(m | 26);
            out.extend((n as u32).to_be_bytes());
        }
    }
}
fn cbor_int(i: i64, out: &mut Vec<u8>) {
    if i >= 0 { cbor_head(0, i as u64, out) } else { cbor_head(1, (-1 - i) as u64, out) }
}
fn cbor_bytes(b: &[u8], out: &mut Vec<u8>) {
    cbor_head(2, b.len() as u64, out);
    out.extend(b);
}
fn cbor_text(t: &str, out: &mut Vec<u8>) {
    cbor_head(3, t.len() as u64, out);
    out.extend(t.as_bytes());
}

// ───────────── 软件验证器 ─────────────

struct Authenticator {
    key: EcdsaKeyPair,
    cred_id: Vec<u8>,
    user_handle: Vec<u8>,
    counter: u32,
    /// true = 模拟同步型 Passkey，计数器一直是 0
    synced: bool,
}

impl Authenticator {
    fn new(synced: bool) -> Self {
        Self {
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap(),
            cred_id: crate::auth::random_bytes::<16>().to_vec(),
            user_handle: vec![],
            counter: 0,
            synced,
        }
    }

    fn cose_key(&self) -> Vec<u8> {
        let pk = self.key.public_key().as_ref();
        let mut o = Vec::new();
        cbor_head(5, 5, &mut o);
        cbor_int(1, &mut o);
        cbor_int(2, &mut o); // kty: EC2
        cbor_int(3, &mut o);
        cbor_int(-7, &mut o); // alg: ES256
        cbor_int(-1, &mut o);
        cbor_int(1, &mut o); // crv: P-256
        cbor_int(-2, &mut o);
        cbor_bytes(&pk[1..33], &mut o);
        cbor_int(-3, &mut o);
        cbor_bytes(&pk[33..65], &mut o);
        o
    }

    fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        json!({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false}).to_string().into_bytes()
    }

    /// 回应注册：options 是服务器给的 publicKey 选项
    fn register(&mut self, options: &Value, origin: &str, rp_id: &str) -> Value {
        let pk = &options["publicKey"];
        self.user_handle = unb64(pk["user"]["id"].as_str().unwrap());
        let cd = Self::client_data("webauthn.create", pk["challenge"].as_str().unwrap(), origin);
        let mut auth = Sha256::digest(rp_id.as_bytes()).to_vec();
        auth.push(0x45); // UP | UV | AT
        auth.extend(self.counter.to_be_bytes());
        auth.extend([0u8; 16]); // AAGUID
        auth.extend((self.cred_id.len() as u16).to_be_bytes());
        auth.extend(&self.cred_id);
        auth.extend(self.cose_key());
        let mut att = Vec::new();
        cbor_head(5, 3, &mut att);
        cbor_text("fmt", &mut att);
        cbor_text("none", &mut att);
        cbor_text("attStmt", &mut att);
        cbor_head(5, 0, &mut att);
        cbor_text("authData", &mut att);
        cbor_bytes(&auth, &mut att);
        json!({
            "id": b64(&self.cred_id), "rawId": b64(&self.cred_id), "type": "public-key", "extensions": {},
            "response": {"attestationObject": b64(&att), "clientDataJSON": b64(&cd)}
        })
    }

    /// 回应登录
    fn assert(&mut self, options: &Value, origin: &str, rp_id: &str) -> Value {
        if !self.synced {
            self.counter += 1;
        }
        let pk = &options["publicKey"];
        let cd = Self::client_data("webauthn.get", pk["challenge"].as_str().unwrap(), origin);
        let mut auth = Sha256::digest(rp_id.as_bytes()).to_vec();
        auth.push(0x05); // UP | UV
        auth.extend(self.counter.to_be_bytes());
        let mut msg = auth.clone();
        msg.extend(Sha256::digest(&cd));
        let sig = self.key.sign(&SystemRandom::new(), &msg).unwrap();
        json!({
            "id": b64(&self.cred_id), "rawId": b64(&self.cred_id), "type": "public-key", "extensions": {},
            "response": {
                "authenticatorData": b64(&auth), "clientDataJSON": b64(&cd),
                "signature": b64(sig.as_ref()), "userHandle": b64(&self.user_handle)
            }
        })
    }
}

// ───────────── HTTPS 上的请求 ─────────────

struct H {
    t: T,
    c: reqwest::Client,
    ck: String,
}

impl H {
    async fn new() -> Self {
        let t = setup().await;
        let (c, ck) = t.https_ready().await;
        Self { t, c, ck }
    }
    fn origin(&self) -> String {
        format!("https://ferrite.lan:{}", self.t.port)
    }
    async fn call(&self, method: &str, path: &str, ck: Option<&str>, body: Option<Value>) -> (u16, Value, Option<String>) {
        let m = reqwest::Method::from_bytes(method.as_bytes()).unwrap();
        let mut r = self.c.request(m, self.t.url(path));
        if let Some(ck) = ck {
            r = r.header("cookie", ck);
        }
        if let Some(b) = body {
            r = r.header("content-type", "application/json").body(b.to_string());
        }
        let resp = r.send().await.unwrap();
        let status = resp.status().as_u16();
        let sc = resp.headers().get("set-cookie").map(|v| v.to_str().unwrap().to_string());
        let text = resp.text().await.unwrap();
        (status, serde_json::from_str(&text).unwrap_or(Value::Null), sc)
    }
    async fn register(&self, a: &mut Authenticator, name: &str) -> (u16, Value) {
        let (s, b, _) = self.call("POST", "/api/auth/passkeys/register/start", Some(&self.ck), Some(json!({"password": PW, "name": name}))).await;
        assert_eq!(s, 200, "{b}");
        assert_eq!(b["options"]["publicKey"]["authenticatorSelection"]["residentKey"], "required");
        let cred = a.register(&b["options"], &self.origin(), "ferrite.lan");
        let (s, b, _) = self.call("POST", "/api/auth/passkeys/register/finish", Some(&self.ck), Some(json!({"ceremony": b["ceremony"], "credential": cred}))).await;
        (s, b)
    }
    async fn login_start(&self) -> Value {
        let (s, b, _) = self.call("POST", "/api/auth/passkey/login/start", None, Some(json!({}))).await;
        assert_eq!(s, 200, "{b}");
        b
    }
    async fn login_finish(&self, ceremony: &Value, cred: Value) -> (u16, Value, Option<String>) {
        self.call("POST", "/api/auth/passkey/login/finish", None, Some(json!({"ceremony": ceremony, "credential": cred}))).await
    }
    async fn login(&self, a: &mut Authenticator) -> (u16, Value, Option<String>) {
        let st = self.login_start().await;
        let cred = a.assert(&st["options"], &self.origin(), "ferrite.lan");
        self.login_finish(&st["ceremony"], cred).await
    }
}

#[tokio::test]
async fn registered_passkey_keeps_the_same_admin_after_rename() {
    let h = H::new().await;
    let mut key = Authenticator::new(false);
    assert_eq!(h.register(&mut key, "设备").await.0, 200);
    let (_, _, cookie) = h.login(&mut key).await;
    let old = crate::tests::cookie_pair(&cookie.unwrap());
    let body = json!({"new_username":"owner","current_password":PW});
    let (code, _, clear) = h.call("POST", "/api/auth/change-username", Some(&h.ck), Some(body)).await;
    assert_eq!(code, 200);
    let clear = clear.unwrap();
    assert!(clear.starts_with("__Host-ferrite_session=") && clear.contains("Secure") && clear.contains("Max-Age=0"));
    assert_eq!(h.call("GET", "/api/auth/me", Some(&old), None).await.0, 401);
    let (code, body, cookie) = h.login(&mut key).await;
    assert_eq!(code, 200);
    assert_eq!(body["username"], "owner");
    let ck = crate::tests::cookie_pair(&cookie.unwrap());
    let (_, me, _) = h.call("GET", "/api/auth/me", Some(&ck), None).await;
    assert_eq!(me["role"], "admin");
    assert_eq!(me["username"], "owner");
    let (_, keys, _) = h.call("GET", "/api/auth/passkeys", Some(&ck), None).await;
    assert_eq!(keys["passkeys"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn passkey_uses_proxy_origin_and_domain_for_registration_and_login() {
    use crate::tests_proxy::{ORIGIN, request, setup as proxy_setup};
    let env = proxy_setup().await;
    let mut device = Authenticator::new(false);
    let domain = "router.example.test";
    let (_, _, list) = send(&env.app, request("GET", "/api/auth/passkeys", Some(&env.ck), None)).await;
    assert_eq!(list["rp_id"], domain);
    assert_eq!(list["origin"], ORIGIN);
    assert_eq!(list["usable_here"], true);

    let start = request("POST", "/api/auth/passkeys/register/start", Some(&env.ck), Some(json!({"password":PW, "name":"测试设备"})));
    let (s, _, reg) = send(&env.app, start).await;
    assert_eq!(s, 200);
    assert_eq!(reg["options"]["publicKey"]["rp"]["id"], domain);
    let cred = device.register(&reg["options"], ORIGIN, domain);
    let body = json!({"ceremony":reg["ceremony"],"credential":cred});
    let finish = request("POST", "/api/auth/passkeys/register/finish", Some(&env.ck), Some(body));
    assert_eq!(send(&env.app, finish).await.0, 200);

    // 同一域名下也要验证浏览器签名中的完整来源，不能丢失非默认端口。
    for (origin, expected) in [("https://router.example.test", 401), (ORIGIN, 200)] {
        let (_, _, start) = send(&env.app, request("POST", "/api/auth/passkey/login/start", None, None)).await;
        let cred = device.assert(&start["options"], origin, domain);
        let body = json!({"ceremony":start["ceremony"],"credential":cred});
        let finish = request("POST", "/api/auth/passkey/login/finish", None, Some(body));
        let (s, cookie, _) = send(&env.app, finish).await;
        assert_eq!(s, expected);
        assert_eq!(cookie.is_some_and(|value| value.contains("; Secure")), expected == 200);
    }
}

#[tokio::test]
async fn register_login_and_security_checks() {
    let h = H::new().await;
    let mut a = Authenticator::new(false);

    // 绑定要复核密码
    let (s, _, _) = h.call("POST", "/api/auth/passkeys/register/start", Some(&h.ck), Some(json!({"password": "wrong-password", "name": "x"}))).await;
    assert_eq!(s, 403);
    let (s, b) = h.register(&mut a, "我的 iPhone").await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(b["name"], "我的 iPhone");

    // 登录：cookie 带 Secure，会话能用
    let (s, b, sc) = h.login(&mut a).await;
    assert_eq!(s, 200, "{b}");
    assert_eq!(b["username"], "admin");
    let sc = sc.unwrap();
    assert!(sc.contains("Secure") && sc.contains("HttpOnly") && sc.contains("SameSite=Strict"));
    let ck = sc.split(';').next().unwrap().to_string();
    assert_eq!(h.call("GET", "/api/auth/me", Some(&ck), None).await.0, 200);

    let (code, sessions, _) = h.call("GET", "/api/auth/sessions", Some(&ck), None).await;
    assert_eq!(code, 200);
    assert_eq!(sessions["sessions"][0]["method"], "passkey");
    assert_eq!(sessions["sessions"][0]["current"], true);

    // 同一个挑战不能用第二次（重放）
    let st = h.login_start().await;
    let cred = a.assert(&st["options"], &h.origin(), "ferrite.lan");
    assert_eq!(h.login_finish(&st["ceremony"], cred.clone()).await.0, 200);
    assert_eq!(h.login_finish(&st["ceremony"], cred).await.0, 401);

    // 计数器倒退（可能是克隆出来的凭据）
    a.counter -= 2;
    assert_eq!(h.login(&mut a).await.0, 401);
    a.counter += 5;
    // 成功一次，失败计数清零（下面还要再试几种失败）
    assert_eq!(h.login(&mut a).await.0, 200);

    // origin 不对
    let st = h.login_start().await;
    let cred = a.assert(&st["options"], "https://evil.lan", "ferrite.lan");
    assert_eq!(h.login_finish(&st["ceremony"], cred).await.0, 401);
    // RP ID 不对
    let st = h.login_start().await;
    let cred = a.assert(&st["options"], &h.origin(), "evil.lan");
    assert_eq!(h.login_finish(&st["ceremony"], cred).await.0, 401);
    // 没注册过的凭据
    let mut stranger = Authenticator::new(false);
    stranger.user_handle = a.user_handle.clone();
    assert_eq!(h.login(&mut stranger).await.0, 401);

    // 正常的还能登录
    assert_eq!(h.login(&mut a).await.0, 200);

    let acts = h.t.audit_actions().await;
    for x in ["passkey_registered", "passkey_login_ok", "passkey_login_failed", "password_verify_failed"] {
        assert!(acts.iter().any(|v| v == x), "缺审计 {x}");
    }
}

#[tokio::test]
async fn multiple_passkeys_rename_revoke_and_synced_counter() {
    let h = H::new().await;
    let mut phone = Authenticator::new(true);
    let mut mac = Authenticator::new(false);
    assert_eq!(h.register(&mut phone, "手机").await.0, 200);
    assert_eq!(h.register(&mut mac, "电脑").await.0, 200);
    // 同一个凭据不能绑两次
    let (s, _) = h.register(&mut phone, "又一次").await;
    assert!(s == 400 || s == 409, "{s}");

    let (_, list, _) = h.call("GET", "/api/auth/passkeys", Some(&h.ck), None).await;
    assert_eq!(list["passkeys"].as_array().unwrap().len(), 2);
    assert_eq!(list["usable_here"], true);
    assert_eq!(list["rp_id"], "ferrite.lan");
    assert_eq!(list["origin"], h.origin());
    let phone_id = list["passkeys"][0]["id"].as_i64().unwrap();
    let mac_id = list["passkeys"][1]["id"].as_i64().unwrap();

    // 同步型 Passkey 计数器一直是 0：可以反复登录
    let mut phone_cookies = Vec::new();
    for _ in 0..3 {
        let (s, _, sc) = h.login(&mut phone).await;
        assert_eq!(s, 200);
        let sc = sc.unwrap();
        assert!(sc.starts_with("__Host-ferrite_session=") && sc.contains("Secure") && sc.contains("Path=/"), "{sc}");
        phone_cookies.push(sc.split(';').next().unwrap().to_string());
    }
    let (s, _, mac_sc) = h.login(&mut mac).await;
    assert_eq!(s, 200);
    let mac_ck = mac_sc.unwrap().split(';').next().unwrap().to_string();
    let hr = &h;
    let me = |ck: String| async move { hr.call("GET", "/api/auth/me", Some(&ck), None).await.0 };
    // 普通名字的会话 cookie 在 HTTPS 上不被接受
    let plain = phone_cookies[0].trim_start_matches("__Host-").to_string();
    assert_eq!(me(plain).await, 401);
    assert_eq!(me(phone_cookies[0].clone()).await, 200);

    assert_eq!(h.call("POST", &format!("/api/auth/passkeys/{phone_id}/rename"), Some(&h.ck), Some(json!({"name": "旧手机"}))).await.0, 204);
    let (_, list, _) = h.call("GET", "/api/auth/passkeys", Some(&h.ck), None).await;
    assert_eq!(list["passkeys"][0]["name"], "旧手机");
    assert!(list["passkeys"][0]["last_used_at"].is_i64());

    // 吊销后不能再登录；吊销最后一个也可以，密码登录照样能用
    assert_eq!(h.call("DELETE", &format!("/api/auth/passkeys/{phone_id}"), Some(&h.ck), None).await.0, 204);
    assert_eq!(h.login(&mut phone).await.0, 401);
    // 用它登录的会话全部退出；别的 Passkey 和密码登录的会话不受影响
    for ck in &phone_cookies {
        assert_eq!(me(ck.clone()).await, 401);
    }
    assert_eq!(me(mac_ck.clone()).await, 200);
    assert_eq!(me(h.ck.clone()).await, 200);
    assert_eq!(h.call("DELETE", &format!("/api/auth/passkeys/{mac_id}"), Some(&h.ck), None).await.0, 204);
    let (_, list, _) = h.call("GET", "/api/auth/passkeys", Some(&h.ck), None).await;
    assert!(list["passkeys"].as_array().unwrap().is_empty());
    let (s, _, _) = h.call("POST", "/api/auth/login", None, Some(json!({"username": "admin", "password": PW}))).await;
    assert_eq!(s, 200);
    let acts = h.t.audit_actions().await;
    assert!(acts.iter().any(|v| v == "passkey_revoked") && acts.iter().any(|v| v == "passkey_renamed"));
}

#[tokio::test]
async fn failures_share_the_login_rate_limit() {
    let h = H::new().await;
    let mut a = Authenticator::new(false);
    assert_eq!(h.register(&mut a, "钥匙").await.0, 200);
    for _ in 0..5 {
        let st = h.login_start().await;
        let cred = a.assert(&st["options"], "https://evil.lan", "ferrite.lan");
        assert_eq!(h.login_finish(&st["ceremony"], cred).await.0, 401);
    }
    // 锁定后连“开始登录”都不给
    assert_eq!(h.call("POST", "/api/auth/passkey/login/start", None, Some(json!({}))).await.0, 429);
    // 锁定期间密码登录也不行（同一个 IP 共用限速）
    let (s, _, _) = h.call("POST", "/api/auth/login", None, Some(json!({"username": "admin", "password": PW}))).await;
    assert_eq!(s, 429);
}

#[tokio::test]
async fn passkey_needs_https_and_the_domain() {
    let t = setup().await;
    // 没开 HTTPS：明确报错
    let (s, _, b) = send(&t.app, req("POST", "/api/auth/passkey/login/start", None, Some(json!({})))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(b["message"].as_str().unwrap().contains("HTTPS"), "{b}");
    let (s, _, b) = send(&t.app, req("GET", "/api/auth/passkeys", Some(&t.ck), None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["usable_here"], false);
    assert!(b["origin"].is_null());

    // 开了 HTTPS 但还没确认：可以看，不能绑
    t.save_local().await;
    assert_eq!(t.post("/api/tls/apply", json!({})).await.0, StatusCode::OK);
    let (_, _, list) = send(&t.app, req("GET", "/api/auth/passkeys", Some(&t.ck), None)).await;
    assert_eq!(list["origin"], t.url(""));
    assert_eq!(list["rp_id"], "ferrite.lan");
    assert_eq!(list["usable_here"], false);
    let c = t.client(true);
    let (ck, _) = t.https_login(&c).await;
    let r = c
        .post(t.url("/api/auth/passkeys/register/start"))
        .header("cookie", &ck)
        .header("content-type", "application/json")
        .body(json!({"password": PW, "name": "x"}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 409);
    // 用 IP 访问（Host 不是域名）不行
    let r = c.post(t.url("/api/auth/passkey/login/start")).header("host", format!("127.0.0.1:{}", t.port)).send().await.unwrap();
    assert_eq!(r.status(), 400);
}
