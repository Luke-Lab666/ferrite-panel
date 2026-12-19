#!/usr/bin/env python3
"""HTTPS + Passkey 虚拟机实测 P1～P8 的自动化脚本（只在实验虚拟机里以 root 运行）。

做法：
- 另起测试面板（临时服务 ferrite-panel.service，http 127.0.0.1:8081，HTTPS 127.0.0.1:8443，一次性账号）。
  为了测得快，确认时限设成 60 秒、续签检查 20 秒一次（正式默认 5 分钟、12 小时，自动测试覆盖）。
  你的面板（8080）不受影响。
- 证书申请用本机的 Pebble（Let's Encrypt 官方测试服务器，PEBBLE_VA_ALWAYS_VALID=1 不真的查 DNS）
  和脚本里的假 Cloudflare 接口（127.0.0.1:18080，记录每次 TXT 新增 / 删除），不连真实的 Let's Encrypt / Cloudflare。
- Passkey 用脚本里的软件验证器（openssl 生成 P-256 密钥、手写 CBOR），走真实的 HTTPS。
- 会动网络的地方：开 IPv6（PPPoE 重拨一次，IPv4 断几秒，为了测 ULA 的 AAAA）、DNS 应用两次（dnsmasq 重启）。
  全部发生在虚拟机的实验网络上；P8 之前把 IPv6 关掉，P8 之后把 HTTPS 关掉、DNS 还原。

用法：
  sudo python3 tls-e2e.py main           # P1～P7，并为 P8 留现场（本地证书 HTTPS 保持开启）
  sudo python3 tls-e2e.py after-reboot   # P8：虚拟机重启后运行，并收尾
  sudo python3 tls-e2e.py cleanup        # 随时可单独运行：关 HTTPS、还原 DNS / IPv6、停 Pebble
结果摘要写到 /home/lab/tls-e2e-result.txt，详细过程写到 /home/lab/tls-e2e.log。
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import importlib.util
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name: str, file: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, file))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


v6m = _load("v6_e2e", "v6-e2e.py")  # 复用实验环境的搭建 / 收尾（IPv6、PPPoE、局域网电脑）
fw = v6m.fw
fw.DETAIL = f"{fw.HOME}/tls-e2e.log"
fw.RESULT = f"{fw.HOME}/tls-e2e-result.txt"
log, check, sh, wait = fw.log, fw.check, v6m.sh, v6m.wait
REPO, LAB, HOME = fw.REPO, fw.LAB, fw.HOME

TEST_DATA = f"{HOME}/ferrite-tlstest-data"
DB = f"{TEST_DATA}/ferrite.db"
WORK = "/root/tls-e2e"  # Pebble 配置、软件验证器私钥、CA 副本（root 才能读）
STATE = f"{WORK}/state.json"
# /root 本身是 700，lab 进不去，所以 Pebble 的 HTTPS 根证书另放一份到 lab 能读的位置
PEBBLE_CA_PUB = f"{HOME}/tls-e2e-pebble-ca.pem"
HTTP_PORT, TLS_PORT = 8081, 8443
LOCAL = "ferrite.lan"
ACME_DOMAIN, ACME_PARENT = "router.home.example.com", "home.example.com"
CF_PORT, PEBBLE_PORT, PEBBLE_MGMT = 18080, 14000, 15000
LAN_IP = "192.168.50.1"
CONFIRM_SECS, RENEW_TICK = 60, 20
TOKEN = "e2e_" + secrets.token_hex(16)  # 假 Cloudflare 认的一次性令牌（每次运行不同）

# ───────────── 测试面板 ─────────────


def panel_env() -> str:
    env = {
        "FERRITE_DATA_DIR": TEST_DATA,
        "FERRITE_LISTEN": f"127.0.0.1:{HTTP_PORT}",
        "FERRITE_TLS_CONFIRM_SECS": str(CONFIRM_SECS),
        "FERRITE_TLS_RENEW_TICK_SECS": str(RENEW_TICK),
        "FERRITE_ACME_DIRECTORY": f"https://127.0.0.1:{PEBBLE_PORT}/dir",
        "FERRITE_ACME_CA_FILE": PEBBLE_CA_PUB,
        "FERRITE_ACME_DNS_WAIT_SECS": "1",
        "FERRITE_DDNS_ENDPOINTS": f"cloudflare=http://127.0.0.1:{CF_PORT}/client/v4",
    }
    return " ".join(f"--setenv={k}={v}" for k, v in env.items())


def start_test_panel(fresh: bool) -> int:
    v6m.stop_test_panel()
    if fresh:
        sh(f"rm -rf {TEST_DATA}")
    t = int(time.time())
    rc, out = sh(f"systemd-run --unit=ferrite-panel --collect --uid=lab --gid=lab --working-directory={REPO} {panel_env()} "
                 f"{REPO}/target/debug/ferrite-panel", 30)
    if rc != 0:
        raise RuntimeError(f"测试面板启动失败：{out}")
    for _ in range(60):
        time.sleep(0.5)
        try:
            c = http.client.HTTPConnection("127.0.0.1", HTTP_PORT, timeout=3)
            c.request("GET", "/api/health")
            if c.getresponse().status in (200, 308):
                return t
        except OSError:
            pass
    raise RuntimeError("测试面板没有响应")


def login_fresh(since: int) -> tuple[fw.Panel, str, list[str]]:
    """初始密码登录、改成随机密码，留下恢复码（P5 要用）"""
    j = sh(f"journalctl -u ferrite-panel.service --since=@{since} -o cat --no-pager", 60)[1]
    m = re.search(r"密\s*码: (\S+)", j)
    if not m:
        raise RuntimeError("测试面板的启动日志里没有初始密码")
    pw, pw2 = m.group(1), "Tls-e2e-" + secrets.token_hex(8)
    p = fw.Panel()
    s, _ = p.call("POST", "/api/auth/login", {"username": "admin", "password": pw})
    s2, b = p.call("POST", "/api/auth/change-password", {"current_password": pw, "new_password": pw2})
    if (s, s2) != (200, 200):
        raise RuntimeError(f"测试面板登录 / 改密码失败 {s} {s2}")
    return p, pw2, b.get("recovery_codes") or []


def http_raw(method: str, path: str, body=None) -> tuple[int, dict, bytes]:
    """直接访问 http 端口，不跟随跳转"""
    c = http.client.HTTPConnection("127.0.0.1", HTTP_PORT, timeout=30)
    h = {"content-type": "application/json"} if body is not None else {}
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
    r = c.getresponse()
    return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()


class _Conn(http.client.HTTPSConnection):
    """连 127.0.0.1，但 SNI 和证书校验用域名（不改系统的 hosts / DNS）"""

    def __init__(self, ip: str, port: int, name: str, ctx: ssl.SSLContext, timeout: float):
        super().__init__(name, port, context=ctx, timeout=timeout)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class HP(fw.Panel):
    """走 HTTPS 的面板客户端，接口和 fw.Panel 一样（save / apply / status… 都能直接用）"""

    def __init__(self, name: str, cafile: str | None, port: int = TLS_PORT):
        self.name, self.port = name, port
        self.ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
        self.cookie = ""
        self.last_set_cookie = ""

    def raw(self, method: str, path: str, body=None, headers=None, timeout: float = 150):
        c = _Conn("127.0.0.1", self.port, self.name, self.ctx, timeout)
        c.connect()
        peer = c.sock.getpeercert(binary_form=True)
        h = {"content-type": "application/json"} if body is not None else {}
        if self.cookie:
            h["cookie"] = self.cookie
        h.update(headers or {})
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse()
        data = r.read()
        sc = r.getheader("set-cookie")
        if sc:
            self.last_set_cookie = sc
            self.cookie = "" if "Max-Age=0" in sc else sc.split(";")[0]
        return r.status, data, peer

    def call(self, method: str, path: str, body=None, timeout: int = 150) -> tuple[int, dict]:
        s, d, _ = self.raw(method, path, body, timeout=timeout)
        try:
            return s, json.loads(d or b"{}")
        except ValueError:
            return s, {}

    def login(self, pw: str) -> int:
        return self.call("POST", "/api/auth/login", {"username": "admin", "password": pw})[0]

    def origin(self) -> str:
        return f"https://{self.name}:{self.port}"


def tls_ok(name: str, cafile: str | None) -> tuple[bool, str]:
    try:
        s, _, _ = HP(name, cafile).raw("GET", "/api/health", timeout=10)
        return s == 200, str(s)
    except (OSError, ssl.SSLError) as e:
        return False, repr(e)[:200]


def peer_fp(name: str, cafile: str) -> str:
    _, _, der = HP(name, cafile).raw("GET", "/api/health")
    return ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())


def port_open(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), 2).close()
        return True
    except OSError:
        return False


def audit_rows(since: int) -> list[tuple[str, str]]:
    con = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=10)
    try:
        return con.execute("SELECT action, COALESCE(detail, '') FROM audit_log WHERE ts >= ?", (since,)).fetchall()
    finally:
        con.close()


def audited(action: str, since: int) -> bool:
    return any(a == action for a, _ in audit_rows(since))


def router_ula(p) -> str:
    """路由器在 ULA 里的地址（IPv6 页面接口给的 router_ula）"""
    return p.call("GET", "/api/ipv6/config")[1].get("router_ula") or ""


def tls_save(p, mode: str, domain: str = "", token: str = "", wildcard: bool = True) -> tuple[int, dict]:
    return p.call("POST", "/api/tls/save", {"mode": mode, "domain": domain, "port": TLS_PORT,
                                            "acme": {"email": "", "token": token, "wildcard": wildcard}})


def tls_status(p) -> dict:
    return p.call("GET", "/api/tls/status")[1]


def ca_file() -> str:
    """把本地 CA 复制到 root 的工作目录（客户端用它校验）"""
    dst = f"{WORK}/ca-{LOCAL}.pem"
    v6m.write(dst, fw.read(f"{TEST_DATA}/tls/ca-{LOCAL}.pem"))
    return dst


def apply_and_confirm_local(p, pw: str, label: str) -> HP:
    """保存本地证书 → 应用 → 通过 HTTPS 登录确认，返回已登录的 HTTPS 客户端"""
    s, b = tls_save(p, "local_ca", LOCAL)
    check(f"{label}：保存本地证书设置", s == 200, f"{s} {b}")
    s, b = p.call("POST", "/api/tls/apply")
    check(f"{label}：应用（进入待确认）", s == 200 and b.get("pending") is True, f"{s} {b}")
    h = HP(LOCAL, ca_file())
    check(f"{label}：用 https://{LOCAL}:{TLS_PORT} 登录", h.login(pw) == 200)
    s, b = h.call("POST", "/api/tls/confirm")
    check(f"{label}：通过 HTTPS 确认", s == 200, f"{s} {b}")
    return h


# ───────────── 假 Cloudflare ─────────────


class FakeCf:
    """只实现证书申请用到的接口：查 zone、新增 TXT、删除记录。令牌不对一律 403"""

    def __init__(self):
        self.records: dict[str, tuple[str, str]] = {}  # id → (name, content)
        self.log: list[dict] = []
        self.fail = False
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, status: int, obj):
                b = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def handle_any(self):
                n = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}") if n else {}
                path, _, q = self.path.partition("?")
                auth_ok = self.headers.get("authorization") == f"Bearer {TOKEN}"
                fake.log.append({"m": self.command, "path": path, "q": q, "auth_ok": auth_ok, "body": body})
                if not auth_ok:
                    return self.reply(403, {"success": False, "errors": [{"code": 9109, "message": "Invalid access token"}]})
                if fake.fail:
                    return self.reply(500, {"success": False, "errors": [{"code": 1000, "message": "lab failure"}]})
                parts = path.split("/")  # ['', 'client', 'v4', 'zones', ...]
                if self.command == "GET" and parts[3:] == ["zones"]:
                    name = dict(x.split("=", 1) for x in q.split("&") if "=" in x).get("name")
                    return self.reply(200, {"success": True, "result": [{"id": "zone-example"}] if name == "example.com" else []})
                if self.command == "POST" and parts[3:] == ["zones", "zone-example", "dns_records"]:
                    rid = "rec-" + secrets.token_hex(4)
                    fake.records[rid] = (body.get("name", ""), body.get("content", ""))
                    return self.reply(200, {"success": True, "result": {"id": rid}})
                if self.command == "DELETE" and len(parts) == 7 and parts[5] == "dns_records":
                    fake.records.pop(parts[6], None)
                    return self.reply(200, {"success": True, "result": {"id": parts[6]}})
                return self.reply(404, {"success": False, "errors": [{"code": 7003, "message": "not found"}]})

            do_GET = do_POST = do_DELETE = handle_any

        self.srv = ThreadingHTTPServer(("127.0.0.1", CF_PORT), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def stop(self):
        self.srv.shutdown()


# ───────────── Pebble ─────────────


def start_pebble() -> str:
    """起 Pebble（自己的 HTTPS 证书由脚本生成的小 CA 签发），返回 Pebble 签发证书用的根证书文件"""
    stop_pebble()
    w = WORK
    sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=pebble-https-ca "
       f"-keyout {w}/pebble-https-ca.key -out {w}/pebble-https-ca.pem -addext keyUsage=critical,keyCertSign,cRLSign", 30)
    # ↑ Python 3.13 默认严格校验，CA 必须带 keyUsage，否则握手失败（Pebble 日志里显示为 bad record MAC）
    sh(f"openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=localhost "
       f"-keyout {w}/pebble.key -out {w}/pebble.csr -addext subjectAltName=IP:127.0.0.1,DNS:localhost", 30)
    sh(f"openssl x509 -req -in {w}/pebble.csr -CA {w}/pebble-https-ca.pem -CAkey {w}/pebble-https-ca.key -days 2 "
       f"-copy_extensions copy -out {w}/pebble.pem", 30)
    shutil.copyfile(f"{w}/pebble-https-ca.pem", PEBBLE_CA_PUB)
    os.chmod(PEBBLE_CA_PUB, 0o644)  # 测试面板（lab）要读它来信任 Pebble
    v6m.write(f"{w}/pebble.json", json.dumps({"pebble": {
        "listenAddress": f"127.0.0.1:{PEBBLE_PORT}", "managementListenAddress": f"127.0.0.1:{PEBBLE_MGMT}",
        "certificate": f"{w}/pebble.pem", "privateKey": f"{w}/pebble.key", "httpPort": 5002, "tlsPort": 5001,
        "ocspResponderURL": "", "externalAccountBindingRequired": False,
        "certificateValidityPeriod": 20 * 86400,  # 短于 30 天：一签下来就到了续签期，用来测续签
    }}))
    sh(f"systemd-run --unit=tls-e2e-pebble --collect --setenv=PEBBLE_VA_ALWAYS_VALID=1 --setenv=PEBBLE_VA_NOSLEEP=1 "
       f"--setenv=PEBBLE_WFE_NONCEREJECT=0 pebble -config {w}/pebble.json", 30)
    ctx = ssl.create_default_context(cafile=f"{w}/pebble-https-ca.pem")

    def roots():
        try:
            c = http.client.HTTPSConnection("127.0.0.1", PEBBLE_MGMT, context=ctx, timeout=5)
            c.request("GET", "/roots/0")
            r = c.getresponse()
            return r.read().decode() if r.status == 200 else None
        except OSError:
            return None

    pem = wait(roots, 30)
    if not pem:
        raise RuntimeError("Pebble 没有起来：" + sh("journalctl -u tls-e2e-pebble -o cat --no-pager -n 20")[1][-600:])
    v6m.write(f"{w}/pebble-root.pem", pem)
    return f"{w}/pebble-root.pem"


def stop_pebble() -> None:
    sh("systemctl stop tls-e2e-pebble.service; systemctl reset-failed tls-e2e-pebble.service", 30)


# ───────────── 软件验证器（Passkey） ─────────────


def b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def cbor_head(major: int, n: int) -> bytes:
    m = major << 5
    if n < 24:
        return bytes([m | n])
    if n < 0x100:
        return bytes([m | 24, n])
    if n < 0x10000:
        return bytes([m | 25]) + n.to_bytes(2, "big")
    return bytes([m | 26]) + n.to_bytes(4, "big")


def cbor_int(i: int) -> bytes:
    return cbor_head(0, i) if i >= 0 else cbor_head(1, -1 - i)


def cbor_bytes(b: bytes) -> bytes:
    return cbor_head(2, len(b)) + b


def cbor_text(t: str) -> bytes:
    return cbor_head(3, len(t.encode())) + t.encode()


class SoftKey:
    """软件 Passkey：私钥在 root 的工作目录里，状态可存进 STATE（P8 重启后接着用）"""

    def __init__(self, label: str, synced: bool = False, state: dict | None = None):
        self.path = f"{WORK}/passkey-{label}.pem"
        st = state or {}
        if not state:
            sh(f"openssl ecparam -name prime256v1 -genkey -noout -out {self.path}", 30)
            os.chmod(self.path, 0o600)
        self.cred_id = unb64(st["cred_id"]) if st else secrets.token_bytes(16)
        self.user_handle = unb64(st["user_handle"]) if st else b""
        self.counter = st.get("counter", 0)
        self.synced = st.get("synced", synced)

    def to_state(self) -> dict:
        return {"cred_id": b64(self.cred_id), "user_handle": b64(self.user_handle), "counter": self.counter, "synced": self.synced}

    def cose(self) -> bytes:
        der = subprocess.run(["openssl", "ec", "-in", self.path, "-pubout", "-outform", "DER"], capture_output=True).stdout
        pt = der[-65:]
        return (cbor_head(5, 5) + cbor_int(1) + cbor_int(2) + cbor_int(3) + cbor_int(-7) + cbor_int(-1) + cbor_int(1)
                + cbor_int(-2) + cbor_bytes(pt[1:33]) + cbor_int(-3) + cbor_bytes(pt[33:65]))

    def sign(self, msg: bytes) -> bytes:
        with tempfile.NamedTemporaryFile(dir=WORK) as f:
            f.write(msg)
            f.flush()
            return subprocess.run(["openssl", "dgst", "-sha256", "-sign", self.path, f.name], capture_output=True).stdout

    @staticmethod
    def client_data(kind: str, challenge: str, origin: str) -> bytes:
        return json.dumps({"type": kind, "challenge": challenge, "origin": origin, "crossOrigin": False}).encode()

    def register(self, options: dict, origin: str, rp_id: str) -> dict:
        pk = options["publicKey"]
        self.user_handle = unb64(pk["user"]["id"])
        cd = self.client_data("webauthn.create", pk["challenge"], origin)
        auth = (hashlib.sha256(rp_id.encode()).digest() + bytes([0x45]) + self.counter.to_bytes(4, "big") + bytes(16)
                + len(self.cred_id).to_bytes(2, "big") + self.cred_id + self.cose())
        att = cbor_head(5, 3) + cbor_text("fmt") + cbor_text("none") + cbor_text("attStmt") + cbor_head(5, 0) + cbor_text("authData") + cbor_bytes(auth)
        return {"id": b64(self.cred_id), "rawId": b64(self.cred_id), "type": "public-key", "extensions": {},
                "response": {"attestationObject": b64(att), "clientDataJSON": b64(cd)}}

    def assertion(self, options: dict, origin: str, rp_id: str) -> dict:
        if not self.synced:
            self.counter += 1
        cd = self.client_data("webauthn.get", options["publicKey"]["challenge"], origin)
        auth = hashlib.sha256(rp_id.encode()).digest() + bytes([0x05]) + self.counter.to_bytes(4, "big")
        sig = self.sign(auth + hashlib.sha256(cd).digest())
        return {"id": b64(self.cred_id), "rawId": b64(self.cred_id), "type": "public-key", "extensions": {},
                "response": {"authenticatorData": b64(auth), "clientDataJSON": b64(cd), "signature": b64(sig),
                             "userHandle": b64(self.user_handle)}}


def pk_register(h: HP, key: SoftKey, name: str, pw: str) -> tuple[int, dict]:
    s, b = h.call("POST", "/api/auth/passkeys/register/start", {"password": pw, "name": name})
    if s != 200:
        return s, b
    cred = key.register(b["options"], h.origin(), LOCAL)
    return h.call("POST", "/api/auth/passkeys/register/finish", {"ceremony": b["ceremony"], "credential": cred})


def pk_login(key: SoftKey, origin: str | None = None, rp_id: str = LOCAL, replay: dict | None = None) -> tuple[int, HP, dict]:
    """用软件 Passkey 登录（新开一个没有 cookie 的客户端）。replay = 用上一次的挑战和应答再发一次"""
    h = HP(LOCAL, f"{WORK}/ca-{LOCAL}.pem")
    if replay:
        s, b = h.call("POST", "/api/auth/passkey/login/finish", replay)
        return s, h, replay
    s, st = h.call("POST", "/api/auth/passkey/login/start", {})
    if s != 200:
        return s, h, {}
    cred = key.assertion(st["options"], origin or h.origin(), rp_id)
    body = {"ceremony": st["ceremony"], "credential": cred}
    s, _ = h.call("POST", "/api/auth/passkey/login/finish", body)
    return s, h, body


# ───────────── 各节 ─────────────


def section_p1(p: fw.Panel, pw: str) -> HP:
    log("──── P1 本地 CA 证书")
    t0 = int(time.time())
    h = apply_and_confirm_local(p, pw, "P1")
    ca = f"{WORK}/ca-{LOCAL}.pem"
    st = tls_status(h)
    names = (st.get("running") or {}).get("cert", {}).get("names", [])
    ula1 = router_ula(h)
    check("P1：网站证书包含 ferrite.lan、LAN 地址和 ULA 路由器地址", LOCAL in names and LAN_IP in names and bool(ula1) and ula1 in names, f"{names} ULA={ula1}")
    ok, d = tls_ok(LOCAL, ca)
    check("P1：信任本地 CA 时 https://ferrite.lan 校验通过（OpenSSL 3）", ok, d)
    ok, d = tls_ok(LAN_IP, ca)
    check("P1：用 LAN IP 访问时证书同样有效（IP SAN）", ok, d)
    ok, d = tls_ok(LOCAL, None)
    check("P1：不信任本地 CA 时校验失败", not ok, d)
    rc, out = sh(f"curl -sS --noproxy '*' --cacert {ca} --resolve {LOCAL}:{TLS_PORT}:127.0.0.1 https://{LOCAL}:{TLS_PORT}/api/health", 20)
    check("P1：curl（系统 OpenSSL）带 CA 访问成功", rc == 0 and '"ok"' in out, out[:200])
    keys = [f"{TEST_DATA}/tls/ca-{LOCAL}.key", f"{TEST_DATA}/tls/local-{LOCAL}.key"]
    modes = [oct(os.stat(k).st_mode & 0o777) for k in keys if os.path.exists(k)]
    check("P1：CA 私钥和网站私钥权限都是 0600、属主 lab", modes == ["0o600", "0o600"] and all(os.stat(k).st_uid == fw.LAB_UID for k in keys), str(modes))
    text = sh(f"openssl x509 -in {ca} -noout -text")[1]
    nc = text.split("Name Constraints")[1][:600] if "Name Constraints" in text else ""
    check("P1：CA 带关键的名称约束（只允许 ferrite.lan 和私有网段）", nc.lstrip(": ").startswith("critical"), nc[:300])
    check("P1：名称约束里有 DNS:ferrite.lan、10/8、172.16/12、192.168/16、100.64/10、fc00::/7",
          all(x in nc for x in ["DNS:ferrite.lan", "IP:10.0.0.0/255.0.0.0", "IP:172.16.0.0/255.240.0.0", "IP:192.168.0.0/255.255.0.0", "IP:100.64.0.0/255.192.0.0", "IP:FC00:"]), nc[:300])
    # 拿 CA 私钥签一张冒充别的网站的证书：校验必须失败（就算 CA 私钥泄露也冒充不了外网网站）
    w = WORK
    sh(f"openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=www.example.com "
       f"-keyout {w}/evil.key -out {w}/evil.csr -addext subjectAltName=DNS:www.example.com", 30)
    sh(f"openssl x509 -req -in {w}/evil.csr -CA {ca} -CAkey {TEST_DATA}/tls/ca-{LOCAL}.key -days 1 -copy_extensions copy -out {w}/evil.pem", 30)
    rc, out = sh(f"openssl verify -CAfile {ca} {w}/evil.pem")
    check("P1：用本地 CA 私钥签的 www.example.com 证书校验失败（名称约束生效）", rc != 0 and "subtree" in out.lower(), out[-200:])
    rc, out = sh(f"openssl verify -CAfile {ca} {TEST_DATA}/tls/local-{LOCAL}.pem")
    check("P1：面板自己的网站证书 openssl verify 通过", rc == 0, out[-200:])
    check("P1：审计有保存 / 待确认 / 确认", all(audited(a, t0) for a in ["tls_saved", "tls_applied_pending", "tls_confirmed"]), "")
    return h


def section_p2(h: HP, pw: str) -> HP:
    log("──── P2 自动恢复与 reset-tls")
    t0 = int(time.time())
    # 1) 关掉 HTTPS，再开启但不确认：到时间自动恢复成没有 HTTPS
    s, b = tls_save(h, "off")
    s2, b2 = h.call("POST", "/api/tls/apply")
    check("P2：关闭 HTTPS 立即生效（不需要确认）", s == 200 and s2 == 200 and b2.get("pending") is False, f"{s} {s2} {b2}")
    check("P2：关闭后 8443 不再监听、http 不再跳转", bool(wait(lambda: not port_open(TLS_PORT), 10)) and http_raw("GET", "/api/health")[0] == 200
          and http_raw("GET", "/")[0] == 200, "")
    p = fw.Panel()
    check("P2：http 重新登录", p.call("POST", "/api/auth/login", {"username": "admin", "password": pw})[0] == 200)
    tls_save(p, "local_ca", LOCAL)
    s, b = p.call("POST", "/api/tls/apply")
    check("P2：再次应用进入待确认", s == 200 and b.get("pending") is True, f"{s} {b}")
    check("P2：待确认期间 HTTPS 可用、http 照常可用（不跳转）", tls_ok(LOCAL, f"{WORK}/ca-{LOCAL}.pem")[0] and http_raw("GET", "/")[0] == 200, "")
    log(f"等 {CONFIRM_SECS} 秒确认时限过去（不确认）")
    time.sleep(CONFIRM_SECS + 5)
    st = tls_status(p)
    check("P2：超时未确认 → 自动恢复：HTTPS 关闭、没有待确认", not st.get("pending") and not st.get("running") and not port_open(TLS_PORT), json.dumps(st, ensure_ascii=False)[:300])
    check("P2：超时恢复写了审计 tls_reverted", audited("tls_reverted", t0), "")
    # 2) 待确认时面板重启：恢复原设置
    s, b = p.call("POST", "/api/tls/apply")
    check("P2：应用后（不确认）重启面板", s == 200 and b.get("pending") is True, f"{s} {b}")
    start_test_panel(fresh=False)
    p = fw.Panel()
    p.call("POST", "/api/auth/login", {"username": "admin", "password": pw})
    st = tls_status(p)
    check("P2：重启后恢复原设置（没有 HTTPS、没有待确认、记录文件已清）",
          not st.get("running") and not st.get("pending") and not os.path.exists(f"{TEST_DATA}/config/tls.pending.json") and not port_open(TLS_PORT), json.dumps(st, ensure_ascii=False)[:300])
    # 3) 确认后用 reset-tls 关掉
    h = apply_and_confirm_local(p, pw, "P2 重新开启")
    check("P2：确认后 http 跳转到 https", http_raw("GET", "/")[0] == 308)
    v6m.stop_test_panel()
    rc, out = sh(f"runuser -u lab -- env FERRITE_DATA_DIR={TEST_DATA} {REPO}/target/debug/ferrite-panel reset-tls", 30)
    check("P2：ferrite-panel reset-tls 成功", rc == 0 and "已关闭 HTTPS" in out, out[-200:])
    start_test_panel(fresh=False)
    check("P2：reset-tls 后重启面板：没有 HTTPS，http 完整可用", not port_open(TLS_PORT) and http_raw("GET", "/")[0] == 200, "")
    check("P2：reset-tls 写了审计", audited("tls_reset", t0), "")
    p = fw.Panel()
    p.call("POST", "/api/auth/login", {"username": "admin", "password": pw})
    return apply_and_confirm_local(p, pw, "P2 恢复开启")


def section_p3(h: HP) -> None:
    log("──── P3 cookie 与 http 跳转")
    sc = h.last_set_cookie
    check("P3：HTTPS 登录下发的 cookie 带 Secure、HttpOnly、SameSite=Strict",
          all(x in sc for x in ["Secure", "HttpOnly", "SameSite=Strict"]), sc.split("=", 1)[0] + "=…" + sc[sc.find(";"):] if sc else "")
    s, hd, _ = http_raw("GET", "/api/overview/info?x=1")
    check("P3：http 接口 308 跳到 https 同路径", s == 308 and hd.get("location") == f"https://{LOCAL}:{TLS_PORT}/api/overview/info?x=1", f"{s} {hd.get('location')}")
    s, hd, _ = http_raw("POST", "/api/auth/login", {"username": "admin", "password": "x"})
    check("P3：http 上登录也被跳走（不会在 http 上下发会话）", s == 308 and "set-cookie" not in hd, str(s))
    s, hd, body = http_raw("GET", "/ca.crt")
    check("P3：http 仍可下载 CA（application/x-x509-ca-cert）", s == 200 and hd.get("content-type") == "application/x-x509-ca-cert" and b"BEGIN CERTIFICATE" in body, f"{s} {hd.get('content-type')}")
    check("P3：CA 下载里没有私钥", b"PRIVATE KEY" not in body)
    s, _, body = http_raw("GET", "/ca")
    check("P3：http 仍可打开安装说明 /ca", s == 200 and "安装 Ferrite 本地证书".encode() in body, str(s))
    check("P3：http 健康检查不跳转", http_raw("GET", "/api/health")[0] == 200)


def section_p4(h: HP, pw: str) -> SoftKey:
    log("──── P4 Passkey")
    t0 = int(time.time())
    a = SoftKey("phone")
    s, b = h.call("POST", "/api/auth/passkeys/register/start", {"password": "wrong-password", "name": "x"})
    check("P4：绑定前密码复核错了 → 拒绝", s == 403, f"{s} {b}")
    s, b = pk_register(h, a, "测试手机", pw)
    check("P4：软件验证器绑定成功", s == 200 and b.get("name") == "测试手机", f"{s} {b}")
    s, hh, body = pk_login(a)
    check("P4：Passkey 登录成功，cookie 带 Secure", s == 200 and "Secure" in hh.last_set_cookie, str(s))
    check("P4：Passkey 登录后的会话可用", hh.call("GET", "/api/auth/me")[0] == 200)
    s, _, _ = pk_login(a, replay=body)
    check("P4：同一挑战重放 → 拒绝", s == 401, str(s))
    a.counter -= 2
    s, _, _ = pk_login(a)
    check("P4：计数器倒退 → 拒绝", s == 401, str(s))
    a.counter += 5
    check("P4：恢复正常计数后可以登录（清零失败计数）", pk_login(a)[0] == 200)
    s, _, _ = pk_login(a, origin="https://evil.lan")
    check("P4：origin 不对 → 拒绝", s == 401, str(s))
    s, _, _ = pk_login(a, rp_id="evil.lan")
    check("P4：RP ID 不对 → 拒绝", s == 401, str(s))
    stranger = SoftKey("stranger")
    stranger.user_handle = a.user_handle
    s, _, _ = pk_login(stranger)
    check("P4：没绑定过的凭据 → 拒绝", s == 401, str(s))
    check("P4：正常的还能登录", pk_login(a)[0] == 200)
    b2 = SoftKey("mac")
    s, _ = pk_register(h, b2, "测试电脑", pw)
    lst = h.call("GET", "/api/auth/passkeys")[1]
    check("P4：可以绑定第二个 Passkey，列表 2 个", s == 200 and len(lst.get("passkeys", [])) == 2 and lst.get("usable_here") is True, json.dumps(lst, ensure_ascii=False)[:300])
    mac_id = [x["id"] for x in lst.get("passkeys", []) if x["name"] == "测试电脑"]
    s = h.call("POST", f"/api/auth/passkeys/{mac_id[0]}/rename", {"name": "改名电脑"})[0] if mac_id else 0
    check("P4：改名", s == 204, str(s))
    s = h.call("DELETE", f"/api/auth/passkeys/{mac_id[0]}")[0] if mac_id else 0
    check("P4：吊销", s == 204, str(s))
    check("P4：吊销后这个 Passkey 不能再登录", pk_login(b2)[0] == 401)
    # 用 IP 访问（Host 不是域名）不能用 Passkey
    ip = HP(LAN_IP, f"{WORK}/ca-{LOCAL}.pem")
    s, b = ip.call("POST", "/api/auth/passkey/login/start", {})
    check("P4：用 IP 地址访问时 Passkey 接口明确报错", s == 400, f"{s} {b}")
    # 限速：先成功一次清零（上面“吊销后不能登录”已经算了一次失败），再连续失败到锁定
    check("P4：限速前先成功登录一次（失败计数清零）", pk_login(a)[0] == 200)
    codes = [pk_login(a, origin="https://evil.lan")[0] for _ in range(5)]
    s, _, _ = pk_login(a)
    check("P4：连续失败 5 次后锁定（和密码登录共用限速）", codes == [401] * 5 and s == 429, f"{codes} {s}")
    check("P4：锁定期间密码登录也被限速", HP(LOCAL, f"{WORK}/ca-{LOCAL}.pem").login(pw) == 429)
    acts = {x for x, _ in audit_rows(t0)}
    check("P4：审计有绑定、登录成功、登录失败、改名、吊销、复核密码失败",
          {"passkey_registered", "passkey_login_ok", "passkey_login_failed", "passkey_renamed", "passkey_revoked", "password_verify_failed"} <= acts, str(sorted(acts)))
    log("等 35 秒锁定解除")
    time.sleep(35)
    return a


def section_p5(pw: str, codes: list[str]) -> str:
    log("──── P5 密码与恢复码兜底")
    h = HP(LOCAL, f"{WORK}/ca-{LOCAL}.pem")
    check("P5：绑定 Passkey 后密码登录照常可用", h.login(pw) == 200)
    r = HP(LOCAL, f"{WORK}/ca-{LOCAL}.pem")
    s, b = r.call("POST", "/api/auth/recovery/login", {"username": "admin", "recovery_code": codes[0] if codes else ""})
    check("P5：恢复码登录可用（随后必须改密码）", s == 200 and b.get("must_change_password") is True, f"{s} {b}")
    pw2 = "Tls-e2e-" + secrets.token_hex(8)
    s, _ = r.call("POST", "/api/auth/change-password", {"new_password": pw2})
    check("P5：恢复码登录后改密码", s == 200, str(s))
    return pw2


def section_p6(pw: str) -> HP:
    log("──── P6 Cloudflare 证书（Pebble + 假 Cloudflare）")
    t0 = int(time.time())
    root = start_pebble()
    cf = FakeCf()
    try:
        h = HP(LOCAL, f"{WORK}/ca-{LOCAL}.pem")
        h.login(pw)
        s, b = tls_save(h, "acme_cloudflare", ACME_DOMAIN, token="bad_" + "x" * 30)
        s2, b2 = h.call("POST", "/api/tls/apply")
        check("P6：令牌错误 → 应用失败并说清楚，原来的 HTTPS 不受影响", s == 200 and s2 == 400 and tls_ok(LOCAL, f"{WORK}/ca-{LOCAL}.pem")[0],
              f"{s2} {json.dumps(b2, ensure_ascii=False)[:200]}")
        s, b = tls_save(h, "acme_cloudflare", ACME_DOMAIN, token=TOKEN)
        check("P6：保存 Cloudflare 设置", s == 200, f"{s} {b}")
        cfg = h.call("GET", "/api/tls/config")[1]
        check("P6：接口不返回令牌原文", TOKEN not in json.dumps(cfg) and cfg.get("token_set") is True, "")
        n0 = len(cf.log)
        s, b = h.call("POST", "/api/tls/apply")
        check("P6：申请证书并进入待确认", s == 200 and b.get("pending") is True, f"{s} {json.dumps(b, ensure_ascii=False)[:300]}")
        reqs = cf.log[n0:]
        adds = [r for r in reqs if r["m"] == "POST"]
        dels = [r for r in reqs if r["m"] == "DELETE"]
        check("P6：在 Cloudflare 加了 _acme-challenge.home.example.com 的 TXT 记录", len(adds) >= 1 and adds[0]["body"].get("name") == f"_acme-challenge.{ACME_PARENT}"
              and adds[0]["body"].get("type") == "TXT", json.dumps(adds, ensure_ascii=False)[:300])
        check("P6：用完后删掉了临时 TXT 记录（Cloudflare 上不留）", len(dels) == len(adds) and not cf.records, f"{len(adds)} {len(dels)} {cf.records}")
        a = HP(ACME_DOMAIN, root)
        ok, d = tls_ok(ACME_DOMAIN, root)
        check("P6：用 Pebble 根证书校验 https://router.home.example.com 通过", ok, d)
        check("P6：用新域名登录", a.login(pw) == 200)
        st = tls_status(a)
        names = (st.get("running") or {}).get("cert", {}).get("names", [])
        check("P6：证书是通配符 *.home.example.com（不暴露主机名）", names == [f"*.{ACME_PARENT}"], str(names))
        s, b = a.call("POST", "/api/tls/confirm")
        check("P6：通过新域名确认", s == 200, f"{s} {b}")
        acme_files = [f"{TEST_DATA}/tls/acme-{ACME_DOMAIN}.key", f"{TEST_DATA}/tls/acme-account.json"]
        check("P6：证书私钥、ACME 账号文件权限 0600", all(os.path.exists(f) and os.stat(f).st_mode & 0o777 == 0o600 for f in acme_files), "")
        # 续签：Pebble 签的证书只有 20 天，续签检查（20 秒一次）会自动续
        fp1 = peer_fp(ACME_DOMAIN, root)
        renewed = wait(lambda: peer_fp(ACME_DOMAIN, root) != fp1, RENEW_TICK * 3 + 30, 3)
        check("P6：快到期时自动续签并换上新证书", bool(renewed) and audited("tls_renewed", t0), "")
        t_fail = int(time.time())
        cf.fail = True
        fp2 = peer_fp(ACME_DOMAIN, root)
        failed = wait(lambda: audited("tls_failed", t_fail) and tls_status(a).get("last_error"), RENEW_TICK * 3 + 30, 3)
        check("P6：续签失败时继续用旧证书并报错", bool(failed) and peer_fp(ACME_DOMAIN, root) == fp2 and tls_ok(ACME_DOMAIN, root)[0], str(tls_status(a).get("last_error"))[:200])
        cf.fail = False
        leaks = [r for r in audit_rows(t0) if TOKEN in r[1]]
        jl = sh(f"journalctl -u ferrite-panel.service --since=@{t0} -o cat --no-pager", 60)[1]
        check("P6：审计和面板日志里都没有令牌原文", not leaks and TOKEN not in jl, f"审计 {len(leaks)} 条，日志 {'有' if TOKEN in jl else '无'}")
        check("P6：所有发给 Cloudflare 的请求都带了正确令牌（错误令牌那次除外）", all(r["auth_ok"] for r in cf.log if r["m"] == "POST"), "")
        return a
    finally:
        cf.stop()


def lanpc_dig(name: str, typ: str) -> list[str]:
    rc, out = v6m.ns("lanpc", f"dig +short +time=2 +tries=1 @{LAN_IP} {name} {typ}", 15)
    return [x for x in out.split() if x and not x.startswith(";")] if rc == 0 else []


def section_p7(a: HP, pw: str) -> HP:
    log("──── P7 局域网里解析面板域名")
    st = a.status("dns")
    check("P7：保存了 Cloudflare 域名后，DNS 页面提示有未应用的改动", bool(st.get("unapplied_changes")), "")
    v6m.ensure(a, "dns", v6m.DNS_CFG, "P7 DNS")
    want6 = router_ula(a)
    a4, a6 = lanpc_dig(ACME_DOMAIN, "A"), lanpc_dig(ACME_DOMAIN, "AAAA")
    check("P7：局域网电脑查 router.home.example.com → 路由器 IPv4", a4 == [LAN_IP], str(a4))
    check("P7：局域网电脑查 router.home.example.com AAAA → 路由器 ULA", bool(want6) and [x.lower() for x in a6] == [want6.lower()], f"{a6} 期望 {want6}")
    check("P7：ferrite.lan 的 A / AAAA 不受影响", lanpc_dig(LOCAL, "A") == [LAN_IP] and bool(lanpc_dig(LOCAL, "AAAA")), "")
    check("P7：别的 home.example.com 名字不被劫持", lanpc_dig(f"nas.{ACME_PARENT}", "A") != [LAN_IP], "")
    # 换回本地证书留给 P8（Pebble 重启后不在了）；DNS 跟着还原
    s, _ = tls_save(a, "local_ca", LOCAL)
    s2, b2 = a.call("POST", "/api/tls/apply")
    h = HP(LOCAL, f"{WORK}/ca-{LOCAL}.pem")
    ok = s == 200 and s2 == 200 and h.login(pw) == 200 and h.call("POST", "/api/tls/confirm")[0] == 200
    check("P7 收尾：换回本地证书并确认", ok, f"{s} {s2} {b2}")
    v6m.ensure(h, "dns", v6m.DNS_CFG, "P7 收尾 DNS")
    check("P7 收尾：router.home.example.com 不再解析到路由器", lanpc_dig(ACME_DOMAIN, "A") != [LAN_IP], "")
    stop_pebble()
    return h


# ───────────── 阶段 ─────────────


def save_state(d: dict) -> None:
    v6m.write(STATE, json.dumps(d))
    os.chmod(STATE, 0o600)


def main_phase() -> None:
    open(fw.DETAIL, "w").close()
    os.makedirs(WORK, exist_ok=True)
    os.chmod(WORK, 0o711)
    v6m.need_lab()
    if sh("command -v pebble")[0] != 0:
        raise RuntimeError("没装 Pebble（apt-get install pebble）")
    v6m.lg_module().start_agent_unit()
    t = start_test_panel(fresh=True)
    p, pw, codes = login_fresh(t)
    log("测试面板已启动（一次性账号）")
    h = None
    try:
        v6m.base(p)
        sh(f"{LAB}/fw-lab.sh up", 30)
        sh(f"{LAB}/lan-client.sh dhcp", 40)
        v6m.setup_fakes(v6m.P60A)
        b = v6m.v6_apply(p, v6m.v6_cfg(), "准备 启用 IPv6（为了 ULA）")
        if b.get("result") != "applied":
            raise RuntimeError("IPv6 没有应用成功")
        h = section_p1(p, pw)
        h = section_p2(h, pw)
        section_p3(h)
        key = section_p4(h, pw)
        pw = section_p5(pw, codes)
        a = section_p6(pw)
        h = section_p7(a, pw)
        log("──── P8 准备：关掉 IPv6，留下本地证书 HTTPS")
        h = HP(LOCAL, f"{WORK}/ca-{LOCAL}.pem")
        h.login(pw)
        v6m.cleanup_lab(h)
        save_state({"pw": pw, "fp": peer_fp(LOCAL, f"{WORK}/ca-{LOCAL}.pem"), "key": key.to_state()})
        check("P8 准备：现场已保存（本地证书 HTTPS 开启、IPv6 已关）", True)
    except Exception as e:  # noqa: BLE001 — 意外也要写进结果，并把实验环境还原
        check("脚本意外中止", False, repr(e)[:400])
        cleanup_all(pw)
    finally:
        v6m.stop_test_panel()
        stop_pebble()


def cleanup_all(pw: str | None) -> None:
    """关 HTTPS、还原 DNS、关 IPv6、停 Pebble、删测试数据、恢复你的面板"""
    log("──── 收尾")
    stop_pebble()
    if pw and os.path.isdir(TEST_DATA):
        start_test_panel(fresh=False)
        p = fw.Panel()
        if http_raw("GET", "/")[0] == 308:
            h = HP(LOCAL, f"{WORK}/ca-{LOCAL}.pem")
            if h.login(pw) == 200:
                tls_save(h, "off")
                h.call("POST", "/api/tls/apply")
        if http_raw("GET", "/")[0] == 308:  # 还关不掉就用命令行兜底
            v6m.stop_test_panel()
            sh(f"runuser -u lab -- env FERRITE_DATA_DIR={TEST_DATA} {REPO}/target/debug/ferrite-panel reset-tls", 30)
            start_test_panel(fresh=False)
        if p.call("POST", "/api/auth/login", {"username": "admin", "password": pw})[0] == 200:
            v6m.cleanup_lab(p)
            v6m.ensure(p, "dns", v6m.DNS_CFG, "收尾 DNS")
    check("收尾：HTTPS 已关闭（8443 不再监听）", not port_open(TLS_PORT), "")
    v6m.stop_test_panel()
    sh(f"rm -rf {TEST_DATA} {WORK} {PEBBLE_CA_PUB}")
    v6m.restore_user_services()


def after_reboot_phase() -> None:
    open(fw.DETAIL, "a").close()
    log("──── P8 重启后")
    st = json.load(open(STATE))
    pw = st["pw"]
    log("重建实验环境：运营商、局域网电脑、agent、测试面板")
    sh(f"{LAB}/isp-up.sh", 60)
    sh(f"{LAB}/lan-up.sh", 30)
    sh(f"{LAB}/fw-lab.sh up", 30)  # 假外网 198.51.100.1 不随重启保留，收尾检查 IPv4 要用
    v6m.lg_module().start_agent_unit()
    sh(f"{LAB}/lan-client.sh dhcp", 40)
    try:
        start_test_panel(fresh=False)
        ca = f"{WORK}/ca-{LOCAL}.pem"
        up = wait(lambda: tls_ok(LOCAL, ca)[0], 30)
        check("P8：重启后面板自己按已确认的设置开启 HTTPS", bool(up), tls_ok(LOCAL, ca)[1])
        check("P8：用的还是同一张证书（指纹不变）", peer_fp(LOCAL, ca) == st["fp"], "")
        check("P8：http 继续跳转到 https", http_raw("GET", "/")[0] == 308)
        key = SoftKey("phone", state=st["key"])
        s, hh, _ = pk_login(key)
        check("P8：重启后 Passkey 照样能登录", s == 200, str(s))
        check("P8：重启后密码照样能登录", HP(LOCAL, ca).login(pw) == 200)
        check("P8：局域网里 ferrite.lan 照样解析到路由器", lanpc_dig(LOCAL, "A") == [LAN_IP], str(lanpc_dig(LOCAL, "A")))
    except Exception as e:  # noqa: BLE001
        check("脚本意外中止", False, repr(e)[:400])
    cleanup_all(pw)


def cleanup_phase() -> None:
    open(fw.DETAIL, "a").close()
    pw = json.load(open(STATE)).get("pw") if os.path.exists(STATE) else None
    cleanup_all(pw)


if __name__ == "__main__":
    if os.geteuid() != 0:
        sys.exit("请用 root 运行")
    if subprocess.run(["systemd-detect-virt", "--vm", "--quiet"]).returncode != 0:
        sys.exit("没有检测到虚拟机环境，拒绝运行")
    phase = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        if phase == "main":
            main_phase()
        elif phase == "after-reboot":
            after_reboot_phase()
        elif phase == "cleanup":
            cleanup_phase()
        else:
            sys.exit("用法：tls-e2e.py main | after-reboot | cleanup")
    except Exception as e:  # noqa: BLE001 — 意外也要写进结果
        check("脚本意外中止", False, repr(e)[:400])
    fw.write_results({"main": "P1～P7（含 P8 准备）", "after-reboot": "P8", "cleanup": "收尾"}.get(phase, phase))
    log("全部完成")
