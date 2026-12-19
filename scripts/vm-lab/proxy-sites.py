"""在 Debian 实验机以普通用户运行。只用回环随机端口、临时 nginx、独立面板和假 agent。"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time

PRIMARY = "router.example.test"
MEDIA = "media.example.test"
OTHER = "other.example.test"
LO = "127.0.0.1"
SITES = "/api/tls/sites"


def free_port():
    with socket.socket() as sock:
        sock.bind((LO, 0))
        return sock.getsockname()[1]


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def issue(name, days):
    san = f"DNS:{name}" + (f",IP:{LO}" if name == PRIMARY else "")
    Path("leaf.cnf").write_text(f"subjectAltName={san}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-subj", f"/CN={name}", "-keyout", name + ".key", "-out", "leaf.csr")
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            "-extfile", "leaf.cnf", "-days", str(days), "-out", name + ".pem")


def proxy(root, port, upstream, token):
    # 固定映射到两组测试文件。nginx 在握手时取证书，换证验证无需重载服务。
    Path("nginx.conf").write_text(f"""
daemon off;
master_process off;
pid {root}/nginx.pid;
error_log {root}/error.log;
events {{ worker_connections 64; }}
http {{
    access_log off;
    client_body_temp_path {root}/body;
    proxy_temp_path {root}/proxy;
    fastcgi_temp_path {root}/fastcgi;
    scgi_temp_path {root}/scgi;
    uwsgi_temp_path {root}/uwsgi;
    map $ssl_server_name $leaf {{ default {PRIMARY}; {MEDIA} {MEDIA}; }}
    ssl_certificate {root}/$leaf.pem;
    ssl_certificate_key {root}/$leaf.key;
    server {{
        listen {LO}:{port} ssl;
        server_name {PRIMARY};
        location = /push {{ return 200 '{{"code":200}}'; }}
        location / {{
            proxy_set_header Host $http_host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-Proto https;
            proxy_set_header X-Ferrite-Proxy-Token {token};
            proxy_pass http://{LO}:{upstream};
        }}
    }}
    server {{
        listen {LO}:{port} ssl;
        server_name {MEDIA};
        access_log {root}/media.log;
        return 204;
    }}
}}
""")


class LocalHTTPS(http.client.HTTPSConnection):
    def connect(self):
        sock = socket.create_connection((LO, self.port), timeout=6)
        self.sock = self._context.wrap_socket(sock, server_hostname=PRIMARY)


def check(port):
    context = ssl.create_default_context(cafile="ca.pem")
    cookie = ""

    def call(method, path, body=None):
        nonlocal cookie
        headers = {"Content-Type": "application/json", "Origin": f"https://{PRIMARY}:{port}"}
        if cookie:
            headers["Cookie"] = cookie
        client = LocalHTTPS(PRIMARY, port, context=context)
        try:
            client.request(method, path, json.dumps(body) if body is not None else None, headers)
            response = client.getresponse()
            assert response.status == 200, (method, path, response.status)
            session = response.getheader("Set-Cookie")
            if session:
                assert "Secure" in session and "HttpOnly" in session
                cookie = session.split(";")[0]
            return json.loads(response.read() or b"null")
        finally:
            client.close()

    password = secrets.token_hex(24)
    call("POST", "/api/auth/login", {"username": "admin", "password": Path("initial").read_text().strip()})
    call("POST", "/api/auth/change-password", {"new_password": password})
    initial = call("GET", SITES)
    assert initial["primary"] == PRIMARY and initial["port"] == port
    assert initial["domains"] == [] and not initial["alerts"]
    assert call("POST", SITES + "/check")["sites"][0]["state"] == "valid"
    assert not call("GET", "/api/bark/history")
    # 模拟收件端仅有回环地址。主动订阅后，保存列表和界面刷新会并发检查。
    config = {"enabled": True, "devices": [{
        "name": "test", "server": f"https://{LO}:{port}", "device_key": secrets.token_hex(24),
        "events": ["certificate"], "show_addresses": True,
    }]}
    public = call("POST", "/api/bark/save", config)
    assert not public["devices"][0]["device_key"] and call("GET", SITES)["alerts"]

    def receipt(count, message):
        for _ in range(60):
            rows = call("GET", "/api/bark/history")
            if len(rows) == count and rows[0]["result"] == "成功":
                assert message in rows[0]["summary"]
                history = json.dumps(rows)
                assert "example.test" not in history and config["devices"][0]["device_key"] not in history
                return
            time.sleep(.1)
        raise RuntimeError("模拟 Bark 收件失败")

    saved = call("POST", SITES, {"revision": initial["revision"], "domains": [MEDIA, OTHER], "password": password})
    assert saved["revision"] and saved["domains"] == [MEDIA, OTHER]

    def snapshot():
        paths = [Path("nginx.conf"), *Path().glob("*.pem"), *Path().glob("*.key")]
        return {p: (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).digest()) for p in paths}

    def inspect(expected):
        before = snapshot()
        report = call("POST", SITES + "/check")
        assert snapshot() == before and Path("media.log").stat().st_size == 0
        sites = report["sites"]
        assert [s["domain"] for s in sites] == [PRIMARY, MEDIA, OTHER]
        states = [s["state"] for s in sites]
        assert states == ["valid", expected, "name_mismatch"], states
        assert sites[2]["fingerprint"] is None and sites[2]["issuer"] is None
        for row in sites[:2]:
            der = ssl.PEM_cert_to_DER_cert(Path(row["domain"] + ".pem").read_text())
            assert row["fingerprint"].lower().replace(":", "") == hashlib.sha256(der).hexdigest()
            assert "Ferrite Test CA" in row["issuer"]
        return report

    first = inspect("urgent")
    assert 4 * 86400 < first["sites"][1]["expires_at"] - first["checked_at"] <= 5 * 86400
    receipt(1, "7 天内到期")
    issue(MEDIA, 90)
    assert call("POST", SITES + "/check") == first
    time.sleep(10.2)
    second = inspect("valid")
    assert first["sites"][1]["fingerprint"] != second["sites"][1]["fingerprint"]
    assert first["sites"][0] == second["sites"][0]
    call("POST", "/api/bark/save", public)
    receipt(2, "恢复正常")
    call("POST", SITES, {"revision": saved["revision"], "domains": [], "password": password})
    assert call("POST", SITES + "/check")["sites"] == first["sites"][:1]
    call("POST", "/api/bark/save", {"enabled": False, "devices": []})
    assert not call("GET", SITES)["alerts"]
    assert len(call("GET", "/api/bark/history")) == 2
    assert Path("media.log").stat().st_size == 0
    print("通过：管理入口有效，副站 5 天预警、90 天换证，域名不匹配，指纹及缓存，移除站点，零副站 HTTP 请求")
    print("通过：回环模拟 Bark 收到一次临期和一次恢复，推送历史脱敏，取消订阅生效")


def run(root, nginx, binaries):
    port, upstream = free_port(), free_port()
    assert port != upstream and min(port, upstream) > 1024
    token = secrets.token_hex(32)
    Path("token").write_text(token)
    Path("agent").mkdir()
    env = {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": root, "SSL_CERT_FILE": root / "ca.pem",
        "FERRITE_AGENT_FAKE": "1", "FERRITE_AGENT_ROOT": root / "agent",
        "FERRITE_AGENT_SOCKET": root / "agent.sock", "FERRITE_AGENT_ALLOWED_UID": str(os.getuid()),
        "FERRITE_LISTEN": f"{LO}:{upstream}", "FERRITE_INITIAL_PASSWORD_FILE": root / "initial",
        "FERRITE_DATA_DIR": root / "panel", "FERRITE_TRUSTED_PROXY": LO,
        "FERRITE_BARK_CA_FILE": root / "ca.pem",
        "FERRITE_PUBLIC_ORIGIN": f"https://{PRIMARY}:{port}", "FERRITE_PROXY_TOKEN_FILE": root / "token",
    }
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "365",
            "-nodes", "-subj", "/CN=Ferrite Test CA", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", "ca.key", "-out", "ca.pem")
    issue(PRIMARY, 90)
    issue(MEDIA, 5)
    proxy(root, port, upstream, token)
    children = []
    try:
        for command in ([binaries / "ferrite-agent"], [binaries / "ferrite-panel"],
                        [nginx, "-p", str(root) + "/", "-c", root / "nginx.conf", "-e", root / "error.log"]):
            children.append(subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        for _ in range(150):
            for proc in children:
                assert proc.poll() is None, (Path(proc.args[0]).name, proc.returncode)
            if all(Path(p).exists() for p in ("initial", "agent.sock", "nginx.pid")):
                with socket.socket() as sock:
                    if sock.connect_ex((LO, upstream)) == 0:
                        break
            time.sleep(.1)
        else:
            raise RuntimeError("临时服务启动超时")
        check(port)
    finally:
        for proc in reversed(children):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    if os.getuid() == 0 or not __debug__ or not Path("/etc/debian_version").read_text().startswith("13."):
        sys.exit("仅在 Debian 13 实验机以普通用户运行，需启用断言")
    os.umask(0o077)
    base = Path.cwd()
    with tempfile.TemporaryDirectory(prefix="sites-", dir="/tmp") as tmp:
        os.chdir(tmp)
        try:
            run(Path(tmp), base / "tools/usr/sbin/nginx", base / "src/target/debug")
        finally:
            os.chdir(base)
