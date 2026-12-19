#!/usr/bin/env python3
"""Bark B1～B8。仅供已授权的 Debian 13 实验虚拟机使用。"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def require_lab():
    if sys.argv[1:] != ["main"] or os.geteuid() != 0:
        raise SystemExit("仅在已授权的实验虚拟机内执行 sudo python3 bark-e2e.py main")
    if subprocess.run(["systemd-detect-virt", "--vm", "--quiet"]).returncode:
        raise SystemExit("仅允许在虚拟机内运行")
    if not Path("/etc/debian_version").read_text().startswith("13"):
        raise SystemExit("仅允许 Debian 13 实验虚拟机")
    ns = subprocess.check_output(["ip", "netns", "list"], text=True)
    if not {"isp", "lanpc"} <= {s.split()[0] for s in ns.splitlines() if s}:
        raise SystemExit("需要现有的 isp 和 lanpc 实验环境")
    if Path("/opt/ferrite").exists() or Path("/var/lib/ferrite/agent-pending.json").exists():
        raise SystemExit("检测到正式安装或待确认变更，停止")
    if not Path("/run/ferrite/agent.sock").is_socket() or not Path("/sys/class/net/wan0").exists():
        raise SystemExit("需要已启动的开发 agent 和实验网卡 wan0")
    if "+ipv6" in Path("/etc/ppp/ferrite-lab-server-options").read_text().split():
        raise SystemExit("需要实验线路先回到 IPv4 基线")
    if Path("/etc/ferrite/radvd.conf").exists() or Path("/root/v6-e2e-state.json").exists():
        raise SystemExit("需要 IPv6 关闭、没有其他测试在运行的基线")


class Fake(BaseHTTPRequestHandler):
    """只在回环监听。只记录收件设备序号、标题和正文，不记录请求或密钥。"""

    def log_message(self, *args):
        pass

    def do_GET(self):
        if not self.path.startswith("/ddns?"):
            return self.send_error(404)
        self.send_response(500 if self.server.fail_ddns else 200)
        self.send_header("Content-Length", "4")
        self.end_headers()
        self.wfile.write(b"good")

    def do_POST(self):
        if self.path != "/push" or self.headers.get_content_type() != "application/json":
            return self.send_error(400)
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if data.get("device_key") not in keys or data.get("group") != "Ferrite":
            return self.send_error(403)
        i = keys.index(data["device_key"])
        code = self.server.failures.pop(i, 200)
        self.server.received.append((i, data["title"], data["body"], code, time.monotonic()))
        if code == 408:
            time.sleep(12)
            return
        # 显式标明正文长度，避免 TLS 连接关闭时客户端把完整响应误判为中断。
        payload = json.dumps({"code": code, "message": keys[i] if code != 200 else "ok"}).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Content-Type", "application/json")
        if code == 429:
            self.send_header("Retry-After", "70")
        self.end_headers()
        # 故意回显测试标记，检查错误响应不进历史和日志。
        self.wfile.write(payload)


def fake_server():
    # 只让测试进程额外信任这张临时 CA，不修改系统证书库。
    (work / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
                                   "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n")
    for args in [
        ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=BarkLab",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
         "-out", "fake.pem", "-keyout", "ca.key"],
        ["req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-out", "leaf.csr", "-keyout", "leaf.key"],
        ["x509", "-req", "-in", "leaf.csr", "-CA", "fake.pem", "-CAkey", "ca.key", "-CAcreateserial",
         "-out", "leaf.pem", "-days", "1", "-extfile", "leaf.ext"],
    ]:
        subprocess.run(["openssl", *args], cwd=work, stderr=subprocess.DEVNULL, check=True)
    (work / "fake.pem").chmod(0o644)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(work / "leaf.pem", work / "leaf.key")
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.received, server.failures, server.fail_ddns = [], {}, False
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def require(ok, label):
    if not fw.check(label, bool(ok)):
        raise RuntimeError(label)


def stop_panel():
    subprocess.run(["systemctl", "stop", unit], capture_output=True, timeout=30)


def start_panel(first):
    args = {"FERRITE_LISTEN": "127.0.0.1:8081", "FERRITE_DATA_DIR": data,
            "FERRITE_INITIAL_PASSWORD_FILE": data / "initial", "FERRITE_AGENT_SOCKET": link,
            "FERRITE_BARK_CA_FILE": work / "fake.pem", "FERRITE_DDNS_CA_FILE": work / "fake.pem"}
    subprocess.run(["systemd-run", "--collect", "--unit=" + unit, "--uid=lab", "--gid=lab",
                    *[f"--setenv={k}={v}" for k, v in args.items()], f"{fw.REPO}/target/debug/ferrite-panel"],
                   check=True, capture_output=True)
    p = fw.Panel()

    def ready():
        try:
            return p.call("GET", "/api/health", timeout=2)[0] == 200
        except OSError:
            return False

    require(v6.wait(ready, 20), "测试面板已启动")
    if first:
        initial = (data / "initial").read_text().strip()
        (data / "initial").unlink()
        require(p.call("POST", "/api/auth/login", {"username": "admin", "password": initial})[0] == 200,
                "一次性账号登录")
        require(p.call("POST", "/api/auth/change-password", {"new_password": password})[0] == 200, "更新测试密码")
        return p
    return v6.login_saved(password)


def config(enabled=True, ipv6=True):
    events = ["wan", "ipv4", "ddns", "rollback", "login", "passkey", "agent"]
    if ipv6:
        events.append("ipv6")
    return {"enabled": enabled, "devices": [
        {"name": str(i), "server": origin, "device_key": k, "events": events if i == 0 else []}
        for i, k in enumerate(keys)]}


def once(title, timeout=25, index=0):
    def matching():
        return [r for r in fake.received if r[0] == index and r[1] == "Ferrite · " + title and r[3] == 200]
    v6.wait(matching, timeout)
    require(len(matching()) == 1, f"单次送达 {title}")
    return matching()[0][2]


def history(p):
    return p.call("GET", "/api/bark/history")[1]


def test_send(p, i):
    return p.call("POST", "/api/bark/test", {"name": str(i)})


def b1_b2(p):
    for method, path in [("GET", "config"), ("GET", "history"), ("POST", "save"), ("POST", "test")]:
        s, _ = fw.Panel().call(method, "/api/bark/" + path, {} if method == "POST" else None)
        require(s == 401, "B1 未登录拒绝 " + path)
    bad = config()
    bad["devices"][0]["server"] = "http://127.0.0.1"
    require(p.save("bark", bad)[0] == 400, "B1 拒绝 HTTP")
    s, public = p.save("bark", config(False))
    require(s == 200 and not any(k in str(public) for k in keys), "B1 保存不回显")
    path = data / "config/bark.toml"
    require(path.stat().st_mode & 0o777 == 0o600, "B1 文件权限")
    require(p.save("bark", public)[0] == 200, "B1 密钥留空沿用")
    public["devices"][0]["server"] = "https://localhost"
    require(p.save("bark", public)[0] == 400, "B1 换站不能沿用")
    require(test_send(p, 0)[0] == 200 and test_send(p, 0)[0] == 429, "B2 测试通知与限频")
    once("测试通知")
    require(v6.wait(lambda: any(r["result"] == "成功" and r["attempts"] == 1 for r in history(p)), 6),
            "B2 面板确认首次发送成功")
    require(p.save("bark", config(ipv6=False))[0] == 200, "B2 开启自动通知")


def baseline(p):
    require(v6.wan4() and fw.pc_ip() == "192.168.50.10", "实验 PPPoE、局域网电脑就绪")
    state = p.status("wan")
    require(state["agent_available"] and not any(state.get(k) for k in ("agent_busy", "pending", "other_pending")),
            "开发 agent 空闲")
    require(p.save("wan", v6.PPPOE)[0] == 200 and not p.status("wan")["unapplied_changes"], "WAN 与标准实验配置相符")
    # 只采用和磁盘规则完全一致的配置，禁止覆盖实验机的其他转发规则。
    for rules in (fw.fw_cfg(), fw.fw_cfg(fw.forwards("192.168.50.10"))):
        if p.save("firewall", rules)[0] == 200 and not p.status("firewall")["unapplied_changes"]:
            return rules
    raise RuntimeError("防火墙不符合标准实验基线")


def b3_b4(p):
    require(fw.apply_confirm(p, "wan", v6.PPPOE, "B3 沿用实验线路"), "B3 建立已应用记录")
    time.sleep(7)
    try:
        subprocess.run(["systemctl", "stop", "ferrite-pppoe.service"], check=True, timeout=30)
        require(not v6.wan4(), "B3 实验 WAN 已断开")
        time.sleep(38)
        require(len(fake.received) == 1, "B3 离线期间没有刷屏")
    finally:
        subprocess.run(["systemctl", "start", "ferrite-pppoe.service"], check=True, timeout=45)
    require(v6.wait(v6.wan4, 45) and "秒" in once("WAN 已恢复"), "B3 重连摘要含时长")
    require(v6.sh(f"{fw.LAB}/fw-lab.sh up")[0] == 0, "B4 启动假外网")
    original = Path(v6.SERVER_OPTS).read_bytes()
    try:
        v6.setup_fakes(v6.P60A)
        require(v6.v6_apply(p, v6.v6_cfg(), "B4 临时启用 IPv6").get("result") == "applied", "B4 已启用")
        require(v6.first64(v6.P60A).split("/")[0] in v6.wait_lan_prefix(p, v6.P60A), "B4 拿到初始前缀")
        time.sleep(32)
        require(p.save("bark", config())[0] == 200, "B4 订阅前缀变化")
        require(v6.redial_to(p, v6.P60B, "B4 换前缀"), "B4 前缀已改变")
        body = once("IPv6 前缀变化", 65)
        require("240e:" not in body and "2001:" not in body, "B4 隐藏完整地址")
    finally:
        v6.cleanup_lab(p)
        require(Path(v6.SERVER_OPTS).read_bytes() == original, "B4 PPPoE 服务端配置逐字节恢复")


def b5(p, rules):
    entry = {"name": "lab", "enabled": False, "ipv4": True, "ipv6": False,
             "v4_source": "wan", "v6_source": "wan",
             "provider": {"kind": "custom", "url": origin + "/ddns?ip={ip}", "method": "GET"}}
    require(p.save("ddns", {"interval_min": 5, "entries": [entry]})[0] == 200, "B5 保存模拟 DDNS")
    for fail in (True, True, False):
        fake.fail_ddns = fail
        s, rows = p.call("POST", "/api/ddns/update-now", {"name": "lab"})
        require(s == 200 and (rows[0]["result"] == "failed") == fail, "B5 模拟更新结果")
    once("DDNS 更新失败")
    once("DDNS 已恢复")
    before = fw.fingerprint()[0]
    require(p.save("firewall", dict(rules, allow_wan_ping=True))[0] == 200, "B5 保存实验变更")
    s, result = p.apply("firewall")
    require(s == 200 and result.get("result") == "applied", "B5 等待自动回滚，不打开状态页")
    once("配置自动回滚", 55)
    outcome = p.wait_outcome("firewall", result["change_id"])
    require(outcome.get("clean") and outcome.get("kind") == "rolled_back_timeout" and fw.fingerprint()[0] == before,
            "B5 超时回滚后指纹一致")


def b6(p):
    # 仅断开测试面板的私有链接，不停共享 agent。
    link.unlink()
    try:
        once("Agent 离线", 50)
    finally:
        link.symlink_to("/run/ferrite/agent.sock")
    once("Agent 已恢复")
    h = tls.apply_and_confirm_local(p, password, "B6")
    try:
        require(tls.pk_register(h, tls.SoftKey("bark"), "测试设备", password)[0] == 200, "B6 软件验证器绑定")
        once("已绑定新 Passkey")
    finally:
        tls.tls_save(h, "off")
        h.call("POST", "/api/tls/apply")
    require(v6.wait(lambda: not tls.port_open(8443), 10), "B6 测试 HTTPS 已关闭")
    p = v6.login_saved(password)
    for _ in range(5):
        require(fw.Panel().call("POST", "/api/auth/login", {"username": "admin", "password": "invalid"})[0] == 401,
                "B6 测试账号模拟失败")
    once("登录异常")
    return p


def b7_b8(p):
    fake.failures.update({1: 429, 2: 500, 3: 408})
    ids = []
    for i in (1, 2, 3):
        s, row = test_send(p, i)
        require(s == 200, "B7 测试故障入队")
        ids.append(row)
    require(v6.wait(lambda: len([r for r in history(p) if r["id"] in ids and r["attempts"] == 1 and r["due"]]) == 3, 30),
            "B7 限流、故障、超时均进入重试")
    require(p.call("GET", "/api/auth/me")[0] == 200 and v6.wan4(), "B7 面板和线路可用")
    before = history(p)
    stop_panel()
    p = start_panel(False)
    require(history(p) == before, "B8 面板重启，历史与重试时间不变")
    require(v6.wait(lambda: sum(r["id"] in ids and r["result"] == "成功" for r in history(p)) == 3, 100),
            "B8 重启后自动补发")
    time.sleep(6)
    for i in (1, 2, 3):
        records = [r for r in fake.received if r[0] == i]
        require(len(records) == 2 and records[1][3] == 200 and records[1][4] - records[0][4] >= (69 if i == 1 else 59),
                f"B8 设备 {i} 按时补发一次")
    titles = [r[1] for r in fake.received if r[0] == 0]
    require(len(set(titles)) == len(titles), "B8 没有重复投递成功的消息")
    with sqlite3.connect(f"file:{data}/ferrite.db?mode=ro", uri=True) as db:
        text = "\n".join(db.iterdump())
    text += str(history(p)) + str(p.call("GET", "/api/bark/config"))
    text += subprocess.check_output(["journalctl", "-u", unit, "-o", "cat", "--no-pager"], text=True)
    require(not any(k in text for k in keys), "B7 接口、数据库、原始日志无密钥")


def run():
    global work, data, link, fake, origin, unit, password, keys, tls, v6, fw
    require_lab()
    spec = importlib.util.spec_from_file_location("tls_lab", Path(__file__).with_name("tls-e2e.py"))
    tls = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tls)
    v6, fw = tls.v6m, tls.fw
    if any(tls.port_open(port) for port in (8081, 8443)):
        raise SystemExit("测试端口已被占用")
    fw.DETAIL, fw.RESULT = "/home/lab/bark-e2e.log", "/home/lab/bark-e2e-result.txt"
    unit = "ferrite-bark-test-" + secrets.token_hex(4) + ".service"
    keys = [secrets.token_hex(20) for _ in range(4)]
    password = "Bark-" + secrets.token_hex(16)
    work = Path(tempfile.mkdtemp(prefix="ferrite-bark-", dir="/run"))
    work.chmod(0o711)
    data, link = work / "data", work / "agent.sock"
    data.mkdir(mode=0o700)
    shutil.chown(data, user="lab", group="lab")
    link.symlink_to("/run/ferrite/agent.sock")
    tls.WORK, tls.TEST_DATA = str(work), str(data)
    fake = None
    try:
        fake = fake_server()
        origin = f"https://127.0.0.1:{fake.server_port}"
        p = start_panel(True)
        rules = baseline(p)
        before = fw.fingerprint()[0]
        b1_b2(p)
        b3_b4(p)
        b5(p, rules)
        p = b6(p)
        b7_b8(p)
        require(fw.fingerprint()[0] == before and v6.wan4(), "结束时防火墙指纹和实验线路正常")
    except Exception as exc:
        fw.check("脚本中止", False, type(exc).__name__)
        raise
    finally:
        stop_panel()
        if fake is not None:
            fake.shutdown()
            fake.server_close()
        shutil.rmtree(work)
        fw.write_results("Bark B1～B8")
    if any(not ok for _, ok, _ in fw.results):
        raise SystemExit(1)


if __name__ == "__main__":
    run()
