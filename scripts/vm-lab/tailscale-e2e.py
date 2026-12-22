#!/usr/bin/env python3
"""仅供已授权的 Debian 实验虚拟机使用。运行真实面板和假执行 agent，禁止接触真实账户。"""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
BIN = HERE.parents[1] / "target/debug"
API = "/api/tailscale/"


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def wait(predicate, seconds):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if predicate():
            return True
        time.sleep(0.5)
    return False


def fingerprint():
    # 只读比较接口、路由、Ferrite 规则文件、解析器和已有容器网桥，不输出实际地址。
    parts = []
    for args in [["ip", "-br", "addr"], ["ip", "-4", "route"], ["ip", "-6", "route"]]:
        lines = subprocess.check_output(args, text=True).splitlines()
        parts += sorted(line for line in lines if "expires" not in line)
    for name in ("/etc/ferrite/firewall.nft", "/etc/resolv.conf", "/etc/ferrite/dnsmasq-lan.conf",
                 "/etc/ferrite/dnsmasq-dns.conf", "/etc/systemd/network/10-ferrite-wan.network"):
        path = Path(name)
        if path.exists():
            parts.append(hashlib.sha256(path.read_bytes()).hexdigest())
    return parts


class CheckFailed(AssertionError):
    """已经写入验收报告的失败项。"""


def check(ok, name):
    if not fw.check(name, bool(ok)):
        raise CheckFailed(name)


def seed(data):
    tmp = root / "fixture.tmp"
    tmp.write_text(json.dumps(data))
    tmp.replace(fixture)


def simulate_connection(running, backend):
    # 从 agent 刚写回的状态出发，只更改连接状态，保留已确认的偏好和路由。
    live = json.loads(fixture.read_text())
    live["service"]["running"] = running
    live["backend"] = backend
    seed(live)


def start(program):
    proc = subprocess.Popen([BIN / ("ferrite-" + program)], env=env, stdout=log, stderr=log)
    processes.append(proc)
    return proc


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def panel(first=False):
    proc = start("panel")
    client = fw.Panel()

    def ready():
        if proc.poll() is not None:
            raise RuntimeError("测试面板提前退出")
        try:
            return client.call("GET", "/api/health", timeout=2)[0] == 200
        except OSError:
            return False

    check(wait(ready, 15), "独立测试面板已就绪")
    path = root / "initial"
    pw = path.read_text().strip() if first else password
    if first:
        path.unlink()
    check(client.call("POST", "/api/auth/login", {"username": "admin", "password": pw})[0] == 200, "一次性账号登录")
    if first:
        check(client.call("POST", "/api/auth/change-password", {"new_password": password})[0] == 200, "更新测试密码")
    return proc, client


def post(p, action, body, code=200):
    status, result = p.call("POST", API + action, body)
    if status != code:
        raise RuntimeError(f"{action} 返回 {status}，期望 {code}")
    return result


def change(p, preview, decision="confirm"):
    plan = post(p, "preview", preview)
    check(plan["preview_id"] and plan["diff"], "预检生成预览")
    result = post(p, "apply", {"preview_id": plan["preview_id"], "acknowledge_risk": True})
    check(result["status"] == "applied", "变更已进入等待确认")
    if decision:
        post(p, decision, {"change_id": result["change_id"]})
    return result["change_id"]


def scenarios():
    agent = start("agent")
    check(wait(lambda: (root / "agent.sock").is_socket(), 8), "隔离 agent 就绪")
    proc, p = panel(True)

    def status():
        return p.status("tailscale")

    check(not status()["live"]["installed"], "T1 未安装")
    service = {"running": False, "enabled": True}
    prefs = dict(routes=[], accept_dns=False, accept_routes=False, advertise_exit=False, exit_node=None, allow_lan=False)
    local = dict(name="router", os="linux", ips=["100.65.0.1"], online=True, last_seen=None,
                 link="unknown", exit_option=False, selected=False)
    peers = [dict(local, name=f"peer-{n}", ips=[f"100.65.0.{n}"], online=mode != "offline", exit_option=n == 2,
                  link=mode) for n, mode in enumerate(["direct", "derp", "unknown", "offline"], 2)]
    sample = dict(installed=True, service=service, backend="NeedsLogin", version="lab", local=local,
                  peers=peers, prefs=prefs, approved=[], exit_approved=False)
    seed(sample)
    check(not status()["live"]["service"]["running"], "T1 已停止")
    change(p, {"action": "start"})
    check(status()["live"]["backend"] == "NeedsLogin", "T1 已启动，等待登录")
    service["running"] = True
    sample["backend"] = "Running"
    seed(sample)
    before = fixture.read_bytes()
    current = status()["live"]
    check(current["peers"] == peers and current["local"] == local, "T2 本机和设备列表")
    check(fixture.read_bytes() == before and not (data / "config/tailscale.toml").exists(), "T2 首次读取无副作用")
    check([v["link"] for v in current["peers"]] == ["direct", "derp", "unknown", "offline"], "T3 连接方式")
    for action in ("restart", "disable", "enable"):
        change(p, {"action": action})
    check(status()["live"]["service"] == service, "T4 重启和自启开关")
    check(status()["lan"] == "192.168.50.0/24", "T4 当前 LAN 网段")
    edited = dict(prefs, routes=["192.168.50.0/24", "192.168.60.0/24"], advertise_exit=True)
    draft = post(p, "save", {"prefs": edited})
    check(status()["live"]["prefs"] == prefs, "T4 只保存不生效")
    change(p, {"revision": draft["revision"]})
    check(status()["live"]["prefs"] == edited, "T4 发布当前与自定义子网并提供出口")
    sample.update(prefs=edited, approved=edited["routes"][:1], exit_approved=True)
    seed(sample)
    live = status()["live"]
    check(live["exit_approved"] and live["approved"] == edited["routes"][:1], "T4 模拟控制面批准与未批准")
    bad = dict(edited, exit_node="100.65.0.2")
    post(p, "save", dict(draft, prefs=bad), 400)
    check(True, "T4 拒绝同时提供和使用出口")
    for field in ("accept_dns", "accept_routes"):
        edited = dict(edited, **{field: True})
        draft = post(p, "save", dict(draft, prefs=edited))
        change(p, {"revision": draft["revision"]})
        check(status()["live"]["prefs"] == edited, "T5 独立修改 " + field)
    other = dict(edited, advertise_exit=False, exit_node="100.65.0.2", allow_lan=True)
    draft = post(p, "save", dict(draft, prefs=other))
    change(p, {"revision": draft["revision"]}, "rollback-now")
    check(status()["live"]["prefs"] == edited, "T6 使用其他出口后手动恢复")
    change_id = change(p, {"revision": draft["revision"]}, None)
    check(status()["live"]["prefs"] == other, "T6 等待期间新偏好生效")
    stop(agent)
    start("agent")

    def reverted():
        try:
            s = status()
            last = s.get("last") or {}
            return last.get("change_id") == change_id and last["kind"] == "rolled_back_timeout" and last["clean"] and not s["busy"]
        except OSError:
            return False

    check(wait(reverted, 50) and status()["live"]["prefs"] == edited, "T6 agent 重启后按原时限自动恢复")
    for name in ("config", "status", "apply", "save", "preview", "confirm", "rollback-now", "account"):
        method = "GET" if name in ("config", "status") else "POST"
        check(fw.Panel().call(method, API + name, {} if method == "POST" else None)[0] == 401, "T7 未登录拒绝 " + name)
    post(p, "account", {"action": "logout", "acknowledge_risk": True})
    login = post(p, "account", {"action": "login", "acknowledge_risk": True})
    url = login["login_url"]
    check(url and url not in str(status()), "T7 模拟授权链接仅在显式请求返回，不访问该链接")
    with sqlite3.connect(f"file:{data}/ferrite.db?mode=ro", uri=True) as db:
        check(url not in "\n".join(db.iterdump()) and url not in (root / "output").read_text(), "T7 数据库与日志脱敏")
    device = dict(name="lab", server=f"https://127.0.0.1:{fake.server_port}", device_key=bark.keys[0],
                  events=["tailscale"], show_addresses=False)
    check(p.save("bark", {"enabled": True, "devices": [device]})[0] == 200, "T8 临时 Bark 订阅")
    for i, (running, backend, title) in enumerate([
        (True, "NeedsLogin", "Tailscale 需要授权"), (False, "Unavailable", "Tailscale 服务未运行"),
        (True, "Running", "Tailscale 已恢复")
    ], 1):
        simulate_connection(running, backend)
        check(wait(lambda: len(fake.received) >= i, 65) and fake.received[i-1][1] == "Ferrite · " + title, "T8 " + title)
    before_restart = status()["live"]["prefs"]
    check(before_restart == edited and before_restart != draft["prefs"], "T8 重启前仍为已确认偏好，且与草稿不同")
    stop(proc)
    proc, p = panel()
    time.sleep(18)
    check(len(fake.received) == 3 and p.call("GET", API + "config")[1] == draft, "T8 重启保留草稿，告警无重复")
    check(status()["live"]["prefs"] == before_restart, "T8 重启不会自动应用未确认草稿")


def run():
    global root, data, fixture, fw, bark, fake, password, env, processes, log
    if sys.argv[1:] != ["main"] or os.geteuid() == 0 or not Path("/etc/debian_version").read_text().startswith("13"):
        raise SystemExit("请在已授权的 Debian 13 实验机用 lab 用户运行 main")
    subprocess.run(["systemd-detect-virt", "--vm", "--quiet"], check=True)
    fw, bark = load("fw-e2e"), load("bark-e2e")
    if os.getuid() != fw.LAB_UID or Path("/opt/ferrite").exists():
        raise SystemExit("仅供未正式安装的 lab 实验环境")
    if Path("/var/lib/ferrite/agent-pending.json").exists():
        raise SystemExit("已有待确认变更，停止")
    fw.DETAIL = str(Path.home() / "tailscale-e2e.log")
    fw.RESULT = str(Path.home() / "tailscale-e2e-result.txt")
    processes = []
    before = fingerprint()
    with tempfile.TemporaryDirectory(prefix="ferrite-ts-") as folder:
        root = bark.work = Path(folder)
        data = root / "panel"
        fixture = root / "fake-tailscale.json"
        bridge = root / "etc/systemd/network/21-ferrite-lan-bridge.network"
        bridge.parent.mkdir(parents=True)
        bridge.write_text("[Match]\nName=br-lan\n[Network]\nAddress=192.168.50.1/24\n")
        password = secrets.token_urlsafe(24)
        bark.keys = [secrets.token_hex(20)]
        fake = bark.fake_server()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            address = "127.0.0.1:" + str(sock.getsockname()[1])
        fw.PANEL = "http://" + address
        env = dict(PATH="/usr/sbin:/usr/bin:/sbin:/bin", HOME=folder, FERRITE_AGENT_ROOT=folder,
                   FERRITE_AGENT_FAKE="1", FERRITE_AGENT_SOCKET=str(root / "agent.sock"), FERRITE_LISTEN=address,
                   FERRITE_DATA_DIR=str(data), FERRITE_BARK_CA_FILE=str(root / "fake.pem"),
                   FERRITE_INITIAL_PASSWORD_FILE=str(root / "initial"))
        with (root / "output").open("wb") as log:
            try:
                scenarios()
            except CheckFailed:
                # check 已记录失败，不将同一项再计为脚本中止。
                raise
            except Exception as exc:
                fw.check("脚本中止", False, type(exc).__name__)
                raise
            finally:
                for proc in reversed(processes):
                    stop(proc)
                fake.shutdown()
                fake.server_close()
                fw.check("T9 接口、路由、网络文件与测试前一致", before == fingerprint())
                fw.write_results("Tailscale 隔离模拟 T1～T9")
    if any(not ok for _, ok, _ in fw.results):
        raise SystemExit(1)


if __name__ == "__main__":
    run()
