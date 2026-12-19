#!/usr/bin/env python3
"""仅在 Debian 13 实验机普通账号下运行。Linux 指标只读，所有动作交给临时假执行 agent。"""

from contextlib import ExitStack
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
import time

BIN = Path(__file__).resolve().parents[2] / "target/debug"
MAC = "02:00:00:00:01:03"


def check(ok, label):
    if not ok:
        raise RuntimeError(label)
    print("通过", label, flush=True)


def network_state():
    # DHCP 和 IPv6 通告的剩余时间持续递减。保留地址、路由及其余字段，只忽略倒计时。
    commands = ("ip -o link", "ip -o addr", "ip -4 route", "ip -6 route", "ip rule", "ip -6 rule")
    rows = []
    for command in commands:
        output = subprocess.check_output(command.split(), text=True)
        rows.append(sorted(re.sub(r"\b(valid_lft|preferred_lft|expires) [0-9]+sec", r"\1", output).splitlines()))
    return rows, Path("/etc/resolv.conf").read_bytes()


def wait_for(ready):
    for _ in range(100):
        try:
            if ready():
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.15)
    raise RuntimeError("等待临时测试服务超时")


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def test(root, children):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    agent = root / "agent"
    leases = agent / "var/lib/misc/ferrite-dnsmasq.leases"
    leases.parent.mkdir(parents=True)
    leases.write_text(f"0 {MAC} 192.0.2.3 demo *\n")
    ipc = root / "lab.sock"
    initial = root / "initial"
    env = dict(PATH="/usr/sbin:/usr/bin:/sbin:/bin", HOME=str(root),
               FERRITE_AGENT_ROOT=str(agent), FERRITE_AGENT_FAKE="1", FERRITE_AGENT_SOCKET=str(ipc),
               FERRITE_LISTEN=f"127.0.0.1:{port}", FERRITE_DATA_DIR=str(root / "panel"),
               FERRITE_INITIAL_PASSWORD_FILE=str(initial))

    def start(name):
        proc = subprocess.Popen([BIN / ("ferrite-" + name)], env=env, cwd=root,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        children.callback(stop, proc)
        return proc

    cookie = ""

    def api(path, body=None, expected=200):
        nonlocal cookie
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
        try:
            conn.request("GET" if body is None else "POST", "/api/" + path,
                         None if body is None else json.dumps(body), {"Content-Type": "application/json", "Cookie": cookie})
            resp = conn.getresponse()
            if resp.status != expected:
                raise RuntimeError(f"{path} 返回 {resp.status}，期望 {expected}")
            if resp.getheader("Set-Cookie"):
                cookie = resp.getheader("Set-Cookie").split(";", 1)[0]
            raw = resp.read()
            return json.loads(raw) if raw else None
        finally:
            conn.close()

    worker = start("agent")
    wait_for(ipc.is_socket)
    panel = start("panel")
    wait_for(lambda: initial.is_file() and api("health")["status"] == "ok")
    check(worker.poll() is None and panel.poll() is None, "回环面板与独立 agent")
    api("maintenance/status", expected=401)
    api("maintenance/diagnostics", expected=401)
    api("auth/login", {"username": "admin", "password": initial.read_text().strip()})
    initial.unlink(missing_ok=True)
    auth = {"password": secrets.token_hex(16), "acknowledge": True}
    api("auth/change-password", {"new_password": auth["password"]})
    wait_for(lambda: api("maintenance/status")["hardware"]["sample"] is not None)
    status = api("maintenance/status")
    check(status["reboot"]["simulated"] and not status["reboot"]["state"]["next"], "默认无任务且强制假执行")
    hw = status["hardware"]
    clock = subprocess.check_output(["/usr/bin/timedatectl", "show", "-p", "Timezone", "-p", "NTP",
                                     "-p", "NTPSynchronized"], text=True)
    ref = dict(line.split("=", 1) for line in clock.splitlines())
    check(hw["timezone"] == ref["Timezone"] and hw["ntp"] == (ref["NTP"] == "yes")
          and hw["synchronized"] == (ref["NTPSynchronized"] == "yes"), "时区与同步状态对照 systemd")
    iface = next(p for p in hw["ports"] if p["name"] == "enp0s1")
    check(iface["mtu"] == int(Path("/sys/class/net/enp0s1/mtu").read_text()) and
          iface["state"] == Path("/sys/class/net/enp0s1/operstate").read_text().strip() and
          all(isinstance(iface[k], int) for k in ("rx_errors", "tx_errors", "rx_dropped", "tx_dropped")),
          "管理口链路、MTU 与计数器")
    fs = os.statvfs("/")
    check(hw["storage"]["capacity"] == fs.f_blocks * fs.f_frsize and hw["sample"]["uptime"] > 0
          and 0 <= hw["sample"]["cpu"] <= 100 and 0 <= hw["sample"]["memory"] <= 100, "系统盘与实时资源采样")
    report = api("maintenance/diagnostics")
    check(report["agent"]["available"] and len(report["hardware"]["ports"]) > 0
          and all(p["name"] == f"port-{i}" for i, p in enumerate(report["hardware"]["ports"], 1))
          and not any(k in json.dumps(report) for k in ("hostname", "enp0s1", "timezone", MAC, "192.0.2.", "password")),
          "诊断匿名化")
    check(api("maintenance/wake", dict(auth, mac=MAC))["simulated"], "模拟唤醒")
    api("maintenance/wake", dict(auth, mac=MAC), 409)
    first = {"at": int(time.time()) + 1800, "repeat": "weekly"}
    task = dict(auth, action="schedule", revision=0, next=first)
    result = api("maintenance/reboot", task)
    plan = agent / "var/lib/ferrite/reboot-plan.json"
    check(result["simulated"] and result["state"]["next"] == first and plan.stat().st_mode & 0o777 == 0o600,
          "模拟周期任务及 0600 权限")
    api("maintenance/reboot", task, 409)
    stop(worker)
    ipc.unlink(missing_ok=True)
    start("agent")
    wait_for(ipc.is_socket)
    restored = api("maintenance/status")["reboot"]
    check(restored == result, "临时 agent 重启后任务完整")
    cancel = dict(auth, action="cancel", revision=restored["state"]["revision"])
    state = api("maintenance/reboot", cancel)["state"]
    check(state["next"] is None and json.loads(plan.read_text()) == state, "取消后无待执行任务")
    check((agent / "fake-actions.log").read_text().strip().endswith("simulated br-lan wake")
          and len((agent / "fake-actions.log").read_text().splitlines()) == 1, "仅一条模拟唤醒记录")


if __name__ == "__main__":
    if os.geteuid() == 0 or not Path("/etc/debian_version").read_text().startswith("13."):
        raise SystemExit("请使用 Debian 13 实验虚拟机普通账号")
    before = network_state()
    try:
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="ferrite-ops-") as tmp, ExitStack() as children:
            test(Path(tmp), children)
        check(not Path(tmp).exists(), "专用进程与临时目录清理")
    finally:
        check(before == network_state(), "网口、地址、路由、策略与解析器保持一致")
