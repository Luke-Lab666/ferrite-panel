#!/usr/bin/env python3
"""由 traffic-netns.sh 调用，使用内核真实计数。仅在隔离用户、挂载与网络空间内启动专用进程。"""
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time

BIN = Path(__file__).resolve().parents[2] / "target/debug"


def wait_for(check, seconds=23):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            if check():
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.25)
    raise RuntimeError("临时服务或下一轮采样未按时就绪")


def stop(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def exercise(root, client):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    init = root / "initial"
    ipc = root / "flow.sock"
    pw = secrets.token_hex(20)
    env = dict(PATH="/usr/sbin:/usr/bin:/sbin:/bin", HOME=str(root), FERRITE_AGENT_SOCKET=str(ipc),
               FERRITE_LISTEN=f"127.0.0.1:{port}", FERRITE_DATA_DIR=str(root / "panel"),
               FERRITE_INITIAL_PASSWORD_FILE=str(init))
    cookie = ""

    def launch(name):
        return subprocess.Popen([BIN / ("ferrite-" + name)], env=env, cwd=root, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def api(path="traffic/status", data=None):
        nonlocal cookie
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
        try:
            c.request("GET" if data is None else "POST", "/api/" + path,
                      None if data is None else json.dumps(data), {"Content-Type": "application/json", "Cookie": cookie})
            r = c.getresponse()
            if r.status != 200:
                raise RuntimeError(f"{path} 返回 {r.status}")
            if r.getheader("Set-Cookie"):
                cookie = r.getheader("Set-Cookie").split(";", 1)[0]
            raw = r.read()
            return json.loads(raw) if raw else None
        finally:
            c.close()

    def login(first):
        wait_for(lambda: api("health")["status"] == "ok")
        api("auth/login", {"username": "admin", "password": init.read_text().strip() if first else pw})
        if first:
            init.unlink(missing_ok=True)
            api("auth/change-password", {"new_password": pw})
        wait_for(lambda: api()["fresh"])

    def usage():
        s = api()
        assert s["fresh"] and s["wan"] == "wan0" and len(s["rows"]) == 1
        return s["rows"][0]

    def ping(dst, count):
        subprocess.run(["nsenter", "-t", client, "-n", "ping", "-q", "-W", "2", "-c", str(count),
                        "-i", ".2", "-s", "56", dst], stdout=subprocess.DEVNULL, check=True)

    agent = panel = None
    try:
        agent = launch("agent")
        wait_for(ipc.is_socket)
        panel = launch("panel")
        login(True)
        wait_for(lambda: api("traffic/link"))
        link = api("traffic/link")[-1]
        assert link["interface"] == "wan0" and link["carrier"] is True
        assert not api("traffic/quality")
        print("通过只读出口观察，未触发主动检查", flush=True)
        row = usage()
        assert row["port"] == "lan0" and row["today"] == {"up": 0, "down": 0}
        assert {"192.0.2.2", "2001:db8:1::2"}.issubset(row["addresses"])
        print("通过 Linux 邻居、桥端口、双栈身份与初始基线", flush=True)
        if sys.argv[2:] == ["--rule-stats"]:
            from rule_stats_lab import verify
            hits = verify(api, client, str(int(os.environ["RULE_STATS_WAN"])), wait_for, ipc)
            stop(panel)
            panel = launch("panel")
            login(False)
            report = api("firewall/rule-stats")
            assert report["days"][-1]["dnat"]["packets"] == hits
            print("通过面板重启保留规则统计历史", flush=True)
            return
        if sys.argv[2:] == ["--policy"]:
            from policy_lab import verify
            verify(api, client, row["mac"], pw, wait_for)
            return
        api("traffic/alias", {"mac": row["mac"], "alias": "测试终端", "previous": ""})
        ping("198.51.100.2", 2)
        ping("2001:db8:2::2", 3)
        wait_for(lambda: usage()["today"]["up"] > 0)
        expected = {"up": 480, "down": 480}
        assert usage()["today"] == expected and usage()["month"] == expected
        assert usage()["online"] and usage()["alias"] == "测试终端"
        assert api("traffic/history", {"mac": row["mac"]})["days"][api()["date"]] == expected
        print("通过上下行各 480 字节及日月汇总", flush=True)
        stop(panel)
        panel = launch("panel")
        login(False)
        assert usage()["today"] == expected and usage()["alias"] == "测试终端"
        print("通过面板重启后的别名与用量保留", flush=True)
        api("traffic/clear", {"acknowledge": True, "password": pw})
        assert usage()["today"] == {"up": 0, "down": 0}
        last = api()["last"]
        wait_for(lambda: api()["last"] > last)
        ping("198.51.100.2", 1)
        wait_for(lambda: usage()["today"]["up"] > 0)
        assert usage()["today"] == {"up": 84, "down": 84}
        print("通过清空后仅计新增流量", flush=True)
    finally:
        stop(panel)
        stop(agent)


if __name__ == "__main__":
    if (os.geteuid() != 0 or int(Path("/proc/self/uid_map").read_text().split()[1]) == 0
            or os.readlink("/proc/self/ns/net") == os.environ["ORIGINAL_NET"]
            or os.readlink("/proc/self/ns/mnt") == os.environ["ORIGINAL_MOUNT"]
            or {p.name for p in Path("/sys/class/net").iterdir()} != {"lo", "lan0", "wan0", "br-lan"}):
        raise SystemExit("只允许由隔离脚本启动")
    for directory in ("/run", "/var/lib/ferrite", "/var/lib/misc", "/etc/ferrite"):
        if subprocess.check_output(["stat", "-f", "-c", "%T", directory]).strip() != b"tmpfs":
            raise SystemExit("挂载隔离不完整")
    with tempfile.TemporaryDirectory(dir="/run", prefix="ferrite-flow-") as work:
        exercise(Path(work), str(int(sys.argv[1])))
