"""只在 storage-boot.py 生成的临时子机执行。测试账号、口令和数据只在子机内存中。"""
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time

if (not __debug__ or os.getuid() != 0 or "storage.lab=1" not in Path("/proc/cmdline").read_text().split()
        or {p.name for p in Path("/sys/class/net").iterdir()} != {"lo"}
        or {p.name for p in Path("/sys/block").iterdir() if not p.name.startswith(("loop", "ram"))} != {"vda", "sda", "nvme0n1"}
        or subprocess.check_output(["busybox", "stat", "-f", "-c", "%T", "/run"]).strip() != b"tmpfs"):
    raise SystemExit("仅可在无网卡的存储实验子机运行")

env = dict(PATH="/usr/sbin:/usr/bin:/bin", HOME="/run", FERRITE_DATA_DIR="/run/data",
           FERRITE_INITIAL_PASSWORD_FILE="/run/initial", FERRITE_AGENT_SOCKET="/run/agent.sock",
           FERRITE_LISTEN="127.0.0.1:18080")
cookie = ""


def api(path, data=None, expected=200):
    global cookie
    conn = http.client.HTTPConnection("127.0.0.1", 18080, timeout=60)
    try:
        conn.request("GET" if data is None else "POST", "/api/" + path, None if data is None else json.dumps(data),
                     {"Cookie": cookie, "Content-Type": "application/json"})
        reply = conn.getresponse()
        if reply.getheader("Set-Cookie"):
            cookie = reply.getheader("Set-Cookie").split(";", 1)[0]
        content = json.loads(reply.read() or b"null")
        if reply.status != expected:
            raise RuntimeError((path, reply.status))
        return content
    finally:
        conn.close()


def verify():
    for _ in range(360):
        for process in children:
            if process.poll() is not None:
                err = process.stderr.read().decode(errors="replace")
                cause = next((x for x in ["数据库","权限","初始化","No such file","shared libraries","read-only","certificate","panic"] if x in err), "其他")
                raise RuntimeError((process.args[0], process.returncode, cause, re.findall(r"[\w-]+\.rs:\d+:\d+", err)))
        try:
            if Path("/run/initial").exists() and api("health")["status"] == "ok":
                break
        except OSError:
            pass
        time.sleep(.2)
    else:
        raise RuntimeError(("临时服务未就绪",Path("/run/initial").exists(),Path("/run/agent.sock").exists()))
    api("storage/disks", expected=401)
    api("auth/login", {"username": "admin", "password": Path("/run/initial").read_text().strip()})
    api("auth/change-password", {"new_password": secrets.token_hex(24)})
    inventory = api("storage/disks")
    assert inventory["smartctl"] and not inventory["simulated"]
    disks = {item["name"]: item for item in inventory["disks"]}
    print("STORAGE: 设备", [(k, d["transport"], d["system"], d["target"] is not None) for k,d in disks.items()])
    assert set(disks) == {"sda", "vda", "nvme0n1"} and inventory["root_known"]
    assert [d["name"] for d in disks.values() if d["system"]] == ["vda"]
    assert disks["vda"]["target"] is None and disks["vda"]["read_only"]
    assert any(v["usage"] == "root" and v["space"] for v in disks["vda"]["volumes"])
    assert "SIMULATED-NVME" not in json.dumps(inventory)
    for name in ("nvme0n1", "sda"):
        target = disks[name]["target"]
        assert target is not None
        result = api("storage/smart", target)
        print("STORAGE:", name, result["health"], "有温度", result["celsius"] is not None)
        assert result["health"] == "passed" and result["celsius"] is not None
        assert "SIMULATED-NVME" not in json.dumps(result) and not result["simulated"]
        assert result == api("storage/smart", target)
        api("storage/smart", {**target, "sequence": target["sequence"] + 100}, 409)
        api("storage/smart", {**target, "args": ["-s"]}, 400)
    assert api("storage/disks")["disks"] == inventory["disks"]
    print("STORAGE: PASS")


children = []
try:
    for name in ("ferrite-agent", "ferrite-panel"):
        children.append(subprocess.Popen(["/opt/" + name], env=env, cwd="/run", stdin=subprocess.DEVNULL,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.PIPE))
    verify()
finally:
    for child in reversed(children):
        child.terminate()
        try:
            child.wait(10)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
